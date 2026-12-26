"""Strictly read-only NOR flash backup utility for Turtle Beach Stealth 700PC Gen 3.

Defaults to offline preview (zero device I/O). Pass --run (via Backup flash.cmd as
Administrator, with Swarm II running) to perform a read-only backup of the TX dongle
(4 MiB NOR flash: 0x08000000..0x083FFFFF) and/or headset master (rx_master via
Data[1]=0x80 ULL relay, 8 MiB NOR flash: 0x08000000..0x087FFFFF).

Safety invariants:
- Read-only commands ONLY: CoAP Inf GET, RACE 0x0201 (ReadRegister), RACE 0x0403 (StoragePageRead, type=0).
- NEVER sends writes (0x0200, 0x0400, 0x0402, 0x0404), FOTA (0x1Cxx), AT (0x0F92), EQ, or MMIO probes.
- Strictly enforces exact chip NOR flash bounds (TX: 4 MiB, rx_master: 8 MiB).
- Verifies local stock CM4 SHA-256, 3 live immutable flash words, and a 256-byte RACE 0x0403
  self-test against packaged CM4 code before reading any flash region.
- Supports per-region checkpointing and --resume-dir so interrupted wireless/USB dumps resume cleanly.
- Observes USBPcap in memory only; never writes raw USB captures or audio payloads to disk.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util as _ilu
import json
from pathlib import Path
import queue
import struct
import time

from stealth_diagnostic_protocol import (
    FIRMWARE_SHA256,
    FLASH_BASE,
    IDENTITY,
    RX_FIRMWARE_SHA256,
    RX_FLASH_BASE,
    RX_IDENTITY,
)
from stealth_recovery import HidWriter, ROOT, now

# Reuse the proven, unit-tested read-only observer, dumper, and decoders from Read-Bootloader-Flash.py
_BL_SPEC = _ilu.spec_from_file_location('read_bootloader_flash', ROOT / 'Read-Bootloader-Flash.py')
_BL_MOD = _ilu.module_from_spec(_BL_SPEC)
_BL_SPEC.loader.exec_module(_BL_MOD)

PAGE_SIZE = 256
FLASH_START = 0x08000000
TX_FLASH_END = 0x08400000       # 4 MiB (verified from live TX partition table)
RX_FLASH_END = 0x08800000       # 8 MiB (verified from live rx_master partition table)

# Exact partition layouts verified from live hardware bootloader dumps (2026-12-24)
TX_PARTITIONS = [
    ('low_flash', 0x08000000, 0x00013000, True),   # PT + SecHdr0/1 + Bootloader (76 KiB)
    ('dsp0',      0x08013000, 0x0009E000, False),  # DSP0 (632 KiB)
    ('cm4',       0x080B1000, 0x001A4000, False),  # CM4 app (1,680 KiB)
    ('nvdm2',     0x08255000, 0x0000E000, True),   # NVDM2 / RF cal & config (56 KiB)
    ('fota',      0x08263000, 0x00195000, False),  # FOTA staging (1,620 KiB)
    ('nvdm1',     0x083F8000, 0x00008000, True),   # NVDM1 / factory & pairing (32 KiB)
]

RX_PARTITIONS = [
    ('low_flash', 0x08000000, 0x00013000, True),   # PT + SecHdr0/1 + Bootloader (76 KiB)
    ('dsp0',      0x08013000, 0x00120000, False),  # DSP0 (1,152 KiB)
    ('cm4',       0x08133000, 0x001F4000, False),  # CM4 app (2,000 KiB)
    ('nvdm2',     0x08327000, 0x00019000, True),   # NVDM2 / RF cal & config (100 KiB)
    ('part10',    0x08340000, 0x0011F000, False),  # Partition 10 (1,148 KiB)
    ('rofs',      0x0845F000, 0x00042000, False),  # ROFS (264 KiB)
    ('fota',      0x084A1000, 0x00355000, False),  # FOTA staging (3,412 KiB)
    ('nvdm1',     0x087F6000, 0x0000A000, True),   # NVDM1 / factory & pairing (40 KiB)
]


def check_backup_range(addr, length, flags):
    """Strict read-only bounds check: allows ONLY verified NOR flash for the specified chip."""
    if flags not in (0x00, 0x80):
        raise ValueError(f'Disallowed HID relay flags: {flags:#x}')
    if addr % 4 != 0 or length <= 0 or length % 4 != 0:
        raise ValueError(f'Unaligned or invalid flash read: addr={addr:#x} len={length}')
    end = addr + length
    limit = TX_FLASH_END if flags == 0x00 else RX_FLASH_END
    if not (FLASH_START <= addr and end <= limit):
        raise ValueError(
            f'Address outside NOR flash bounds for flags={flags:#x}: '
            f'[{addr:#x}..{end:#x}) not within [{FLASH_START:#x}..{limit:#x})'
        )


def encode_0403_backup_page(addr, flags):
    """Build a strictly read-only RACE 0x0403 (StoragePageRead, storage_type=0) HID report."""
    if addr % PAGE_SIZE != 0:
        raise ValueError(f'RACE 0x0403 requires 256-byte aligned address, got {addr:#x}')
    check_backup_range(addr, PAGE_SIZE, flags)
    body = struct.pack('<BBI', 0, 1, addr)
    race = bytes([0x05, 0x5A]) + struct.pack('<HH', 2 + len(body), 0x0403) + body
    return bytes([6, len(race), flags]) + race + bytes(59 - len(race))


def plan_regions(target, mode):
    """Return ordered list of (region_name, start_addr, size_bytes) to read for target and mode."""
    parts = TX_PARTITIONS if target == 'tx' else RX_PARTITIONS
    total_end = TX_FLASH_END if target == 'tx' else RX_FLASH_END
    if mode == 'full':
        return [('full_flash', FLASH_START, total_end - FLASH_START)]
    if mode == 'essential':
        return [(name, start, size) for name, start, size, essential in parts if essential]
    if mode == 'essential_plus_part10':
        return [(name, start, size) for name, start, size, essential in parts if essential or name == 'part10']
    raise ValueError(f'Unknown backup mode: {mode}')


def slice_partitions_from_full(target, full_bytes, out_dir):
    """Extract individual partition .bin slices from a complete flash dump and hash each."""
    parts = TX_PARTITIONS if target == 'tx' else RX_PARTITIONS
    slices = {}
    for name, start, size, essential in parts:
        off = start - FLASH_START
        blob = full_bytes[off : off + size]
        assert len(blob) == size
        out_path = out_dir / f'{target}_{name}_{start:08x}_{start + size:08x}.bin'
        out_path.write_bytes(blob)
        slices[name] = {
            'start': hex(start),
            'end': hex(start + size),
            'size_bytes': size,
            'essential': essential,
            'sha256': hashlib.sha256(blob).hexdigest(),
            'file': str(out_path),
            'all_ff': all(b == 0xFF for b in blob),
        }
    return slices


def verify_cm4_slice(target, full_or_cm4_bytes, start_addr):
    """Compare the backed-up CM4 region against the local stock unpacked CM4 section."""
    if target == 'tx':
        sec_path = ROOT / 'analysis/sections/tx_cm4.bin'
        cm4_base = FLASH_BASE
        expected_sha = FIRMWARE_SHA256
    else:
        sec_path = ROOT / 'analysis/sections/rx_master_cm4.bin'
        cm4_base = RX_FLASH_BASE
        expected_sha = RX_FIRMWARE_SHA256
    if not sec_path.exists():
        return {'checked': False, 'reason': 'local_section_missing'}
    stock = sec_path.read_bytes()
    if hashlib.sha256(stock).hexdigest() != expected_sha:
        return {'checked': False, 'reason': 'local_section_hash_mismatch'}
    off = cm4_base - start_addr
    if off < 0 or off + len(stock) > len(full_or_cm4_bytes):
        return {'checked': False, 'reason': 'cm4_not_in_region'}
    live = full_or_cm4_bytes[off : off + len(stock)]
    live_sha = hashlib.sha256(live).hexdigest()
    return {
        'checked': True,
        'matches_stock_6_163_1646': (live == stock),
        'live_cm4_sha256': live_sha,
        'stock_cm4_sha256': expected_sha,
    }


def read_backup_page_0403(dumper, addr, flags, timeout=3.0, retries=5, pace=0.004):
    """Read a single 256-byte NOR flash page via RACE 0x0403 using BootloaderDumper's observer."""
    report = encode_0403_backup_page(addr, flags)
    last_err = None
    for attempt in range(retries):
        dumper.observer.drain()
        dumper._pace(pace)
        dumper.last_tx = time.monotonic()
        dumper.writer.write(report)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            rem = max(0.01, deadline - time.monotonic())
            try:
                _ts, mtype, rid, payload = dumper.observer.frames.get(timeout=min(0.15, rem))
            except queue.Empty:
                continue
            if rid != 0x0403 or mtype != 0x5B:
                continue
            decoded = _BL_MOD.decode_0403_page(payload, addr)
            if decoded is None:
                continue
            if decoded.get('error'):
                raise RuntimeError(f'RACE 0x0403 rejected (status={decoded["status"]}) for {hex(addr)}')
            return decoded['data']
        last_err = TimeoutError(f'RACE 0x0403 timeout for {hex(addr)} (attempt {attempt + 1}/{retries})')
        time.sleep(0.35 if flags == 0x80 else 0.15)
    raise last_err


def read_region_0403(dumper, flags, label, start_addr, size_bytes, out_dir, pace, timeout, retries, checkpoint_pages=64):
    """Read a 256-byte-aligned NOR flash region via RACE 0x0403 with checkpoint/resume."""
    assert start_addr % PAGE_SIZE == 0 and size_bytes % PAGE_SIZE == 0
    check_backup_range(start_addr, size_bytes, flags)
    total_pages = size_bytes // PAGE_SIZE
    final_path = out_dir / f'{label}_{start_addr:08x}_{start_addr + size_bytes:08x}.bin'
    partial_path = out_dir / f'{label}_partial.bin'
    progress_path = out_dir / f'{label}_progress.json'

    if final_path.exists() and len(final_path.read_bytes()) == size_bytes:
        existing_final = final_path.read_bytes()
        print(f'[{label}] Already complete in resume folder ({size_bytes} bytes); reusing verified file.', flush=True)
        return {
            'label': label,
            'start_addr': hex(start_addr),
            'end_addr': hex(start_addr + size_bytes),
            'size_bytes': size_bytes,
            'pages': total_pages,
            'elapsed_seconds': 0.0,
            'resumed_complete': True,
            'sha256': hashlib.sha256(existing_final).hexdigest(),
            'file': str(final_path),
        }, existing_final

    buf = bytearray()
    start_page = 0
    if partial_path.exists():
        existing = partial_path.read_bytes()
        if len(existing) % PAGE_SIZE == 0 and 0 < len(existing) <= size_bytes:
            buf.extend(existing)
            start_page = len(existing) // PAGE_SIZE
            print(f'[{label}] Resuming from page {start_page}/{total_pages} ({len(existing)} bytes already saved)', flush=True)

    t0 = time.monotonic()
    for page_idx in range(start_page, total_pages):
        addr = start_addr + page_idx * PAGE_SIZE
        try:
            page_data = read_backup_page_0403(dumper, addr, flags, timeout=timeout, retries=retries, pace=pace)
        except Exception as err:
            partial_path.write_bytes(bytes(buf))
            progress_path.write_text(json.dumps({
                'label': label,
                'start_addr': hex(start_addr),
                'size_bytes': size_bytes,
                'pages_done': page_idx,
                'pages_total': total_pages,
                'failed_at': hex(addr),
                'error': str(err),
                'timestamp': now(),
            }, indent=2) + '\n', encoding='utf-8')
            raise

        buf.extend(page_data)
        done = page_idx + 1
        if done % checkpoint_pages == 0 or done == total_pages:
            partial_path.write_bytes(bytes(buf))
            elapsed = time.monotonic() - t0
            pages_this_run = done - start_page
            rate = (pages_this_run / elapsed) if elapsed > 0 else 0.0
            eta = ((total_pages - done) / rate) if rate > 0 else 0.0
            progress_path.write_text(json.dumps({
                'label': label,
                'start_addr': hex(start_addr),
                'size_bytes': size_bytes,
                'pages_done': done,
                'pages_total': total_pages,
                'elapsed_seconds': round(elapsed, 2),
                'eta_seconds': round(eta, 1),
                'timestamp': now(),
            }, indent=2) + '\n', encoding='utf-8')
            print(f'[{label}] {done}/{total_pages} pages ({done * 100 // total_pages}%)  elapsed={elapsed:.1f}s  eta={eta:.0f}s', flush=True)

    final_bytes = bytes(buf)
    assert len(final_bytes) == size_bytes
    final_path.write_bytes(final_bytes)
    if partial_path.exists():
        partial_path.unlink()
    return {
        'label': label,
        'start_addr': hex(start_addr),
        'end_addr': hex(start_addr + size_bytes),
        'size_bytes': size_bytes,
        'pages': total_pages,
        'elapsed_seconds': round(time.monotonic() - t0, 2),
        'sha256': hashlib.sha256(final_bytes).hexdigest(),
        'file': str(final_path),
    }, final_bytes


def verify_target_and_selftest(dumper, target, image_bytes, flash_base, identity_map, flags):
    """Verify 3 live immutable CM4 words via RACE 0x0201 + 256-byte RACE 0x0403 self-test."""
    checks = dumper.verify_target(target, image_bytes, flash_base, identity_map, flags)
    timeout = 4.0 if flags == 0x80 else 2.5
    retries = 8 if flags == 0x80 else 4
    pace = 0.08 if flags == 0x80 else 0.015
    got_page = read_backup_page_0403(dumper, flash_base, flags, timeout=timeout, retries=retries, pace=pace)
    if got_page != image_bytes[:PAGE_SIZE]:
        raise RuntimeError(f'{target} RACE 0x0403 self-test mismatch at {hex(flash_base)}')
    return {
        'identity_checks': checks,
        'race_0403_selftest_bytes_matched': PAGE_SIZE,
    }


def resolve_bus_and_address(args):
    if args.bus is not None and args.address is not None:
        return args.bus, args.address
    route_path = ROOT / 'analysis/current-capture-route.json'
    if not route_path.exists():
        raise RuntimeError('Missing --bus/--address and no current-capture-route.json; run via Backup-Device-Flash.ps1')
    route = json.loads(route_path.read_text(encoding='utf-8'))
    age = time.time() - datetime.fromisoformat(route['checked_utc']).timestamp()
    if not (route.get('success') and 0 <= age < 300):
        raise RuntimeError('Stale or failed capture route; run via Backup-Device-Flash.ps1')
    return int(route['bus']), int(route['driver_address'])


def run_backup(args):
    tx_img, rx_img = _BL_MOD.load_verified_images()
    targets = []
    if not args.rx_only:
        targets.append(('tx', 0x00, args.tx_mode, tx_img, FLASH_BASE, IDENTITY))
    if not args.tx_only:
        targets.append(('rx_master', 0x80, args.rx_mode, rx_img, RX_FLASH_BASE, RX_IDENTITY))

    plan = {}
    for target, flags, mode, *_ in targets:
        regs = plan_regions(target, mode)
        total_bytes = sum(sz for _, _, sz in regs)
        plan[target] = {
            'flags': hex(flags),
            'mode': mode,
            'total_bytes': total_bytes,
            'total_pages': total_bytes // PAGE_SIZE,
            'regions': [
                {'name': n, 'start': hex(s), 'end': hex(s + l), 'size_bytes': l}
                for n, s, l in regs
            ],
        }

    if not args.run:
        preview = {
            'mode': 'offline_preview',
            'device_io_performed': False,
            'tx_cm4_sha256_verified': True,
            'rx_master_cm4_sha256_verified': True,
            'commands_allowed': ['CoAP GET Inf', 'RACE 0x0201 (ReadRegister)', 'RACE 0x0403 (StoragePageRead, type=0)'],
            'commands_forbidden': ['RACE 0x0200', 'RACE 0x0400', 'RACE 0x0402', 'RACE 0x0404', 'RACE 0x1Cxx', 'RACE 0x0F92'],
            'note': 'Pass --run (via Backup flash.cmd as Administrator) to execute the strictly read-only flash backup. Nothing is ever written or flashed.',
            'plan': plan,
        }
        print(json.dumps(preview, indent=2))
        return 0

    bus, address = resolve_bus_and_address(args)
    if args.resume_dir:
        out_dir = Path(args.resume_dir).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
    else:
        stamp = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')
        out_dir = ROOT / 'evidence' / f'{stamp}_flash_backup'
        out_dir.mkdir(parents=True, exist_ok=False)

    summary = {
        'mode': 'live_read_only_flash_backup',
        'read_only': True,
        'settings_changed': False,
        'started_utc': now(),
        'bus': bus,
        'driver_address': address,
        'output_dir': str(out_dir),
        'plan': plan,
        'targets': {},
    }

    writer = HidWriter()
    observer = _BL_MOD.LiveRaceObserver(bus, address)
    try:
        observer.start()
        dumper = _BL_MOD.BootloaderDumper(writer, observer)
        info = dumper.query_inf()
        if info.get('140', '').lower() != '10f5' or info.get('150', '').lower() != '2262' or info.get('170') != '6.163.1646.0':
            raise RuntimeError(f'Unexpected device/firmware identity: {info}')
        summary['identity_inf'] = info
        print(f"Verified Inf: TX 10F5:2262 fw={info.get('170')} | RX 10F5:{info.get('110')} fw={info.get('130')}", flush=True)

        for target, flags, mode, img, base, id_map in targets:
            print(f'\n=== Backing up {target} ({mode}, {plan[target]["total_bytes"] // 1024} KiB, strictly read-only) ===', flush=True)
            try:
                verify = verify_target_and_selftest(dumper, target, img, base, id_map, flags)
            except Exception as err:
                if target == 'rx_master':
                    summary['targets'][target] = {'success': False, 'error': str(err), 'note': 'Headset may be powered off or out of range; TX backup unaffected.'}
                    print(f'[rx_master] Skipped/failed verification: {err}', flush=True)
                    continue
                raise

            pace = args.tx_pace if target == 'tx' else args.rx_pace
            timeout = 2.5 if target == 'tx' else 4.0
            retries = 5 if target == 'tx' else 8
            ckpt = 128 if target == 'tx' else 32

            target_result = {'success': True, 'verification': verify, 'regions': {}}
            for rname, rstart, rsize in plan_regions(target, mode):
                meta, data = read_region_0403(
                    dumper,
                    flags,
                    label=f'{target}_{rname}',
                    start_addr=rstart,
                    size_bytes=rsize,
                    out_dir=out_dir,
                    pace=pace,
                    timeout=timeout,
                    retries=retries,
                    checkpoint_pages=ckpt,
                )
                target_result['regions'][rname] = meta
                if rname == 'full_flash':
                    target_result['partition_slices'] = slice_partitions_from_full(target, data, out_dir)
                    target_result['cm4_verification'] = verify_cm4_slice(target, data, rstart)
            summary['targets'][target] = target_result
    finally:
        observer.stop()
        writer.close()

    summary['finished_utc'] = now()
    manifest_path = out_dir / 'backup_manifest.json'
    manifest_path.write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    print(f'\nRead-only flash backup complete -> {manifest_path}')
    return 0


def build_arg_parser():
    p = argparse.ArgumentParser(description='Strictly read-only NOR flash backup for Stealth 700PC Gen 3.')
    p.add_argument('--run', action='store_true', help='Perform live read-only backup (default: offline preview).')
    p.add_argument('--bus', type=int, default=None, help='USBPcap bus number.')
    p.add_argument('--address', type=int, default=None, help='USB device driver address.')
    p.add_argument('--tx-only', action='store_true', help='Back up TX dongle only.')
    p.add_argument('--rx-only', action='store_true', help='Back up headset rx_master only.')
    p.add_argument('--tx-mode', choices=['full', 'essential'], default='full',
                   help='TX backup scope: full (4 MiB, ~3-4 min) or essential (boot+NVDM1+NVDM2 = 164 KiB, ~10s).')
    p.add_argument('--rx-mode', choices=['essential', 'essential_plus_part10', 'full'], default='essential',
                   help='rx_master backup scope: essential (boot+NVDM1+NVDM2 = 216 KiB, ~1.5 min), essential_plus_part10, or full (8 MiB).')
    p.add_argument('--tx-pace', type=float, default=0.004, help='Inter-page delay in seconds for TX USB reads (default 0.004).')
    p.add_argument('--rx-pace', type=float, default=0.08, help='Inter-page delay in seconds for rx_master wireless reads (default 0.08).')
    p.add_argument('--resume-dir', type=str, default=None, help='Existing backup folder to resume an interrupted dump.')
    return p


if __name__ == '__main__':
    raise SystemExit(run_backup(build_arg_parser().parse_args()))
