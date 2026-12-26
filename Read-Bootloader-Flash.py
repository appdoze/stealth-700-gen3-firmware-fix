"""Bounded, strictly read-only low-flash (partition table + security header + bootloader) reader.

Defaults to offline preview (zero device I/O). Pass --run to read 0x08000000..0x08012FFF
(76 KiB XIP NOR flash below DSP0 at 0x08013000) from the TX dongle and, if connected,
the headset master (rx_master via Data[1]=0x80 ULL relay).

Safety invariants:
- Read-only commands only: CoAP Inf GET, RACE 0x0201 (ReadRegister), RACE 0x0403 (StoragePageRead, type=0).
- Never sends writes (0x0200, 0x0400, 0x0402, 0x0404), FOTA (0x1Cxx), AT (0x0F92), EQ, or MMIO probes.
- Strictly allowlists only verified identity flash addresses and low NOR flash 0x08000000..0x08012FFF.
- Verifies local CM4 SHA-256 and 3 live immutable flash words before reading any other flash address.
- Verifies a 256-byte RACE 0x0403 self-test against packaged CM4 code before using 0x0403; falls back
  automatically to single-packet batched 5-word RACE 0x0201 if 0x0403 is unavailable on a transport.
- Observes USBPcap in memory only; never writes raw USB captures or audio payloads to disk.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import queue
import secrets
import struct
import subprocess
import sys
import threading
import time

from stealth_diagnostic_protocol import (
    FIRMWARE_SHA256,
    FLASH_BASE,
    IDENTITY,
    RX_FIRMWARE_SHA256,
    RX_FLASH_BASE,
    RX_IDENTITY,
)
from stealth_recovery import HidWriter, ROOT, make_request, now

BOOT_FLASH_START = 0x08000000
BOOT_FLASH_END = 0x08013000  # Exclusive; Section 0 (DSP0) begins at 0x08013000 on TX and RX_m.
BOOT_FLASH_SIZE = BOOT_FLASH_END - BOOT_FLASH_START  # 77,824 bytes (304 x 256-byte pages)
PAGE_SIZE = 256
BATCH_WORDS = 5  # 5 x 4 = 20 bytes/packet -> 52-byte RACE 0x0201 reply fits in one 62-byte HID Report 7.

TX_ALLOWED_IDENTITY = set(IDENTITY.values()) | {FLASH_BASE}
RX_ALLOWED_IDENTITY = set(RX_IDENTITY.values()) | {RX_FLASH_BASE}


def _check_read_range(addr, length, flags):
    if flags not in (0x00, 0x80):
        raise ValueError(f'Disallowed HID relay flags: {flags:#x}')
    if addr % 4 != 0 or length <= 0 or length % 4 != 0:
        raise ValueError(f'Unaligned or invalid read: addr={addr:#x} len={length}')
    end = addr + length
    if BOOT_FLASH_START <= addr and end <= BOOT_FLASH_END:
        return
    if flags == 0x00:
        if length == 4 and addr in TX_ALLOWED_IDENTITY:
            return
        if length == PAGE_SIZE and addr == FLASH_BASE:
            return
    elif flags == 0x80:
        if length == 4 and addr in RX_ALLOWED_IDENTITY:
            return
        if length == PAGE_SIZE and addr == RX_FLASH_BASE:
            return
    raise ValueError(f'Address outside strict read-only flash allowlist: addr={addr:#x} len={length} flags={flags:#x}')


def encode_0201_batch(addresses, flags):
    if not 1 <= len(addresses) <= BATCH_WORDS:
        raise ValueError(f'Batch size must be 1..{BATCH_WORDS}')
    body = bytearray([len(addresses)])
    for addr in addresses:
        _check_read_range(addr, 4, flags)
        body.extend(struct.pack('<IB', addr, 4))
    race = bytes([0x05, 0x5A]) + struct.pack('<HH', 2 + len(body), 0x0201) + bytes(body)
    assert len(race) <= 59
    return bytes([6, len(race), flags]) + race + bytes(59 - len(race))


def decode_0201_batch(payload, expected_addresses):
    if len(payload) < 1:
        return None
    status = payload[0]
    if status != 0:
        return {'status': status, 'error': True}
    expected_len = 1 + 9 * len(expected_addresses)
    if len(payload) != expected_len:
        return None
    out = {}
    pos = 1
    for expected in expected_addresses:
        addr, width, val = struct.unpack_from('<IBI', payload, pos)
        if addr != expected or width != 4:
            return None
        out[addr] = val
        pos += 9
    return {'status': 0, 'values': out}


def encode_0403_page(addr, flags):
    if addr % PAGE_SIZE != 0:
        raise ValueError(f'Page read must be 256-byte aligned: {addr:#x}')
    _check_read_range(addr, PAGE_SIZE, flags)
    # RACE 0x0403 (1027): storage_type=0 (internal NOR flash), pad=0, addr=u32_le
    body = struct.pack('<BBI', 0, 0, addr)
    race = bytes([0x05, 0x5A]) + struct.pack('<HH', 2 + len(body), 0x0403) + body
    assert len(race) == 12
    return bytes([6, len(race), flags]) + race + bytes(59 - len(race))


def decode_0403_page(payload, expected_addr):
    if len(payload) != 264:
        return None
    status, storage_type, reserved, _pad, addr = struct.unpack_from('<BBBBI', payload, 0)
    if addr != expected_addr or storage_type != 0 or reserved != 0:
        return None
    if status != 0:
        return {'status': status, 'address': addr, 'error': True}
    return {'status': 0, 'address': addr, 'data': bytes(payload[8:264])}


def parse_partition_table(blob):
    """Parse Airoha AB1565/AB1568 48-byte-stride partition table at flash offset 0x0000."""
    entries = []
    # Known Airoha AB156x slot hints corroborated by TX 0x080B51F8 / 0x0810D004 / 0x080C9C18:
    # +0x0C = load/flash address (u32), +0x14 = length (u32)
    hints = {
        0: 'security_header_or_part0',
        1: 'bootloader_or_part1',
        2: 'part2_security_or_n9',
        3: 'dsp0_or_part3',
        4: 'cm4_or_part4',
        5: 'fota_staging',
        6: 'nvdm_1',
        7: 'rofs_or_lm',
        8: 'part8',
        9: 'nvdm_2',
    }
    max_entries = min(16, len(blob) // 0x30)
    for idx in range(max_entries):
        chunk = blob[idx * 0x30 : (idx + 1) * 0x30]
        if all(b == 0xFF for b in chunk) or all(b == 0x00 for b in chunk):
            continue
        words = struct.unpack('<12I', chunk)
        addr = words[3]   # +0x0C
        length = words[5] # +0x14
        entries.append({
            'index': idx,
            'offset': hex(idx * 0x30),
            'hint': hints.get(idx, f'part{idx}'),
            'field_0c_addr': hex(addr),
            'field_14_len': hex(length),
            'words_hex': [hex(w) for w in words],
        })
    return entries


def analyze_boot_region(blob):
    """Summarize partition table, blank/non-blank 4 KiB pages, and crypto/string markers."""
    assert len(blob) == BOOT_FLASH_SIZE
    pt = parse_partition_table(blob[:0x1000])
    pages_4k = []
    for off in range(0, len(blob), 0x1000):
        page = blob[off : off + 0x1000]
        non_ff = sum(1 for b in page if b != 0xFF)
        non_00 = sum(1 for b in page if b != 0x00)
        pages_4k.append({
            'addr': hex(BOOT_FLASH_START + off),
            'non_ff_bytes': non_ff,
            'non_00_bytes': non_00,
            'first_16_hex': page[:16].hex(),
        })
    markers = {}
    for label, needle in [
        ('sha256_oid', bytes.fromhex('608648016503040201')),
        ('pkcs1_sha256', bytes.fromhex('3031300d060960864801650304020105000420')),
        ('rsa_oid', bytes.fromhex('2a864886f70d0101')),
        ('efuse_base_a20a', struct.pack('<H', 0xA20A)),
        ('str_RSA', b'RSA'),
        ('str_SHA256', b'SHA256'),
        ('str_FOTA', b'FOTA'),
        ('str_fota', b'fota'),
        ('str_sec', b'sec'),
        ('str_boot', b'boot'),
    ]:
        cnt = blob.count(needle)
        if cnt:
            markers[label] = cnt
    return {
        'size_bytes': len(blob),
        'sha256': hashlib.sha256(blob).hexdigest(),
        'partition_table_entries': pt,
        'pages_4k': pages_4k,
        'markers': markers,
    }


def _read_exact(stream, count):
    out = bytearray()
    while len(out) < count:
        chunk = stream.read(count - len(out))
        if not chunk:
            return None
        out.extend(chunk)
    return bytes(out)


class LiveRaceObserver:
    """In-memory USBPcap observer for incoming HID Report 7 RACE frames (no pcap saved)."""

    def __init__(self, bus, address, usbpcap=r'C:\Program Files\USBPcap\USBPcapCMD.exe'):
        self.bus = bus
        self.address = address
        self.usbpcap = usbpcap
        self.frames = queue.Queue()
        self.stop_event = threading.Event()
        self.error = None
        self.proc = None
        self.thread = None
        self.records_seen = 0

    def start(self):
        cmd = [
            self.usbpcap,
            '-d', rf'\\.\USBPcap{self.bus}',
            '--devices', str(self.address),
            '-s', '65535',
            '-b', '1048576',
            '-o', '-',
        ]
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=subprocess.CREATE_NO_WINDOW,
            bufsize=1024 * 1024,
        )
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        time.sleep(0.6)
        if self.error:
            raise RuntimeError(f'USBPcap failed to start: {self.error}')
        if self.proc.poll() is not None:
            err = self.proc.stderr.read().decode(errors='replace')
            raise RuntimeError(f'USBPcap exited early ({self.proc.returncode}): {err[:400]}')

    def _loop(self):
        try:
            header = _read_exact(self.proc.stdout, 24)
            if not header or header[:4] != b'\xd4\xc3\xb2\xa1':
                raise RuntimeError('Invalid USBPcap stream header (run as Administrator)')
            buf = bytearray()
            while not self.stop_event.is_set():
                ph = _read_exact(self.proc.stdout, 16)
                if ph is None:
                    break
                sec, usec, size, original = struct.unpack('<IIII', ph)
                if not 27 <= size <= 1024 * 1024:
                    raise RuntimeError(f'Invalid capture record size: {size}')
                packet = _read_exact(self.proc.stdout, size)
                if packet is None:
                    break
                self.records_seen += 1
                hlen, irp, status, _fn, _info, bus, addr, ep, typ, length = struct.unpack_from('<HQIHBHHBBI', packet)
                if irp == 0 or typ != 2 or hlen < 28 or hlen + length > size:
                    continue
                if bus != self.bus or addr != self.address:
                    continue
                if packet[27] != 3 or ep != 0x80:
                    continue
                data = packet[hlen : hlen + length]
                if len(data) != 62 or data[0] != 7:
                    continue
                count = data[1]
                if not 0 < count <= len(data) - 3:
                    continue
                chunk = data[3 : 3 + count]
                if not buf and (len(chunk) < 6 or chunk[0] != 0x05):
                    continue
                buf.extend(chunk)
                while len(buf) >= 6:
                    total = 4 + int.from_bytes(buf[2:4], 'little')
                    if buf[0] != 0x05 or not 6 <= total <= 65539:
                        buf.clear()
                        break
                    if len(buf) < total:
                        break
                    msg = bytes(buf[:total])
                    del buf[:total]
                    msg_type = msg[1]
                    race_id = int.from_bytes(msg[4:6], 'little')
                    self.frames.put((time.monotonic(), msg_type, race_id, msg[6:]))
        except Exception as exc:
            if not self.stop_event.is_set():
                self.error = str(exc)

    def drain(self):
        while True:
            try:
                self.frames.get_nowait()
            except queue.Empty:
                return

    def stop(self):
        self.stop_event.set()
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if self.thread is not None:
            self.thread.join(timeout=5)


class BootloaderDumper:
    def __init__(self, writer, observer):
        self.writer = writer
        self.observer = observer
        self.last_tx = 0.0

    def _pace(self, min_gap):
        gap = min_gap - (time.monotonic() - self.last_tx)
        if gap > 0:
            time.sleep(gap)

    def query_inf(self, timeout=5.0):
        token = secrets.token_bytes(8)
        mid = secrets.randbelow(32768) + 32768
        self.observer.drain()
        self._pace(0.05)
        self.last_tx = time.monotonic()
        self.writer.write(make_request('Inf', mid, token))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            rem = max(0.01, deadline - time.monotonic())
            try:
                _ts, mtype, rid, payload = self.observer.frames.get(timeout=min(0.2, rem))
            except queue.Empty:
                continue
            if rid != 0x9902 or mtype not in (0x5B, 0x5D):
                continue
            if token not in payload:
                continue
            pos = payload.find(b'\xff')
            if pos < 0:
                continue
            body = json.loads(payload[pos + 1 :].decode('utf-8'))
            if body.get('OR') == 'Inf' and isinstance(body.get('KVP'), dict):
                return body['KVP']
        raise TimeoutError('Timed out waiting for Inf response (keep Swarm II running)')

    def read_0201_batch(self, addresses, flags, timeout=3.0, retries=3, pace=0.025):
        report = encode_0201_batch(addresses, flags)
        last_err = None
        for attempt in range(retries):
            self.observer.drain()
            self._pace(pace)
            self.last_tx = time.monotonic()
            self.writer.write(report)
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                rem = max(0.01, deadline - time.monotonic())
                try:
                    _ts, mtype, rid, payload = self.observer.frames.get(timeout=min(0.15, rem))
                except queue.Empty:
                    continue
                if rid != 0x0201 or mtype != 0x5B:
                    continue
                decoded = decode_0201_batch(payload, addresses)
                if decoded is None:
                    continue
                if decoded.get('error'):
                    raise RuntimeError(f'RACE 0x0201 rejected (status={decoded["status"]}) for {[hex(a) for a in addresses]}')
                return decoded['values']
            last_err = TimeoutError(f'RACE 0x0201 timeout for {[hex(a) for a in addresses]} (attempt {attempt + 1}/{retries})')
            time.sleep(0.15)
        raise last_err

    def read_0403_page(self, addr, flags, timeout=3.0, retries=3, pace=0.025):
        report = encode_0403_page(addr, flags)
        last_err = None
        for attempt in range(retries):
            self.observer.drain()
            self._pace(pace)
            self.last_tx = time.monotonic()
            self.writer.write(report)
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                rem = max(0.01, deadline - time.monotonic())
                try:
                    _ts, mtype, rid, payload = self.observer.frames.get(timeout=min(0.15, rem))
                except queue.Empty:
                    continue
                if rid != 0x0403 or mtype != 0x5B:
                    continue
                decoded = decode_0403_page(payload, addr)
                if decoded is None:
                    continue
                if decoded.get('error'):
                    raise RuntimeError(f'RACE 0x0403 rejected (status={decoded["status"]}) for {hex(addr)}')
                return decoded['data']
            last_err = TimeoutError(f'RACE 0x0403 timeout for {hex(addr)} (attempt {attempt + 1}/{retries})')
            time.sleep(0.35 if flags == 0x80 else 0.2)
        raise last_err

    def verify_target(self, target, image_bytes, flash_base, identity_map, flags):
        checks = []
        for name, addr in identity_map.items():
            vals = self.read_0201_batch([addr], flags, timeout=3.5, retries=3, pace=0.05)
            got = vals[addr]
            expected = struct.unpack_from('<I', image_bytes, addr - flash_base)[0]
            if got != expected:
                raise RuntimeError(f'{target} code identity mismatch at {name} ({hex(addr)}): got {hex(got)}, expected {hex(expected)}')
            checks.append({'field': name, 'address': hex(addr), 'value': hex(got), 'matches_packaged_code': True})
        return checks

    def dump_boot_flash(self, target, image_bytes, flash_base, flags, out_dir=None):
        t0 = time.monotonic()
        is_wireless = (flags == 0x80)
        pace = 0.08 if is_wireless else 0.02
        retries = 8 if is_wireless else 3
        timeout = 4.0 if is_wireless else 3.0
        # Self-test 256-byte RACE 0x0403 against first 256 bytes of verified packaged CM4 section.
        expected_page = image_bytes[:PAGE_SIZE]
        use_0403 = False
        self_test_note = ''
        try:
            got_page = self.read_0403_page(flash_base, flags, timeout=timeout, retries=retries, pace=pace)
            if got_page == expected_page:
                use_0403 = True
                self_test_note = f'RACE 0x0403 matched 256/256 packaged bytes at {hex(flash_base)}'
                print(f'[{target}] {self_test_note} — dumping 76 KiB via 0x0403 (304 pages, pace={pace}s, retries={retries})...', flush=True)
            else:
                self_test_note = f'RACE 0x0403 byte mismatch at {hex(flash_base)}; falling back to 0x0201'
                print(f'[{target}] {self_test_note}', flush=True)
        except Exception as exc:
            self_test_note = f'RACE 0x0403 unavailable ({exc}); falling back to 5-word batched 0x0201'
            print(f'[{target}] {self_test_note}', flush=True)

        buf = bytearray(BOOT_FLASH_SIZE)
        partial_path = (out_dir / f'{target}_partial.bin') if out_dir else None
        progress_path = (out_dir / f'{target}_progress.json') if out_dir else None
        start_page = 0
        if partial_path and progress_path and partial_path.exists() and progress_path.exists():
            prev = json.loads(progress_path.read_text(encoding='utf-8'))
            prev_bytes = partial_path.read_bytes()
            if len(prev_bytes) == BOOT_FLASH_SIZE and 0 < prev.get('completed_pages', 0) < BOOT_FLASH_SIZE // PAGE_SIZE:
                buf[:] = prev_bytes
                start_page = int(prev['completed_pages'])
                print(f'[{target}] Resuming from page {start_page}/{BOOT_FLASH_SIZE // PAGE_SIZE} ({start_page * PAGE_SIZE} bytes)', flush=True)

        if use_0403:
            total_pages = BOOT_FLASH_SIZE // PAGE_SIZE
            for idx in range(start_page, total_pages):
                addr = BOOT_FLASH_START + idx * PAGE_SIZE
                try:
                    page = self.read_0403_page(addr, flags, timeout=timeout, retries=retries, pace=pace)
                except Exception:
                    if partial_path and progress_path:
                        partial_path.write_bytes(bytes(buf))
                        progress_path.write_text(json.dumps({'completed_pages': idx, 'next_addr': hex(addr)}, indent=2), encoding='utf-8')
                    raise
                buf[idx * PAGE_SIZE : (idx + 1) * PAGE_SIZE] = page
                if partial_path and progress_path and ((idx + 1) % 16 == 0 or idx + 1 == total_pages):
                    partial_path.write_bytes(bytes(buf))
                    progress_path.write_text(json.dumps({'completed_pages': idx + 1, 'next_addr': hex(addr + PAGE_SIZE)}, indent=2), encoding='utf-8')
                if (idx + 1) % 32 == 0 or idx + 1 == total_pages:
                    elapsed = time.monotonic() - t0
                    print(f'[{target}] {idx + 1}/{total_pages} pages ({(idx + 1) * PAGE_SIZE} / {BOOT_FLASH_SIZE} bytes, {elapsed:.1f}s)', flush=True)
            method = 'race_0403_page_read'
        else:
            addrs = list(range(BOOT_FLASH_START, BOOT_FLASH_END, 4))
            total_batches = (len(addrs) + BATCH_WORDS - 1) // BATCH_WORDS
            for b_idx in range(total_batches):
                batch = addrs[b_idx * BATCH_WORDS : (b_idx + 1) * BATCH_WORDS]
                vals = self.read_0201_batch(batch, flags, timeout=timeout, retries=retries, pace=pace)
                for a in batch:
                    struct.pack_into('<I', buf, a - BOOT_FLASH_START, vals[a])
                if (b_idx + 1) % 250 == 0 or b_idx + 1 == total_batches:
                    done_bytes = min((b_idx + 1) * BATCH_WORDS * 4, BOOT_FLASH_SIZE)
                    elapsed = time.monotonic() - t0
                    print(f'[{target}] {done_bytes}/{BOOT_FLASH_SIZE} bytes via 0x0201 ({elapsed:.1f}s)', flush=True)
            method = 'race_0201_batched_5w'

        return {
            'blob': bytes(buf),
            'method': method,
            'self_test': self_test_note,
            'elapsed_seconds': round(time.monotonic() - t0, 2),
            'analysis': analyze_boot_region(bytes(buf)),
        }


def load_verified_images():
    tx_path = ROOT / 'analysis/sections/tx_cm4.bin'
    rx_path = ROOT / 'analysis/sections/rx_master_cm4.bin'
    tx_img = tx_path.read_bytes()
    rx_img = rx_path.read_bytes()
    if hashlib.sha256(tx_img).hexdigest() != FIRMWARE_SHA256:
        raise RuntimeError('Local tx_cm4.bin SHA-256 mismatch')
    if hashlib.sha256(rx_img).hexdigest() != RX_FIRMWARE_SHA256:
        raise RuntimeError('Local rx_master_cm4.bin SHA-256 mismatch')
    return tx_img, rx_img


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', action='store_true', help='Perform live read-only bootloader flash dump')
    parser.add_argument('--bus', type=int, help='USBPcap bus number (resolved via resolve-capture-address.py if omitted)')
    parser.add_argument('--address', type=int, help='USBPcap driver address')
    parser.add_argument('--tx-only', action='store_true', help='Dump TX bootloader only (skip rx_master)')
    parser.add_argument('--rx-only', action='store_true', help='Dump rx_master bootloader only (skip TX)')
    parser.add_argument('--resume-dir', type=Path, help='Resume an interrupted dump directory')
    args = parser.parse_args()

    tx_img, rx_img = load_verified_images()
    if not args.run:
        preview = {
            'mode': 'offline_preview',
            'no_device_opened': True,
            'tx_cm4_sha256_verified': True,
            'rx_master_cm4_sha256_verified': True,
            'flash_range': [hex(BOOT_FLASH_START), hex(BOOT_FLASH_END)],
            'flash_size_bytes': BOOT_FLASH_SIZE,
            'allowed_commands': ['CoAP GET Inf', 'RACE 0x0201 (ReadRegister)', 'RACE 0x0403 (StoragePageRead, type=0)'],
            'writes_or_mmio': False,
            'note': 'Pass --run (via Inspect bootloader.cmd as Administrator) to dump 0x08000000..0x08012FFF.',
        }
        print(json.dumps(preview, indent=2))
        return 0

    if args.bus is None or args.address is None:
        route_path = ROOT / 'analysis/current-capture-route.json'
        if not route_path.exists():
            raise RuntimeError('Missing --bus/--address and no current-capture-route.json; run via Inspect-Bootloader.ps1')
        route = json.loads(route_path.read_text(encoding='utf-8'))
        age = time.time() - datetime.fromisoformat(route['checked_utc']).timestamp()
        if not (route.get('success') and 0 <= age < 300):
            raise RuntimeError('Stale or failed capture route; run via Inspect-Bootloader.ps1')
        bus, address = int(route['bus']), int(route['driver_address'])
    else:
        bus, address = args.bus, args.address

    if args.resume_dir:
        out_dir = args.resume_dir.resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
    else:
        stamp = datetime.now().strftime('%Y%m%d_%H%M%S_%f')
        out_dir = ROOT / 'evidence' / f'{stamp}_bootloader_dump'
        out_dir.mkdir(parents=True, exist_ok=False)

    summary = {
        'started_utc': now(),
        'bus': bus,
        'driver_address': address,
        'flash_range': [hex(BOOT_FLASH_START), hex(BOOT_FLASH_END)],
        'flash_size_bytes': BOOT_FLASH_SIZE,
        'settings_changed': False,
        'read_only': True,
        'output_dir': str(out_dir),
    }

    writer = HidWriter()
    observer = LiveRaceObserver(bus, address)
    try:
        observer.start()
        dumper = BootloaderDumper(writer, observer)
        info = dumper.query_inf()
        if info.get('140', '').lower() != '10f5' or info.get('150', '').lower() != '2262' or info.get('170') != '6.163.1646.0':
            raise RuntimeError(f'Unexpected device/firmware identity: {info}')
        summary['identity_inf'] = info
        print(f"Verified Inf: TX 10F5:2262 fw={info.get('170')} | RX 10F5:{info.get('110')} fw={info.get('130')}", flush=True)

        if not args.rx_only:
            tx_checks = dumper.verify_target('tx', tx_img, FLASH_BASE, IDENTITY, 0x00)
            tx_res = dumper.dump_boot_flash('tx', tx_img, FLASH_BASE, 0x00, out_dir=out_dir)
            tx_file = out_dir / 'tx_boot_08000000_08013000.bin'
            tx_file.write_bytes(tx_res['blob'])
            summary['tx'] = {
                'success': True,
                'file': str(tx_file),
                'identity_checks': tx_checks,
                'method': tx_res['method'],
                'self_test': tx_res['self_test'],
                'elapsed_seconds': tx_res['elapsed_seconds'],
                'analysis': tx_res['analysis'],
            }
            print(f"[tx] Saved {tx_file} (sha256={tx_res['analysis']['sha256']})", flush=True)

        if not args.tx_only:
            try:
                rx_checks = dumper.verify_target('rx_master', rx_img, RX_FLASH_BASE, RX_IDENTITY, 0x80)
                rx_res = dumper.dump_boot_flash('rx_master', rx_img, RX_FLASH_BASE, 0x80, out_dir=out_dir)
                rx_file = out_dir / 'rx_master_boot_08000000_08013000.bin'
                rx_file.write_bytes(rx_res['blob'])
                summary['rx_master'] = {
                    'success': True,
                    'file': str(rx_file),
                    'identity_checks': rx_checks,
                    'method': rx_res['method'],
                    'self_test': rx_res['self_test'],
                    'elapsed_seconds': rx_res['elapsed_seconds'],
                    'analysis': rx_res['analysis'],
                }
                print(f"[rx_master] Saved {rx_file} (sha256={rx_res['analysis']['sha256']})", flush=True)
            except Exception as rx_err:
                summary['rx_master'] = {
                    'success': False,
                    'error': str(rx_err),
                    'note': 'Headset may be powered off or out of range; TX dump (if run) is preserved.',
                }
                print(f'[rx_master] Skipped/failed: {rx_err}', flush=True)

        summary['success'] = bool(summary.get('tx', {}).get('success') or summary.get('rx_master', {}).get('success'))
    except Exception as exc:
        summary['success'] = False
        summary['error'] = str(exc)
        raise
    finally:
        summary['finished_utc'] = now()
        summary['usb_records_observed'] = observer.records_seen
        observer.stop()
        writer.close()
        (out_dir / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
        print(f'\nSummary written to: {out_dir / "summary.json"}', flush=True)
    return 0 if summary.get('success') else 1


if __name__ == '__main__':
    raise SystemExit(main())
