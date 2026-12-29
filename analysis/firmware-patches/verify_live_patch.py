"""Strictly read-only live verifier: checks whether TX and/or RX-master flash is STOCK or PATCHED.

Uses ONLY CoAP GET Inf + RACE 0x0201 (ReadRegister, 4-byte aligned reads) over passive USBPcap
observation while Swarm II is running. Never writes registers, NVKeys, EQ, or flash.

Defaults to offline preview (zero device I/O). Pass --run as Administrator (with Swarm II open)
to inspect live hardware after a flash or stock rollback.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import importlib.util as _ilu
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from stealth_diagnostic_protocol import (
    FIRMWARE_SHA256,
    FLASH_BASE,
    IDENTITY,
    RX_FIRMWARE_SHA256,
    RX_FLASH_BASE,
    RX_IDENTITY,
)
from stealth_recovery import HidWriter, now

# Exact 4-byte aligned flash words verified from stock vs patched CM4 binaries (6.163.1646.0)
TX_PATCH_WORDS = {
    'mode_d_sync_lo': (0x081108CC, 0xF7FF4630, 0xF0E54630),
    'mode_d_sync_hi': (0x081108D0, 0xF89DFE0B, 0xF89DF837),
    'mode_d_cnf':     (0x081126D0, 0xFF0AF7FD, 0xF946F0E3),
    'mode_c':         (0x0811A2FC, 0xD1922B00, 0xE7922B00),
    'hook_lo':        (0x0811A808, 0xF7FF2104, 0xF0DB2104),
    'hook_hi':        (0x0811A80C, 0xF995F967, 0xF995F879),
    'cave_0':         (0x081F5900, 0xFFFFFFFF, 0xF995B590),
    'cave_1':         (0x081F5904, 0xFFFFFFFF, 0x1C5B3008),
    'mode_d_cave_s':  (0x081F5940, 0xFFFFFFFF, 0x4906B50F),
    'mode_d_cave_c':  (0x081F5960, 0xFFFFFFFF, 0xB083B5F0),
}

RX_PATCH_WORDS = {
    'hook_0': (0x08165F3C, 0x70032307, 0xFC60F145),
    'cave_0': (0x082AB800, 0xFFFFFFFF, 0x782CB517),
    'cave_1': (0x082AB804, 0xFFFFFFFF, 0x702B2307),
}

TX_ALLOWLIST = set(IDENTITY.values()) | {addr for addr, _, _ in TX_PATCH_WORDS.values()}
RX_ALLOWLIST = set(RX_IDENTITY.values()) | {addr for addr, _, _ in RX_PATCH_WORDS.values()}


def encode_allowlisted_0201(addr: int, flags: int) -> bytes:
    """Encode a single strictly-allowlisted 4-byte RACE 0x0201 read HID report."""
    if flags == 0x00:
        allowed = TX_ALLOWLIST
    elif flags == 0x80:
        allowed = RX_ALLOWLIST
    else:
        raise ValueError(f'Disallowed HID relay flags: {flags:#x}')
    if addr % 4 != 0 or addr not in allowed:
        raise ValueError(f'Address {addr:#x} not in strict patch-verifier allowlist for flags={flags:#x}')
    body = struct.pack('<BIB', 1, addr, 4)
    race = bytes([0x05, 0x5A]) + struct.pack('<HH', 2 + len(body), 0x0201) + body
    return bytes([6, len(race), flags]) + race + bytes(59 - len(race))


def classify_flash_words(word_spec: dict, observed: dict) -> dict:
    """Classify observed 32-bit flash words as 'STOCK', 'PATCHED', or 'UNEXPECTED'."""
    all_stock = True
    all_patched = True
    details = {}
    for name, (addr, stock_val, patched_val) in word_spec.items():
        val = observed[name]
        is_stock = (val == stock_val)
        is_patched = (val == patched_val)
        all_stock = all_stock and is_stock
        all_patched = all_patched and is_patched
        details[name] = {
            'address': hex(addr),
            'observed': hex(val),
            'expected_stock': hex(stock_val),
            'expected_patched': hex(patched_val),
            'matches': 'STOCK' if is_stock else ('PATCHED' if is_patched else 'UNEXPECTED'),
        }
    status = 'STOCK' if all_stock else ('PATCHED' if all_patched else 'UNEXPECTED')
    return {'status': status, 'words': details}


def _load_bootloader_reader():
    spec = _ilu.spec_from_file_location('read_bootloader_flash', ROOT / 'Read-Bootloader-Flash.py')
    mod = _ilu.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _read_u32(bl_mod, dumper, addr: int, flags: int, timeout: float = 4.0, retries: int = 3) -> int:
    import queue
    import time

    report = encode_allowlisted_0201(addr, flags)
    last_err = None
    for attempt in range(retries):
        dumper.observer.drain()
        dumper._pace(0.06)
        dumper.last_tx = time.monotonic()
        dumper.writer.write(report)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                _ts, mtype, rid, payload = dumper.observer.frames.get(
                    timeout=min(0.15, max(0.01, deadline - time.monotonic()))
                )
            except queue.Empty:
                continue
            if rid != 0x0201 or mtype != 0x5B:
                continue
            decoded = bl_mod.decode_0201_batch(payload, [addr])
            if decoded is None:
                continue
            if decoded.get('error'):
                raise RuntimeError(f'RACE 0x0201 rejected (status={decoded.get("status")}) at {addr:#x}')
            return decoded['values'][addr]
        last_err = TimeoutError(f'RACE 0x0201 timeout at {addr:#x} (attempt {attempt + 1}/{retries})')
        time.sleep(0.15)
    raise last_err


def verify_target_live(bl_mod, dumper, target: str) -> dict:
    if target == 'tx':
        flags = 0x00
        img_path = ROOT / 'analysis/sections/tx_cm4.bin'
        base = FLASH_BASE
        id_map = IDENTITY
        word_spec = TX_PATCH_WORDS
        expected_sha = FIRMWARE_SHA256
    else:
        flags = 0x80
        img_path = ROOT / 'analysis/sections/rx_master_cm4.bin'
        base = RX_FLASH_BASE
        id_map = RX_IDENTITY
        word_spec = RX_PATCH_WORDS
        expected_sha = RX_FIRMWARE_SHA256

    import hashlib
    img = img_path.read_bytes()
    assert hashlib.sha256(img).hexdigest() == expected_sha

    # 1. Verify the 3 immutable identity words (untouched by our patches)
    id_checks = {}
    for name, addr in id_map.items():
        expected = struct.unpack_from('<I', img, addr - base)[0]
        got = _read_u32(bl_mod, dumper, addr, flags)
        id_checks[name] = {
            'address': hex(addr),
            'observed': hex(got),
            'expected': hex(expected),
            'match': got == expected,
        }
        if got != expected:
            raise RuntimeError(f'[{target}] Immutable identity mismatch at {hex(addr)}: got {hex(got)}, expected {hex(expected)}')

    # 2. Read hook & cave words
    observed = {}
    for name, (addr, _, _) in word_spec.items():
        observed[name] = _read_u32(bl_mod, dumper, addr, flags)

    classified = classify_flash_words(word_spec, observed)
    return {
        'target': target,
        'identity_verified': True,
        'identity_checks': id_checks,
        **classified,
    }


def main(argv=None):
    p = argparse.ArgumentParser(description='Strictly read-only STOCK vs PATCHED live flash verifier.')
    p.add_argument('--run', action='store_true', help='Perform live read-only check (requires Admin + Swarm II running).')
    p.add_argument('--target', choices=['tx', 'rx_master', 'both'], default='both')
    p.add_argument('--bus', type=int, default=None)
    p.add_argument('--address', type=int, default=None)
    args = p.parse_args(argv)

    if not args.run:
        preview = {
            'mode': 'offline_preview',
            'device_io_performed': False,
            'read_only': True,
            'commands_allowed': ['CoAP GET Inf', 'RACE 0x0201 (ReadRegister, 4-byte aligned)'],
            'tx_words': {k: {'addr': hex(a), 'stock': hex(s), 'patched': hex(pv)} for k, (a, s, pv) in TX_PATCH_WORDS.items()},
            'rx_words': {k: {'addr': hex(a), 'stock': hex(s), 'patched': hex(pv)} for k, (a, s, pv) in RX_PATCH_WORDS.items()},
            'note': 'Pass --run as Administrator with Swarm II running to verify live flash state.',
        }
        print(json.dumps(preview, indent=2))
        return 0

    route_path = ROOT / 'analysis/current-capture-route.json'
    if args.bus is None or args.address is None:
        if not route_path.is_file():
            raise RuntimeError('Run analysis/resolve-capture-address.py first or pass --bus and --address.')
        route = json.loads(route_path.read_text(encoding='utf-8'))
        bus = args.bus if args.bus is not None else int(route['bus'])
        address = args.address if args.address is not None else int(route['driver_address'])
    else:
        bus, address = args.bus, args.address

    bl_mod = _load_bootloader_reader()
    writer = HidWriter()
    observer = bl_mod.LiveRaceObserver(bus, address)
    targets = ['tx', 'rx_master'] if args.target == 'both' else [args.target]
    result = {
        'mode': 'live_read_only_patch_verify',
        'read_only': True,
        'started_utc': now(),
        'bus': bus,
        'driver_address': address,
        'targets': {},
    }
    try:
        observer.start()
        dumper = bl_mod.BootloaderDumper(writer, observer)
        info = dumper.query_inf()
        result['identity_inf'] = info
        for t in targets:
            try:
                result['targets'][t] = verify_target_live(bl_mod, dumper, t)
            except Exception as err:
                result['targets'][t] = {'target': t, 'status': 'ERROR', 'error': str(err)}
    finally:
        observer.stop()
        writer.close()

    result['finished_utc'] = now()
    stamp = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')
    out_path = ROOT / 'evidence' / f'{stamp}_patch_verify.json'
    out_path.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    result['saved_to'] = str(out_path)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
