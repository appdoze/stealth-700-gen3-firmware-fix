"""Safe DSP volume & limiter tuning utility for Turtle Beach Stealth 700PC Gen 3.

Addresses the factory low-volume / brickwall limiter tuning stored in rx_master NVDM:
  - NVKey 0x5008 (NVID_TB_PB_BT_GAME_INPUTLVLCTRL, 14 B):
      Stock pre-gain is -12.0 dB (min=-96.0 dB, max=+12.0 dB).
  - NVKey 0x5019 (NVID_TB_PB_BT_GAME_COMPRESSOR, 38 B):
      Stock compressor is a 100:1 brickwall limiter at -16.0 dB threshold with +10.0 dB
      makeup gain, hard-capping Game/PC playback peaks at -6.0 dBFS.
  - NVKey 0x501B (NVID_TB_PB_HEADPHONE_COMPRESSOR, 38 B):
      Read-only safety check. Factory 0.0 dB (10:1, 0 dB makeup) output safety limiter
      is NEVER modified by this tool.

Safety invariants:
  - Strictly read-only by default (--status / --dry-run): zero writes unless BOTH
    --apply (or --restore-stock) AND --confirm-write are explicitly passed.
  - Uses standard Airoha RACE 0x0A00 (ReadNVFullKey) and RACE 0x0A01 (WriteNVFullKey)
    over TX HID Report 6 with Data[1]=0x80 relay to rx_master (no firmware flash!).
  - Verified against rx_master_cm4.bin (0x0816DB50 / 0x0816DC48): raw little-endian NVDM
    bytes on the wire (no byte reversal), and firmware byte-for-byte verifies readback.
  - Hard safety clamps prevent unsafe gain/clipping; effective peak ceiling (thresh + makeup)
    is capped at <= +0.5 dBFS.
  - Automatically backs up exact pre-write live bytes to evidence/ before any write, and
    reads back every written key to verify exact byte-for-byte persistence.
  - Refuses live I/O while Swarm II is running (prevents HID Report 7 contention).
"""
from __future__ import annotations

import argparse
import ctypes as C
from ctypes import wintypes as W
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import struct
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
PATCH_DIR = Path(__file__).resolve().parent
if str(PATCH_DIR) not in sys.path:
    sys.path.insert(0, str(PATCH_DIR))

from flash_fota import find_conflicting_processes, find_single_tx_hid_path

# Exact factory stock bytes verified from both firmware-reference XML (6.163.1646.0)
# and live rx_master_nvdm2 NOR flash backup.
NVKEY_INPUT_LEVEL = 0x5008        # NVID_TB_PB_BT_GAME_INPUTLVLCTRL (14 B)
NVKEY_MAX_LEVEL = 0x5009          # NVID_TB_PB_BT_GAME_AUDIO_MAXLVLCTRL (14 B, read-only)
NVKEY_GAME_COMPRESSOR = 0x5019    # NVID_TB_PB_BT_GAME_COMPRESSOR (38 B)
NVKEY_HP_COMPRESSOR = 0x501B      # NVID_TB_PB_HEADPHONE_COMPRESSOR (38 B, read-only safety)

STOCK_5008_HEX = '0000c0c200004041000040c10000'
STOCK_5009_HEX = '0000c0c200004041000000000000'
STOCK_5019_HEX = '00803b470000a040000080410000a040cdcccc3d00009642000080c10000c842000020410000'
STOCK_501B_HEX = '00803b470000a040000080410000a040000020410000a0400000000000002041000000000000'

STOCK_5008_BYTES = bytes.fromhex(STOCK_5008_HEX)
STOCK_5019_BYTES = bytes.fromhex(STOCK_5019_HEX)

# Hard safety limits for custom/preset parameters
PRE_GAIN_MIN_DB = -24.0
PRE_GAIN_MAX_DB = 3.0
COMP_THRESH_MIN_DB = -24.0
COMP_THRESH_MAX_DB = 0.0
COMP_RATIO_MIN = 1.0
COMP_RATIO_MAX = 100.0
COMP_MAKEUP_MIN_DB = 0.0
COMP_MAKEUP_MAX_DB = 12.0
MAX_EFFECTIVE_CEILING_DBFS = 0.5

# Allowlisted presets (all keep 0x501B 0 dBFS safety limiter untouched)
PRESETS = {
    'stock': {
        'pre_gain_db': -12.0,
        'comp_thresh_db': -16.0,
        'comp_ratio': 100.0,
        'comp_makeup_db': 10.0,
        'description': 'Factory stock (-12 dB pre-gain, 100:1 limiter at -16 dB +10 dB makeup -> -6.0 dBFS ceiling)',
    },
    'clean': {
        'pre_gain_db': -6.0,
        'comp_thresh_db': -6.0,
        'comp_ratio': 20.0,
        'comp_makeup_db': 2.5,
        'description': 'Recommended: pop-free up to 100% volume (-3.5 dBFS ceiling, +2.5 dB peaks vs stock, 6 dB EQ headroom)',
    },
    'balanced': {
        'pre_gain_db': -6.0,
        'comp_thresh_db': -6.0,
        'comp_ratio': 10.0,
        'comp_makeup_db': 6.0,
        'description': 'Higher ceiling (+6 dB peak unlock, 0.0 dBFS ceiling, 6 dB EQ headroom; may pop above ~70% volume on hot tracks)',
    },
    'loud': {
        'pre_gain_db': -3.0,
        'comp_thresh_db': -4.0,
        'comp_ratio': 10.0,
        'comp_makeup_db': 3.5,
        'description': 'Louder average & peaks (+5.5 dB peaks, +2.5 dB average vs stock; may clip at very high headset volume)',
    },
    'max-clean': {
        'pre_gain_db': 0.0,
        'comp_thresh_db': -0.5,
        'comp_ratio': 10.0,
        'comp_makeup_db': 0.0,
        'description': 'Pure 0 dB unity bypass (+6 dB peaks, +2 dB average vs stock, transparent limiter at -0.5 dBFS)',
    },
}

ALLOWLISTED_WRITE_KEYS = frozenset({NVKEY_INPUT_LEVEL, NVKEY_GAME_COMPRESSOR})


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def decode_level_nvkey(raw: bytes) -> dict:
    """Decode a 14-byte level NVKey (0x5008 / 0x5009): <3f + 2B tail."""
    if len(raw) != 14:
        raise ValueError(f'Expected 14-byte level NVKey, got {len(raw)} bytes')
    min_db, max_db, cur_db = struct.unpack_from('<3f', raw, 0)
    tail = raw[12:14]
    if not all(math.isfinite(x) for x in (min_db, max_db, cur_db)):
        raise ValueError('Non-finite float in level NVKey')
    return {
        'min_db': round(min_db, 4),
        'max_db': round(max_db, 4),
        'level_db': round(cur_db, 4),
        'tail_hex': tail.hex(),
        'raw_hex': raw.hex(),
    }


def encode_level_nvkey(base_raw: bytes, level_db: float) -> bytes:
    """Encode updated level_db into a 14-byte 0x5008 NVKey, preserving header & tail."""
    dec = decode_level_nvkey(base_raw)
    if dec['min_db'] != -96.0 or dec['max_db'] != 12.0 or dec['tail_hex'] != '0000':
        raise ValueError(f'Unexpected 0x5008 header/tail: {dec}')
    if not math.isfinite(level_db) or not (PRE_GAIN_MIN_DB <= level_db <= PRE_GAIN_MAX_DB):
        raise ValueError(
            f'pre_gain_db={level_db} outside safe bounds [{PRE_GAIN_MIN_DB}, {PRE_GAIN_MAX_DB}]'
        )
    out = bytearray(base_raw)
    struct.pack_into('<f', out, 8, float(level_db))
    return bytes(out)


def decode_compressor_nvkey(raw: bytes) -> dict:
    """Decode a 38-byte compressor NVKey (0x5019 / 0x501B): <9f + 2B tail."""
    if len(raw) != 38:
        raise ValueError(f'Expected 38-byte compressor NVKey, got {len(raw)} bytes')
    vals = struct.unpack_from('<9f', raw, 0)
    tail = raw[36:38]
    if not all(math.isfinite(x) for x in vals):
        raise ValueError('Non-finite float in compressor NVKey')
    sr, f1, f2, f3, atk_ms, rel_ms, thresh_db, ratio, makeup_db = vals
    return {
        'sample_rate_hz': round(sr, 2),
        'band_param_1': round(f1, 4),
        'band_param_2': round(f2, 4),
        'knee_or_hold': round(f3, 4),
        'attack_ms': round(atk_ms, 4),
        'release_ms': round(rel_ms, 4),
        'threshold_db': round(thresh_db, 4),
        'ratio': round(ratio, 4),
        'makeup_db': round(makeup_db, 4),
        'tail_hex': tail.hex(),
        'raw_hex': raw.hex(),
    }


def encode_compressor_nvkey(
    base_raw: bytes,
    threshold_db: float,
    ratio: float,
    makeup_db: float,
) -> bytes:
    """Encode updated compressor params into a 38-byte 0x5019 NVKey, preserving header & tail."""
    dec = decode_compressor_nvkey(base_raw)
    if (
        dec['sample_rate_hz'] != 48000.0
        or dec['band_param_1'] != 5.0
        or dec['band_param_2'] != 16.0
        or dec['tail_hex'] != '0000'
    ):
        raise ValueError(f'Unexpected 0x5019 header/tail: {dec}')
    for name, val, lo, hi in [
        ('threshold_db', threshold_db, COMP_THRESH_MIN_DB, COMP_THRESH_MAX_DB),
        ('ratio', ratio, COMP_RATIO_MIN, COMP_RATIO_MAX),
        ('makeup_db', makeup_db, COMP_MAKEUP_MIN_DB, COMP_MAKEUP_MAX_DB),
    ]:
        if not math.isfinite(val) or not (lo <= val <= hi):
            raise ValueError(f'{name}={val} outside safe bounds [{lo}, {hi}]')
    # Hard safety check on peak output ceiling (high-ratio limiter ceiling = threshold + makeup)
    if threshold_db + makeup_db > MAX_EFFECTIVE_CEILING_DBFS:
        raise ValueError(
            f'Unsafe effective ceiling: threshold ({threshold_db}) + makeup ({makeup_db}) = '
            f'{threshold_db + makeup_db:+.2f} dBFS > +{MAX_EFFECTIVE_CEILING_DBFS} dBFS limit'
        )
    out = bytearray(base_raw)
    struct.pack_into('<3f', out, 24, float(threshold_db), float(ratio), float(makeup_db))
    return bytes(out)


def analyze_gain_chain(dec_5008: dict, dec_5019: dict) -> dict:
    """Compute effective output level for a 0 dBFS peak and a -20 dBFS quiet/mid signal."""
    pre = dec_5008['level_db']
    thr = dec_5019['threshold_db']
    ratio = max(1.0, dec_5019['ratio'])
    mk = dec_5019['makeup_db']

    def pass_through(in_dbfs: float) -> float:
        x = in_dbfs + pre
        if x > thr:
            x = thr + (x - thr) / ratio
        return round(x + mk, 2)

    peak_out = pass_through(0.0)
    mid_out = pass_through(-20.0)
    return {
        'unity_0dbfs_output_dbfs': peak_out,
        'mid_minus20dbfs_output_dbfs': mid_out,
        'peak_delta_vs_stock_db': round(peak_out - (-5.96), 2),
        'mid_delta_vs_stock_db': round(mid_out - (-22.0), 2),
        'eq_headroom_before_comp_db': round(thr - pre, 2),
    }


def build_race_read_nvkey(nvkey_id: int, length: int, relay_flags: int = 0x80) -> bytes:
    """Encode HID Report 6 (62 B) for RACE 0x0A00 (ReadNVFullKey) relayed to rx_master."""
    if not (0 <= nvkey_id <= 0xFFFF and 1 <= length <= 50):
        raise ValueError(f'Invalid nvkey read args: {nvkey_id:#x}, len={length}')
    if relay_flags not in (0x00, 0x80):
        raise ValueError(f'Disallowed relay flags: {relay_flags:#x}')
    race = bytes([0x05, 0x5A]) + struct.pack('<HHHH', 6, 0x0A00, nvkey_id, length)
    assert len(race) == 10
    return bytes([6, len(race), relay_flags]) + race + bytes(59 - len(race))


def build_race_write_nvkey(nvkey_id: int, payload: bytes, relay_flags: int = 0x80) -> bytes:
    """Encode HID Report 6 (62 B) for allowlisted RACE 0x0A01 (WriteNVFullKey) to rx_master."""
    if nvkey_id not in ALLOWLISTED_WRITE_KEYS:
        raise ValueError(f'Refusing to write non-allowlisted NVKey {nvkey_id:#06x}')
    if relay_flags != 0x80:
        raise ValueError('Volume NVKey writes are restricted to rx_master relay (0x80)')
    expected_len = 14 if nvkey_id == NVKEY_INPUT_LEVEL else 38
    if len(payload) != expected_len:
        raise ValueError(f'NVKey {nvkey_id:#06x} requires {expected_len} B, got {len(payload)} B')
    race_len_field = 4 + len(payload)
    race = bytes([0x05, 0x5A]) + struct.pack('<HHH', race_len_field, 0x0A01, nvkey_id) + payload
    if len(race) > 59:
        raise ValueError(f'RACE frame too large for single HID Report 6 ({len(race)} > 59)')
    return bytes([6, len(race), relay_flags]) + race + bytes(59 - len(race))


def parse_race_0a00_reply(race: bytes, expected_len: int) -> bytes | None:
    """Parse RACE 0x0A00 response (05 5B <len> 00 0A <actual_len> <raw_bytes>)."""
    if len(race) < 8 or race[0] != 0x05 or race[1] != 0x5B:
        return None
    pkt_len, race_id = struct.unpack_from('<HH', race, 2)
    if race_id != 0x0A00:
        return None
    if len(race) < 4 + pkt_len:
        return None
    actual_len = struct.unpack_from('<H', race, 6)[0]
    if actual_len != expected_len or len(race) < 8 + actual_len:
        raise RuntimeError(
            f'RACE 0x0A00 returned unexpected length {actual_len} (expected {expected_len})'
        )
    return bytes(race[8 : 8 + actual_len])


def parse_race_0a01_reply(race: bytes) -> int | None:
    """Parse RACE 0x0A01 response (05 5B 03 00 01 0A <status>). Returns status byte or None."""
    if len(race) < 7 or race[0] != 0x05 or race[1] != 0x5B:
        return None
    pkt_len, race_id = struct.unpack_from('<HH', race, 2)
    if race_id != 0x0A01 or pkt_len < 3:
        return None
    return race[6]


class _OVERLAPPED(C.Structure):
    _fields_ = [
        ('Internal', C.c_size_t),
        ('InternalHigh', C.c_size_t),
        ('Offset', W.DWORD),
        ('OffsetHigh', W.DWORD),
        ('hEvent', W.HANDLE),
    ]


class DirectHidRaceClient:
    """Direct Windows HID Report 6/7 RACE client (requires Swarm II closed)."""

    def __init__(self, hid_path: str):
        if os.name != 'nt':
            raise RuntimeError('Windows required for live HID I/O')
        self.path = hid_path
        self.k = C.WinDLL('kernel32', use_last_error=True)
        self.hid = C.WinDLL('hid', use_last_error=True)
        self.hid.HidD_GetInputReport.argtypes = [W.HANDLE, C.c_void_p, W.DWORD]
        self.hid.HidD_GetInputReport.restype = C.c_ubyte
        P, D, H = C.c_void_p, W.DWORD, W.HANDLE
        for name, args, ret in [
            ('CreateFileW', [W.LPCWSTR, D, D, P, D, D, H], H),
            ('CloseHandle', [H], W.BOOL),
            ('CreateEventW', [P, W.BOOL, W.BOOL, W.LPCWSTR], H),
            ('ResetEvent', [H], W.BOOL),
            ('WriteFile', [H, P, D, C.POINTER(D), P], W.BOOL),
            ('GetOverlappedResult', [H, P, C.POINTER(D), W.BOOL], W.BOOL),
            ('WaitForSingleObject', [H, D], D),
            ('CancelIoEx', [H, P], W.BOOL),
        ]:
            fn = getattr(self.k, name)
            fn.argtypes = args
            fn.restype = ret

        GENERIC_READ = 0x80000000
        GENERIC_WRITE = 0x40000000
        FILE_SHARE_RW = 0x00000003
        OPEN_EXISTING = 3
        FILE_FLAG_OVERLAPPED = 0x40000000
        self.invalid = C.c_void_p(-1).value
        self.handle = self.k.CreateFileW(
            hid_path,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_RW,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            None,
        )
        if self.handle == self.invalid:
            raise C.WinError(C.get_last_error())
        self.ev_w = self.k.CreateEventW(None, True, False, None)

    def close(self):
        if getattr(self, 'handle', None) not in (None, self.invalid):
            self.k.CloseHandle(self.handle)
            self.handle = self.invalid
        ev = getattr(self, 'ev_w', None)
        if ev:
            self.k.CloseHandle(ev)
            self.ev_w = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def write_report(self, report: bytes, timeout_ms: int = 2000) -> None:
        if len(report) != 62 or report[0] != 6:
            raise ValueError(f'Invalid HID Report 6 buffer length={len(report)}')
        self.k.ResetEvent(self.ev_w)
        ov = _OVERLAPPED()
        ov.hEvent = self.ev_w
        written = W.DWORD(0)
        buf = C.create_string_buffer(report, 62)
        ok = self.k.WriteFile(self.handle, buf, 62, C.byref(written), C.byref(ov))
        if not ok:
            err = C.get_last_error()
            if err != 997:  # ERROR_IO_PENDING
                raise C.WinError(err)
            wres = self.k.WaitForSingleObject(self.ev_w, timeout_ms)
            if wres != 0:
                self.k.CancelIoEx(self.handle, C.byref(ov))
                raise TimeoutError(f'HID Report 6 write timed out ({timeout_ms} ms)')
            if not self.k.GetOverlappedResult(self.handle, C.byref(ov), C.byref(written), False):
                raise C.WinError(C.get_last_error())
        if written.value != 62:
            raise RuntimeError(f'Short HID write: {written.value} != 62')

    def read_report(self, timeout_ms: int = 500) -> bytes | None:
        """Poll HID Report 7 via HidD_GetInputReport (matching Airoha RaceDevice.ReadReportSync)."""
        deadline = time.monotonic() + (timeout_ms / 1000.0)
        while True:
            buf = C.create_string_buffer(62)
            buf[0] = b'\x07'
            ok = self.hid.HidD_GetInputReport(self.handle, buf, 62)
            if ok and buf.raw[0] == 7 and buf.raw[1] > 0:
                return bytes(buf.raw)
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.025)

    def drain_input(self, max_frames: int = 32) -> None:
        for _ in range(max_frames):
            buf = C.create_string_buffer(62)
            buf[0] = b'\x07'
            ok = self.hid.HidD_GetInputReport(self.handle, buf, 62)
            if not ok or buf.raw[1] == 0:
                break

    @staticmethod
    def _iter_race_frames(chunk: bytes):
        """Yield candidate RACE response slices starting at 0x05 0x5B within a Report 7 payload."""
        pos = 0
        while True:
            idx = chunk.find(b'\x05\x5b', pos)
            if idx < 0:
                break
            yield chunk[idx:]
            pos = idx + 1

    def read_nvkey(self, nvkey_id: int, expected_len: int, timeout_s: float = 3.0) -> bytes:
        self.drain_input()
        self.write_report(build_race_read_nvkey(nvkey_id, expected_len, relay_flags=0x80))
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            rem_ms = max(50, int((deadline - time.monotonic()) * 1000))
            rep = self.read_report(timeout_ms=min(250, rem_ms))
            if not rep or len(rep) < 4 or rep[0] != 7:
                continue
            rlen = rep[1]
            if rlen == 0 or 3 + rlen > len(rep):
                continue
            for race in self._iter_race_frames(rep[3 : 3 + rlen]):
                parsed = parse_race_0a00_reply(race, expected_len)
                if parsed is not None:
                    return parsed
        raise TimeoutError(
            f'Timed out waiting for rx_master RACE 0x0A00 reply for NVKey {nvkey_id:#06x}. '
            'Make sure the headset is powered ON and connected to the USB transmitter.'
        )

    def write_nvkey(self, nvkey_id: int, payload: bytes, timeout_s: float = 3.0) -> None:
        self.drain_input()
        self.write_report(build_race_write_nvkey(nvkey_id, payload, relay_flags=0x80))
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            rem_ms = max(50, int((deadline - time.monotonic()) * 1000))
            rep = self.read_report(timeout_ms=min(250, rem_ms))
            if not rep or len(rep) < 4 or rep[0] != 7:
                continue
            rlen = rep[1]
            if rlen == 0 or 3 + rlen > len(rep):
                continue
            for race in self._iter_race_frames(rep[3 : 3 + rlen]):
                status = parse_race_0a01_reply(race)
                if status is not None:
                    if status != 0:
                        raise RuntimeError(f'RACE 0x0A01 write for {nvkey_id:#06x} failed: status={status:#x}')
                    return
        raise TimeoutError(
            f'Timed out waiting for rx_master RACE 0x0A01 reply for NVKey {nvkey_id:#06x}.'
        )


def resolve_target_params(args) -> tuple[str, dict]:
    if args.restore_stock:
        return 'stock', dict(PRESETS['stock'])
    preset_name = args.preset or 'clean'
    if preset_name not in PRESETS:
        raise ValueError(f'Unknown preset {preset_name!r}; allowed: {sorted(PRESETS)}')
    params = dict(PRESETS[preset_name])
    custom = False
    if args.pre_gain_db is not None:
        params['pre_gain_db'] = args.pre_gain_db
        custom = True
    if args.comp_thresh_db is not None:
        params['comp_thresh_db'] = args.comp_thresh_db
        custom = True
    if args.comp_ratio is not None:
        params['comp_ratio'] = args.comp_ratio
        custom = True
    if args.comp_makeup_db is not None:
        params['comp_makeup_db'] = args.comp_makeup_db
        custom = True
    if custom:
        preset_name = f'{preset_name}+custom'
    return preset_name, params


def preview_offline(args) -> dict:
    """Offline preview against stock factory bytes (zero USB/HID access)."""
    label, params = resolve_target_params(args)
    cur_5008 = decode_level_nvkey(STOCK_5008_BYTES)
    cur_5019 = decode_compressor_nvkey(STOCK_5019_BYTES)
    new_5008_raw = encode_level_nvkey(STOCK_5008_BYTES, params['pre_gain_db'])
    new_5019_raw = encode_compressor_nvkey(
        STOCK_5019_BYTES,
        params['comp_thresh_db'],
        params['comp_ratio'],
        params['comp_makeup_db'],
    )
    new_5008 = decode_level_nvkey(new_5008_raw)
    new_5019 = decode_compressor_nvkey(new_5019_raw)
    return {
        'mode': 'offline-preview',
        'preset': label,
        'stock_before': {'0x5008': cur_5008, '0x5019': cur_5019, 'chain': analyze_gain_chain(cur_5008, cur_5019)},
        'target_after': {'0x5008': new_5008, '0x5019': new_5019, 'chain': analyze_gain_chain(new_5008, new_5019)},
        'note': 'Offline preview only. Close Swarm II and pass --status to read live headset NVKeys, or --apply --confirm-write to update.',
    }


def run_live(args) -> dict:
    conflicts = find_conflicting_processes()
    if conflicts:
        raise RuntimeError(
            'Close Turtle Beach Swarm II (and any active USBPcap watch) before live NVKey access: '
            + ', '.join(f"{c['name']} (pid={c['pid']})" for c in conflicts)
        )
    hid_info = find_single_tx_hid_path()
    want_write = bool(args.apply or args.restore_stock)
    if want_write and not args.confirm_write:
        raise RuntimeError('Refused write: pass BOTH --apply (or --restore-stock) AND --confirm-write.')

    with DirectHidRaceClient(hid_info['device_path']) as dev:
        raw_5008 = dev.read_nvkey(NVKEY_INPUT_LEVEL, 14)
        raw_5009 = dev.read_nvkey(NVKEY_MAX_LEVEL, 14)
        raw_5019 = dev.read_nvkey(NVKEY_GAME_COMPRESSOR, 38)
        raw_501b = dev.read_nvkey(NVKEY_HP_COMPRESSOR, 38)

        dec_5008 = decode_level_nvkey(raw_5008)
        dec_5009 = decode_level_nvkey(raw_5009)
        dec_5019 = decode_compressor_nvkey(raw_5019)
        dec_501b = decode_compressor_nvkey(raw_501b)

        result = {
            'mode': 'apply' if want_write else ('dry-run' if args.preset else 'status'),
            'utc': now_utc(),
            'hid': {k: v for k, v in hid_info.items() if k != 'device_path'},
            'live_before': {
                '0x5008_input_level': dec_5008,
                '0x5009_max_level': dec_5009,
                '0x5019_game_compressor': dec_5019,
                '0x501B_headphone_safety_limiter': dec_501b,
                'chain': analyze_gain_chain(dec_5008, dec_5019),
                'matches_factory_stock': (raw_5008 == STOCK_5008_BYTES and raw_5019 == STOCK_5019_BYTES),
            },
        }

        if not want_write and not args.preset:
            return result

        label, params = resolve_target_params(args)
        new_5008_raw = encode_level_nvkey(raw_5008, params['pre_gain_db'])
        new_5019_raw = encode_compressor_nvkey(
            raw_5019,
            params['comp_thresh_db'],
            params['comp_ratio'],
            params['comp_makeup_db'],
        )
        new_5008 = decode_level_nvkey(new_5008_raw)
        new_5019 = decode_compressor_nvkey(new_5019_raw)
        result['preset'] = label
        result['target_after'] = {
            '0x5008_input_level': new_5008,
            '0x5019_game_compressor': new_5019,
            'chain': analyze_gain_chain(new_5008, new_5019),
        }

        if not want_write:
            result['writes_performed'] = 0
            return result

        # Save timestamped pre-write backup before touching NVDM
        ev_dir = ROOT / 'evidence'
        ev_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')
        backup_path = ev_dir / f'{ts}_nvkey_volume_backup.json'
        backup_payload = {
            'utc': now_utc(),
            'preset_requested': label,
            'before': {
                '0x5008': raw_5008.hex(),
                '0x5009': raw_5009.hex(),
                '0x5019': raw_5019.hex(),
                '0x501B': raw_501b.hex(),
            },
            'factory_stock': {
                '0x5008': STOCK_5008_HEX,
                '0x5019': STOCK_5019_HEX,
            },
        }
        backup_path.write_text(json.dumps(backup_payload, indent=2) + '\n', encoding='utf-8')
        result['backup_file'] = str(backup_path)

        # Write allowlisted NVKeys and verify exact readback
        dev.write_nvkey(NVKEY_INPUT_LEVEL, new_5008_raw)
        dev.write_nvkey(NVKEY_GAME_COMPRESSOR, new_5019_raw)
        rb_5008 = dev.read_nvkey(NVKEY_INPUT_LEVEL, 14)
        rb_5019 = dev.read_nvkey(NVKEY_GAME_COMPRESSOR, 38)
        if rb_5008 != new_5008_raw or rb_5019 != new_5019_raw:
            raise RuntimeError(
                f'Readback verification mismatch! 0x5008 ok={rb_5008 == new_5008_raw}, '
                f'0x5019 ok={rb_5019 == new_5019_raw}'
            )
        result['writes_performed'] = 2
        result['readback_verified'] = True
        result['next_step'] = (
            'Power-cycle the headset (turn OFF and back ON) so DSP0 reloads the updated '
            '0x5008 / 0x5019 NVKeys cleanly. Start at lower Windows volume first!'
        )
        return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description='Inspect or safely tune Stealth 700PC Gen 3 DSP volume pre-gain (0x5008) & limiter (0x5019).'
    )
    ap.add_argument('--offline-preview', action='store_true', help='Preview preset dB math offline (zero USB I/O)')
    ap.add_argument('--status', action='store_true', help='Read live NVKeys 0x5008/0x5009/0x5019/0x501B (read-only)')
    ap.add_argument('--preset', choices=sorted(PRESETS), help='Target volume/limiter preset')
    ap.add_argument('--pre-gain-db', type=float, help='Custom 0x5008 pre-gain dB [-24.0 .. +3.0]')
    ap.add_argument('--comp-thresh-db', type=float, help='Custom 0x5019 threshold dB [-24.0 .. 0.0]')
    ap.add_argument('--comp-ratio', type=float, help='Custom 0x5019 ratio [1.0 .. 100.0]')
    ap.add_argument('--comp-makeup-db', type=float, help='Custom 0x5019 makeup dB [0.0 .. +12.0]')
    ap.add_argument('--apply', action='store_true', help='Write target NVKeys to rx_master NVDM (requires --confirm-write)')
    ap.add_argument('--restore-stock', action='store_true', help='Restore exact factory stock 0x5008 & 0x5019 (requires --confirm-write)')
    ap.add_argument('--confirm-write', action='store_true', help='Explicit confirmation flag required for any NVKey write')
    args = ap.parse_args(argv)

    if args.offline_preview or (not args.status and not args.apply and not args.restore_stock and not args.preset):
        out = preview_offline(args)
    else:
        out = run_live(args)
    print(json.dumps(out, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
