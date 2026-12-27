"""Offline verification test suite for:
  1. tune_volume_limiter.py (NVKey 0x5008 & 0x5019 encoding, safety clamps, RACE 0x0A00/0x0A01
     wire framing, and exact parity against live rx_master_nvdm2 backup / XML stock bytes)
  2. patch_swarm_battery_poll.py (STEALTH_700.dll 7-byte patch, exact x86-64 site check,
     temp-copy round-trip Stock -> Patched -> Stock SHA-256 identity, and safety refusals)

Strictly offline — zero USB/HID I/O and zero writes to installed Program Files binaries.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile

PATCH_DIR = Path(__file__).resolve().parent
ROOT = PATCH_DIR.parents[1]
if str(PATCH_DIR) not in sys.path:
    sys.path.insert(0, str(PATCH_DIR))

import tune_volume_limiter as tvl
import patch_swarm_battery_poll as psb


def test_volume_limiter_offline() -> dict:
    checks = {}

    # 1. Exact stock decoding & gain chain math
    d5008 = tvl.decode_level_nvkey(tvl.STOCK_5008_BYTES)
    d5019 = tvl.decode_compressor_nvkey(tvl.STOCK_5019_BYTES)
    assert d5008['min_db'] == -96.0 and d5008['max_db'] == 12.0 and d5008['level_db'] == -12.0
    assert d5019['sample_rate_hz'] == 48000.0 and d5019['threshold_db'] == -16.0
    assert d5019['ratio'] == 100.0 and d5019['makeup_db'] == 10.0
    stock_chain = tvl.analyze_gain_chain(d5008, d5019)
    assert stock_chain['unity_0dbfs_output_dbfs'] == -5.96
    assert stock_chain['peak_delta_vs_stock_db'] == 0.0
    checks['stock_decode'] = {'ok': True, 'chain': stock_chain}

    # 2. All presets encode cleanly and stay within hard safety limits
    preset_results = {}
    for name, cfg in tvl.PRESETS.items():
        b5008 = tvl.encode_level_nvkey(tvl.STOCK_5008_BYTES, cfg['pre_gain_db'])
        b5019 = tvl.encode_compressor_nvkey(
            tvl.STOCK_5019_BYTES, cfg['comp_thresh_db'], cfg['comp_ratio'], cfg['comp_makeup_db']
        )
        assert len(b5008) == 14 and len(b5019) == 38
        if name == 'stock':
            assert b5008 == tvl.STOCK_5008_BYTES and b5019 == tvl.STOCK_5019_BYTES
        chain = tvl.analyze_gain_chain(tvl.decode_level_nvkey(b5008), tvl.decode_compressor_nvkey(b5019))
        assert chain['unity_0dbfs_output_dbfs'] <= tvl.MAX_EFFECTIVE_CEILING_DBFS
        preset_results[name] = chain
    checks['presets'] = preset_results

    # 3. Safety clamps & non-allowlisted NVKey write refusal
    refused = []
    for label, fn in [
        ('pre_gain_too_high', lambda: tvl.encode_level_nvkey(tvl.STOCK_5008_BYTES, 12.0)),
        ('pre_gain_nan', lambda: tvl.encode_level_nvkey(tvl.STOCK_5008_BYTES, float('nan'))),
        ('unsafe_ceiling', lambda: tvl.encode_compressor_nvkey(tvl.STOCK_5019_BYTES, -2.0, 10.0, 8.0)),
        ('bad_ratio', lambda: tvl.encode_compressor_nvkey(tvl.STOCK_5019_BYTES, -6.0, 0.5, 0.0)),
        ('write_501b_refused', lambda: tvl.build_race_write_nvkey(0x501B, tvl.STOCK_5019_BYTES)),
        ('write_tx_refused', lambda: tvl.build_race_write_nvkey(0x5008, tvl.STOCK_5008_BYTES, relay_flags=0x00)),
    ]:
        try:
            fn()
            raise AssertionError(f'{label} should have failed')
        except ValueError:
            refused.append(label)
    checks['safety_refusals'] = {'ok': True, 'verified': refused}

    # 4. Exact RACE 0x0A00 / 0x0A01 wire packet & parser round-trip (raw LE, NO reversal!)
    rd_5008 = tvl.build_race_read_nvkey(0x5008, 14)
    assert len(rd_5008) == 62 and rd_5008[:13] == bytes.fromhex('060a80055a0600000a08500e00')
    wr_5008 = tvl.build_race_write_nvkey(0x5008, tvl.STOCK_5008_BYTES)
    assert len(wr_5008) == 62
    assert wr_5008[:11] == bytes.fromhex('061680055a1200010a0850')
    assert wr_5008[11:25] == tvl.STOCK_5008_BYTES  # exact raw order!
    wr_5019 = tvl.build_race_write_nvkey(0x5019, tvl.STOCK_5019_BYTES)
    assert len(wr_5019) == 62 and wr_5019[11:49] == tvl.STOCK_5019_BYTES

    fake_0a00_reply = bytes.fromhex('055b1200000a0e00') + tvl.STOCK_5008_BYTES
    assert tvl.parse_race_0a00_reply(fake_0a00_reply, 14) == tvl.STOCK_5008_BYTES
    fake_0a01_reply = bytes.fromhex('055b0300010a00')
    assert tvl.parse_race_0a01_reply(fake_0a01_reply) == 0
    checks['race_wire_format'] = {'ok': True}

    # 5. Cross-check against local live rx_master_nvdm2 backup if present
    bk_matches = sorted(ROOT.glob('evidence/*_flash_backup/rx_master_nvdm2_*.bin'))
    if bk_matches:
        nv = bk_matches[-1].read_bytes()
        i8 = nv.find(b'5008\x00')
        i19 = nv.find(b'5019\x00')
        assert i8 >= 0 and nv[i8 + 5 : i8 + 19] == tvl.STOCK_5008_BYTES
        assert i19 >= 0 and nv[i19 + 5 : i19 + 43] == tvl.STOCK_5019_BYTES
        checks['live_nvdm2_backup_parity'] = {'ok': True, 'file': bk_matches[-1].name}
    else:
        checks['live_nvdm2_backup_parity'] = {'skipped': True}

    return checks


def test_swarm_battery_patch_offline() -> dict:
    checks = {}
    dll_src = psb.DEFAULT_DLL_PATH
    if not dll_src.is_file():
        return {'skipped': f'{dll_src} not installed'}

    # 1. Read-only inspection of installed STEALTH_700.dll
    raw = dll_src.read_bytes()
    orig_info = psb.inspect_dll_bytes(raw)
    assert orig_info['state'] in ('STOCK', 'PARTIAL', 'PATCHED')
    checks['installed_dll'] = psb._strip_internal(orig_info)

    # 2. Full round-trip on an isolated temp copy: Stock -> Patched -> Stock
    with tempfile.TemporaryDirectory() as td:
        tmp_dll = Path(td) / 'STEALTH_700.dll'
        if orig_info['state'] in ('PATCHED', 'PARTIAL'):
            stock_bytes, _ = psb.restore_stock_bytes(raw)
            tmp_dll.write_bytes(stock_bytes)
        else:
            tmp_dll.write_bytes(raw)
        stock_sha = hashlib.sha256(tmp_dll.read_bytes()).hexdigest()

        # Refuse write without --confirm-write
        try:
            psb.main(['--dll', str(tmp_dll), '--apply', '--skip-process-check'])
            raise AssertionError('Should refuse --apply without --confirm-write')
        except RuntimeError:
            pass

        # Apply patch on temp copy
        assert psb.main(['--dll', str(tmp_dll), '--apply', '--confirm-write', '--skip-process-check', '--no-receipt']) == 0
        patched_bytes = tmp_dll.read_bytes()
        patched_info = psb.inspect_dll_bytes(patched_bytes)
        assert patched_info['state'] == 'PATCHED'
        bak_file = psb.backup_path_for(tmp_dll, patched_info['build_id'])
        assert bak_file.is_file()
        assert hashlib.sha256(bak_file.read_bytes()).hexdigest() == stock_sha

        # Verify exact 13-byte diff across both sites (7 B + 6 B)
        stock_orig = bak_file.read_bytes()
        diffs = [(i, a, b) for i, (a, b) in enumerate(zip(stock_orig, patched_bytes)) if a != b]
        assert len(diffs) == 13
        s1_off = patched_info['sites']['bt_starvation_nop']['file_offset_int']
        s2_off = patched_info['sites']['gsi_parse_enable']['file_offset_int']
        prof_sites = {s[0]: s for s in patched_info['_profile']['sites']}
        assert stock_orig[s1_off : s1_off + 7] == prof_sites['bt_starvation_nop'][2]
        assert patched_bytes[s1_off : s1_off + 7] == prof_sites['bt_starvation_nop'][3]
        assert stock_orig[s2_off : s2_off + 6] == prof_sites['gsi_parse_enable'][2]
        assert patched_bytes[s2_off : s2_off + 6] == prof_sites['gsi_parse_enable'][3]

        # Restore stock on temp copy and verify exact SHA-256 identity
        assert psb.main(['--dll', str(tmp_dll), '--restore-stock', '--confirm-write', '--skip-process-check', '--no-receipt']) == 0
        restored_sha = hashlib.sha256(tmp_dll.read_bytes()).hexdigest()
        assert restored_sha == stock_sha

        # Refuse unknown binary
        bad_dll = Path(td) / 'BAD.dll'
        bad_dll.write_bytes(b'\x00' * 4096)
        try:
            psb.apply_patch_bytes(bad_dll.read_bytes())
            raise AssertionError('Should refuse unknown DLL')
        except RuntimeError:
            pass

        checks['temp_roundtrip'] = {
            'ok': True,
            'stock_sha256': stock_sha,
            'patched_sha256': patched_info['sha256'],
            'restored_sha256': restored_sha,
            'diff_offsets': [hex(s1_off), hex(s2_off)],
            'diff_bytes': len(diffs),
        }

    return checks


def main() -> int:
    report = {
        'volume_limiter': test_volume_limiter_offline(),
        'swarm_battery_patch': test_swarm_battery_patch_offline(),
        'all_passed': True,
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
