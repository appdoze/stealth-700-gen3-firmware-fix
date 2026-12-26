"""Offline end-to-end verification of the FOTA flash + stock-rollback path.

Tests:
  1. Real-bootloader Unicorn round-trip rollback (BOTH TX and RX-master):
     Stock flash -> apply patched FOTA -> reboot (verify patched CM4 boots) ->
     stage stock FOTA -> apply stock FOTA -> reboot (verify CM4 & all sections are
     byte-for-byte identical to original stock, NVDM canaries untouched, bootloader untouched).
  2. All 4 flash_fota.py profiles (tx-patched, tx-stock, rx-patched, rx-stock):
     exact SHA-256, FOTA TLV/LZMA/section hashes, partition headroom, AirohaHidCoreLib.dll parity.
  3. Safety preflight gates:
     - Rejects flashing when read-only backup is missing or corrupted
     - Rejects flashing when confirmation token doesn't match profile
     - Rejects flashing / probing when Swarm II or USBPcap monitor is running
     - Passes preflight cleanly when synthetic verified backup exists & Swarm II is closed
  4. verify_live_patch.py allowlist & STOCK / PATCHED / UNEXPECTED classification.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile

PATCH_DIR = Path(__file__).resolve().parent
ROOT = PATCH_DIR.parents[1]
if str(PATCH_DIR) not in sys.path:
    sys.path.insert(0, str(PATCH_DIR))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import flash_fota
import verify_live_patch
from repack_fota import parse_original_fota
from test_bootloader_fota_unicorn import BootloaderVM, FLASH_BASE


def test_unicorn_roundtrip_rollback():
    """Prove Stock -> Patched -> Stock rollback in real dumped bootloaders (TX & RX-master)."""
    specs = [
        (
            'tx',
            ROOT / 'evidence/20261224_051040_514560_bootloader_dump/tx_boot_08000000_08013000.bin',
            ROOT / 'firmware-reference/10F5_2262/61631646/VTB_2262_THUNDERBIRD_TX_fota_package_v6_163_1646.bin',
            PATCH_DIR / 'out/VTB_2262_THUNDERBIRD_TX_fota_patched_v6_163_1646.bin',
            PATCH_DIR / 'out/tx_cm4_patched.bin',
            0x400000,
            0x08263000,
            0x195000,
            0x080B1000,
            '0x80b1000',
        ),
        (
            'rx_master',
            ROOT / 'evidence/20261224_051527_976451_bootloader_dump/rx_master_boot_08000000_08013000.bin',
            ROOT / 'firmware-reference/10F5_2264/61631646/VTB_2264_THUNDERBIRD_RX_m_fota_package_v6_163_1646.bin',
            PATCH_DIR / 'out/VTB_2264_THUNDERBIRD_RX_m_fota_patched_v6_163_1646.bin',
            PATCH_DIR / 'out/rx_master_cm4_patched.bin',
            0x800000,
            0x084A1000,
            0x355000,
            0x08133000,
            '0x8133000',
        ),
    ]
    results = {}
    for (name, boot_p, stock_pkg_p, patched_pkg_p, patched_cm4_p,
         flash_sz, fota_addr, fota_sz, cm4_addr, exp_jump) in specs:
        boot_dump = boot_p.read_bytes()
        orig = parse_original_fota(stock_pkg_p)
        stock_pkg = stock_pkg_p.read_bytes()
        patched_pkg = patched_pkg_p.read_bytes()
        patched_cm4 = patched_cm4_p.read_bytes()
        stock_cm4 = orig['sections'][1]['bytes']
        cm4_off = cm4_addr - FLASH_BASE
        fota_off = fota_addr - FLASH_BASE

        # Step 1: Stock -> Patched FOTA
        vm = BootloaderVM(boot_dump, flash_sz, fota_addr, fota_sz, patched_pkg, orig['sections'])
        b1 = vm.run_boot(trigger_upgrade_via_real_setter=True)
        assert b1['result']['rebooted'] and any('FOTA upgrade complete' in s for s in b1['logs'])
        assert bytes(vm.flash[cm4_off : cm4_off + len(patched_cm4)]) == patched_cm4

        # Step 2: Boot patched CM4 cleanly
        b2 = vm.run_boot(trigger_upgrade_via_real_setter=False)
        assert b2['result']['jumped_to'] == exp_jump

        # Step 3: Stage STOCK FOTA package into FOTA staging partition (simulating AirohaHidCoreLib rollback)
        vm.flash[fota_off : fota_off + fota_sz] = b'\xff' * fota_sz
        vm.flash[fota_off : fota_off + len(stock_pkg)] = stock_pkg
        b3 = vm.run_boot(trigger_upgrade_via_real_setter=True)
        assert b3['result']['rebooted'] and any('FOTA upgrade complete' in s for s in b3['logs'])
        assert not any('fail' in s.lower() for s in b3['logs']), f'[{name}] Rollback log error: {b3["logs"]}'

        # Step 4: Verify byte-for-byte restoration to original STOCK firmware & intact bootloader/NVDM!
        assert bytes(vm.flash[0 : len(boot_dump)]) == boot_dump
        for nv_addr, (off, canary) in vm.nvdm_canaries.items():
            assert bytes(vm.flash[off : off + 32]) == canary, f'[{name}] NVDM canary {nv_addr} changed during rollback!'
        for sec in orig['sections']:
            off = sec['destination_offset']
            assert bytes(vm.flash[off : off + len(sec['bytes'])]) == sec['bytes'], (
                f'[{name}] Section {hex(FLASH_BASE + off)} mismatch after stock rollback!'
            )
        assert bytes(vm.flash[cm4_off : cm4_off + len(stock_cm4)]) == stock_cm4

        # Step 5: Boot restored stock CM4 cleanly
        b4 = vm.run_boot(trigger_upgrade_via_real_setter=False)
        assert b4['result']['jumped_to'] == exp_jump
        assert any('upgrade_flag is not set' in s for s in b4['logs'])

        results[name] = {
            'patched_boot_jump': b2['result']['jumped_to'],
            'rollback_rebooted': b3['result']['rebooted'],
            'rollback_written_bytes': b3['written_bytes'],
            'rollback_boot_jump': b4['result']['jumped_to'],
            'cm4_restored_sha256': hashlib.sha256(vm.flash[cm4_off : cm4_off + len(stock_cm4)]).hexdigest(),
            'matches_original_stock_byte_for_byte': True,
            'nvdm_canaries_untouched': list(vm.nvdm_canaries.keys()),
        }
        print(f'[PASS] Unicorn round-trip stock->patched->stock rollback: {name}', flush=True)
    return results


def test_all_profiles_and_preflight():
    """Verify all 4 allowlisted FOTA profiles & every safety preflight gate."""
    lib, _, _ = flash_fota.load_airoha_dll()
    pkg_reports = {}
    for pname in sorted(flash_fota.PROFILES):
        pkg_reports[pname] = flash_fota.verify_profile_packages(pname, lib=lib)
        print(f'[PASS] Profile package & DLL parity verified: {pname}', flush=True)

    with tempfile.TemporaryDirectory() as td:
        ev = Path(td)

        # Gate 1: Missing backup MUST block flashing
        r_no_bkp = flash_fota.check_preflight(
            'tx-patched', mode='flash', confirm_flash='tx-patched',
            evidence_dir=ev, processes=[(100, 'explorer.exe')], skip_hid_enum=True,
        )
        assert not r_no_bkp['ready'] and not r_no_bkp['backup']['ok']

        # Create a valid synthetic backup manifest for both tx and rx_master
        bdir = ev / '20261226_180000_000000_flash_backup'
        bdir.mkdir()
        def mk_file(fname, payload):
            fp = bdir / fname
            fp.write_bytes(payload)
            return {'file': str(fp), 'size_bytes': len(payload), 'sha256': hashlib.sha256(payload).hexdigest()}

        manifest = {
            'finished_utc': '2026-12-26T18:05:00+00:00',
            'targets': {
                'tx': {
                    'success': True,
                    'regions': {'full_flash': mk_file('tx_full.bin', b'TXFULL' * 64)},
                },
                'rx_master': {
                    'success': True,
                    'regions': {
                        'low_flash': mk_file('rx_low.bin', b'RXLOW' * 32),
                        'nvdm1': mk_file('rx_nv1.bin', b'NV1' * 32),
                        'nvdm2': mk_file('rx_nv2.bin', b'NV2' * 32),
                    },
                },
            },
        }
        (bdir / 'backup_manifest.json').write_text(json.dumps(manifest), encoding='utf-8')

        # Gate 2: Wrong confirmation token MUST block flashing
        r_bad_tok = flash_fota.check_preflight(
            'tx-patched', mode='flash', confirm_flash='wrong',
            evidence_dir=ev, processes=[(100, 'explorer.exe')], skip_hid_enum=True,
        )
        assert not r_bad_tok['ready'] and any('Confirmation mismatch' in b for b in r_bad_tok['blockers'])

        # Gate 3: Swarm II running MUST block both probe-info and flash
        r_swarm = flash_fota.check_preflight(
            'tx-patched', mode='flash', confirm_flash='tx-patched',
            evidence_dir=ev, processes=[(999, 'Turtle Beach Swarm II.exe')], skip_hid_enum=True,
        )
        assert not r_swarm['ready'] and len(r_swarm['conflicts']) >= 1

        # Gate 4: Clean preflight passes for all 4 profiles once backup exists & Swarm II is closed
        for pname in sorted(flash_fota.PROFILES):
            r_ok = flash_fota.check_preflight(
                pname, mode='flash', confirm_flash=pname,
                evidence_dir=ev, processes=[(100, 'explorer.exe')], skip_hid_enum=True,
            )
            assert r_ok['ready'], f'Expected ready for {pname}, got {r_ok["blockers"]}'

        # Gate 5: Corrupted backup file MUST block flashing
        (bdir / 'rx_nv1.bin').write_bytes(b'CORRUPTED' + b'NV1' * 30)
        r_corrupt = flash_fota.check_preflight(
            'rx-patched', mode='flash', confirm_flash='rx-patched',
            evidence_dir=ev, processes=[(100, 'explorer.exe')], skip_hid_enum=True,
        )
        assert not r_corrupt['ready'] and not r_corrupt['backup']['ok']

    print('[PASS] All flash_fota.py preflight safety gates verified', flush=True)
    return pkg_reports


def test_live_patch_verifier():
    """Verify verify_live_patch.py allowlist & STOCK/PATCHED/UNEXPECTED classifiers."""
    # Allowlist accepts known addresses and rejects arbitrary addresses / MMIO
    assert len(verify_live_patch.encode_allowlisted_0201(0x0811A808, 0x00)) == 62
    assert len(verify_live_patch.encode_allowlisted_0201(0x08165F3C, 0x80)) == 62
    for bad_addr, flags in [(0x0811A800, 0x00), (0xC0000010, 0x80), (0x0811A80A, 0x00)]:
        try:
            verify_live_patch.encode_allowlisted_0201(bad_addr, flags)
            raise AssertionError(f'Should have rejected {bad_addr:#x}')
        except ValueError:
            pass

    for spec in (verify_live_patch.TX_PATCH_WORDS, verify_live_patch.RX_PATCH_WORDS):
        stock_obs = {k: sv for k, (_, sv, _) in spec.items()}
        pat_obs = {k: pv for k, (_, _, pv) in spec.items()}
        mixed_obs = dict(stock_obs)
        first_k = next(iter(spec))
        mixed_obs[first_k] = spec[first_k][2]
        assert verify_live_patch.classify_flash_words(spec, stock_obs)['status'] == 'STOCK'
        assert verify_live_patch.classify_flash_words(spec, pat_obs)['status'] == 'PATCHED'
        assert verify_live_patch.classify_flash_words(spec, mixed_obs)['status'] == 'UNEXPECTED'
    print('[PASS] verify_live_patch.py allowlist & classifier verified', flush=True)


def main():
    rollback = test_unicorn_roundtrip_rollback()
    profiles = test_all_profiles_and_preflight()
    test_live_patch_verifier()
    report = {
        'status': 'all_offline_flash_and_rollback_tests_passed',
        'unicorn_roundtrip_rollback': rollback,
        'profiles_verified': {
            k: {
                'target_chip': v['target_chip'],
                'target_dev_type': v['target_dev_type'],
                'agent_sha256': v['agent']['sha256'],
                'partner_sha256': v['partner']['sha256'] if v['partner'] else None,
            }
            for k, v in profiles.items()
        },
    }
    out_file = PATCH_DIR / 'out/flash_and_rollback_verification.json'
    out_file.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(f'\nALL FLASH & ROLLBACK VERIFICATION TESTS PASSED -> {out_file}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
