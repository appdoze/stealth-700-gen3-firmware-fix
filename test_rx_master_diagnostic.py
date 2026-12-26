"""Offline unit tests for rx_master read-only diagnostic relay and classification."""
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest
from unittest.mock import patch

from stealth_diagnostic_protocol import (
    BY_ADDRESS,
    RX_AFE_MMIO_FIELDS,
    RX_BT_MMIO_FIELDS,
    RX_BY_ADDRESS,
    RX_CM4_FIELDS,
    RX_FIELDS,
    RX_IDENTITY,
    make_read,
    make_rx_read,
    read_metadata,
)

ROOT = Path(__file__).resolve().parent


def _load_master_reader():
    spec = importlib.util.spec_from_file_location('rx_master_reader', ROOT / 'Read-Headset-Master-State.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RxMasterDiagnosticTests(unittest.TestCase):
    def payload(self, address, width=4, status=0, value=0x12345678):
        return bytes([status]) + struct.pack('<I', address) + bytes([width]) + struct.pack('<I', value)

    def test_tx_and_rx_tables_are_disjoint(self):
        self.assertFalse(set(BY_ADDRESS) & set(RX_BY_ADDRESS))

    def test_only_fixed_rx_reads_encode_with_relay_flag_0x80(self):
        for name, address in RX_FIELDS.items():
            report = make_rx_read(name)
            self.assertEqual(len(report), 62)
            # Report ID 6, len 12 (0x0c), Data[1]=0x80 (relay to rx_master over ULL ch 0x0b)
            self.assertEqual(report[:10], bytes.fromhex('060c80055a0800010201'))
            self.assertEqual(report[10:15], struct.pack('<I', address) + b'\x04')
            self.assertEqual(report[15:], bytes(47))
        for bad in ('0xc0000010', 'app_handle', 'write', 'unmute', ''):
            with self.assertRaises(KeyError):
                make_rx_read(bad)
        # Ensure TX make_read still uses Data[1]=0x00 and rejects RX-only names.
        self.assertEqual(make_read('heap_available_bytes')[2], 0x00)
        with self.assertRaises(KeyError):
            make_read('rx_afe_dac_con0')

    def test_read_metadata_decodes_rx_fields_and_rejects_invalid(self):
        good = self.payload(RX_FIELDS['rx_afe_dac_con0'], value=0x00000003)
        parsed = read_metadata(0x201, 0x5b, good, 'in')
        self.assertEqual(parsed['field'], 'rx_afe_dac_con0')
        self.assertEqual(parsed['value'], 0x00000003)
        self.assertEqual(parsed['status'], 0)

        err = read_metadata(0x201, 0x5b, self.payload(RX_FIELDS['rx_afe_dac_con0'], status=2, value=0xdeadbeef), 'in')
        self.assertTrue(err['read_error'])
        self.assertNotIn('value', err)

        self.assertIsNone(read_metadata(0x200, 0x5b, good, 'in'))
        self.assertIsNone(read_metadata(0x201, 0x5d, good, 'in'))
        self.assertIsNone(read_metadata(0x201, 0x5b, good, 'out'))
        self.assertIsNone(read_metadata(0x201, 0x5b, self.payload(0xe000ed00), 'in'))

    def test_identity_gate_blocks_ram_and_mmio_before_verify(self):
        mod = _load_master_reader()
        reader = mod.RxMasterReader.__new__(mod.RxMasterReader)
        reader.verified = False
        for blocked in ('rx_ull_stream_word', 'rx_afe_dac_con0', 'rx_bt_audio_play_en'):
            with self.assertRaisesRegex(RuntimeError, 'code identity must be verified'):
                reader.read(blocked)

    def test_snapshot_skips_afe_mmio_when_idle_and_classifies_halt_vs_running(self):
        mod = _load_master_reader()

        def run_mock_snapshot(values, sram_only=False, force_afe=False):
            reader = mod.RxMasterReader.__new__(mod.RxMasterReader)
            reader.verified = True
            seen = []
            counts = {}

            def fake_read(name):
                seen.append(name)
                idx = counts.get(name, 0)
                counts[name] = idx + 1
                v = values[name]
                if isinstance(v, list):
                    v = v[min(idx, len(v) - 1)]
                return {'field': name, 'value': v, 'sent_utc': '2026-12-23T18:00:00+00:00',
                        'response_utc': '2026-12-23T18:00:00.050000+00:00'}

            reader.read = fake_read
            snap = reader.snapshot(sram_only=sram_only, force_afe_mmio=force_afe)
            return snap, seen

        # Case 1: Idle stream -> AFE MMIO must NOT be read unless forced.
        idle_vals = {
            'rx_ull_role_submode': 0x00000201,
            'rx_ull_stream_word': 0x00000000,
            'rx_ull_link_state': 0x01350004,
            'rx_ull_link_active': 0x00000000,
            'rx_ull_radio_rec': 0x01350058,
            'rx_ull_radio_state': 0x00000200,
            'rx_ull_callback_ptr': 0x0816454d,
            'rx_lc_play_en_arm': 0x00000000,
            'rx_vp_duck_flag': 0x00000000,
            'rx_bt_audio_play_en': 0x00000000,
            'rx_bt_audio_play_en_clk': 0x00000000,
            'rx_bt_audio_play_en_intra': 0x00000000,
        }
        snap, seen = run_mock_snapshot(idle_vals)
        self.assertNotIn('rx_afe_dac_con0', seen)
        self.assertNotIn('rx_afe_bt_sync_con0', seen)
        self.assertNotIn('rx_afe_bt_sync_mon1', seen)
        self.assertEqual(snap['decoded']['classification'], 'stream_idle')

        # Case 2: Active ULL stream with BT_SYNC armed (0x10700) but MON1 bit 4 == 0 -> possible wait, pending repeat.
        halt_vals = {
            **idle_vals,
            'rx_ull_stream_word': 0x00000003,
            'rx_ull_link_state': 0x01350007,
            'rx_ull_link_active': 0x00010000,
            'rx_ull_radio_state': 0x00000500,
            'rx_afe_dac_con0': 0x00000221,       # live healthy AFE_ON|DL3_ON|VUL, DL1 driven by BT_SYNC
            'rx_afe_dl1_base': 0xc0002000,
            'rx_afe_dl1_cur': [0xc0002000, 0xc0002000],
            'rx_afe_dl1_end': 0xc0004cff,
            'rx_afe_bt_sync_con0': 0x00010700,   # DL1 BT_SYNC armed (bit 16)
            'rx_afe_bt_sync_mon1': 0x00000000,   # bit 4 == 0 -> NOT triggered!
        }
        snap, seen = run_mock_snapshot(halt_vals)
        self.assertIn('rx_afe_bt_sync_mon1', seen)
        self.assertEqual(snap['decoded']['afe_bt_sync_dl1_armed'], 1)
        self.assertEqual(snap['decoded']['afe_bt_sync_dl1_triggered'], 0)
        self.assertFalse(snap['decoded']['afe_dl1_cur_advancing'])
        self.assertEqual(snap['decoded']['classification'], 'dl1_sync_wait_sample')

        # Case 3: Active ULL stream with BT_SYNC armed (0x10700) AND MON1 bit 4 == 1 AND DL1_CUR advancing -> movement observed.
        run_vals = {
            **halt_vals,
            'rx_afe_bt_sync_mon1': 0x00000911,
            'rx_afe_dl1_cur': [0xc0002100, 0xc0003400],
        }
        snap, _ = run_mock_snapshot(run_vals)
        self.assertEqual(snap['decoded']['afe_bt_sync_dl1_triggered'], 1)
        self.assertTrue(snap['decoded']['afe_dl1_cur_advancing'])
        self.assertEqual(snap['decoded']['classification'], 'dl1_running')

    def test_offline_preview_cli_opens_no_device(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / 'Read-Headset-Master-State.py')],
            capture_output=True, text=True, check=True,
        )
        data = json.loads(proc.stdout)
        self.assertEqual(data['mode'], 'offline preview')
        self.assertTrue(data['no_device_opened'])
        self.assertEqual(set(data['rx_identity']), set(RX_IDENTITY))


if __name__ == '__main__':
    unittest.main()
