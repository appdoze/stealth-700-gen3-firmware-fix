"""Synthetic observations and offline replay. Does not start the live readers."""
from contextlib import redirect_stdout
import importlib.util
import io
import json
import sys
import tempfile
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from headset_state import classify_snapshot, classify_tx, summarize

ROOT = Path(__file__).resolve().parent


def headset(first=0xc00047f0, last=0xc00047f0, **changes):
    return dict(dict(ull_active=1, ull_stream=3, ull_channel=7, ull_link_handle='0x11',
                     radio_link_handle='0x11', radio_air_cis_handle='0x437', radio_lower_state=5,
                     afe_on=1, afe_dl1_on=0, afe_bt_sync_dl1_armed=1, afe_bt_sync_dl1_triggered=0,
                     afe_dl1_base='0xc0002000', afe_dl1_end='0xc0004cff',
                     afe_dl1_cur_1=hex(first), afe_dl1_cur_2=hex(last),
                     afe_dl1_cur_advancing=first != last), **changes)


def transmitter(**changes):
    return dict(dict(app_active=0, app_requested=1, app_requested_end=1,
                     app_handle=-1, app_flags='0x4', app_flags_end='0x4',
                     usb_forward_callback='0x0'), **changes)


def run_summary(*records, target='rx_master'):
    return summarize([{'decoded': row} for row in records], target)


class StateTests(unittest.TestCase):
    def test_healthy_wrap_and_direct_mode(self):
        for bits in ({'afe_bt_sync_dl1_triggered': 1}, {'afe_dl1_on': 1}):
            self.assertEqual(classify_snapshot(headset(last=0xc00029a0, **bits)), 'dl1_running')

    def test_movement_cannot_be_wait(self):
        moving = headset(last=0xc00029a0)
        self.assertEqual(classify_snapshot(moving), 'dl1_inconsistent')
        self.assertEqual(run_summary(moving, moving), 'dl1_inconsistent')
        self.assertEqual(run_summary(headset(), moving), 'mixed_observations')
        self.assertEqual(classify_snapshot(headset(afe_dl1_cur_advancing=True)), 'dl1_inconsistent')

    def test_stationary_across_pairs(self):
        wait = headset()
        self.assertEqual(run_summary(wait), 'dl1_stationary_unconfirmed')
        self.assertEqual(run_summary(wait, headset()), 'dl1_sync_wait_suspected')
        self.assertEqual(run_summary(wait, headset(0xc0002100, 0xc0002100)), 'mixed_observations')
        self.assertEqual(run_summary(wait, headset(radio_air_cis_handle='0x438')), 'mixed_observations')
        triggered = headset(afe_bt_sync_dl1_triggered=1)
        self.assertEqual(run_summary(triggered, triggered), 'dl1_stationary_suspected')
        self.assertEqual(run_summary(triggered, wait), 'mixed_observations')

    def test_incomplete_or_invalid_data(self):
        for key in ('afe_bt_sync_dl1_triggered', 'afe_dl1_cur_2', 'afe_dl1_end'):
            sample = headset()
            del sample[key]
            self.assertEqual(classify_snapshot(sample), 'dl1_incomplete')
        self.assertEqual(classify_snapshot(headset(last=0xc0004d00)), 'dl1_invalid_ring')
        self.assertEqual(classify_snapshot(headset(afe_dl1_base='0x0')), 'dl1_invalid_ring')
        self.assertEqual(classify_snapshot(headset(ull_active=0)), 'dl1_stream_transition')
        self.assertEqual(classify_snapshot(headset(afe_on=0)), 'afe_off')
        self.assertEqual(classify_snapshot({'ull_active': 1}), 'afe_mmio_not_read')

    def test_tx_transition_or_idle(self):
        for sample, label in [
            (transmitter(app_flags='0x22', app_flags_end='0x22'), 'tx_stopping'),
            (transmitter(app_flags_end='0x22'), 'tx_transition'),
            (transmitter(app_requested_end=0), 'tx_transition'),
            (transmitter(app_handle=0), 'tx_indeterminate'),
            (transmitter(usb_forward_callback='0x810a5f1'), 'tx_indeterminate'),
            (transmitter(app_active=1, app_handle=0, app_flags='0x0', app_flags_end='0x0'),
             'tx_indeterminate'),
            (transmitter(app_requested=0, app_requested_end=0, app_flags='0x0',
                         app_flags_end='0x0'), 'tx_idle')]:
            self.assertEqual(classify_tx(sample), label)
            self.assertEqual(run_summary(sample, sample, target='tx'), label)

    def test_tx_requires_repetition(self):
        pending = transmitter()
        self.assertEqual(run_summary(pending, target='tx'), 'tx_restart_unconfirmed')
        self.assertEqual(run_summary(pending, transmitter(), target='tx'), 'tx_restart_stall_suspected')
        self.assertEqual(run_summary(pending, transmitter(app_flags_end='0x0'), target='tx'),
                         'mixed_observations')
        del pending['app_requested_end']
        self.assertEqual(run_summary(pending, pending, target='tx'), 'tx_restart_unconfirmed')

    def test_completed_run_writes_and_prints_summary(self):
        cases = [
            ('Read-Headset-Master-State.py', 'RxMasterReader', 'rx_master_cm4.bin',
             headset(), 'dl1_sync_wait_suspected'),
            ('Read-Headset-State.py', 'Reader', 'tx_cm4.bin',
             transmitter(), 'tx_restart_stall_suspected'),
        ]
        for script, reader, image, decoded, expected in cases:
            spec = importlib.util.spec_from_file_location('offline_reader', ROOT / script)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            with self.subTest(script=script), tempfile.TemporaryDirectory() as folder:
                mod.ROOT = Path(folder)
                sections = mod.ROOT / 'analysis' / 'sections'
                sections.mkdir(parents=True)
                (sections / image).write_bytes((ROOT / 'analysis' / 'sections' / image).read_bytes())
                mod.HidWriter = Mock()
                client = Mock(watch='synthetic')
                client.verify.return_value = {}
                client.snapshot.return_value = {'decoded': decoded}
                setattr(mod, reader, Mock(return_value=client))
                console = io.StringIO()
                with patch.object(sys, 'argv', [script, '--run', '--samples', '2']), \
                        patch.object(mod.time, 'sleep'), redirect_stdout(console):
                    mod.main()
                self.assertEqual(client.snapshot.call_count, 2)
                mod.HidWriter.return_value.write.assert_not_called()
                result = json.loads(next(mod.ROOT.glob('evidence/*/result.json')).read_text())
                self.assertTrue(result['success'])
                self.assertEqual(result['summary'], expected)
                self.assertIn(expected, console.getvalue())

    def test_tx_reader_uses_existing_final_read(self):
        spec = importlib.util.spec_from_file_location('tx', ROOT / 'Read-Headset-State.py')
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        reader = mod.Reader.__new__(mod.Reader)
        flags = iter([0x40001, 0x40000])
        def fake_read(field):
            value = next(flags) if field == 'app_requested_flags' else (255 if field == 'app_handle' else 0)
            return dict(field=field, value=value, sent_utc='test', response_utc='test')
        reader.read = fake_read
        decoded = reader.snapshot()['decoded']
        self.assertEqual(decoded['app_requested_end'], 0)
        self.assertEqual(decoded['classification'], 'tx_transition')


if __name__ == '__main__':
    unittest.main()
