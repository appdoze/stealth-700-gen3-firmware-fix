"""Offline regression: USBPcap diagnostic records must not kill the watch."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import tempfile
import time
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('monitor', Path(__file__).with_name('watch-usb-activity.py'))
monitor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(monitor)


class MonitorRecordsTests(unittest.TestCase):
    def test_state_metadata_excludes_peer_identity_and_uninitialized_byte(self):
        first = bytes([0, 2, 1]) + b'PRIVATE' + bytes([1, 99])
        second = bytes([0, 2, 1]) + b'CHANGED' + bytes([1, 0])
        expected = {'status_code': 0, 'transport_code': 2, 'connection_flag': 1, 'peer_index_code': 1}
        self.assertEqual(monitor.race_state_metadata(0x2cb1, 0x5d, first, 'in'), expected)
        self.assertEqual(monitor.race_state_metadata(0x2cb1, 0x5d, second, 'in'), expected)
        self.assertEqual(monitor.race_state_metadata(0x2c80, 0x5c, b'\x03', 'in'), {'application_state_code':3})

    def test_state_metadata_requires_known_type_length_and_direction(self):
        for rid, typ, payload, direction in (
            (0x2cb1, 0x5d, bytes(11), 'in'),
            (0x2cb1, 0x5d, bytes(13), 'in'),
            (0x2cb1, 0x5b, bytes(12), 'in'),
            (0x2cb1, 0x5d, bytes(12), 'out'),
            (0x2c80, 0x5c, bytes(2), 'in'),
            (0x2c80, 0x5b, bytes(1), 'in'),
            (0x9902, 0x5d, bytes(12), 'in'),
        ):
            with self.subTest(rid=rid, typ=typ, length=len(payload), direction=direction):
                self.assertIsNone(monitor.race_state_metadata(rid, typ, payload, direction))

    def test_diagnostic_keeps_following_playback_and_metadata(self):
        stamp = int(time.time())
        def record(transfer, endpoint, data=b'', function=2):
            header = struct.pack('<HQIHBHHBBI', 27, 1234, 0, function, 0, 1, 9, endpoint, transfer, len(data))
            packet = header + data
            return struct.pack('<IIII', stamp, 0, len(packet), len(packet)) + packet
        stream = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 249)
        stream += record(0xfe, 1)
        stream += record(0xff, 0xff, b'not saved')
        stream += record(0, 1, bytes.fromhex('ffff7f000080'), function=9)
        class FakeCapture:
            pid = 123
            returncode = 0
            def __init__(self, *args, **kwargs):
                self.stdout = io.BytesIO(stream)
                self.stdin = io.BytesIO()
            def poll(self): return 0
            def wait(self, timeout=None): return 0
            def terminate(self): raise AssertionError('No real process should be stopped')
        with tempfile.TemporaryDirectory() as directory:
            argv = ['watch-usb-activity.py', '--bus', '1', '--address', '9', '--seconds', '10', '--output', directory]
            with patch('sys.argv', argv), patch.object(monitor.subprocess, 'Popen', FakeCapture), contextlib.redirect_stdout(io.StringIO()):
                monitor.main()
            output = Path(directory)
            state = json.loads((output/'status.json').read_text())
            self.assertEqual(state['reason'], 'capture_stream_ended')
            self.assertNotIn('error', state)
            self.assertEqual(state['playback_payload_records'], 1)
            activity = json.loads((output/'activity.jsonl').read_text())
            self.assertEqual(activity['usb_irp_info'], 1)
            self.assertEqual(activity['usb_unknown_transfer'], 1)
            self.assertEqual(activity['playback_bytes'], 6)
            events = [json.loads(line) for line in (output/'control-events.jsonl').read_text().splitlines()]
            self.assertEqual([row['event'] for row in events], ['usb_irp_info', 'usb_unknown_transfer'])
            self.assertEqual(events[0]['urb_function'], 2)
            self.assertNotIn('not saved', (output/'control-events.jsonl').read_text())

    def test_metadata_does_not_bypass_device_filter(self):
        for bus, address in [(2, 9), (1, 4)]:
            with self.assertRaises(ValueError):
                monitor.validate_mapping(bus, address, 1, 0xfe, 1, 9)

    def test_unexpected_real_endpoint_still_rejected(self):
        with self.assertRaises(ValueError):
            monitor.validate_mapping(1, 9, 0x82, 3, 1, 9)


if __name__ == '__main__':
    unittest.main()
