"""Unit tests for Backup-Device-Flash.py (strictly offline; zero device I/O)."""
import hashlib
import importlib.util
import json
from pathlib import Path
import queue
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('backup_device_flash', ROOT / 'Backup-Device-Flash.py')
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class _FakeObserver:
    def __init__(self, flash_bytes, fail_once_at=None):
        self.flash = flash_bytes
        self.frames = queue.Queue()
        self.fail_once_at = fail_once_at
        self.failed_already = False

    def drain(self):
        while not self.frames.empty():
            self.frames.get_nowait()


class _FakeWriter:
    def __init__(self, observer):
        self.observer = observer
        self.writes = []

    def write(self, report):
        self.writes.append(report)
        # Validate every single emitted HID report is strictly read-only RACE 0x0403!
        assert report[0] == 6 and report[3:5] == b'\x05\x5a'
        _rlen, rid = struct.unpack_from('<HH', report, 5)
        assert rid == 0x0403, f'Non-0x0403 command emitted: {rid:#x}'
        stype, pcnt, addr = struct.unpack_from('<BBI', report, 9)
        assert stype == 0 and pcnt == 1
        if self.observer.fail_once_at == addr and not self.observer.failed_already:
            self.observer.failed_already = True
            return  # Simulate dropped reply -> forces checkpoint/retry!
        off = addr - 0x08000000
        page = self.observer.flash[off : off + 256]
        # Build genuine RACE 0x0403 reply payload: status(1) + stype(1) + reserved(1) + pad(1) + addr(4) + data(256)
        payload = struct.pack('<BBBBI', 0, 0, 0, 0, addr) + page
        self.observer.frames.put((0.0, 0x5B, 0x0403, payload))


class TestFlashBackup(unittest.TestCase):
    def test_tx_and_rx_bounds_allowlist(self):
        MOD.check_backup_range(0x08000000, 256, 0x00)
        MOD.check_backup_range(0x083FFF00, 256, 0x00)
        MOD.check_backup_range(0x08000000, 256, 0x80)
        MOD.check_backup_range(0x087FFF00, 256, 0x80)

        with self.assertRaises(ValueError):
            MOD.check_backup_range(0x08400000, 256, 0x00)
        with self.assertRaises(ValueError):
            MOD.check_backup_range(0x08800000, 256, 0x80)
        for bad_addr in (0x04000000, 0x14200000, 0xA2090000, 0x07FFFF00):
            with self.assertRaises(ValueError):
                MOD.check_backup_range(bad_addr, 256, 0x00)
            with self.assertRaises(ValueError):
                MOD.check_backup_range(bad_addr, 256, 0x80)
        with self.assertRaises(ValueError):
            MOD.check_backup_range(0x08000000, 256, 0x01)

    def test_encode_0403_strictly_read_only(self):
        rep = MOD.encode_0403_backup_page(0x083F8000, 0x00)
        self.assertEqual(len(rep), 62)
        self.assertEqual(rep[0], 6)
        self.assertEqual(rep[2], 0x00)
        self.assertEqual(rep[3:5], b'\x05\x5a')
        race_len, race_id = struct.unpack_from('<HH', rep, 5)
        self.assertEqual(race_len, 8)
        self.assertEqual(race_id, 0x0403)
        stype, pcnt, addr = struct.unpack_from('<BBI', rep, 9)
        self.assertEqual((stype, pcnt, addr), (0, 1, 0x083F8000))

        with self.assertRaises(ValueError):
            MOD.encode_0403_backup_page(0x083F8004, 0x00)

    def test_plan_regions(self):
        self.assertEqual(MOD.plan_regions('tx', 'full'), [('full_flash', 0x08000000, 0x400000)])
        tx_ess = MOD.plan_regions('tx', 'essential')
        self.assertEqual([n for n, _, _ in tx_ess], ['low_flash', 'nvdm2', 'nvdm1'])
        self.assertEqual(sum(l for _, _, l in tx_ess), 164 * 1024)

        rx_ess = MOD.plan_regions('rx_master', 'essential')
        self.assertEqual([n for n, _, _ in rx_ess], ['low_flash', 'nvdm2', 'nvdm1'])
        self.assertEqual(sum(l for _, _, l in rx_ess), 216 * 1024)
        self.assertEqual(MOD.plan_regions('rx_master', 'full'), [('full_flash', 0x08000000, 0x800000)])

    def test_checkpoint_and_resume_end_to_end(self):
        # Simulate a 4-page region where page 2 fails (retries=1), writes checkpoint, then resumes cleanly!
        fake_flash = bytearray(b'\xaa' * 0x10000)
        for p in range(4):
            fake_flash[p * 256 : (p + 1) * 256] = bytes([0x10 + p]) * 256
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            obs = _FakeObserver(bytes(fake_flash), fail_once_at=0x08000200)
            wr = _FakeWriter(obs)
            dumper = MOD._BL_MOD.BootloaderDumper(wr, obs)
            with self.assertRaises(TimeoutError):
                MOD.read_region_0403(dumper, 0x00, 'tx_test', 0x08000000, 1024, out_dir, pace=0.0, timeout=0.05, retries=1, checkpoint_pages=2)
            # Verify 2 completed pages (512 bytes) were checkpointed
            self.assertEqual(len((out_dir / 'tx_test_partial.bin').read_bytes()), 512)
            # Resume in same directory -> completes pages 2 & 3 without re-reading pages 0 & 1!
            wr.writes.clear()
            meta, data = MOD.read_region_0403(dumper, 0x00, 'tx_test', 0x08000000, 1024, out_dir, pace=0.0, timeout=0.2, retries=2, checkpoint_pages=2)
            self.assertEqual(len(wr.writes), 2)  # Only pages 2 and 3 read on resume!
            self.assertEqual(data, bytes(fake_flash[:1024]))
            self.assertEqual(meta['sha256'], hashlib.sha256(fake_flash[:1024]).hexdigest())
            self.assertFalse((out_dir / 'tx_test_partial.bin').exists())

    def test_slice_partitions_and_cm4_verify(self):
        fake_tx = bytearray(b'\xff' * 0x400000)
        stock_cm4 = (ROOT / 'analysis/sections/tx_cm4.bin').read_bytes()
        off = 0x080B1000 - 0x08000000
        fake_tx[off : off + len(stock_cm4)] = stock_cm4
        with tempfile.TemporaryDirectory() as td:
            slices = MOD.slice_partitions_from_full('tx', bytes(fake_tx), Path(td))
            self.assertEqual(set(slices.keys()), {'low_flash', 'dsp0', 'cm4', 'nvdm2', 'fota', 'nvdm1'})
            self.assertTrue(slices['nvdm1']['all_ff'])
            self.assertFalse(slices['cm4']['all_ff'])
            ver = MOD.verify_cm4_slice('tx', bytes(fake_tx), 0x08000000)
            self.assertTrue(ver['checked'] and ver['matches_stock_6_163_1646'])

    def test_offline_preview_cli(self):
        proc = subprocess.run(
            [sys.executable, '-B', str(ROOT / 'Backup-Device-Flash.py')],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertEqual(data['mode'], 'offline_preview')
        self.assertFalse(data['device_io_performed'])
        self.assertEqual(data['plan']['tx']['total_bytes'], 0x400000)
        self.assertEqual(data['plan']['rx_master']['total_bytes'], 216 * 1024)


if __name__ == '__main__':
    unittest.main()
