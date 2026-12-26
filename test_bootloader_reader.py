"""Offline unit tests for Read-Bootloader-Flash.py. No hardware I/O."""
import importlib.util
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('read_bootloader_flash', ROOT / 'Read-Bootloader-Flash.py')
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class BootloaderReaderTests(unittest.TestCase):
    def test_encode_decode_0201_batch(self):
        addrs = [0x08000000, 0x08000004, 0x08000008, 0x0800000C, 0x08000010]
        report = MOD.encode_0201_batch(addrs, 0x00)
        self.assertEqual(len(report), 62)
        self.assertEqual(report[0], 6)
        self.assertEqual(report[1], 32)
        self.assertEqual(report[2], 0x00)
        # Build matching 0x5B response payload
        payload = bytearray([0])
        for i, a in enumerate(addrs):
            payload.extend(struct.pack('<IBI', a, 4, 0x11223300 + i))
        decoded = MOD.decode_0201_batch(bytes(payload), addrs)
        self.assertEqual(decoded['status'], 0)
        self.assertEqual(decoded['values'][0x0800000C], 0x11223303)

    def test_encode_decode_0403_page(self):
        report = MOD.encode_0403_page(0x08000000, 0x80)
        self.assertEqual(len(report), 62)
        self.assertEqual(report[0], 6)
        self.assertEqual(report[1], 12)
        self.assertEqual(report[2], 0x80)
        self.assertEqual(report[3:15], bytes.fromhex('055a08000304000000000008'))
        data = bytes(range(256))
        payload = struct.pack('<BBBBI', 0, 0, 0, 0, 0x08000000) + data
        decoded = MOD.decode_0403_page(payload, 0x08000000)
        self.assertEqual(decoded['status'], 0)
        self.assertEqual(decoded['data'], data)

    def test_allowlist_blocks_mmio_and_ram_and_nvdm(self):
        for bad_addr in [0xA20A0000, 0x1422BF20, 0x08013000, 0x08100000, 0x08000002]:
            with self.assertRaises(ValueError):
                MOD.encode_0201_batch([bad_addr], 0x00)
        with self.assertRaises(ValueError):
            MOD.encode_0403_page(0x08013000, 0x00)
        # Verified identity addresses remain permitted
        self.assertEqual(len(MOD.encode_0403_page(0x080B1000, 0x00)), 62)
        self.assertEqual(len(MOD.encode_0403_page(0x08133000, 0x80)), 62)

    def test_partition_table_parser(self):
        blob = bytearray(b'\xff' * MOD.BOOT_FLASH_SIZE)
        # Populate entry 1 (bootloader) at offset 0x30: +0x0C addr=0x08003000, +0x14 len=0x00010000
        struct.pack_into('<II', blob, 0x30 + 0x0C, 0x08003000, 0)
        struct.pack_into('<I', blob, 0x30 + 0x14, 0x00010000)
        info = MOD.analyze_boot_region(bytes(blob))
        self.assertEqual(len(info['partition_table_entries']), 1)
        self.assertEqual(info['partition_table_entries'][0]['field_0c_addr'], '0x8003000')
        self.assertEqual(info['partition_table_entries'][0]['field_14_len'], '0x10000')


if __name__ == '__main__':
    unittest.main()
