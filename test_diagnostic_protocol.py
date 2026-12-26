import struct
import unittest
import importlib.util
from pathlib import Path
from unittest.mock import patch
from stealth_diagnostic_protocol import make_read, read_metadata, FIELDS


class DiagnosticTests(unittest.TestCase):
    def payload(self,address=None,width=4,status=0,value=1234):
        return bytes([status])+struct.pack('<I',FIELDS['heap_available_bytes'] if address is None else address)+bytes([width])+struct.pack('<I',value)

    def test_only_fixed_reads_can_be_encoded(self):
        for name,address in FIELDS.items():
            report=make_read(name)
            self.assertEqual(len(report),62)
            self.assertEqual(report[:10],bytes.fromhex('060c00055a0800010201'))
            self.assertEqual(report[10:15],struct.pack('<I',address)+b'\x04')
        for bad in ('0x142232a8','write','sleep','reset',''):
            with self.assertRaises(KeyError): make_read(bad)

    def test_response_checks_routing_shape_and_address(self):
        good=self.payload()
        self.assertEqual(read_metadata(0x201,0x5b,good,'in')['value'],1234)
        for rid,typ,payload,direction in (
            (0x200,0x5b,good,'in'),(0x201,0x5d,good,'in'),(0x201,0x5b,good,'out'),
            (0x201,0x5b,good[:-1],'in'),(0x201,0x5b,good+b'X','in'),
            (0x201,0x5b,self.payload(address=0xe000ed00),'in'),
            (0x201,0x5b,self.payload(width=1),'in')):
            self.assertIsNone(read_metadata(rid,typ,payload,direction))

    def test_error_never_exports_trailing_memory(self):
        result=read_metadata(0x201,0x5b,self.payload(status=3,value=0xdeadbeef),'in')
        self.assertTrue(result['read_error'])
        self.assertNotIn('value',result)
        self.assertEqual(read_metadata(0x201,0x5b,b'\x01','in'),{'status':1,'read_error':True})

    def test_heartbeat_file_lock_retries_only_the_file_check(self):
        spec=importlib.util.spec_from_file_location('state_reader',Path(__file__).with_name('Read-Headset-State.py'))
        module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        reader=module.Reader.__new__(module.Reader); reader.bootstrap=False
        with patch('stealth_recovery.ObservedClient.check_watch',side_effect=[PermissionError('sharing violation'),None]) as check, patch.object(module.time,'sleep'):
            reader.check_watch()
            self.assertEqual(check.call_count,2)
        with patch('stealth_recovery.ObservedClient.check_watch',side_effect=RuntimeError('stale monitor')) as check:
            with self.assertRaisesRegex(RuntimeError,'stale monitor'): reader.check_watch()
            self.assertEqual(check.call_count,1)

    def test_bootstrap_waits_for_heartbeat_without_retransmission(self):
        spec=importlib.util.spec_from_file_location('state_reader',Path(__file__).with_name('Read-Headset-State.py'))
        module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        reader=module.Reader.__new__(module.Reader)
        with patch.object(reader,'check_watch',side_effect=[RuntimeError('Monitor has not recognized the headset yet'),None]) as check, patch.object(module.time,'sleep'):
            reader.wait_for_recognition()
            self.assertEqual(check.call_count,2)
        with patch.object(reader,'check_watch',side_effect=RuntimeError('stale monitor')) as check:
            with self.assertRaisesRegex(RuntimeError,'stale monitor'): reader.wait_for_recognition()
            self.assertEqual(check.call_count,1)


if __name__=='__main__': unittest.main()
