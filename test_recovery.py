"""Offline protocol and recovery failure-path checks; never opens a device."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest
from stealth_recovery import make_request,recovery_plan,refresh_eq,ROOT

spec=importlib.util.spec_from_file_location('watch',ROOT/'watch-usb-activity.py')
watch=importlib.util.module_from_spec(spec); spec.loader.exec_module(watch)

class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.snapshot=json.loads((ROOT/'evidence/20260920_153134_451161_eq_recovery/before.json').read_text())
    def test_exact_observed_eq_payload(self):
        token=bytes.fromhex('0102030405060708')
        report=make_request('set_kvp',12345,token,'2')
        self.assertEqual(len(report),62)
        self.assertEqual(report[0],6)
        self.assertEqual(report[3:5],bytes([5,0x5a]))
        self.assertEqual(report[7:9],bytes([2,0x99]))
        payload=report[9:3+report[1]]
        decoded=watch.coap_metadata(payload)
        self.assertEqual(decoded,{'code':3,'message_id':12345,'token':token.hex(),'uri_path':'set_kvp','json':{'0x1210':'2'}})
        self.assertFalse(any(report[3+report[1]:]))
    def test_assumed_pcm_levels(self):
        if watch.np is None:self.skipTest('numpy not installed')
        self.assertEqual(watch.level_s24le(bytes(6)),(2,0,0.0))
        n,peak,squares=watch.level_s24le(bytes.fromhex('ffff7f000080'))
        self.assertEqual((n,peak),(2,8388608))
        self.assertEqual(squares,float(8388607**2+8388608**2))
    def test_no_arbitrary_settings(self):
        for resource,preset in [('set_kvp','0'),('set_kvp','16'),('reset','2'),('set_kvp','4"}')]:
            with self.assertRaises(ValueError):make_request(resource,3,b'12345678',preset)
    def test_snapshot_guards(self):
        self.assertEqual(recovery_plan(self.snapshot)['original'],'2')
        for resource,key,value in [('Inf','170','unknown'),('Inf','150','other'),('GSI','200','0'),('AQG','1210','16'),('AQG','1220','51'),('SHH','800','1'),('Swm','530','1')]:
            s=copy.deepcopy(self.snapshot);s[resource][key]=value
            with self.assertRaises(ValueError):recovery_plan(s)
    def test_restore_after_uncertain_write(self):
        class Fake:
            calls=[]
            def request(self,resource,preset=None):
                self.calls.append((resource,preset))
                if len(self.calls)==1:raise TimeoutError('lost ACK after successful write')
        client=Fake()
        with self.assertRaises(TimeoutError):refresh_eq(client,{'temporary':'1','original':'2'},lambda _:None)
        self.assertEqual(client.calls,[('set_kvp','1'),('set_kvp','2')])
    def test_restore_after_wrong_readback(self):
        class Fake:
            def __init__(self):self.calls=[]
            def request(self,resource,preset=None):
                self.calls.append((resource,preset));return {'1210':'4'}
        client=Fake()
        with self.assertRaises(RuntimeError):refresh_eq(client,{'temporary':'1','original':'2'},lambda _:None)
        self.assertEqual(client.calls[-1],('set_kvp','2'))

if __name__=='__main__':unittest.main()
