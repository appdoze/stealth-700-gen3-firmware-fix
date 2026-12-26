"""One-shot, observed-protocol EQ recovery. No firmware or arbitrary commands.

Swarm must keep polling the HID input queue. This helper only WRITES requests;
responses are taken from the passive USB monitor, never stolen from Swarm.
The default action reads settings and previews; --apply changes two presets.
"""
import argparse
import ctypes as C
from ctypes import wintypes as W
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import struct
import time

ROOT = Path(__file__).resolve().parent
PRESETS = {
    '1': ('Signature Sound', [0]*10),
    '2': ('Bass Boost', [50,50,35,0,0,0,0,0,0,0]),
    '3': ('Bass & Treble Boost', [50,50,35,0,0,0,30,50,50,50]),
    '4': ('Vocal Boost', [0,0,20,35,35,35,20,0,0,0]),
}
READ_RESOURCES = {'index', 'Inf', 'GSI', 'AQG', 'SHH', 'Swm'}


def now():
    return datetime.now(timezone.utc).isoformat()


def make_request(resource, message_id, token, preset=None):
    if len(token) != 8 or not 0 <= message_id <= 65535:
        raise ValueError('Invalid CoAP token or message ID')
    if preset is None:
        if resource not in READ_RESOURCES:
            raise ValueError('Read resource is not allowlisted')
        method, path, body = 1, resource.encode('ascii'), b''
    else:
        if resource != 'set_kvp' or preset not in PRESETS:
            raise ValueError('Only built-in game EQ presets may be written')
        method, path = 3, b'set_kvp'
        body = b'\xff' + json.dumps({'0x1210':preset}, separators=(',', ':')).encode('ascii')
    payload = bytes([0x48, method]) + message_id.to_bytes(2,'big') + token + bytes([0xb0+len(path)]) + path + body
    race = bytes([5,0x5a]) + struct.pack('<HH',len(payload)+2,0x9902) + payload
    if len(race) > 59:
        raise ValueError('Request would require multiple HID writes')
    return bytes([6,len(race),0])+race+bytes(59-len(race))


def recovery_plan(snapshots):
    info = snapshots['Inf']
    if info.get('140','').lower() != '10f5' or info.get('150','').lower() != '2262' or info.get('170') != '6.163.1646.0':
        raise ValueError('Unexpected transmitter identity or firmware; no settings changed')
    if snapshots['GSI'].get('200') != '1':
        raise ValueError('Headset does not report connected; no settings changed')
    aqg = snapshots['AQG']
    original = aqg.get('1210')
    if original not in PRESETS:
        raise ValueError('Custom/unknown preset: use the normal Swarm EQ control')
    name, gains = PRESETS[original]
    # Avoid replacing user-customized coefficients under a built-in preset ID.
    for band, expected in enumerate(gains):
        if int(aqg.get(format(0x1220+0x10*band,'x'), '9999')) != expected:
            raise ValueError('EQ gains do not match the built-in preset; no settings changed')
    if any(snapshots['SHH'].get(k) != '0' for k in ('800','830')) or snapshots['Swm'].get('530') != '0':
        raise ValueError('Superhuman Hearing is enabled or unknown; no settings changed')
    alternate = '1' if original != '1' else '2'
    return {'original':original, 'original_name':name, 'temporary':alternate,
            'temporary_name':PRESETS[alternate][0],
            'note':'One EQ change and restore; normal firmware setting writes, not a firmware flash. Audible recovery needs user confirmation.'}


class HidWriter:
    """Write-only handle, exact VID/PID/interface/usage/report-length checks."""
    def __init__(self):
        if os.name != 'nt':
            raise RuntimeError('Windows required')
        self.k = C.WinDLL('kernel32', use_last_error=True)
        self.hid = C.WinDLL('hid', use_last_error=True)
        self.setup = C.WinDLL('setupapi', use_last_error=True)
        P, D, H = C.c_void_p, W.DWORD, W.HANDLE
        signatures = [
            (self.k,'CreateFileW',[W.LPCWSTR,D,D,P,D,D,H],H),
            (self.k,'CloseHandle',[H],W.BOOL),
            (self.k,'CreateEventW',[P,W.BOOL,W.BOOL,W.LPCWSTR],H),
            (self.k,'CreateMutexW',[P,W.BOOL,W.LPCWSTR],H),
            (self.k,'ReleaseMutex',[H],W.BOOL),
            (self.k,'WriteFile',[H,P,D,C.POINTER(D),P],W.BOOL),
            (self.k,'WaitForSingleObject',[H,D],D),
            (self.k,'GetOverlappedResult',[H,P,C.POINTER(D),W.BOOL],W.BOOL),
            (self.k,'CancelIoEx',[H,P],W.BOOL),
            (self.hid,'HidD_GetHidGuid',[P],None),
            (self.hid,'HidD_GetAttributes',[H,P],C.c_ubyte),
            (self.hid,'HidD_GetPreparsedData',[H,C.POINTER(P)],C.c_ubyte),
            (self.hid,'HidD_FreePreparsedData',[P],C.c_ubyte),
            (self.hid,'HidP_GetCaps',[P,P],C.c_long),
            (self.setup,'SetupDiGetClassDevsW',[P,W.LPCWSTR,H,D],H),
            (self.setup,'SetupDiEnumDeviceInterfaces',[H,P,P,D,P],W.BOOL),
            (self.setup,'SetupDiGetDeviceInterfaceDetailW',[H,P,P,D,C.POINTER(D),P],W.BOOL),
            (self.setup,'SetupDiDestroyDeviceInfoList',[H],W.BOOL),
        ]
        for lib,name,args,ret in signatures:
            fn=getattr(lib,name); fn.argtypes=args; fn.restype=ret
        self.mutex=self.k.CreateMutexW(None,False,'Local\\Stealth700EqRecovery')
        if not self.mutex:
            raise C.WinError(C.get_last_error())
        if self.k.WaitForSingleObject(self.mutex,0) not in (0,0x80):
            self.k.CloseHandle(self.mutex); self.mutex=None
            raise RuntimeError('Another recovery helper is running; no settings changed')
        guid=C.create_string_buffer(16)
        self.hid.HidD_GetHidGuid(guid)
        devices=self.setup.SetupDiGetClassDevsW(guid,None,None,0x12)
        invalid=C.c_void_p(-1).value
        if devices == invalid:
            raise C.WinError(C.get_last_error())
        matches=[]
        try:
            for index in range(512):
                interface=C.create_string_buffer(32 if C.sizeof(P)==8 else 28)
                struct.pack_into('<I',interface,0,len(interface))
                if not self.setup.SetupDiEnumDeviceInterfaces(devices,None,guid,index,interface):
                    if C.get_last_error()==259:
                        break
                    raise C.WinError(C.get_last_error())
                needed=D()
                self.setup.SetupDiGetDeviceInterfaceDetailW(devices,interface,None,0,C.byref(needed),None)
                if not 8 <= needed.value <= 65536:
                    raise RuntimeError('Invalid HID path size')
                detail=C.create_string_buffer(needed.value)
                struct.pack_into('<I',detail,0,8 if C.sizeof(P)==8 else 6)
                if not self.setup.SetupDiGetDeviceInterfaceDetailW(devices,interface,detail,needed,None,None):
                    raise C.WinError(C.get_last_error())
                path=C.wstring_at(C.addressof(detail)+4)
                if 'vid_10f5&pid_2262&mi_03&col02' in path.lower():
                    matches.append(path)
        finally:
            self.setup.SetupDiDestroyDeviceInfoList(devices)
        if len(matches)!=1:
            raise RuntimeError(f'Expected exactly one matching transmitter HID collection, found {len(matches)}')
        self.path=matches[0]
        self.handle=self.k.CreateFileW(self.path,0x40000000,3,None,3,0x40000000,None)
        if self.handle == invalid:
            self.handle=None
            raise C.WinError(C.get_last_error())
        try:
            attrs=C.create_string_buffer(12); struct.pack_into('<I',attrs,0,12)
            if not self.hid.HidD_GetAttributes(self.handle,attrs):
                raise C.WinError(C.get_last_error())
            if struct.unpack_from('<HH',attrs,4)!=(0x10f5,0x2262):
                raise RuntimeError('HID identity mismatch')
            prep=P()
            if not self.hid.HidD_GetPreparsedData(self.handle,C.byref(prep)):
                raise C.WinError(C.get_last_error())
            try:
                caps=C.create_string_buffer(64)
                if self.hid.HidP_GetCaps(prep,caps)!=0x110000:
                    raise RuntimeError('Cannot get HID capabilities')
                usage,page,inlen,outlen,featurelen=struct.unpack_from('<5H',caps)
                self.caps={'usage':usage,'usage_page':page,'input_bytes':inlen,'output_bytes':outlen,'feature_bytes':featurelen}
                if page!=0xff13 or outlen!=62:
                    raise RuntimeError('HID report layout does not match inspected firmware')
            finally:
                self.hid.HidD_FreePreparsedData(prep)
        except BaseException:
            self.close(); raise

    def write(self, report):
        if len(report)!=62 or report[0]!=6:
            raise ValueError('Invalid HID report')
        class Overlapped(C.Structure):
            _fields_=[('Internal',C.c_size_t),('InternalHigh',C.c_size_t),('Offset',W.DWORD),('OffsetHigh',W.DWORD),('hEvent',W.HANDLE)]
        event=self.k.CreateEventW(None,True,False,None)
        if not event:
            raise C.WinError(C.get_last_error())
        ov=Overlapped(); ov.hEvent=event
        buffer=C.create_string_buffer(report); written=W.DWORD()
        try:
            ok=self.k.WriteFile(self.handle,buffer,len(report),C.byref(written),C.byref(ov))
            if not ok:
                if C.get_last_error()!=997:
                    raise C.WinError(C.get_last_error())
                if self.k.WaitForSingleObject(event,1500)!=0:
                    self.k.CancelIoEx(self.handle,C.byref(ov))
                    self.k.GetOverlappedResult(self.handle,C.byref(ov),C.byref(written),True)
                    raise TimeoutError('HID write timed out')
                if not self.k.GetOverlappedResult(self.handle,C.byref(ov),C.byref(written),False):
                    raise C.WinError(C.get_last_error())
            if written.value != 62:
                raise RuntimeError('Incomplete HID output report')
        finally:
            self.k.CloseHandle(event)

    def close(self):
        if getattr(self,'handle',None):
            self.k.CloseHandle(self.handle); self.handle=None
        if getattr(self,'mutex',None):
            self.k.ReleaseMutex(self.mutex)
            self.k.CloseHandle(self.mutex); self.mutex=None


class ObservedClient:
    def __init__(self, writer, output):
        self.writer=writer; self.output=output
        pointer=json.loads((ROOT/'active-dropout-watch.json').read_text(encoding='utf-8-sig'))
        self.watch=Path(pointer['OutputDirectory']).resolve()
        if not self.watch.is_relative_to((ROOT/'evidence').resolve()):
            raise RuntimeError('Monitor path is outside evidence directory')
        self.events=self.watch/'control-events.jsonl'
        self.log=[]
        self.used_ids=set()
        self.check_watch()

    def check_watch(self):
        status=json.loads((self.watch/'status.json').read_text(encoding='utf-8-sig'))
        age=time.time()-datetime.fromisoformat(status['heartbeat_utc']).timestamp()
        if not status['running'] or age>5 or (self.watch/'stop.request').exists():
            raise RuntimeError('A current passive monitor is required; run start-dropout-watch.ps1 first')
        if not status['validated_endpoint_layout'] and not status.get('recognized_control_protocol'):
            raise RuntimeError('Monitor has not recognized the headset yet')

    def record(self, item):
        self.log.append({'recorded_utc':now(),**item})
        self.output.write_text(json.dumps(self.log,indent=2),encoding='utf-8')

    def request(self, resource, preset=None):
        self.check_watch()
        # Use fresh random identifiers, separate from Swarm's sequential IDs.
        mid=secrets.randbelow(32768)+32768
        while mid in self.used_ids:
            mid=secrets.randbelow(32768)+32768
        self.used_ids.add(mid)
        token=secrets.token_bytes(8)
        report=make_request(resource,mid,token,preset)
        with self.events.open('rb') as stream:
            stream.seek(0,2)
            self.record({'request':resource,'preset':preset,'message_id':mid,'token':token.hex(),'report_hex':report.hex()})
            self.writer.write(report)
            pending=b''; deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                pending+=stream.read()
                while b'\n' in pending:
                    line,pending=pending.split(b'\n',1)
                    entry=json.loads(line)
                    coap=entry.get('coap') or {}
                    if entry.get('direction')=='in' and coap.get('message_id')==mid and coap.get('token')==token.hex():
                        self.record({'response':entry})
                        if coap['code'] not in (67,68,69):
                            raise RuntimeError(f'CoAP request rejected: {coap}')
                        if preset is None:
                            body=coap.get('json') or {}
                            if body.get('OR')!=resource or not isinstance(body.get('KVP'),dict):
                                raise RuntimeError('Unexpected resource readback')
                            return body['KVP']
                        return coap
                time.sleep(.05)
        raise TimeoutError('No matching response observed. Leave Swarm running; no HID input reads were taken from it.')


def refresh_eq(client, plan, pause=time.sleep):
    # Always attempt restoration, including when an ACK is lost after a write.
    try:
        client.request('set_kvp',plan['temporary'])
        pause(.5)
        temporary=client.request('AQG')
        if temporary.get('1210')!=plan['temporary']:
            raise RuntimeError('Temporary preset was not confirmed')
    finally:
        client.request('set_kvp',plan['original'])


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply',action='store_true',help='Perform one temporary EQ change and restore after checked snapshot')
    parser.add_argument('--enumerate',action='store_true',help='Check transmitter HID identity without sending any report')
    args=parser.parse_args()
    output=ROOT/'evidence'/datetime.now().strftime('%Y%m%d_%H%M%S_%f_eq_recovery')
    output.mkdir(parents=True)
    writer=None; client=None
    try:
        writer=HidWriter()
        if args.enumerate:
            print(json.dumps({'path':writer.path,'caps':writer.caps},indent=2)); return 0
        client=ObservedClient(writer,output/'transactions.json')
        snapshots={resource:client.request(resource) for resource in ('Inf','GSI','AQG','SHH','Swm')}
        (output/'before.json').write_text(json.dumps(snapshots,indent=2))
        plan=recovery_plan(snapshots)
        (output/'plan.json').write_text(json.dumps(plan,indent=2))
        print(json.dumps(plan,indent=2),flush=True)
        if not args.apply:
            print('Preview only; no settings changed.'); return 0
        refresh_eq(client,plan)
        time.sleep(.5)
        after={resource:client.request(resource) for resource in ('AQG','SHH','Swm')}
        (output/'after.json').write_text(json.dumps(after,indent=2))
        # Swm/SHH contains runtime fields; compare the fields this operation could alter.
        for resource,keys in [('AQG',list(snapshots['AQG'])),('SHH',['800','830']),('Swm',['530'])]:
            for key in keys:
                if after[resource].get(key)!=snapshots[resource].get(key):
                    raise RuntimeError(f'Setting differs after restore: {resource}/{key}; inspect snapshots')
        client.record({'result':'original_settings_verified','audible_recovery':'requires_user_confirmation'})
        print('EQ refreshed; original preset and checked settings verified. Audible recovery still requires your confirmation.')
        return 0
    except Exception as error:
        (output/'error.txt').write_text(str(error),encoding='utf-8')
        print('Stopped: '+str(error),flush=True)
        return 1
    finally:
        if writer:
            writer.close()
        print('Evidence: '+str(output),flush=True)


if __name__=='__main__':
    raise SystemExit(main())
