"""Bounded read-only TX diagnostics. Defaults to offline preview; --run reads device.

Requires a current passive watch and Swarm's normal HID polling. No HID input
handle, memory writes, firmware updates, sleep commands or arbitrary addresses.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import struct
import time
from stealth_diagnostic_protocol import FIELDS, IDENTITY, FLASH_BASE, FIRMWARE_SHA256, make_read
from headset_state import classify_tx, summarize
from stealth_recovery import HidWriter, ObservedClient, ROOT, now


class Reader(ObservedClient):
    def __init__(self,writer,output):
        self.bootstrap=True
        super().__init__(writer,output)
        self.last_request=0
        self.verified=False

    def check_watch(self):
        try:
            for attempt in range(6):
                try:
                    return super().check_watch()
                except PermissionError:
                    # Windows can briefly deny a read during atomic heartbeat
                    # replacement. Retry that file read only, never a device command.
                    if attempt==5: raise
                    time.sleep(.05)
        except RuntimeError as error:
            if not self.bootstrap or str(error)!='Monitor has not recognized the headset yet':
                raise
            # Idle Swarm can have no traffic yet. Permit ONLY the ordinary Inf
            # bootstrap after an independent fresh tagged VID/PID/address proof.
            route=json.loads((ROOT/'analysis/current-capture-route.json').read_text())
            status=json.loads((self.watch/'status.json').read_text())
            age=time.time()-datetime.fromisoformat(route['checked_utc']).timestamp()
            if not (0<=age<180 and route['success'] and route['identity']['150'].lower()=='2262'
                    and status['usbpcap_number']==route['bus']
                    and status['driver_address']==route['driver_address']):
                raise RuntimeError('Fresh tagged capture-route identity required for idle Inf bootstrap')

    def read(self,name):
        if not self.verified and name not in IDENTITY:
            raise RuntimeError('Code identity must be verified before reading RAM')
        self.check_watch()
        time.sleep(max(0,0.1-(time.monotonic()-self.last_request)))
        report=make_read(name)
        with self.events.open('rb') as stream:
            stream.seek(0,2)
            sent=now()
            self.record({'read_request':name,'address':hex(FIELDS[name]),'width':4,'sent_utc':sent})
            self.last_request=time.monotonic()
            self.writer.write(report)
            pending=b''
            while time.monotonic()-self.last_request<5:
                pending+=stream.read()
                while b'\n' in pending:
                    line,pending=pending.split(b'\n',1)
                    entry=json.loads(line)
                    result=entry.get('diagnostic_read')
                    if not result:
                        continue
                    if result.get('read_error'):
                        self.record({'read_rejected':entry})
                        raise RuntimeError(f'Diagnostic read rejected: {result}')
                    if result.get('field')!=name:
                        continue
                    if datetime.fromisoformat(entry['utc'])<datetime.fromisoformat(sent):
                        continue
                    self.record({'read_response':entry})
                    return {'field':name,'value':result['value'],'sent_utc':sent,'response_utc':entry['utc']}
                time.sleep(.025)
        raise TimeoutError(f'No validated response for {name}; no retry or alternate command sent')

    def verify(self,image):
        info=self.request('Inf')
        self.bootstrap=False
        if info.get('140','').lower()!='10f5' or info.get('150','').lower()!='2262' or info.get('170')!='6.163.1646.0':
            raise RuntimeError(f'Device/firmware identity mismatch: {info}')
        self.wait_for_recognition()
        results=[]
        for name,address in IDENTITY.items():
            result=self.read(name)
            expected=struct.unpack_from('<I',image,address-FLASH_BASE)[0]
            if result['value']!=expected:
                raise RuntimeError(f'Unexpected code word for {name}; RAM reads prohibited')
            result['matches_packaged_code']=True
            results.append(result)
        self.verified=True
        return {'info':info,'code_reads':results}

    def wait_for_recognition(self):
        # Control events are flushed before the monitor publishes its next
        # one-second heartbeat. Wait for that file update, without another GET.
        deadline=time.monotonic()+2.5
        while True:
            try:
                self.check_watch()
                return
            except RuntimeError as error:
                if str(error)!='Monitor has not recognized the headset yet' or time.monotonic()>=deadline:
                    raise
                time.sleep(.05)

    def snapshot(self):
        rows=[]
        values={}
        def read(name):
            row=self.read(name); rows.append(row); values[name]=row['value']; return row['value']
        read('app_mode_active')
        read('app_requested_flags')
        handle=read('app_handle')&255
        decoded={'app_active':(values['app_mode_active']>>24)&255,
                 'app_requested':values['app_requested_flags']&255,
                 'app_flags':hex(values['app_requested_flags']>>16),
                 'app_handle':handle if handle<128 else handle-256}
        if handle!=255:
            if not 0<=handle<16:
                raise RuntimeError(f'Unexpected upper instance {handle}; no indexed read issued')
            upper=read(f'upper_{handle}_state_handle')
            scenario=read(f'upper_{handle}_scenario')
            lower=(upper>>8)&255
            decoded.update(upper_state=upper&255,lower_handle=lower,
                           scenario=scenario&255,subcase=(scenario>>8)&255)
            if not 0<=lower<20:
                raise RuntimeError(f'Unexpected lower handle {lower}; no indexed read issued')
            decoded['lower_state']=read(f'lower_{lower}_state')&255
        for name in ('usb_forward_callback','usb_buffered_bytes','audio_queue_pointer','heap_available_bytes'):
            value=read(name)
            decoded[name]=hex(value) if 'pointer' in name or 'callback' in name else value
        end=read('app_requested_flags')
        decoded['app_flags_end']=hex(end>>16)
        decoded['app_requested_end']=end&255
        decoded['classification']=classify_tx(decoded)
        return {'started_utc':rows[0]['sent_utc'],'finished_utc':rows[-1]['response_utc'],
                'decoded':decoded,'reads':rows,
                'limits':'Sequential non-atomic reads; stream may transition between reads. RACE requests themselves allocate memory and touch the firmware sleep-lock activity path. No audibility inference.'}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run',action='store_true')
    parser.add_argument('--samples',type=int,default=1)
    parser.add_argument('--interval',type=float,default=1)
    args=parser.parse_args()
    if not 1<=args.samples<=30 or not .5<=args.interval<=10:
        parser.error('Bounds: 1..30 samples, 0.5..10 seconds between completed snapshots')
    image=(ROOT/'analysis/sections/tx_cm4.bin').read_bytes()
    assert hashlib.sha256(image).hexdigest()==FIRMWARE_SHA256
    # Static dispatcher registration, checked separately against original code.
    assert struct.unpack_from('<HHI',image,0x081b6ccc-FLASH_BASE)==(0x200,0x201,0x080defdd)
    if not args.run:
        print(json.dumps({'mode':'offline preview','firmware_sha256':FIRMWARE_SHA256,
                          'identity':{k:hex(v) for k,v in IDENTITY.items()},
                          'snapshot_samples':args.samples,'no_device_opened':True},indent=2)); return
    output=ROOT/'evidence'/datetime.now().strftime('%Y%m%d_%H%M%S_%f_internal_state')
    output.mkdir(parents=True)
    writer=None
    result={'started_utc':now(),'snapshots':[],'success':False,'settings_changed':False}
    try:
        writer=HidWriter()
        client=Reader(writer,output/'transactions.json')
        result['passive_watch_directory']=str(client.watch)
        result['identity']=client.verify(image)
        for index in range(args.samples):
            if index: time.sleep(args.interval)
            row=client.snapshot()
            result['snapshots'].append(row)
            (output/'result.json').write_text(json.dumps(result,indent=2)+'\n')
            print(json.dumps({'sample':index,**row['decoded']}),flush=True)
        result['summary']=summarize(result['snapshots'], 'tx')
        result['success']=True
        print(f"Transmitter summary: {result['summary']} ({args.samples} samples)", flush=True)
    except Exception as error:
        result['error']=str(error)
        raise
    finally:
        if writer: writer.close()
        result['finished_utc']=now()
        (output/'result.json').write_text(json.dumps(result,indent=2)+'\n')
        print(f'Evidence: {output}',flush=True)


if __name__=='__main__': main()
