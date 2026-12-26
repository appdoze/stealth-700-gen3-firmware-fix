"""Bounded metadata-only routing check; retain only our tagged headset identity.

Windows and USBPcap addresses can differ on this installation. Observe the root
for <=12 seconds with snaplen 256, send one normal Inf GET through exact headset
HID identity, and retain only its matching token/identity. No packet/audio file.
"""
from pathlib import Path
import sys,json,struct,subprocess,threading,time,secrets
from datetime import datetime,timezone
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from stealth_recovery import HidWriter, make_request

token=secrets.token_bytes(8); mid=secrets.randbelow(32768)+32768
done=threading.Event(); state={'matches':[],'records_seen':0,'errors':[]}
writer=HidWriter()
proc=subprocess.Popen([r'C:\Program Files\USBPcap\USBPcapCMD.exe','-d',r'\\.\USBPcap1','-A',
                       '-s','256','-b','65536','-o','-'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                      stderr=subprocess.PIPE,creationflags=subprocess.CREATE_NO_WINDOW)

def exact(n):
    out=bytearray()
    while len(out)<n:
        part=proc.stdout.read(n-len(out))
        if not part:return None
        out.extend(part)
    return bytes(out)

def observe():
    try:
        header=exact(24)
        if not header or header[:4]!=bytes.fromhex('d4c3b2a1'):raise RuntimeError('Invalid capture header')
        buffers={}
        while ph:=exact(16):
            sec,usec,size,original=struct.unpack('<IIII',ph)
            if not 27<=size<=256:raise RuntimeError('Unexpected record size')
            raw=exact(size)
            if raw is None:break
            state['records_seen']+=1
            hlen,irp,status,fn,info,bus,address,ep,typ,length=struct.unpack_from('<HQIHBHHBBI',raw)
            if irp==0 or typ!=2 or hlen<28 or hlen+length>len(raw):continue
            payload=raw[hlen:hlen+length]; report=None
            if raw[27]==0 and payload[:8]==bytes.fromhex('2109060203003e00'):
                report=payload[8:]; direction='out'
            elif raw[27]==3 and ep==0x80 and len(payload)==62 and payload[0]==7:
                report=payload; direction='in'
            if report is None or len(report)<3 or not 0<report[1]<=len(report)-3:continue
            chunk=report[3:3+report[1]]
            key=(bus,address,direction)
            if token in chunk and chunk[:1]==b'\x05' and chunk[4:6]==b'\x02\x99':
                buffers[key]=bytearray()
                state['matches'].append({'bus':bus,'driver_address':address,'direction':direction,
                    'utc':datetime.fromtimestamp(sec+usec/1e6,timezone.utc).isoformat(),'message_type':chunk[1]})
            if key not in buffers:continue
            buffers[key].extend(chunk)
            message=buffers[key]
            if len(message)>4096:raise RuntimeError('Unexpected tagged response size')
            if len(message)<6 or len(message)<4+int.from_bytes(message[2:4],'little'):continue
            if direction=='in':
                pos=message.find(b'\xff',18)
                body=json.loads(message[pos+1:])
                if body.get('OR')!='Inf':raise RuntimeError('Unexpected tagged resource')
                kvp=body['KVP']
                if kvp.get('140','').lower()!='10f5' or kvp.get('150','').lower()!='2262':
                    raise RuntimeError('Tagged response has wrong transmitter identity')
                state['identity']={k:kvp.get(k) for k in ('100','110','130','140','150','170')}
                state.update(bus=bus,driver_address=address)
                done.set()
            del buffers[key]
    except Exception as error:
        state['errors'].append(str(error));done.set()

thread=threading.Thread(target=observe,daemon=True); thread.start()
try:
    time.sleep(1)
    writer.write(make_request('Inf',mid,token))
    done.wait(11)
finally:
    writer.close()
    if proc.poll() is None:proc.terminate()
    proc.wait(timeout=5);thread.join(timeout=5)
    stderr=proc.stderr.read().decode(errors='replace')
    if stderr:state['capture_stderr']=stderr[:500]
    state['checked_utc']=datetime.now(timezone.utc).isoformat()
    state['success']='identity' in state and not state['errors']
    state['scope']='12-second maximum root observation, snaplen256. Only our tagged headset Inf identity retained; no raw USB, personal audio or other device payload saved.'
    (ROOT/'analysis/current-capture-route.json').write_text(json.dumps(state,indent=2)+'\n')
    print(json.dumps(state,indent=2))
if not state['success']:raise SystemExit(1)
