"""Stealth 700 PC Gen 3 TX and RX master 6.163.1646.0. Offline Thumb branch tests only.
No device access or firmware writes. Synthetic RAM and event order.
Run with python -B offline_check.py from this folder. Prints JSON.
"""
from pathlib import Path
import sys, json, struct, hashlib
root=Path(__file__).resolve().parent
sys.path.insert(0,str(root.parent.parent/'tools'/'python-libs'))
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0 as R0,UC_ARM_REG_R1 as R1,UC_ARM_REG_R2 as R2,UC_ARM_REG_SP as SP,UC_ARM_REG_LR as LR,UC_ARM_REG_PC as PC
image=(root.parent/'sections'/'tx_cm4.bin').read_bytes()
digest=hashlib.sha256(image).hexdigest()
assert digest=='654137a655e2fbbdc438b882453d3fc3faa7ecf9e0ece26362998458ceda0781'
rx=(root.parent/'sections'/'rx_master_cm4.bin').read_bytes()
rxdigest=hashlib.sha256(rx).hexdigest()
assert rxdigest=='f65d39769a6fa3335a87523826b6ae29cda111f8525bc2d4d13232d8ae421e96'
B=0x80b1000
END=0x07ff0000
DATA=0x142a0000
HANDLE=0x135
AIR=0x58
names={0x80d9360:'routing filter',0x80dd30c:'dispatcher',0x8129e68:'bridge',0x80ff9ac:'AT parser',0x810ff4c:'BTULL handler',
       0x8111934:'unmute request',0x8110b94:'unmute by radio handle',
       0x8110654:'queue command',0x81a7184:'build unmute',0x8118ab0:'stop helper',
       0x8118998:'play helper',0x81129a4:'state 6 callback helper'}
names.update({0x81623f8:'unmute request',0x8161658:'unmute by radio handle',
    0x8161118:'queue command',0x81d5510:'build unmute',0x8169174:'stop helper',
    0x816905c:'play helper',0x8163468:'state 6 callback helper',
    0x8113e60:'dongle callback',0x816454c:'headset callback'})
class VM:
    def __init__(self,receiver=False):
        self.rx=receiver
        self.air=AIR
        m=self.m=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
        base,data=(0x8133000,rx) if receiver else (B,image)
        m.mem_map(base,len(data)); m.mem_write(base,data)
        m.mem_protect(base,len(data),5) # read and execute only
        m.mem_map(0x14200000,0x100000); m.mem_map(END,4096)
        if receiver:
            m.mem_write(0x142017e0,data[0x8280b9c-base:0x8280b9c-base+0x4044-0x17e0])
        else:
            m.mem_write(0x142016b8,data[0x81cb030-B:0x81ce114-B])
        self.trace=[]
        self.alloc=DATA+0x1000
        self.role=0x1422f100 if receiver else 0x1422bc3c
        self.linkptr=self.role+72
        self.slot=0x1422f384 if receiver else 0x1422bfd0
        self.radio=0x1422f0d4 if receiver else 0x1422bc10
        m.hook_add(UC_HOOK_CODE,self.hook)
        # Execute actual caller, role selection and callback registration up to common setup.
        if receiver: self.run(0x81ac66a,end=0x8164bce)
        else: self.run(0x8131e40,end=0x8114112)
        assert self.get(self.role)==(1 if receiver else 2)
        assert self.get(self.slot,4)==(0x816454d if receiver else 0x8113e61)
        self.put(self.role+1,2) # synthetic submode
        self.put(self.role+6,1) # existing group
        self.put(self.role+64,HANDLE,2)
        self.put(self.linkptr+2,HANDLE,2)
        self.put(self.linkptr+128+2,0xffff,2)
        self.put(self.radio,self.air,2)
        self.put(self.radio+2,HANDLE,2)
        self.put(self.radio+5,4)
        if receiver:
            self.put(0x1422f0b9,1)
            self.put(0x1422f0c5,1)
            self.put(0x1422f0cc,0x8165ac5,4)
    def put(self,a,v,n=1): self.m.mem_write(a,v.to_bytes(n,'little'))
    def get(self,a,n=1): return int.from_bytes(self.m.mem_read(a,n),'little')
    def hook(self,m,a,size,_):
        x,y,z=[m.reg_read(r) for r in (R0,R1,R2)]
        assert (self.rx and a>=0x8133000) or not self.rx
        if a in names: self.trace.append(names[a])
        val=0
        if a in (0x81e6d54,0x814a7a4,0x8198210,0x8168e44,0x825fcc8,0x825eef8,0x81eb750,0x81eb760,
                 0x81b0e70,0x81b0e60,0x81b0d50,0x80dd2c8,0x80ff5fc,0x814f1a0,0x814f1b0,
                 0x80d87e4,0x80ff57a,0x8117c2a,0x81684a6): pass # logs, locks, free
        elif a==0x8192bd8: val=0 # no competing audio owner
        elif a==0x8192a00: val=DATA+0x800
        elif a in (0x8125e60,0x81ab568): self.trace.append('application event '+str(x))
        elif a in (0x811a1ac,0x811ab78): self.trace.append('end of callback')
        elif a==0x80d770c:
            # Deliver the fixed logical message in lieu of a USB/MUX queue.
            assert y==5
            n=self.get(z+4,4)
            assert 0<n<=59
            m.mem_write(self.get(z,4),bytes(m.mem_read(DATA,n)))
            self.put(x,n,4)
            val=1
        elif a in (0x80d87c8,0x80ff560,0x8117c10,0x816848c):
            val=self.alloc
            self.alloc+=(x+7)&~7
            assert self.alloc<DATA+0x10000
        elif a in (0x81b14d0,0x816843c):
            assert z<4096
            m.mem_write(x,bytes(m.mem_read(y,z)))
            val=x
        elif a in (0x8133ec8,0x81cfb28,0x8117c32,0x81684ae):
            assert z<4096
            m.mem_write(x,bytes([y])*z)
            val=x
        elif a==0x80ff994: self.trace.append('AT response flag '+str(self.get(x+1028,4)))
        elif a==0x81002b8: self.trace.append('AT error output')
        elif a in (0x81a6bd8,0x81d4f64):
            assert x==self.air
            val=1 # assume a valid controller record
        elif a in (0x813a39c,0x81d67f8):
            op=self.get(x,2)
            assert (op,self.get(x+2)) in ((0xfe0a,2),(0xfe05,17))
            assert self.get(self.get(x+3,4),2)==self.air
            self.trace.append(f'{op:04X} controller boundary')
        elif a in (0x81686d0,0x81686dc,0x81687b0,0x816876c,0x8168de8): pass # synthetic format values
        elif a==0x81982b8: self.trace.append('DSP start submission')
        elif a in (0x8183fd0,0x81984d8,0x8184038): self.trace.append('audio service '+hex(a))
        elif a in (0x80f8de0,0x8192b78): self.trace.append('audio backend action '+str(y))
        elif a in (0x80f8d98,0x8192b30): self.trace.append('audio backend prepare')
        else: return
        m.reg_write(R0,val)
        m.reg_write(PC,m.reg_read(LR))
    def run(self,addr,x=0,y=0,z=0,end=END):
        self.trace=[]
        m=self.m
        for r,v in [(SP,0x142fe000),(LR,END|1),(R0,x),(R1,y),(R2,z)]: m.reg_write(r,v)
        try:
            m.emu_start(addr|1,end,count=90000)
            assert m.reg_read(PC)==end
        except Exception:
            print(hex(addr),hex(m.reg_read(PC)),hex(m.reg_read(LR)),self.trace,file=sys.stderr)
            raise
        return dict(lower=self.get(self.radio+5),channel=self.get(self.linkptr),stream=self.get(self.role+12),
                    active=self.get(self.linkptr+54 if self.rx else 0x1422bdc1),trace=self.trace)
    def playback(self):
        self.m.mem_write(DATA,struct.pack('<II',1,0))
        if self.rx:
            self.m.mem_write(DATA,bytes([5,0,8,37]))
            return self.run(0x81698f4,DATA)
        return self.run(0x811ae34,0)
    def link(self,event):
        self.m.mem_write(DATA,struct.pack('<IHBx',0,HANDLE,1))
        return self.run(0x8165ac4 if self.rx else 0x81152b4,event,DATA)
    def radio_event(self,n):
        self.m.mem_write(DATA+0x100,struct.pack('<BH',0,self.air)+bytes(14)+bytes([1,0]))
        return self.run(0x81625e4,0x78000000+n,0,DATA+0x100)
    def receiver_cycle(self,order):
        # Single synthetic channel with a retained peer record.
        self.put(self.linkptr,4)
        self.put(self.linkptr+37,1)
        self.put(self.radio,self.air,2)
        self.put(self.radio+2,HANDLE,2)
        self.put(self.radio+5,2)
        self.put(0x1422f0b9,1)
        steps={'created':self.radio_event(2)}
        assert steps['created']['channel']==6 and 'FE05 controller boundary' in steps['created']['trace']
        for k in order:
            if k=='backend':
                self.m.mem_write(DATA,struct.pack('<III',0,0,DATA+0x800))
                steps[k]=self.run(0x81698f4,DATA)
                assert 'DSP start submission' in steps[k]['trace']
            elif k=='ready': steps[k]=self.radio_event(11)
            elif k=='started': steps[k]=self.playback()
        assert steps[order[-1]]['channel']==7 and steps[order[-1]]['stream']==3
        assert steps[order[-1]]['active']==1
        # Simulate completions only for operations actually submitted.
        if 'FE0A controller boundary' in steps['started']['trace']:
            steps['completion_1']=self.radio_event(15)
            if 'FE0A controller boundary' in steps['completion_1']['trace']:
                steps['completion_2']=self.radio_event(15)
        assert self.get(0x1422f0d0,4)==0
        return steps
def count_ops(steps):
    return sum(v['trace'].count('FE0A controller boundary') for v in steps.values())
def replay():
    out={}
    for first in (False,True):
        v=VM()
        v.put(v.linkptr,6)
        steps={}
        for k in (['started','ready'] if first else ['ready','started']):
            steps[k]=v.playback() if k=='started' else v.link(2)
        assert count_ops(steps)==0 and steps[k]['stream']==3
        out['dongle_'+('audio_first' if first else 'ready_first')]=steps
    orders=[('ready','backend','started'),('backend','ready','started'),('backend','started','ready')]
    for order in orders:
        v=VM(True)
        v.put(0x1422f38f,1)
        warm=v.receiver_cycle(orders[1])
        assert count_ops(warm)==2
        loss=v.radio_event(3)
        assert 'stop helper' in loss['trace'] and 'audio backend action 3' in loss['trace']
        v.m.mem_write(DATA,bytes([5,0,0,3]))
        stop=v.run(0x81698f4,DATA)
        assert stop['active']==0 and stop['stream']==0
        v.air=AIR+1 # change the lower radio handle on reconnect
        steps=v.receiver_cycle(order)
        expected=0 if order[-1]=='ready' else 2
        assert count_ops(steps)==expected
        out['headset_'+'_'.join(order)]=dict(baseline=warm,loss=loss,stop=stop,
            reconnect=steps,unmute_submissions=count_ops(steps))
    return out
def matrix():
    # Change just event order. Probe a delayed repeat of the same ready indication
    # and one repeated playback indication separately, after the base measurement.
    rows=[]
    for submode in (2,5):
        for changed in (False,True):
            for early in (False,True):
                v=VM(True)
                v.put(v.role+1,submode)
                v.put(0x1422f38f,1)
                assert count_ops(v.receiver_cycle(('backend','ready','started')))==2
                v.radio_event(3)
                v.m.mem_write(DATA,bytes([5,0,0,3]))
                assert v.run(0x81698f4,DATA)['stream']==0
                if changed: v.air=AIR+1
                events=('backend','started','ready') if early else ('backend','ready','started')
                steps=v.receiver_cycle(events)
                repeated_ready=v.radio_event(11)
                repeated_audio=v.playback()
                assert count_ops(steps)==(0 if early else 2)
                assert 'unmute request' not in repeated_ready['trace']
                assert 'FE0A controller boundary' in repeated_audio['trace']
                rows.append(dict(synthetic_submode=submode,changed_radio_handle=changed,
                    audio_first=early,submissions=count_ops(steps),
                    extra_ready=repeated_ready,extra_playback=repeated_audio))
    return rows
def route():
    results={}
    for case in ('valid','no bridge','no AT registration','no handle match'):
        v=VM()
        if case!='no bridge': v.run(0x812a2c4)
        if case!='no AT registration': v.run(0x8110498)
        # Fixed emulator input, already past the USB transport. No HID framing.
        line=b'AT+BTULL=unmute_air_cis,'+format(HANDLE if case!='no handle match' else 0x777,'x').encode()
        v.m.mem_write(DATA,struct.pack('<BBHH',5,90,len(line)+2,3986)+line)
        v.run(0x80d9448) # install actual routing filter
        v.run(0x80c7e78,0) # local destination as in existing diagnostic captures
        node,ev,packet=DATA+0x200,DATA+0x300,DATA+0x400
        v.put(0x14227860,node,4)
        v.put(node+4,5)
        v.put(node+8,5,4)
        v.put(ev+2,5)
        v.put(ev+4,packet,4)
        v.put(packet,5,4)
        v.put(packet+4,len(line)+6,4)
        results[case]=v.run(0x80d7994,ev)['trace']
    assert 'FE0A controller boundary' in results['valid']
    assert results['no bridge']==['routing filter','dispatcher']
    assert 'BTULL handler' not in results['no AT registration']
    assert 'FE0A controller boundary' not in results['no handle match']
    assert results['no handle match'][-1]==results['valid'][-1]=='AT response flag 64'
    return results
if __name__=='__main__':
    print(json.dumps(dict(tx_sha256=digest,rx_sha256=rxdigest,sequence=replay(),routing=route(),controls=matrix()),indent=2))

