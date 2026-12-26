"""Offline RX master EQ experiment. No USB access. All queue and NV writes in memory."""
import struct,sys,hashlib,json,xml.etree.ElementTree as ET
from pathlib import Path
from collections import deque
here=Path(__file__).resolve().parent
base=here.parent/'reconnect-check'
sha=lambda b:hashlib.sha256(b).hexdigest()
assert sha((base/'offline_check.py').read_bytes())=='c1c17d78b29a81da890673d6136749eec4c57c1ac8b1695214ab8e28114e08a9'
sys.path.insert(0,str(base))
from offline_check import VM, DATA, END, AIR, R0,R1,R2,SP,LR,PC,rxdigest,count_ops
from unicorn.arm_const import UC_ARM_REG_R3 as R3, UC_ARM_REG_C1_C0_2,UC_ARM_REG_FPEXC
config=next((here.parents[1]/'firmware-reference/10F5_2264').glob('*/*master*.xml')).read_bytes()
assert sha(config)=='820f742a8e8c5c013e4f84076e90f99c7f6b543f4a50e3dc5c4eab27d1a02604'
defaults={int(n.get('KeyID'),16):bytes.fromhex(n.findtext('Value')[2:]) for n in ET.fromstring(config).iter('NVKey') if n.get('KeyID','').startswith('0x50')}
QDSP,QVOICE,QAUDIO=0x142e0000,0x142e1000,0x142e2000
class EqVM(VM):
    def __init__(self):
        self.eq=False
        super().__init__(True)
        self.m.mem_map(0xe000e000,8192)
        self.m.reg_write(UC_ARM_REG_C1_C0_2,0xf00000)
        self.m.reg_write(UC_ARM_REG_FPEXC,0x40000000)
        self.put(0xe000ed88,0x00f00000,4)
        self.nv=dict(defaults)
        self.nv[0x6000]=bytes([4,1,1,4])
        self.q={QDSP:deque(),QVOICE:deque(),QAUDIO:deque()}
        for p,q in [(0x14238344,QDSP),(0x14237e1c,QVOICE),(0x142329b8,QAUDIO)]:
            self.put(p,q,4)
        self.put(0x14237e20,1)
        self.put(0x142385cd,1)
        self.put(0x14202278,0xffffffff,4)
        self.events=[]
        self.recent=deque(maxlen=12)
        self.shm={}
        self.put(0x1422f38f,1)
        assert count_ops(self.receiver_cycle(('backend','ready','started')))==2
        self.radio_event(3)
        self.m.mem_write(DATA,bytes([5,0,0,3]))
        assert self.run(0x81698f4,DATA)['stream']==0
        self.air=AIR+1
        steps=self.receiver_cycle(('backend','started','ready'))
        assert count_ops(steps)==0 and steps['ready']['stream']==3
        self.muted=0
        self.asset=True
        self.put(0x142332c8,0x142e4000,4)
        self.put(0x14232784,1,4)
        self.put(0x142329e4,DATA+0x40000,4)
        assert self.start_type==14
        self.put(DATA+0x40000+1,self.start_type)
        for i,addr in enumerate([0x81b19c0,0x81a69f8]):
            self.put(0x142329ec+28*i,1)
            self.put(0x142329ec+28*i+24,addr|1,4)
        self.defer_dsp=False
        self.reconnect=steps
        self.eq=True
    def hook(self,m,a,size,_):
        if a==0x81982b8:self.start_type=self.get(m.reg_read(R1))
        if not self.eq: return super().hook(m,a,size,_)
        self.recent.append(hex(a))
        x,y,z,t=[m.reg_read(r) for r in (R0,R1,R2,R3)]
        val=0
        if a in (0x81698f4,0x8168f74,0x816454c,0x81623f8,0x8161658,0x81d5510,0x81d67f8,0x816905c,0x8169174,0x81982b8,0x8161118,0x8192b78,0x8192b30,0x81984d8,0x8184038,0x8183fd0):
            self.events.append(['radio_or_playback',hex(a),x])
        if a==0x81bee78 and not self.q[QDSP]:
            m.reg_write(PC,END)
            return
        if a==0x81beec0:
            self.events.append(['consumer_result',hex(self.get(m.reg_read(SP)+16,4)),x])
        if a==0x81d67f8:self.events.append(['controller',hex(self.get(x,2))])
        if a==0x81b64b8: self.events.append(['prompt_id',x])
        if a==0x81c2354: self.events.append(['bands',*struct.unpack('<10f',m.mem_read(x,40))])
        if a==0x81bdaac: self.events.append(['duck',x])
        if a==0x8198d20: self.events.append(['audio_notice',x])
        if a in (0x825f138,0x825feb8,0x825ede8,0x825ed28,0x825f3b8,0x825fe28,
                 0x81a03a0,0x81a03d0,0x825f5c8): pass
        elif a==0x81b6e14:
            self.put(y,0x7101,2);val=int(self.asset)
        elif a==0x8149d00:
            val=DATA+0x500
            m.mem_write(val+4,b"voice.wav\0")
            self.put(val+44,4096,4)
        elif a==0x8149d3c:val=DATA+0x20000
        elif a==0x825cb5c:val=1
        elif a==0x81a6400:self.events.append(['app_notice',x,y,z,t])
        elif a in (0x8197fe0,0x8197fb0,0x813d1e4,0x819a59c,0x8197918):
            self.events.append(['peripheral_model',hex(a),x])
        elif a==0x81a06a4:self.put(x+42,1)
        elif a==0x8141370:val=DATA+0x30000
        elif a in (0x819c0b0,0x819c0fc,0x81a0948,0x81a0928,0x81a026c,0x8149044,
                   0x81410f8,0x8140ed8,0x813fcc0,0x813f48c,0x8141418):pass
        elif a==0x825f628:
            val=self.alloc
            self.alloc+=(x+7)&~7
            assert self.alloc<DATA+0x20000
        elif a==0x825fc58:
            assert z<=1024
            m.mem_write(x,bytes(m.mem_read(y,z)));val=x
        elif a==0x814e3d8:
            n=self.get(z,4)
            assert x in self.nv and len(self.nv[x])<=n,(hex(x),n)
            m.mem_write(y,self.nv[x]); self.put(z,len(self.nv[x]),4)
        elif a==0x814e404:
            assert x in self.nv and z==len(self.nv[x]),(hex(x),z)
            self.nv[x]=bytes(m.mem_read(y,z))
            self.events.append(['nv_model',hex(x)])
        elif a==0x81c07e0:
            assert x==38
            m.mem_write(y,bytes([self.muted,50])); val=1
        elif a==0x8148748:
            n={QDSP:20,QVOICE:8,QAUDIO:4}[x]
            blob=bytes(m.mem_read(y,n))
            self.q[x].append(blob); val=1
            if x==QDSP:
                _,cmd,db=struct.unpack_from('<IIf',blob)
                self.events.append(['enqueue',hex(cmd),db])
        elif a==0x8148a90:
            assert x in self.q and self.q[x]
            m.mem_write(y,self.q[x].popleft());val=1
        elif a==0x8140cc4:
            assert y<=512
            val=0x142d0000
            self.shm[val]=bytes(m.mem_read(x,y))
        elif a==0x8140a90:
            if z in self.shm:
                block=self.shm[z]
                self.events.append(['DSP',hex(x),hex(int.from_bytes(block[:4],'little')),len(block),sha(block)])
            else: self.events.append(['DSP',hex(x),hex(z)])
        else: return super().hook(m,a,size,_)
        m.reg_write(R0,val);m.reg_write(PC,m.reg_read(LR))
    def call(self,a,*args,end=END):
        try: return self.run(a,*args,end=end)
        except Exception:
            print(self.events,list(self.recent),file=sys.stderr);raise
    def preset(self,n):
        # 44-byte message body from the slave, trailing unused fields zero-filled.
        self.m.mem_write(DATA,struct.pack('<6I',35,14,44,0x1000,1,n)+bytes(32))
        self.call(0x81b17e8,0,DATA,56)
    def process(self):
        for i in range(25):
            if not (self.q[QAUDIO] or self.q[QVOICE] or (self.q[QDSP] and not self.defer_dsp)):return
            self.tick()
        raise RuntimeError("queue timeout")
    def tick(self):
        if self.q[QDSP] and not self.defer_dsp:
            self.call(0x81bee60)
        while self.q[QVOICE]:
            _,k,v=struct.unpack('<HHI',self.q[QVOICE].popleft())
            self.call(0x81b61e0,k,v)
        if self.q[QAUDIO]:
            ptr=int.from_bytes(self.q[QAUDIO][0],'little')
            self.events.append(['audio_task',self.get(ptr+3),self.get(ptr+104),self.get(0x14232784,4),self.get(0x14201f50)])
            self.call(0x819626c,end=0x81963f2)
    def finish(self):
        self.events.append(['model_prompt_complete'])
        cb=self.get(0x142331d8+64,4)&~1
        assert cb==0x819c4c0,hex(cb)
        self.call(cb,1)
        self.process()

def trial(kind, target=2):
    v=EqVM()
    old=2 if target in (1,4) else 4
    v.nv[0x6000]=bytes([old,1,1,old])
    if kind=='filters_only':v.put(0x14237e2c,1)
    if kind=='voice_first':v.defer_dsp=True
    if kind=='muted':v.muted=1
    if kind=='gate_closed':v.put(0x142385cd,0)
    if kind=='no_asset':v.asset=False
    if kind in ('mode6','mode6_pending'):v.put(0x14201f50,6)
    if kind in ('pending','mode6_pending'):
        v.events.append(['model_set_pending'])
        v.call(0x8193f28)
        assert v.get(0x14232784)&2
    def state():
        return [v.get(v.radio+5),v.get(v.linkptr),v.get(v.role+12),v.get(v.linkptr+54)]
    before=state()
    assert before==[5,7,3,1]
    if kind=='prompt_only':v.call(0x81bcf24,1,target)
    elif kind=='playback_again':
        started=v.playback()
        assert 'queue command' in started['trace']
        v.radio_event(15)
        v.radio_event(15)
    else:v.preset(target)
    v.process()
    if kind=='voice_first':
        assert v.get(0x142331d8) and v.q[QDSP]
        v.defer_dsp=False
        v.process()
    if v.get(0x142331d8):v.finish()
    if kind=='round_trip':
        v.events.append(['model_restore_preset'])
        v.preset(old)
        v.process()
        v.finish()
    assert before==state() and not any(v.q.values())
    assert not v.get(0x14238340) and not v.get(0x142331d8)
    events=lambda name:[e[1:] for e in v.events if e[0]==name]
    assert all(result==0 for cmd,result in events('consumer_result'))
    assert len(events('consumer_result'))==len(events('enqueue'))
    ops=[e[0] for e in events('controller')]
    dsp=[e[0] for e in events('DSP')]
    params=[e[1] for e in events('DSP') if e[0]=='0x59']
    gains=[round(e[1],2) for e in events('enqueue') if e[0]=='0x20700']
    if kind=='playback_again':
        assert ops==['0xfe0a']*2 and not dsp
    else:
        assert not ops and not events('radio_or_playback')
        if kind!='prompt_only':
            assert len(events('bands'))==(2 if kind=='round_trip' else 1)
            assert v.nv[0x6000][0]==(old if kind=='round_trip' else target)
        if kind=='filters_only':
            assert not gains and dsp==['0x59'] and params==['0x70102']
        else:
            assert gains==[-30.4,-96.0 if kind=='muted' else -10.4]*(2 if kind=='round_trip' else 1)
            expected=['0x20700','0x70102','0x20700']
            if kind=='prompt_only':expected.remove('0x70102')
            if kind=='gate_closed':expected=[]
            if kind=='round_trip':expected*=2
            assert params==expected,(kind,params)
            if kind=='no_asset':assert not events('audio_task')
            else:
                assert [e[0] for e in events('audio_task')]==[25,25,24,27]*(2 if kind=='round_trip' else 1)
                assert all(hex(cmd) in dsp for cmd in range(0x700,0x704))
            assert ('0xa08' in dsp)==(kind=='mode6_pending')
    return dict(initial=before,final=state(),controller=ops,dsp=dsp,params=params,
                gains_db=gains,final_audio_flags=v.get(0x14232784,4),events=v.events)

def main():
    tests={'preset_'+str(n):trial('preset',n) for n in range(1,5)}
    for kind in ['round_trip','voice_first','filters_only','prompt_only','no_asset','gate_closed','muted',
                 'pending','mode6','mode6_pending','playback_again']:
        tests[kind]=trial(kind)
    return dict(firmware='6.163.1646.0',rx_master_sha256=rxdigest,
                state_order=['lower','channel','stream','active'],
                reconnect=EqVM().reconnect,tests=tests)

if __name__=='__main__':
    print(json.dumps(main(),indent=2))

