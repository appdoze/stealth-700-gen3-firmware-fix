"""Stealth 700 PC Gen 3 (6.163.1646.0) extended offline ARM Thumb verification.
No device access, no firmware modification, read-only code mapping.
Verifies:
  1. Radio controller 0xFE0A & 0xFE05 handlers inside rx_master_cm4.bin (DM2L -> LC -> AM -> DSP CCNI 0x0A0A + BT_AUDIO_PLAY_EN).
  2. Headset EQ preset change on rx_master_cm4.bin (PEQ 0x59 + Voice Prompt; zero 0xFE0A / 0x0A0A / ULL restart).
  3. USB HID Report 6 (Data[1]=0x80) TX->ULL->RX_master relay + RX_master RACE 0x0201 ReadRegister + RX_master RACE 0x0F92 AT+BTULL=unmute_air_cis.
  4. Mode B TX reconnect-before-stop-completes race (wedged flags=0x0004, handle=-1) + TX 0x08116B60 wrong-port sample-rate query bug.
"""
from pathlib import Path
import sys, json, struct, hashlib

ROOT = Path(__file__).resolve().parent
sys.path.append(str(ROOT.parent.parent / 'tools' / 'python-libs'))
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0 as R0, UC_ARM_REG_R1 as R1, UC_ARM_REG_R2 as R2,
    UC_ARM_REG_R3 as R3, UC_ARM_REG_R4 as R4, UC_ARM_REG_SP as SP,
    UC_ARM_REG_LR as LR, UC_ARM_REG_PC as PC,
)

TX_BYTES = (ROOT.parent / 'sections' / 'tx_cm4.bin').read_bytes()
RX_BYTES = (ROOT.parent / 'sections' / 'rx_master_cm4.bin').read_bytes()
TX_SHA = hashlib.sha256(TX_BYTES).hexdigest()
RX_SHA = hashlib.sha256(RX_BYTES).hexdigest()
assert TX_SHA == '654137a655e2fbbdc438b882453d3fc3faa7ecf9e0ece26362998458ceda0781'
assert RX_SHA == 'f65d39769a6fa3335a87523826b6ae29cda111f8525bc2d4d13232d8ae421e96'

TX_BASE = 0x080B1000
RX_BASE = 0x08133000
END = 0x07FF0000
DATA = 0x142A0000
HANDLE = 0x0135
AIR = 0x0058


class BaseVM:
    def __init__(self, receiver: bool):
        self.rx = receiver
        self.m = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        base, blob = (RX_BASE, RX_BYTES) if receiver else (TX_BASE, TX_BYTES)
        self.base = base
        self.m.mem_map(base, (len(blob) + 0xFFF) & ~0xFFF)
        self.m.mem_write(base, blob)
        self.m.mem_protect(base, (len(blob) + 0xFFF) & ~0xFFF, 5)  # R+X only
        self.m.mem_map(0x14200000, 0x100000)
        self.m.mem_map(END, 0x1000)
        self.m.mem_map(0x04029000, 0x4000)  # LC_Base synthetic RAM/ROM struct area
        # Unicorn MCLASS executes Thumb-2 / VFP instructions directly
        if receiver:
            self.m.mem_write(0x142017E0, RX_BYTES[0x08280B9C - RX_BASE : 0x08280B9C - RX_BASE + (0x4044 - 0x17E0)])
        else:
            self.m.mem_write(0x142016B8, TX_BYTES[0x081CB030 - TX_BASE : 0x081CE114 - TX_BASE])
        self.alloc_ptr = DATA + 0x2000
        self.events = []
        self.stubs = {}
        self.m.hook_add(UC_HOOK_CODE, self._hook)

    def put(self, addr, val, size=1):
        self.m.mem_write(addr, int(val).to_bytes(size, 'little', signed=(val < 0)))

    def get(self, addr, size=1, signed=False):
        return int.from_bytes(self.m.mem_read(addr, size), 'little', signed=signed)

    def malloc(self, n):
        p = self.alloc_ptr
        self.alloc_ptr += (max(n, 4) + 7) & ~7
        assert self.alloc_ptr < DATA + 0x40000
        return p

    def _hook(self, m, addr, size, _):
        fn = self.stubs.get(addr)
        if fn is None:
            return
        ret = fn(m)
        if ret is not None:
            m.reg_write(R0, ret & 0xFFFFFFFF)
        m.reg_write(PC, m.reg_read(LR))

    def run(self, addr, r0=0, r1=0, r2=0, r3=0, end=END, max_insns=150000):
        m = self.m
        m.reg_write(SP, 0x142FE000)
        m.reg_write(LR, END | 1)
        m.reg_write(R0, r0 & 0xFFFFFFFF)
        m.reg_write(R1, r1 & 0xFFFFFFFF)
        m.reg_write(R2, r2 & 0xFFFFFFFF)
        m.reg_write(R3, r3 & 0xFFFFFFFF)
        try:
            m.emu_start(addr | 1, end, count=max_insns)
            assert m.reg_read(PC) == end, f'Stopped at {hex(m.reg_read(PC))} instead of {hex(end)}'
        except Exception:
            print(f'EMU ERR start={hex(addr)} pc={hex(m.reg_read(PC))} lr={hex(m.reg_read(LR))} events={self.events[-10:]}', file=sys.stderr)
            raise
        return m.reg_read(R0)


def install_rx_common_stubs(vm: BaseVM):
    noop = lambda m: 0
    for a in (0x0825FCC8, 0x0825EEF8, 0x0825F138, 0x081EB750, 0x081EB760,
              0x08168E44, 0x081684A6, 0x08198210, 0x0814A7A4, 0x081E6D54,
              0x0817A028, 0x08179FA8, 0x081D1314, 0x081552FA):
        vm.stubs[a] = noop
    # memcpy / memset / alloc
    def do_memcpy(m):
        dst, src, n = m.reg_read(R0), m.reg_read(R1), m.reg_read(R2)
        if n:
            m.mem_write(dst, bytes(m.mem_read(src, n)))
        return dst
    def do_memset(m):
        dst, c, n = m.reg_read(R0), m.reg_read(R1) & 0xFF, m.reg_read(R2)
        if n:
            m.mem_write(dst, bytes([c]) * n)
        return dst
    def do_alloc(m):
        return vm.malloc(m.reg_read(R0))
    for a in (0x0816843C, 0x0825FC58):
        vm.stubs[a] = do_memcpy
    for a in (0x081684AE, 0x081CFB28):
        vm.stubs[a] = do_memset
    for a in (0x0816848C, 0x0825F628, 0x081552E0):
        vm.stubs[a] = do_alloc


def test_controller_fe0a_and_fe05():
    """Experiment 1: Execute real rx_master DM2L 0xFE0A -> LC 0x08242450 -> AM 0x0819887C -> DSP CCNI 0x0A0A,
    and compare with LC 0xFE05 handler 0x082435A8."""
    vm = BaseVM(receiver=True)
    install_rx_common_stubs(vm)

    # Synthetic CIS struct (returned by 0x0823211C) and LC_Base at 0x04029358
    LC_BASE = 0x04029358
    CIS_IDX = 0
    AIR_CTL = LC_BASE + 0xAA4 + CIS_IDX * 0x2B4
    AVM_BUF_TX = DATA + 0x400
    AVM_BUF_RX = DATA + 0x500
    CIG_INFO = DATA + 0x600
    CLK_INFO = DATA + 0x700
    ISO_NODE = DATA + 0x800
    CIS_OBJ = DATA + 0x900
    DM2L_LL = DATA + 0xA00
    CIS_AUX = DATA + 0xB00

    # Wire CIS_OBJ for DM2L 0x0821008C -> 0x08200084
    vm.put(CIS_OBJ + 0x04, CIS_IDX, 1)
    vm.put(CIS_OBJ + 0x14, DM2L_LL, 4)
    vm.put(CIS_OBJ + 0x58, CIS_AUX, 4)

    # Wire AirCisCtl at LC_BASE + 0xAA4
    vm.put(AIR_CTL + 0x00, 1, 1)          # active = 1
    vm.put(AIR_CTL + 0x140, 0, 1)         # tx_avm_idx = 0 -> LC_BASE + (0x59E+0)*4
    vm.put(AIR_CTL + 0x141, 0, 1)         # rx_avm_idx = 0 -> LC_BASE + (0x5A2+0)*4
    vm.put(LC_BASE + 0x59E * 4, AVM_BUF_TX, 4)
    vm.put(LC_BASE + 0x5A2 * 4, AVM_BUF_RX, 4)
    vm.put(AVM_BUF_TX + 0x14, 120, 2)     # buf size
    vm.put(AVM_BUF_RX + 0x14, 120, 2)
    vm.put(AIR_CTL + 0x58, 4, 2)          # iso_interval
    vm.put(AIR_CTL + 0x6C, 1, 1)          # bn/ft
    vm.put(AIR_CTL + 0x6E, 100, 2)        # max_sdu_tx -> aligned to 100 written to [AVM_BUF_TX+0x1C]
    vm.put(AIR_CTL + 0x70, 100, 2)        # max_sdu_rx -> aligned to 100 written to [AVM_BUF_RX+0x1C]
    vm.put(AIR_CTL + 0x78, 0x1000, 4)     # anchor
    vm.put(AIR_CTL + 0x7C, 0x2000, 4)     # anchor clk
    vm.put(AIR_CTL + 0x80, 0x100, 2)      # phase
    vm.put(AIR_CTL + 0x142, 100, 2)
    vm.put(AIR_CTL + 0x144, 100, 2)
    vm.put(AIR_CTL + 0xD4, CLK_INFO, 4)
    vm.put(AIR_CTL + 0x220, ISO_NODE, 4)
    vm.put(ISO_NODE + 0x20, 0x1004, 4)
    vm.put(AIR_CTL + 0x220 + 4, AIR_CTL, 4)  # next cis = self (count=1)
    vm.put(AIR_CTL + 0x220 + 0x0, ISO_NODE, 4)
    vm.put(LC_BASE + 0xCC4, CIG_INFO, 4)
    vm.put(CIG_INFO + 6, 1, 1)            # 1 CIS in CIG
    vm.put(LC_BASE + 0xBE4, 0x0000, 2)    # AVM IDs configured (not 0xFFFF)

    # Clear BT_AUDIO_PLAY_EN arming word at 0x14241D44
    vm.put(0x14241D44, 0x12345678, 4)
    # Set g_prCurrent_player != 0
    PLAYER = DATA + 0xC00
    vm.put(0x142329E4, PLAYER, 4)
    vm.put(PLAYER + 1, 12, 1)

    captured_lc_msg = []
    captured_am_msgs = []
    captured_ccni = []
    captured_timers = []

    # Stubs for DM2L/LC/ROM boundaries
    def stub_hci_cc_alloc(m):
        buf = vm.malloc(32)
        vm.put(buf, 8, 2)  # payload offset 8
        return buf
    vm.stubs[0x0820D5D4] = stub_hci_cc_alloc
    vm.stubs[0x0823211C] = lambda m: CIS_OBJ if m.reg_read(R0) == AIR else 0
    vm.stubs[0x0825F148] = lambda m: 0  # free
    vm.stubs[0x0820D478] = lambda m: (vm.events.append('hci_cmd_complete_sent'), 0)[1]
    vm.stubs[0x0825FC68] = lambda m: vm.malloc(m.reg_read(R0) + 16)  # DM2L msg alloc inside 0x081FE2B2
    def stub_send_to_lc(m):
        msg = m.reg_read(R0)
        off = vm.get(msg, 2)
        op = vm.get(msg + off, 1)
        link = vm.get(msg + 0xA, 1)
        typ = vm.get(msg + 0xB, 1)
        captured_lc_msg.append(dict(msg_ptr=msg, offset=off, link=link, msg_type=typ, opcode=op))
        vm.events.append(f'DM2L_to_LC(type={typ},op=0x{op:02x},link=0x{link:02x})')
        return 0
    vm.stubs[0x08232538] = stub_send_to_lc

    # Stubs inside LC 0x082422E4 / 0x08242450 / 0x082435A8
    vm.stubs[0x0825F238] = lambda m: 0  # ROM clock math inside 0x082422E4
    vm.stubs[0x08133BF4] = lambda m: 0  # __aeabi_uldivmod
    def stub_calc_target_clk(m):
        us, base_clk, out_clk = m.reg_read(R0), m.reg_read(R1), m.reg_read(R2)
        vm.put(out_clk, 0x00ABCDEF, 4)
        captured_timers.append(('calc_clk_offset_us', us))
        return 0
    vm.stubs[0x0825F498] = stub_calc_target_clk
    def stub_schedule_play_en(m):
        captured_timers.append(('schedule_bt_clk_play_en', vm.get(m.reg_read(R0), 4)))
        vm.events.append('LC_schedule_play_en_200ms')
        return 0
    vm.stubs[0x0825EF38] = stub_schedule_play_en
    vm.stubs[0x08237618] = lambda m: 0  # check in 0x082435A8 (bit 1 clear)
    vm.stubs[0x0825F828] = lambda m: 0  # ROM helper in 0x082435A8
    vm.stubs[0x0825FEF8] = lambda m: 0  # ROM helper in 0x08243708

    # Capture AM message 0x19 posted by 0x0819887C -> 0x0819800C
    def stub_am_send_msg(m):
        # 0x0819800C(r0=1, r1=0, r2=0, r3=0x19, [sp]=msg_buf, [sp+4]=1)
        msg_type = m.reg_read(R3)
        msg_buf = vm.get(m.reg_read(SP), 4)
        mask = vm.get(msg_buf + 0x60, 4)
        sub = vm.get(msg_buf + 0x64, 1)
        play_info = bytes(m.mem_read(msg_buf + 0x68, 40))
        captured_am_msgs.append(dict(am_msg_type=msg_type, bitmask=hex(mask), subtype=sub, play_info_hex=play_info.hex()))
        vm.events.append(f'AM_msg(type=0x{msg_type:02x},mask=0x{mask:x},sub={sub})')
        return 0
    vm.stubs[0x0819800C] = stub_am_send_msg

    # Step 1A: Run DM2L HCI 0xFE0A handler (0x0821008C) with HCI packet containing handle=AIR
    hci_pkt = vm.malloc(32)
    vm.put(hci_pkt, 8, 2)              # payload offset = 8
    vm.put(hci_pkt + 8 + 3, AIR, 2)    # connection handle at [r6 + 3]
    vm.run(0x0821008C, r0=hci_pkt)
    assert len(captured_lc_msg) == 1
    assert captured_lc_msg[0]['msg_type'] == 2 and captured_lc_msg[0]['opcode'] == 0x15

    # Step 1B: Feed that exact LC message into LC_CmdProc[0x1E] = 0x08242450!
    lc_msg_ptr = captured_lc_msg[0]['msg_ptr']
    # Verify LC_CmdProc table entry 0x09 + 0x15 = 0x1E points to 0x08242451!
    lc_fn = struct.unpack_from('<I', RX_BYTES, (0x08277C40 - RX_BASE) + 0x15 * 4)[0]
    assert lc_fn == 0x08242451
    vm.run(lc_fn & ~1, r0=lc_msg_ptr)
    fe0a_play_en_armed = vm.get(0x14241D44, 4)
    fe0a_avm_sdu_len = vm.get(AVM_BUF_TX + 0x1C, 4)
    fe0a_events = list(vm.events)
    assert fe0a_play_en_armed == 0xFFFFFFFF
    assert fe0a_avm_sdu_len == 100
    assert any(x['am_msg_type'] == 0x19 and x['bitmask'] == '0x200' for x in captured_am_msgs)

    # Step 1C: Run Audio Manager 0x081977DE (bit 0x200 handler) -> verify DSP CCNI 0x0A0A!
    def stub_share_copy(m):
        src, sz, cls = m.reg_read(R0), m.reg_read(R1), m.reg_read(R2)
        captured_ccni.append(dict(stage='share_buf_copy', size=sz, buf_class=cls))
        return 0x142F0000
    def stub_dsp_send(m):
        msg_id, p1, p2, wait = m.reg_read(R0), m.reg_read(R1), m.reg_read(R2), m.reg_read(R3)
        captured_ccni.append(dict(stage='dsp_ccni_send', msg_id=hex(msg_id), p1=p1, p2=hex(p2), wait=wait))
        return 0
    vm.stubs[0x08140CC4] = stub_share_copy
    vm.stubs[0x08140A90] = stub_dsp_send
    # Prepare r10 (AM message buffer) and run from 0x081977EC to 0x08197682 (right after bl 0x08140A90)
    r10_buf = vm.malloc(0x100)
    vm.put(r10_buf + 0x68, 0, 1)  # subtype = 0
    vm.m.mem_write(r10_buf + 0x6C, bytes.fromhex(captured_am_msgs[0]['play_info_hex']))
    from unicorn.arm_const import UC_ARM_REG_R10 as R10
    vm.m.reg_write(R10, r10_buf)
    vm.m.reg_write(R4, 1)
    vm.run(0x081977EC, end=0x08197682)
    assert any(c.get('msg_id') == '0xa0a' and c.get('wait') == 1 for c in captured_ccni)

    # Step 1D: Also run LC 0xFE05 Setup ISO Data Path handler (0x082435A8) to prove BOTH FE05 and FE0A send 0x0A0A + arm 0x14241D44!
    vm.events.clear()
    vm.put(0x14241D44, 0x11111111, 4)
    fe05_msg = vm.malloc(32)
    vm.put(fe05_msg, 12, 2)
    vm.put(fe05_msg + 10, 0x14 + CIS_IDX, 1)
    vm.put(fe05_msg + 12 + 6, 0, 1)  # avm tx idx = 0
    vm.put(fe05_msg + 12 + 7, 0, 1)  # avm rx idx = 0
    vm.run(0x082435A8, r0=fe05_msg, end=0x08243708)
    fe05_play_en_armed = vm.get(0x14241D44, 4)
    fe05_events = list(vm.events)
    assert fe05_play_en_armed == 0xFFFFFFFF
    assert 'AM_msg(type=0x19,mask=0x200,sub=0)' in fe05_events

    return dict(
        fe0a_lc_msg=captured_lc_msg[0],
        fe0a_events=fe0a_events,
        fe0a_bt_audio_play_en_word=hex(fe0a_play_en_armed),
        fe0a_avm_sdu_len=fe0a_avm_sdu_len,
        fe0a_dsp_ccni=captured_ccni,
        fe0a_timers=captured_timers,
        fe05_events=fe05_events,
        fe05_bt_audio_play_en_word=hex(fe05_play_en_armed),
    )


def test_headset_eq_change():
    """Experiment 2: Execute real rx_master EQ preset handler 0x081C041C(1, &preset=2)
    and verify exact downstream actions (PEQ 0x59 + Voice Prompt + gain 0x59; zero FE0A / 0x0A0A / ULL)."""
    vm = BaseVM(receiver=True)
    install_rx_common_stubs(vm)

    nvkey_6000 = bytearray([1, 1, 1, 1])  # initial preset 1 (Signature Sound)
    eq_trace = []
    forbidden_hits = []

    for addr, name in [(0x081623F8, 'ull_unmute_req'), (0x0816454C, 'headset_ull_cb'),
                       (0x081698F4, 'ull_am_cb'), (0x08179FAC, 'lc_to_am_play_info'),
                       (0x0819887C, 'am_notify_0x200'), (0x081D5510, 'build_fe0a')]:
        vm.stubs[addr] = lambda m, nm=name: (forbidden_hits.append(nm), 0)[1]

    # NVkey 0x6000 read/write (0x0814E3D8 / 0x0814E404)
    def stub_nvkey_read(m):
        key, dst, plen = m.reg_read(R0), m.reg_read(R1), m.reg_read(R2)
        if key == 0x6000:
            m.mem_write(dst, bytes(nvkey_6000))
            vm.put(plen, 4, 4)
            eq_trace.append(f'nvkey_read(0x{key:04x})')
            return 0
        return 1
    def stub_nvkey_write(m):
        key, src, ln = m.reg_read(R0), m.reg_read(R1), m.reg_read(R2)
        if key == 0x6000:
            nvkey_6000[:] = bytes(m.mem_read(src, ln))
            eq_trace.append(f'nvkey_write(0x{key:04x}={nvkey_6000.hex()})')
            return 0
        return 1
    vm.stubs[0x0814E3D8] = stub_nvkey_read
    vm.stubs[0x0814E404] = stub_nvkey_write

    # Capture VP submit (0x081B5C3C), VP gain duck (0x081BDAAC), PEQ coeff store (0x081C2354), TB DSP queue (0x081BD920)
    vm.stubs[0x081B5C3C] = lambda m: (eq_trace.append('vp_queue_submit'), 1)[1]
    vm.stubs[0x081BDAAC] = lambda m: (eq_trace.append(f'vp_duck_restore(attenuate={m.reg_read(R0)})'), 1)[1]
    vm.stubs[0x081C2354] = lambda m: (eq_trace.append(f'peq_update_profile(mask=0x{m.reg_read(R1):x})'), 1)[1]
    vm.stubs[0x081BD920] = lambda m: (eq_trace.append(f'tb_dsp_queue_send(cmd=0x{m.reg_read(R1):08x})'), 1)[1]
    vm.stubs[0x08148748] = lambda m: (eq_trace.append('freertos_queue_send'), 1)[1]

    # Run 0x081C041C(channel=1, &preset=2 [Bass Boost])
    p_preset = vm.malloc(4)
    vm.put(p_preset, 2, 1)
    rc = vm.run(0x081C041C, r0=1, r1=p_preset)
    assert rc == 1
    assert 'vp_duck_restore(attenuate=1)' in eq_trace
    assert 'vp_queue_submit' in eq_trace
    assert 'peq_update_profile(mask=0x3ff)' in eq_trace
    assert 'tb_dsp_queue_send(cmd=0x00070102)' in eq_trace
    assert forbidden_hits == []

    # Also run 0x081C5A18 (PEQ DSP sender) and 0x081C4D70 (gain DSP sender) to verify both send DSP CCNI 0x59
    ccni_calls = []
    vm.stubs[0x08140CC4] = lambda m: (ccni_calls.append(('share_copy', m.reg_read(R1), m.reg_read(R2))), 0x142F1000)[1]
    vm.stubs[0x08140A90] = lambda m: (ccni_calls.append(('ccni_send', hex(m.reg_read(R0)), m.reg_read(R1), hex(m.reg_read(R2)), m.reg_read(R3))), 0)[1]
    blk = vm.malloc(256)
    vm.run(0x081C5A18, r0=blk)
    vm.run(0x081C4D70, r0=blk)
    assert ('ccni_send', '0x59', 0, '0x142f1000', 1) in ccni_calls
    assert ccni_calls.count(('ccni_send', '0x59', 0, '0x142f1000', 1)) == 2

    return dict(
        rc=rc,
        nvkey_6000_after=nvkey_6000.hex(),
        eq_trace=eq_trace,
        dsp_ccni_calls=ccni_calls,
        forbidden_ull_or_fe0a_hits=forbidden_hits,
    )


def test_usb_to_headset_relay_and_diagnostics():
    """Experiment 3: Verify TX HID Report 6 dst=0x80 relay to RX_master + RX_master 0x0201 ReadRegister
    + RX_master 0x0F92 AT+BTULL=unmute_air_cis."""
    # Part 3A: TX routing filter with dst=0x80 vs dst=0x00
    tx_vm = BaseVM(receiver=False)
    for a in (0x081B0E70, 0x081B0E60, 0x081B0D50, 0x080DD2C8, 0x081356B4, 0x080D87E4):
        tx_vm.stubs[a] = lambda m: 0
    tx_vm.stubs[0x08117C50] = lambda m: 2  # ULL role = 2 (dongle)
    # 0x080D75F4 registers routing filter; let's run 0x080D9448 directly (stub 0x080D75F4 to return 1)
    tx_vm.stubs[0x080D75F4] = lambda m: 1
    tx_vm.run(0x080D9448)  # installs 0x080D9300 / 0x080D9330 peer table callbacks into 0x14227890
    # Populate TX peer table pointed to by 0x080D935C (check literal at 0x080D935C -> [dst, chan] pairs)
    peer_tbl = struct.unpack_from('<I', TX_BYTES, 0x080D935C - TX_BASE)[0]
    tx_vm.put(peer_tbl + 0, 0x80, 1)  # peer 0 dst = 0x80
    tx_vm.put(peer_tbl + 1, 0x0B, 1)  # peer 0 ULL RACE channel = 0x0B (11)

    res_local = tx_vm.malloc(16)
    res_remote = tx_vm.malloc(16)
    pkt_dummy = tx_vm.malloc(16)
    tx_vm.run(0x080C7E78, r0=0x00)
    r_loc = tx_vm.run(0x080D9360, r0=res_local, r1=5, r2=5, r3=pkt_dummy)
    tx_vm.run(0x080C7E78, r0=0x80)
    r_rem = tx_vm.run(0x080D9360, r0=res_remote, r1=5, r2=5, r3=pkt_dummy)
    saved_usb_ch = tx_vm.get(0x1422798C, 1)

    # Also test return path: 0x5B response arriving from ULL channel (r2=6) -> relayed back to USB ch 5!
    tx_vm.stubs[0x080D76F4] = lambda m: 1
    tx_vm.stubs[0x080C6214] = lambda m: 0  # port ready!
    rsp_hdr = tx_vm.malloc(16)
    tx_vm.m.mem_write(rsp_hdr, struct.pack('<BBHH', 0x05, 0x5B, 12, 0x0201))
    res_ret = tx_vm.malloc(16)
    r_ret = tx_vm.run(0x080D9360, r0=res_ret, r1=0x0B, r2=6, r3=rsp_hdr)

    tx_relay = dict(
        dst_0x00=dict(ret=r_loc, relay_flag=tx_vm.get(res_local), out_ch=tx_vm.get(res_local + 2)),
        dst_0x80=dict(ret=r_rem, relay_flag=tx_vm.get(res_remote), out_ch=tx_vm.get(res_remote + 2), saved_usb_ch=saved_usb_ch),
        return_0x5b=dict(ret=r_ret, relay_flag=tx_vm.get(res_ret), out_ch=tx_vm.get(res_ret + 2)),
    )
    assert tx_relay['dst_0x00']['relay_flag'] == 0
    assert tx_relay['dst_0x80']['relay_flag'] == 1 and tx_relay['dst_0x80']['out_ch'] == 0x0B
    assert tx_relay['return_0x5b']['relay_flag'] == 1 and tx_relay['return_0x5b']['out_ch'] == 5

    # Part 3B & 3C: RX_master RACE dispatcher (0x08172640) for 0x0201 ReadRegister AND 0x0F92 AT+BTULL=unmute_air_cis
    rx_vm = BaseVM(receiver=True)
    install_rx_common_stubs(rx_vm)
    # Seed recognizable headset ULL + BT_AUDIO_PLAY_EN RAM values
    rx_vm.put(0x1422F100, 0x01020001, 4)  # role=1, submode=2
    rx_vm.put(0x1422F10C, 3, 1)           # stream=3
    rx_vm.put(0x1422F148, 7, 1)           # channel=7
    rx_vm.put(0x1422F17E, 1, 1)           # active=1
    rx_vm.put(0x14241D44, 0xFFFFFFFF, 4)  # BT_AUDIO_PLAY_EN armed

    # Wire RX_master ULL role/link/radio records for AT+BTULL=unmute_air_cis,135
    rx_vm.put(0x1422F100, 1, 1)           # role=1
    rx_vm.put(0x1422F100 + 64, HANDLE, 2)
    rx_vm.put(0x1422F100 + 72 + 2, HANDLE, 2)
    rx_vm.put(0x1422F100 + 72 + 128 + 2, 0xFFFF, 2)
    rx_vm.put(0x1422F0D4, AIR, 2)
    rx_vm.put(0x1422F0D4 + 2, HANDLE, 2)
    rx_vm.put(0x1422F0D4 + 5, 4, 1)

    rx_vm.stubs[0x081725FC] = lambda m: 0  # race trace/debug
    rx_vm.stubs[0x0816B794] = lambda m: 1  # channel type != blocked
    rx_vm.stubs[0x0816C2F4] = lambda m: 99
    rx_vm.stubs[0x0816B9A2] = lambda m: m.reg_read(R0) - 6  # payload->hdr
    rx_vm.stubs[0x081701E0] = lambda m: 0
    rx_vm.stubs[0x0815537C] = lambda m: 0  # ATCI log
    rx_vm.stubs[0x0815603C] = lambda m: 0
    atci_flags = []
    rx_vm.stubs[0x08155714] = lambda m: (atci_flags.append(rx_vm.get(m.reg_read(R0) + 1028, 4)), 0)[1]  # ATCI send_response
    rx_vm.stubs[0x081D4F64] = lambda m: 1 if m.reg_read(R0) == AIR else 0
    fe0a_sent = []
    def stub_rx_hci_send(m):
        x = m.reg_read(R0)
        op = rx_vm.get(x, 2)
        ln = rx_vm.get(x + 2, 1)
        hdl = rx_vm.get(rx_vm.get(x + 3, 4), 2)
        fe0a_sent.append(dict(opcode=hex(op), length=ln, air_handle=hex(hdl)))
        return 0
    rx_vm.stubs[0x081D67F8] = stub_rx_hci_send

    # Stub 0x08172514 (RACE_ClaimPacket) to allocate (6-byte RACE hdr + payload) and return payload ptr
    def stub_race_claim(m):
        typ, cid, sz, ch = m.reg_read(R0), m.reg_read(R1), m.reg_read(R2), m.reg_read(R3)
        buf = rx_vm.malloc(6 + sz)
        rx_vm.m.mem_write(buf, struct.pack('<BBHH', 0x05, typ, sz + 2, cid))
        return buf + 6
    rx_vm.stubs[0x08172514] = stub_race_claim

    # Test 3B: RACE 0x0201 ReadRegister (reading 2 aligned 4-byte words: 0x1422F10C and 0x14241D44)
    read_payload = struct.pack('<B', 2) + struct.pack('<IB', 0x1422F10C, 4) + struct.pack('<IB', 0x14241D44, 4)
    read_pkt = rx_vm.malloc(6 + len(read_payload))
    rx_vm.m.mem_write(read_pkt, struct.pack('<BBHH', 0x05, 0x5A, len(read_payload) + 2, 0x0201) + read_payload)
    rsp_hdr_ptr = rx_vm.run(0x08172640, r0=read_pkt, r1=0x0B)
    assert rsp_hdr_ptr != 0
    rsp_type = rx_vm.get(rsp_hdr_ptr + 1, 1)
    rsp_len = rx_vm.get(rsp_hdr_ptr + 2, 2)
    rsp_id = rx_vm.get(rsp_hdr_ptr + 4, 2)
    rsp_status = rx_vm.get(rsp_hdr_ptr + 6, 1)
    a0, w0, v0 = struct.unpack_from('<IBI', bytes(rx_vm.m.mem_read(rsp_hdr_ptr + 7, 9)), 0)
    a1, w1, v1 = struct.unpack_from('<IBI', bytes(rx_vm.m.mem_read(rsp_hdr_ptr + 16, 9)), 0)
    assert rsp_type == 0x5B and rsp_id == 0x0201 and rsp_status == 0
    assert (a0, w0, v0) == (0x1422F10C, 4, 3)
    assert (a1, w1, v1) == (0x14241D44, 4, 0xFFFFFFFF)

    # Test 3C: Register RX_master's real 0x0F92 ATCI bridge (0x081BCE14) and AT+BTULL (0x08160F5C), then dispatch!
    rx_vm.run(0x081BCE14)
    rx_vm.run(0x08160F5C)
    at_cmd = f'AT+BTULL=unmute_air_cis,{HANDLE:x}'.encode()
    at_pkt = rx_vm.malloc(6 + len(at_cmd))
    rx_vm.m.mem_write(at_pkt, struct.pack('<BBHH', 0x05, 0x5A, len(at_cmd) + 2, 0x0F92) + at_cmd)
    rx_vm.run(0x08172640, r0=at_pkt, r1=0x0B)
    assert fe0a_sent == [dict(opcode='0xfe0a', length=2, air_handle=hex(AIR))]

    return dict(
        tx_relay=tx_relay,
        rx_master_0x0201=dict(
            rsp_type=hex(rsp_type), rsp_id=hex(rsp_id), status=rsp_status,
            reads=[dict(addr=hex(a0), width=w0, value=hex(v0)), dict(addr=hex(a1), width=w1, value=hex(v1))],
        ),
        rx_master_0x0f92_unmute=dict(at_cmd=at_cmd.decode(), fe0a_controller_submissions=fe0a_sent),
    )


def test_tx_mode_b_reconnect_race():
    """Experiment 4: Reproduce TX Mode B reconnect-before-stop-completes race (zero heap exhaustion)
    and verify TX 0x08116B60 wrong-port sample-rate query bug."""
    def make_tx_vm():
        vm = BaseVM(receiver=False)
        for a in (0x081B0E70, 0x081B0E60, 0x081B0D50, 0x081356B4, 0x08117C2A, 0x0814F1A0, 0x0814F1B0,
                  0x081128A0, 0x081181E8, 0x08119F78, 0x08119A34, 0x080FCD38, 0x081199AC, 0x08117998):
            vm.stubs[a] = lambda m: 0
        vm.stubs[0x08133EC8] = lambda m: (m.mem_write(m.reg_read(R0), bytes([m.reg_read(R1) & 0xFF]) * m.reg_read(R2)), m.reg_read(R0))[1]
        vm.stubs[0x08117C32] = vm.stubs[0x08133EC8]
        vm.stubs[0x08117C10] = lambda m: vm.malloc(m.reg_read(R0))
        vm.stubs[0x08117BC0] = lambda m: (m.mem_write(m.reg_read(R0), bytes(m.mem_read(m.reg_read(R1), m.reg_read(R2)))), m.reg_read(R0))[1]
        vm.stubs[0x08118230] = lambda m: 0
        vm.stubs[0x08118314] = lambda m: 0
        vm.stubs[0x08117F7C] = lambda m: 48000
        vm.stubs[0x08117FB8] = lambda m: 2
        vm.stubs[0x08117FF4] = lambda m: 24
        vm.stubs[0x08117F34] = lambda m: 48000
        vm.stubs[0x08118030] = lambda m: 10000
        vm.stubs[0x08118108] = lambda m: 2
        vm.stubs[0x08118078] = lambda m: 2
        vm.stubs[0x081180BC] = lambda m: 10000
        vm.stubs[0x081183B0] = lambda m: 0x142E0000
        vm.stubs[0x081141C8] = lambda m: (vm.events.append('tx_send_air_ctrl'), 0)[1]
        vm.stubs[0x0810A028] = lambda m: 0
        def stub_remove_peer(m):
            vm.put(0x1422BC84, 0, 1)
            vm.put(0x1422BC86, 0xFFFF, 2)
            vm.events.append('peer_removed')
            return 0
        vm.stubs[0x08112EA8] = stub_remove_peer
        # Audio transmitter init/start/stop/deinit boundaries
        vm.stubs[0x08109D38] = lambda m: (vm.events.append('audio_tx_init->handle=0'), 0)[1]
        vm.stubs[0x08109E18] = lambda m: (vm.events.append(f'audio_tx_start(h={m.reg_read(R0)})'), 0)[1]
        vm.stubs[0x08109EA4] = lambda m: (vm.events.append(f'audio_tx_stop(h={m.reg_read(R0)})'), 0)[1]
        vm.stubs[0x08109F10] = lambda m: (vm.events.append(f'audio_tx_deinit(h={m.reg_read(R0)})'), 0)[1]

        # Initialize role=2, submode=2, peer HANDLE connected, stream 1 (0x1422BF20) active & open
        vm.put(0x1422BC3C, 2, 1)        # role = 2 (TX dongle)
        vm.put(0x1422BC3D, 2, 1)        # submode = 2
        vm.put(0x1422BC43, 1, 1)        # avm initialized
        vm.put(0x1422BD87, 2, 1)        # USB stream 1 (bit 1) open
        vm.put(0x1422BC84, 7, 1)        # peer 0 state = 7
        vm.put(0x1422BC86, HANDLE, 2)   # peer 0 handle
        vm.put(0x1422BD06, 0xFFFF, 2)   # peer 1 unused
        # Stream 1 struct at 0x1422BF20 (active=1, requested=1, flags=0, handle=0)
        s1 = 0x1422BF20
        vm.put(s1 + 3, 1, 1)            # active = 1
        vm.put(s1 + 4, 1, 1)            # requested = 1
        vm.put(s1 + 6, 0, 2)            # flags = 0
        vm.put(s1 + 8, 0, 1)            # handle = 0
        # Stream 0 struct at 0x1422BF00 unused (handle = -1)
        vm.put(0x1422BF00 + 8, -1, 1)
        # Also mark stream 1 active in 0x1422BD84 + 36*1 + 25 (v12[25] checked by 0x08114440!)
        vm.put(0x1422BD84 + 36 * 1 + 25, 1, 1)
        return vm

    def s1_state(vm):
        s1 = 0x1422BF20
        return dict(active=vm.get(s1 + 3), requested=vm.get(s1 + 4), flags=hex(vm.get(s1 + 6, 2)), handle=vm.get(s1 + 8, 1, signed=True))

    # Case A (Control): Disconnect -> Stop completion FIRST -> Reconnect
    vm_ok = make_tx_vm()
    vm_ok.run(0x08114440, r0=HANDLE, r1=0)        # disconnect -> queues stop + deinit (flags=0x22)
    st_after_disc_ok = s1_state(vm_ok)
    vm_ok.run(0x0811AB78, r0=1)                   # stop completes BEFORE reconnect -> deinits handle=-1
    st_after_stop_ok = s1_state(vm_ok)
    # Peer reconnects (restore peer record in state 4, then call 0x081145E8(2, 2))
    vm_ok.put(0x1422BC84, 4, 1)
    vm_ok.put(0x1422BC86, HANDLE, 2)
    vm_ok.run(0x081145E8, r0=2, r1=2)
    st_final_ok = s1_state(vm_ok)
    assert 'audio_tx_start(h=0)' in vm_ok.events and st_final_ok['handle'] == 0

    # Case B (Race): Disconnect -> Reconnect BEFORE stop completes -> Stop completion arrives
    vm_bad = make_tx_vm()
    vm_bad.run(0x08114440, r0=HANDLE, r1=0)       # disconnect -> flags=0x22, requested=0, handle=0
    st_after_disc_bad = s1_state(vm_bad)
    # Peer reconnects BEFORE 0x0811AB78 finishes!
    vm_bad.put(0x1422BC84, 4, 1)
    vm_bad.put(0x1422BC86, HANDLE, 2)
    vm_bad.run(0x081145E8, r0=2, r1=2)            # skips init (handle==0!), sets requested=1, defers start (flags&2)!
    st_after_reconn_bad = s1_state(vm_bad)
    vm_bad.run(0x0811AB78, r0=1)                  # stop completes -> DEINITS handle=-1 -> calls 0x0811A770(1,0) on handle=-1!!
    st_wedged = s1_state(vm_bad)
    assert 'audio_tx_start(h=0)' not in vm_bad.events
    assert st_wedged == dict(active=0, requested=1, flags='0x4', handle=-1)

    # Probe whether a subsequent 0x081145E8(2, 2) (USB alt 0 -> alt 2) recovers the wedged flags=0x4 state:
    vm_bad.events.clear()
    vm_bad.run(0x0811A074, r0=1, r1=1)            # USB alt 0 stop
    vm_bad.run(0x081145E8, r0=2, r1=2)            # USB alt 2 start
    st_after_usb_retry = s1_state(vm_bad)
    assert 'audio_tx_start(h=0)' not in vm_bad.events
    assert st_after_usb_retry['flags'] == '0x4' and st_after_usb_retry['handle'] == 0

    # Case C: Verify 0x08116B60 wrong-port sample-rate query bug for Stream 0 (byte_1422BD87 = 1)
    vm_port = make_tx_vm()
    vm_port.put(0x1422BD87, 1, 1)                 # ONLY Stream 0 (bit 0) open!
    vm_port.put(0x14226518, 0, 4)                 # Port 0 sample rate = 0
    vm_port.put(0x14226508, 48000, 4)             # Port 1 sample rate = 48000
    vm_port.stubs[0x080CC9E8] = lambda m: 1       # USB audio active
    queried_ports = []
    orig_hook_0d1814 = lambda m: (queried_ports.append(m.reg_read(R0)), 0 if m.reg_read(R0) == 0 else 48000)[1]
    vm_port.stubs[0x080D1814] = orig_hook_0d1814
    # Run the exact 5 instructions at 0x08116B60..0x08116B6E with R4 = 0x1422BD84
    vm_port.m.reg_write(R4, 0x1422BD84)
    vm_port.run(0x08116B60, end=0x08116B6E)
    stream0_stored_rate = vm_port.get(0x1422BDA0, 4)
    assert queried_ports == [0] and stream0_stored_rate == 0

    return dict(
        control_stop_then_reconnect=dict(
            after_disc=st_after_disc_ok, after_stop=st_after_stop_ok, final=st_final_ok,
            start_submitted=('audio_tx_start(h=0)' in vm_ok.events), events=vm_ok.events,
        ),
        race_reconnect_before_stop=dict(
            after_disc=st_after_disc_bad, after_early_reconnect=st_after_reconn_bad,
            after_stop_complete_wedged=st_wedged,
            after_usb_restart_retry=st_after_usb_retry,
            retry_events=vm_bad.events,
            start_submitted_on_retry=('audio_tx_start(h=0)' in vm_bad.events),
        ),
        wrong_port_bug_0x08116b60=dict(
            byte_1422BD87=1, port0_rate=0, port1_rate=48000,
            queried_port=queried_ports[0], stored_stream0_rate=stream0_stored_rate,
        ),
    )


if __name__ == '__main__':
    out = dict(
        tx_sha256=TX_SHA,
        rx_sha256=RX_SHA,
        exp1_controller_fe0a_fe05=test_controller_fe0a_and_fe05(),
        exp2_headset_eq_change=test_headset_eq_change(),
        exp3_usb_to_headset_relay=test_usb_to_headset_relay_and_diagnostics(),
        exp4_tx_mode_b_race=test_tx_mode_b_reconnect_race(),
    )
    print(json.dumps(out, indent=2))
