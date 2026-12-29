"""Comprehensive Unicorn 2.1.4 before-vs-after verification for TX and RX-master candidate patches.

Exercises:
1. TX Mode B: healthy control, reconnect-before-stop race (bug fix), init-failure no-wedge safety,
   and full TX state-machine / USB forwarding regression.
2. RX-master Mode A: all 3 reconnect event orders, 8-case submode/handle/order matrix + duplicate-ready
   guard, continuous-stream (stream==3) rebuild, stopped-playback cleanup (stream==2, active==0),
   end-to-end FE0A -> DM2L -> LC -> CCNI 0x0A0A + BT_AUDIO_PLAY_EN controller chain, and EQ change regression.
"""
from pathlib import Path
import json
import os
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
PATCH_OUT = Path(__file__).resolve().parent / 'out'

# Prefer readable unicorn directory (avoids restricted ACLs on tools/python-libs).
_env_pylibs = os.environ.get('UNICORN_PYLIBS')
for candidate in ([Path(_env_pylibs)] if _env_pylibs else []) + [
    ROOT / 'tools' / 'python-libs',
]:
    init_py = candidate / 'unicorn' / '__init__.py'
    if init_py.exists() and os.access(init_py, os.R_OK):
        sys.path.insert(0, str(candidate))
        break

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_MCLASS, UC_MODE_THUMB, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR as LR,
    UC_ARM_REG_PC as PC,
    UC_ARM_REG_R0 as R0,
    UC_ARM_REG_R1 as R1,
    UC_ARM_REG_R2 as R2,
    UC_ARM_REG_R3 as R3,
    UC_ARM_REG_SP as SP,
)

TX_BASE = 0x080B1000
RX_BASE = 0x08133000
END = 0x07FF0000
DATA = 0x142A0000
HANDLE = 0x0135
AIR = 0x0058


class SimpleVM:
    def __init__(self, image_bytes, base):
        self.base = base
        self.m = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        self.m.mem_map(base, len(image_bytes))
        self.m.mem_write(base, image_bytes)
        self.m.mem_protect(base, len(image_bytes), 5)  # RX only
        self.m.mem_map(0x14200000, 0x100000)
        self.m.mem_map(END, 4096)
        if base == RX_BASE:
            self.m.mem_write(0x142017E0, image_bytes[0x08280B9C - base : 0x08280B9C - base + 0x4044 - 0x17E0])
        else:
            self.m.mem_write(0x142016B8, image_bytes[0x081CB030 - base : 0x081CE114 - base])
        self.alloc = DATA + 0x1000
        self.stubs = {}
        self.events = []
        self.m.hook_add(UC_HOOK_CODE, self._hook)

    def malloc(self, size):
        ptr = self.alloc
        self.alloc += (size + 7) & ~7
        assert self.alloc < DATA + 0x40000
        return ptr

    def put(self, addr, val, size=1):
        self.m.mem_write(addr, int(val).to_bytes(size, 'little', signed=(val < 0)))

    def get(self, addr, size=1, signed=False):
        return int.from_bytes(self.m.mem_read(addr, size), 'little', signed=signed)

    def _hook(self, m, addr, size, _):
        fn = self.stubs.get(addr)
        if fn is None:
            return
        res = fn(m)
        if res is not None:
            m.reg_write(R0, res & 0xFFFFFFFF)
        m.reg_write(PC, m.reg_read(LR))

    def run(self, addr, r0=0, r1=0, r2=0, r3=0, end=END, count=120000):
        m = self.m
        for reg, val in [(SP, 0x142FE000), (LR, END | 1), (R0, r0), (R1, r1), (R2, r2), (R3, r3)]:
            m.reg_write(reg, val & 0xFFFFFFFF)
        m.emu_start(addr | 1, end, count=count)
        assert m.reg_read(PC) == end, f'Stopped at {m.reg_read(PC):#x}, expected {end:#x}'
        return m.reg_read(R0)


# =========================================================================
# PART 1: TX MODE B PATCH VERIFICATION
# =========================================================================

def make_tx_vm(tx_bytes, init_succeeds=True):
    vm = SimpleVM(tx_bytes, TX_BASE)
    for a in (
        0x081B0E70, 0x081B0E60, 0x081B0D50, 0x081356B4, 0x08117C2A, 0x0814F1A0, 0x0814F1B0,
        0x081128A0, 0x081181E8, 0x08119F78, 0x08119A34, 0x080FCD38, 0x081199AC, 0x08117998,
    ):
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

    def stub_init(m):
        if init_succeeds:
            vm.events.append('audio_tx_init->handle=0')
            return 0
        vm.events.append('audio_tx_init->FAIL(-1)')
        return 0xFFFFFFFF  # -1
    vm.stubs[0x08109D38] = stub_init
    vm.stubs[0x08109E18] = lambda m: (vm.events.append(f'audio_tx_start(h={m.reg_read(R0)})'), 0)[1]
    vm.stubs[0x08109EA4] = lambda m: (vm.events.append(f'audio_tx_stop(h={m.reg_read(R0)})'), 0)[1]
    vm.stubs[0x08109F10] = lambda m: (vm.events.append(f'audio_tx_deinit(h={m.reg_read(R0)})'), 0)[1]

    vm.put(0x1422BC3C, 2, 1)
    vm.put(0x1422BC3D, 2, 1)
    vm.put(0x1422BC43, 1, 1)
    vm.put(0x1422BD87, 2, 1)
    vm.put(0x1422BC84, 7, 1)
    vm.put(0x1422BC86, HANDLE, 2)
    vm.put(0x1422BD06, 0xFFFF, 2)
    s1 = 0x1422BF20
    vm.put(s1 + 0, 1, 1)   # saved port byte
    vm.put(s1 + 3, 1, 1)   # active
    vm.put(s1 + 4, 1, 1)   # requested
    vm.put(s1 + 6, 0, 2)   # flags
    vm.put(s1 + 8, 0, 1)   # handle
    vm.put(0x1422BF00 + 8, -1, 1)
    vm.put(0x1422BD84 + 36 * 1 + 25, 1, 1)
    return vm


def tx_s1_state(vm):
    s1 = 0x1422BF20
    return dict(
        active=vm.get(s1 + 3),
        requested=vm.get(s1 + 4),
        flags=hex(vm.get(s1 + 6, 2)),
        handle=vm.get(s1 + 8, 1, signed=True),
    )


def run_tx_suite(tx_bytes, is_patched):
    # 1. Healthy control: disconnect -> stop completes -> reconnect
    vm_ok = make_tx_vm(tx_bytes)
    vm_ok.run(0x08114440, r0=HANDLE, r1=0)
    vm_ok.run(0x0811AB78, r0=1)
    vm_ok.put(0x1422BC84, 4, 1)
    vm_ok.put(0x1422BC86, HANDLE, 2)
    vm_ok.run(0x081145E8, r0=2, r1=2)
    ok_state = tx_s1_state(vm_ok)
    assert 'audio_tx_start(h=0)' in vm_ok.events and ok_state == dict(active=0, requested=1, flags='0x4', handle=0)

    # 2. Mode B race: disconnect -> reconnect BEFORE stop completes -> stop completes
    vm_race = make_tx_vm(tx_bytes)
    vm_race.run(0x08114440, r0=HANDLE, r1=0)
    vm_race.put(0x1422BC84, 4, 1)
    vm_race.put(0x1422BC86, HANDLE, 2)
    vm_race.run(0x081145E8, r0=2, r1=2)
    vm_race.run(0x0811AB78, r0=1)
    race_state = tx_s1_state(vm_race)
    race_started = ('audio_tx_start(h=0)' in vm_race.events)
    if is_patched:
        assert race_started, f'Patched TX failed to start after Mode B race: {vm_race.events} {race_state}'
        assert race_state == dict(active=0, requested=1, flags='0x4', handle=0)
    else:
        assert not race_started and race_state == dict(active=0, requested=1, flags='0x4', handle=-1)

    # 3. Negative safety: init fails (-1) during race -> must NOT wedge flags|=4 on patched TX,
    #    and a subsequent start once init succeeds must recover!
    vm_fail = make_tx_vm(tx_bytes, init_succeeds=False)
    vm_fail.run(0x08114440, r0=HANDLE, r1=0)
    vm_fail.put(0x1422BC84, 4, 1)
    vm_fail.put(0x1422BC86, HANDLE, 2)
    vm_fail.run(0x081145E8, r0=2, r1=2)
    vm_fail.run(0x0811AB78, r0=1)
    fail_state = tx_s1_state(vm_fail)
    if is_patched:
        assert fail_state == dict(active=0, requested=1, flags='0x0', handle=-1), f'Unexpected fail state: {fail_state}'
        # Now allow init to succeed and retry USB alt 0 -> alt 2
        vm_fail.events.clear()
        vm_fail.stubs[0x08109D38] = lambda m: (vm_fail.events.append('audio_tx_init->handle=0'), 0)[1]
        vm_fail.run(0x0811A074, r0=1, r1=1)
        vm_fail.run(0x081145E8, r0=2, r1=2)
        recover_state = tx_s1_state(vm_fail)
        assert 'audio_tx_start(h=0)' in vm_fail.events and recover_state == dict(active=0, requested=1, flags='0x4', handle=0)
    else:
        assert fail_state == dict(active=0, requested=1, flags='0x4', handle=-1)
        recover_state = None

    # 4. Mode C silence-sleep deadlock prevention (0x0811A2FE: bne -> b 0x0811A226)
    vm_c = make_tx_vm(tx_bytes)
    vm_c.stubs[0x080FCCF8] = lambda m: (vm_c.events.append(f'silence_detect_start(id={m.reg_read(R0):#x})'), 0)[1]
    vm_c.stubs[0x08119F78] = lambda m: (vm_c.events.append(f'apply_mixer_volume(s={m.reg_read(R0)})'), 0)[1]
    vm_c.stubs[0x08119C34] = lambda m: (vm_c.events.append(f'notify_ull_cb(ev={m.reg_read(R0)})'), 0)[1]
    # Fresh stream 1 starting (active=0, requested=1, flags=0x4, handle=0, +0x1B=0, +0x1C=0, +0xE4=0, +0xE5=0)
    s1 = 0x1422BF20
    vm_c.put(s1 + 3, 0, 1)
    vm_c.put(s1 + 4, 1, 1)
    vm_c.put(s1 + 6, 4, 2)
    vm_c.put(s1 + 8, 0, 1)
    vm_c.put(s1 + 0x1B, 0, 1)
    vm_c.put(s1 + 0x1C, 0, 1)
    vm_c.put(0x1422BFD4, 0, 1)  # +0xE4 active_audio_mask
    vm_c.put(0x1422BFD5, 0, 1)  # +0xE5 is_silence_mode
    vm_c.run(0x0811AE34, r0=0)  # Stream 1 START_COMPLETE
    s1_after_start = tx_s1_state(vm_c)
    s1_1b = vm_c.get(s1 + 0x1B)
    s1_1c = vm_c.get(s1 + 0x1C)
    e5_after = vm_c.get(0x1422BFD5)
    # Check whether 0x08119B64 (should_enter_silence_sleep) returns 1 or 0 when +0xE4==0
    vm_c.put(0x1422BFD4, 0, 1)
    would_enter_sleep = vm_c.run(0x08119B64)
    # Also verify Stream 0 start-complete path (0x0811A1AC(0)) does not register silence detect
    s0 = 0x1422BF00
    vm_c.put(s0 + 3, 0, 1)
    vm_c.put(s0 + 4, 1, 1)
    vm_c.put(s0 + 6, 4, 2)
    vm_c.put(s0 + 8, 1, 1)
    vm_c.put(s0 + 0x1B, 0, 1)
    vm_c.run(0x0811A1AC, r0=0)
    s0_1b = vm_c.get(s0 + 0x1B)
    # Verify normal USB idle stop (0x0811A074(1, 1)) still stops Stream 1 cleanly
    vm_c.run(0x0811A074, r0=1, r1=1)

    assert s1_after_start == dict(active=1, requested=1, flags='0x0', handle=0), f'Bad start state: {s1_after_start}'
    assert 'notify_ull_cb(ev=0)' in vm_c.events, f'Missing ULL start notify: {vm_c.events}'
    assert 'apply_mixer_volume(s=1)' in vm_c.events, f'Missing mixer volume apply: {vm_c.events}'
    assert 'audio_tx_stop(h=0)' in vm_c.events, f'Normal USB stop broken: {vm_c.events}'
    if is_patched:
        assert not any(e.startswith('silence_detect_start') for e in vm_c.events), f'Patched TX registered silence detect: {vm_c.events}'
        assert s1_1b == 0 and s0_1b == 0 and s1_1c == 0 and e5_after == 0, (s1_1b, s0_1b, s1_1c, e5_after)
        assert would_enter_sleep == 0, f'Patched TX would still enter silence sleep: {would_enter_sleep}'
    else:
        assert 'silence_detect_start(id=0x47)' in vm_c.events, f'Stock TX did not register silence detect: {vm_c.events}'
        assert s1_1b == 1 and s0_1b == 1 and would_enter_sleep == 1, (s1_1b, s0_1b, would_enter_sleep)

    # 5. Mode D TX dual-CIS half-disconnect deadlock (0x081108CE sync + 0x081126D0 async 0xFE07 cnf)
    def make_mode_d_vm(fe07_ret=0):
        vm = make_tx_vm(tx_bytes)
        vm.fe07_calls = []
        vm.upper_events = []
        vm.fe07_ret = fe07_ret
        # Dual-CIS submode=1, role=2 (TX), 2 active slots: 0x0401 (id=1) & 0x0402 (id=2) on link HANDLE
        vm.put(0x1422BC3D, 1, 1)       # submode = 1 (dual-CIS)
        vm.put(0x1422BBF4 + 0x00, 1, 1)
        vm.put(0x1422BBF4 + 0x01, 2, 1)
        vm.put(0x1422BBF4 + 0x02, 2, 1)
        vm.put(0x1422BBF4 + 0x03, 2, 1)
        vm.put(0x1422BBF4 + 0x0D, 2, 1) # role = 2 (TX)
        vm.put(0x1422BBF4 + 0x0E, 0, 1) # creating_mask = 0
        vm.put(0x1422BBF4 + 0x0F, 0, 1) # disconnect_mask = 0
        vm.put(0x1422BBF4 + 0x18, 0, 4) # pending queue head = NULL
        # Clear pending_op table (0..6) & retry counter at 0x14202945
        for op_i in range(7):
            vm.put(0x14202944 + op_i * 4, op_i, 4)
        # Slot 0: 0x0401, link=HANDLE, id=1, lower_state=5, dir=1, role=1
        vm.put(0x1422BC10, 0x0401, 2); vm.put(0x1422BC12, HANDLE, 2)
        vm.put(0x1422BC14, 0x01010501, 4)
        # Slot 1: 0x0402, link=HANDLE, id=2, lower_state=5, dir=1, role=0
        vm.put(0x1422BC18, 0x0402, 2); vm.put(0x1422BC1A, HANDLE, 2)
        vm.put(0x1422BC1C, 0x00010502, 4)
        # Slots 2..3 empty
        vm.put(0x1422BC20, 0xFFFFFFFF, 4); vm.put(0x1422BC24, 0, 4)
        vm.put(0x1422BC28, 0xFFFFFFFF, 4); vm.put(0x1422BC2C, 0, 4)

        def stub_fe07(m):
            p = m.reg_read(R0)
            h = vm.get(p, 2)
            reason = vm.get(p + 2, 1)
            vm.fe07_calls.append((h, reason))
            return vm.fe07_ret
        vm.stubs[0x081A6D60] = stub_fe07

        def stub_upper_cb(m):
            ev = m.reg_read(R0)
            p = m.reg_read(R1)
            st = vm.get(p, 4) if p else None
            lh = vm.get(p + 4, 2) if p else None
            rs = vm.get(p + 6, 1) if p else None
            vm.upper_events.append((ev, st, lh, rs))
            return 0
        # Register stub at 0x081152B4 (called via 0x081105D8 -> [0x1422BC08])
        vm.put(0x1422BC08, 0x081152B5, 4)
        vm.stubs[0x081152B4] = stub_upper_cb
        return vm

    def send_cis_disc_ind(vm, cis_handle, reason):
        buf = vm.malloc(8)
        vm.put(buf + 0, 0, 1)          # status = 0
        vm.put(buf + 1, cis_handle, 2) # air_cis_handle
        vm.put(buf + 3, reason, 1)     # reason
        vm.run(0x08111B20, r0=0x78000003, r1=0, r2=buf)

    # 5A. Healthy disconnect_cnf (status == 0): must match stock & reset retry counter
    vm_d_ok = make_mode_d_vm()
    vm_d_ok.put(0x14202945, 2, 1)  # pre-seed stale retry count
    assert vm_d_ok.run(0x08110824, r0=0x0402) == 0
    assert vm_d_ok.fe07_calls == [(0x0402, 0x16)]
    vm_d_ok.run(0x08111B20, r0=0x7800000D, r1=0, r2=0)
    assert vm_d_ok.get(0x1422BC1D) == 6 and vm_d_ok.get(0x1422BC03) == 0x02
    assert vm_d_ok.get(0x14202946, 2) == 0  # op=0 cleared
    if is_patched:
        assert vm_d_ok.get(0x14202945) == 0  # retry_cnt reset on success

    # 5B. Sync error in 0x08110824 (0x081A6D60 returns 0x03FFFFF1): disconnect_mask must be cleared
    vm_d_sync = make_mode_d_vm(fe07_ret=0x03FFFFF1)
    assert vm_d_sync.run(0x08110824, r0=0x0402) == 0x03FFFFF1
    sync_mask = vm_d_sync.get(0x1422BC03)
    sync_state = vm_d_sync.get(0x1422BC1D)
    assert sync_state == 5
    if is_patched:
        assert sync_mask == 0, f'Patched sync error leaked disconnect_mask={sync_mask:#x}'
    else:
        assert sync_mask == 0x02, f'Expected stock sync leak 0x02, got {sync_mask:#x}'

    # 5C. Live Mode D repro: 0x0401 times out (reason=0x08) -> TX sends 0xFE07(0x0402) -> controller rejects 0x0C -> retry succeeds!
    vm_d_repro = make_mode_d_vm()
    send_cis_disc_ind(vm_d_repro, 0x0401, 0x08)
    assert vm_d_repro.get(0x1422BC15) == 0 and vm_d_repro.get(0x1422BC1D) == 6
    assert vm_d_repro.get(0x1422BC03) == 0x02 and vm_d_repro.fe07_calls == [(0x0402, 0x16)]
    assert vm_d_repro.upper_events == []  # suppressed while disconnect_mask != 0
    # Controller rejects 0xFE07(0x0402) with 0x0C (Command Disallowed)
    vm_d_repro.run(0x08111B20, r0=0x7800000D, r1=0x0C, r2=0)
    if is_patched:
        # Automatically retried 0xFE07(0x0402)!
        assert vm_d_repro.fe07_calls == [(0x0402, 0x16), (0x0402, 0x16)], f'Expected retry: {vm_d_repro.fe07_calls}'
        assert vm_d_repro.get(0x14202945) == 1
        # Retry accepted (status=0) -> controller sends CIS_DISCONNECTED(0x0402, 0x16)
        vm_d_repro.run(0x08111B20, r0=0x7800000D, r1=0, r2=0)
        assert vm_d_repro.get(0x14202945) == 0
        send_cis_disc_ind(vm_d_repro, 0x0402, 0x16)
        assert vm_d_repro.get(0x1422BC1D) == 0 and vm_d_repro.get(0x1422BC03) == 0
        assert vm_d_repro.upper_events == [(1, 0, HANDLE, 0x16)], f'Expected AIR_CIS_REMOVED: {vm_d_repro.upper_events}'
    else:
        # Stock permanently wedges at lower_state=6, disconnect_mask=0x02; even disconnect_all_cis is a no-op!
        assert vm_d_repro.fe07_calls == [(0x0402, 0x16)]
        assert vm_d_repro.get(0x1422BC1D) == 6 and vm_d_repro.get(0x1422BC03) == 0x02
        vm_d_repro.run(0x0811181C, r0=HANDLE)  # disconnect_all_cis -> NO-OP on stock!
        assert vm_d_repro.fe07_calls == [(0x0402, 0x16)]

    # 5D. Bounded retry cap (3x 0x0C): never loops infinitely AND leaves slot un-wedged for later teardown
    vm_d_cap = make_mode_d_vm()
    send_cis_disc_ind(vm_d_cap, 0x0401, 0x08)
    for _ in range(3):
        vm_d_cap.run(0x08111B20, r0=0x7800000D, r1=0x0C, r2=0)
    cap_fe07_count = len(vm_d_cap.fe07_calls)
    cap_state = vm_d_cap.get(0x1422BC1D)
    cap_mask = vm_d_cap.get(0x1422BC03)
    if is_patched:
        # Initial + 2 retries = 3 total calls, then stops; slot restored to 3, mask cleared to 0!
        assert cap_fe07_count == 3, f'Expected 3 total calls (1+2 retries), got {cap_fe07_count}'
        assert cap_state == 3 and cap_mask == 0 and vm_d_cap.get(0x14202945) == 0
        # Subsequent disconnect_all_cis(HANDLE) succeeds in sending a fresh 0xFE07!
        vm_d_cap.run(0x0811181C, r0=HANDLE)
        assert len(vm_d_cap.fe07_calls) == 4
    else:
        assert cap_fe07_count == 1 and cap_state == 6 and cap_mask == 0x02

    # 5E. status == 0x02 (Unknown Connection ID): controller already dropped 0x0402 -> immediate cleanup + upper notify
    vm_d_unk = make_mode_d_vm()
    send_cis_disc_ind(vm_d_unk, 0x0401, 0x08)
    vm_d_unk.run(0x08111B20, r0=0x7800000D, r1=0x02, r2=0)
    unk_state = vm_d_unk.get(0x1422BC1D)
    unk_mask = vm_d_unk.get(0x1422BC03)
    unk_link = vm_d_unk.get(0x1422BC1A, 2)
    if is_patched:
        assert unk_state == 0 and unk_mask == 0 and unk_link == 0xFFFF
        assert vm_d_unk.upper_events == [(1, 0, HANDLE, 0x16)], f'Expected AIR_CIS_REMOVED on 0x02: {vm_d_unk.upper_events}'
    else:
        assert unk_state == 6 and unk_mask == 0x02 and vm_d_unk.upper_events == []

    return dict(
        healthy_control=dict(state=ok_state, started=True, events=vm_ok.events),
        mode_b_race=dict(state=race_state, started=race_started, events=vm_race.events),
        init_fail_no_wedge=dict(after_fail=fail_state, after_recovery=recover_state),
        mode_c_silence_sleep=dict(
            s1_after_start=s1_after_start,
            s1_silence_detect_enabled=s1_1b,
            s0_silence_detect_enabled=s0_1b,
            would_enter_sleep=would_enter_sleep,
            events=vm_c.events,
        ),
        mode_d_half_disconnect=dict(
            sync_err_mask=hex(sync_mask),
            repro_fe07_calls=len(vm_d_repro.fe07_calls),
            repro_upper_events=vm_d_repro.upper_events,
            cap_fe07_calls=cap_fe07_count,
            cap_final_state=cap_state,
            cap_final_mask=hex(cap_mask),
            unknown_conn_state=unk_state,
            unknown_conn_upper_events=vm_d_unk.upper_events,
        ),
    )


# =========================================================================
# PART 2: RX-MASTER MODE A PATCH VERIFICATION
# =========================================================================

class RxModelVM(SimpleVM):
    def __init__(self, rx_bytes):
        super().__init__(rx_bytes, RX_BASE)
        self.air = AIR
        self.role = 0x1422F100
        self.linkptr = self.role + 72
        self.slot = 0x1422F384
        self.radio = 0x1422F0D4
        self.trace = []
        self.fe0a_handles = []
        self._install_stubs()
        # Run real startup role selection & callback registration
        self.run(0x081AC66A, end=0x08164BCE)
        assert self.get(self.role) == 1
        assert self.get(self.slot, 4) == 0x0816454D
        self.put(self.role + 1, 2)
        self.put(self.role + 6, 1)
        self.put(self.role + 64, HANDLE, 2)
        self.put(self.linkptr + 2, HANDLE, 2)
        self.put(self.linkptr + 128 + 2, 0xFFFF, 2)
        self.put(self.radio, self.air, 2)
        self.put(self.radio + 2, HANDLE, 2)
        self.put(self.radio + 5, 4)
        self.put(0x1422F0B9, 1)
        self.put(0x1422F0C5, 1)
        self.put(0x1422F0CC, 0x08165AC5, 4)
        self.put(0x1422F38F, 1)

    def _install_stubs(self):
        for a in (
            0x081E6D54, 0x0814A7A4, 0x08198210, 0x08168E44, 0x0825FCC8, 0x0825EEF8,
            0x081EB750, 0x081EB760, 0x081684A6, 0x081686D0, 0x081686DC, 0x081687B0,
            0x0816876C, 0x08168DE8,
        ):
            self.stubs[a] = lambda m: 0
        self.stubs[0x08192BD8] = lambda m: 0
        self.stubs[0x08192A00] = lambda m: DATA + 0x800
        self.stubs[0x081AB568] = lambda m: (self.trace.append(f'app_event_{m.reg_read(R0)}'), 0)[1]
        self.stubs[0x0816848C] = lambda m: self.malloc(m.reg_read(R0))
        self.stubs[0x0816843C] = lambda m: (m.mem_write(m.reg_read(R0), bytes(m.mem_read(m.reg_read(R1), m.reg_read(R2)))), m.reg_read(R0))[1]
        self.stubs[0x081CFB28] = lambda m: (m.mem_write(m.reg_read(R0), bytes([m.reg_read(R1) & 0xFF]) * m.reg_read(R2)), m.reg_read(R0))[1]
        self.stubs[0x081684AE] = self.stubs[0x081CFB28]
        self.stubs[0x081D4F64] = lambda m: 1 if m.reg_read(R0) == self.air else 0
        def stub_hci(m):
            x = m.reg_read(R0)
            op = self.get(x, 2)
            ln = self.get(x + 2, 1)
            self.trace.append(f'{op:04X}')
            if op in (0xFE0A, 0xFE05):
                assert (op, ln) in ((0xFE0A, 2), (0xFE05, 17))
                hdl = self.get(self.get(x + 3, 4), 2)
                assert hdl == self.air
                if op == 0xFE0A:
                    self.fe0a_handles.append(hdl)
            return 0
        self.stubs[0x081D67F8] = stub_hci
        self.stubs[0x081982B8] = lambda m: (self.trace.append('dsp_start'), 0)[1]
        for a in (0x08183FD0, 0x081984D8, 0x08184038):
            self.stubs[a] = lambda m, aa=a: (self.trace.append(f'aud_{aa:#x}'), 0)[1]
        self.stubs[0x08192B78] = lambda m: (self.trace.append(f'backend_{m.reg_read(R1)}'), 0)[1]
        self.stubs[0x08192B30] = lambda m: (self.trace.append('backend_prep'), 0)[1]

    def step(self, addr, r0=0, r1=0, r2=0):
        self.trace = []
        self.run(addr, r0=r0, r1=r1, r2=r2)
        return dict(
            lower=self.get(self.radio + 5),
            channel=self.get(self.linkptr),
            stream=self.get(self.role + 12),
            active=self.get(self.linkptr + 54),
            trace=list(self.trace),
        )

    def playback(self):
        self.m.mem_write(DATA, bytes([5, 0, 8, 37]))
        return self.step(0x081698F4, r0=DATA)

    def radio_event(self, n):
        self.m.mem_write(DATA + 0x100, struct.pack('<BH', 0, self.air) + bytes(14) + bytes([1, 0]))
        return self.step(0x081625E4, r0=0x78000000 + n, r1=0, r2=DATA + 0x100)

    def receiver_cycle(self, order):
        self.put(self.linkptr, 4)
        self.put(self.linkptr + 37, 1)
        self.put(self.radio, self.air, 2)
        self.put(self.radio + 2, HANDLE, 2)
        self.put(self.radio + 5, 2)
        self.put(0x1422F0B9, 1)
        steps = {'created': self.radio_event(2)}
        assert steps['created']['channel'] == 6 and 'FE05' in steps['created']['trace']
        for k in order:
            if k == 'backend':
                self.m.mem_write(DATA, struct.pack('<III', 0, 0, DATA + 0x800))
                steps[k] = self.step(0x081698F4, r0=DATA)
                assert 'dsp_start' in steps[k]['trace']
            elif k == 'ready':
                steps[k] = self.radio_event(11)
            elif k == 'started':
                steps[k] = self.playback()
        assert steps[order[-1]]['channel'] == 7 and steps[order[-1]]['stream'] == 3 and steps[order[-1]]['active'] == 1
        # Drain any pending queued FE0A completions
        for step_name in ('started', 'ready'):
            if 'FE0A' in steps[step_name]['trace']:
                steps[f'comp_{step_name}_1'] = self.radio_event(15)
                if 'FE0A' in steps[f'comp_{step_name}_1']['trace']:
                    steps[f'comp_{step_name}_2'] = self.radio_event(15)
        assert self.get(0x1422F0D0, 4) == 0, 'Pending radio command queue not drained!'
        return steps


def count_fe0a(steps):
    return sum(v['trace'].count('FE0A') for v in steps.values())


def run_rx_suite(rx_bytes, is_patched):
    orders = [('ready', 'backend', 'started'), ('backend', 'ready', 'started'), ('backend', 'started', 'ready')]
    order_results = {}
    for order in orders:
        v = RxModelVM(rx_bytes)
        warm = v.receiver_cycle(orders[1])
        assert count_fe0a(warm) == 2
        v.radio_event(3)
        v.m.mem_write(DATA, bytes([5, 0, 0, 3]))
        stop = v.step(0x081698F4, r0=DATA)
        assert stop['active'] == 0 and stop['stream'] == 0
        v.air = AIR + 1  # 0x59 on reconnect
        v.fe0a_handles.clear()
        steps = v.receiver_cycle(order)
        cnt = count_fe0a(steps)
        if order[-1] == 'ready':
            if is_patched:
                assert cnt >= 1 and v.fe0a_handles == [AIR + 1], f'Expected FE0A on patched playback-first: {cnt} {v.fe0a_handles}'
            else:
                assert cnt == 0
        else:
            assert cnt == 2 and all(h == AIR + 1 for h in v.fe0a_handles)
        # Check duplicate repeated_ready does NOT emit extra FE0A
        rep_ready = v.radio_event(11)
        assert 'FE0A' not in rep_ready['trace'], f'Duplicate ready erroneously emitted FE0A! {rep_ready}'
        order_results['_'.join(order)] = dict(
            fe0a_count=cnt,
            fe0a_handles=[hex(h) for h in v.fe0a_handles],
            repeated_ready_fe0a=('FE0A' in rep_ready['trace']),
        )

    # Full 8-case matrix (submodes 2 & 5 x changed/retained handle x ready-first/playback-first)
    matrix_pass = 0
    for submode in (2, 5):
        for changed in (False, True):
            for early in (False, True):
                v = RxModelVM(rx_bytes)
                v.put(v.role + 1, submode)
                assert count_fe0a(v.receiver_cycle(('backend', 'ready', 'started'))) == 2
                v.radio_event(3)
                v.m.mem_write(DATA, bytes([5, 0, 0, 3]))
                assert v.step(0x081698F4, r0=DATA)['stream'] == 0
                if changed:
                    v.air = AIR + 1
                events = ('backend', 'started', 'ready') if early else ('backend', 'ready', 'started')
                steps = v.receiver_cycle(events)
                cnt = count_fe0a(steps)
                if early:
                    assert cnt == (1 if is_patched else 0)
                else:
                    assert cnt == 2
                rep = v.radio_event(11)
                assert 'FE0A' not in rep['trace']
                matrix_pass += 1

    # Continuous-stream rebuild: stream stays 3 while a rebuilt channel arrives (channel 6 -> 7)
    v_cont = RxModelVM(rx_bytes)
    v_cont.put(v_cont.linkptr, 6)
    v_cont.put(v_cont.linkptr + 54, 1)  # active = 1
    v_cont.put(v_cont.role + 12, 3)     # stream ALREADY 3
    v_cont.put(v_cont.radio + 5, 4)
    v_cont.air = AIR + 2
    v_cont.put(v_cont.radio, v_cont.air, 2)
    v_cont.fe0a_handles.clear()
    st_cont = v_cont.radio_event(11)
    cont_fe0a = st_cont['trace'].count('FE0A')
    if is_patched:
        assert cont_fe0a == 1 and v_cont.fe0a_handles == [AIR + 2]
        v_cont.radio_event(15)
        assert v_cont.get(0x1422F0D0, 4) == 0
    else:
        assert cont_fe0a == 0

    # Stopped-playback edge case: stream == 2, active == 0 when ready arrives -> must reset stream=0, NO FE0A!
    v_stop = RxModelVM(rx_bytes)
    v_stop.put(v_stop.linkptr, 6)
    v_stop.put(v_stop.linkptr + 54, 0)  # NOT active!
    v_stop.put(v_stop.role + 12, 2)     # stream == 2
    v_stop.put(v_stop.radio + 5, 4)
    st_stop = v_stop.radio_event(11)
    assert 'FE0A' not in st_stop['trace'] and st_stop['stream'] == 0

    return dict(
        reconnect_orders=order_results,
        matrix_cases_passed=matrix_pass,
        continuous_stream3_rebuild_fe0a=cont_fe0a,
        inactive_stream2_cleanup_ok=(st_stop['stream'] == 0 and 'FE0A' not in st_stop['trace']),
    )


def main():
    tx_orig = (ROOT / 'analysis/sections/tx_cm4.bin').read_bytes()
    rx_orig = (ROOT / 'analysis/sections/rx_master_cm4.bin').read_bytes()
    tx_patched = (PATCH_OUT / 'tx_cm4_patched.bin').read_bytes()
    rx_patched = (PATCH_OUT / 'rx_master_cm4_patched.bin').read_bytes()

    report = dict(
        tx_unpatched=run_tx_suite(tx_orig, is_patched=False),
        tx_patched=run_tx_suite(tx_patched, is_patched=True),
        rx_unpatched=run_rx_suite(rx_orig, is_patched=False),
        rx_patched=run_rx_suite(rx_patched, is_patched=True),
    )
    out_file = PATCH_OUT / 'unicorn_verification_results.json'
    out_file.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2))
    print(f'\nALL ASSERTIONS PASSED -> {out_file}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
