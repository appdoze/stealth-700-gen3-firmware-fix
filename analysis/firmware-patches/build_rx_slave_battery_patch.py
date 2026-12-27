"""Build, Unicorn-verify, and repack the rx_slave live battery-refresh firmware patch.

Root cause (verified in rx_slave_cm4.bin, base VA 0x080A1000):
  - rx_slave runs the CoAP server answering OR:GSI ("240" BatteryLevel, "250" BatteryCharging).
  - Its CoAP refresh helper 0x0811B8A0(0x24) calls battery_management_get_battery_property(7)
    (rx_slave's live Linear_task smoothed %), and coap_server_task's 30 ms loop automatically
    detects current != published, updates OR:GSI, and pushes UP:GSI.
  - However, 0x0811B8A0(0x24) is only called once at boot (via one-shot event 0x17 @ 0x0810B31E,
    and even then ONLY when NVID_APP_FOTA_NVKEY_COMPLETE != 1 and CHG_IN == 0) and never re-armed.
  - As a result, BatteryLevel ("240") freezes at its boot-time value (e.g. 100% after unplugging)
    even while rx_slave's internal Linear_task accurately tracks live unplugged drain.

Fix (minimal 3-site hook + 44-byte cave at 0x081F5100 inside 4,004-byte trailing 0xFF padding):
  1. 0x0810B024 (4 B): `bl 0x0810AF5C` -> `nop; nop` (avoid duplicate boot event 0x17)
  2. 0x0810B032 (4 B): `bl 0x0810B908` -> `bl 0x081F5100` (cave_boot: preserves exact call & r0
     return value of 0x0810B908, then schedules single event 0x17 after 5,000 ms unconditionally)
  3. 0x0810B320 (4 B): `bl 0x0811B8A0` -> `bl 0x081F5120` (cave_evt17: calls 0x0811B8A0(0x24)
     to refresh BatteryLevel from live Linear_task, then re-arms event 0x17 in 15,000 ms forever)

Offline only — never modifies original firmware-reference files or flashes any device.
"""
from __future__ import annotations

import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import struct
import sys

PATCH_DIR = Path(__file__).resolve().parent
ROOT = PATCH_DIR.parents[1]
OUT_DIR = PATCH_DIR / 'out'
if str(PATCH_DIR) not in sys.path:
    sys.path.insert(0, str(PATCH_DIR))

_env_pylibs = os.environ.get('UNICORN_PYLIBS')
for _cand in ([Path(_env_pylibs)] if _env_pylibs else []) + [ROOT / 'tools' / 'python-libs']:
    _init = _cand / 'unicorn' / '__init__.py'
    if _init.exists() and os.access(_init, os.R_OK):
        sys.path.insert(0, str(_cand))
        break

import capstone
try:
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB
    from unicorn.arm_const import (
        UC_ARM_REG_LR,
        UC_ARM_REG_PC,
        UC_ARM_REG_R0,
        UC_ARM_REG_R1,
        UC_ARM_REG_R4,
        UC_ARM_REG_R5,
        UC_ARM_REG_R6,
        UC_ARM_REG_R7,
        UC_ARM_REG_SP,
    )
    HAS_UNICORN = True
except Exception:
    HAS_UNICORN = False

from build_patches import disasm_bytes, t16, t32, thumb_bl
from repack_fota import build_fota_package, parse_original_fota
from dryrun_airoha_dll import FotaPackageInformation, TYPE_NAMES, find_dll

RX_SLAVE_BASE = 0x080A1000
RX_SLAVE_ORIG_SHA = '1e20d64a2738e90e35f076cde95576effc203e98e97beed4aaad9da5e7e6ea98'
RX_SLAVE_ORIG_FOTA = (
    ROOT / 'firmware-reference/10F5_2264/61631646/VTB_2264_THUNDERBIRD_RX_s_fota_package_v6_163_1646.bin'
)
RX_SLAVE_SECTION_BIN = ROOT / 'analysis/sections/rx_slave_cm4.bin'

HOOK_DEDUP_ADDR = 0x0810B024   # orig: fff79aff (bl 0x0810af5c)
HOOK_BOOT_ADDR = 0x0810B032    # orig: 00f069fc (bl 0x0810b908)
HOOK_EVT17_ADDR = 0x0810B320   # orig: 10f0befa (bl 0x0811b8a0)

CAVE_BOOT_ADDR = 0x081F5100
CAVE_EVT17_ADDR = 0x081F5120

FN_SEND_EVENT = 0x0810AF5C
FN_ORIG_BOOT_CHK = 0x0810B908
FN_COAP_REFRESH = 0x0811B8A0

BOOT_DELAY_MS = 5000     # 0x1388
POLL_PERIOD_MS = 15000   # 0x3A98


def thumb_movw(rd: int, imm16: int) -> bytes:
    """Encode 32-bit Thumb-2 MOVW Rd, #imm16."""
    assert 0 <= rd <= 12 and 0 <= imm16 <= 0xFFFF
    imm4 = (imm16 >> 12) & 0xF
    i = (imm16 >> 11) & 1
    imm3 = (imm16 >> 8) & 0x7
    imm8 = imm16 & 0xFF
    hw1 = 0xF240 | (i << 10) | imm4
    hw2 = (imm3 << 12) | (rd << 8) | imm8
    return t32(hw1, hw2)


def assemble_cave_boot(addr: int) -> bytes:
    code = bytearray()
    code += t16(0xB510)                                 # push {r4, lr}
    code += thumb_bl(addr + len(code), FN_ORIG_BOOT_CHK)  # bl 0x0810b908
    code += t16(0x4604)                                 # mov r4, r0
    code += thumb_movw(1, BOOT_DELAY_MS)                # movw r1, #5000
    code += t16(0x2017)                                 # movs r0, #0x17
    code += thumb_bl(addr + len(code), FN_SEND_EVENT)   # bl 0x0810af5c
    code += t16(0x4620)                                 # mov r0, r4
    code += t16(0xBD10)                                 # pop {r4, pc}
    return bytes(code)


def assemble_cave_evt17(addr: int) -> bytes:
    code = bytearray()
    code += t16(0xB510)                                 # push {r4, lr}
    code += t16(0x2024)                                 # movs r0, #0x24 (BatteryLevel)
    code += thumb_bl(addr + len(code), FN_COAP_REFRESH) # bl 0x0811b8a0
    code += thumb_movw(1, POLL_PERIOD_MS)               # movw r1, #15000
    code += t16(0x2017)                                 # movs r0, #0x17
    code += thumb_bl(addr + len(code), FN_SEND_EVENT)   # bl 0x0810af5c
    code += t16(0xBD10)                                 # pop {r4, pc}
    return bytes(code)


def verify_caves(patched_img: bytes) -> dict:
    """Strictly verify exact Thumb-2 disassembly of every hook/cave, plus Unicorn emulation if available."""
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS)

    def insns_at(va: int, length: int) -> list[tuple[str, str]]:
        off = va - RX_SLAVE_BASE
        return [(i.mnemonic, i.op_str) for i in md.disasm(patched_img[off : off + length], va)]

    assert insns_at(HOOK_DEDUP_ADDR, 4) == [('nop', ''), ('nop', '')]
    assert insns_at(HOOK_BOOT_ADDR, 4) == [('bl', f'#{CAVE_BOOT_ADDR:#x}')]
    assert insns_at(HOOK_EVT17_ADDR, 4) == [('bl', f'#{CAVE_EVT17_ADDR:#x}')]

    boot_insns = insns_at(CAVE_BOOT_ADDR, len(assemble_cave_boot(CAVE_BOOT_ADDR)))
    assert boot_insns == [
        ('push', '{r4, lr}'),
        ('bl', f'#{FN_ORIG_BOOT_CHK:#x}'),
        ('mov', 'r4, r0'),
        ('movw', f'r1, #{BOOT_DELAY_MS:#x}'),
        ('movs', 'r0, #0x17'),
        ('bl', f'#{FN_SEND_EVENT:#x}'),
        ('mov', 'r0, r4'),
        ('pop', '{r4, pc}'),
    ], f'Unexpected cave_boot disassembly: {boot_insns}'

    evt17_insns = insns_at(CAVE_EVT17_ADDR, len(assemble_cave_evt17(CAVE_EVT17_ADDR)))
    assert evt17_insns == [
        ('push', '{r4, lr}'),
        ('movs', 'r0, #0x24'),
        ('bl', f'#{FN_COAP_REFRESH:#x}'),
        ('movw', f'r1, #{POLL_PERIOD_MS:#x}'),
        ('movs', 'r0, #0x17'),
        ('bl', f'#{FN_SEND_EVENT:#x}'),
        ('pop', '{r4, pc}'),
    ], f'Unexpected cave_evt17 disassembly: {evt17_insns}'

    if not HAS_UNICORN:
        return {'capstone_exact_verified': True, 'unicorn_ran': False}

    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    flash_size = (len(patched_img) + 0xFFF) & ~0xFFF
    mu.mem_map(RX_SLAVE_BASE, flash_size)
    mu.mem_write(RX_SLAVE_BASE, patched_img)

    stack_base = 0x142F0000
    mu.mem_map(stack_base, 0x4000)

    # Place tiny `bx lr` stubs at target helper addresses and hook them to record exact calls
    stub_bx_lr = t16(0x4770)
    for fn in (FN_ORIG_BOOT_CHK, FN_SEND_EVENT, FN_COAP_REFRESH):
        mu.mem_write(fn, stub_bx_lr)

    calls = []

    def on_code(uc, address, _size, _user_data):
        if address == FN_ORIG_BOOT_CHK:
            calls.append(('orig_boot_chk',))
            uc.reg_write(UC_ARM_REG_R0, 0x12345678)
        elif address == FN_SEND_EVENT:
            calls.append(('send_event', uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)))
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif address == FN_COAP_REFRESH:
            calls.append(('coap_refresh', uc.reg_read(UC_ARM_REG_R0)))
            uc.reg_write(UC_ARM_REG_R0, 1)

    mu.hook_add(1 << 2, on_code)  # UC_HOOK_CODE = 4

    sentinel_lr = RX_SLAVE_BASE + 0x100
    # Test 1: cave_boot via hook instruction at HOOK_BOOT_ADDR
    calls.clear()
    mu.reg_write(UC_ARM_REG_SP, stack_base + 0x2000)
    mu.reg_write(UC_ARM_REG_LR, sentinel_lr | 1)
    mu.reg_write(UC_ARM_REG_R4, 0xCAFEBABE)
    mu.reg_write(UC_ARM_REG_R5, 0x11223344)
    mu.reg_write(UC_ARM_REG_R6, 0x55667788)
    mu.reg_write(UC_ARM_REG_R7, 0x99AABBCC)
    # Run from HOOK_BOOT_ADDR until HOOK_BOOT_ADDR + 4
    mu.emu_start(HOOK_BOOT_ADDR | 1, HOOK_BOOT_ADDR + 4)
    assert calls == [('orig_boot_chk',), ('send_event', 0x17, BOOT_DELAY_MS)], f'Unexpected boot calls: {calls}'
    assert mu.reg_read(UC_ARM_REG_R0) == 0x12345678, 'cave_boot clobbered r0 return value!'
    assert mu.reg_read(UC_ARM_REG_R4) == 0xCAFEBABE, 'cave_boot clobbered r4!'
    assert mu.reg_read(UC_ARM_REG_R5) == 0x11223344
    assert mu.reg_read(UC_ARM_REG_SP) == stack_base + 0x2000
    boot_calls = list(calls)

    # Test 2: cave_evt17 via hook instruction at HOOK_EVT17_ADDR
    calls.clear()
    mu.reg_write(UC_ARM_REG_SP, stack_base + 0x2000)
    mu.reg_write(UC_ARM_REG_R0, 0x24)
    mu.reg_write(UC_ARM_REG_R4, 0xDEADBEEF)
    mu.emu_start(HOOK_EVT17_ADDR | 1, HOOK_EVT17_ADDR + 4)
    assert calls == [('coap_refresh', 0x24), ('send_event', 0x17, POLL_PERIOD_MS)], f'Unexpected evt17 calls: {calls}'
    assert mu.reg_read(UC_ARM_REG_R4) == 0xDEADBEEF, 'cave_evt17 clobbered r4!'
    assert mu.reg_read(UC_ARM_REG_SP) == stack_base + 0x2000
    evt17_calls = list(calls)

    return {'boot_calls': boot_calls, 'evt17_calls': evt17_calls, 'verified': True}


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    orig = RX_SLAVE_SECTION_BIN.read_bytes()
    assert hashlib.sha256(orig).hexdigest() == RX_SLAVE_ORIG_SHA, 'rx_slave_cm4.bin SHA mismatch'

    img = bytearray(orig)
    assert img[HOOK_DEDUP_ADDR - RX_SLAVE_BASE : HOOK_DEDUP_ADDR - RX_SLAVE_BASE + 4] == bytes.fromhex('fff79aff')
    assert img[HOOK_BOOT_ADDR - RX_SLAVE_BASE : HOOK_BOOT_ADDR - RX_SLAVE_BASE + 4] == bytes.fromhex('00f069fc')
    assert img[HOOK_EVT17_ADDR - RX_SLAVE_BASE : HOOK_EVT17_ADDR - RX_SLAVE_BASE + 4] == bytes.fromhex('10f0befa')
    assert img[CAVE_BOOT_ADDR - RX_SLAVE_BASE : CAVE_EVT17_ADDR - RX_SLAVE_BASE + 0x40] == b'\xff' * 0x60

    cave_boot = assemble_cave_boot(CAVE_BOOT_ADDR)
    cave_evt17 = assemble_cave_evt17(CAVE_EVT17_ADDR)
    assert len(cave_boot) <= (CAVE_EVT17_ADDR - CAVE_BOOT_ADDR)

    nop2 = bytes.fromhex('00bf00bf')
    bl_boot = thumb_bl(HOOK_BOOT_ADDR, CAVE_BOOT_ADDR)
    bl_evt17 = thumb_bl(HOOK_EVT17_ADDR, CAVE_EVT17_ADDR)

    img[HOOK_DEDUP_ADDR - RX_SLAVE_BASE : HOOK_DEDUP_ADDR - RX_SLAVE_BASE + 4] = nop2
    img[HOOK_BOOT_ADDR - RX_SLAVE_BASE : HOOK_BOOT_ADDR - RX_SLAVE_BASE + 4] = bl_boot
    img[HOOK_EVT17_ADDR - RX_SLAVE_BASE : HOOK_EVT17_ADDR - RX_SLAVE_BASE + 4] = bl_evt17
    img[CAVE_BOOT_ADDR - RX_SLAVE_BASE : CAVE_BOOT_ADDR - RX_SLAVE_BASE + len(cave_boot)] = cave_boot
    img[CAVE_EVT17_ADDR - RX_SLAVE_BASE : CAVE_EVT17_ADDR - RX_SLAVE_BASE + len(cave_evt17)] = cave_evt17

    patched = bytes(img)
    emu = verify_caves(patched)

    out_cm4 = OUT_DIR / 'rx_slave_cm4_battery_patched.bin'
    out_cm4.write_bytes(patched)

    # Repack into Airoha FOTA package
    parsed = parse_original_fota(RX_SLAVE_ORIG_FOTA)
    assert parsed['sections'][1]['destination_offset'] == 0xA1000
    assert parsed['sections'][1]['bytes'] == orig
    sections = list(parsed['sections'])
    sections[1] = dict(sections[1], bytes=patched)
    fota_bytes = build_fota_package(
        sections,
        parsed['fields'],
        parsed['tlv_order'],
        compression=1,
    )
    out_fota = OUT_DIR / 'VTB_2264_THUNDERBIRD_RX_s_fota_battery_patched_v6_163_1646.bin'
    out_fota.write_bytes(fota_bytes)

    # Roundtrip parse verification
    recheck = parse_original_fota(out_fota)
    assert recheck['sections'][0]['bytes'] == parsed['sections'][0]['bytes']
    assert recheck['sections'][1]['bytes'] == patched

    # Verify with installed AirohaHidCoreLib.dll (file parse only, zero device I/O)
    dll_path = find_dll()
    os.add_dll_directory(str(dll_path.parent))
    lib = C.CDLL(str(dll_path))
    fn = lib.getDfuBinPackageInfo
    fn.argtypes = [C.c_char_p, C.POINTER(FotaPackageInformation)]
    fn.restype = C.c_int

    def probe_dll(p: Path) -> dict:
        info = FotaPackageInformation()
        rc = fn(str(p).encode('utf-8'), C.byref(info))
        return {
            'rc': rc,
            'type': TYPE_NAMES.get(rc, str(rc)),
            'category': info.product_category.decode('ascii', errors='replace'),
            'fw_name': info.fw_name.decode('ascii', errors='replace'),
            'version': info.version.decode('ascii', errors='replace'),
        }

    dll_orig = probe_dll(RX_SLAVE_ORIG_FOTA)
    dll_patched = probe_dll(out_fota)
    assert dll_orig == dll_patched, f'DLL parse mismatch: {dll_orig} != {dll_patched}'

    manifest = {
        'firmware_version': '6.163.1646.0',
        'target': 'rx_slave',
        'purpose': 'Periodic 15s live BatteryLevel (0x24 / "240") refresh in rx_slave CoAP server',
        'original_cm4_sha256': RX_SLAVE_ORIG_SHA,
        'patched_cm4_sha256': hashlib.sha256(patched).hexdigest(),
        'hooks': {
            'dedup_0x0810b024': {'orig': 'fff79aff', 'new': nop2.hex(), 'disasm': disasm_bytes(nop2, HOOK_DEDUP_ADDR)},
            'boot_0x0810b032': {'orig': '00f069fc', 'new': bl_boot.hex(), 'disasm': disasm_bytes(bl_boot, HOOK_BOOT_ADDR)},
            'evt17_0x0810b320': {'orig': '10f0befa', 'new': bl_evt17.hex(), 'disasm': disasm_bytes(bl_evt17, HOOK_EVT17_ADDR)},
        },
        'caves': {
            'cave_boot': {'addr': hex(CAVE_BOOT_ADDR), 'len': len(cave_boot), 'disasm': disasm_bytes(cave_boot, CAVE_BOOT_ADDR)},
            'cave_evt17': {'addr': hex(CAVE_EVT17_ADDR), 'len': len(cave_evt17), 'disasm': disasm_bytes(cave_evt17, CAVE_EVT17_ADDR)},
        },
        'unicorn': emu,
        'fota_package': {
            'file': str(out_fota),
            'size_bytes': len(fota_bytes),
            'sha256': hashlib.sha256(fota_bytes).hexdigest(),
            'dll_parity': dll_patched,
            'dll_sha256': hashlib.sha256(dll_path.read_bytes()).hexdigest(),
        },
    }
    (OUT_DIR / 'rx_slave_battery_patch_manifest.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
