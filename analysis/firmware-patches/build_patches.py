"""Build minimal, Capstone-verified binary patches for TX and RX-master CM4 images.

Does NOT modify original firmware images or flash any device.
Outputs patched candidate sections and a detailed manifest under analysis/firmware-patches/out/.
"""
from pathlib import Path
import hashlib
import json
import struct
import sys

import capstone

ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = Path(__file__).resolve().parent / 'out'

TX_BASE = 0x080B1000
TX_ORIG_SHA = '654137a655e2fbbdc438b882453d3fc3faa7ecf9e0ece26362998458ceda0781'
TX_CAVE_ADDR = 0x081F5900  # Inside verified 2,000-byte trailing 0xFF padding (0x081F5830..0x081F6000)

RX_BASE = 0x08133000
RX_ORIG_SHA = 'f65d39769a6fa3335a87523826b6ae29cda111f8525bc2d4d13232d8ae421e96'
RX_CAVE_ADDR = 0x082AB800  # Inside verified 2,240-byte trailing 0xFF padding (0x082AB740..0x082AC000)


# --- Exact ARMv7-M Thumb / Thumb-2 instruction encoders ---

def thumb_bl(pc, target):
    """Encode 32-bit Thumb-2 BL <target> at address `pc`."""
    delta = target - (pc + 4)
    if not (-16777216 <= delta <= 16777214) or (delta & 1):
        raise ValueError(f'BL out of range or unaligned: pc={pc:#x} target={target:#x} delta={delta}')
    imm = delta >> 1
    s = (imm >> 23) & 1
    i1 = (imm >> 22) & 1
    i2 = (imm >> 21) & 1
    j1 = (~(i1 ^ s)) & 1
    j2 = (~(i2 ^ s)) & 1
    imm10 = (imm >> 11) & 0x3FF
    imm11 = imm & 0x7FF
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = 0xD000 | (j1 << 13) | (j2 << 11) | imm11
    return struct.pack('<HH', hw1, hw2)


def t16(word):
    return struct.pack('<H', word)


def t32(hw1, hw2):
    return struct.pack('<HH', hw1, hw2)


def thumb_b_cond(pc, target, cond):
    """Encode 16-bit Thumb B<cond> (T1 encoding). cond: 0=EQ, 1=NE."""
    delta = target - (pc + 4)
    if not (-256 <= delta <= 254) or (delta & 1):
        raise ValueError(f'B<cond> out of range: pc={pc:#x} target={target:#x} delta={delta}')
    imm8 = (delta >> 1) & 0xFF
    return t16(0xD000 | (cond << 8) | imm8)


def disasm_bytes(data, base):
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS)
    rows = []
    for ins in md.disasm(data, base):
        rows.append(f'0x{ins.address:08x}: {ins.bytes.hex():8s}  {ins.mnemonic:10s} {ins.op_str}'.rstrip())
    if sum(len(ins.bytes) for ins in md.disasm(data, base)) != len(data):
        raise AssertionError(f'Capstone failed to decode all bytes at {base:#x}')
    return rows


def assemble_tx_cave(cave_addr):
    """Assemble TX Mode B patch cave at cave_addr.

    Hooked from 0x0811A80A (replacing `bl 0x08119adc` inside 0x0811A770).
    Live registers on entry: r0=r6=stream_id (0/1), r1=4, r5=stream_struct.
    """
    # Pass 1: calculate label offsets cleanly
    # Layout:
    # +0x00 (2): push {r4, r7, lr}           -> 0xB590
    # +0x02 (4): ldrsb.w r3, [r5, #8]        -> 0xF995 0x3008
    # +0x06 (2): adds r3, r3, #1             -> 0x1C5B
    # +0x08 (2): bne set_flag                -> patch after layout
    # +0x0A (4): bl 0x08117c44               ; r0 = audio submode
    # +0x0E (2): mov r4, r0                  -> 0x4604
    # +0x10 (4): bl 0x08117f28               ; r0 = a4
    # +0x14 (2): mov r3, r0                  -> 0x4603
    # +0x16 (2): mov r2, r6                  -> 0x4632
    # +0x18 (2): ldrb r1, [r5, #0]           -> 0x7829
    # +0x1A (2): mov r0, r4                  -> 0x4620
    # +0x1C (4): bl 0x0811a3b4               ; re-init stream handle
    # +0x20 (4): ldrsb.w r3, [r5, #8]        -> 0xF995 0x3008
    # +0x24 (2): adds r3, r3, #1             -> 0x1C5B
    # +0x26 (2): beq done_no_flag            -> patch after layout
    # set_flag (+0x28):
    # +0x28 (2): mov r0, r6                  -> 0x4630
    # +0x2A (2): movs r1, #4                 -> 0x2104
    # +0x2C (4): bl 0x08119adc               ; set STARTING flag (4)
    # done_no_flag (+0x30):
    # +0x30 (2): pop {r4, r7, pc}            -> 0xBD90
    # Total: 0x32 (50 bytes)
    set_flag = cave_addr + 0x28
    done_no_flag = cave_addr + 0x30

    code = bytearray()
    code += t16(0xB590)                                   # +0x00 push {r4, r7, lr}
    code += t32(0xF995, 0x3008)                           # +0x02 ldrsb.w r3, [r5, #8]
    code += t16(0x1C5B)                                   # +0x06 adds r3, r3, #1
    code += thumb_b_cond(cave_addr + len(code), set_flag, 1)       # +0x08 bne set_flag
    code += thumb_bl(cave_addr + len(code), 0x08117C44)   # +0x0A bl 0x08117c44
    code += t16(0x4604)                                   # +0x0E mov r4, r0
    code += thumb_bl(cave_addr + len(code), 0x08117F28)   # +0x10 bl 0x08117f28
    code += t16(0x4603)                                   # +0x14 mov r3, r0
    code += t16(0x4632)                                   # +0x16 mov r2, r6
    code += t16(0x7829)                                   # +0x18 ldrb r1, [r5, #0]
    code += t16(0x4620)                                   # +0x1A mov r0, r4
    code += thumb_bl(cave_addr + len(code), 0x0811A3B4)   # +0x1C bl 0x0811a3b4
    code += t32(0xF995, 0x3008)                           # +0x20 ldrsb.w r3, [r5, #8]
    code += t16(0x1C5B)                                   # +0x24 adds r3, r3, #1
    code += thumb_b_cond(cave_addr + len(code), done_no_flag, 0)   # +0x26 beq done_no_flag
    assert cave_addr + len(code) == set_flag
    code += t16(0x4630)                                   # +0x28 mov r0, r6
    code += t16(0x2104)                                   # +0x2A movs r1, #4
    code += thumb_bl(cave_addr + len(code), 0x08119ADC)   # +0x2C bl 0x08119adc
    assert cave_addr + len(code) == done_no_flag
    code += t16(0xBD90)                                   # +0x30 pop {r4, r7, pc}
    return bytes(code)


def assemble_rx_cave(cave_addr):
    """Assemble RX-master Mode A patch cave at cave_addr.

    Hooked from 0x08165F3C (replacing `movs r3, #7; strb r3, [r0]` inside 0x08165AC4 case 2).
    Live registers on entry: r0 = r5 = channel_rec, r6 = 0x1422F100.
    """
    # Layout:
    # +0x00 (2): push {r0, r1, r2, r4, lr}   -> 0xB517
    # +0x02 (2): ldrb r4, [r5, #0]           -> 0x782C  (old channel state)
    # +0x04 (2): movs r3, #7                 -> 0x2307
    # +0x06 (2): strb r3, [r5, #0]           -> 0x702B  (channel_rec->state = 7)
    # +0x08 (2): cmp  r4, #7                 -> 0x2C07  (already state 7 -> duplicate ready?)
    # +0x0A (2): beq  rx_done                -> patch
    # +0x0C (2): ldrb r3, [r6, #0]           -> 0x7833  (role)
    # +0x0E (2): cmp  r3, #1                 -> 0x2B01  (headset master role 1?)
    # +0x10 (2): bne  rx_done                -> patch
    # +0x12 (2): ldrb r3, [r6, #0xc]         -> 0x7B33  (stream_state)
    # +0x14 (2): cmp  r3, #2                 -> 0x2B02
    # +0x16 (2): beq  rx_check_active        -> patch
    # +0x18 (2): cmp  r3, #3                 -> 0x2B03
    # +0x1A (2): bne  rx_done                -> patch
    # rx_check_active (+0x1C):
    # +0x1C (4): bl   0x08163b64             ; downlink playback active?
    # +0x20 (2): cmp  r0, #0                 -> 0x2800
    # +0x22 (2): beq  rx_done                -> patch (leave stream=2 so orig cleans up)
    # +0x24 (2): movs r3, #3                 -> 0x2303
    # +0x26 (2): strb r3, [r6, #0xc]         -> 0x7333  (stream_state = 3)
    # +0x28 (2): ldrh r0, [r5, #2]           -> 0x8868  (r0 = channel_rec->link_handle)
    # +0x2A (4): bl   0x081623f8             ; unmute_air_cis(link_handle) -> HCI 0xFE0A
    # rx_done (+0x2E):
    # +0x2E (2): pop  {r0, r1, r2, r4, pc}   -> 0xBD17
    # Total: 0x30 (48 bytes)
    rx_check_active = cave_addr + 0x1C
    rx_done = cave_addr + 0x2E

    code = bytearray()
    code += t16(0xB517)                                            # +0x00 push {r0, r1, r2, r4, lr}
    code += t16(0x782C)                                            # +0x02 ldrb r4, [r5, #0]
    code += t16(0x2307)                                            # +0x04 movs r3, #7
    code += t16(0x702B)                                            # +0x06 strb r3, [r5, #0]
    code += t16(0x2C07)                                            # +0x08 cmp r4, #7
    code += thumb_b_cond(cave_addr + len(code), rx_done, 0)        # +0x0A beq rx_done
    code += t16(0x7833)                                            # +0x0C ldrb r3, [r6, #0]
    code += t16(0x2B01)                                            # +0x0E cmp r3, #1
    code += thumb_b_cond(cave_addr + len(code), rx_done, 1)        # +0x10 bne rx_done
    code += t16(0x7B33)                                            # +0x12 ldrb r3, [r6, #0xc]
    code += t16(0x2B02)                                            # +0x14 cmp r3, #2
    code += thumb_b_cond(cave_addr + len(code), rx_check_active, 0)# +0x16 beq rx_check_active
    code += t16(0x2B03)                                            # +0x18 cmp r3, #3
    code += thumb_b_cond(cave_addr + len(code), rx_done, 1)        # +0x1A bne rx_done
    assert cave_addr + len(code) == rx_check_active
    code += thumb_bl(cave_addr + len(code), 0x08163B64)            # +0x1C bl 0x08163b64
    code += t16(0x2800)                                            # +0x20 cmp r0, #0
    code += thumb_b_cond(cave_addr + len(code), rx_done, 0)        # +0x22 beq rx_done
    code += t16(0x2303)                                            # +0x24 movs r3, #3
    code += t16(0x7333)                                            # +0x26 strb r3, [r6, #0xc]
    code += t16(0x8868)                                            # +0x28 ldrh r0, [r5, #2]
    code += thumb_bl(cave_addr + len(code), 0x081623F8)            # +0x2A bl 0x081623f8
    assert cave_addr + len(code) == rx_done
    code += t16(0xBD17)                                            # +0x2E pop {r0, r1, r2, r4, pc}
    return bytes(code)


def build():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    tx_orig = (ROOT / 'analysis/sections/tx_cm4.bin').read_bytes()
    rx_orig = (ROOT / 'analysis/sections/rx_master_cm4.bin').read_bytes()
    assert hashlib.sha256(tx_orig).hexdigest() == TX_ORIG_SHA
    assert hashlib.sha256(rx_orig).hexdigest() == RX_ORIG_SHA

    # --- Build TX patch (Mode B + Mode C) ---
    tx_patched = bytearray(tx_orig)
    tx_hook_addr = 0x0811A80A
    tx_hook_off = tx_hook_addr - TX_BASE
    tx_orig_hook = bytes(tx_patched[tx_hook_off : tx_hook_off + 4])
    assert tx_orig_hook == bytes.fromhex('fff767f9'), f'Unexpected TX hook bytes: {tx_orig_hook.hex()}'

    tx_cave_code = assemble_tx_cave(TX_CAVE_ADDR)
    tx_cave_off = TX_CAVE_ADDR - TX_BASE
    assert all(b == 0xFF for b in tx_patched[tx_cave_off : tx_cave_off + len(tx_cave_code) + 16]), 'TX cave not blank 0xFF'
    tx_new_hook = thumb_bl(tx_hook_addr, TX_CAVE_ADDR)
    tx_patched[tx_hook_off : tx_hook_off + 4] = tx_new_hook
    tx_patched[tx_cave_off : tx_cave_off + len(tx_cave_code)] = tx_cave_code

    # Mode C fix: inside 0x0811A1AC (USB stream start-complete handler), skip DSP silence-sleep
    # registration (0x080FCCF8) by changing `bne 0x0811a226` (92 d1) -> `b 0x0811a226` (92 e7).
    # Prevents TX from entering silence-sleep deadlock (`flag_e5=1`, `stream[+0x1C]=1`, air CIS down
    # while `app_active=1`) when DSP misses non-silence wakeup. Normal USB idle stop (SetInterface
    # alt=0 -> 0x08115D70 -> 0x0811A074 -> 0x08113E60) still tears down air CIS cleanly.
    tx_mode_c_addr = 0x0811A2FE
    tx_mode_c_off = tx_mode_c_addr - TX_BASE
    tx_mode_c_orig = bytes(tx_patched[tx_mode_c_off : tx_mode_c_off + 2])
    assert tx_mode_c_orig == bytes.fromhex('92d1'), f'Unexpected TX Mode C bytes: {tx_mode_c_orig.hex()}'
    tx_mode_c_new = bytes.fromhex('92e7')
    tx_mode_c_disasm = disasm_bytes(tx_mode_c_new, tx_mode_c_addr)
    assert any('b ' in line and '#0x811a226' in line for line in tx_mode_c_disasm), f'Unexpected Mode C disasm: {tx_mode_c_disasm}'
    tx_patched[tx_mode_c_off : tx_mode_c_off + 2] = tx_mode_c_new

    tx_out = OUT_DIR / 'tx_cm4_patched.bin'
    tx_out.write_bytes(bytes(tx_patched))

    # --- Build RX-master patch ---
    rx_patched = bytearray(rx_orig)
    rx_hook_addr = 0x08165F3C
    rx_hook_off = rx_hook_addr - RX_BASE
    rx_orig_hook = bytes(rx_patched[rx_hook_off : rx_hook_off + 4])
    assert rx_orig_hook == bytes.fromhex('07230370'), f'Unexpected RX hook bytes: {rx_orig_hook.hex()}'

    rx_cave_code = assemble_rx_cave(RX_CAVE_ADDR)
    rx_cave_off = RX_CAVE_ADDR - RX_BASE
    assert all(b == 0xFF for b in rx_patched[rx_cave_off : rx_cave_off + len(rx_cave_code) + 16]), 'RX cave not blank 0xFF'
    rx_new_hook = thumb_bl(rx_hook_addr, RX_CAVE_ADDR)
    rx_patched[rx_hook_off : rx_hook_off + 4] = rx_new_hook
    rx_patched[rx_cave_off : rx_cave_off + len(rx_cave_code)] = rx_cave_code

    rx_out = OUT_DIR / 'rx_master_cm4_patched.bin'
    rx_out.write_bytes(bytes(rx_patched))

    manifest = {
        'firmware_version': '6.163.1646.0',
        'status': 'offline_unicorn_candidate_only_not_flashed',
        'tx_patch': {
            'purpose': 'Fix Mode B TX reconnect-before-stop race (0x0811A80A -> 0x081F5900) + Mode C silence-sleep deadlock (0x0811A2FE: bne -> b 0x0811A226 skips DSP silence-sleep registration while preserving normal USB alt=0 teardown).',
            'original_sha256': TX_ORIG_SHA,
            'patched_sha256': hashlib.sha256(tx_patched).hexdigest(),
            'hook_addr': hex(tx_hook_addr),
            'hook_orig_hex': tx_orig_hook.hex(),
            'hook_orig_disasm': disasm_bytes(tx_orig_hook, tx_hook_addr),
            'hook_new_hex': tx_new_hook.hex(),
            'hook_new_disasm': disasm_bytes(tx_new_hook, tx_hook_addr),
            'mode_c_addr': hex(tx_mode_c_addr),
            'mode_c_orig_hex': tx_mode_c_orig.hex(),
            'mode_c_orig_disasm': disasm_bytes(tx_mode_c_orig, tx_mode_c_addr),
            'mode_c_new_hex': tx_mode_c_new.hex(),
            'mode_c_new_disasm': tx_mode_c_disasm,
            'cave_addr': hex(TX_CAVE_ADDR),
            'cave_len': len(tx_cave_code),
            'cave_disasm': disasm_bytes(tx_cave_code, TX_CAVE_ADDR),
            'output_file': str(tx_out),
        },
        'rx_master_patch': {
            'purpose': 'Fix Mode A RX-master playback-before-ready race: when a channel transitions to state 7 while role==1 and stream_state in (2,3) with active downlink, call 0x081623F8 (unmute_air_cis -> HCI 0xFE0A).',
            'original_sha256': RX_ORIG_SHA,
            'patched_sha256': hashlib.sha256(rx_patched).hexdigest(),
            'hook_addr': hex(rx_hook_addr),
            'hook_orig_hex': rx_orig_hook.hex(),
            'hook_orig_disasm': disasm_bytes(rx_orig_hook, rx_hook_addr),
            'hook_new_hex': rx_new_hook.hex(),
            'hook_new_disasm': disasm_bytes(rx_new_hook, rx_hook_addr),
            'cave_addr': hex(RX_CAVE_ADDR),
            'cave_len': len(rx_cave_code),
            'cave_disasm': disasm_bytes(rx_cave_code, RX_CAVE_ADDR),
            'output_file': str(rx_out),
        },
    }
    manifest_path = OUT_DIR / 'patch_manifest.json'
    manifest_path.write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(build())
