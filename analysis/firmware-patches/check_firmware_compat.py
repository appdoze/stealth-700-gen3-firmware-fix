"""Read-only firmware version & bug-signature compatibility scanner for Stealth 700PC Gen 3.

Scans locally installed Turtle Beach Swarm II FOTA packages (or a user-supplied .bin path)
to check:
  1. Whether the package matches an officially verified & live-tested firmware release
     (currently 6.163.1646.0).
  2. On any OTHER version (older or newer), whether the exact Mode B (TX) or Mode A
     (RX-master) Thumb-2 bug patterns are still present, along with candidate hook/callee
     addresses and trailing 0xFF cave availability.

Strictly read-only: never patches, flashes, or exports proprietary firmware bytes.
Users on older firmware versions (e.g., 6.148.x) should update to 6.163.1646.0 in Swarm II
first to use the live-verified patches, or paste this script's JSON report into a GitHub
Issue to request verified multi-version support.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

PATCH_DIR = Path(__file__).resolve().parent
if str(PATCH_DIR) not in sys.path:
    sys.path.insert(0, str(PATCH_DIR))

from repack_fota import parse_original_fota

DEFAULT_SWARM_FW_DIR = Path(r'C:\Program Files\Turtle Beach Swarm II\Data\Firmware\STEALTH_700')
FLASH_BASE = 0x08000000

VERIFIED_PACKAGES = {
    '5a4018b5ea6d4bd54a20a218e481b06b5765b539f9c0df501ed0ccca0bb627c5': {
        'role': 'tx',
        'version': '6.163.1646.0',
        'status': 'supported_live_verified',
        'profile': 'tx-patched',
    },
    '85647a16c43dea6b2bf4542d1a7fe36fc38b5d412a7448c2ccc4343e2dfd5301': {
        'role': 'rx_master',
        'version': '6.163.1646.0',
        'status': 'supported_live_verified',
        'profile': 'rx-patched',
    },
    '1e69a5b721edd60e37857d520068875e26621f8fe40afca45bb4e44c5666c67a': {
        'role': 'rx_slave',
        'version': '6.163.1646.0',
        'status': 'supported_stock_partner',
        'profile': 'rx-patched (stock partner)',
    },
    '5868a83d7c26646c345a9ecb1d78497406e066e0f4d279a400b7fe93ce3e224d': {
        'role': 'tx',
        'version': '6.163.1646.0',
        'status': 'already_patched_tx_v6_163_1646_mode_b_only',
        'profile': 'tx-patched (legacy Mode B only)',
    },
    'fd37d2a77c0e5888d6413d93b0a7be9b94aa08becbc57c315f6f22ac9004a612': {
        'role': 'tx',
        'version': '6.163.1646.0',
        'status': 'already_patched_tx_v6_163_1646_mode_b_c_only',
        'profile': 'tx-patched (legacy Mode B + Mode C)',
    },
    '588b3452aee47a1cb7d56dab82d960d756031e07d6a99e11897606e410b18ea8': {
        'role': 'tx',
        'version': '6.163.1646.0',
        'status': 'already_patched_tx_v6_163_1646',
        'profile': 'tx-patched (built output: Mode B + Mode C + Mode D)',
    },
    '8570fdde8451db5c1bb51942199843af4610678d7e3da2d45bae7d0006e0e108': {
        'role': 'rx_master',
        'version': '6.163.1646.0',
        'status': 'already_patched_rx_master_v6_163_1646',
        'profile': 'rx-patched (built output)',
    },
}


def decode_thumb_bl(blob: bytes, off: int, pc: int) -> int | None:
    """Decode a 32-bit Thumb-2 BL instruction at `off` (virtual address `pc`)."""
    hw1, hw2 = struct.unpack_from('<HH', blob, off)
    if (hw1 & 0xF800) != 0xF000 or (hw2 & 0xD000) != 0xD000:
        return None
    s = (hw1 >> 10) & 1
    imm10 = hw1 & 0x3FF
    j1 = (hw2 >> 13) & 1
    j2 = (hw2 >> 11) & 1
    imm11 = hw2 & 0x7FF
    i1 = (~(j1 ^ s)) & 1
    i2 = (~(j2 ^ s)) & 1
    imm24 = (s << 23) | (i1 << 22) | (i2 << 21) | (imm10 << 11) | imm11
    if s:
        imm24 -= 1 << 24
    return (pc + 4) + (imm24 << 1)


def find_masked(blob: bytes, pattern: list[int | None]) -> list[int]:
    """Find all 2-byte aligned offsets in `blob` matching `pattern` (None = wildcard)."""
    n = len(pattern)
    # Anchor on the first fixed prefix bytes for speed
    anchor = bytearray()
    for b in pattern:
        if b is None:
            break
        anchor.append(b)
    hits = []
    start = 0
    while True:
        idx = blob.find(anchor, start)
        if idx < 0 or idx + n > len(blob):
            break
        if idx % 2 == 0:
            if all(p is None or blob[idx + i] == p for i, p in enumerate(pattern)):
                hits.append(idx)
        start = idx + 1
    return hits


def trailing_ff_bytes(blob: bytes) -> int:
    i = len(blob)
    while i > 0 and blob[i - 1] == 0xFF:
        i -= 1
    return len(blob) - i


# Masked Thumb-2 patterns for the exact unpatched bug sites (wildcards mask BL/branch offsets)
# TX Mode B: ldrh r3,[r5,#6]; and r3,r3,#6; cmp r3,#0; bne X; mov r0,r6; movs r1,#4;
#            bl <set_flag>; ldrsb.w r0,[r5,#8]; adds r3,r0,#1; beq X; bl <audio_tx_start>; cbz r0,X; movs r1,#4; mov r0,r6
TX_MODE_B_PATTERN = [
    0xEB, 0x88, 0x03, 0xF0, 0x06, 0x03, 0x00, 0x2B, None, 0xD1,
    0x30, 0x46, 0x04, 0x21, None, None, None, None,
    0x95, 0xF9, 0x08, 0x00, 0x43, 0x1C, None, 0xD0,
    None, None, None, None, None, 0xB1, 0x04, 0x21, 0x30, 0x46,
]

# RX-Master Mode A: movs r3,#7; strb r3,[r0]; ldrb r3,[r6,#0xc]; cmp r3,#2; bne X;
#                   bl <is_dl_active>; mov r4,r0; cbz r0,X; movs r3,#3; strb r3,[r6,#0xc]; ldrb r3,[r6,#0xc]
RX_MODE_A_PATTERN = [
    0x07, 0x23, 0x03, 0x70, 0x33, 0x7B, 0x02, 0x2B, None, 0xD1,
    None, None, None, None, 0x04, 0x46, None, 0xB1,
    0x03, 0x23, 0x33, 0x73, 0x33, 0x7B,
]


def inspect_fota_file(pkg_path: Path) -> dict:
    raw_pkg = pkg_path.read_bytes()
    pkg_sha = hashlib.sha256(raw_pkg).hexdigest()
    parsed = parse_original_fota(pkg_path)
    fields = parsed['fields']
    version = fields.get(0x13, b'').split(b'\x00')[0].decode('ascii', errors='replace')
    category = fields.get(0x20, b'').decode('ascii', errors='replace')
    project = fields.get(0x21, b'').decode('ascii', errors='replace')

    sections = parsed['sections']
    cm4 = sections[1] if len(sections) >= 2 else None
    cm4_bytes = cm4['bytes'] if cm4 else b''
    cm4_base = (FLASH_BASE + cm4['destination_offset']) if cm4 else 0

    entry = {
        'file_name': pkg_path.name,
        'size_bytes': len(raw_pkg),
        'package_sha256': pkg_sha,
        'version': version,
        'category': category,
        'project': project,
        'section_count': len(sections),
        'cm4_base': hex(cm4_base) if cm4 else None,
        'cm4_size': len(cm4_bytes) if cm4 else 0,
        'cm4_sha256': cm4['sha256'] if cm4 else None,
        'cm4_trailing_ff_bytes': trailing_ff_bytes(cm4_bytes) if cm4 else 0,
    }

    verified = VERIFIED_PACKAGES.get(pkg_sha)
    if verified:
        entry['compatibility'] = verified['status']
        entry['recommended_action'] = f"Supported & live-verified ({verified['profile']})."
    else:
        entry['compatibility'] = 'unverified_version_do_not_flash_yet'
        entry['recommended_action'] = (
            'Update to official 6.163.1646.0 via Swarm II to use live-verified patches, '
            'or share this JSON report in a GitHub Issue to request verified support for this version.'
        )

    # Run read-only bug signature checks on CM4
    tx_hits = find_masked(cm4_bytes, TX_MODE_B_PATTERN) if cm4_bytes else []
    rx_hits = find_masked(cm4_bytes, RX_MODE_A_PATTERN) if cm4_bytes else []

    tx_matches = []
    for off in tx_hits:
        hook_off = off + 14  # offset of `bl <set_flag>` inside TX_MODE_B_PATTERN
        hook_va = cm4_base + hook_off
        start_va = cm4_base + off + 26
        tx_matches.append({
            'hook_va': hex(hook_va),
            'set_flag_target': hex(t) if (t := decode_thumb_bl(cm4_bytes, hook_off, hook_va)) else None,
            'audio_tx_start_target': hex(t) if (t := decode_thumb_bl(cm4_bytes, off + 26, start_va)) else None,
        })

    rx_matches = []
    for off in rx_hits:
        hook_va = cm4_base + off
        bl_off = off + 10
        bl_va = cm4_base + bl_off
        rx_matches.append({
            'hook_va': hex(hook_va),
            'is_dl_active_target': hex(t) if (t := decode_thumb_bl(cm4_bytes, bl_off, bl_va)) else None,
        })

    is_tx = 'DONGLE' in category.upper()
    is_rx_master = 'MASTER' in category.upper()
    entry['signature_scan'] = {
        'tx_mode_b_applicable': is_tx,
        'tx_mode_b_bug_detected': is_tx and len(tx_matches) > 0 and not entry['compatibility'].startswith('already_patched'),
        'tx_mode_b_matches': tx_matches if is_tx else [],
        'rx_mode_a_applicable': is_rx_master,
        'rx_mode_a_bug_detected': is_rx_master and len(rx_matches) > 0,
        'rx_mode_a_matches': rx_matches if is_rx_master else [],
    }
    return entry


def main(argv=None):
    p = argparse.ArgumentParser(
        description='Read-only multi-version firmware compatibility & bug-signature scanner.'
    )
    p.add_argument(
        'paths',
        nargs='*',
        help='Optional FOTA .bin files or folders to scan (defaults to Swarm II STEALTH_700 cache).',
    )
    args = p.parse_args(argv)

    targets: list[Path] = []
    if args.paths:
        for raw in args.paths:
            path = Path(raw)
            if path.is_dir():
                targets.extend(sorted(path.rglob('*fota*.bin')))
            elif path.is_file():
                targets.append(path)
            else:
                raise FileNotFoundError(f'Path not found: {path}')
    else:
        if not DEFAULT_SWARM_FW_DIR.is_dir():
            raise FileNotFoundError(f'Default Swarm II firmware folder not found: {DEFAULT_SWARM_FW_DIR}')
        targets = sorted(DEFAULT_SWARM_FW_DIR.rglob('*fota*.bin'))

    results = []
    for t in targets:
        try:
            results.append(inspect_fota_file(t))
        except Exception as err:
            results.append({'file_name': t.name, 'error': str(err)})

    report = {
        'tool': 'check_firmware_compat.py',
        'read_only': True,
        'packages_scanned': len(results),
        'results': results,
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
