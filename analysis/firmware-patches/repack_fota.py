"""Repack patched TX and RX-master CM4 sections into Airoha AB1565/AB1568 FOTA packages.

Preserves all original vendor metadata TLVs (version 0x0013, category 0x0020, project 0x0021)
and untouched sections (DSP0, ROFS), compresses with Airoha's exact LZMA parameters
(lc=3, lp=0, pb=2, dict_size=16384, explicit u64 unpack_size), and computes all SHA-256 digests.

Offline only — never modifies original firmware-reference files or flashes any device.
"""
from pathlib import Path
import argparse
import hashlib
import json
import lzma
import struct

ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = Path(__file__).resolve().parent / 'out'

AIROHA_LZMA_FILTERS = [{
    'id': lzma.FILTER_LZMA1,
    'dict_size': 16384,  # 0x4000 — matches original Airoha packages & bootloader IRAM allocator
    'lc': 3,
    'lp': 0,
    'pb': 2,
}]


def parse_original_fota(pkg_path):
    """Parse and verify an original Airoha FOTA .bin package, returning TLVs and unpacked sections."""
    data = pkg_path.read_bytes()
    assert len(data) >= 0x1000 and data[32:256] == b'\xff' * 224
    assert hashlib.sha256(data[256:]).digest() == data[:32]
    cursor = 256
    tlv_order = []
    fields = {}
    while True:
        tag = struct.unpack_from('<H', data, cursor)[0]
        if tag == 0xFFFF:
            break
        length = struct.unpack_from('<H', data, cursor + 2)[0]
        val = data[cursor + 4 : cursor + 4 + length]
        tlv_order.append(tag)
        fields[tag] = val
        cursor += 4 + length

    comp, integ, offset, size = struct.unpack('<BBII', fields[0x11])
    assert comp == 1 and integ == 1 and offset == 0x1000 and offset + size == len(data)
    blob = data[offset:]
    expected_size = struct.unpack_from('<Q', blob, 5)[0]
    stream = blob[:5] + b'\xff' * 8 + blob[13:]
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=64 * 1024 * 1024)
    raw = dec.decompress(stream, max_length=expected_size + 1)
    assert dec.eof and len(raw) == expected_size and not dec.unused_data

    cnt = struct.unpack_from('<I', fields[0x12], 0)[0]
    sections = []
    for i in range(cnt):
        src, length, dst = struct.unpack_from('<III', fields[0x12], 4 + i * 12)
        sec_bytes = raw[src - offset : src - offset + length]
        expected_hash = fields[0x14][4 + i * 32 : 36 + i * 32]
        assert hashlib.sha256(sec_bytes).digest() == expected_hash
        sections.append({
            'index': i,
            'destination_offset': dst,
            'bytes': sec_bytes,
            'sha256': expected_hash.hex(),
        })
    return {
        'tlv_order': tlv_order,
        'fields': fields,
        'sections': sections,
    }


def compress_airoha_lzma(raw_bytes):
    """Compress raw concatenated sections using Airoha's exact LZMA1 header + EOPM stream."""
    compressed = lzma.compress(raw_bytes, format=lzma.FORMAT_ALONE, filters=AIROHA_LZMA_FILTERS)
    assert compressed[:5] == bytes.fromhex('5d00400000'), f'Unexpected LZMA props/dict: {compressed[:5].hex()}'
    # Patch bytes 5..12 from 0xFFFFFFFFFFFFFFFF to concrete u64 unpack_size (matches original Airoha packages)
    patched = compressed[:5] + struct.pack('<Q', len(raw_bytes)) + compressed[13:]
    return patched


def build_fota_package(sections, meta_fields, tlv_order, compression=1, max_partition_size=None):
    """Assemble a complete Airoha FOTA .bin package from ordered sections and metadata TLVs."""
    assert compression in (0, 1), 'Only compression 0 (raw) or 1 (LZMA) supported'
    raw = bytearray()
    mover_entries = []
    hash_entries = []
    offset = 0x1000
    for sec in sections:
        data = sec['bytes']
        assert len(data) % 4096 == 0, f'Section {sec["index"]} not 4 KiB aligned'
        src = offset + len(raw)
        raw.extend(data)
        mover_entries.append((src, len(data), sec['destination_offset']))
        hash_entries.append(hashlib.sha256(data).digest())

    payload = compress_airoha_lzma(bytes(raw)) if compression == 1 else bytes(raw)
    if max_partition_size is not None:
        # Bootloader reserves the final 4 KiB of the FOTA partition for FOTA state/upgrade_flag.
        limit = max_partition_size - 4096
        if offset + len(payload) > limit:
            raise ValueError(f'FOTA package ({offset + len(payload)} B) exceeds usable FOTA partition ({limit} B)')

    tlv_values = dict(meta_fields)
    tlv_values[0x11] = struct.pack('<BBII', compression, 1, offset, len(payload))
    tlv_values[0x12] = struct.pack('<I', len(mover_entries)) + b''.join(
        struct.pack('<III', s, l, d) for s, l, d in mover_entries
    )
    tlv_values[0x14] = struct.pack('<I', len(hash_entries)) + b''.join(hash_entries)

    # Bootloader sub_8005E68 requires TLV 0x0011 FIRST at offset 0x0100!
    ordered_tags = [0x11] + [t for t in tlv_order if t != 0x11]
    tlv_blob = bytearray()
    for tag in ordered_tags:
        val = tlv_values[tag]
        tlv_blob.extend(struct.pack('<HH', tag, len(val)))
        tlv_blob.extend(val)
    tlv_blob.extend(struct.pack('<H', 0xFFFF))

    header_space = offset - 256
    assert len(tlv_blob) <= header_space
    body = bytes(tlv_blob) + (b'\xff' * (header_space - len(tlv_blob))) + payload
    outer_sha = hashlib.sha256(body).digest()
    package = outer_sha + (b'\xff' * 224) + body
    assert len(package) == offset + len(payload)
    return package


def verify_fota_package(package, expected_sections):
    """Independent offline check matching unpack-firmware.py + bootloader header rules."""
    assert len(package) >= 0x1000
    assert package[32:256] == b'\xff' * 224
    assert hashlib.sha256(package[256:]).digest() == package[:32], 'Outer SHA-256 mismatch'
    # Verify TLV 0x0011 is first at offset 256 (bootloader requirement)
    first_tag, first_len = struct.unpack_from('<HH', package, 256)
    assert (first_tag, first_len) == (0x11, 10), f'First TLV must be 0x11 len 10, got {first_tag:#x}/{first_len}'

    cursor = 256
    fields = {}
    while True:
        tag = struct.unpack_from('<H', package, cursor)[0]
        if tag == 0xFFFF:
            cursor += 2
            break
        length = struct.unpack_from('<H', package, cursor + 2)[0]
        fields[tag] = package[cursor + 4 : cursor + 4 + length]
        cursor += 4 + length

    comp, integ, offset, size = struct.unpack('<BBII', fields[0x11])
    assert integ == 1 and offset == 0x1000 and offset + size == len(package)
    assert package[cursor:offset] == b'\xff' * (offset - cursor)

    blob = package[offset:]
    if comp == 1:
        expected_size = struct.unpack_from('<Q', blob, 5)[0]
        stream = blob[:5] + b'\xff' * 8 + blob[13:]
        dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=64 * 1024 * 1024)
        raw = dec.decompress(stream, max_length=expected_size + 1)
        assert dec.eof and len(raw) == expected_size and not dec.unused_data
    else:
        raw = blob

    cnt = struct.unpack_from('<I', fields[0x12], 0)[0]
    hcnt = struct.unpack_from('<I', fields[0x14], 0)[0]
    assert cnt == hcnt == len(expected_sections)
    end = 0
    for i, exp in enumerate(expected_sections):
        src, length, dst = struct.unpack_from('<III', fields[0x12], 4 + i * 12)
        start = src - offset
        assert start == end and dst == exp['destination_offset'] and length == len(exp['bytes'])
        sec_bytes = raw[start : start + length]
        digest = hashlib.sha256(sec_bytes).digest()
        assert digest == fields[0x14][4 + i * 32 : 36 + i * 32]
        assert sec_bytes == exp['bytes']
        end = start + length
    assert end == len(raw)
    return {
        'package_bytes': len(package),
        'package_sha256': hashlib.sha256(package).hexdigest(),
        'compression': comp,
        'integrity': integ,
        'unpacked_bytes': len(raw),
        'sections_verified': cnt,
        'category': fields[0x20].decode('ascii'),
        'project': fields[0x21].decode('ascii'),
        'version': fields[0x13].split(b'\x00')[0].decode('ascii'),
    }


def repack_all():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    jobs = [
        {
            'name': 'tx',
            'orig_pkg': ROOT / 'firmware-reference/10F5_2262/61631646/VTB_2262_THUNDERBIRD_TX_fota_package_v6_163_1646.bin',
            'patched_cm4': OUT_DIR / 'tx_cm4_patched.bin',
            'cm4_section_index': 1,
            'fota_partition_size': 0x195000,  # Verified from live TX partition table at 0x08000104
            'out_pkg': OUT_DIR / 'VTB_2262_THUNDERBIRD_TX_fota_patched_v6_163_1646.bin',
        },
        {
            'name': 'rx_master',
            'orig_pkg': ROOT / 'firmware-reference/10F5_2264/61631646/VTB_2264_THUNDERBIRD_RX_m_fota_package_v6_163_1646.bin',
            'patched_cm4': OUT_DIR / 'rx_master_cm4_patched.bin',
            'cm4_section_index': 1,
            'fota_partition_size': 0x355000,  # Verified from live RX_m partition table at 0x08000104
            'out_pkg': OUT_DIR / 'VTB_2264_THUNDERBIRD_RX_m_fota_patched_v6_163_1646.bin',
        },
    ]

    summary = {'status': 'offline_repacked_candidate_only_not_flashed', 'packages': {}}
    for job in jobs:
        orig = parse_original_fota(job['orig_pkg'])
        patched_cm4 = job['patched_cm4'].read_bytes()
        sections = [dict(s) for s in orig['sections']]
        idx = job['cm4_section_index']
        assert len(patched_cm4) == len(sections[idx]['bytes']), 'Patched CM4 size must match original section size'
        sections[idx]['bytes'] = patched_cm4
        sections[idx]['sha256'] = hashlib.sha256(patched_cm4).hexdigest()

        pkg = build_fota_package(
            sections=sections,
            meta_fields=orig['fields'],
            tlv_order=orig['tlv_order'],
            compression=1,
            max_partition_size=job['fota_partition_size'],
        )
        ver = verify_fota_package(pkg, sections)
        job['out_pkg'].write_bytes(pkg)
        ver['output_file'] = str(job['out_pkg'])
        ver['fota_partition_size'] = job['fota_partition_size']
        ver['headroom_bytes'] = job['fota_partition_size'] - 4096 - len(pkg)
        summary['packages'][job['name']] = ver

    manifest = OUT_DIR / 'fota_repack_manifest.json'
    manifest.write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(repack_all())
