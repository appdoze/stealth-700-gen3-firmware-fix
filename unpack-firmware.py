"""Validate and unpack the local Airoha LZMA/SHA256 update packages offline.

Format references:
https://github.com/ramikg/airoha-firmware-parser
https://github.com/auracast-research/airoha-fota-mod

This does not connect to a device, modify firmware instructions, or create updates.
"""
from pathlib import Path
import hashlib
import json
import lzma
import re
import struct

ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT / 'analysis' / 'unpacked'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unpack(path):
    data = path.read_bytes()
    require(len(data) >= 260, 'Truncated package')
    require(data[32:256] == b'\xff' * 224, 'Unexpected outer padding')
    require(hashlib.sha256(data[256:]).digest() == data[:32], 'Outer SHA256 mismatch')
    cursor = 256
    fields = {}
    while True:
        require(cursor + 2 <= len(data), 'Missing TLV terminator')
        tag = struct.unpack_from('<H', data, cursor)[0]
        if tag == 0xffff:
            break
        require(cursor + 4 <= len(data), 'Truncated TLV header')
        length = struct.unpack_from('<H', data, cursor + 2)[0]
        require(cursor + 4 + length <= len(data), 'Truncated TLV value')
        require(tag not in fields, 'Duplicate TLV tag')
        fields[tag] = data[cursor + 4:cursor + 4 + length]
        cursor += 4 + length
    require(len(fields[0x11]) == 10, 'Unexpected basic information length')
    compression, integrity, offset, size = struct.unpack('<BBII', fields[0x11])
    require(compression == 1 and integrity == 1, 'Only LZMA / SHA256 supported')
    require(offset >= cursor and offset + size == len(data), 'Invalid payload bounds')
    require(data[cursor:offset] == b'\xff' * (offset - cursor), 'Unexpected inner padding')
    blob = data[offset:]
    require(len(blob) >= 13, 'Missing LZMA header')
    expected_size = struct.unpack_from('<Q', blob, 5)[0]
    require(0 < expected_size <= 32 * 1024 * 1024, 'Unexpected expanded size')
    # The original declared-size stream is rejected by liblzma. Use unknown-size
    # decoding, then independently verify actual length and every section hash.
    stream = blob[:5] + b'\xff' * 8 + blob[13:]
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=64 * 1024 * 1024)
    raw = decoder.decompress(stream, max_length=expected_size + 1)
    require(decoder.eof and len(raw) == expected_size, 'Incomplete or oversized decoded image')
    require(not decoder.unused_data, 'Unexpected bytes following compressed stream')
    count = struct.unpack_from('<I', fields[0x12])[0]
    hash_count = struct.unpack_from('<I', fields[0x14])[0]
    require(count == hash_count, 'Section/hash count mismatch')
    require(len(fields[0x12]) == 4 + count * 12, 'Invalid section table')
    require(len(fields[0x14]) == 4 + count * 32, 'Invalid hash table')
    sections = []
    end = 0
    for index in range(count):
        source, length, destination = struct.unpack_from('<III', fields[0x12], 4 + index * 12)
        start = source - offset
        require(start == end and start + length <= len(raw), 'Invalid section layout')
        content = raw[start:start + length]
        digest = hashlib.sha256(content).digest()
        require(digest == fields[0x14][4 + index * 32:36 + index * 32], 'Section hash mismatch')
        sections.append({'index': index, 'unpacked_offset': start, 'bytes': length,
                         'destination_offset': destination, 'sha256': digest.hex(), 'verified': True})
        end = start + length
    require(end == len(raw), 'Unaccounted decoded bytes')
    OUTPUT.mkdir(parents=True, exist_ok=True)
    output = OUTPUT / (path.stem + '.unpacked.bin')
    output.write_bytes(raw)
    strings = []
    for match in re.finditer(rb'[ -~]{8,}', raw):
        if re.search(rb'sleep|silence|silent|auto.?off|idle|mute|power.?off', match.group(), re.I):
            strings.append(f'{match.start():08x} ' + match.group().decode('ascii'))
    (OUTPUT / (path.stem + '.sleep-strings.txt')).write_text('\n'.join(strings), encoding='utf-8')
    report = {'package': str(path.relative_to(ROOT)), 'package_sha256': hashlib.sha256(data).hexdigest(),
              'compression': 'LZMA, no payload decryption needed', 'integrity': 'SHA256',
              'version': fields[0x13].split(b'\0')[0].decode('ascii'),
              'payload_offset': offset, 'compressed_bytes': size, 'unpacked_bytes': len(raw),
              'unpacked_sha256': hashlib.sha256(raw).hexdigest(), 'sections': sections,
              'limitation': 'Package validation does not establish bootloader acceptance of modifications.'}
    print(f'{path.name}: {len(raw)} bytes unpacked; {count}/{count} section hashes verified')
    return report


if __name__ == '__main__':
    reports = [unpack(path) for path in sorted((ROOT / 'firmware-reference').rglob('*.bin'))]
    require(len(reports) > 0, 'No packages found')
    (OUTPUT / 'verification.json').write_text(json.dumps(reports, indent=2), encoding='utf-8')
