"""Inspect copies of Swarm's cached firmware without executing or flashing them."""
from pathlib import Path
import collections
import datetime
import hashlib
import json
import math
import re
import shutil
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent
SOURCE = Path(r'C:\Program Files\Turtle Beach Swarm II\Data\Firmware\STEALTH_700')
DEST = ROOT / 'firmware-reference'
manifest = []
config = []
for source in sorted(SOURCE.rglob('*')):
    if not source.is_file():
        continue
    data = source.read_bytes()
    relative = source.relative_to(SOURCE)
    target = DEST / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() and target.read_bytes() != data:
        raise RuntimeError(f'Refusing to replace a differing reference: {target}')
    if not target.exists():
        shutil.copy2(source, target)
    item = {'path': str(relative), 'bytes': len(data),
            'sha256': hashlib.sha256(data).hexdigest()}
    if source.suffix == '.bin':
        counts = collections.Counter(data)
        item['entropy_bits_per_byte'] = round(-sum((n / len(data)) * math.log2(n / len(data)) for n in counts.values()), 4)
        item['first_64_bytes_hex'] = data[:64].hex()
        strings = [s.decode('ascii') for s in re.findall(rb'[ -~]{8,}', data)]
        item['interesting_strings'] = [s[:250] for s in strings if re.search(r'airoha|AB15|thunderbird|usb|sleep|mute|idle|assert|version|cortex', s, re.I)][:80]
    if source.suffix == '.xml':
        tree = ET.fromstring(data)
        entries = []
        for node in tree.findall('NVKey'):
            name = node.get('Name', '')
            if re.search(r'CATEGORY|MODEL_NAME|SLEEP|IDLE|MUTE|SILENCE|POWER|USB_BASIC|TIMEOUT', name):
                value = node.findtext('Value', '')
                row = dict(node.attrib, value=value)
                if 'CATEGORY' in name or 'MODEL_NAME' in name:
                    row['decoded_ascii'] = bytes.fromhex(value.removeprefix('0x')).decode('ascii', errors='replace').replace('\x00', ' ').strip()
                entries.append(row)
        config.append({'path': str(relative), 'key_count': len(tree.findall('NVKey')), 'selected_keys': entries})
    manifest.append(item)
report = {'captured_at': datetime.datetime.now().astimezone().isoformat(),
          'source': str(SOURCE), 'note': 'Update packages, not a dump of the running device. Entropy alone cannot establish encryption.',
          'files': manifest, 'configuration': config}
(ROOT / 'firmware-inventory.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
print(f'Preserved and hashed {len(manifest)} reference files.')
for entry in config:
    print(entry['path'], 'keys:', entry['key_count'])
    for key in entry['selected_keys']:
        if 'decoded_ascii' in key:
            print(' ', key['Name'], ':', key['decoded_ascii'])
for entry in manifest:
    if entry['path'].endswith('.bin'):
        print(entry['path'], entry['bytes'], 'bytes; entropy:', entry['entropy_bits_per_byte'])
