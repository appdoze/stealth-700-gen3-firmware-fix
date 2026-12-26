"""EQ nudge confirmed through Swarm II's own log; no USB capture or admin needed.

Switches the game EQ to another built-in preset and back, the same two writes as
stealth_recovery.py (key 0x1210, values 1-4 only, write-only HID handle). Each
write is confirmed by the headset's "UP AQG" notification that Swarm logs.
Refuses custom/unknown EQ and enabled Superhuman Hearing. Swarm must be running.
"""
import argparse
import glob
import json
import os
from datetime import datetime
from pathlib import Path
import secrets
import time

from stealth_recovery import HidWriter, PRESETS, make_request

ROOT = Path(__file__).resolve().parent
SWARM_LOG = Path(os.path.expandvars(r'%APPDATA%\Turtle Beach\Swarm II\Log\STEALTH_700'))
MARKER = 'cb_coapresource:'


def log_files():
    return sorted(glob.glob(str(SWARM_LOG / '*.txt')))


def notification(line):
    if MARKER not in line:
        return None
    try:
        return json.loads(line.split(MARKER, 1)[1])
    except ValueError:
        return None


def last_known(resource, keys):
    """Newest logged values for the given keys of one resource (UP or OR)."""
    found = {}
    for path in reversed(log_files()):
        with open(path, encoding='utf-8', errors='replace') as stream:
            lines = stream.readlines()
        for line in reversed(lines):
            body = notification(line)
            if not body or resource not in (body.get('UP'), body.get('OR')):
                continue
            for key in keys:
                if key not in found and key in body.get('KVP', {}):
                    found[key] = body['KVP'][key]
            if all(k in found for k in keys):
                return found
    return found


class LogFollower:
    def __init__(self):
        self.path = log_files()[-1]
        self.position = os.path.getsize(self.path)
        self.partial = ''

    def _read(self):
        with open(self.path, 'rb') as stream:
            stream.seek(self.position)
            data = stream.read()
        self.position += len(data)
        return data.decode('utf-8', errors='replace')

    def lines(self):
        text = self.partial + self._read()
        out = []
        newest = log_files()[-1]
        if newest != self.path:  # Swarm rotated its log; finish the old file first.
            out.extend(line for line in text.split('\n') if line)
            self.path, self.position, self.partial = newest, 0, ''
            text = self._read()
        *complete, self.partial = text.split('\n')
        return out + complete


def wait_for_preset(follower, preset, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for line in follower.lines():
            body = notification(line)
            if body and body.get('UP') == 'AQG' and body.get('KVP', {}).get('1210') == preset:
                return line.split(' ', 1)[0]
        time.sleep(.05)
    return None


def write_preset(writer, follower, preset, record):
    mid = secrets.randbelow(32768) + 32768
    token = secrets.token_bytes(8)
    writer.write(make_request('set_kvp', mid, token, preset))
    record.append({'written': datetime.now().astimezone().isoformat(), 'preset': preset, 'message_id': mid})
    confirmed = wait_for_preset(follower, preset, 3)
    record.append({'preset': preset, 'confirmed_swarm_time': confirmed})
    return confirmed is not None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true', help='Perform the preset change and restore')
    parser.add_argument('--reason', default='manual')
    args = parser.parse_args()
    record = []
    result = {'started': datetime.now().astimezone().isoformat(), 'reason': args.reason, 'steps': record}
    out_dir = ROOT / 'evidence' / 'watchdog'
    out_dir.mkdir(parents=True, exist_ok=True)
    output = out_dir / datetime.now().strftime('eq-nudge-%Y%m%d_%H%M%S_%f.json')
    writer = None
    try:
        eq = last_known('AQG', ['1210'] + [format(0x1220 + 0x10 * band, 'x') for band in range(7)])
        shh = last_known('SHH', ['800', '830'])
        original = eq.get('1210')
        result.update(original=original, superhuman_hearing=shh)
        if original not in PRESETS:
            raise RuntimeError('Current EQ is custom or unknown in the Swarm log; use the normal Swarm EQ control')
        for band in range(7):
            key = format(0x1220 + 0x10 * band, 'x')
            if key in eq and int(eq[key]) != PRESETS[original][1][band]:
                raise RuntimeError('Logged EQ gains differ from the built-in preset; no settings changed')
        if any(shh.get(k) == '1' for k in ('800', '830')):
            raise RuntimeError('Superhuman Hearing is enabled; no settings changed')
        temporary = '1' if original != '1' else '2'
        result.update(temporary=temporary)
        if not args.apply:
            result['result'] = 'preview'
            return 0
        writer = HidWriter()
        follower = LogFollower()
        try:
            if not write_preset(writer, follower, temporary, record):
                raise RuntimeError('Temporary preset not confirmed in the Swarm log within 3 s')
            time.sleep(.6)
        finally:
            restored = write_preset(writer, follower, original, record)
            if not restored:
                restored = write_preset(writer, follower, original, record)
            result['restored'] = restored
        result['result'] = 'nudged' if restored else 'restore_unconfirmed'
        return 0 if restored else 1
    except Exception as error:
        result['result'] = 'stopped'
        result['error'] = str(error)
        return 1
    finally:
        if writer:
            writer.close()
        result['finished'] = datetime.now().astimezone().isoformat()
        output.write_text(json.dumps(result, indent=2), encoding='utf-8')
        print(json.dumps(result), flush=True)


if __name__ == '__main__':
    raise SystemExit(main())
