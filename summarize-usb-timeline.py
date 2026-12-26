"""Local per-second USB audio statistics and length-checked HID/RACE messages.

Requires a capture that already passed validate-usb-capture.py. Does not open
devices, decode/listen to audio, or send commands. Discards stale HID buffer
tails using the reported payload count, following the recovered host library.
"""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import struct


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--bus", required=True, type=int)
    parser.add_argument("--address", required=True, type=int)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    bins = defaultdict(Counter)
    setups = Counter()
    messages = []
    buffers = {"in": bytearray(), "out": bytearray()}
    fragment_counts = Counter()
    transitions = []
    previous_nonzero = None
    utc = lambda t: datetime.fromtimestamp(t, timezone.utc).isoformat()
    with args.capture.open("rb") as source:
        h = source.read(24)
        if len(h) != 24 or h[:4] != b"\xd4\xc3\xb2\xa1" or struct.unpack_from("<I", h, 20)[0] != 249:
            raise ValueError("Expected classic little-endian USBPcap")
        while ph := source.read(16):
            if len(ph) != 16:
                raise ValueError("Incomplete pcap header")
            sec, usec, size, original = struct.unpack("<IIII", ph)
            if size > 16*1024*1024:
                raise ValueError("Implausible record size")
            p = source.read(size)
            if len(p) != size or len(p) < 27:
                raise ValueError("Incomplete record")
            hlen, irp, status, function, info, bus, address, ep, typ, length = struct.unpack_from("<HQIHBHHBBI", p)
            if (bus, address) != (args.bus, args.address) or irp == 0:
                continue
            if not 27 <= hlen <= len(p) or hlen + length > len(p):
                raise ValueError("Truncated USB payload")
            data = p[hlen:hlen+length]
            row = bins[sec]
            row["records"] += 1
            row["nonzero_urb_status"] += bool(status)
            stamp = sec + usec/1_000_000
            if ep == 1 and typ == 0:
                row["playback_completions" if info & 1 else "playback_submissions"] += 1
                if data:
                    nonzero = bool(any(data))
                    row["playback_payload_bytes"] += len(data)
                    row["playback_nonzero_payloads" if nonzero else "playback_zero_payloads"] += 1
                    if nonzero != previous_nonzero:
                        transitions.append({"utc":utc(stamp), "nonzero":nonzero})
                        previous_nonzero = nonzero
            if typ != 2 or hlen < 28:
                continue
            row["control_records"] += 1
            direction, report = None, None
            stage = p[27]
            if stage == 0 and len(data) >= 8:
                setups[data[:8].hex()] += 1
                if data[:8] == bytes.fromhex("2109060203003e00"):
                    direction, report = "out", data[8:]
            elif stage == 3 and ep == 0x80 and len(data) == 62 and data[0] == 7:
                direction, report = "in", data
            if report is None or len(report) < 3:
                continue
            count = report[1]
            if count == 0:
                fragment_counts["empty_reports"] += 1
                continue
            if count > len(report)-3:
                fragment_counts["invalid_count"] += 1
                continue
            fragment_counts[direction] += 1
            chunk = report[3:3+count]
            buffer = buffers[direction]
            if not buffer and (len(chunk) < 6 or chunk[0] != 5):
                fragment_counts["orphan_continuation"] += 1
                continue
            buffer.extend(chunk)
            while len(buffer) >= 6:
                total = 4 + int.from_bytes(buffer[2:4], "little")
                if buffer[0] != 5 or not 6 <= total <= 65539:
                    fragment_counts["invalid_race_header"] += 1
                    buffer.clear()
                    break
                if len(buffer) < total:
                    break
                message = bytes(buffer[:total])
                del buffer[:total]
                messages.append({"utc":utc(stamp), "direction":direction,
                                 "type":hex(message[1]), "race_id":hex(int.from_bytes(message[4:6], "little")),
                                 "payload_hex":message[6:].hex(),
                                 "ascii_printable":''.join(chr(x) if 32 <= x < 127 else '.' for x in message[6:])})
    result = {"source":str(args.capture.resolve()), "bus":args.bus, "address":args.address,
              "seconds":[{"utc":utc(s), **dict(v)} for s,v in sorted(bins.items())],
              "zero_nonzero_transitions":transitions, "control_setup_counts":dict(setups),
              "hid_fragment_counts":dict(fragment_counts), "race_messages":messages,
              "unassembled_bytes":{k:len(v) for k,v in buffers.items()},
              "limitations":["Time bins do not establish the user's exact audible-failure/recovery time.",
                             "Zero samples can reflect paused, muted or silent source material.",
                             "Nonzero payloads do not prove radio delivery or audible sound.",
                             "HID/RACE messages are decoded from observed bytes only; no commands were sent."]}
    with args.output.open("x",encoding="utf-8") as target:
        json.dump(result,target,indent=2)
    print(f"Saved {len(bins)} time bins and {len(messages)} length-checked RACE messages to {args.output}")


if __name__ == "__main__":
    main()
