"""Check saved USBPcap records against the Stealth 700PC endpoint layout.

Reads locally; no device access and no payload export. Injected descriptors
(IRP ID zero) are excluded from live-traffic identity checks. Matching endpoint
shapes support a mapping but do not independently prove device identity.
"""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import struct


EXPECTED = {(0x00, 2), (0x80, 2), (0x01, 0), (0x81, 0), (0x84, 1)}


def inspect(path, bus, address):
    groups = Counter()
    playback = Counter()
    other_addresses = Counter()
    irps = defaultdict(set)
    first = last = None
    records = injected = 0
    errors = []
    with path.open("rb") as source:
        header = source.read(24)
        if len(header) != 24 or header[:4] != b"\xd4\xc3\xb2\xa1":
            raise ValueError("Expected little-endian, microsecond classic pcap")
        if struct.unpack_from("<I", header, 20)[0] != 249:
            raise ValueError("Expected LINKTYPE_USBPCAP (249)")
        while packet_header := source.read(16):
            if len(packet_header) != 16:
                errors.append("Incomplete final pcap record header")
                break
            sec, usec, captured, original = struct.unpack("<IIII", packet_header)
            if captured > 16 * 1024 * 1024:
                errors.append("Implausible record size")
                break
            packet = source.read(captured)
            if len(packet) != captured:
                errors.append("Incomplete final pcap record body")
                break
            records += 1
            if len(packet) < 27:
                errors.append(f"Record {records}: short USBPcap header")
                continue
            header_len, irp, status, function, info, packet_bus, device, endpoint, transfer, data_len = struct.unpack_from("<HQIHBHHBBI", packet)
            if (packet_bus, device) != (bus, address):
                other_addresses[(packet_bus, device)] += 1
                continue
            if irp == 0:
                injected += 1
                continue
            if not 27 <= header_len <= len(packet):
                errors.append(f"Record {records}: invalid USBPcap header length")
                continue
            stamp = sec + usec / 1_000_000
            first = stamp if first is None else first
            last = stamp
            groups[(endpoint, transfer, status)] += 1
            if endpoint != 1 or transfer != 0:
                continue
            playback["records"] += 1
            direction = "completions" if info & 1 else "submissions"
            playback[direction] += 1
            irps[irp].add(direction)
            if status:
                playback["nonzero_urb_status_records"] += 1
            if header_len >= 39:
                packets, error_count = struct.unpack_from("<II", packet, 31)
                if info & 1:
                    playback["reported_iso_errors_on_completions"] += error_count
                    if 39 + packets * 12 <= header_len:
                        playback["nonzero_packet_status_on_completions"] += sum(
                            struct.unpack_from("<I", packet, 39 + i * 12 + 8)[0] != 0
                            for i in range(packets))
            payload = packet[header_len:header_len + data_len]
            if data_len:
                playback["payload_records"] += 1
                playback["captured_payload_bytes"] += len(payload)
                playback["nonzero_payload_records"] += bool(any(payload))
                playback["incomplete_payload_records"] += len(payload) != data_len
            if captured != original:
                playback["snapshot_truncated_records"] += 1
    mismatches = [(ep, transfer) for ep, transfer, _ in groups if (ep, transfer) not in EXPECTED]
    verdict = "endpoint_mismatch" if mismatches else "expected_endpoint_shapes" if groups else "no_live_target_traffic"
    if errors:
        verdict = "capture_format_problem"
    playback["irp_ids_with_both_directions"] = sum(len(v) == 2 for v in irps.values())
    utc = lambda value: datetime.fromtimestamp(value, timezone.utc).isoformat() if value is not None else None
    return {
        "source": str(path.resolve()), "bus": bus, "address": address,
        "verdict": verdict, "complete_records": records,
        "synthetic_descriptor_records": injected,
        "first_live_utc": utc(first), "last_live_utc": utc(last),
        "groups": [{"endpoint": hex(ep), "transfer_type": transfer,
                    "usbd_status": hex(status), "records": count}
                   for (ep, transfer, status), count in sorted(groups.items())],
        "other_addresses": [{"bus": b, "address": a, "records": n}
                            for (b, a), n in sorted(other_addresses.items())],
        "playback_endpoint_01": dict(playback), "errors": errors,
        "limitations": [
            "Endpoint shapes alone do not prove identity; compare enumeration/history and HID protocol.",
            "Injected descriptors do not prove that live packets belong to the described device.",
            "Nonzero USB payloads do not prove radio delivery or audible sound.",
            "IRP IDs can be reused; paired-ID count is not a unique transfer count.",
            "A bounded/terminated capture can omit trailing buffered records even when all saved records are complete."
        ]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--bus", type=int, required=True)
    parser.add_argument("--address", type=int, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not 1 <= args.address <= 127 or not 1 <= args.bus <= 65535:
        parser.error("Invalid bus/address")
    result = inspect(args.capture, args.bus, args.address)
    output = args.output or args.capture.with_name(args.capture.stem + "-validation.json")
    with output.open("x", encoding="utf-8") as target:
        json.dump(result, target, indent=2)
    print(f"{result['verdict']}: {output}")
    return 0 if result["verdict"] == "expected_endpoint_shapes" else 2


if __name__ == "__main__":
    raise SystemExit(main())
