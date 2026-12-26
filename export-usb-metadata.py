"""Export metadata from a saved USB capture; never opens a capture interface.

Requires explicit current bus/address. Original capture can contain audio;
the output CSV deliberately excludes packet payloads. Counts are capture
records (requests/completions can both appear), not audio samples.
"""
import argparse
import csv
import json
from collections import Counter
from pathlib import Path
import subprocess
import sys

FIELDS = [
    "frame.number", "frame.time_epoch", "frame.len", "frame.cap_len",
    "usb.bus_id", "usb.device_address", "usb.endpoint_address",
    "usb.transfer_type", "usb.irp_id", "usb.urb_type", "usb.function",
    "usb.usbd_status", "usb.urb_status", "usb.data_len",
    "usb.iso.error_count", "usb.iso.numdesc", "usb.iso.iso_status",
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--bus", required=True, type=int)
    parser.add_argument("--address", required=True, type=int)
    parser.add_argument("--output", type=Path, help="New output directory; existing directories are refused")
    parser.add_argument("--tshark", default=r"C:\Program Files\Wireshark\tshark.exe")
    args = parser.parse_args()
    if not 1 <= args.address <= 127 or not 1 <= args.bus <= 65535:
        parser.error("Invalid USB bus/address")
    if not args.capture.is_file():
        parser.error("Capture does not exist")
    output = args.output or args.capture.with_name(args.capture.stem + "-metadata")
    output.mkdir(parents=True, exist_ok=False)
    display_filter = f"usb.bus_id == {args.bus} && usb.device_address == {args.address}"
    command = [args.tshark, "-n", "-r", str(args.capture.resolve()), "-Y", display_filter,
               "-T", "fields", "-E", "header=y", "-E", "separator=,", "-E", "quote=d", "-E", "occurrence=a"]
    for field in FIELDS:
        command.extend(["-e", field])
    csv_path = output / "packets.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as target:
        result = subprocess.run(command, stdout=target, stderr=subprocess.PIPE, text=True)
    (output / "tshark-stderr.txt").write_text(result.stderr, encoding="utf-8")
    if result.returncode:
        raise RuntimeError(f"tshark failed ({result.returncode}); inspect {output / 'tshark-stderr.txt'}")
    counts = Counter()
    count, first, last = 0, None, None
    with csv_path.open(encoding="utf-8", newline="") as source:
        for row in csv.DictReader(source):
            count += 1
            timestamp = row["frame.time_epoch"]
            if first is None:
                first = timestamp
            last = timestamp
            counts[(row["usb.endpoint_address"], row["usb.transfer_type"],
                    row["usb.usbd_status"], row["usb.urb_status"])]+=1
    summary = {
        "source": str(args.capture.resolve()), "filter": display_filter,
        "records": count, "first_epoch": first, "last_epoch": last,
        "groups": [{"endpoint": key[0], "transfer_type": key[1], "usbd_status": key[2],
                    "urb_status": key[3], "records": value} for key, value in sorted(counts.items())],
        "limitations": ["Not an audio-payload or RACE decoder; payloads must be inspected separately.",
                        "Record counts can include both submissions and completions.",
                        "USBPcap usually supplies usbd_status; urb_status may be empty.",
                        "Continued USB transfers do not establish wireless delivery or audible playback.",
                        "No matching records means the filter/capture must be checked; it does not diagnose the device."],
    }
    (output / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"Exported {count} matching capture records to {output}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError) as error:
        print(error, file=sys.stderr)
        raise SystemExit(1)
