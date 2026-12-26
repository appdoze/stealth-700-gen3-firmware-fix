"""Bounded, passive USB activity monitor for the selected Stealth transmitter.

USBPcap streams into memory. Only per-second transfer/zero-sample statistics,
USB setup metadata and JSON configuration events are saved. PCM, microphone
samples and raw packet/report bytes are never written to output files.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import struct
import subprocess
import threading
import time
from stealth_diagnostic_protocol import read_metadata
try:
    import numpy as np
except ImportError:
    np = None

EXPECTED = {(0x00, 2), (0x80, 2), (0x01, 0), (0x81, 0), (0x84, 1)}
METADATA_TRANSFERS = {0xfe: "usb_irp_info", 0xff: "usb_unknown_transfer"}


def validate_mapping(bus, address, endpoint, transfer, expected_bus, expected_address):
    # USBPcap also emits IRP information and unknown-URB records. These are
    # metadata, not new endpoint layouts and must not stop a valid watch.
    # Source: USBPcapDriver/include/USBPcap.h, USBPCAP_TRANSFER_IRP_INFO/UNKNOWN.
    if (bus, address) != (expected_bus, expected_address) or (
        transfer not in METADATA_TRANSFERS and (endpoint, transfer) not in EXPECTED
    ):
        raise ValueError(f"Capture mapping mismatch: bus={bus}, address={address}, endpoint={endpoint:#x}, type={transfer}")


def level_s24le(data):
    """Derived levels only. Interpretation ASSUMES signed packed 24-bit PCM.

    2880 bytes per 10 ms is consistent with stereo 48 kHz/24-bit; rate and
    alternate setting must still be independently checked for a diagnosis.
    """
    if np is None or len(data) % 3:
        return None
    raw = np.frombuffer(data, dtype=np.uint8).reshape(-1, 3).astype(np.int32)
    samples = raw[:, 0] | (raw[:, 1] << 8) | (raw[:, 2] << 16)
    samples = (samples ^ 0x800000) - 0x800000
    if not len(samples):
        return None
    return len(samples), int(np.abs(samples).max()), float(np.dot(samples.astype(np.float64), samples))


def utc(stamp=None):
    return datetime.fromtimestamp(time.time() if stamp is None else stamp, timezone.utc).isoformat()


def read_exact(stream, count):
    parts = bytearray()
    while len(parts) < count:
        part = stream.read(count-len(parts))
        if not part:
            return None
        parts.extend(part)
    return bytes(parts)


def coap_metadata(payload):
    if len(payload) < 4 or payload[0] >> 6 != 1 or payload[0] & 15 > 8:
        return None
    result = {"code":payload[1], "message_id":int.from_bytes(payload[2:4], "big"),
              "token":payload[4:4+(payload[0]&15)].hex()}
    pos = 4 + (payload[0] & 15)
    option = 0
    paths = []
    try:
        def extended(value):
            nonlocal pos
            if value < 13:
                return value
            size, bias = (1, 13) if value == 13 else (2, 269)
            if value == 15 or pos + size > len(payload):
                raise ValueError("Invalid option")
            n = int.from_bytes(payload[pos:pos+size], "big") + bias
            pos += size
            return n
        while pos < len(payload) and payload[pos] != 255:
            first = payload[pos]
            pos += 1
            option += extended(first >> 4)
            length = extended(first & 15)
            if pos + length > len(payload):
                return None
            if option == 11:
                paths.append(payload[pos:pos+length].decode("utf-8", errors="replace"))
            pos += length
        if paths:
            result["uri_path"] = "/".join(paths)
        if pos < len(payload):
            try:
                body = json.loads(payload[pos+1:])
                if isinstance(body, dict):
                    result["json"] = body
            except (ValueError, UnicodeError):
                result["non_json_body_bytes"] = len(payload)-pos-1
                body = payload[pos+1:]
                if len(body) <= 1024 and all(v in (9,10,13) or 32 <= v < 127 for v in body):
                    result["text"] = body.decode('ascii')
        return result
    except (ValueError, IndexError):
        return None


def race_state_metadata(race_id, message_type, payload, direction):
    """Selected status bytes only; never retain peer addresses or raw reports.

    Static TX firmware 6.163.1646.0: 08127458/0812629c and 08123270.
    Numeric application states remain provisional, so do not label them asleep.
    """
    if direction != 'in':
        return None
    if race_id == 0x2c80 and message_type == 0x5c and len(payload) == 1:
        return {'application_state_code': payload[0]}
    if race_id == 0x2cb1 and message_type == 0x5d and len(payload) == 12:
        # Bytes 3..9 contain peer identity and are intentionally excluded.
        # Byte 11 is not initialized on every inspected sending branch.
        return {'status_code': payload[0], 'transport_code': payload[1],
                'connection_flag': payload[2], 'peer_index_code': payload[10]}
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bus", type=int, required=True)
    parser.add_argument("--address", type=int, required=True)
    parser.add_argument("--seconds", type=int, default=7200)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--usbpcap", default=r"C:\Program Files\USBPcap\USBPcapCMD.exe")
    args = parser.parse_args()
    if os.name != "nt" or not 1 <= args.bus <= 99 or not 1 <= args.address <= 127 or not 5 <= args.seconds <= 21600:
        parser.error("Windows and valid bus/address/duration (5..21600 seconds) required")
    args.output.mkdir(parents=True, exist_ok=True)
    if (args.output/"status.json").exists():
        parser.error("Output directory already contains a monitor run")
    state = {"started_utc":utc(), "expected_stop_utc":utc(time.time()+args.seconds),
             "monitor_pid":os.getpid(), "usbpcap_number":args.bus, "driver_address":args.address,
             "duration_seconds":args.seconds, "running":True, "validated_endpoint_layout":False,
             "recognized_control_protocol":False,
             "records":0, "playback_payload_records":0, "control_events":0,
             "last_packet_epoch":None, "reason":None,
             "stores":"Per-second USB activity statistics, structured control events and allowlisted diagnostic scalar responses. No raw packets or audio samples.",
             "limits":"Statistics do not prove audible playback or radio delivery; capture may perturb timing."}
    state["format_version"] = 4
    state["level_metrics"] = "Assumed s24le levels, not an independently verified live format" if np is not None else "Unavailable (numpy missing)"
    done = threading.Event()
    started = time.monotonic()
    status_path = args.output/"status.json"
    def save_status():
        snapshot = dict(state)
        snapshot["heartbeat_utc"] = utc()
        temporary = args.output/"status.tmp"
        temporary.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
        os.replace(temporary, status_path)
    log_paths = [args.output/"activity.jsonl", args.output/"control-events.jsonl", args.output/"usbpcap-stderr.txt"]
    with log_paths[0].open("x", encoding="utf-8") as activity, log_paths[1].open("x", encoding="utf-8") as controls, log_paths[2].open("xb") as stderr:
        command = [args.usbpcap, "-d", rf"\\.\USBPcap{args.bus}", "--devices", str(args.address),
                   "-s", "65535", "-b", "1048576", "-o", "-"]
        proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
                                creationflags=subprocess.CREATE_NO_WINDOW, bufsize=1024*1024)
        state["capture_pid"] = proc.pid
        save_status()
        def watchdog():
            while not done.wait(0.5):
                reason = None
                if (args.output/"stop.request").exists():
                    reason = "stop_requested"
                elif time.monotonic()-started >= args.seconds:
                    reason = "duration_limit"
                elif time.monotonic()-started > 30 and not (state["validated_endpoint_layout"] or state["recognized_control_protocol"]):
                    reason = "could_not_validate_live_mapping"
                try:
                    if sum(p.stat().st_size for p in log_paths if p.exists()) >= 32*1024*1024:
                        reason = "metadata_size_limit"
                except OSError as error:
                    reason = "metadata_io_error"
                    state["error"] = str(error)
                if reason:
                    state["reason"] = reason
                    if proc.poll() is None:
                        proc.terminate()
                    return
                try:
                    save_status()
                except OSError as error:
                    # A transient status-file lock must not disable the timer.
                    state["status_write_error"] = str(error)
        timer = threading.Thread(target=watchdog, daemon=True)
        timer.start()
        current_second = None
        row = Counter()
        buffers = {"in":bytearray(), "out":bytearray()}
        def flush_row():
            if current_second is not None:
                metrics = dict(row)
                count = metrics.pop("assumed_s24le_samples", 0)
                peak = metrics.pop("assumed_s24le_peak", 0)
                squares = metrics.pop("assumed_s24le_sum_squares", 0)
                if count:
                    metrics["assumed_s24le_sample_count"] = count
                    metrics["assumed_s24le_peak_dbfs"] = round(20*math.log10(peak/8388608),2) if peak else None
                    metrics["assumed_s24le_rms_dbfs"] = round(10*math.log10(squares/count/8388608**2),2) if squares else None
                activity.write(json.dumps({"utc":utc(current_second), **metrics}, separators=(",", ":"))+"\n")
                activity.flush()
        def event(value):
            controls.write(json.dumps(value, separators=(",", ":"))+"\n")
            controls.flush()
            state["control_events"] += 1
        try:
            header = read_exact(proc.stdout, 24)
            if header is None or header[:4] != b"\xd4\xc3\xb2\xa1" or struct.unpack_from("<I", header, 20)[0] != 249:
                raise ValueError("USBPcap did not provide a valid pcap stream")
            while ph := read_exact(proc.stdout, 16):
                sec, usec, size, original = struct.unpack("<IIII", ph)
                if not 27 <= size <= 1024*1024:
                    raise ValueError("Invalid capture record size")
                packet = read_exact(proc.stdout, size)
                if packet is None:
                    break
                hlen, irp, status, function, info, bus, address, ep, typ, length = struct.unpack_from("<HQIHBHHBBI", packet)
                if irp == 0:
                    continue
                validate_mapping(bus, address, ep, typ, args.bus, args.address)
                if not 27 <= hlen <= size or hlen+length > size or size != original:
                    raise ValueError("Truncated capture payload")
                if sec != current_second:
                    flush_row()
                    row = Counter()
                    current_second = sec
                stamp = sec+usec/1_000_000
                state["last_packet_epoch"] = stamp
                state["records"] += 1
                row["records"] += 1
                row["nonzero_urb_status"] += bool(status)
                row["max_processing_lag_ms"] = max(row["max_processing_lag_ms"], round(max(0,time.time()-stamp)*1000))
                data = packet[hlen:hlen+length]
                if typ in METADATA_TRANSFERS:
                    row[METADATA_TRANSFERS[typ]] += 1
                    event({"utc":utc(stamp), "event":METADATA_TRANSFERS[typ],
                           "endpoint":ep, "urb_function":function, "urb_status":status,
                           "completion":bool(info & 1), "irp_id":hex(irp),
                           "payload_bytes":length})
                    continue
                if ep == 1 and typ == 0:
                    row["playback_completions" if info & 1 else "playback_submissions"] += 1
                    if info & 1 and hlen >= 39:
                        packets, error_count = struct.unpack_from("<II", packet, 31)
                        row["iso_completion_errors"] += error_count
                        if 39+12*packets <= hlen:
                            row["iso_packet_error_statuses"] += sum(struct.unpack_from("<I",packet,39+12*i+8)[0] != 0 for i in range(packets))
                    if data:
                        state["playback_payload_records"] += 1
                        row["playback_bytes"] += len(data)
                        row["nonzero_audio_blocks" if any(data) else "zero_audio_blocks"] += 1
                        level = level_s24le(data)
                        if level:
                            sample_count, sample_peak, sample_squares = level
                            row["assumed_s24le_samples"] += sample_count
                            row["assumed_s24le_peak"] = max(row["assumed_s24le_peak"], sample_peak)
                            row["assumed_s24le_sum_squares"] += sample_squares
                        if state["playback_payload_records"] >= 50:
                            state["validated_endpoint_layout"] = True
                if typ != 2 or hlen < 28:
                    continue
                row["control_records"] += 1
                direction, report = None, None
                if packet[27] == 0 and len(data) >= 8:
                    setup = data[:8]
                    if setup != bytes.fromhex("a101070103003e00"):
                        request_type, request, value, index, count = struct.unpack("<BBHHH", setup)
                        event({"utc":utc(stamp), "event":"usb_control_setup", "request_type":request_type,
                               "request":request, "value":value, "index":index, "length":count})
                    if setup == bytes.fromhex("2109060203003e00"):
                        direction, report = "out", data[8:]
                elif packet[27] == 3 and ep == 0x80 and len(data) == 62 and data[0] == 7:
                    direction, report = "in", data
                if report is None or len(report) < 3 or not 0 < report[1] <= len(report)-3:
                    continue
                buffer = buffers[direction]
                chunk = report[3:3+report[1]]
                if not buffer and (len(chunk) < 6 or chunk[0] != 5):
                    row["orphan_hid_fragments"] += 1
                    continue
                buffer.extend(chunk)
                while len(buffer) >= 6:
                    total = 4+int.from_bytes(buffer[2:4], "little")
                    if buffer[0] != 5 or not 6 <= total <= 65539:
                        row["invalid_race_headers"] += 1
                        buffer.clear()
                        break
                    if len(buffer) < total:
                        break
                    message = bytes(buffer[:total])
                    del buffer[:total]
                    race_id = int.from_bytes(message[4:6], "little")
                    decoded = coap_metadata(message[6:]) if race_id == 0x9902 else None
                    # A paused/idle audio endpoint can legitimately have no PCM.
                    # Keep observing recognizable headset control traffic while
                    # reporting audio-layout validation separately, never faking it.
                    body = (decoded or {}).get("json", {})
                    if direction == "in" and message[1] in (0x5b, 0x5d) and isinstance(body, dict):
                        resource = body.get("OR", body.get("UP"))
                        kvp = body.get("KVP")
                        if resource in ("GSI", "BT", "AQG", "Inf", "TX") and isinstance(kvp, dict) and kvp:
                            state["recognized_control_protocol"] = True
                    record = {"utc":utc(stamp), "event":"race_metadata", "direction":direction,
                              "race_id":race_id, "message_type":message[1], "payload_bytes":len(message)-6,
                              "coap":decoded}
                    codes = race_state_metadata(race_id, message[1], message[6:], direction)
                    if codes is not None:
                        record['state_codes'] = codes
                    diagnostic = read_metadata(race_id, message[1], message[6:], direction)
                    if diagnostic is not None:
                        record['diagnostic_read'] = diagnostic
                    event(record)
            if state["reason"] is None:
                state["reason"] = "capture_stream_ended"
        except Exception as error:
            state["reason"] = "error"
            state["error"] = str(error)
        finally:
            done.set()
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=10)
            timer.join(timeout=5)
            flush_row()
            proc.stdout.close()
            proc.stdin.close()
            state["capture_exit_code"] = proc.returncode
            state["running"] = False
            state["stopped_utc"] = utc()
            if state["reason"] in ("error", "metadata_io_error", "could_not_validate_live_mapping", "capture_stream_ended"):
                # Also stop the paired ETW helper if this monitor fails.
                (args.output/"stop.request").write_text(state["reason"], encoding="utf-8")
            save_status()
            print(json.dumps(state), flush=True)
    return 1 if state["reason"] in ("error", "metadata_io_error", "could_not_validate_live_mapping", "capture_stream_ended") else 0


if __name__ == "__main__":
    raise SystemExit(main())
