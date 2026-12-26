"""Read TraceRpt XML, identify the Stealth transmitter, and retain its metadata.
No live tracing or device access. Endpoint joins are limited to target-device
associations; shared controller/hub IDs are not used to select other devices.
"""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import xml.etree.ElementTree as ET

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def read_events(path):
    events = []
    for e in ET.parse(path).getroot():
        values = defaultdict(list)
        for item in e.findall("e:EventData//e:Data", NS):
            values[item.get("Name", "")].append((item.text or "").strip())
        provider = e.find("e:System/e:Provider", NS)
        time = e.find("e:System/e:TimeCreated", NS)
        events.append({"provider": provider.get("Name", provider.get("Guid", "")) if provider is not None else "",
                       "event_id": e.findtext("e:System/e:EventID", default="", namespaces=NS),
                       "time_as_rendered": time.get("SystemTime", "") if time is not None else "",
                       "fields": dict(values)})
    return events


def descriptors(blob):
    result, offset = [], 0
    while offset + 2 <= len(blob):
        size, kind = blob[offset:offset+2]
        if size < 2 or offset + size > len(blob):
            result.append({"offset":offset, "error":"invalid descriptor length"})
            break
        b = blob[offset:offset+size]
        d = {"offset":offset, "type":kind, "length":size, "hex":b.hex()}
        if kind == 4 and size >= 9:
            d.update(interface=b[2], alternate=b[3], endpoints=b[4], device_class=b[5], subclass=b[6])
        elif kind == 5 and size >= 7:
            d.update(endpoint=hex(b[2]), transfer_type=b[3]&3,
                     max_packet=int.from_bytes(b[4:6],"little"), interval=b[6])
        result.append(d)
        offset += size
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("xml", type=Path)
    p.add_argument("--output", type=Path)
    args=p.parse_args()
    events=read_events(args.xml)
    target_pointers=set()
    for e in events:
        f=e["fields"]
        vendor=[v.lower() for v in f.get("fid_idVendor",[])]
        product=[v.lower() for v in f.get("fid_idProduct",[])]
        path=" ".join(f.get("fid_DeviceInterfacePath",[])).upper()
        if ("0x10f5" in vendor and "0x2262" in product) or "VID_10F5&PID_2262" in path:
            target_pointers.update(f.get("fid_UsbDevice",[]))
    target_pointers.discard("0x0")
    selected=[]
    configurations=[]
    for e in events:
        if target_pointers.intersection(e["fields"].get("fid_UsbDevice",[])):
            selected.append(e)
            raw=e["fields"].get("fid_ConfigurationDescriptor",[])
            if raw:
                blob=bytes(int(v,0) for v in raw)
                configurations.append({"bytes":len(blob),"descriptors":descriptors(blob)})
    output=args.output or args.xml.with_name(args.xml.stem+"-headset.json")
    summary={"source":str(args.xml.resolve()),"all_events":len(events),
             "target_device_pointers":sorted(target_pointers),"direct_target_events":len(selected),
             "configurations":configurations,"events":selected,
             "limits":["Only direct target device pointers are selected. Endpoint-only records may need further correlation.",
                       "Rundown records describe initial state and are not new failures.",
                       "Slot ID is not asserted to be the USBPcap address.",
                       "TraceRpt timestamp text is preserved; use the ETL and capture context for precise timing.",
                       "The trace does not include PCM payloads or prove audible playback."]}
    with output.open("x",encoding="utf-8") as f:json.dump(summary,f,indent=2)
    print(f"Identified {len(target_pointers)} target pointer(s), {len(selected)} direct target events, {len(configurations)} configuration descriptor(s): {output}")


if __name__=="__main__":main()
