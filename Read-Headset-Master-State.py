"""Bounded read-only headset master (rx_master) diagnostics via TX HID Report 6 Data[1]=0x80 relay.

Defaults to offline preview; --run reads the device.
Requires a current passive watch and Swarm's normal HID polling. No HID input
handle, memory writes, firmware updates, EQ/volume changes, AT commands, sleep
commands, or arbitrary addresses.
"""
import argparse
from datetime import datetime
import hashlib
import json
import struct
import time
from stealth_diagnostic_protocol import (
    RX_AFE_MMIO_FIELDS,
    RX_BT_MMIO_FIELDS,
    RX_CM4_FIELDS,
    RX_FIELDS,
    RX_FIRMWARE_SHA256,
    RX_FLASH_BASE,
    RX_IDENTITY,
    make_rx_read,
)
from stealth_recovery import HidWriter, ObservedClient, ROOT, now
from headset_state import classify_snapshot, summarize


class RxMasterReader(ObservedClient):
    def __init__(self, writer, output):
        self.bootstrap = True
        super().__init__(writer, output)
        self.last_request = 0
        self.verified = False

    def check_watch(self):
        try:
            for attempt in range(6):
                try:
                    return super().check_watch()
                except PermissionError:
                    if attempt == 5:
                        raise
                    time.sleep(0.05)
        except RuntimeError as error:
            if not self.bootstrap or str(error) != 'Monitor has not recognized the headset yet':
                raise
            route = json.loads((ROOT / 'analysis/current-capture-route.json').read_text())
            status = json.loads((self.watch / 'status.json').read_text())
            age = time.time() - datetime.fromisoformat(route['checked_utc']).timestamp()
            if not (0 <= age < 180 and route['success'] and route['identity']['150'].lower() == '2262'
                    and status['usbpcap_number'] == route['bus']
                    and status['driver_address'] == route['driver_address']):
                raise RuntimeError('Fresh tagged capture-route identity required for idle Inf bootstrap')

    def read(self, name):
        if not self.verified and name not in RX_IDENTITY:
            raise RuntimeError('rx_master code identity must be verified before reading RAM/MMIO')
        self.check_watch()
        time.sleep(max(0, 0.1 - (time.monotonic() - self.last_request)))
        report = make_rx_read(name)
        with self.events.open('rb') as stream:
            stream.seek(0, 2)
            sent = now()
            self.record({'read_request': name, 'target': 'rx_master', 'relay_flag': '0x80',
                         'address': hex(RX_FIELDS[name]), 'width': 4, 'sent_utc': sent})
            self.last_request = time.monotonic()
            self.writer.write(report)
            pending = b''
            while time.monotonic() - self.last_request < 5:
                pending += stream.read()
                while b'\n' in pending:
                    line, pending = pending.split(b'\n', 1)
                    entry = json.loads(line)
                    result = entry.get('diagnostic_read')
                    if not result:
                        continue
                    if result.get('read_error'):
                        self.record({'read_rejected': entry})
                        raise RuntimeError(f'rx_master diagnostic read rejected: {result}')
                    if result.get('field') != name:
                        continue
                    if datetime.fromisoformat(entry['utc']) < datetime.fromisoformat(sent):
                        continue
                    self.record({'read_response': entry})
                    return {'field': name, 'value': result['value'], 'sent_utc': sent, 'response_utc': entry['utc']}
                time.sleep(0.025)
        raise TimeoutError(f'No validated rx_master response for {name}; no retry or alternate command sent')

    def verify(self, rx_image):
        info = self.request('Inf')
        self.bootstrap = False
        if info.get('140', '').lower() != '10f5' or info.get('150', '').lower() != '2262' or info.get('170') != '6.163.1646.0':
            raise RuntimeError(f'Device/firmware identity mismatch: {info}')
        self.wait_for_recognition()
        results = []
        for name, address in RX_IDENTITY.items():
            result = self.read(name)
            expected = struct.unpack_from('<I', rx_image, address - RX_FLASH_BASE)[0]
            if result['value'] != expected:
                raise RuntimeError(f'Unexpected rx_master code word for {name}: got {hex(result["value"])}, expected {hex(expected)}; RAM/MMIO reads prohibited')
            result['matches_packaged_rx_master_code'] = True
            results.append(result)
        self.verified = True
        return {'info': info, 'rx_code_reads': results}

    def wait_for_recognition(self):
        deadline = time.monotonic() + 2.5
        while True:
            try:
                self.check_watch()
                return
            except RuntimeError as error:
                if str(error) != 'Monitor has not recognized the headset yet' or time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)

    def snapshot(self, sram_only=False, force_afe_mmio=False):
        rows = []
        values = {}

        def read(name):
            row = self.read(name)
            rows.append(row)
            values[name] = row['value']
            return row['value']

        for name in RX_CM4_FIELDS:
            read(name)

        role_word = values['rx_ull_role_submode']
        stream_word = values['rx_ull_stream_word']
        link_word = values['rx_ull_link_state']
        active_word = values['rx_ull_link_active']
        radio_rec = values['rx_ull_radio_rec']
        radio_state = values['rx_ull_radio_state']

        decoded = {
            'ull_role': role_word & 0xff,
            'ull_submode': (role_word >> 8) & 0xff,
            'ull_stream': stream_word & 0xff,
            'ull_channel': link_word & 0xff,
            'ull_link_handle': hex((link_word >> 16) & 0xffff),
            'ull_active': (active_word >> 16) & 0xff,
            'radio_air_cis_handle': hex(radio_rec & 0xffff),
            'radio_link_handle': hex((radio_rec >> 16) & 0xffff),
            'radio_lower_state': (radio_state >> 8) & 0xff,
            'ull_callback_ptr': hex(values['rx_ull_callback_ptr']),
            'lc_play_en_arm': hex(values['rx_lc_play_en_arm']),
            'vp_duck_restore_needed': values['rx_vp_duck_flag'] & 0xff,
        }

        if not sram_only:
            for name in RX_BT_MMIO_FIELDS:
                read(name)
            decoded['bt_audio_play_en_byte'] = hex(values['rx_bt_audio_play_en'] & 0xff)
            decoded['bt_audio_play_en_raw'] = hex(values['rx_bt_audio_play_en'])
            decoded['bt_audio_play_en_clk'] = hex(values['rx_bt_audio_play_en_clk'])
            decoded['bt_audio_play_en_intra'] = hex(values['rx_bt_audio_play_en_intra'])

            afe_eligible = force_afe_mmio or decoded['ull_active'] == 1 or decoded['ull_stream'] >= 2
            if afe_eligible:
                for name in RX_AFE_MMIO_FIELDS:
                    read(name)
                dl1_cur_1 = values['rx_afe_dl1_cur']
                dl1_cur_2 = read('rx_afe_dl1_cur')
                dac_con0 = values['rx_afe_dac_con0']
                bt_sync = values['rx_afe_bt_sync_con0']
                bt_mon1 = values['rx_afe_bt_sync_mon1']
                decoded['afe_dac_con0'] = hex(dac_con0)
                decoded['afe_on'] = dac_con0 & 1
                decoded['afe_dl1_on'] = (dac_con0 >> 1) & 1
                decoded['afe_dl2_on'] = (dac_con0 >> 2) & 1
                decoded['afe_dl3_on'] = (dac_con0 >> 5) & 1
                decoded['afe_dl1_base'] = hex(values['rx_afe_dl1_base'])
                decoded['afe_dl1_end'] = hex(values['rx_afe_dl1_end'])
                decoded['afe_dl1_cur_1'] = hex(dl1_cur_1)
                decoded['afe_dl1_cur_2'] = hex(dl1_cur_2)
                decoded['afe_dl1_cur_advancing'] = (dl1_cur_2 != dl1_cur_1)
                decoded['afe_bt_sync_con0'] = hex(bt_sync)
                decoded['afe_bt_sync_dl1_armed'] = (bt_sync >> 16) & 1
                decoded['afe_bt_sync_mon1'] = hex(bt_mon1)
                decoded['afe_bt_sync_dl1_triggered'] = (bt_mon1 >> 4) & 1
            else:
                decoded['afe_mmio_skipped'] = 'stream idle (pass --force-afe-mmio to override)'

        decoded['classification'] = classify_snapshot(decoded)
        return {
            'started_utc': rows[0]['sent_utc'],
            'finished_utc': rows[-1]['response_utc'],
            'decoded': decoded,
            'reads': rows,
            'limits': 'Sequential non-atomic read-only relay over TX ULL ch 0x0B (Data[1]=0x80). RACE requests allocate memory and touch sleep-lock activity; no audibility inference.',
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', action='store_true', help='Send bounded read-only relay queries to live headset')
    parser.add_argument('--samples', type=int, default=1, help='Number of snapshots (1..10)')
    parser.add_argument('--interval', type=float, default=1.0, help='Seconds between snapshots (0.5..10)')
    parser.add_argument('--sram-only', action='store_true', help='Read rx_master CM4 SRAM only (skip BT and AFE MMIO)')
    parser.add_argument('--force-afe-mmio', action='store_true', help='Read AFE MMIO even if stream appears idle')
    args = parser.parse_args()
    if not 1 <= args.samples <= 10 or not 0.5 <= args.interval <= 10:
        parser.error('Bounds: 1..10 samples, 0.5..10 seconds between completed snapshots')
    rx_image = (ROOT / 'analysis/sections/rx_master_cm4.bin').read_bytes()
    assert hashlib.sha256(rx_image).hexdigest() == RX_FIRMWARE_SHA256
    # Static RACE 0x0201 dispatcher table row verified in rx_master_cm4.bin.
    assert struct.unpack_from('<HHI', rx_image, 0x08268a7c - RX_FLASH_BASE) == (0x0200, 0x0201, 0x08176c79)
    if not args.run:
        print(json.dumps({
            'mode': 'offline preview',
            'target': 'rx_master (via TX HID Report 6 Data[1]=0x80 -> ULL ch 0x0B)',
            'rx_firmware_sha256': RX_FIRMWARE_SHA256,
            'rx_identity': {k: hex(v) for k, v in RX_IDENTITY.items()},
            'rx_cm4_fields': {k: hex(v) for k, v in RX_CM4_FIELDS.items()},
            'rx_bt_mmio_fields': {k: hex(v) for k, v in RX_BT_MMIO_FIELDS.items()},
            'rx_afe_mmio_fields': {k: hex(v) for k, v in RX_AFE_MMIO_FIELDS.items()},
            'sram_only': args.sram_only,
            'force_afe_mmio': args.force_afe_mmio,
            'snapshot_samples': args.samples,
            'no_device_opened': True,
        }, indent=2))
        return
    output = ROOT / 'evidence' / datetime.now().strftime('%Y%m%d_%H%M%S_%f_rx_master_state')
    output.mkdir(parents=True)
    writer = None
    result = {'started_utc': now(), 'target': 'rx_master', 'snapshots': [], 'success': False, 'settings_changed': False}
    try:
        writer = HidWriter()
        client = RxMasterReader(writer, output / 'transactions.json')
        result['passive_watch_directory'] = str(client.watch)
        result['identity'] = client.verify(rx_image)
        for index in range(args.samples):
            if index:
                time.sleep(args.interval)
            row = client.snapshot(sram_only=args.sram_only, force_afe_mmio=args.force_afe_mmio)
            result['snapshots'].append(row)
            (output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
            print(json.dumps({'sample': index, **row['decoded']}), flush=True)
        result['summary'] = summarize(result['snapshots'], 'rx_master')
        result['success'] = True
        print(f"Headset summary: {result['summary']} ({args.samples} samples)", flush=True)
    except Exception as error:
        result['error'] = str(error)
        raise
    finally:
        if writer:
            writer.close()
        result['finished_utc'] = now()
        (output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        print(f'Evidence: {output}', flush=True)


if __name__ == '__main__':
    main()
