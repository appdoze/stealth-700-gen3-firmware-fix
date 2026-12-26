"""Pure encoding/validation for bounded TX and RX-master memory reads. No device I/O here."""
import struct

FIRMWARE_SHA256 = '654137a655e2fbbdc438b882453d3fc3faa7ecf9e0ece26362998458ceda0781'
FLASH_BASE = 0x080b1000
IDENTITY = {'identity_entry':0x080b1000,'identity_read_handler':0x080dee1c,
            'identity_audio_start':0x08109e18}
FIELDS = {**IDENTITY, 'app_mode_active':0x1422bf20,'app_requested_flags':0x1422bf24,
          'app_handle':0x1422bf28,'usb_forward_callback':0x1422647c,
          'usb_buffered_bytes':0x14201c58,'audio_queue_pointer':0x1422a3a4,
          'heap_available_bytes':0x142232a8}
# Callback search 08109b08 bounds the upper table at 16; lower operations at 20.
for index in range(16):
    FIELDS[f'upper_{index}_state_handle'] = 0x1422a5c4+240*index
    FIELDS[f'upper_{index}_scenario'] = 0x1422a5c4+240*index+12
for index in range(20):
    FIELDS[f'lower_{index}_state'] = 0x1422a26c+8*index
BY_ADDRESS = {address:name for name,address in FIELDS.items()}

# Headset master (rx_master_cm4.bin) read-only allowlist via TX HID Report 6 Data[1]=0x80 relay.
RX_FIRMWARE_SHA256 = 'f65d39769a6fa3335a87523826b6ae29cda111f8525bc2d4d13232d8ae421e96'
RX_FLASH_BASE = 0x08133000
RX_IDENTITY = {
    'rx_identity_entry': 0x08133000,
    'rx_identity_read_handler': 0x08176ab4,
    'rx_identity_ull_cb': 0x0816454c,
}
RX_CM4_FIELDS = {
    'rx_ull_role_submode': 0x1422f100,   # +0 role (1), +1 submode
    'rx_ull_stream_word': 0x1422f10c,    # +0 stream state (0..3)
    'rx_ull_link_state': 0x1422f148,     # +0 channel state (0..7), +2 link_handle (u16)
    'rx_ull_link_active': 0x1422f17c,    # +2 active flag (0x1422f17e)
    'rx_ull_radio_rec': 0x1422f0d4,      # +0 air_cis_handle (u16), +2 link_handle (u16)
    'rx_ull_radio_state': 0x1422f0d8,    # +1 lower state (0x1422f0d9)
    'rx_ull_callback_ptr': 0x1422f384,   # registered role-1 callback (0x0816454d)
    'rx_lc_play_en_arm': 0x14241d44,     # LC play_en ISR arm word (0xffffffff when armed)
    'rx_vp_duck_flag': 0x14238340,       # +0 vp_duck_restore restore-needed byte
}
RX_BT_MMIO_FIELDS = {
    'rx_bt_audio_play_en': 0xb0000200,
    'rx_bt_audio_play_en_clk': 0xb0000204,
    'rx_bt_audio_play_en_intra': 0xb0000208,
}
RX_AFE_MMIO_FIELDS = {
    'rx_afe_dac_con0': 0xc0000010,       # bit 0 = AFE_ON, bit 1 = DL1_ON (non-BT-sync), bit 2 = DL2_ON, bit 5 = DL3_ON
    'rx_afe_dl1_base': 0xc0000040,       # AFE_DL1_BASE DMA ring base address
    'rx_afe_dl1_cur': 0xc0000044,        # AFE_DL1_CUR live DMA read pointer (advances while DL1 clocks out)
    'rx_afe_dl1_end': 0xc0000048,        # AFE_DL1_END DMA ring end address
    'rx_afe_bt_sync_con0': 0xc0000fd0,   # bit 16 (0x10000) = DL1 BT_AUDIO_PLAY_EN sync armed
    'rx_afe_bt_sync_mon1': 0xc0000fdc,   # bit 4 (0x10) = DL1 BT_SYNC actually triggered (checked by DSP0 0x0802A1C4)
}
RX_FIELDS = {**RX_IDENTITY, **RX_CM4_FIELDS, **RX_BT_MMIO_FIELDS, **RX_AFE_MMIO_FIELDS}
RX_BY_ADDRESS = {address: name for name, address in RX_FIELDS.items()}
assert not (set(BY_ADDRESS) & set(RX_BY_ADDRESS)), 'TX and RX diagnostic address tables must be disjoint'
ALL_BY_ADDRESS = {**BY_ADDRESS, **RX_BY_ADDRESS}


def _encode_read(address, flags):
    race = bytes.fromhex('055a0800010201')+struct.pack('<I',address)+b'\x04'
    assert len(race)==12 and address%4==0 and flags in (0x00, 0x80)
    return bytes([6,len(race),flags])+race+bytes(59-len(race))


def make_read(name):
    address = FIELDS[name]  # no arbitrary address argument
    return _encode_read(address, 0x00)


def make_rx_read(name):
    address = RX_FIELDS[name]  # no arbitrary address argument; Data[1]=0x80 relays to rx_master
    return _encode_read(address, 0x80)


def read_metadata(race_id, message_type, payload, direction):
    if race_id!=0x0201 or direction!='in' or message_type!=0x5b:
        return None
    if len(payload)==1 and payload[0]!=0:
        return {'status':payload[0],'read_error':True}
    if len(payload)!=10:
        return None
    status=payload[0]
    address=struct.unpack_from('<I',payload,1)[0]
    if address not in ALL_BY_ADDRESS or payload[5]!=4:
        return None
    result={'status':status,'address':hex(address),'field':ALL_BY_ADDRESS[address],'width':4}
    if status==0:
        result['value']=struct.unpack_from('<I',payload,6)[0]
    else:
        # Error replies can contain uninitialized trailing storage: never save it.
        result['read_error']=True
    return result
