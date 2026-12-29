"""Safe, allowlisted Airoha FOTA flash & stock-rollback CLI for Stealth 700PC Gen 3.

Default mode is strictly offline (--dry-run): validates all packages, AirohaHidCoreLib.dll
SHA-256 + getDfuBinPackageInfo parity, and local read-only backup status without opening
any USB/HID device.

Supported live modes (both require Swarm II CLOSED so it cannot steal HID Report 7 replies):
  --probe-info  Read-only AirohaHidCoreLib handshake (InitializeAirohaSDKEx -> RequestDFUInfoEx
                -> CloseAirohaSDKEx). Writes nothing to flash; verifies DLL callbacks & version.
  --flash       Performs FOTA upload + ApplyNewFirmwareEx for one of the 4 allowlisted profiles:
                  tx-patched  : Patched TX CM4 (fixes Mode B reconnect-before-stop race)
                  tx-stock    : Stock 6.163.1646.0 TX rollback
                  rx-patched  : Patched RX-master CM4 (fixes Mode A missing 0xFE0A) + stock RX-slave
                  rx-stock    : Stock 6.163.1646.0 RX-master + stock RX-slave rollback
                Requires BOTH --flash AND --confirm-flash <profile>, plus a verified read-only
                flash backup (created by Backup flash.cmd) covering the target chip.

Never writes NVKeys (preserves all calibration, pairing, and user settings).
"""
from __future__ import annotations

import argparse
import ctypes as C
from ctypes import wintypes as W
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import queue
import struct
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
PATCH_DIR = Path(__file__).resolve().parent
PATCH_OUT = PATCH_DIR / 'out'
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(PATCH_DIR) not in sys.path:
    sys.path.insert(0, str(PATCH_DIR))

from dryrun_airoha_dll import EXPECTED_DLL_SHA, EXPECTED_DLL_SHAS, FotaPackageInformation, TYPE_NAMES, find_dll
from repack_fota import parse_original_fota

# --- Exact pinned constants verified from stock firmware-reference & offline repacks ---
VID = 0x10F5
PID_TX = 0x2262
USAGE_PAGE = 0xFF13
CONN_DEV_DONGLE = 2       # AirohaDeviceType.DONGLE
TARGET_LOCAL = 0          # AirohaCmdRecipient::LOCAL (TX dongle over USB)
TARGET_REMOTE_DUAL = 6    # AirohaCmdRecipient::REMOTE_DUAL (RX_m + RX_s OTA via TX dongle)
BATTERY_THRESHOLD = 20

STATUS_NAMES = {
    -1: 'STATUS_UNKNOWN',
    0: 'STATUS_SUCCESS',
    1: 'STATUS_DFU_SUCCESS',
    2: 'STATUS_TIMEOUT',
    3: 'STATUS_CANCEL',
    4: 'STATUS_FAIL',
    5: 'STATUS_REBOOT',
    6: 'STATUS_RECONNECT',
    7: 'STATUS_CONNECT',
    8: 'STATUS_DISCONNECT',
    9: 'STATUS_NOTIFY',
}

MSG_NAMES = {
    0: 'NOTIFY_FROM_DEVICE',
    1: 'FW_VERSION',
    5002: 'MMI_STATE',
    10000: 'PROGRESS',
    10001: 'NORMAL',
    10002: 'TASK_TIMEOUT_RETRY',
    10003: 'QUERY_SINGLE_FOTA_INFO',
    10004: 'QUERY_DUAL_FOTA_INFO',
    10005: 'DEVICE_CANCEL',
    10006: 'DFU_PING',
    10007: 'RECONNECT',
    10008: 'CONNECT',
    10009: 'COMMIT',
    10010: 'FOTA_STATUS',
    10011: 'INTEGRITY_CHECK_SUCCESS',
    10012: 'DFU_SUCCESS',
    10013: 'DFU_FAIL',
    10014: 'DFU_USER_CANCEL',
}

SWARM_BLOCKING_PROCESSES = (
    'turtle beach swarm ii',
    'swarm ii',
    'swarm_ii',
    'swarmii',
    'mosit',
)

PROFILES = {
    'tx-patched': {
        'target_chip': 'tx',
        'kind': 'patched',
        'target_dev_type': TARGET_LOCAL,
        'expected_pkg_type': 'DONGLE',
        'agent_path': PATCH_OUT / 'VTB_2262_THUNDERBIRD_TX_fota_patched_v6_163_1646.bin',
        'agent_sha256': '588b3452aee47a1cb7d56dab82d960d756031e07d6a99e11897606e410b18ea8',
        'partner_path': None,
        'partner_sha256': None,
        'fota_partition_size': 0x195000,
        'description': 'Patched TX CM4 (fixes Mode B reconnect-before-stop race + Mode C silence-sleep deadlock + Mode D dual-CIS half-disconnect deadlock)',
    },
    'tx-stock': {
        'target_chip': 'tx',
        'kind': 'stock',
        'target_dev_type': TARGET_LOCAL,
        'expected_pkg_type': 'DONGLE',
        'agent_path': ROOT / 'firmware-reference/10F5_2262/61631646/VTB_2262_THUNDERBIRD_TX_fota_package_v6_163_1646.bin',
        'agent_sha256': '5a4018b5ea6d4bd54a20a218e481b06b5765b539f9c0df501ed0ccca0bb627c5',
        'partner_path': None,
        'partner_sha256': None,
        'fota_partition_size': 0x195000,
        'description': 'Stock 6.163.1646.0 TX firmware rollback',
    },
    'rx-patched': {
        'target_chip': 'rx_master',
        'kind': 'patched',
        'target_dev_type': TARGET_REMOTE_DUAL,
        'expected_pkg_type': 'HEADSET',
        'agent_path': PATCH_OUT / 'VTB_2264_THUNDERBIRD_RX_m_fota_patched_v6_163_1646.bin',
        'agent_sha256': '8570fdde8451db5c1bb51942199843af4610678d7e3da2d45bae7d0006e0e108',
        'partner_path': ROOT / 'firmware-reference/10F5_2264/61631646/VTB_2264_THUNDERBIRD_RX_s_fota_package_v6_163_1646.bin',
        'partner_sha256': '1e69a5b721edd60e37857d520068875e26621f8fe40afca45bb4e44c5666c67a',
        'fota_partition_size': 0x355000,
        'description': 'Patched RX-master CM4 (fixes Mode A missing 0xFE0A at 0x08165F3C) + stock RX-slave',
    },
    'rx-battery-patched': {
        'target_chip': 'rx_master',
        'kind': 'patched',
        'target_dev_type': TARGET_REMOTE_DUAL,
        'expected_pkg_type': 'HEADSET',
        'agent_path': ROOT / 'firmware-reference/10F5_2264/61631646/VTB_2264_THUNDERBIRD_RX_m_fota_package_v6_163_1646.bin',
        'agent_sha256': '85647a16c43dea6b2bf4542d1a7fe36fc38b5d412a7448c2ccc4343e2dfd5301',
        'partner_path': PATCH_OUT / 'VTB_2264_THUNDERBIRD_RX_s_fota_battery_patched_v6_163_1646.bin',
        'partner_sha256': 'e54eb392da6455762f937255787ff4ba8eba848fb5c99b0d7bc8460ff343c199',
        'fota_partition_size': 0x355000,
        'description': 'Stock RX-master + patched RX-slave (15s periodic live BatteryLevel CoAP refresh)',
    },
    'rx-all-patched': {
        'target_chip': 'rx_master',
        'kind': 'patched',
        'target_dev_type': TARGET_REMOTE_DUAL,
        'expected_pkg_type': 'HEADSET',
        'agent_path': PATCH_OUT / 'VTB_2264_THUNDERBIRD_RX_m_fota_patched_v6_163_1646.bin',
        'agent_sha256': '8570fdde8451db5c1bb51942199843af4610678d7e3da2d45bae7d0006e0e108',
        'partner_path': PATCH_OUT / 'VTB_2264_THUNDERBIRD_RX_s_fota_battery_patched_v6_163_1646.bin',
        'partner_sha256': 'e54eb392da6455762f937255787ff4ba8eba848fb5c99b0d7bc8460ff343c199',
        'fota_partition_size': 0x355000,
        'description': 'Patched RX-master (Mode A 0xFE0A fix) + patched RX-slave (15s live BatteryLevel refresh)',
    },
    'rx-stock': {
        'target_chip': 'rx_master',
        'kind': 'stock',
        'target_dev_type': TARGET_REMOTE_DUAL,
        'expected_pkg_type': 'HEADSET',
        'agent_path': ROOT / 'firmware-reference/10F5_2264/61631646/VTB_2264_THUNDERBIRD_RX_m_fota_package_v6_163_1646.bin',
        'agent_sha256': '85647a16c43dea6b2bf4542d1a7fe36fc38b5d412a7448c2ccc4343e2dfd5301',
        'partner_path': ROOT / 'firmware-reference/10F5_2264/61631646/VTB_2264_THUNDERBIRD_RX_s_fota_package_v6_163_1646.bin',
        'partner_sha256': '1e69a5b721edd60e37857d520068875e26621f8fe40afca45bb4e44c5666c67a',
        'fota_partition_size': 0x355000,
        'description': 'Stock 6.163.1646.0 RX-master + stock RX-slave firmware rollback',
    },
}


# --- Exact Win64 C ABI structures verified from AirohaHidCoreLib.dll (0x18012ea50) ---

class Result(C.Structure):
    _fields_ = [
        ('msgID', C.c_int),
        ('statusCode', C.c_int),
        ('extra1', C.c_double),
        ('extra2', C.c_double),
        ('extra3', C.c_char * 1024),
    ]


SDK_LogCallback = C.WINFUNCTYPE(None, C.c_int, C.c_char_p)
SDK_ResultCallback = C.WINFUNCTYPE(None, C.c_int, C.c_int, C.c_char_p)
# On Win64 ABI, structs >8 bytes passed by value are passed by hidden pointer in RCX.
SDK_ApiResultCallback = C.WINFUNCTYPE(None, C.POINTER(Result))


class InitParam(C.Structure):
    _fields_ = [
        ('vid', C.c_uint16),
        ('pid', C.c_uint16),
        ('conn_dev_type', C.c_int32),
        ('target_dev_type', C.c_int32),
        # 4-byte natural alignment padding before pointer on x64
        ('log_cb', SDK_LogCallback),
        ('result_cb', SDK_ApiResultCallback),
        ('device_path', C.c_char_p),
    ]


# Compile-time ABI assertions matching decompiled InitializeAirohaSDKEx (0x18012ea50)
assert C.sizeof(Result) == 1048, f'Unexpected Result size: {C.sizeof(Result)}'
assert C.sizeof(InitParam) == 40, f'Unexpected InitParam size: {C.sizeof(InitParam)}'
assert InitParam.vid.offset == 0x00
assert InitParam.pid.offset == 0x02
assert InitParam.conn_dev_type.offset == 0x04
assert InitParam.target_dev_type.offset == 0x08
assert InitParam.log_cb.offset == 0x10
assert InitParam.result_cb.offset == 0x18
assert InitParam.device_path.offset == 0x20


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def verify_backup_exists(target_chip: str, evidence_dir: Path | None = None) -> dict:
    """Verify a completed read-only flash backup exists for `target_chip` ('tx' or 'rx_master').

    Checks evidence/*_flash_backup/backup_manifest.json, requiring success=True and
    verified on-disk files with matching SHA-256 for either 'full_flash' or all three
    essential partitions ('low_flash', 'nvdm1', 'nvdm2').
    """
    ev_dir = evidence_dir or (ROOT / 'evidence')
    manifests = sorted(ev_dir.glob('*_flash_backup/backup_manifest.json'), reverse=True)
    checked = []
    for mpath in manifests:
        try:
            data = json.loads(mpath.read_text(encoding='utf-8'))
        except Exception as err:
            checked.append({'manifest': str(mpath), 'valid': False, 'reason': f'unreadable json: {err}'})
            continue
        tinfo = (data.get('targets') or {}).get(target_chip)
        if not tinfo or not tinfo.get('success'):
            checked.append({'manifest': str(mpath), 'valid': False, 'reason': f'target {target_chip} missing or failed'})
            continue
        regions = tinfo.get('regions') or {}
        if 'full_flash' in regions:
            required = ['full_flash']
        else:
            required = ['low_flash', 'nvdm1', 'nvdm2']
        missing = [r for r in required if r not in regions]
        if missing:
            checked.append({'manifest': str(mpath), 'valid': False, 'reason': f'missing regions {missing}'})
            continue
        bad = []
        for rname in required:
            rmeta = regions[rname]
            fpath = Path(rmeta['file'])
            if not fpath.is_file():
                bad.append(f'{rname}: file missing ({fpath})')
                continue
            if fpath.stat().st_size != rmeta.get('size_bytes'):
                bad.append(f'{rname}: size mismatch')
                continue
            if sha256_file(fpath) != rmeta.get('sha256'):
                bad.append(f'{rname}: sha256 mismatch')
        if bad:
            checked.append({'manifest': str(mpath), 'valid': False, 'reason': '; '.join(bad)})
            continue
        return {
            'ok': True,
            'target_chip': target_chip,
            'manifest': str(mpath),
            'regions_verified': required,
            'finished_utc': data.get('finished_utc'),
        }
    return {
        'ok': False,
        'target_chip': target_chip,
        'reason': f'No complete verified flash backup found for {target_chip} under {ev_dir}. Run "Backup flash.cmd" as Administrator first.',
        'checked': checked,
    }


def load_airoha_dll():
    """Load installed AirohaHidCoreLib.dll after pinning exact SHA-256."""
    dll_path = find_dll()
    dll_sha = sha256_file(dll_path)
    if dll_sha not in EXPECTED_DLL_SHAS:
        raise RuntimeError(f'AirohaHidCoreLib.dll SHA-256 mismatch: {dll_sha} not in {sorted(EXPECTED_DLL_SHAS)}')
    os.add_dll_directory(str(dll_path.parent))
    lib = C.CDLL(str(dll_path))

    lib.getDfuBinPackageInfo.argtypes = [C.c_char_p, C.POINTER(FotaPackageInformation)]
    lib.getDfuBinPackageInfo.restype = C.c_int

    # Win64 ABI: 40-byte InitParam passed by hidden pointer in RCX
    lib.InitializeAirohaSDKEx.argtypes = [C.POINTER(InitParam)]
    lib.InitializeAirohaSDKEx.restype = C.c_int

    lib.CloseAirohaSDKEx.argtypes = []
    lib.CloseAirohaSDKEx.restype = None

    lib.ClearResourceEx.argtypes = [C.c_int]
    lib.ClearResourceEx.restype = None

    lib.SetTargetDeviceEx.argtypes = [C.c_int, C.c_uint8]
    lib.SetTargetDeviceEx.restype = None

    lib.SetBatteryLevelEx.argtypes = [C.c_int, C.c_int]
    lib.SetBatteryLevelEx.restype = None

    lib.SetDfuAgentFilepathEx.argtypes = [C.c_int, C.c_char_p]
    lib.SetDfuAgentFilepathEx.restype = None

    lib.SetDfuPartnerFilepathEx.argtypes = [C.c_int, C.c_char_p]
    lib.SetDfuPartnerFilepathEx.restype = None

    lib.RequestDFUInfoEx.argtypes = [C.c_int]
    lib.RequestDFUInfoEx.restype = None

    lib.StartDataTransferEx.argtypes = [C.c_int]
    lib.StartDataTransferEx.restype = None

    lib.StopDataTransferEx.argtypes = [C.c_int]
    lib.StopDataTransferEx.restype = None

    lib.ApplyNewFirmwareEx.argtypes = [C.c_int, C.c_int]
    lib.ApplyNewFirmwareEx.restype = None

    lib.RegisterUpdateResultCallbackEx.argtypes = [C.c_int, SDK_ResultCallback]
    lib.RegisterUpdateResultCallbackEx.restype = None

    lib.RegisterSetLogEnqueueCallbackEx.argtypes = [C.c_int, SDK_LogCallback]
    lib.RegisterSetLogEnqueueCallbackEx.restype = None

    return lib, dll_path, dll_sha


def verify_profile_packages(profile_name: str, lib=None) -> dict:
    """Verify exact file SHA-256, FOTA header/LZMA/section hashes, headroom, and DLL parse."""
    if profile_name not in PROFILES:
        raise ValueError(f'Unknown profile {profile_name!r}; allowed: {sorted(PROFILES)}')
    prof = PROFILES[profile_name]
    if lib is None:
        lib, dll_path, dll_sha = load_airoha_dll()
    else:
        dll_path = find_dll()
        dll_sha = sha256_file(dll_path)

    def check_one(path: Path, expected_sha: str, expected_type: str, max_part_size: int | None):
        if not path.is_file():
            raise FileNotFoundError(f'Missing FOTA package: {path}')
        actual_sha = sha256_file(path)
        if actual_sha != expected_sha:
            raise ValueError(f'SHA-256 mismatch for {path.name}: {actual_sha} != {expected_sha}')
        parsed = parse_original_fota(path)
        size_bytes = path.stat().st_size
        if max_part_size is not None and size_bytes > max_part_size - 4096:
            raise ValueError(f'{path.name} ({size_bytes} B) exceeds usable FOTA partition ({max_part_size - 4096} B)')
        info = FotaPackageInformation()
        rc = lib.getDfuBinPackageInfo(str(path).encode('utf-8'), C.byref(info))
        pkg_type = TYPE_NAMES.get(rc, f'OTHER({rc})')
        if pkg_type != expected_type:
            raise ValueError(f'DLL classified {path.name} as {pkg_type}, expected {expected_type}')
        return {
            'file': str(path),
            'size_bytes': size_bytes,
            'sha256': actual_sha,
            'sections_verified': len(parsed['sections']),
            'dll_package_type': pkg_type,
            'product_category': info.product_category.decode('ascii', errors='replace'),
            'fw_name': info.fw_name.decode('ascii', errors='replace'),
            'version': info.version.decode('ascii', errors='replace'),
        }

    agent_res = check_one(
        prof['agent_path'],
        prof['agent_sha256'],
        prof['expected_pkg_type'],
        prof['fota_partition_size'],
    )
    partner_res = None
    if prof['partner_path'] is not None:
        partner_res = check_one(
            prof['partner_path'],
            prof['partner_sha256'],
            prof['expected_pkg_type'],
            None,
        )
    return {
        'profile': profile_name,
        'target_chip': prof['target_chip'],
        'kind': prof['kind'],
        'target_dev_type': prof['target_dev_type'],
        'description': prof['description'],
        'dll_path': str(dll_path),
        'dll_sha256': dll_sha,
        'agent': agent_res,
        'partner': partner_res,
    }


def list_running_processes() -> list[tuple[int, str]]:
    """Return list of (pid, lowercase_name) via tasklist (no admin needed)."""
    out = subprocess.check_output(
        ['tasklist', '/FO', 'CSV', '/NH'],
        text=True,
        errors='replace',
        timeout=15,
    )
    procs = []
    for line in out.splitlines():
        parts = [p.strip('"') for p in line.split('","')]
        if len(parts) >= 2:
            try:
                procs.append((int(parts[1]), parts[0].lower()))
            except ValueError:
                pass
    return procs


def find_conflicting_processes(processes: list[tuple[int, str]] | None = None) -> list[dict]:
    """Detect Swarm II / Mosit or USBPcap watch processes that must NOT run during FOTA."""
    procs = list_running_processes() if processes is None else processes
    conflicts = []
    for pid, name in procs:
        lname = name.lower()
        if any(pat in lname for pat in SWARM_BLOCKING_PROCESSES):
            conflicts.append({'pid': pid, 'name': name, 'reason': 'Swarm II steals HID Report 7 replies during FOTA'})
        elif 'usbpcapcmd' in lname:
            conflicts.append({'pid': pid, 'name': name, 'reason': 'USBPcap capture active'})
    pointer = ROOT / 'active-dropout-watch.json'
    if pointer.is_file():
        try:
            pdata = json.loads(pointer.read_text(encoding='utf-8'))
            live_pids = {pid for pid, _ in procs}
            for key in ('MonitorProcessId', 'EtwProcessId'):
                wpid = pdata.get(key)
                if wpid and int(wpid) in live_pids:
                    conflicts.append({'pid': int(wpid), 'name': key, 'reason': 'Active dropout watch process running'})
        except Exception:
            pass
    return conflicts


def find_single_tx_hid_path() -> dict:
    """Find exactly one Stealth 700PC Gen 3 TX vendor HID collection (10F5:2262 MI_03&Col02, 0xFF13)."""
    if os.name != 'nt':
        raise RuntimeError('Windows required')
    k = C.WinDLL('kernel32', use_last_error=True)
    hid = C.WinDLL('hid', use_last_error=True)
    setup = C.WinDLL('setupapi', use_last_error=True)
    P, D, H = C.c_void_p, W.DWORD, W.HANDLE
    for lib, name, args, ret in [
        (k, 'CreateFileW', [W.LPCWSTR, D, D, P, D, D, H], H),
        (k, 'CloseHandle', [H], W.BOOL),
        (hid, 'HidD_GetHidGuid', [P], None),
        (hid, 'HidD_GetAttributes', [H, P], C.c_ubyte),
        (hid, 'HidD_GetPreparsedData', [H, C.POINTER(P)], C.c_ubyte),
        (hid, 'HidD_FreePreparsedData', [P], C.c_ubyte),
        (hid, 'HidP_GetCaps', [P, P], C.c_long),
        (setup, 'SetupDiGetClassDevsW', [P, W.LPCWSTR, H, D], H),
        (setup, 'SetupDiEnumDeviceInterfaces', [H, P, P, D, P], W.BOOL),
        (setup, 'SetupDiGetDeviceInterfaceDetailW', [H, P, P, D, C.POINTER(D), P], W.BOOL),
        (setup, 'SetupDiDestroyDeviceInfoList', [H], W.BOOL),
    ]:
        fn = getattr(lib, name)
        fn.argtypes = args
        fn.restype = ret

    guid = C.create_string_buffer(16)
    hid.HidD_GetHidGuid(guid)
    devices = setup.SetupDiGetClassDevsW(guid, None, None, 0x12)
    invalid = C.c_void_p(-1).value
    if devices == invalid:
        raise C.WinError(C.get_last_error())
    matches = []
    try:
        for index in range(512):
            interface = C.create_string_buffer(32 if C.sizeof(P) == 8 else 28)
            struct.pack_into('<I', interface, 0, len(interface))
            if not setup.SetupDiEnumDeviceInterfaces(devices, None, guid, index, interface):
                if C.get_last_error() == 259:
                    break
                raise C.WinError(C.get_last_error())
            needed = D()
            setup.SetupDiGetDeviceInterfaceDetailW(devices, interface, None, 0, C.byref(needed), None)
            detail = C.create_string_buffer(needed.value)
            struct.pack_into('<I', detail, 0, 8 if C.sizeof(P) == 8 else 6)
            if not setup.SetupDiGetDeviceInterfaceDetailW(devices, interface, detail, needed, None, None):
                raise C.WinError(C.get_last_error())
            path = C.wstring_at(C.addressof(detail) + 4)
            if 'vid_10f5&pid_2262&mi_03&col02' in path.lower():
                matches.append(path)
    finally:
        setup.SetupDiDestroyDeviceInfoList(devices)

    if len(matches) != 1:
        raise RuntimeError(
            f'Expected exactly 1 Stealth 700PC Gen 3 TX dongle (10F5:2262 MI_03&Col02), found {len(matches)}. '
            'Unplug extra dongles so only the single intended target is attached.'
        )
    path = matches[0]
    # Verify attributes & caps with zero-access query handle (0) so we do not disturb HID I/O
    h = k.CreateFileW(path, 0, 3, None, 3, 0, None)
    if h == invalid:
        raise C.WinError(C.get_last_error())
    try:
        attrs = C.create_string_buffer(12)
        struct.pack_into('<I', attrs, 0, 12)
        if not hid.HidD_GetAttributes(h, attrs):
            raise C.WinError(C.get_last_error())
        vid, pid = struct.unpack_from('<HH', attrs, 4)
        if (vid, pid) != (VID, PID_TX):
            raise RuntimeError(f'HID VID:PID mismatch: {vid:04x}:{pid:04x}')
        prep = P()
        if not hid.HidD_GetPreparsedData(h, C.byref(prep)):
            raise C.WinError(C.get_last_error())
        try:
            caps = C.create_string_buffer(64)
            if hid.HidP_GetCaps(prep, caps) != 0x110000:
                raise RuntimeError('HidP_GetCaps failed')
            usage, page, inlen, outlen, featlen = struct.unpack_from('<5H', caps)
            if page != USAGE_PAGE or inlen != 62 or outlen != 62:
                raise RuntimeError(
                    f'Unexpected HID caps: usage_page={page:#x} in={inlen} out={outlen} '
                    f'(expected {USAGE_PAGE:#x}, 62, 62)'
                )
        finally:
            hid.HidD_FreePreparsedData(prep)
    finally:
        k.CloseHandle(h)
    return {
        'device_path': path,
        'vid': hex(VID),
        'pid': hex(PID_TX),
        'usage_page': hex(page),
        'input_bytes': inlen,
        'output_bytes': outlen,
    }


def check_preflight(profile_name: str, mode: str, confirm_flash: str | None = None,
                    evidence_dir: Path | None = None, processes: list[tuple[int, str]] | None = None,
                    skip_hid_enum: bool = False) -> dict:
    """Evaluate all safety gates and return structured preflight report."""
    prof = PROFILES[profile_name]
    pkg_report = verify_profile_packages(profile_name)
    backup_report = verify_backup_exists(prof['target_chip'], evidence_dir=evidence_dir)
    conflicts = find_conflicting_processes(processes=processes)

    hid_info = None
    hid_error = None
    if not skip_hid_enum and mode in ('probe-info', 'flash'):
        try:
            hid_info = find_single_tx_hid_path()
        except Exception as err:
            hid_error = str(err)

    blockers = []
    flash_blockers = []
    if confirm_flash != profile_name:
        flash_blockers.append(f'Confirmation mismatch: must pass --confirm-flash {profile_name}')
    if not backup_report['ok']:
        flash_blockers.append(backup_report['reason'])
    if conflicts:
        flash_blockers.append(f'Conflicting processes running (close Swarm II / monitors first): {conflicts}')
    if hid_error:
        flash_blockers.append(f'HID discovery failed: {hid_error}')

    if mode == 'flash':
        blockers = list(flash_blockers)
    elif mode == 'probe-info':
        if conflicts:
            blockers.append(f'Conflicting processes running (close Swarm II / monitors first): {conflicts}')
        if hid_error:
            blockers.append(f'HID discovery failed: {hid_error}')

    return {
        'mode': mode,
        'profile': profile_name,
        'ready': len(blockers) == 0,
        'ready_to_flash': len([b for b in flash_blockers if not b.startswith('Confirmation mismatch:')]) == 0,
        'blockers': blockers,
        'flash_prerequisites_pending': [b for b in flash_blockers if not b.startswith('Confirmation mismatch:')],
        'packages': pkg_report,
        'backup': backup_report,
        'conflicts': conflicts,
        'hid': hid_info,
    }


def run_airoha_session(profile_name: str, mode: str, hid_path: str, timeout_s: float = 600.0,
                       verbose_sdk_log: bool = False) -> dict:
    """Execute read-only --probe-info or live --flash via AirohaHidCoreLib.dll."""
    assert mode in ('probe-info', 'flash')
    prof = PROFILES[profile_name]
    lib, dll_path, dll_sha = load_airoha_dll()

    stamp = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')
    out_dir = ROOT / 'evidence' / f'{stamp}_fota_{mode}_{profile_name}'
    out_dir.mkdir(parents=True, exist_ok=False)
    log_path = out_dir / 'events.jsonl'
    log_file = log_path.open('a', encoding='utf-8', buffering=1)

    ev_q: queue.Queue = queue.Queue()
    file_lock = threading.Lock()

    def record(kind: str, payload: dict):
        entry = {'ts_utc': utc_now(), 'kind': kind, **payload}
        line = json.dumps(entry) + '\n'
        with file_lock:
            if not log_file.closed:
                log_file.write(line)

    @SDK_LogCallback
    def on_log(level: int, msg: bytes):
        # Level >= 2 emits per-packet HID trace lines (tens of thousands during FOTA);
        # keep errors/warnings (level <= 1) by default so FOTA runs at full USB speed.
        if not verbose_sdk_log and level >= 2:
            return
        text = msg.decode('utf-8', errors='replace') if msg else ''
        record('sdk_log', {'level': level, 'msg': text})

    @SDK_ApiResultCallback
    def on_api_result(res_ptr):
        if not res_ptr:
            return
        r = res_ptr.contents
        text = bytes(r.extra3).split(b'\x00', 1)[0].decode('utf-8', errors='replace')
        item = {
            'source': 'api_result',
            'statusCode': int(r.statusCode),
            'statusName': STATUS_NAMES.get(int(r.statusCode), f'UNKNOWN({r.statusCode})'),
            'msgID': int(r.msgID),
            'msgName': MSG_NAMES.get(int(r.msgID), f'MSG({r.msgID})'),
            'msg': text,
        }
        record('result', item)
        ev_q.put(item)

    @SDK_ResultCallback
    def on_legacy_result(status_code: int, msg_id: int, msg: bytes):
        text = msg.decode('utf-8', errors='replace') if msg else ''
        item = {
            'source': 'legacy_result',
            'statusCode': int(status_code),
            'statusName': STATUS_NAMES.get(int(status_code), f'UNKNOWN({status_code})'),
            'msgID': int(msg_id),
            'msgName': MSG_NAMES.get(int(msg_id), f'MSG({msg_id})'),
            'msg': text,
        }
        record('result', item)
        ev_q.put(item)

    # Keep strong references to callbacks & encoded strings for lifetime of DLL calls!
    path_bytes = hid_path.encode('utf-8')
    param = InitParam(
        vid=VID,
        pid=PID_TX,
        conn_dev_type=CONN_DEV_DONGLE,
        target_dev_type=prof['target_dev_type'],
        log_cb=on_log,
        result_cb=on_api_result,
        device_path=path_bytes,
    )

    summary = {
        'started_utc': utc_now(),
        'mode': mode,
        'profile': profile_name,
        'target_chip': prof['target_chip'],
        'target_dev_type': prof['target_dev_type'],
        'hid_path': hid_path,
        'dll_path': str(dll_path),
        'dll_sha256': dll_sha,
        'output_dir': str(out_dir),
        'success': False,
        'fw_versions_observed': [],
        'apply_called': False,
        'dfu_success_seen': False,
        'error': None,
    }

    handle = -1
    try:
        handle = lib.InitializeAirohaSDKEx(C.byref(param))
        record('lifecycle', {'step': 'InitializeAirohaSDKEx', 'handle': handle})
        if handle == -1:
            raise RuntimeError('InitializeAirohaSDKEx returned -1 (is Swarm II completely closed?)')

        lib.SetTargetDeviceEx(handle, prof['target_dev_type'])
        lib.RegisterSetLogEnqueueCallbackEx(handle, on_log)
        lib.RegisterUpdateResultCallbackEx(handle, on_legacy_result)

        if mode == 'probe-info':
            print(f'[probe-info] handle={handle} target_dev_type={prof["target_dev_type"]}: calling RequestDFUInfoEx (read-only)...', flush=True)
            lib.RequestDFUInfoEx(handle)
            deadline = time.monotonic() + min(timeout_s, 20.0)
            while time.monotonic() < deadline:
                try:
                    ev = ev_q.get(timeout=0.5)
                except queue.Empty:
                    continue
                print(f"  [event] {ev['statusName']} ({ev['statusCode']}) / {ev['msgName']} ({ev['msgID']}): {ev['msg']}", flush=True)
                if ev['statusCode'] == 0 and ev['msgID'] in (10003, 10004):
                    summary['fw_versions_observed'].append(ev['msg'])
                    summary['success'] = True
                    break
                if ev['statusCode'] in (-1, 2, 3, 4):
                    summary['error'] = f"{ev['statusName']}: {ev['msg']}"
                    break
            if not summary['success'] and not summary['error']:
                summary['error'] = 'Timed out waiting for RequestDFUInfoEx reply'
        else:
            agent_b = str(prof['agent_path']).encode('utf-8')
            partner_b = str(prof['partner_path']).encode('utf-8') if prof['partner_path'] else b''
            print(f'[flash] handle={handle} profile={profile_name} target_dev_type={prof["target_dev_type"]}', flush=True)
            print(f'  Agent   : {prof["agent_path"].name}', flush=True)
            if prof['partner_path']:
                print(f'  Partner : {prof["partner_path"].name}', flush=True)
            print('  Starting FOTA transfer (DO NOT unplug dongle or power off headset)...', flush=True)

            lib.SetBatteryLevelEx(handle, BATTERY_THRESHOLD)
            lib.SetDfuAgentFilepathEx(handle, agent_b)
            lib.SetDfuPartnerFilepathEx(handle, partner_b)
            lib.StartDataTransferEx(handle)
            record('lifecycle', {'step': 'StartDataTransferEx', 'agent': str(prof['agent_path']), 'partner': str(prof['partner_path'] or '')})

            deadline = time.monotonic() + timeout_s
            last_progress = None
            dfu_done_at = None
            while time.monotonic() < deadline:
                try:
                    ev = ev_q.get(timeout=0.5)
                except queue.Empty:
                    # If STATUS_DFU_SUCCESS was already seen and 20s elapsed without an extra version msg, complete cleanly
                    if summary['dfu_success_seen'] and dfu_done_at and (time.monotonic() - dfu_done_at > 20.0):
                        summary['success'] = True
                        break
                    continue

                sc, mid, msg = ev['statusCode'], ev['msgID'], ev['msg']
                if sc == 9 and mid == 10000:
                    if msg != last_progress:
                        print(f'  [progress] {msg}%', flush=True)
                        last_progress = msg
                else:
                    print(f"  [event] {ev['statusName']} ({sc}) / {ev['msgName']} ({mid}): {msg}", flush=True)

                if sc == 5 and not summary['apply_called']:
                    print('  [commit] Device integrity check passed -> calling ApplyNewFirmwareEx(handle, 20)...', flush=True)
                    summary['apply_called'] = True
                    record('lifecycle', {'step': 'ApplyNewFirmwareEx'})
                    lib.ApplyNewFirmwareEx(handle, BATTERY_THRESHOLD)
                elif sc == 1:
                    summary['dfu_success_seen'] = True
                    dfu_done_at = time.monotonic()
                elif sc == 0 and mid in (10003, 10004):
                    summary['fw_versions_observed'].append(msg)
                    if summary['dfu_success_seen']:
                        summary['success'] = True
                        break
                elif sc in (-1, 2, 3, 4):
                    if summary['apply_called'] and sc == 2 and mid == 5002:
                        # Dual-chip OTA polls GetMmiStateCmd (5002) during headset bootloader reboot;
                        # a transient timeout on Reconnect 1..N is normal while the headset flashes.
                        continue
                    summary['error'] = f"{ev['statusName']} (msgID={mid}): {msg}"
                    break

            if not summary['success'] and not summary['error']:
                summary['error'] = f'Timed out after {timeout_s}s waiting for FOTA completion'
    finally:
        if handle != -1:
            try:
                lib.CloseAirohaSDKEx()
                record('lifecycle', {'step': 'CloseAirohaSDKEx'})
            except Exception as err:
                record('lifecycle', {'step': 'CloseAirohaSDKEx_error', 'error': str(err)})
        summary['finished_utc'] = utc_now()
        with file_lock:
            if not log_file.closed:
                log_file.flush()
                log_file.close()
        (out_dir / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')

    return summary


def build_arg_parser():
    p = argparse.ArgumentParser(
        description='Safe, allowlisted Airoha FOTA flash & stock-rollback CLI (default: offline --dry-run).'
    )
    p.add_argument(
        '--profile',
        choices=sorted(PROFILES),
        required=True,
        help='Allowlisted FOTA profile: tx-patched, tx-stock, rx-patched, rx-stock.',
    )
    mode_grp = p.add_mutually_exclusive_group()
    mode_grp.add_argument(
        '--dry-run',
        action='store_true',
        help='Offline preflight check only (default; opens no USB/HID device).',
    )
    mode_grp.add_argument(
        '--probe-info',
        action='store_true',
        help='Read-only live AirohaHidCoreLib RequestDFUInfoEx handshake (Swarm II must be closed).',
    )
    mode_grp.add_argument(
        '--flash',
        action='store_true',
        help='Perform live FOTA flash (requires --confirm-flash <profile>, verified backup, Swarm II closed).',
    )
    p.add_argument(
        '--confirm-flash',
        type=str,
        default=None,
        help='Must exactly match --profile to arm live flashing.',
    )
    p.add_argument(
        '--timeout',
        type=float,
        default=600.0,
        help='Live session timeout in seconds (default 600).',
    )
    return p


def main(argv=None):
    args = build_arg_parser().parse_args(argv)
    mode = 'flash' if args.flash else ('probe-info' if args.probe_info else 'dry-run')

    report = check_preflight(
        profile_name=args.profile,
        mode=mode,
        confirm_flash=args.confirm_flash,
    )
    if mode == 'dry-run':
        print(json.dumps(report, indent=2))
        return 0

    if not report['ready']:
        print(json.dumps(report, indent=2))
        print('\nREFUSED: Preflight safety checks failed. Zero writes performed.', file=sys.stderr)
        return 2

    summary = run_airoha_session(
        profile_name=args.profile,
        mode=mode,
        hid_path=report['hid']['device_path'],
        timeout_s=args.timeout,
    )
    print(json.dumps(summary, indent=2))
    return 0 if summary['success'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
