"""Offline dry-run of the installed AirohaHidCoreLib.dll against original and repacked FOTA packages.

Calls getDfuBinPackageInfo (file-parsing only; opens no USB/HID device and flashes nothing).
Verifies exact DLL SHA-256 and confirms repacked TX and RX-master FOTA packages return the exact
same AirohaFotaPackageType and FotaPackageInformation fields as the stock vendor packages.
"""
import ctypes as C
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PATCH_OUT = Path(__file__).resolve().parent / 'out'
EXPECTED_DLL_SHA = 'c6527d4e5c4632ed104c1a7f9e7d9ecfa2b57b2a31636409cafa93e20ddd751d'
EXPECTED_DLL_SHAS = frozenset({
    EXPECTED_DLL_SHA,
    '7c69d61859f639dde55a4c0e480bce5b7cadb41ce0a31addf030868031488365',  # Swarm II 1.0.0.67
})
TYPE_NAMES = {-1: 'UNKNOWN', 0: 'HEADSET', 1: 'EARBUDS', 2: 'DONGLE'}


class FotaPackageInformation(C.Structure):
    _fields_ = [
        ('product_category', C.c_char * 64),
        ('fw_name', C.c_char * 64),
        ('version', C.c_char * 28),
    ]


def find_dll():
    candidates = [
        Path(r'C:\Program Files\Turtle Beach Swarm II\Data\Thirdparty\tb\v2\Dll\AirohaHidCoreLib.dll'),
        Path(r'C:\Program Files\Turtle Beach Swarm II\Dll\AirohaHidCoreLib.dll'),
    ]
    for p in candidates:
        if p.exists():
            return p
    for p in Path(r'C:\Program Files\Turtle Beach Swarm II').rglob('AirohaHidCoreLib.dll'):
        return p
    raise FileNotFoundError('AirohaHidCoreLib.dll not found under Swarm II install')


def main():
    dll_path = find_dll()
    dll_sha = hashlib.sha256(dll_path.read_bytes()).hexdigest()
    assert dll_sha in EXPECTED_DLL_SHAS, f'Unexpected DLL SHA-256: {dll_sha}'

    # Add DLL directory so any sibling VC++/Airoha runtime DLLs resolve cleanly
    import os
    os.add_dll_directory(str(dll_path.parent))
    lib = C.CDLL(str(dll_path))
    fn = lib.getDfuBinPackageInfo
    fn.argtypes = [C.c_char_p, C.POINTER(FotaPackageInformation)]
    fn.restype = C.c_int

    targets = {
        'tx_original': ROOT / 'firmware-reference/10F5_2262/61631646/VTB_2262_THUNDERBIRD_TX_fota_package_v6_163_1646.bin',
        'tx_patched': PATCH_OUT / 'VTB_2262_THUNDERBIRD_TX_fota_patched_v6_163_1646.bin',
        'rx_master_original': ROOT / 'firmware-reference/10F5_2264/61631646/VTB_2264_THUNDERBIRD_RX_m_fota_package_v6_163_1646.bin',
        'rx_master_patched': PATCH_OUT / 'VTB_2264_THUNDERBIRD_RX_m_fota_patched_v6_163_1646.bin',
    }

    results = {}
    for label, path in targets.items():
        assert path.exists(), f'Missing {path}'
        info = FotaPackageInformation()
        rc = fn(str(path).encode('utf-8'), C.byref(info))
        results[label] = {
            'file': str(path),
            'return_code': rc,
            'package_type': TYPE_NAMES.get(rc, f'OTHER({rc})'),
            'product_category': info.product_category.decode('ascii', errors='replace'),
            'fw_name': info.fw_name.decode('ascii', errors='replace'),
            'version': info.version.decode('ascii', errors='replace'),
        }

    # Assert exact parity between original and repacked packages
    for pair in [('tx_original', 'tx_patched', 'DONGLE'), ('rx_master_original', 'rx_master_patched', 'HEADSET')]:
        orig_k, pat_k, exp_type = pair
        a, b = results[orig_k], results[pat_k]
        assert a['package_type'] == exp_type and b['package_type'] == exp_type
        for field in ('return_code', 'product_category', 'fw_name', 'version'):
            assert a[field] == b[field], f'Mismatch on {pat_k}.{field}: {b[field]!r} != {a[field]!r}'

    report = {
        'dll_path': str(dll_path),
        'dll_sha256': dll_sha,
        'no_device_opened': True,
        'parity_verified': True,
        'results': results,
    }
    out_file = PATCH_OUT / 'airoha_dll_dryrun.json'
    out_file.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
