"""Safe patcher & rollback utility for Swarm II STEALTH_700.dll real-time battery polling bugs.

Root causes (verified from STEALTH_700.dll disassembly & live Swarm II logs):
  Swarm II's device_data_c runs timer 0xFF01 every 3 seconds -> sub_180182de0(), which
  increments m_poll_count ([this+0x1C8]), polls sub_1801880e0(this, "GSI") once
  m_poll_count > 3 (every 15 seconds), and posts event 0x3F4 to refresh the battery UI.
  TWO separate bugs in STEALTH_700.dll prevented this from ever updating the UI:

  Bug #1 — Bluetooth RSSI starvation (parse_coapResource @ VA 0x180187FA7, file off 0x1873A7):
    Every 10 seconds, the headset sends {"UP":"BT","KVP":{"320":"-50"}}. The "BT" handler
    executes `xchg dword ptr [rsi+1C8h], r15d` (44 87 BE C8 01 00 00), resetting m_poll_count
    to 0 before it can ever reach 4 (15s). Fix: 7x NOP (r15d is dead afterward; BT reconnect
    handling right after remains untouched).

  Bug #2 — Polled OR:GSI response discarded (sub_1801880e0 @ VA 0x180188396, file off 0x187796):
    sub_1801880e0 has only two callers in the entire DLL: init ("Inf") and the 15s poller ("GSI").
    After receiving the fresh JSON response, it checks `if (resource == "Inf")` and executes
    `je 0x18018844C` (0F 84 B0 00 00 00), skipping parse_coapResource(this, response) for "GSI"
    and throwing away the fresh battery ("240") & charging ("250") values! Fix: 6x NOP so both
    "Inf" and "GSI" poll responses are parsed via parse_coapResource (which already handles
    "TimeOut" safely).

Safety invariants:
  - Read-only by default (--status): classifies STOCK / PARTIAL / PATCHED / UNKNOWN.
  - Matches exact surrounding byte context at both sites; refuses unknown DLL builds.
  - Refuses to write while Swarm II is running.
  - Creates a permanent untouched .stock.bak before first patch (never overwrites existing .stock.bak).
  - 1-command --restore-stock restores exact original stock DLL and verifies original SHA-256.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
PATCH_DIR = Path(__file__).resolve().parent
if str(PATCH_DIR) not in sys.path:
    sys.path.insert(0, str(PATCH_DIR))

from flash_fota import find_conflicting_processes

DEFAULT_DLL_PATH = Path(r'C:\Program Files\Turtle Beach Swarm II\Data\Devices\STEALTH_700\STEALTH_700.dll')

# Supported STEALTH_700.dll builds (exact surrounding context matched per site)
DLL_PROFILES = (
    {
        'build_id': 'swarm_ii_1_0_0_67',
        'known_stock_sha256': 'bf16c6761ef1d8f4a30c3900440f10626be19719fc8a61e6301669655f608485',
        'sites': (
            # Site 1 (Bug #1): VA 0x18018EB67, file off 0x18DF67
            #   84 C0                   test al, al
            #   74 29                   je short +0x29
            #   44 87 BE D0 01 00 00    xchg [rsi+1D0h], r15d   <-- 7 bytes -> 7x NOP
            #   80 BE 32 02 00 00 00    cmp byte ptr [rsi+232h], 0
            #   75 77                   jne short +0x77
            (
                'bt_starvation_nop',
                bytes.fromhex('84c07429'),
                bytes.fromhex('4487bed0010000'),
                bytes.fromhex('90909090909090'),
                bytes.fromhex('80be32020000007577'),
            ),
            # Site 2 (Bug #2): VA 0x18018EF96, file off 0x18E396
            #   48 8B 4D B7             mov rcx, [rbp-49h]
            #   E8 1C DD EB FF          call QString::operator==
            #   84 C0                   test al, al
            #   0F 84 B0 00 00 00       je 0x18018F04C          <-- 6 bytes -> 6x NOP
            #   48 89 75 97             mov [rbp-69h], rsi
            (
                'gsi_parse_enable',
                bytes.fromhex('488b4db7e81cddebff84c0'),
                bytes.fromhex('0f84b0000000'),
                bytes.fromhex('909090909090'),
                bytes.fromhex('48897597'),
            ),
        ),
    },
    {
        'build_id': 'swarm_ii_pre_1_0_0_67',
        'known_stock_sha256': '44ad017f98704f1e622fc02b1926489aa48e647106ca2e2937c89b42f9fa53cf',
        'sites': (
            # Site 1 (Bug #1): VA 0x180187FA7, file offset 0x1873A7
            (
                'bt_starvation_nop',
                bytes.fromhex('84c07429'),
                bytes.fromhex('4487bec8010000'),
                bytes.fromhex('90909090909090'),
                bytes.fromhex('80be2a020000007577'),
            ),
            # Site 2 (Bug #2): VA 0x180188396, file offset 0x187796
            (
                'gsi_parse_enable',
                bytes.fromhex('488b4db7e84cfdebff84c0'),
                bytes.fromhex('0f84b0000000'),
                bytes.fromhex('909090909090'),
                bytes.fromhex('48897597'),
            ),
        ),
    },
)

KNOWN_STOCK_SHA256 = DLL_PROFILES[1]['known_stock_sha256']
KNOWN_STOCK_SHA256S = frozenset(p['known_stock_sha256'] for p in DLL_PROFILES)


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _find_all(data: bytes, pat: bytes) -> list[int]:
    hits = []
    pos = 0
    while True:
        idx = data.find(pat, pos)
        if idx < 0:
            break
        hits.append(idx)
        pos = idx + 1
    return hits


def _inspect_with_profile(data: bytes, profile: dict) -> dict:
    sites = {}
    states = []
    for name, pre, stock, patched, suf in profile['sites']:
        sh = _find_all(data, pre + stock + suf)
        ph = _find_all(data, pre + patched + suf)
        if len(sh) == 1 and len(ph) == 0:
            st = 'STOCK'
            off = sh[0] + len(pre)
        elif len(ph) == 1 and len(sh) == 0:
            st = 'PATCHED'
            off = ph[0] + len(pre)
        else:
            st = 'UNKNOWN'
            off = None
        states.append(st)
        sites[name] = {
            'state': st,
            'file_offset': hex(off) if off is not None else None,
            'file_offset_int': off,
            'length': len(stock),
            'stock_matches': len(sh),
            'patched_matches': len(ph),
        }

    if all(s == 'STOCK' for s in states):
        overall = 'STOCK'
    elif all(s == 'PATCHED' for s in states):
        overall = 'PATCHED'
    elif all(s in ('STOCK', 'PATCHED') for s in states):
        overall = 'PARTIAL'
    else:
        overall = 'UNKNOWN'

    sha = sha256_bytes(data)
    return {
        'build_id': profile['build_id'],
        'state': overall,
        'size_bytes': len(data),
        'sha256': sha,
        'matches_known_stock_sha256': sha == profile['known_stock_sha256'],
        'sites': sites,
        '_profile': profile,
    }


def inspect_dll_bytes(data: bytes) -> dict:
    """Inspect both patch sites across all supported Swarm II DLL builds."""
    for profile in DLL_PROFILES:
        res = _inspect_with_profile(data, profile)
        if res['state'] != 'UNKNOWN':
            return res
    sha = sha256_bytes(data)
    return {
        'build_id': None,
        'state': 'UNKNOWN',
        'size_bytes': len(data),
        'sha256': sha,
        'matches_known_stock_sha256': sha in KNOWN_STOCK_SHA256S,
        'sites': {},
        '_profile': None,
    }


def _strip_internal(info: dict) -> dict:
    return {
        'build_id': info.get('build_id'),
        'state': info['state'],
        'size_bytes': info['size_bytes'],
        'sha256': info['sha256'],
        'matches_known_stock_sha256': info['matches_known_stock_sha256'],
        'sites': {
            k: {sk: sv for sk, sv in v.items() if sk != 'file_offset_int'}
            for k, v in info['sites'].items()
        },
    }


def apply_patch_bytes(data: bytes) -> tuple[bytes, dict]:
    """Return fully patched DLL bytes after verifying unique site matches."""
    info = inspect_dll_bytes(data)
    if info['state'] == 'PATCHED':
        return data, {**_strip_internal(info), 'changed': False}
    if info['state'] not in ('STOCK', 'PARTIAL') or not info.get('_profile'):
        raise RuntimeError(f"Refusing to patch: DLL state is {info['state']}")
    out = bytearray(data)
    applied_sites = []
    for name, _pre, stock, patched, _suf in info['_profile']['sites']:
        sinfo = info['sites'][name]
        if sinfo['state'] == 'STOCK':
            off = sinfo['file_offset_int']
            assert out[off : off + len(stock)] == stock
            out[off : off + len(stock)] = patched
            applied_sites.append({'site': name, 'offset': hex(off), 'bytes': len(patched)})
    out_bytes = bytes(out)
    post = inspect_dll_bytes(out_bytes)
    if post['state'] != 'PATCHED' or post['build_id'] != info['build_id']:
        raise RuntimeError('Post-patch self-verification failed')
    diffs = sum(1 for a, b in zip(data, out_bytes) if a != b)
    expected_diffs = sum(s['bytes'] for s in applied_sites)
    if diffs != expected_diffs:
        raise RuntimeError(f'Expected {expected_diffs} changed bytes, got {diffs}')
    return out_bytes, {
        'build_id': info['build_id'],
        'changed': True,
        'sites_patched': applied_sites,
        'before_sha256': info['sha256'],
        'after_sha256': post['sha256'],
        'bytes_changed': diffs,
    }


def restore_stock_bytes(data: bytes) -> tuple[bytes, dict]:
    """Return stock DLL bytes by reverting both patch sites."""
    info = inspect_dll_bytes(data)
    if info['state'] == 'STOCK':
        return data, {**_strip_internal(info), 'changed': False}
    if info['state'] not in ('PATCHED', 'PARTIAL') or not info.get('_profile'):
        raise RuntimeError(f"Refusing to restore: DLL state is {info['state']}")
    out = bytearray(data)
    for name, _pre, stock, patched, _suf in info['_profile']['sites']:
        sinfo = info['sites'][name]
        if sinfo['state'] == 'PATCHED':
            off = sinfo['file_offset_int']
            assert out[off : off + len(patched)] == patched
            out[off : off + len(patched)] = stock
    out_bytes = bytes(out)
    post = inspect_dll_bytes(out_bytes)
    if post['state'] != 'STOCK' or post['build_id'] != info['build_id']:
        raise RuntimeError('Post-restore self-verification failed')
    return out_bytes, {
        'build_id': info['build_id'],
        'changed': True,
        'before_sha256': info['sha256'],
        'after_sha256': post['sha256'],
        'restored_matches_known_stock': post['matches_known_stock_sha256'],
    }


def backup_path_for(dll_path: Path, build_id: str | None = None) -> Path:
    if build_id and build_id != 'swarm_ii_pre_1_0_0_67':
        return dll_path.with_suffix(f'{dll_path.suffix}.{build_id}.stock.bak')
    return dll_path.with_suffix(dll_path.suffix + '.stock.bak')


def run(args) -> dict:
    dll_path = Path(args.dll)
    if not dll_path.is_file():
        raise FileNotFoundError(f'STEALTH_700.dll not found at: {dll_path}')
    raw = dll_path.read_bytes()
    info = inspect_dll_bytes(raw)
    bak = backup_path_for(dll_path, info.get('build_id'))

    want_apply = bool(args.apply)
    want_restore = bool(args.restore_stock)
    if want_apply and want_restore:
        raise ValueError('Specify either --apply or --restore-stock, not both')

    report = {
        'mode': 'apply' if want_apply else ('restore-stock' if want_restore else 'status'),
        'utc': now_utc(),
        'dll_path': str(dll_path),
        'backup_path': str(bak),
        'backup_exists': bak.is_file(),
        'before': _strip_internal(info),
    }

    if not want_apply and not want_restore:
        return report

    if not args.confirm_write:
        raise RuntimeError('Refused write: pass BOTH --apply (or --restore-stock) AND --confirm-write.')

    if not args.skip_process_check:
        conflicts = [
            c for c in find_conflicting_processes()
            if 'swarm' in c['name'].lower() or 'mosit' in c['name'].lower()
        ]
        if conflicts:
            raise RuntimeError(
                'Close Turtle Beach Swarm II before patching STEALTH_700.dll: '
                + ', '.join(f"{c['name']} (pid={c['pid']})" for c in conflicts)
            )

    if want_apply:
        new_bytes, meta = apply_patch_bytes(raw)
        if not meta['changed']:
            report['result'] = meta
            report['note'] = 'STEALTH_700.dll is already fully patched; no write performed.'
            return report
        # Create permanent untouched stock backup only if missing and current file is STOCK
        if not bak.exists():
            stock_for_bak = raw if info['state'] == 'STOCK' else restore_stock_bytes(raw)[0]
            try:
                bak.write_bytes(stock_for_bak)
            except PermissionError as err:
                raise PermissionError(
                    f'Administrator privileges required to write to {dll_path.parent}. '
                    'Re-run from an elevated (Administrator) Command Prompt or PowerShell.'
                ) from err
        try:
            tmp = dll_path.with_suffix('.dll.tmp_patch')
            tmp.write_bytes(new_bytes)
            os.replace(tmp, dll_path)
        except PermissionError as err:
            raise PermissionError(
                f'Administrator privileges required (or Swarm II still holds a handle on {dll_path}).'
            ) from err
        verify_info = inspect_dll_bytes(dll_path.read_bytes())
        report['result'] = meta
        report['after'] = _strip_internal(verify_info)
        report['backup_exists'] = bak.is_file()
    else:
        if bak.is_file():
            bak_bytes = bak.read_bytes()
            bak_info = inspect_dll_bytes(bak_bytes)
            if bak_info['state'] == 'STOCK':
                new_bytes = bak_bytes
                meta = {
                    'changed': new_bytes != raw,
                    'source': str(bak),
                    'before_sha256': info['sha256'],
                    'after_sha256': bak_info['sha256'],
                    'restored_matches_known_stock': bak_info['matches_known_stock_sha256'],
                }
            else:
                new_bytes, meta = restore_stock_bytes(raw)
        else:
            new_bytes, meta = restore_stock_bytes(raw)

        if meta['changed']:
            try:
                tmp = dll_path.with_suffix('.dll.tmp_restore')
                tmp.write_bytes(new_bytes)
                os.replace(tmp, dll_path)
            except PermissionError as err:
                raise PermissionError(
                    f'Administrator privileges required (or Swarm II still holds a handle on {dll_path}).'
                ) from err
        verify_info = inspect_dll_bytes(dll_path.read_bytes())
        report['result'] = meta
        report['after'] = _strip_internal(verify_info)

    if not getattr(args, 'no_receipt', False):
        ev_dir = ROOT / 'evidence'
        try:
            ev_dir.mkdir(parents=True, exist_ok=True)
            ts = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')
            receipt = ev_dir / f'{ts}_swarm_battery_patch_{report["mode"]}.json'
            receipt.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
            report['receipt_file'] = str(receipt)
        except Exception:
            pass
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description='Inspect, patch, or restore Swarm II STEALTH_700.dll real-time battery polling bugs.'
    )
    ap.add_argument('--dll', default=str(DEFAULT_DLL_PATH), help='Path to STEALTH_700.dll')
    ap.add_argument('--status', action='store_true', help='Inspect DLL status (read-only default)')
    ap.add_argument('--apply', action='store_true', help='Apply real-time battery polling fix (requires --confirm-write)')
    ap.add_argument('--restore-stock', action='store_true', help='Restore original stock STEALTH_700.dll (requires --confirm-write)')
    ap.add_argument('--confirm-write', action='store_true', help='Explicit confirmation flag required for any file write')
    ap.add_argument('--skip-process-check', action='store_true', help='Skip Swarm II process check (for offline temp-file tests only)')
    ap.add_argument('--no-receipt', action='store_true', help='Skip writing evidence/ receipt (for offline tests only)')
    args = ap.parse_args(argv)
    out = run(args)
    print(json.dumps(out, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
