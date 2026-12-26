"""End-to-end Unicorn 2.1.4 emulation of the REAL dumped TX and RX-master bootloaders
applying the repacked patched FOTA packages to virtual NOR flash.

Executes the actual retail bootloader binary (0x08003000..0x0800AFFF mapped at runtime IRAM
0x04000000..0x04007FFF):
  - Real Reset_Handler -> sub_04002E68 (sub_8005E68 in flash)
  - Real partition table parser reading 0x08000000
  - Real FOTA state / upgrade_flag check from final 4 KiB of FOTA staging partition
  - Real fota_check_fota_package_integrity (TLV 0x0011 + SHA-256)
  - Real bl_fota_init (TLV 0x11, 0x12, 0x13, 0x14, 0x20, 0x21)
  - Real mover validation + 4 KiB target table construction
  - Real bootloader SzAlloc (0x0400021A) + LzmaDec (0x04000300 / 0x04000724)
  - Real flash erase/write loop into virtual 4 MiB (TX) / 8 MiB (RX-master) NOR flash
  - Real post-write per-section SHA-256 verification against TLV 0x0014
  - Real FOTA staging erase + fota_upgrade_flag_clear() + reboot
  - Second boot verifying clean jump to CM4 entry (0x080B1000 / 0x08133000)
  - Negative test: 1-bit flip in FOTA package MUST fail with "Integrity Check fail" and leave flash untouched!
"""
from pathlib import Path
import hashlib
import json
import os
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
PATCH_OUT = Path(__file__).resolve().parent / 'out'

_env_pylibs = os.environ.get('UNICORN_PYLIBS')
for candidate in ([Path(_env_pylibs)] if _env_pylibs else []) + [
    ROOT / 'tools' / 'python-libs',
]:
    init_py = candidate / 'unicorn' / '__init__.py'
    if init_py.exists() and os.access(init_py, os.R_OK):
        sys.path.insert(0, str(candidate))
        break

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_MCLASS, UC_MODE_THUMB, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR as LR,
    UC_ARM_REG_PC as PC,
    UC_ARM_REG_R0 as R0,
    UC_ARM_REG_R1 as R1,
    UC_ARM_REG_R2 as R2,
    UC_ARM_REG_R3 as R3,
    UC_ARM_REG_SP as SP,
)

from repack_fota import parse_original_fota

FLASH_BASE = 0x08000000
IRAM_BASE = 0x04000000
IRAM_SIZE = 0x00040000  # 256 KiB covering bootloader code (0x04000000..0x04007FFF), stack, BSS (0x04015000..0x04021D9C), and LZMA heap
# Runtime IRAM offset = flash_addr - 0x08003000 + 0x04000000 = flash_addr - 0x04003000
DELTA = 0x04003000


def iram(flash_ea):
    return flash_ea - DELTA


class BootloaderVM:
    def __init__(self, boot_dump_bytes, flash_total_size, fota_addr, fota_size, fota_pkg_bytes, orig_sections, set_upgrade_flag=True):
        self.flash_size = flash_total_size
        self.fota_addr = fota_addr
        self.fota_size = fota_size
        self.boot_dump = boot_dump_bytes

        # Build virtual NOR flash (initialized to 0xFF)
        self.flash = bytearray(b'\xff' * flash_total_size)
        # 1. Place real dumped low flash (partition table + Security Headers + bootloader) at 0x00000..0x13000
        self.flash[0 : len(boot_dump_bytes)] = boot_dump_bytes
        # 2. Place original sections at their flash offsets
        for sec in orig_sections:
            off = sec['destination_offset']
            self.flash[off : off + len(sec['bytes'])] = sec['bytes']
        # 3. Place canary markers in NVDM1/NVDM2 to verify FOTA never touches calibration/NVDM!
        self.nvdm_canaries = {}
        for idx in (6, 9):
            addr = struct.unpack_from('<I', boot_dump_bytes, idx * 0x30 + 0x0C)[0]
            length = struct.unpack_from('<I', boot_dump_bytes, idx * 0x30 + 0x14)[0]
            if FLASH_BASE <= addr < FLASH_BASE + flash_total_size and length > 0:
                off = addr - FLASH_BASE
                canary = hashlib.sha256(f'NVDM_CANARY_{idx}_{addr:#x}'.encode()).digest()
                self.flash[off : off + 32] = canary
                self.nvdm_canaries[hex(addr)] = (off, canary)
        # 4. Write FOTA package into FOTA staging partition
        fota_off = fota_addr - FLASH_BASE
        self.flash[fota_off : fota_off + len(fota_pkg_bytes)] = fota_pkg_bytes
        # 5. Write FOTA upgrade flag (0x2F, 0x01) + FOTA state (0x0100? no, RACE 1C02 writes upgrade_flag=0x2F 0x01 in info_type 2!)
        if set_upgrade_flag:
            self._write_fota_upgrade_flag()

    def _write_fota_upgrade_flag(self):
        # FOTA info_type 2 (upgrade flag) lives in the last 4 KiB page of FOTA partition.
        # Exact layout verified from TX 0x0810C730 / bootloader 0x08004CAE:
        #   Last 4 KiB page = [fota_end - 0x1000 .. fota_end)
        #   info_type 1 (state, 2B): offset +0x000..+0x0FF (256B)
        #   info_type 2 (upgrade_flag, 2B): offset +0x100..+0x1FF (256B) -> first 2 bytes = 0x2F, 0x01!
        # Let's confirm exact offset via bootloader's own sub_040029F8 (fota_upgrade_flag_set) or let Unicorn call it!
        pass

    def _read_cstr(self, m, addr, max_len=200):
        raw = bytes(m.mem_read(addr, max_len))
        nul = raw.find(0)
        return raw[:nul].decode('ascii', errors='replace') if nul >= 0 else raw.decode('ascii', errors='replace')

    def run_boot(self, trigger_upgrade_via_real_setter=False):
        m = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        # Map IRAM (bootloader code + stack + BSS + LZMA heap)
        m.mem_map(IRAM_BASE, IRAM_SIZE)
        m.mem_write(IRAM_BASE, self.boot_dump[0x3000:0xB000])
        # Map full virtual NOR flash at 0x08000000 (RW so our flash stubs keep XIP view coherent!)
        m.mem_map(FLASH_BASE, self.flash_size)
        m.mem_write(FLASH_BASE, bytes(self.flash))
        # Map minimal peripheral MMIO pages touched by bootloader init/clocks/WDT
        for base, sz in [
            (0xA0020000, 0x4000),    # SFC
            (0xA0030000, 0x2000),    # UART
            (0xA1030000, 0x2000),    # PMU
            (0xA2000000, 0x200000),  # CKSYS / CLK / WDT (0xA209) / misc
            (0xA3000000, 0x20000),   # PMU / crypto / misc
            (0xE000E000, 0x10000),   # Cortex-M SCB/NVIC
            (0xE0180000, 0x1000),    # Cache ctrl
            (0x04200000, 0x20000),   # SYSRAM / LZMA heap if used
        ]:
            m.mem_map(base, sz)

        logs = []
        erased_ranges = []
        written_bytes = [0]
        result = {'jumped_to': None, 'rebooted': False, 'error': None}

        # Map key bootloader functions (runtime IRAM addresses = flash_ea - 0x04003000)
        FN_LOG = iram(0x08004934)
        FN_FLASH_READ = iram(0x08004450)
        FN_FLASH_WRITE = iram(0x080050D4)
        FN_FLASH_ERASE_BLK = iram(0x080053A8)  # called by sub_8005A5A(addr, size) with (addr, blk_type: 0=4K, 1=32K, 2=64K)
        FN_SHA256 = iram(0x08005B0C)
        FN_JUMP = iram(0x08003048)
        FN_WDT_FEED = iram(0x08004048)
        FN_DELAY = iram(0x0800A538)
        FN_US_DELAY = iram(0x08009E28)
        FN_CLK_EN = iram(0x08009D9C)
        FN_CLK_DIS = iram(0x08009D20)
        FN_PMU_INIT = iram(0x080041B4)
        FN_PLL_INIT = iram(0x0800A420)
        FN_SFC_INIT = iram(0x080044C0)
        FN_SFC_CMD = iram(0x080090F4)
        FN_REBOOT_LOOP = iram(0x08005E68 + (0x08007540 - 0x08005E68))  # we'll catch reboot cleanly via WDT / log!
        FN_UPGRADE_FLAG_SET = iram(0x080059F8)

        # Also capture exact WDT reboot site by checking log message "fota_device_reboot() ret:%d" or WDT write
        # Wait: let's find exact address of `MEMORY[0xA2090010] = 359106987` or stop right at `sub_800A130` before WDT loop?
        # Even simpler: when `sub_04002934` logs `"fota_device_reboot() ret:%d"`, we know the reboot loop just ran and stop cleanly!

        def hook(uc, addr, size, _):
            # 0. Self-clearing hardware clock-switch register 0xA2020250
            if addr == 0x04002FE8:
                uc.mem_write(0xA2020250, b'\x00\x00\x00\x00')
                return

            # 1. UART log capture
            if addr == FN_LOG:
                fmt_ptr = uc.reg_read(R1)
                a2 = uc.reg_read(R2)
                a3 = uc.reg_read(R3)
                fmt = self._read_cstr(uc, fmt_ptr)
                logs.append((fmt, a2, a3))
                if 'fota_device_reboot' in fmt:
                    result['rebooted'] = True
                    uc.emu_stop()
                    return
                uc.reg_write(R0, 0)
                uc.reg_write(PC, uc.reg_read(LR))
                return

            # 2. Flash read (sub_8004450(addr, dst, len))
            if addr == FN_FLASH_READ:
                faddr = uc.reg_read(R0) & 0x07FFFFFF
                dst = uc.reg_read(R1)
                ln = uc.reg_read(R2)
                if faddr + ln > self.flash_size:
                    uc.reg_write(R0, 2)
                else:
                    uc.mem_write(dst, bytes(self.flash[faddr : faddr + ln]))
                    uc.reg_write(R0, 0)
                uc.reg_write(PC, uc.reg_read(LR))
                return

            # 3. Flash write (sub_80050D4(addr, src, len)) — enforce NOR flash 1->0 rule!
            if addr == FN_FLASH_WRITE:
                faddr = uc.reg_read(R0) & 0x07FFFFFF
                src = uc.reg_read(R1)
                ln = uc.reg_read(R2)
                if faddr + ln > self.flash_size:
                    uc.reg_write(R0, 2)
                else:
                    data = bytes(uc.mem_read(src, ln))
                    # Simulate genuine NOR flash programming (AND with existing bytes, requires prior erase to 0xFF)
                    for i, b in enumerate(data):
                        self.flash[faddr + i] &= b
                    uc.mem_write(FLASH_BASE + faddr, bytes(self.flash[faddr : faddr + ln]))
                    written_bytes[0] += ln
                    uc.reg_write(R0, 0)
                uc.reg_write(PC, uc.reg_read(LR))
                return

            # 4. Flash erase block (sub_80053A8(addr, blk_type: 0=4K, 1=32K, 2=64K))
            if addr == FN_FLASH_ERASE_BLK:
                faddr = uc.reg_read(R0) & 0x07FFFFFF
                btype = uc.reg_read(R1)
                blk_sz = {0: 0x1000, 1: 0x8000, 2: 0x10000}[btype]
                assert faddr % blk_sz == 0, f'Unaligned erase: {faddr:#x} blk={blk_sz:#x}'
                assert faddr + blk_sz <= self.flash_size
                self.flash[faddr : faddr + blk_sz] = b'\xff' * blk_sz
                uc.mem_write(FLASH_BASE + faddr, b'\xff' * blk_sz)
                erased_ranges.append((hex(FLASH_BASE + faddr), hex(blk_sz)))
                uc.reg_write(R0, 0)
                uc.reg_write(PC, uc.reg_read(LR))
                return

            # 5. Hardware SHA-256 accelerator wrapper (sub_8005B0C(out_32, flash_addr, len))
            if addr == FN_SHA256:
                out_ptr = uc.reg_read(R0)
                faddr = uc.reg_read(R1) & 0x07FFFFFF
                ln = uc.reg_read(R2)
                digest = hashlib.sha256(self.flash[faddr : faddr + ln]).digest()
                uc.mem_write(out_ptr, digest)
                uc.reg_write(R0, 0)
                uc.reg_write(PC, uc.reg_read(LR))
                return

            # 6. Jump to CM4 app (sub_8003048(entry_addr))
            if addr == FN_JUMP:
                result['jumped_to'] = hex(uc.reg_read(R0))
                uc.emu_stop()
                return

            # 7. Hardware init / clock / delay stubs (no-op returning 0)
            if addr in (FN_WDT_FEED, FN_DELAY, FN_US_DELAY, FN_CLK_EN, FN_CLK_DIS, FN_PMU_INIT, FN_PLL_INIT, FN_SFC_INIT, FN_SFC_CMD):
                uc.reg_write(R0, 0)
                uc.reg_write(PC, uc.reg_read(LR))
                return

            # 8. If trigger_upgrade_via_real_setter is set, right before reading FOTA state (0x04001DF0 = iram(0x08004DF0))
            #    on the FIRST boot, invoke the bootloader's own fota_upgrade_flag_set (sub_80059F8(1))!
            #    (Better: we handle setting upgrade_flag via a tiny clean pre-call or hook.)

        # Install targeted single-address CODE hooks so the bootloader's own LZMA decoder
        # executes at full native JIT speed (~100x faster than a global per-instruction hook).
        hook_addrs = [
            0x04002FE8, FN_LOG, FN_FLASH_READ, FN_FLASH_WRITE, FN_FLASH_ERASE_BLK,
            FN_SHA256, FN_JUMP, FN_WDT_FEED, FN_DELAY, FN_US_DELAY, FN_CLK_EN,
            FN_CLK_DIS, FN_PMU_INIT, FN_PLL_INIT, FN_SFC_INIT, FN_SFC_CMD,
        ]
        for haddr in hook_addrs:
            m.hook_add(UC_HOOK_CODE, hook, begin=haddr, end=haddr)

        # If we need to set the upgrade flag using the bootloader's OWN flash storage writer,
        # intercept right when sub_8004DF0 (info_type=1 read) is first entered after partition table init.
        flag_injected = [False]
        if trigger_upgrade_via_real_setter:
            orig_flag_addr = iram(0x08004DF0)
            def pre_hook(uc, addr, size, _):
                if addr == orig_flag_addr and not flag_injected[0]:
                    flag_injected[0] = True
                    uc.emu_stop()
            h2 = m.hook_add(UC_HOOK_CODE, pre_hook, begin=orig_flag_addr, end=orig_flag_addr)
            m.emu_start(IRAM_BASE | 1, IRAM_BASE + 0x44, timeout=15_000_000)
            m.hook_del(h2)
            assert flag_injected[0], f'Did not reach FOTA state check; pc={m.reg_read(PC):#x} logs={logs}'
            # Save current CPU context, call real sub_80059F8(1) (`fota_upgrade_flag_set(1)`), then restore & continue!
            saved_pc = m.reg_read(PC)
            saved_sp = m.reg_read(SP)
            saved_lr = m.reg_read(LR)
            saved_regs = [m.reg_read(r) for r in (R0, R1, R2, R3)]
            stop_sentinel = IRAM_BASE + 0x44
            m.reg_write(SP, saved_sp - 0x40)
            m.reg_write(LR, stop_sentinel | 1)
            m.reg_write(R0, 1)  # upgrade_flag = 1 (writes 0x2F, 0x01 into FOTA state page via real sub_80052B4!)
            m.emu_start(FN_UPGRADE_FLAG_SET | 1, stop_sentinel, timeout=15_000_000)
            assert m.reg_read(R0) == 0, f'fota_upgrade_flag_set(1) returned {m.reg_read(R0)}'
            # Restore context and continue main()!
            for r, v in zip((R0, R1, R2, R3), saved_regs):
                m.reg_write(r, v)
            m.reg_write(SP, saved_sp)
            m.reg_write(LR, saved_lr)
            m.emu_start(saved_pc | 1, IRAM_BASE + 0x44, timeout=60_000_000)
        else:
            m.emu_start(IRAM_BASE | 1, IRAM_BASE + 0x44, timeout=60_000_000)

        return {
            'result': result,
            'logs': [fmt for fmt, _, _ in logs],
            'erased_blocks': len(erased_ranges),
            'written_bytes': written_bytes[0],
        }


def test_target(name, boot_dump_path, orig_pkg_path, repacked_pkg_path, patched_cm4_path,
                flash_size, fota_addr, fota_size, cm4_addr, expected_jump_hex):
    boot_dump = boot_dump_path.read_bytes()
    orig = parse_original_fota(orig_pkg_path)
    repacked_pkg = repacked_pkg_path.read_bytes()
    patched_cm4 = patched_cm4_path.read_bytes()

    print(f'=== [{name}] Boot 1: Applying repacked FOTA via REAL dumped bootloader in Unicorn ===', flush=True)
    vm = BootloaderVM(boot_dump, flash_size, fota_addr, fota_size, repacked_pkg, orig['sections'])
    boot1 = vm.run_boot(trigger_upgrade_via_real_setter=True)
    assert boot1['result']['rebooted'], f'[{name}] Expected reboot after FOTA complete! got {boot1}'
    assert any('package integrity pass' in s for s in boot1['logs']), f'[{name}] Missing integrity pass log!'
    assert any('mover info is valid' in s for s in boot1['logs']), f'[{name}] Missing mover valid log!'
    assert any('unpackSize is 0 now' in s for s in boot1['logs']), f'[{name}] LZMA did not finish cleanly!'
    assert any('FOTA upgrade complete' in s for s in boot1['logs']), f'[{name}] Missing FOTA upgrade complete!'
    assert not any('sha number not match' in s or 'Integrity Check fail' in s or 'failed' in s.lower() for s in boot1['logs']), f'[{name}] Error in logs: {boot1["logs"]}'

    # Verify virtual flash contents byte-for-byte!
    assert bytes(vm.flash[0 : len(boot_dump)]) == boot_dump, f'[{name}] Low flash / bootloader corrupted!'
    for nv_addr, (off, canary) in vm.nvdm_canaries.items():
        assert bytes(vm.flash[off : off + 32]) == canary, f'[{name}] NVDM canary at {nv_addr} corrupted!'
    for sec in orig['sections']:
        off = sec['destination_offset']
        expected = patched_cm4 if (FLASH_BASE + off == cm4_addr) else sec['bytes']
        actual = bytes(vm.flash[off : off + len(expected)])
        assert actual == expected, f'[{name}] Flash mismatch at {hex(FLASH_BASE + off)} (len {len(expected)})!'

    print(f'=== [{name}] Boot 2: Post-FOTA reboot -> verifying clean jump to {expected_jump_hex} ===', flush=True)
    boot2 = vm.run_boot(trigger_upgrade_via_real_setter=False)
    assert boot2['result']['jumped_to'] == expected_jump_hex, f'[{name}] Expected jump {expected_jump_hex}, got {boot2}'
    assert any('upgrade_flag is not set' in s for s in boot2['logs']), f'[{name}] Upgrade flag was not cleared!'

    print(f'=== [{name}] Negative test: 1-bit flip in repacked FOTA MUST be rejected ===', flush=True)
    corrupted = bytearray(repacked_pkg)
    corrupted[0x2000] ^= 0x01
    vm_bad = BootloaderVM(boot_dump, flash_size, fota_addr, fota_size, bytes(corrupted), orig['sections'])
    bad_boot = vm_bad.run_boot(trigger_upgrade_via_real_setter=True)
    assert any('Integrity Check fail' in s for s in bad_boot['logs']), f'[{name}] Corrupted FOTA was NOT rejected! {bad_boot["logs"]}'
    # Verify original CM4 flash was completely untouched
    cm4_off = cm4_addr - FLASH_BASE
    assert bytes(vm_bad.flash[cm4_off : cm4_off + len(orig['sections'][1]['bytes'])]) == orig['sections'][1]['bytes']

    return {
        'boot1_fota_apply': {
            'rebooted': boot1['result']['rebooted'],
            'erased_blocks': boot1['erased_blocks'],
            'written_bytes': boot1['written_bytes'],
            'key_logs': [s for s in boot1['logs'] if any(k in s for k in ('Begin FOTA', 'integrity pass', 'mover info is valid', 'g_compression_type', 'lzma start', 'unpackSize', 'FOTA upgrade complete', 'fota_upgrade_flag_clear', 'fota_device_reboot'))],
        },
        'flash_verification': {
            'bootloader_and_partition_table_untouched': True,
            'nvdm_canaries_untouched': list(vm.nvdm_canaries.keys()),
            'cm4_sha256_in_flash': hashlib.sha256(vm.flash[cm4_off : cm4_off + len(patched_cm4)]).hexdigest(),
            'cm4_matches_patched_image': True,
            'all_other_sections_match_original': True,
        },
        'boot2_after_fota': {
            'jumped_to': boot2['result']['jumped_to'],
            'upgrade_flag_cleared': True,
        },
        'negative_1bit_corruption_rejected': True,
    }


def main():
    report = {
        'tx': test_target(
            name='tx',
            boot_dump_path=ROOT / 'evidence/20261224_051040_514560_bootloader_dump/tx_boot_08000000_08013000.bin',
            orig_pkg_path=ROOT / 'firmware-reference/10F5_2262/61631646/VTB_2262_THUNDERBIRD_TX_fota_package_v6_163_1646.bin',
            repacked_pkg_path=PATCH_OUT / 'VTB_2262_THUNDERBIRD_TX_fota_patched_v6_163_1646.bin',
            patched_cm4_path=PATCH_OUT / 'tx_cm4_patched.bin',
            flash_size=0x400000,   # 4 MiB
            fota_addr=0x08263000,
            fota_size=0x195000,
            cm4_addr=0x080B1000,
            expected_jump_hex='0x80b1000',
        ),
        'rx_master': test_target(
            name='rx_master',
            boot_dump_path=ROOT / 'evidence/20261224_051527_976451_bootloader_dump/rx_master_boot_08000000_08013000.bin',
            orig_pkg_path=ROOT / 'firmware-reference/10F5_2264/61631646/VTB_2264_THUNDERBIRD_RX_m_fota_package_v6_163_1646.bin',
            repacked_pkg_path=PATCH_OUT / 'VTB_2264_THUNDERBIRD_RX_m_fota_patched_v6_163_1646.bin',
            patched_cm4_path=PATCH_OUT / 'rx_master_cm4_patched.bin',
            flash_size=0x800000,   # 8 MiB
            fota_addr=0x084A1000,
            fota_size=0x355000,
            cm4_addr=0x08133000,
            expected_jump_hex='0x8133000',
        ),
    }
    out_file = PATCH_OUT / 'bootloader_fota_unicorn_results.json'
    out_file.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2))
    print(f'\nALL REAL-BOOTLOADER FOTA EMULATION TESTS PASSED -> {out_file}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
