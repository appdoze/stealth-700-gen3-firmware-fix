# Fixing Turtle Beach Stealth 700PC Gen 3 Intermittent Audio Dropouts (Firmware Reverse Engineering & Binary Patches)

> **TL;DR:** The infamous Stealth 700PC Gen 3 "PC audio goes permanently silent while Windows keeps playing" bug is caused by **two firmware race conditions** triggered when the 2.4 GHz wireless link rebuilds during active playback—one on the **USB transmitter (`AB1565`)** and one on the **headset main processor (`AB1568`)**. Neither Windows reinstalls, driver swaps, USB power settings, nor warranty replacements fix it because the bugs live inside the shipped firmware (`6.163.1646.0`).
>
> This repository documents the complete reverse-engineering investigation and provides **open-source, SHA-256-pinned Python tooling** to:
> 1. Take a strictly read-only backup of your dongle & headset NOR flash + calibration/pairing partitions (`NVDM1`/`NVDM2`).
> 2. Build minimal Thumb-2 binary patches locally from your own installed Swarm II `6.163.1646.0` packages (no proprietary vendor binaries are distributed here).
> 3. Repack valid Airoha FOTA `.bin` images, flash them safely via Swarm II's own `AirohaHidCoreLib.dll`, verify the patched bytes live on silicon, and roll back to 100% stock firmware at any time.

---

> **⚠️ WARNING — READ BEFORE FLASHING**
> - **Firmware modification carries real bricking risk.** While these patches have been verified in Unicorn emulation (including real dumped bootloaders + round-trip stock rollback) and **flashed & verified live on retail hardware**, you assume full responsibility for your device.
> - **Exact target only:** Turtle Beach **Stealth 700PC Gen 3** (`VID:PID 10F5:2262` PC transmitter, `10F5:2264` headset) running **exact stock firmware `6.163.1646.0`**. Every script pins exact SHA-256 hashes and refuses to run on any other model or firmware version.
> - **Never skip Step 2 (flash backup).** `flash_fota.py` refuses to flash until a verified read-only backup of your chip's bootloader + `NVDM1`/`NVDM2` calibration exists on disk.
> - **Do not distribute proprietary files:** Do not commit `firmware-reference/`, extracted `.bin` sections, `AirohaHidCoreLib.dll`, or personal `evidence/` dumps (which contain device pairing keys/MACs) to a public repository.

---

## Table of Contents

1. [The Symptom & Why Normal Fixes Fail](#1-the-symptom--why-normal-fixes-fail)
2. [Hardware & Firmware Architecture](#2-hardware--firmware-architecture)
3. [Root Cause Deep-Dive: Two Failure Modes](#3-root-cause-deep-dive-two-failure-modes)
   - [Trigger: Mid-Playback Wireless Link Rebuild](#trigger-mid-playback-wireless-link-rebuild)
   - [Mode B: Transmitter Restart Race (`tx_cm4.bin`)](#mode-b-transmitter-restart-race-tx_cm4bin)
   - [Mode A: Headset Skipped Unmute Race (`rx_master_cm4.bin`)](#mode-a-headset-skipped-unmute-race-rx_master_cm4bin)
   - [Why Voice Prompts Still Play During Silence (DSP0 Architecture)](#why-voice-prompts-still-play-during-silence-dsp0-architecture)
4. [Binary Patches (Exact Assembly)](#4-binary-patches-exact-assembly)
5. [Verification & Safety Proof](#5-verification--safety-proof)
6. [Step-by-Step Guide: Backup, Patch, Flash & Verify](#6-step-by-step-guide-backup-patch-flash--verify)
7. [Rolling Back to 100% Official Stock](#7-rolling-back-to-100-official-stock)
8. [Zero-Flash Alternative (Host Watchdog)](#8-zero-flash-alternative-host-watchdog)
9. [Honest Scope & Known Limitations](#9-honest-scope--known-limitations)
10. [Appendix: Verified SHA-256s, Flash Maps & Repo Publishing Checklist](#10-appendix-verified-sha-256s-flash-maps--repo-publishing-checklist)

---

## 1. The Symptom & Why Normal Fixes Fail

Many Stealth 700 Gen 3 owners experience intermittent total loss of PC audio while Windows shows playback continuing normally (moving volume meter, valid USB audio transfers, Swarm II still showing the headset connected). Depending on the episode, sound only returns after:
- Switching the headset's EQ preset in Swarm II (works on some episodes, fails on others even though the headset's voice prompt is audible!), or
- Switching the Windows default output device away and back / unplugging the USB transmitter / restarting Windows Audio.

USB packet captures (`USBPcap` + Windows USB ETW) during confirmed silent episodes proved that Windows was still delivering valid, nonzero isochronous USB audio packets with zero URB errors throughout the silence—ruling out Windows audio enhancements (`Waves APO` / `SysFx`), USB selective suspend, and Windows audio drivers as the root cause.

---

## 2. Hardware & Firmware Architecture

Inspecting Swarm II's cached update packages (`C:\Program Files\Turtle Beach Swarm II\Data\Firmware\STEALTH_700\`), decompiling `Turtlebeach.Mosit.dll`, and dumping both retail bootloaders via read-only Airoha `RACE 0x0403` revealed the exact platform:

| Component | USB ID / Identity | SoC / Cores | Flash Size | Package Sections (`6.163.1646.0`) |
| --- | --- | --- | --- | --- |
| **PC Transmitter (`TX`)** | `10F5:2262` (`AB1565_ULL2_DONGLE`) | Airoha **AB1565** (ARM Cortex-M4F + Xtensa HiFi Mini DSP0) | 4 MiB (`0x08000000..0x08400000`) | Sec 0: DSP0 (`0x13000`), Sec 1: CM4 (`0xB1000`) |
| **Headset Master (`RX_m`)** | `10F5:2264` (`AB1565_8m_dual_chip_master`) | Airoha **AB1568** (ARM Cortex-M4F + Xtensa HiFi Mini DSP0) | 8 MiB (`0x08000000..0x08800000`) | Sec 0: DSP0 (`0x13000`), Sec 1: CM4 (`0x133000`), Sec 2: ROFS (`0x45F000`) |
| **Headset Slave (`RX_s`)** | `10F5:2264` (`AB1565_dual_chip`) | Airoha **AB1565** (CoAP/NVkey/EQ relay; untouched) | 4 MiB | Sec 0: DSP0, Sec 1: CM4 (left 100% stock) |

### Key Packaging & Bootloader Facts
- **No encryption & no RSA signature lock:** All three FOTA packages declare `compression = 1` (LZMA1: `lc=3, lp=0, pb=2, dict=16384`) and `integrity = 1` (SHA-256 only). Live read-only dumps of both retail bootloaders (`0x08000000..0x08013000`) confirmed that both Security Header partitions (`0x08001000` and `0x08002000`) are completely blank (`0xFF`), and bootloader emulation confirmed FOTA verification checks TLV `0x0011` + outer SHA-256 + per-section SHA-256 (TLV `0x0014`) with no RSA check.
- **Same-version flashing allowed:** Both `AirohaHidCoreLib.dll` and the on-chip bootloaders accept same-version (`6.163.1646.0 → 6.163.1646.0`) FOTA images, which makes clean stock rollback effortless.
- **Radio controller runs on the same Cortex-M4F:** The Airoha ULL 2.0 Bluetooth/LE-Audio controller (`DM2L` + `LC`) lives inside `tx_cm4.bin` and `rx_master_cm4.bin` alongside the application host stack.
- **Live read-only diagnostics over stock USB HID:** TX HID Report 6 carries raw Airoha RACE commands (`0x0201` ReadRegister, `0x0403` StoragePageRead). Setting `HID Data[1] = 0x80` relays raw RACE frames directly over the 2.4 GHz ULL link to `rx_master` (channel `0x0B`), allowing strictly read-only live verification of both chips without opening the hardware.

---

## 3. Root Cause Deep-Dive: Two Failure Modes

### Trigger: Mid-Playback Wireless Link Rebuild

Every documented dropout occurred immediately after an unsolicited transmitter/headset ULL link rebuild (`RACE 0x2CB1` peer remove/add + `RACE 0x2C80` state transition + Swarm II `UP TX 410` / `Inf` refresh) while Windows kept the USB playback stream open—triggered by RF interference, walking near range limits, or USB audio format changes.

Swarm II's `BT/320` log key (`TxLinkQuality`, emitted every ~10 s only when the headset receives no wireless audio) separates dropouts into two distinct failure modes:

| Failure Mode | Transmitter Over the Air | Swarm `BT/320` During Playback | Observed Workaround Before Patching | Root Cause Processor |
| --- | --- | --- | --- | --- |
| **Mode A (Headset silent)** | Still transmitting | Absent | EQ toggle sometimes recovers; restarting stream recovers | **Headset `rx_master` (`AB1568`)** |
| **Mode B (Transmitter silent)** | Stopped transmitting | Every ~10 s | EQ toggle **fails** (prompt is audible); switching Windows output recovers | **USB TX dongle (`AB1565`)** |

---

### Mode B: Transmitter Restart Race (`tx_cm4.bin`)

When the wireless link drops briefly and reconnects before the TX dongle's asynchronous audio stop finishes, the TX stream state machine permanently wedges itself:

1. **Disconnect (`0x08114440` → `0x0811A678(1, 1)`):** Sets `flags = 0x22` (`DEINIT_PENDING | STOPPING`), clears `requested = 0`, and submits an asynchronous `audio_tx_stop(handle=0)`.
2. **Fast reconnect (`0x08116644` case `0x0F` → `0x081145E8`):** Arrives before stop-completion callback `0x0811AB78(1)` runs. Because `handle` is still `0`, `0x0811A3B4` skips re-initialization, and `0x0811A770(1, 1)` sets `requested = 1` and defers (`flags & 2`).
3. **Late stop completion (`0x0811AB78(1)`):** Clears `0x20`, **calls `audio_tx_deinit(0)` (`0x08109F10`), removes the USB audio forwarding callback (`0x0810A5F0`), sets `handle = -1`**, and then falls through to `LABEL_26`: seeing `requested == 1`, it calls `0x0811A770(1, 0)` **without re-calling `0x0811A3B4` to allocate a new handle**.
4. **Permanent wedge (`0x0811A770(1, 0)`):** Sets `flags |= 0x04` (`STARTING`) at `0x0811A80A` (`bl 0x08119ADC`), then sees `handle == -1` and returns `0` **without starting audio and without clearing bit `4`**.
   - Stream 1 is now stuck at `active=0, requested=1, flags=0x04, handle=-1` with no USB forwarding callback.
   - Because `0x080D0208` still ACKs USB packets and discards buffered bytes when callback `0x1422647C` is null, Windows sees zero USB errors while the transmitter sends silence over the air!
   - Even worse, subsequent retries see `flags & 4` stuck and bail out until the host tears down/reopens the stream.

---

### Mode A: Headset Skipped Unmute Race (`rx_master_cm4.bin`)

Both firmware images share similar ULL routines parameterized by role. Emulating startup initialization (and confirming live on retail silicon via `RACE 0x0201`) proved:
- **TX** initializes with **role 2** → registers callback `0x08113E60` (never emits HCI `0xFE0A`).
- **Headset `rx_master`** initializes with **role 1** (`0x081AC66A`) → registers callback **`0x0816454C`** in `0x1422F384`, which owns `unmute_air_cis` (`0x081623F8 → 0x08161658 → 0x081D5510` → vendor HCI `0xFE0A`).

When a new air CIS channel is created after a mid-playback reconnect, two asynchronous events race:
- **Channel Ready (`0x08165AC4` case 2 → `0x08165F3C`)**: moves the channel record to state `7`.
- **Playback Started (`0x0816454C`)**: audio backend finishes starting downlink.

| Event Order After Reconnect | Final State (`channel / stream / active`) | `0xFE0A` (`unmute_air_cis`) Sent? | Result |
| --- | --- | --- | --- |
| Ready → Backend → Playback | `7 / 3 / 1` | **Yes** | Audio plays normally |
| Backend → Ready → Playback | `7 / 3 / 1` | **Yes** | Audio plays normally |
| **Backend → Playback → Ready** | **`7 / 3 / 1`** (looks identical!) | **NO (0 times!)** | **DL1 left waiting for BT-sync trigger → silent** |

- When **Playback finishes first** (while channel is still in state `6`), `0x0816454C` marks downlink active without calling `unmute_air_cis` (`0x081623F8`).
- Moments later, when **Channel Ready arrives**, `0x08165F3C` simply writes `channel = 7` and `stream = 3` **without calling `0x081623F8`**, leaving the high-level state looking completely healthy (`7 / 3 / 1`) while `0xFE0A` was never sent!

### Why Voice Prompts Still Play During Silence (DSP0 Architecture)

Disassembling `rx_master` Section 0 (Xtensa HiFi Mini DSP0 at `0x08013000`) explained the full hardware chain:
1. Game/PC audio runs on **DL1** in hardware BT-sync mode (`sync_mode = 8`, leaving `AFE_DAC_CON0.DL1_ON` bit 1 clear and arming `AFE_AUDIO_BT_SYNC_CON0` at `0xC0000FD0` waiting for `BT_AUDIO_PLAY_EN` at `0xB0000200`).
2. `0xFE0A` → DM2L `0x0821008C` → LC `0x08242450` → Audio Manager `0x081977DE` sends **DSP CCNI `0x0A0A`** (the **only** ULL2/BLE caller of `write_play_en` `0x08020EB4` in DSP0) and arms the BT-clock ISR (`0x14241D44 = 0xFFFFFFFF`).
3. If `0x0A0A` arrived early during `0xFE05` before DSP0 opened the DL1 source (`0x0A00`), `0x0803912F: beqz a3, 0x080391F8` **drops it without caching**. If the later `0xFE0A` is skipped by the `0x08165F3C` race, DL1 never receives its hardware play trigger.
4. Meanwhile, **Voice Prompts (`0x0702`)** run on **DL2** (`AFE_DAC_CON0` bit 2, software trigger `sync_mode = 2`), completely independent of DL1—which is why you still hear *"Bass Boost"* / *"Signature Sound"* prompts even while PC audio is completely dead!

---

## 4. Binary Patches (Exact Assembly)

Both patches are minimal, position-exact Thumb-2 detours placed inside verified trailing `0xFF` padding at the end of each CM4 section (leaving every existing function offset, NVkey layout, and immutable flash identity word untouched).

### Patch 1 — TX Mode B Fix (`tx_cm4.bin`, 50 bytes)
- **Hook site:** `0x0811A80A` inside `0x0811A770`
  - Original: `ff f7 67 f9` (`bl #0x08119adc` — sets `flags |= 4` unconditionally)
  - Patched: `db f0 79 f8` (`bl #0x081f5900`)
- **Code cave (`0x081F5900`, inside 2,000-byte blank `0xFF` tail):**
  If `stream->handle` (`[r5, #8]`) is `-1`, re-initialize the handle via `0x0811A3B4` using live submode/config queries (`0x08117C44`, `0x08117F28`). Only set `flags |= 4` (`0x08119ADC`) if `handle != -1` afterward—preventing both the stall and any stuck `STARTING` flag if init fails.

```asm
0x081f5900: push    {r4, r7, lr}
0x081f5902: ldrsb.w r3, [r5, #8]        ; r3 = stream->handle
0x081f5906: adds    r3, r3, #1          ; handle == -1?
0x081f5908: bne     0x081f5928          ; already initialized -> set_flag
0x081f590a: bl      0x08117c44          ; r0 = audio submode
0x081f590e: mov     r4, r0
0x081f5910: bl      0x08117f28          ; r0 = a4
0x081f5914: mov     r3, r0
0x081f5916: mov     r2, r6              ; stream_id
0x081f5918: ldrb    r1, [r5, #0]        ; stream->mode
0x081f591a: mov     r0, r4              ; submode
0x081f591c: bl      0x0811a3b4          ; re-init stream handle
0x081f5920: ldrsb.w r3, [r5, #8]        ; re-check handle
0x081f5924: adds    r3, r3, #1
0x081f5926: beq     0x081f5930          ; init failed -> DO NOT wedge flags |= 4
0x081f5928: mov     r0, r6              ; set_flag:
0x081f592a: movs    r1, #4
0x081f592c: bl      0x08119adc          ; set STARTING flag (4)
0x081f5930: pop     {r4, r7, pc}
```

### Patch 2 — RX-Master Mode A Fix (`rx_master_cm4.bin`, 48 bytes)
- **Hook site:** `0x08165F3C` inside `0x08165AC4` case 2
  - Original: `07 23 03 70` (`movs r3, #7; strb r3, [r0]`)
  - Patched: `45 f1 60 fc` (`bl #0x082ab800`)
- **Code cave (`0x082AB800`, inside 2,240-byte blank `0xFF` tail):**
  Preserves original `channel_rec->state = 7`. If the channel just transitioned into state `7` (ignoring duplicate ready events), role is `1` (headset master), `stream_state` is `2` or `3`, and downlink playback is active (`0x08163B64() != 0`), sets `stream_state = 3` and invokes `unmute_air_cis(link_handle)` (`0x081623F8` → HCI `0xFE0A`).

```asm
0x082ab800: push    {r0, r1, r2, r4, lr}
0x082ab802: ldrb    r4, [r5, #0]        ; r4 = old channel state
0x082ab804: movs    r3, #7
0x082ab806: strb    r3, [r5, #0]        ; channel_rec->state = 7
0x082ab808: cmp     r4, #7              ; duplicate ready event?
0x082ab80a: beq     0x082ab82e
0x082ab80c: ldrb    r3, [r6, #0]        ; role
0x082ab80e: cmp     r3, #1              ; headset master (role 1)?
0x082ab810: bne     0x082ab82e
0x082ab812: ldrb    r3, [r6, #0xc]      ; stream_state
0x082ab814: cmp     r3, #2
0x082ab816: beq     0x082ab81c
0x082ab818: cmp     r3, #3
0x082ab81a: bne     0x082ab82e
0x082ab81c: bl      0x08163b64          ; downlink playback active?
0x082ab820: cmp     r0, #0
0x082ab822: beq     0x082ab82e          ; inactive -> let original cleanup run
0x082ab824: movs    r3, #3
0x082ab826: strb    r3, [r6, #0xc]      ; stream_state = 3
0x082ab828: ldrh    r0, [r5, #2]        ; r0 = channel_rec->link_handle
0x082ab82a: bl      0x081623f8          ; unmute_air_cis(link_handle) -> HCI 0xFE0A
0x082ab82e: pop     {r0, r1, r2, r4, pc}
```

---

## 5. Verification & Safety Proof

Before any byte was written to retail hardware, four layers of verification passed 100%:

1. **Bug-fix Unicorn emulation (`test_patches_unicorn.py`):**
   - Unpatched TX wedges at `active=0, requested=1, flags=0x4, handle=-1` on the reconnect-before-stop race; patched TX calls `audio_tx_init` → `audio_tx_start(h=0)` cleanly, and leaves `flags=0x0` if init fails.
   - Unpatched RX emits `0` `0xFE0A` commands on `backend → started → ready` and continuous `stream=3` rebuilds; patched RX emits `0xFE0A` for the exact new handle while keeping duplicate ready events silent (`0` extra `0xFE0A`) and inactive cleanup intact.
2. **Real dumped bootloader FOTA + round-trip rollback emulation (`test_bootloader_fota_unicorn.py` & `test_flash_and_rollback.py`):**
   - Executed the actual dumped TX and RX-master bootloaders (`0x08003000..0x0800AFFF` at IRAM `0x04000000`) applying repacked LZMA FOTA packages onto virtual 4 MiB / 8 MiB NOR flash.
   - Verified: `package integrity pass` → `mover info is valid` → `lzma start` → `FOTA upgrade complete` → `fota_upgrade_flag_clear()` → clean boot jump to `0x080B1000` (TX) / `0x08133000` (RX_m).
   - Verified **1-bit corruption rejection** (`Integrity Check fail`, flash completely untouched).
   - Verified **full round-trip rollback (`Stock → Patched → Boot → Stock → Boot`)** restores flash byte-for-byte identical to stock with `NVDM1`/`NVDM2` calibration canaries and bootloaders untouched.
3. **Vendor DLL parity (`dryrun_airoha_dll.py`):**
   - Verified `AirohaHidCoreLib.dll`'s `getDfuBinPackageInfo` returns identical `package_type`, `product_category`, `fw_name`, and `version` for both patched and stock `.bin` packages.
4. **Live retail hardware proof (26 December 2026):**
   - Full read-only NOR flash backup taken (`tx` 4 MiB full + `rx_master` `low_flash`/`nvdm1`/`nvdm2`).
   - Live rehearsal with `tx-stock` succeeded (bootloader flashed & rebooted cleanly).
   - Live `tx-patched` flashed in 85 s → verified **`tx: PATCHED`** live via `RACE 0x0201`.
   - Live rehearsal with `rx-stock` succeeded (wireless dual-chip OTA flashed & rebooted cleanly).
   - Live `rx-patched` flashed in 6m06s (`Commit ok`) → verified **`tx: PATCHED` AND `rx_master: PATCHED`** live on silicon, with normal audio, EQ, and wireless reconnection.

---

## 6. Step-by-Step Guide: Backup, Patch, Flash & Verify

### Prerequisites
- **OS:** Windows 10 / 11 (x64)
- **Hardware:** Turtle Beach **Stealth 700PC Gen 3** (`10F5:2262` TX dongle + `10F5:2264` headset)
- **Firmware:** Already updated via **Turtle Beach Swarm II** to exact version **`6.163.1646.0`** (verify in Swarm II → Device Info)
- **Software:**
  - **Turtle Beach Swarm II** installed (provides stock firmware `.bin` files and `AirohaHidCoreLib.dll`)
  - **Python 3.11+** (64-bit) with `capstone`:
    ```powershell
    python -m pip install capstone
    ```
  - **USBPcap** (bundled with Wireshark) — required only for the read-only flash backup (`Backup-Device-Flash.ps1`) and live silicon verifier (`verify_live_patch.py`). Not needed for `flash_fota.py` itself.
- **Headset charge:** Make sure headset battery is **≥30%** (higher is better) and place the headset right next to the USB dongle.

---

### Step 0 — Copy & Verify Stock Firmware From Your Swarm II Install

Open a normal PowerShell window in this repo folder:

```powershell
# 1. Copies stock 6.163.1646.0 packages from Swarm II into firmware-reference/ and hashes them
python -B inspect-firmware.py

# 2. Unpacks & verifies all 7 section SHA-256 hashes offline
python -B unpack-firmware.py

# 3. Extract the two CM4 sections into analysis/sections/ for build_patches.py
python -c "from pathlib import Path; import sys; sys.path.insert(0, 'analysis/firmware-patches'); from repack_fota import parse_original_fota; Path('analysis/sections').mkdir(parents=True, exist_ok=True); Path('analysis/sections/tx_cm4.bin').write_bytes(parse_original_fota(Path('firmware-reference/10F5_2262/61631646/VTB_2262_THUNDERBIRD_TX_fota_package_v6_163_1646.bin'))['sections'][1]['bytes']); Path('analysis/sections/rx_master_cm4.bin').write_bytes(parse_original_fota(Path('firmware-reference/10F5_2264/61631646/VTB_2264_THUNDERBIRD_RX_m_fota_package_v6_163_1646.bin'))['sections'][1]['bytes']); print('Extracted tx_cm4.bin and rx_master_cm4.bin')"
```

### Step 1 — Build & Verify Patched FOTA Packages (100% Offline)

```powershell
# 1. Build Capstone-verified TX and RX-master CM4 patches
python -B analysis\firmware-patches\build_patches.py

# 2. Repack into valid Airoha LZMA/SHA-256 FOTA .bin packages
python -B analysis\firmware-patches\repack_fota.py

# 3. Verify AirohaHidCoreLib.dll parses your repacked packages identically to stock
python -B analysis\firmware-patches\dryrun_airoha_dll.py
```

Verify all three scripts exit with `0` and `parity_verified: true`.

---

### Step 2 — Take a Strictly Read-Only Flash & Calibration Backup (Mandatory)

> **Swarm II MUST be OPEN** during Step 2 (the backup passively sniffs Swarm II's HID polling via USBPcap). Keep the headset powered on and avoid playing audio.

Open **PowerShell as Administrator** in the repo folder:

- **Fast Essential Backup (~90 seconds — recommended):** Backs up `low_flash` (bootloader + partition table), `nvdm1`, and `nvdm2` (RF calibration & pairing keys) on **both TX and `rx_master`**:
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File .\Backup-Device-Flash.ps1 -EssentialTx
  ```
- **Or Full 4 MiB TX + Essential RX Backup (~5 minutes):**
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File .\Backup-Device-Flash.ps1
  ```
  *(If a transient USB timeout interrupts mid-dump, resume cleanly from the last checkpoint with `-ResumeDir "evidence\<folder>"`.)*

Wait until it prints **`Read-only flash backup completed cleanly!`**.

---

### Step 3 — Close Swarm II & Test the Read-Only Handshake

> **Swarm II MUST be COMPLETELY CLOSED** (right-click system tray icon → Exit) for Steps 3, 4, and 5! If Swarm II is open, it polls HID Report 7 continuously and steals FOTA replies. `flash_fota.py` automatically refuses to run if Swarm II is detected.

In a normal PowerShell window (no Admin required):

```powershell
# Confirm backup gate is green and no conflicting processes are running
python -B analysis\firmware-patches\flash_fota.py --profile tx-patched --dry-run

# Read-only live handshake test on TX (writes ZERO bytes to flash)
python -B analysis\firmware-patches\flash_fota.py --profile tx-patched --probe-info

# Read-only live handshake test on Headset dual-chip OTA (writes ZERO bytes to flash)
python -B analysis\firmware-patches\flash_fota.py --profile rx-patched --probe-info
```

Both `--probe-info` commands must return `"success": true` (`6.163.1646.0` on TX, `6.163.1646.0 6.163.1646.0` on RX).

---

### Step 4 — Stage 1: Flash the TX Dongle (`tx-patched`)

1. *(Optional, zero-custom-code rehearsal)* Prove live FOTA + same-version rollback on your TX dongle first using official stock firmware:
   ```powershell
   python -B analysis\firmware-patches\flash_fota.py --profile tx-stock --flash --confirm-flash tx-stock
   ```
2. **Flash `tx-patched`** (~85 seconds — **do not unplug the dongle while running**):
   ```powershell
   python -B analysis\firmware-patches\flash_fota.py --profile tx-patched --flash --confirm-flash tx-patched
   ```
   Wait for `"success": true`, `"apply_called": true`, `"dfu_success_seen": true`.
3. **Test Windows audio** to confirm playback works cleanly on the patched dongle.

---

### Step 5 — Stage 2: Flash the Headset (`rx-patched`)

> Keep the headset powered on (≥30% battery) right next to the TX dongle, **Swarm II closed**, and **do not power off the headset or unplug the dongle** during the ~4–6 minute dual-chip OTA transfer (`rx_master` patched + untouched stock `rx_slave`).

1. *(Optional, zero-custom-code rehearsal)* Prove wireless dual-chip OTA + rollback live using official stock firmware first:
   ```powershell
   python -B analysis\firmware-patches\flash_fota.py --profile rx-stock --flash --confirm-flash rx-stock
   ```
2. **Flash `rx-patched`** (~4–6 minutes):
   ```powershell
   python -B analysis\firmware-patches\flash_fota.py --profile rx-patched --flash --confirm-flash rx-patched
   ```
   Wait for `STATUS_DFU_SUCCESS (1): Commit ok` and `"success": true`.
3. **Test Windows audio** (music/video, EQ presets, mic).

---

### Step 6 — Verify Both Chips Live on Silicon (Read-Only)

1. **Reopen Swarm II** and wait a few seconds for the headset to show connected.
2. In **PowerShell as Administrator**, resolve the dongle's current USB capture address and read the live hook/cave words via `RACE 0x0201`:
   ```powershell
   python -B analysis\resolve-capture-address.py
   python -B analysis\firmware-patches\verify_live_patch.py --run
   ```
3. Confirm the output reports:
   - `"tx": { ..., "status": "PATCHED" }` (`0x0811a808 = 0xf0db2104`, `0x0811a80c = 0xf995f879`, `0x081f5900 = 0xf995b590`, `0x081f5904 = 0x1c5b3008`)
   - `"rx_master": { ..., "status": "PATCHED" }` (`0x08165f3c = 0xfc60f145`, `0x082ab800 = 0x782cb517`, `0x082ab804 = 0x702b2307`)

Both Mode B (TX) and Mode A (headset) fixes are now active simultaneously!

---

## 7. Rolling Back to 100% Official Stock

Close Swarm II completely, then run either or both commands:

```powershell
# Restore 100% untouched stock 6.163.1646.0 on TX dongle (~85s)
python -B analysis\firmware-patches\flash_fota.py --profile tx-stock --flash --confirm-flash tx-stock

# Restore 100% untouched stock 6.163.1646.0 on Headset master + slave (~5 min)
python -B analysis\firmware-patches\flash_fota.py --profile rx-stock --flash --confirm-flash rx-stock
```

Reopen Swarm II and run `verify_live_patch.py --run` (Admin) to confirm both chips read `STOCK`. Because NVKeys are never overwritten, all your settings, pairing, and calibration remain intact across both patching and rollback.

---

## 8. Zero-Flash Alternative (Host Watchdog)

If you prefer **not** to flash custom firmware onto your headset or dongle, this project also includes a pure host-side automatic recovery watchdog:

- **`Start-Audio-Watchdog.ps1`**: Passively watches the Windows audio peak meter and Swarm II's log.
  - Detects mid-playback rebuilds (`UP TX 410`) and sends a quick EQ toggle + restore (`stealth_eq_nudge.py`, no Admin needed) to recover Mode A episodes.
  - Detects repeated `BT/320` idle-link reports during active playback (Mode B) and cleanly restarts/restores the Windows USB audio stream format.
- **Manual one-click helpers:** `Fix headset audio.cmd` (EQ nudge + restore) and `Restart headset stream.cmd` (USB audio stream restart).

---

## 9. Honest Scope & Known Limitations

- **RF link drops themselves are physical:** Walking out of 2.4 GHz range or heavy RF interference will still cause a brief stutter/reconnect; these patches ensure audio **resumes cleanly** instead of wedging permanently silent.
- **Unpatched secondary leads:**
  - If an EQ-recovered dropout ever still occurs after both patches, run `Inspect headset master.cmd` as Administrator while audio is silent (before touching EQ) to check whether a DSP0 gain/PEQ biquad state latch is involved.
  - Secondary offline findings not patched here: TX `0x08116B60` port-selection query, synthetic TX heap exhaustion (`0x080FCE84`), and synthetic RX voice-prompt 20 dB duck-restore loss (`0x081BDAAC`).
- **Official vendor fix:** An engineering summary ([analysis/reconnect-check/SUPPORT-DRAFT.md](analysis/reconnect-check/SUPPORT-DRAFT.md)) is included so users can also report these exact firmware defects to Turtle Beach Support to push for an official Swarm II firmware update.

---

## 10. Appendix: Verified SHA-256s, Flash Maps & Repo Publishing Checklist

### Pinned Input & Output SHA-256 Digests (`6.163.1646.0`)

| Artifact | Size | SHA-256 |
| --- | ---: | --- |
| Stock TX FOTA (`VTB_2262_THUNDERBIRD_TX_fota_package_v6_163_1646.bin`) | 1,190,298 B | `5a4018b5ea6d4bd54a20a218e481b06b5765b539f9c0df501ed0ccca0bb627c5` |
| Stock RX_m FOTA (`VTB_2264_THUNDERBIRD_RX_m_fota_package_v6_163_1646.bin`) | 1,691,344 B | `85647a16c43dea6b2bf4542d1a7fe36fc38b5d412a7448c2ccc4343e2dfd5301` |
| Stock RX_s FOTA (`VTB_2264_THUNDERBIRD_RX_s_fota_package_v6_163_1646.bin`) | 1,145,700 B | `1e69a5b721edd60e37857d520068875e26621f8fe40afca45bb4e44c5666c67a` |
| Stock TX CM4 section (`0x080B1000`) | 1,331,200 B | `654137a655e2fbbdc438b882453d3fc3faa7ecf9e0ece26362998458ceda0781` |
| Stock RX_m CM4 section (`0x08133000`) | 1,544,192 B | `f65d39769a6fa3335a87523826b6ae29cda111f8525bc2d4d13232d8ae421e96` |
| Patched TX CM4 section (`tx_cm4_patched.bin`) | 1,331,200 B | `53617fb9bdd04b40cb1a6d9b83cfffa804caa9a99e3ee0ecc3a303884fb49d51` |
| Patched RX_m CM4 section (`rx_master_cm4_patched.bin`) | 1,544,192 B | `7305d4ec4475538f4734eca810e4b3b13927acdb100f38a2889faa6e2f8eeb17` |
| Patched TX FOTA (`VTB_2262_THUNDERBIRD_TX_fota_patched_v6_163_1646.bin`) | 1,153,013 B | `5868a83d7c26646c345a9ecb1d78497406e066e0f4d279a400b7fe93ce3e224d` |
| Patched RX_m FOTA (`VTB_2264_THUNDERBIRD_RX_m_fota_patched_v6_163_1646.bin`) | 1,643,234 B | `8570fdde8451db5c1bb51942199843af4610678d7e3da2d45bae7d0006e0e108` |
| Swarm II `AirohaHidCoreLib.dll` | 1,990,656 B | `c6527d4e5c4632ed104c1a7f9e7d9ecfa2b57b2a31636409cafa93e20ddd751d` |

### Verified Retail NOR Flash Partition Layouts

**TX (`AB1565`, 4 MiB):**
- `0x08000000` (`0x13000`): Partition table + blank Security Headers + Bootloader (`low_flash`)
- `0x08013000` (`0x9E000`): DSP0
- `0x080B1000` (`0x1A4000`): CM4 application + radio controller
- `0x08255000` (`0x0E000`): `NVDM2` (RF calibration & config)
- `0x08263000` (`0x195000`): FOTA staging (last 4 KiB = upgrade flag/state)
- `0x083F8000` (`0x08000`): `NVDM1` (factory & pairing)

**Headset Master (`AB1568`, 8 MiB):**
- `0x08000000` (`0x13000`): Partition table + blank Security Headers + Bootloader (`low_flash`)
- `0x08013000` (`0x120000`): DSP0
- `0x08133000` (`0x1F4000`): CM4 application + radio controller
- `0x08327000` (`0x19000`): `NVDM2` (RF calibration & config)
- `0x08340000` (`0x11F000`): Partition 10
- `0x0845F000` (`0x42000`): ROFS (voice prompts & PEQ)
- `0x084A1000` (`0x355000`): FOTA staging (last 4 KiB = upgrade flag/state)
- `0x087F6000` (`0x0A000`): `NVDM1` (factory & pairing)

### Publishing Checklist (Recommended `.gitignore` Before Pushing to GitHub)

If you publish this project to GitHub, **keep proprietary firmware, decompiled vendor DLLs, IDA databases, third-party tools, and personal device dumps out of git**:

```gitignore
# Proprietary firmware packages, extracted sections & repacked images
firmware-reference/
analysis/sections/
analysis/unpacked/
analysis/firmware-patches/out/*.bin

# Decompiled proprietary vendor libraries & IDA databases
analysis/Turtlebeach.Mosit/
analysis/*.i64
analysis/**/*.i64
analysis/hardware/

# Personal captures, logs, calibration/NVDM flash backups & local tools
evidence/
tools/
active-dropout-watch.json
capture-target.json
audio-enhancements-backup.json
analysis/current-capture-route.json
analysis/current-usb-port.json
__pycache__/
*.pyc
```

**Safe & clean to commit to GitHub:**
- `GITHUB-README.md` (rename to `README.md` in your repo)
- `inspect-firmware.py`, `unpack-firmware.py`
- `stealth_diagnostic_protocol.py`, `stealth_recovery.py`, `stealth_eq_nudge.py`, `headset_state.py`
- `Backup flash.cmd`, `Backup-Device-Flash.ps1`, `Backup-Device-Flash.py`, `Read-Bootloader-Flash.py`
- `Inspect headset master.cmd`, `Inspect-Headset-Master.ps1`, `Read-Headset-Master-State.py`, `Read-Headset-State.py`
- `Start-Audio-Watchdog.ps1`, `Fix headset audio.cmd`, `Restart headset stream.cmd`, `analysis/StealthAudioWatchdog.cs`, `analysis/resolve-capture-address.py`
- `analysis/firmware-patches/build_patches.py`, `repack_fota.py`, `dryrun_airoha_dll.py`, `flash_fota.py`, `verify_live_patch.py`, `test_patches_unicorn.py`, `test_bootloader_fota_unicorn.py`, `test_flash_and_rollback.py`
- `analysis/firmware-patches/out/*.json` (manifests & verification logs — no `.bin` files)
- `analysis/reconnect-check/FINDINGS.md`, `EXTENDED-FINDINGS.md`, `SUPPORT-DRAFT.md`, `analysis/eq-reconnect/FINDINGS.md`, `analysis/LINK-REBUILD-FINDINGS.md`

---

### Credits & References
- Airoha FOTA package format references: [ramikg/airoha-firmware-parser](https://github.com/ramikg/airoha-firmware-parser), [auracast-research/airoha-fota-mod](https://github.com/auracast-research/airoha-fota-mod)
- Original community thread documenting the Stealth 700 Gen 3 silent-audio bug: [r/TurtleBeach discussion](https://www.reddit.com/r/TurtleBeach/comments/1mxbne6/the_stealth_700_gen_3_is_both_the_best_headset/)
