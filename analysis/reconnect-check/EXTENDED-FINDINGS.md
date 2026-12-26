# Stealth 700PC Gen 3 firmware investigation and hardware baseline

23 December 2026 | Swarm II 6.163.1646.0 | Offline ARM replay, static DSP0 analysis and read-only observations during healthy playback. No internal capture from an audible failure is available. See [the current inspection guide](../../NEXT-DROPOUT.md).

Original images verified by SHA-256 and mapped read-only:
- `tx_cm4.bin`: `654137a655e2fbbdc438b882453d3fc3faa7ecf9e0ece26362998458ceda0781` (base `0x080B1000`)
- `rx_master_cm4.bin`: `f65d39769a6fa3335a87523826b6ae29cda111f8525bc2d4d13232d8ae421e96` (base `0x08133000`)

## Summary of New Findings

| Investigation Area | Result | Evidence |
| --- | --- | --- |
| Radio controller & DSP firmware in FOTA packages | **Both are present.** Section 0 (`dst=0x13000`) of all three packages is Xtensa HiFi Mini DSP0 firmware. Section 2 (`dst=0x45F000`) of `RX_m` is `ROFS` (voice prompts + PEQ data). The Bluetooth/ULL 2.0 radio controller (`DM2L` + `LC`, `[Build/ULL_G2_AWS_LEAUDIO_EMP]`) runs on the **same Cortex-M4F** inside `tx_cm4.bin` and `rx_master_cm4.bin` (with ROM helpers at `0x04000000`). | Unpacked section audit + `LC_CmdProc` table at `0x08277C1C` |
| Radio startup | Both modeled controller commands send play information. Delivery relative to DSP source creation remains unmeasured on hardware. | `extended_check.py` |
| EQ recovery | The tested paths changed gain and PEQ and ran a prompt without directly retrying the radio unmute. | [EQ replay](../eq-reconnect/FINDINGS.md) |
| Headset diagnostic access | Fixed read-only measurements succeeded on retail hardware. The effect of the unmute command was never tested live. | Three healthy sessions, one with the final cursor mapping |
| Transmitter restart | Replay reproduced a pending restart without a handle and identified a separate port-selection issue. Neither has been observed during a user-reported failure. | `extended_check.py` |

## 1. Exact `0xFE0A` vs `0xFE05` Controller Chain (`rx_master_cm4.bin`)

1. Host ULL (`0x0816454C -> 0x081623F8 -> 0x08161658 -> 0x081D5510`) builds HCI `0xFE0A` (`handle = air_cis_handle`) and submits via `0x081D67F8`.
2. Controller DM2L handler **`0x0821008C`** (`MOVW r0, #0xFE0A` at `0x08210094`) resolves the CIS via `0x0823211C(handle)` and calls **`0x08200084(cis)`**, which sends LC command `type=2, opcode=0x15` via `0x08232538` (`DM2L_SendMsgToLC`).
3. Link Controller `LC_CmdProc` sub-table `0x08277C40[0x15]` (`0x08277C1C[0x1E]`) dispatches to **`0x08242450`**:
   - Verifies `[AirCisCtl + 0xBE4] != 0xFFFF` (AVM share buffers previously bound by `0xFE05`).
   - Calls **`0x082422E4(AirCisCtl)`** to write aligned SDU length to `[avm_buf + 0x1C]` and compute the 40-byte AVM/BT-clock play-info struct at `AirCisCtl + 0x1F8`.
   - Calls **`0x08179FAC(&AirCisCtl + 0x1F8)`** -> **`0x0819887C(0xFFFFFFFF, bit=0x200)`** -> Audio Manager **`0x081977DE`** -> copies 40 bytes to shared-buffer class 10 (`0x08140CC4`) and sends **DSP CCNI `0x0A0A`** (`0x08140A90(0x0A0A, 0, shared_buf, 1)`). `0x08197808` is the **only** sender of CCNI `0x0A0A` in `rx_master_cm4.bin`.
   - Loops across all CISes in the CIG to compute `anchor_clk + 200,000 us` (`0x0825F498` -> `0x0825EF38`) and writes **`*(uint32_t*)0x14241D44 = 0xFFFFFFFF`**, arming the BT-clock ISR (`0x082A85E8..0x082A8636`) that writes hardware `BT_AUDIO_PLAY_EN` registers at **`0xB0000200..0xB0000208`**.
4. The simulated `0xFE05` handler at `0x082435A8` sent `0x0A0A` and armed the trigger during channel creation. A delivery before DSP source creation could be dropped. If the later unmute is skipped, a replacement message may never arrive. The live ordering is unknown.

## 2. Headset EQ Change (`0x081C041C -> 0x081C02F8`)

The Bass Boost replay exercised the following actions.
- Updates NVkey `0x6000` (`02010102`),
- Requested a voice prompt and sent a 20-byte gain update via `0x59` for ducking, then another for restoration. The [combined replay](../eq-reconnect/FINDINGS.md) recorded prompt setup and playback messages separately.
- Updates PEQ coefficients (`0x081C2354 -> 0x081BE3B4 -> 0x081BD920(0x00070102) -> 0x081C5A18` -> DSP CCNI `0x59`, 256 bytes, class 23).

The tested EQ cases did not reach the radio unmute or the monitored playback-start paths. The playback control did. Indirect feedback and coincident link changes remain possible.

## 3. Headset Diagnostic & Unmute Path Over Existing USB HID (`Data[1] = 0x80`)

- TX HID Report 6 handler `0x080C81E6` passes `hidReport.Data[1]` (`[r6 + 2]`) to `0x080C7E78(dst)`.
- TX routing filter `0x080D9360` calls `0x080D91D0(dst) -> 0x080D9330`, which maps `dst = 0x80` (`128` = headset peer 0) to ULL RACE channel `0x0B` (`relay = 1`), saves the USB channel in `0x1422798C`, forwards the raw RACE packet to `rx_master`, and relays `0x5B` / `0x5D` responses arriving on channel 6 back to USB HID Report 7.
- On `rx_master`, RACE dispatcher `0x08172640` exposes:
  - **`0x0201` (`ReadRegister`, `0x08176C78 -> 0x08176AB2`)**: supports single or batched aligned reads in one packet. Key read-only headset state addresses: `0x1422F100` (role/submode), `0x1422F10C` (stream state), `0x1422F148` (channel state), `0x1422F17E` (active flag), `0x1422F0D4` (radio handle & lower state), `0x14241D44` (`BT_AUDIO_PLAY_EN` arm word), `0x142329E4` (`g_prCurrent_player`).
  - **`0x0F92` (`ATCI -> AT+BTULL`)**: dynamically registered at `0x081BCE14` (bridge `0x081BC978`) and `0x08160F5C` (table `0x14201D40`, called directly by ULL init `0x081AC672`). Emulation confirms `AT+BTULL=unmute_air_cis,<handle>` reaches `rx_master`'s own `0x081623F8 -> 0x081D5510 -> 0xFE0A` controller boundary.
- **Live retail verification (23 December 2026, read-only):** Three live runs of `Inspect headset master.cmd` during healthy music playback succeeded with zero errors across all relayed `rx_master RACE 0x0201` reads (`evidence/20261223_182513_051532_rx_master_state`, `evidence/20261223_183018_533674_rx_master_state`, `evidence/20261223_183359_140222_rx_master_state`). All 3 immutable `rx_master` flash words matched (`0x08133000`, `0x08176AB4`, `0x0816454C`), live `ull_role = 1` and `ull_callback_ptr = 0x0816454D` confirmed the CM4 role correction on silicon, and live AFE reads calibrated the exact AB1568 BT-sync status registers. `AT+BTULL` (`0x0F92`) was **not** sent to hardware.

## 4. Mode B Transmitter Silence (`tx_cm4.bin`)

1. **Reconnect-before-stop-completes race (`0x08114440 -> 0x0811A678 -> 0x081145E8 -> 0x0811AB78 -> 0x0811A770`):**
   - Disconnect (`0x08114440`, zero remaining peers) calls `0x0811A678(1, 1)`: sets `flags = 0x22` (`DEINIT_PENDING | STOPPING`), clears `requested = 0`, submits async `audio_tx_stop(0)`.
   - If reconnect (`0x08116644` case `0x0F` -> `0x081145E8(2, 2)`) arrives before `0x0811AB78(1)` runs: `0x0811A3B4` skips init (`handle == 0`), and `0x0811A770(1, 1)` sets `requested = 1` and defers (`flags & 2`).
   - When `0x0811AB78(1)` then completes: it clears `0x20`, **deinits `handle = 0` (`0x08109F10`, removing USB forwarding callback `0x0810A5F0`) and sets `handle = -1`**, then falls through to `LABEL_26`, sees `requested == 1`, and calls `0x0811A770(1, 0)` **without re-calling `0x0811A3B4`**.
   - `0x0811A770(1, 0)` sets `flags |= 0x0004` (`STARTING`), sees `handle == -1`, and returns `0` without starting anything or clearing bit `4`. Stream 1 remained stalled in this replay (`active=0, requested=1, flags=0x4, handle=-1`), and even a subsequent USB alt 0 -> alt 2 retry (`0x0811A074 -> 0x081145E8`) re-creates `handle = 0` but still returns `0` from `0x0811A770` without calling `0x08109E18` because `flags & 4` remains stuck.
2. **Wrong-port sample-rate query (`0x08116B60`):**
   - At `0x08116B60`, the test set the stream mask byte at `0x1422BD87` to 1. The observed branch queried Port 0 while only Port 1 had a nonzero sample rate in the model. The CLZ and shift expression yields 1 for a zero byte and 0 for a nonzero byte. The port query depends on the input and branch. Verify the intended mapping on hardware.
3. **Application event 17 (`0x08113E60 -> 0x08113828 -> 0x08125E60`):**
   - Posts UI shell event `(group=0x0B, id=17)` (`BT_ULL_EVENT_LE_STREAMING_START_IND`) only when `channel == 7` is already reached before `0x08113E60`; `0x081152B4` case 2 advances `stream = 3` without calling `0x08113828`.

## 5. `RX_m` DSP0 Firmware Analysis (Xtensa HiFi Mini — Section 0)

Extracted `RX_m` Section 0 (`0xCD000` = 839,680 bytes, flash XIP `0x08013000..0x080E0000`) and mapped its boot copy table (`0x080DA4F8`: IRAM1 `0x04580000..0x04580278`, IRAM2 `0x04580280..0x0458D950`, DRAM data `0x04501410..0x045064B8`, BSS `0x045064C0..0x0451A4E0`) in IDA Pro 9.4 (`xtensa.dll`). Full CCNI handler registration sits at `0x0803C634` (`aud_msg_rx_register_callback` = `0x0803D538`).

1. **DL1 setup uses a synchronized trigger in the examined firmware path.**
   - `0x0A00` (`0x08038BBC`) creates the BLE/ULL2 DL source (`*(0x04516EB8 + 0x70)`) via `0x08036FE8 -> 0x080370E8 -> 0x080477A4` (initializing `*(source + 0x48) = 0` at `0x08047836`) and the DL1 Audio sink (`*(0x04516EB8 + 0x74)`).
   - `0x0A02` (`0x08038CD8`) explicitly forces **`*(uint8_t*)(sink + 0x94) = 1`** at `0x08038D17`, then calls `0x08048074 -> 0x0803DE64 -> 0x0803E41C` (`dl_trigger`).
   - `0x0803E41C` (`0x0803E5AB..0x0803E5D1`) sees `*(sink + 0x94) == 1` and sets **`sink->mem_handle.sync_mode = 8`** (`HAL_AUDIO_MEMORY_SYNC_PLAY_REGISTER`), then calls `0x08020B50 -> 0x08026274 -> 0x08026334`.
   - At `0x08026538..0x08026593`, `sync_mode & 8` calls `0x08028FE8(DL1, 1)` then immediately **`0x08028FE8(DL1, 0)`** — leaving **`AFE_DAC_CON0.DL1_ON` (`0xC0000010` bit 1) = `0` (direct enable clear)** — and calls `0x08029680(DL1, 1)` to arm **`AFE_AUDIO_BT_SYNC_CON0` (`0xC0000FD0`)** waiting for hardware `BT_AUDIO_PLAY_EN` (`0xB0000200`).
2. **The handler drops pre-open play information if the source is absent. A missed later trigger is a hypothesis.**
   - `0x0A0A` (`0x080390F0`) loads `a3 = *(0x04516EB8 + 0x70)` (`0x08039126`). If `0x0A00` has not run yet, `a3 == NULL` and **`0x0803912F: beqz a3, 0x080391F8`** logs a warning (`0x04581B94`) and **returns immediately** without caching play-info or arming hardware.
   - When `a3 != NULL`, `0x0A0A` sets `*(source + 0x48) = 1`, syncs the AVM read pointer/BT anchor clock, calls **`0x08020EB4`** (`write_play_en` at `0x08039595`, writing `0xB0000204`/`0xB0000208`/`0xB0000200 = 0xFF` and toggling `0xC0000FD0`), writes `0xC00003D8`/`0xC00003D0`, and starts `"BLE PLANEN_CHECK_TIMER"` (`0x0803C150`) plus the GPT transform kickoff (`0x0803C1EC -> 0x04584D10`).
   - `0x08039595` is the **only** ULL2/BLE DL caller of `0x08020EB4` (`write_play_en`) in DSP0 (the only other two callers in the binary are `0x080379FF` for A2DP and `0x080490F8` for HFP/eSCO). The direct enable bit can stay clear while DMA advances. Whether an interrupt failed to fire during an incident is unknown.
3. **No direct DL1 trigger was found in the examined EQ and voice prompt paths.**
   - **Voice Prompt (`0x0702` = `0x0803AA8C` + `0x0803A7FC`)** runs on **`DL2`** (`AFE_DAC_CON0 |= 0x4`, bit 2 = `DL2_ON`, `sync_mode = 2` SW trigger), never touches `DL1_ON` (bit 1), `0xB0000200`, `0xC0000FD0`, or `0x04516EB8`. This is consistent with the audible prompt at 18:11. It cannot identify the cause of the game audio silence.
   - **CCNI `0x0059` (`0x08057F90 -> 0x0806B85C`)** dispatches both the 256-byte PEQ update (`0x0806A184`) and the 20-byte 20 dB gain duck/restore (`0x08069C98`), plus DRC (`0x08069D74`) and Noise Gate (`0x0806A728`), exclusively into the Turtle Beach DRAM DSP parameter block (`0x0451A030`). None of these paths touch `0x04516EB8`, `0xB0000200`, `0xC0000FD0`, or `0xC0000010`.
   - **Candidate mechanisms in the game audio processing loop at `0x0806B0C4`**
     - **Q31/Q29 fixed-point HiFi Mini SIMD (no IEEE-754 float NaN latching):** `0x08072628`/`0x08072680`/`0x080726D8` and biquad kernels `0x08072740`/`0x080727A0` use Cadence HiFi Mini fixed-point Q31/Q29 vector instructions, not IEEE floats.
     - **Gain Bank 7.** Multiplication alone leaves an exact zero at zero. The branch at `0x08069BEE..0x08069BF0` can reload a starting value during a pending gain update. Recovery requires a nonzero starting value. The captures do not establish zero internal gain, and a request for -96 dB alone does not establish an exact zero.
     - **PEQ biquad state reset (`0x08069FB4`, `0x0806A003`/`0x0806A00F` -> `0x080722F0`):** Every `0x0059` `0x00070102` PEQ band update zeroes all 4 Q31 IIR delay-line state words on both L and R channels of that band, clearing any saturated/limit-cycle filter state.
     - **Noise Gate (`TB_NG_Mono_Run`, `0x0806A894`) & `rx_slave` ruled out for Game DL1:** `0x0806A894` is not called in `0x0806B0C4` (`0x0451A030`); it runs only in `0x0806B91C` (`0x0451A060`). `rx_slave_cm4.bin` contains neither `unmute_air_cis` nor `BT_AUDIO_PLAY_EN` (`0xB0000200`) and acts only as the CoAP/NVkey/EQ relay to `rx_master`.
   - **CCNI `0x0A07` / `0x0A08` (`0x08038E9C -> 0x08037D38` / `0x08038ED4 -> 0x08037D60`):** Call `0x0803DE64(src/sink, 5)` (suspend) and `0x0803DE64(src/sink, 6)` (resume -> `dl_trigger` ops 5/6 -> `0x0803E3A4`/`0x0803E2DC`). As shown in [../eq-reconnect/FINDINGS.md](../eq-reconnect/FINDINGS.md), CM4 does not emit `0x0A08` after a prompt unless both `0x14201F50 == 6` (initialized to `2` in the image) and `0x14232784 & 0x02` are set; neither `0x0A07` nor `0x0A08` calls `0x08020EB4` (`write_play_en`).
   - **Interpretation.** EQ can change several parameters at once. Neither the 20 September EQ recovery nor the 18:11 and 22:50 failures identify a unique cause. Compare actual audio levels before and after any intervention.
4. **Read-only live hardware discriminator built & calibrated on retail silicon (`Read-Headset-Master-State.py` + `Inspect-Headset-Master.ps1` + `Inspect headset master.cmd`):**
   - Uses `stealth_diagnostic_protocol.py` (`make_rx_read` with `Data[1] = 0x80` -> `rx_master RACE 0x0201`), defaulting to offline preview (`no_device_opened: True`), verifying `rx_master_cm4.bin` SHA-256 + static dispatcher row `0x08268A7C == (0x0200, 0x0201, 0x08176C79)` + 3 live immutable flash identity words before reading any RAM or MMIO. Offline tests include `test_headset_state.py`.
   - **Critical AB1568 silicon calibration discovered during live healthy playback:**
     - The healthy capture showed the direct enable bit clear while the pointer moved. Read that bit alongside the sync monitor and pointer samples.
     - Cross-checking DSP0 (`0x0802A1C4` called by `0x0803DC0C`, and `0x08022CD8`/`0x08036344`/`0x045840C4`) plus live silicon reads established the exact healthy DL1 running signature (`evidence/20261223_183359_140222_rx_master_state`, paired with TX `evidence/20261223_183357_109268_internal_state` and watch `evidence/20261223_183354_804_dropout_watch`):
       - `rx_master` CM4 SRAM: `ull_role = 1`, `ull_submode = 1`, `ull_stream = 3`, `ull_channel = 7`, `ull_link_handle = 0x11`, `ull_active = 1`, `radio_air_cis_handle = 0x437`, `radio_link_handle = 0x11`, `radio_lower_state = 5`, `ull_callback_ptr = 0x816454d`, `vp_duck_restore_needed = 0`.
       - `BT_AUDIO_PLAY_EN` MMIO + LC arm word: `bt_audio_play_en_byte` (`0xB0000200`) = `0x0` (a zero value alone is inconclusive); `lc_play_en_arm` (`0x14241D44`) = `0x17b179f` and `bt_audio_play_en_clk` (`0xB0000204`) = `0x17b1be7` (both advanced across the 18:25, 18:30, and 18:33 healthy runs with a consistent ~342–358 ms offset).
       - AFE MMIO: **`0xC0000FD0` (`AFE_AUDIO_BT_SYNC_CON0`) = `0x10700`** (bit 16 = `1`, DL1 BT-sync armed), **`0xC0000FDC` (`AFE_AUDIO_BT_SYNC_MON1`) = `0x911`** (**bit 4 = `1`, DL1 BT-sync triggered**), **`0xC0000040` (`AFE_DL1_BASE`) = `0xc0002000`**, **`0xC0000048` (`AFE_DL1_END`) = `0xc0004cff`** (11,520-byte DMA ring), and **`0xC0000044` (`AFE_DL1_CUR`) advancing live** across two consecutive reads (`0xc00047f0 -> 0xc00029a0`, `afe_dl1_cur_advancing = true`), yielding **`classification = "dl1_running"`**.
     - At 18:25 the earlier decoder lacked monitor and cursor data. At 18:30 it sampled the fixed ring end as the cursor. Disregard the old halt and frozen labels. Only the 18:33 capture supports the corrected pointer comparison. Historical files remain unchanged.

### Interpreting future runs

The combined launcher asks for two TX samples followed by two RX samples. Each successful reader writes its own summary. These are sequential observations and do not measure audibility.

- A suspected sync wait requires repeated matching observations of an active, stable link, armed sync, no indicated trigger, clear direct enable and the same valid cursor throughout. Movement with inconsistent status is inconclusive. A ring can wrap between reads.
- A suspected TX restart stall requires repeated inactive, requested samples with stable flags `0x4`, handle -1 and absent callback. Flags `0x22` indicate stopping. The historical replay contained idle samples with a missing callback and changing requests during transitions.
- Neither pattern reconstructs the event order. Confirm the cause with synchronized command, DSP and audio traces. See [NEXT-DROPOUT.md](../../NEXT-DROPOUT.md).

## 6. Consolidated Verification Status

| Question / hypothesis | Status | Evidence |
| --- | --- | --- |
| Firmware decompressed & section hashes verified | Confirmed | `unpack-firmware.py`, all 7 section SHA-256 digests |
| Correct role/processor for `0xFE0A` (`rx_master` role 1 vs TX role 2) | Confirmed | `offline_check.py` (`0x081AC66A` -> `0x0816454C` vs `0x08131E40` -> `0x08113E60`) |
| Playback-before-ready skips `0xFE0A` while reaching identical `7/3/1` state | Confirmed (emulated) | `offline_check.py`, `replay_eq.py` |
| What `0xFE0A` / `0xFE05` do inside radio controller (`DM2L`/`LC`) | Confirmed (emulated) | `extended_check.py`: `0x08242450` / `0x082435A8` -> CCNI `0x0A0A` + `0x14241D44 = 0xFFFFFFFF` |
| DL1 setup | Static code selects synchronized playback | `0x08038D17` and `0x08026586`. The direct enable bit alone is insufficient. |
| Pre-open `0x0A0A` (from `0xFE05`) dropped when `source == NULL` | Confirmed (DSP0 static) | `0x0A0A` (`0x0803912F: beqz a3, 0x080391F8`); `0x08039595` is sole ULL2/BLE DL caller of `write_play_en` (`0x08020EB4`) |
| EQ and voice prompts | No direct retry observed in tested paths | `extended_check.py`, `replay_eq.py` and DSP0 static analysis |
| TX restart failure without heap exhaustion | Reproduced in emulation | `0x0811AB78` to `0x0811A770` and a separate port check at `0x08116B60` |
| Existing USB HID carries raw RACE to `rx_master` (`0x0201`, `0x0F92`) | **Confirmed LIVE (0x0201)**; `0x0F92` emulated only | `extended_check.py` + 3 live healthy captures (`evidence/20261223_183359_140222_rx_master_state`) |
| Live healthy baseline & AB1568 BT-sync register calibration | **Confirmed LIVE** | `AFE_AUDIO_BT_SYNC_CON0=0x10700`, `AFE_AUDIO_BT_SYNC_MON1=0x911` (bit 4=1), `AFE_DL1_CUR` (`0xC0000044`) advancing `0xc00047f0->0xc00029a0`, `AFE_DAC_CON0=0x221` (bit 1 stays 0 under BT-sync) |
| Live hardware registers during a real dropout | **Ready — waiting for next dropout** | Run `Inspect headset master.cmd` BEFORE changing EQ or restarting Windows audio |
| Causality and patch validation | Pending | A read-only state capture can narrow the investigation. It cannot validate a patch. |

Related files: [FINDINGS.md](FINDINGS.md), [../eq-reconnect/FINDINGS.md](../eq-reconnect/FINDINGS.md), [SUPPORT-DRAFT.md](SUPPORT-DRAFT.md).

## Reproduction

Run from `analysis/reconnect-check/`:

```powershell
python -B extended_check.py
```

Saved full output: [extended_results.json](extended_results.json) and [dsp0_summary.json](dsp0_summary.json). Original script [offline_check.py](offline_check.py) remains unmodified and continues to pass.
