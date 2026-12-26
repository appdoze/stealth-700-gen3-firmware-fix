# Dropout trigger: transmitter/headset connection rebuild during playback

> **23 December 2026 correction & extension:** The incident history, rebuild correlation, `BT/320` findings, and watchdog notes below remain valid, **but the TX `0x08113A90` / `0xFE0A` role assignment in the "Firmware trace" section below is superseded.** Original Thumb emulation ([reconnect-check/FINDINGS.md](reconnect-check/FINDINGS.md)) established that TX selects role 2 (`0x08113E60`, never sends `0xFE0A`) while the **headset master (`rx_master`)** selects role 1 (`0x0816454C`, owns the `0xFE0A` race). Subsequent controller + Xtensa DSP0 analysis ([reconnect-check/EXTENDED-FINDINGS.md](reconnect-check/EXTENDED-FINDINGS.md)) also resolved `0xFE05`/`0xFE0A -> 0x0A0A -> BT_AUDIO_PLAY_EN / DL1_ON`, separated EQ (`0x0059`) and Voice Prompt (`0x0702` on DL2) from `DL1_ON`, and identified two concrete Mode B TX bugs (`0x0811AB78 -> 0x0811A770` and `0x08116B60`).

22 September 2026, BST. Firmware 6.163.1646.0. This supersedes the handoff's reading of `TX/410=2` as "model identity, not a disconnection signature".

## Findings

1. **Swarm key `BT/320` is `TxLinkQuality`** (headset ↔ PC transmitter link), not a Bluetooth value. The slave resource handler `0x0811A304` maps case `0x32` to the string `TxLinkQuality` (`0x31` = `BTLinkQuality`, `0x33` = `BLELinkQuality`). Swarm logs it every ~10 s, from two interleaved sources.
2. **`BT/320` reports mean "the headset is not receiving audio from the transmitter".** Across 453 fully-audio 30-s bins in all saved captures (~3.8 h), reports were essentially absent (0.13 per bin; single reports only at transitions). They arrive every ~10 s when USB carries zeros or no stream. The **only** fully-audio bins with ≥2 reports are incident 5, 18:11–18:17: USB carried music continuously and the headset reported an idle link for 7 minutes. This is a host-visible signature of "transmitter not sending" (mode B).
3. **`TX/410` + `Inf` 140/150/160/170 (unsolicited, `UP`) is a connection rebuild.** In the incident-5 capture, it is preceded by transmitter notifications `0x2C80` and `0x2CB1` with no host request. The format-4 capture on 22 Sep decodes the pair: `0x2CB1` connection_flag 0 / peer 255 (removed), then connection_flag 1 / peer 128 (added); `0x2C80` application state 1 then 3; then `TX/410` and `Inf` about 1.2 s later.
4. **All six reported incidents follow such a rebuild** within seconds to minutes (12:25:29, 21:02:31, 22:57:00, 15:05:01, 18:10:16, 23:32:17). Over three weeks the Swarm logs contain 51 rebuilds, so the chance association is negligible. Incident 4's rebuild followed the weakest reading seen that day (−73 dBm); incident 2 followed walking downstairs.
5. **A pure silence timer is not the trigger.** Open-stream zero runs of 92 s and 122 s passed without a rebuild, while incident 5's rebuild came 13 s into a zero run.
6. **Reproduced on demand, 22 Sep 21:11:20.** A Windows format toggle (48 kHz 24-bit → 16-bit → 24-bit) during Brave playback made the USB stream go alt 0 → 1 → 0 → 2. The transmitter rebuilt the connection 6 s later (21:11:28–29) while USB audio continued. **The headset went silent**, the transmitter kept sending (no `BT/320` reports), a volume nudge at 21:11:50 did not help, and **an EQ change at 21:12:27 restored sound** (user-confirmed). Four later toggles (21:16–21:18) produced no rebuild and no silence, so the toggle is not a deterministic trigger. Evidence: `evidence/20260922_211103_729_dropout_watch/`.

## Two failure modes after a rebuild

| Mode | Transmitter over the air | `BT/320` during playback | Fix observed |
| --- | --- | --- | --- |
| A: headset silent | sending | none | EQ change (incidents 1, 4; 22 Sep reproduction) |
| B: transmitter silent | not sending | every ~10 s | EQ fails (incident 5); a USB stream restart re-runs the transmitter start. Incident 3 resumed on a zeros→audio transition; incident 5 did not |

## Firmware trace: the rebuilt channel is marked unmuted but never unmuted

This is an offline trace of TX CM4 image `654137a6…`, mapped at `0x080B1000`. The work used headless IDA 9.4 on a scratch copy of `Stealth700-tx-rebuilt.i64` with `analysis/ida-trace.py`; outputs and queries are in `analysis/tx-unmute-trace/`. No device commands were sent. Roles and states below are analyst readings of branches, not recovered symbols.

**Radio-controller commands.** Every Airoha vendor HCI opcode in the image was listed (`0xFE00`–`0xFE0E`, `tx-fe-cmds/`). The relevant ones:
- `0xFE01`: create air CIS (`0x081A6FB0`; source tag `bt_ull_le_create_air_cis`).
- `0xFE08`: switch latency (`0x081A70A4` via `0x081118B4`).
- `0xFE09`: activate uplink (`0x081A71E0` via `0x081119A4` ← `0x08114E14`).
- `0xFE0A`: **unmute air CIS**, with the channel handle as its only parameter (`0x081A7184` ← `0x08110B94` ← `0x08111934`).
- `0xFE0B`: set air CIG parameters table (`0x081A70E4`).

There is **no mute command**. A created channel therefore presumably starts muted and needs `0xFE0A`. This is an inference: the controller's own semantics are not in this image.

**The only normal unmute.** `0x08111934` has two callers. One is the `AT+BTULL` debug handler (`0x0810FF4C`). The other is the audio-manager callback `0x08113A90`, which ULL service setup `0x081140C4` registers for the transmitter role. There is also a retry of the same operation through `0x08111A9C` when it was queued behind another command. On audio-manager event 1 (playback started), `0x08113A90` raises stream state `0x1422BC48` to 2. Then, for each channel record in state 7, it sets stream state 3 **and sends `0xFE0A`**.

**Transitions to "unmuted" (state 3) that send nothing:**
- Link-event callback `0x081152B4` (registered through `0x08110E84`), case 2: the channel reaches state 7 while the stream state is 2, so it sets state 3 with no `0xFE0A`.
- Stream-start helper `0x08113838`, tail: a channel in state 7 with stream state ≠ 3 is set to 3 with no `0xFE0A`.

**Why the callback does not run again.** On connection setup (`0x08116644` case `0xF`, transmitter role) with USB downlink active, the firmware calls `0x08118998(1)` (DL play). That function returns success without starting anything when the downlink audio-manager state `0x1422BECB` is 2 (already playing), so no "playback started" event and no unmute follow. A downlink restart (`0x08118E5C`), which would re-run the pipeline, is called only from `0x08116644` cases 9 (latency-mode change) and `0x10` (parameter change on a started channel).

**Resulting defect candidate.** Suppose the headset channel is rebuilt while the transmitter's downlink pipeline keeps running, as it does when Windows never stops the USB stream. The transmitter then records the stream as unmuted but never issues `0xFE0A` for the new channel. Audio packets still flow, so the headset sends no idle-link reports, but the channel is muted: mode A. A later Windows stream start re-runs the pipeline and its callback, which explains recovery on media restart. The 22 Sep 21:11 reproduction fits: the rebuild came 6 s after a stream start, during playback. The four toggles without a rebuild stayed audible, because their start callback found the channel already established and unmuted it.

**Open points:**
- Channel loss (`0x081152B4` case 1) stops the downlink pipeline only when per-channel flag +18 is set. If it is set, the re-establish would restart playback and unmute. Its setter was not found in the traced functions; it is cleared on a stream stop (`0x08113A90` event 2).
- How `0xFE0A` acts in the controller and headset, and why an EQ change on the headset restores sound, is outside this CM4 image.
- Mode B (incident 5, transmitter not sending) is not explained by this path.

## 25 Sep 22:50: second transmitter-silent dropout (mode B), missed by the watchdog

- 22:50:22.398 rebuild (`UP TX 410` + `Inf`) during playback. The watchdog nudged EQ at 22:50:25–27 (Signature → Vocal Boost, both confirmed). The user then changed EQ manually at 22:50:45–46 (Bass → Vocal). Neither restored sound.
- `BT/320` idle-link reports at +7.0, +9.6, +17.1, +19.6, +27.1 and +29.6 s: two interleaved sources, the same pattern as incident 5 (+7.2, +17.3, +19.7 …). The three headset-silent rebuilds (19 Sep 12:25, 20 Sep 15:05, 22 Sep 21:11) had **no** reports in the following 90 s.
- The user restored sound by **switching the Windows output device**, which closes and reopens the USB stream. This is the first observed mode-B recovery by a plain stream restart. The exact switch time was not logged. The reports stop after 22:50:51 and resume irregularly from 22:53:59. The 22:55:49 `TIME_OUT cause disconnect` is a routine single Swarm timeout (several a day, e.g. 06:55 and 16:58 the same day) and not part of the fault.
- **Why the watchdog did not restart the stream.** The sustained rule needs ≥12 s of unbroken Windows audio, with gaps no longer than 2.5 s, and two reports ≥6 s after onset. No `tx_idle_while_playing` event was logged for any of the six reports. This shows the meter never had a ≥6 s audio run when a report arrived. Audio probably had pauses, possibly from the user troubleshooting.
- **Fix (watchdog, 23:08).** For 90 s after a rebuild during playback, an idle report counts if Windows audio was audible within the previous 3 s. Reports within 3 s of the rebuild, or within 6 s of the watchdog's own restart, are ignored. Two counted reports trigger the stream restart. `test-watchdog-replay.ps1` replays this night's report offsets with a gappy meter and checks the four quiet cases. The old rule misses the stream restart, and the new rule restarts at +9.6 s. The healthy cases stay quiet: headset-silent, paused right after the rebuild, a single transition report, and an idle rebuild.

## Automatic recovery (`Start-Audio-Watchdog.ps1`)

- Passive inputs: the Windows peak meter of the Stealth endpoint, and Swarm's log (tailed; rotation handled).
- Rebuild (`UP TX 410`) with audio in the last 10 s: after 3 s, `stealth_eq_nudge.py` switches the preset away and back. These are the same `0x1210` writes as Swarm and the earlier helper, through the same verified write-only HID path, each confirmed by the headset's `UP AQG` line in Swarm's log. No admin or USB capture needed. It refuses custom EQ or enabled Superhuman Hearing. Live test at 21:21:04: both steps confirmed, 1.2 s total.
- Mode B signature (≥2 `BT/320` reports ≥6 s after playback onset, with ≥12 s of sustained audio): Windows device-format toggle. It is limited to two attempts per episode, and the original format is restored and verified (a pending-restore file covers interruptions). Because the toggle can itself cause a rebuild, the first rule then nudges EQ.
- Simulated detect-only run: both rules fired as designed. Events go to `evidence/watchdog/`.

## Not established

- **Why the transmitter rebuilds the connection mid-playback** (RF, interference, or internal reconfiguration), and why the headset does not resume. That is a firmware defect for Turtle Beach. The vendor draft should add findings 2–6.
- Whether an idle rebuild can leave the *next* playback silent. One hint: 20 Sep 17:06, a stream start after an idle rebuild was followed by an EQ toggle 5 s later. This rule is available as `-ArmOnIdleReconnect` and is off by default.
- The watchdog cannot see a mode-A silence that has no rebuild. `Fix headset audio.cmd` runs the same nudge by hand.
- **Rebuilds that Swarm does not log** (`0x2CB1` remove/add pairs without `UP TX 410`, e.g. 19 Sep 23:17 and 20 Sep 19:06) are invisible without a USB capture. The transmitter delivers RACE traffic only in response to Swarm's `GET_REPORT` polling (~472k polls/min; each poll dequeues one message). A plain HID interrupt read received nothing in 20 s on 22 Sep, and polling would steal Swarm's messages. The user estimates about half of their ~15 EQ changes a day are dropout fixes, which is more than the ~2.4 logged rebuilds a day, so some dropouts will still need the manual fix.
- App-driven format changes are not the natural trigger. Every saved capture used playback alternate setting 2 (92 starts); the only alternate-1 start was the 22 Sep test.
