# Stealth 700PC Gen 3 | Does changing EQ retry the radio unmute?

23 December 2026 | Swarm II 6.163.1646.0 | Headset RX master

**No direct retry appeared in the tested paths.** Fourteen EQ, prompt and state variants produced no FE0A submission and no call to the monitored playback-start callback. Repeating the successful playback-start event in the same initial state produced FE0A immediately and again after the first simulated completion. These are simulated command submissions. No sound or physical mute state was measured.

This weakens the idea that an EQ change fixes a missed FE0A by directly retrying it. The [event-order result](../reconnect-check/FINDINGS.md) still holds. We have no evidence yet that the missing request is necessary or sufficient for silence. The tests also leave open a DSP fault and indirect recovery via other processors.

## Method

[replay_eq.py](replay_eq.py) uses the existing offline Unicorn harness and asserts the firmware and configuration hashes. Each case begins with a successful simulated connection, loss, stop and a new channel for the retained peer. Backend start and playback completion precede channel readiness. The initial successful cycle makes two FE0A submissions. The reconnect makes zero. The modeled lower, channel, stream and active values after reconnect are 5, 7, 3 and 1. These four values are unchanged at the end of every case.

The EQ input is the reconstructed group 35, message 14 from the [previously traced slave path](../EQ-RECOVERY-RESULTS.md). It enters the master at 0x081B17E8. The replay runs the master parameter consumer at 0x081BEE60, the voice dispatcher at 0x081B61E0, audio task cases from 0x0819626C and the registered prompt completion callback with an injected completion. It records DSP calls at 0x08140A90 and radio controller submissions at 0x081D67F8. Playback probes include 0x081698F4, 0x0816454C and 0x081982B8.

## Observations

| Cases | Result |
| --- | --- |
| Four built-in presets | Each sent DSP message 0x59 with gain parameter 0x20700, a 256-byte EQ block 0x70102, then another gain parameter. Prompt IDs were 4 through 7. |
| Vocal Boost to Bass Boost and back | Both cycles completed. The model waits for each prompt to finish before the next change. |
| Voice task first | Starting prompt playback before processing the pending parameter queue gave the same parameter sequence. |
| Filters only | Suppressing prompt handling in RAM left one 0x70102 update. |
| Prompt only | Invoking 0x081BCF24 directly gave two gain updates and prompt activity without 0x70102. |
| Missing asset | The gain and EQ updates occurred without starting the audio task for the prompt. |
| Runtime gate closed | Parameter work was queued. No 0x59 parameter message reached the DSP boundary. |
| Music mute flag set | Prompt completion requested -96 dB. With the flag clear and simulated volume 50 the normal requests were -30.4 and -10.4 dB, a 20 dB temporary reduction. The music flag is distinct from radio mute. |
| Pending flag, alternate configuration, both together | Only the combination triggered DSP 0xA08. Details below. |
| Repeat playback completion | Positive control reached the unmute helper twice and submitted two FE0A commands with a modeled completion between them. |

### Audio work after prompt playback

Prompt start and stop produced DSP 0x700, 0x702, 0x703 and 0x701, plus output controls. The stop path at 0x081A0DC0 queued audio work 24 and 27. The original backend request specified type 14. With that modeled owner, task 24 checks the configuration byte at 0x14201F50 for value 6 before calling 0x08194804. The image's initialized value in this replay was 2. The helper also requires bit 0x02 at 0x14232784.

For sensitivity testing only, 0x08193F28 set that bit and sent DSP 0xA07. With the configuration byte also forced to 6, finishing the prompt cleared the bit and sent DSP 0xA08. Neither condition alone produced 0xA08. We have no measurement of those flags during a dropout, or of what 0xA08 does to audible output. No evidence supports changing either value on a device.

## What would decide the cause

1. Compare a working and a silent reconnect with continuous known audio. Align headset radio-ready and playback completion times, FE05 and FE0A requests and completions for the new handle, actual mute state, received audio frames and DSP input and output levels.
2. During an EQ recovery, determine which changes first among radio delivery, gain, filter application, playback callbacks and audible output. If input frames continue and DSP output alone returns while radio state stays unchanged, investigate the DSP path. If good reconnects routinely omit FE0A, its absence alone is a poor predictor.
3. For a causal test, have vendor engineering isolate the missing unmute in a silent trial, compare with a matched no-intervention trial, and check whether reconciling the two event orders prevents repeat failures. Keep cases with repeated TxLinkQuality reports during active USB music separate. Those reports are an indirect observation of link activity.

The [September incidents](../LINK-REBUILD-FINDINGS.md) include EQ recoveries and failures. An audible prompt during [incident five](../DROPOUT-2026-09-20-FIFTH.md) did not restore PC playback. Existing PC captures cannot show the internal headset events above.

## Limits and reproduction

Run `python -B replay_eq.py` in this directory with the project's existing local libraries. A second run reproduced all 15 [saved traces](results.json) exactly. Events start after the initial reconnect. Gain values in the summary are requested values rounded to two decimal places.

This is an instruction replay with synthetic RAM, one channel, a modeled audio owner, preset storage, music-volume queries, queues and task scheduling. The prompt uses a synthetic asset, decoder and completion. Peripheral services, interprocessor notices, DSP and controller calls terminate at modeled boundaries. No live slave, transmitter, radio, DSP or speaker ran in this experiment. Asynchronous feedback and overlapping prompts remain untested. No device commands, firmware changes or external communications were made.
