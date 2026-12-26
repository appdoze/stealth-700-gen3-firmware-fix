# Stealth 700PC Gen 3 reconnect investigation

23 December 2026 · Swarm II package 6.163.1646.0 · Offline tests

**A playback event arriving before channel readiness can skip an unmute request on the headset's main processor.** The earlier dongle-only explanation used the opposite role's callback. This finding changes which processor to instrument. It does not establish that an omitted command caused a particular silence.

## What changed

The two images contain similar routines for two roles. Checking callers in the original Thumb instructions matters because the decompiled wrapper hides a register argument.

| Image | Initialization instructions | Registered callback | Result |
| --- | --- | --- | --- |
| USB transmitter | 0x08131E40–48 loads role 2, then 0x0810FE6C → 0x081140C4 → 0x08119FC8 | 0x08113E60 in 0x1422BFD0 | The earlier suspect 0x08113A90 is the other branch. Neither tested TX playback order requests FE0A. |
| Headset main | 0x081AC66A–72 loads role 1, then 0x08164B80 → 0x08168FAC | 0x0816454C in 0x1422F384 | Successful downlink startup can issue FE0A through 0x081623F8 → 0x08161658 → 0x081D5510. |

The emulator executes those role selections and checks both stored callback pointers. On RX, the successful registration path branches through 0x0816900C and returns to 0x08169002 to store the pointer. The decompiler splits that branch across functions. The original instructions resolve it.

## Reconnect experiment

Each RX run starts with an orderly simulated stream, completes the pending commands, processes a radio loss and audio stop, then supplies a new channel record for the retained peer. Only event order changes across the main comparisons. Backend means the audio service accepts a start request. Playback means the successful audio-start completion. Ready means the channel-ready indication.

| Order after channel creation | Final channel / stream / active | FE0A at controller submission |
| --- | --- | --- |
| Ready → backend → playback | 7 / 3 / 1 | One immediate, one queued and later submitted |
| Backend → ready → playback | 7 / 3 / 1 | One immediate, one queued and later submitted |
| Backend → playback → ready | 7 / 3 / 1 | None |

Counts describe attempts in the single-channel model, including a simulated completion to drain the queue. Two attempts do not prove the hardware requires two. The stream byte alone cannot tell these paths apart.

- **Playback first.** At channel state 6 the headset calls 0x08163468. The lower record is already in state 4 with FE05 pending, so 0x081616E0 returns without issuing another request. The playback callback marks the stream active. Later 0x08165F3C–50 writes channel 7 and stream 3 without invoking the unmute worker.
- **Radio first.** The playback callback finds state 7 at 0x08164690 and calls the unmute worker at 0x081646A0. The controller boundary receives FE0A for the modeled radio handle.
- **Loss.** The earlier unknown flag is set by the successful downlink callback via 0x08163EB4, at channel record +36 +16 +2. The loss callback checks the same flag and requests an audio stop at 0x08165DBE. The reproduced difference survives a completed stop. It does not require continuous playback inside the headset.
- **Controls.** Eight additional tests covered two synthetic submodes, retained versus changed radio handles and both playback orders. All four playback-first tests skipped FE0A. All four ready-first tests submitted it. A repeated ready indication did not trigger unmute. A repeated playback completion did. These are injected events, not a live recovery method. The dongle also delivered application event 17 in only one of its two simplified order tests. Its downstream effect remains unknown.

## Could the dongle accept the debug command over USB?

**There is a plausible local USB path.** The report handler 0x080C7EC0 recognizes report 6, records routing information and passes data toward the multiplexer. The emulator starts at its downstream receive worker 0x080D7994 with a synthetic local message and simulated queue. It runs the routing filter, the command dispatcher 0x080DD30C, the dynamically registered bridge 0x08129E68, AT parser 0x080FF9AC and handler 0x0810FF4C. The valid synthetic mapping reached the dongle's controller submission routine. Omitting either registration prevented it.

A mismatched peer handle produced **the same AT response flag** as a valid mapping but no controller submission. An acknowledgement alone cannot establish success. USB enumeration, live transport, firmware state and the actual controller response were not tested. A local dongle request would target the dongle controller. It does not establish the headset received the missing request. A spare dongle does not provide a recovery path for the headset.

## What would settle it

Have Turtle Beach capture a working and a silent rebuild during uninterrupted playback, with synchronized headset radio-ready, DSP start, FE05 and FE0A submission and completion, stream identity, mute state and audio output. Compare order and handle on both trials. A silent trial with a successful unmute for the correct new handle would weaken this explanation. An audible trial with no FE0A would challenge the assumption that the command is required. Also check whether a headset EQ change restarts the audio callback.

Repeated BT/320 reports with ongoing USB music remain a separate symptom. The reports are a proxy for link activity. Neither they nor the Windows meter measure actual headset audio. Existing Windows captures cannot establish headset-side command timing.

## Reproduction and limits

Run `python -B offline_check.py` here with the existing project libraries. The script checks both SHA-256 digests and maps code read-only. [Saved event traces](results.json) include the baseline, stop, reconnect, routing controls and eight extra comparisons. The subfolders contain IDA disassembly and pseudocode exports from scratch copies. [Support draft](SUPPORT-DRAFT.md) is separate from the earlier draft.

Original CM4 instructions execute under Unicorn with synthetic RAM, connection records, successful event inputs, mocked allocation, locks, logging, queue delivery, format queries, application callbacks and audio/controller services. The model includes no real radio, DSP scheduling, controller firmware or acoustic output. No device requests, flash changes or outbound communications were made. The earlier [rebuild notes](../LINK-REBUILD-FINDINGS.md) remain useful for incident history. Their TX role assignment and the corresponding claim in the old vendor draft should be superseded by the comparison above.

