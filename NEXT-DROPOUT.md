# Capturing a Stealth 700PC Gen 3 dropout

**23 December 2026.** If PC audio goes silent and you want to capture the fault, leave a familiar track playing. Keep Swarm II running. Before changing EQ, switching outputs or cycling power, run **Inspect headset master.cmd** as administrator once.

1. Keep listening during the check. Record the time silence started, when sound returned and any automatic recovery or manual change. A watchdog action during the check can change what the inspector sees.
2. Save the two printed evidence paths. The launcher takes two transmitter samples followed by two headset samples. Each directory contains a `result.json` with individual readings and, on completion, a `summary`. Check `success` before interpreting the summary. If the run stops, keep the partial results.
3. If practical, capture one more run after audio returns for comparison. Keep the same track and note the recovery action. The two processors are sampled seconds apart. A change between them may look like a mismatch.

## Reading the summaries

| Summary | Interpretation |
| --- | --- |
| `dl1_running` | The game audio DMA pointer moved within the buffer with compatible enable status. It can still be moving silent samples. |
| `dl1_sync_wait_suspected` | The same active link stayed armed without a trigger indication and the pointer did not change across the run. Investigate timing of radio readiness and playback startup. The inspector cannot tell whether a command was skipped. |
| `dl1_stationary_suspected` | Enable or trigger status was present but the pointer stayed at one position. A circular buffer can return to the same address between reads. |
| `tx_restart_stall_suspected` | Repeated samples match the modeled restart failure. Check whether USB music continued and whether the state clears after recovery. |
| `tx_callback_present` | The transmitter appeared active with a registered callback. Actual delivery remains unmeasured. |
| `tx_stopping`, `tx_transition`, `tx_idle` | The transmitter was stopping, changing state or idle. A missing callback can be normal at these times. |
| `mixed_observations`, `dl1_inconsistent`, incomplete, invalid or unconfirmed results | The run cannot establish a persistent fault. Check timestamps and the individual readings. |

A single observation cannot establish a stall. The inspector reads fixed fields and checks device and firmware identity. It reuses an existing healthy watch or starts a temporary one capped at 60 seconds. A diagnostic read can affect timing. The tool does not change settings or flash firmware.

## Recovery

Once evidence is saved, **Fix headset audio.cmd** can try an EQ change and restore the original preset. If sound stays off, **Restart headset stream.cmd** can try reopening the USB stream. Switching the Windows output away and back has also helped. Record which action actually restored audible playback.

The automatic watchdog logs its actions in `evidence/watchdog/`. The older **Inspect headset state.cmd** reads the transmitter alone. The combined launcher above is the usual choice. Let the tool verify the current device address after a reconnect.

## Evidence and limitations

Use the 18:33 UTC capture from 23 December as the healthy reference. The earlier 18:25 and 18:30 runs used preliminary decoders and their fault labels are unreliable. See [firmware analysis](analysis/reconnect-check/EXTENDED-FINDINGS.md), [EQ replay](analysis/eq-reconnect/FINDINGS.md), [support draft](analysis/reconnect-check/SUPPORT-DRAFT.md), [watchdog history](analysis/LINK-REBUILD-FINDINGS.md) and [archived monitoring instructions](analysis/NEXT-DROPOUT-BEFORE-LIVE-2026-09-21.md). The packaged firmware does not include a full device backup or a tested restore procedure.
