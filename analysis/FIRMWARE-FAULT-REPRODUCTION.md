# Offline firmware fault reproduction

21 September 2026. Cached firmware version **6.163.1646.0**. This continues the investigation without waiting for another audible dropout. **Selected original firmware instructions reproduce two error-handling weaknesses under deliberately constructed conditions. Neither is yet established as the cause of this headset's incidents.** No firmware was modified or flashed; this work did not change the headset's settings or play audio.

## Most relevant finding: transmitter stream can remain pending

The transmitter can enter a state in which a start or stop operation never completes, later application start requests return success without restarting it, and a USB packet can be acknowledged without forwarding its audio. The stronger new reproduction starts from internally consistent states and injects failure to allocate the operation message; it does not require beginning with mismatched upper/lower states.

The original image's SHA-256 is `654137a655e2fbbdc438b882453d3fc3faa7ecf9e0ece26362998458ceda0781`, loaded at `0x080B1000`. All addresses below are specific to that image. State names are analyst labels, not recovered source symbols.

### Start and stop operation loss

1. Upper start `0x08109E18` writes state 2 (starting), then calls lower start `0x080FD79C`. Upper stop `0x08109EA4` similarly writes state 4 (stopping), then calls `0x080FD870`.
2. The lower functions request queued operation 28 or 29 through `0x080FCE84`. Stop also advances the lower state to 5.
3. In task context the queue helper first allocates **152 bytes** through `0x081B1138 -> 0x142012FC`. If allocation returns null, it logs and returns without queueing the operation. The lower callers nevertheless return zero, interpreted by their caller as success. No completion for that unqueued request is created by this path.
4. The upper state remains pending. A repeated upper operation and direct deinitialization reject that state. The application-level start path can instead return zero because its active/pending flags remain set; that return does not mean a new start was attempted.

The harness also executes the **real allocator's insufficient-space branch**, with a synthetic initialized heap whose available count is 128 bytes. The request plus allocator overhead needs 168 bytes. Only the allocator's critical-section boundaries are stubbed for this case; null is returned by the original allocator instructions. This is a deliberately constructed memory-pressure condition, **not a measurement of free memory in the actual transmitter**. No device memory leak or real allocation failure has been demonstrated.

Immediate lower rejection is a separate reproduced weakness: if the upper/lower state is already inconsistent, the wrappers set their pending state and return the lower error without rolling back. The earlier static finding therefore survives execution of the original instructions, but real-world reachability of the inconsistent state remains unproved.

### Connection cleanup and failed subsequent start

The original application initializer `0x0811A3B4` maps stream 1, structure `0x1422BF20`, to scenario 12/subcase 4: the relevant USB playback path. The test executes actual disconnect handler `0x08114440` with a synthetic no-remaining-peer environment and one active USB stream. It executes the real application completion callback `0x0811AE34`, teardown and state helpers where applicable.

| Comparison | Result |
| --- | --- |
| Normal stop, explicitly delivered lower completion | Upper/lower states become 0/0; application handle becomes -1; teardown finishes |
| Stop message allocation fails | Upper/lower remain 4/5; application flags remain `0x22`; handle remains 0 |
| Subsequent application start in that failed case | Returns 0 but states and flags remain stuck; no new start is submitted |

The same failure occurs both with an allocator-boundary null injection and with execution of the real insufficient-space allocator branch. Related application retry, teardown and reconfiguration calls were examined and exercised. They do not automatically clear the tested pending states. This does **not** prove that every other asynchronous notification, reset or recovery path is ineffective.

One suspected normal ordering issue was checked and rejected: the stop completion calls upward before resetting the lower state to ready, but lower deinitialization allows state 5. The healthy comparison completes correctly. The missing queue-handle variant is also a weaker hypothesis: the identified handle writer creates it at startup; no inspected writer clears it during healthy operation. Neither observation should be promoted to an actual disconnect bug.

### Why successful USB delivery does not establish audible delivery

Start completion hook `0x0810B4FC(4)` installs forwarding callback `0x0810A5F0` at `0x1422647C`. Cleanup `0x0810B66C(4)` removes it. USB receive handler `0x080D0208` acknowledges the endpoint even when this callback is absent, then discards the buffered length.

Both comparisons fed the same synthetic **288-byte nonzero packet** through the original receive handler, with a valid 48 kHz, two-channel, three-byte format configuration:

- Successful start and completion: callback installed; packet read and acknowledged; forwarding callback reached with 288 buffered bytes.
- Start allocation failure: upper state remains starting; callback absent; packet read and acknowledged; no forwarding call, buffered length cleared.

USB hardware read/acknowledgment and the final forwarding consumer are explicit model boundaries. This establishes the conditional gating behavior in the original code, not actual radio transmission or audible output.

This fits the **type** of evidence from the fourth and initial fifth incidents: nonzero USB playback with successful completions while the user heard silence. It does not identify which downstream component actually failed. In particular, a transmitter reset should clear its volatile state; the continued silence after unplug/replug in the fifth incident and the later absence of host playback require separate explanation. Do not force this candidate to explain the entire incident.

## Independent headset finding: prompt volume restoration can be lost

The RX-master image is SHA-256 `f65d39769a6fa3335a87523826b6ae29cda111f8525bc2d4d13232d8ae421e96`, loaded at `0x08133000`. This is a **different processor and heap** from the transmitter; the two findings must not be combined into a claimed shared allocation failure.

The original master prompt submission `0x081B643C` allocates a request, calls `0x081BDAAC(1)` to lower music volume, then submits the prompt through `0x081B5C3C`. This helper uses a nonblocking queue call and does not propagate its failure to the prompt caller. Prompt task `0x081B5BDC` creates a queue of 20 eight-byte entries.

The queue routine `0x08148748` was also inspected and executed: with a synthetic full queue and zero wait it returns zero without copying the item. Scheduling, critical sections and the actual item-copy boundary are modeled explicitly.

Two conditional weaknesses reproduced on all three inspected volume-source branches:

| Case | Original-code behavior |
| --- | --- |
| Prompt queue full after attenuation was accepted | Prompt caller returns 0; no prompt item copied; attenuation flag remains set |
| Restore-volume queue full at prompt completion | Restore command rejected, but `0x081BDAAC(0)` clears flag `0x14238340` anyway |
| Queue later available; call restore again | Restore routine sees the cleared flag and sends no command |

The latter is a concrete lost-retry condition. Other prompts or volume updates may still repair the gain. Full prompt scheduling and DSP execution are outside the model, and queue pressure has not been observed on the real headset. For the first case, an already queued prompt's later completion could also restore volume; indefinite attenuation is not proved.

**This is a weaker explanation for complete silence:** executing the actual volume table and conversion at every integer setting from 0 through 100 showed a **20 dB reduction**, not a mute. At volume 50, for example, the submitted gain changes from about -10.4 to -30.4 dB. Routine `0x081C0E2C` is integer-to-float conversion, not a clamp. The separate source-mute branch requests -96 dB only when the modeled source mute value is already 1; no spontaneous mute was demonstrated.

An EQ preset change invokes both DSP coefficient updates and this prompt path, as documented previously. This makes EQ-based recovery inconclusive about which action helped. The observation that a headset prompt was audible during one fault is compatible with separate playback/prompt paths, but does not prove a stuck prompt attenuation state.

## How the results were checked

IDA Pro 9.4 supplied disassembly and decompilation. A project-local **Unicorn 2.1.4** Cortex-M4 emulator executes selected, unchanged Thumb bytes. It verifies input hashes, maps only the required memory, rejects unexpected function execution, and bounds instruction count and execution time. Peripherals, logging, environment predicates and selected OS/DSP operations are explicit, recorded stubs. This is not a complete emulation of the product, its RTOS scheduling, radio or DSP.

- TX run: **60 start/stop state combinations, 52 callback cases and 16 focused scenarios** completed; embedded assertions passed.
- Master run: **101 volume settings and 13 focused scenarios** completed; embedded assertions passed.
- Healthy comparisons establish normal start/stop/teardown, forwarding callback installation, and prompt attenuation/restoration in the modeled environment.
- A separate minimal instruction regression caught an instrumentation problem in this Unicorn build: attaching a memory-write hook produced incorrect continuation around a Thumb IT/CBZ sequence. Both firmware harnesses now use code hooks only, and the affected TX cases were rerun. The minimal regression and its results are retained. That emulator issue is not a firmware finding.

Reproduce locally from the project directory:

```powershell
python analysis\check-unicorn-thumb.py
python analysis\emulate-tx-audio-state.py
python analysis\emulate-master-prompt-state.py
```

The first command intentionally records both a passing selected instrumentation mode and two failing memory-hook comparisons; it asserts the selected mode. The firmware harnesses never use the failing mode.

Evidence: [TX results](tx-emulation-results.json), [master results](master-prompt-emulation-results.json), [instrumentation check](unicorn-instrumentation-check.json), [TX harness](emulate-tx-audio-state.py), [master harness](emulate-master-prompt-state.py). Disassembly exports are in `tx-state-invariants/`, `tx-app-completion/`, `tx-reconnect-callers/`, `tx-tick-and-reset/`, `tx-stream-descriptors/`, `master-prompt-lifecycle/` and `master-prompt-gain/`.

Tool source and reproducibility: [official Unicorn project](https://github.com/unicorn-engine/unicorn), [official tutorial](https://www.unicorn-engine.org/docs/tutorial.html), [PyPI package](https://pypi.org/project/unicorn/). The wheel URL, version and SHA-256 are saved in `unicorn-install.json`. Original device firmware packages and sections remain unchanged.

## Practical consequence and next investigation boundary

The work now has exact functions, RAM fields and repeatable conditional failures, rather than only timeout strings or a generic sleep theory. The user-configured inactivity branch was already disabled, and the controlled 15-second silence/reopen test passed. Removing sleep instructions is not justified by these findings.

The next discriminating data are **internal operation admission/completion and playback forwarding state**, not another unmarked host USB capture. A vendor diagnostic build or a supported, verified internal debug channel could log the points in [firmware-debug-points.json](firmware-debug-points.json), or deliberately exercise these allocation/queue failures in a controlled test. No such live read/debug channel has yet been established. Physical debug access is an option only if software/vendor access cannot provide it; this work did not require opening the headset.

Source-level repair requirements for vendor review are: propagate failed message admission; keep upper/lower/application state consistent after an unqueued operation; account for pre-start/pre-stop side effects and outstanding completions; retain/retry volume restoration when queue admission fails. An unconditional state-byte patch is insufficient and could race a real completion. The binary package's SHA-256 integrity mode does not prove acceptance of modified code or provide a tested recovery route.

A [vendor report draft](VENDOR-REPORT-DRAFT.md) is prepared locally, **not sent**. A permanent fix, real-device root cause and flashable firmware are still unestablished. Monitoring remains off after its scheduled 00:03 stop; no new waiting period is required for these offline results.
