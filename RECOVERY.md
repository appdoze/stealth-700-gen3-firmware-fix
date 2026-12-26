# On-demand audio recovery

**Next investigation step:** a targeted playback/silence/reopen comparison is prepared in `Test-Headset-Resume.ps1`. Its default is a non-playing preview. See [connection and stream results](analysis/CONNECTION-STREAM-RESULTS.md) for the newly identified conditional transmitter error-handling candidate; it is not a confirmed defect or a firmware patch.

**Latest result, 20 September at 18:11 BST: the helper did not recover an actual persistent dropout.** The commands succeeded and the checked original settings were restored, but the user remained unable to hear PC audio. A normal Swarm II change to Signature Sound, left selected, also failed during this episode; its headset confirmation prompt was audible. Do not treat the helper as a reliable fix or repeatedly run it when it fails. See [the fifth incident report](analysis/DROPOUT-2026-09-20-FIFTH.md).

The earlier normal-operation test passed at 15:32 BST: Bass Boost changed briefly to Signature Sound and back, the checked settings matched the originals, and the user confirmed audio still worked. That test established correct settings control, not audible fault recovery.

The user later clarified that sound was heard only when resuming music/video, not immediately on selecting Vocal Boost. The capture places the EQ request at 18:30:46, before a Windows Audio restart at 18:30:54 that restored a missing USB playback stream. Both preceded the later audible confirmation, so their individual contributions remain unseparated. This does not convert the failed helper attempt into a success or establish which later action fixed the episode. Vocal Boost remains selected.

## When sound stays silent

1. Keep Swarm II open and leave one PC track playing. Tell the investigator the time before changing anything, if practical; this preserves a chance to examine the failed state.
2. Right-click **[Recover headset audio.cmd](Recover%20headset%20audio.cmd)** in this folder and choose **Run as administrator**. Leave it running until it reports the result.
3. Check whether sound returned and whether your original EQ preset is selected. Report both results, even if the program says the checked settings were restored.

The helper reads the headset settings, switches to another built-in EQ preset, then restores the original. This can change the sound briefly or trigger a headset prompt. It attempts restoration even if the first command's reply is lost. It does not flash firmware. The evidence folder printed in the window contains the original settings, requests, replies and result.

If it stops with an error, check the EQ preset in Swarm II. A disconnected device or lost control channel can prevent restoration. Use the normal Swarm control to restore the original preset recorded in `before.json`/`plan.json`; avoid repeatedly launching the helper when it is failing.

## Requirements and limits

- Keep **Swarm II running**. It receives the HID replies that the passive monitor observes.
- Currently supported: this PC transmitter (`10F5:2262`) on firmware `6.163.1646.0`, built-in game EQ with its standard gains, and Superhuman Hearing disabled. Custom EQ, altered gains and unsupported settings cause the helper to stop before changing EQ.
- The helper uses an existing valid monitor. Otherwise it starts a short, bounded monitor and stops that monitor afterward. This requires administrator rights. It saves USB statistics and control/ETW metadata; no raw audio file is saved.
- Its current capture mapping is **USBPcap1, driver address 6**, revalidated after the 20 September USB replug. The wrapper reads the latest verified mapping from `capture-target.json`. A reconnect, sleep or reboot may change it again. If validation fails, recheck the mapping instead of guessing addresses.
- The helper verifies the returned game EQ and relevant Superhuman Hearing settings. It is not a backup of every internal setting: the normal firmware preset command also updates shared game/Bluetooth preset storage.
- This is a manual recovery aid. It does not detect what you hear, prevent future failures or run periodic EQ changes.

For a read-only preview from PowerShell in this folder:

```powershell
.\Recover-Headset-Audio.ps1
```

To apply one recovery attempt:

```powershell
.\Recover-Headset-Audio.ps1 -Apply
```

See [the investigation results](analysis/EQ-RECOVERY-RESULTS.md) and [the next-dropout procedure](NEXT-DROPOUT.md) for evidence and remaining questions.
