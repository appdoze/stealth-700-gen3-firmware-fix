# Reddit Post Draft (r/TurtleBeach)

**Suggested Title:**
`[Technical Deep-Dive + Fix] I reverse-engineered the Stealth 700 Gen 3 intermittent silent PC audio bug and patched both the USB transmitter & headset firmware`

---

Hey everyone — if you own the **Turtle Beach Stealth 700PC Gen 3** and keep getting the infamous bug where **PC audio randomly goes completely silent while Windows still shows audio playing** (and Swarm II still shows the headset connected), I spent months capturing USB traffic and reverse-engineering the actual Airoha firmware (`6.163.1646.0`) to find out why it happens — and built working firmware patches + a zero-flash watchdog workaround.

### Why reinstalls, Windows settings, Waves APO, SoundKeeper, and RMA replacements never fix it

USB packet captures (`USBPcap` + Windows USB ETW) during confirmed silent episodes proved Windows was still sending valid, nonzero USB audio packets with zero USB errors the entire time. The fault happens **inside the firmware on the Airoha chips** whenever the 2.4 GHz wireless ULL link rebuilds mid-playback (RF interference, walking near range limits, format toggles, etc.).

There are actually **two separate race conditions** in firmware `6.163.1646.0`:

1. **Mode B — USB Transmitter (`AB1565`) stops sending over the air:**
   - When the wireless link drops briefly and reconnects before the transmitter's async audio stop finishes, the stop callback (`0x0811AB78`) deinits the audio stream (`handle = -1`, removes USB forwarding callback `0x0810A5F0`), then calls start (`0x0811A770`) *without* re-initializing the handle.
   - `0x0811A770` sets `flags |= 0x4 (STARTING)`, sees `handle == -1`, and returns without clearing bit `4` — permanently wedging TX audio until you switch Windows output devices / unplug the dongle.
   - This is why EQ switching fails on these episodes even though you still hear the headset's voice prompt!
2. **Mode A — Headset Main Chip (`AB1568` `rx_master`) skips unmuting the radio channel:**
   - On reconnect, if downlink playback finishes starting before the radio channel reaches state `7`, the channel-ready handler (`0x08165F3C`) writes `channel=7, stream=3, active=1` **without** calling `unmute_air_cis` (`0x081623F8` → HCI `0xFE0A` → DSP0 `0x0A0A` → hardware `BT_AUDIO_PLAY_EN`).
   - Meanwhile, voice prompts run on a separate DSP path (`DL2` software trigger vs game audio on `DL1` BT-sync), which is why you still hear *"Bass Boost"* prompts while game audio is dead silent.

### What's in the GitHub repo

**Repo link:** https://github.com/appdoze/stealth-700-gen3-firmware-fix

- **Full technical write-up & disassembly** of both bugs and the 50-byte TX / 48-byte RX-master Thumb-2 binary patches.
- **Open-source patcher, FOTA repacker, safe flasher, and live silicon verifier:**
  - **No proprietary Turtle Beach binaries are distributed** — the scripts read your own locally installed Swarm II `6.163.1646.0` packages and verify exact SHA-256 digests before touching anything.
  - **Mandatory read-only flash & calibration backup** (`Backup-Device-Flash.ps1`) before flashing is allowed.
  - **Clean 100% stock rollback** (`tx-stock` / `rx-stock`) verified both in real-bootloader Unicorn emulation and live on retail hardware.
  - **Live read-only verification** (`verify_live_patch.py`) confirming both TX and RX-master are running the patched code on silicon without opening the headset.
- **Zero-flash host watchdog option (`Start-Audio-Watchdog.ps1`):** If you don't want to flash custom firmware, you can run the passive Windows watchdog that automatically detects mid-playback rebuilds / idle-link reports and nudges EQ or restarts the USB stream automatically.
- **Engineering bug report (`SUPPORT-DRAFT.md`):** Ready to send to Turtle Beach Support so they can fix this officially in a future Swarm II firmware release.

### Big caveats / warnings
- **Exact model & version only:** Stealth 700PC Gen 3 (`10F5:2262` + `10F5:2264`) on firmware `6.163.1646.0`. All scripts enforce strict SHA-256 checks and refuse to run on anything else.
- **Flashing firmware always carries risk** — follow the README step-by-step, back up first, close Swarm II during flashing, and rehearse with `tx-stock` / `rx-stock` first if you want extra peace of mind.
- Walking out of 2.4 GHz range will still cause normal RF stutter/disconnect, of course — the patches fix the permanent silence wedge so audio recovers cleanly when the link comes back.

Hopefully Turtle Beach sees the exact function addresses and ships an official fix soon, and in the meantime this helps anyone else who's been pulling their hair out over this headset!
