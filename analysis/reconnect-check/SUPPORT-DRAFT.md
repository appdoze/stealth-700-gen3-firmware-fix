# Stealth 700PC Gen 3 loses PC audio after a wireless reconnect

I’m seeing intermittent silence after the headset reconnects to its PC transmitter. Windows continues playing audio. Switching the Windows default output away and back restores sound. Changing the headset EQ also recovers some occurrences.

The local Swarm II firmware package is 6.163.1646.0. The PC transmitter is 10F5:2262 and the headset package is 10F5:2264.

## How to reproduce

1. Play continuous music over the PC transmitter.
2. Rebuild the wireless connection while keeping the USB playback stream open. On 22 September, a Windows format change from 48 kHz 24-bit to 16-bit and back was followed by a reconnect and silence. Four subsequent changes did not reproduce it.
3. Keep playback running and check the headset output. Compare a silent reconnect with a working one before changing EQ or restarting the stream.

In September the USB capture showed nonzero audio continuing during silence. On 23 December around 16:42 GMT, the transmitter flashed and the headset beeped. Windows still showed active playback. Switching output away and back at 16:43 restored sound. No USB recording was made during the December incident.

## Engineering leads from offline analysis

The following paths are reproducible in offline tests or visible in the packaged code. I have captured healthy internal state on the retail unit. I have yet to capture these internal readings during a silent reconnect.

1. **Headset downlink.** The transmitter selected role 2 and the headset selected role 1. In replay, the headset callback at `0x0816454C` requested `0xFE0A` when the channel was ready first. If playback completed first, the later handler at `0x08165F3C` reached the same channel, stream and active values (7, 3, 1) without that request. The DSP handler at `0x0803912F` returns if play information arrives before the source opens. Could that leave DL1 waiting for a trigger?
2. **Transmitter restart.** In a simulated reconnect before asynchronous stop completion, `0x0811AB78` released the handle and called `0x0811A770`. The modeled stream remained inactive with a pending request, flags `0x4`, handle -1 and no forwarding callback. Please also verify whether the Stream 0 sample-rate query at `0x08116B60` selects the intended USB port when only Port 1 is active.
3. **EQ recovery.** The tested EQ path updated gain and PEQ without a direct unmute retry. Voice prompts use DL2. A prompt could remain audible while PC audio was silent. Please compare input levels and gain and filter state in the game audio path around an EQ recovery.

## Requested comparison

Please compare working and silent reconnects under continuous playback. On the headset, align channel readiness, DSP source opening, play-information delivery, `0xFE05` and `0xFE0A` submission and completion, the trigger and DL1 output. On the transmitter, compare the order of stop completion, restart and callback registration with actual audio forwarding.

During healthy playback the headset showed sync armed and triggered, and the DL1 pointer advanced even though the direct enable bit was clear. The available readings are sequential. They cannot identify a missing command or measure the audio level on their own.
