# Changelog

All notable changes to MurmurLRS are documented here.

## Unreleased

**Upgrade the transmitter and receiver together.** The version 2 handshake is incompatible with v0.11.0 and earlier releases. Roll back both endpoints together if needed.

- Add forward secrecy ([#14](https://github.com/PotatoSpudowski/MurmurLRS/issues/14)). Each session's keys come from an ephemeral X25519 key exchange, authenticated with the binding-phrase key and combined with it. Both ends erase the ephemeral secrets once the session starts, so a binding phrase learned later does not decrypt recorded traffic. The handshake grows from 22 to 29 packets before retries.
- Fix a second receiver that took control away from the first one. When another aircraft with the same binding phrase was switched on near the transmitter, the link moved to it within seconds, and the aircraft in the air lost control for good. Now every receiver with the phrase gets the sticks, as in ExpressLRS, and one of them at a time sends telemetry. Switch on only the aircraft that you fly, or give them different Model Match numbers: they all react to the sticks and to the arm switch.
- Fix two receivers that blocked each other's handshake for good when the transmitter heard both equally well.
- Keep the configured power while more than one receiver is on. Dynamic power followed the receiver nearest to the transmitter, and an aircraft farther away could lose control for good. ExpressLRS has this, too.
- Fix a receiver that never got control again after a transmitter restart when it was not the one selected in a team race.
- Shorten receiver restarts at fast packet rates. Control comes back 0.2 to 0.3 s earlier on average at 200 Hz and 0.4 to 0.8 s earlier at 333 Hz.
- Fix handshake states in which the transmitter could wait without limit for a receiver that was already in another key exchange. It now starts a new handshake.
- Fix a reconnect that could take up to 2.2 s longer than in v0.11.0: one stray handshake message no longer makes the transmitter drop a key exchange that is about to finish.
- Fix packet rate changes that a receiver on a weak link missed. The transmitter announces a change with more SYNC packets (10 instead of 3 at 200 Hz), then sends SYNC on the new rate until the receiver answers.
- Fix control that stayed away for seconds after a packet rate change or a receiver restart. The receiver keeps its new connection while it saves the rate, saves it before the change on a good link, and waits longer on a rate where its packets come in.
- Fix telemetry that never came back after a signal loss of more than 10 to 20 s, depending on the packet rate, and control that came back late when a rate change failed. Both ends now search for the other end's packet count in the background.
- Fix control that could stay away for good when the pilot changed the packet rate in the first seconds after the transmitter had restarted. The receiver can't hear the change then and stays on the old rate. The transmitter now looks for it on both rates in turns, and saves the new one when the receiver has answered.
- Fix control that sometimes came back about 2 s later than it could after a transmitter restart. The receiver had heard the transmitter early, but still used the slot timing and the timeout of the old connection.
- Fix slow reconnects after a receiver restart on a weak link. With 30% packet loss and 40 hop channels, control comes back 0.3 s earlier on average at 200 Hz and 2.6 s earlier at 50 Hz. A handshake that makes progress now keeps the receiver on its new connection, and the receiver answers in every other slot at once.
- Fix control that stayed away for up to 6 s after a signal loss of about 1 to 2.5 s at fast packet rates.
- Fix switch positions that could show up in the neighbouring channel after a signal loss in Wide switch mode.
- Fix control that could stay away for up to 9 s at the edge of range, about once in 1 to 8 hours of flight there, depending on the packet rate. A damaged packet could match a later packet count by chance, and the receiver then refused the good ones as too old.
- Fix control that could stay away for minutes in a deep fade, when only about one packet in ten arrives intact. After 16 damaged packets in a row, the receiver waited for three good ones in a row. Now it takes the next good one, and so does the transmitter with telemetry.
- Fix reconnects that could take over a minute in a deep fade. With new keys the receiver needs three good packets, and every damaged one in between made it start over.
- Fix receiver restarts that took too long on a very weak link and at slow packet rates. Parts of a handshake now keep the receiver on its new connection too, not only whole messages. With half of the packets lost, control comes back 1.5 s earlier on average at 50 Hz, and in a deep fade 1.7 s earlier at 200 Hz.
- Fix control that could stay away for good after the handset had sent nothing to the transmitter module for 1 to 2 s. The module went on counting packets but stopped changing channels, and the receiver did not notice. The module now stays in step with the receiver. The same could happen when the pilot undid a packet rate change that the receiver had missed. ExpressLRS has both bugs.
- Shorten handshakes on a weak link. Each end now tells the other which parts of a message have come in, and only the rest is sent again. At 200 Hz with half of the packets lost, control comes back 0.7 s earlier on average after a receiver restart and 0.5 s earlier after a transmitter restart. In a deep fade both take about 2 s less.
- Shorten the search of a receiver that restarted while the signal was gone. It looks at the packet rate that worked last again and again, instead of once in each round through all rates. At 200 Hz Full, control comes back about 3 s after the signal instead of 12 s. Finding a transmitter that is on another rate takes 1 to 3 s longer on average.

## v0.11.0 (2026-12-23)

**Upgrade the transmitter and receiver together.** The SYNC and handshake formats changed. Both endpoints must use v0.11.0, the same private binding phrase and compatible RF settings. Use the bundled Lua script.

- Keep sending RC commands on an established link when telemetry stops. In v0.10.0, five seconds without authenticated telemetry stopped control commands.
- Reduce the handshake from 40 packets to 22 before retries. Resume negotiation sooner if the receiver restarts during recovery. Startup and reboot recovery still require two-way communication and can take several seconds.
- Authenticate cleartext SYNC packets and ignore timing or hop changes that conflict with recent authenticated data. Retain handshake progress when fragments from different messages arrive together.
- Send one encrypted telemetry packet over both Gemini radios to keep counters aligned. This reduces peak telemetry capacity compared with split transmission.

**Verification.** The eight-second telemetry outage simulation covered 600 radio, rate and antenna combinations. The longest gap between decoded RC packets was 120 ms. The repeated receiver reboot simulation covered 100 restart timings at each of two rates. See [protocol limits](https://github.com/PotatoSpudowski/MurmurLRS/blob/v0.11.0/README.md#security-limits).

Thanks to [@KyokushinPL](https://github.com/KyokushinPL) for the fixes and simulator, and [@MUSTARDTIGERFPV](https://github.com/ExpressLRS/ExpressLRS/discussions/1861#discussioncomment-20471232) for reporting the telemetry dependency.

## v0.10.0 (2026-12-15)

This release brings in [ExpressLRS master through 593b24aa](https://github.com/ExpressLRS/ExpressLRS/commit/593b24aa), including the earlier sync through `36c1bf26`.

- **Receiver outputs.** ESP32 and ESP32-S3 receivers gain Serial3. Serial ports restart when their pins change. Receivers suppress incomplete channel frames after resynchronization and stop PWM outputs mapped to channels the active mode does not carry.
- **Regional support.** Encrypted BR915 hopping uses all 29 permitted channels per block and skips the 13 excluded channels.
- **Telemetry and binding.** Fix multi-cell voltage reporting in MAVLink, barometer altitude overflow and binding issues at 50 Hz.
- **Input validation.** Tighten length and bounds checks for OTA, MSP, CRSF, GPS and Wi-Fi inputs. Add sanitizer coverage to the upstream native test suite.
- **MurmurLRS.** Rebuild all 12 web interfaces with protected management controls. Keep the TCP/WebSocket bridge disabled in encrypted builds. Optional receiver diagnostics now distinguish authentication failures from extra packets ignored in a slot that already received valid data.

**Upgrading.** Build both endpoints from this revision with the same private binding phrase and compatible RF settings. Use the bundled Lua script. Stock ExpressLRS cannot exchange encrypted traffic with MurmurLRS. See the [protocol limits](https://github.com/PotatoSpudowski/MurmurLRS/blob/v0.10.0/README.md#security-limits).

## v0.9.0 (2026-10-02)

- Derive the master key from the complete binding phrase, independently of the public ELRS UID. Require a nonempty phrase and keep generated secrets out of compiler flags and build logs.
- Establish authenticated HMAC-SHA-256/HKDF sessions with fresh directional traffic keys. Hold application traffic until confirmation, preserve replay history across connection/rate changes, and stop traffic before counter exhaustion.
- Limit encrypted packet verification to two decryptions per call and retain recovery-search progress across disconnects. Revisit missed counter epochs after timing corrections.
- Fix secure 2.4 GHz hopping between SX128x receivers and LR1121/LR2021 transmitters by assigning domain IDs by RF band.
- Protect Wi-Fi maintenance with an independent management credential. Block firmware export and unauthenticated TCP/MSP/UDP services in encrypted builds; preserve the stock configuration path.
- Quiesce ESP8285 receiver radio/timer callbacks before entering its UART bootloader. Package compressed receiver images for wired and Wi-Fi updates.
- Add optional receiver authentication, timing and rejected-packet diagnostics without exporting keys or channel payloads.
- Add private paired firmware builds with explicit hardware profiles and revision/checksum manifests, plus CI-gated source releases.
- Restore encrypted compilation, ESP8285 TX EEPROM initialization and classic ESP32 UART separation after upstream integration. Add LilyGO T3-S3 LR1121 targets and encrypted firmware coverage across seven configurations.

### Compatibility and verification

Rebuild both endpoints from this release with the same high-entropy binding phrase and use its Lua script. Earlier encrypted firmware is incompatible. Wi-Fi management requires a separate `MURMUR_WIFI_PASSWORD`; wired flashing remains available.

Regression coverage includes 62 crypto/acquisition tests, 147 stock native tests, 57 encrypted integration tests (58 with diagnostics), provisioning/packaging checks and session-parser sanitizers. Disarmed hardware checks demonstrated restart and repeated 250/500 Hz recovery. Further hardware qualification is tracked in #22; the short tags, cleartext SYNC and lack of forward secrecy remain protocol limitations.

## v0.8 (2026-05-17)

### Fix: link dies after 5 minutes at 500Hz

Bug reported by community tester: LQ drops to 0-2 after ~131 seconds at 500Hz. Root cause: 8-bit epoch masking in acquisition mode. After 65536 packets (131s at 500Hz), `murmur_nonce_epoch` exceeds 255. Acquisition searched `epoch & 0xFF`, so it could never find the correct counter.

- **32-bit epoch acquisition**: Removed `& 0xFF` mask. Acquisition state (`acquire_epoch`, `acquire_scan_pos`) widened to `uint32_t`.
- **Outward-spiral locked search**: Replaced linear ±256 search with outward spiral (±1, ±2, ... ±4 epochs). Eliminates MAC false-positive ordering issues.
- **Nonce-1 epoch boundary fix**: When `nonce=0`, `nonce-1=255` correctly uses the previous epoch for decryption.
- **Acquisition threshold gate**: Acquisition no longer returns `true` on single MAC hits. Requires 3 consecutive same-epoch matches before passing packets upward.
- **MurmurTrackNonce**: ISR hook on OtaNonce++ keeps RX epoch synchronized during RF dropout, preventing multi-epoch drift on signal recovery.
- **TX reboot recovery (scan wrap)**: If acquisition scans 256 epochs forward without locking, wraps scan position to 0. Handles TX reboot while RX was at high epoch.
- **MurmurResetCounter resets epoch to 0**: Handles TX reboot on full disconnect path.
- 50 total tests (32 crypto + 10 acquisition + 8 epoch overflow regression)

## v0.7 (2026-05-10)

### Epoch acquisition state machine

Fixes the "timing" bug where TX and RX only connect if powered on within ~1 second of each other. Previously, if TX had been running longer than RX, the RX could never find the correct encryption epoch.

- **Sliding window epoch search**: RX scans 16 epochs per received packet, sliding forward on each miss. Finds any epoch within 16 packets worst-case (~32ms at 500Hz).
- **Nonce-1 tolerance**: Acquisition accepts nonce or nonce-1 to handle ±1 drift during PFD phase-lock convergence.
- **Consecutive-hit requirement**: 3 consecutive matches at the same epoch required to lock. Misses reset the count (prevents non-consecutive false hits from accumulating).
- **Lock fallback**: If locked RX gets 16 consecutive decryption failures (TX rebooted at different epoch), drops back to acquisition instead of staying permanently stuck.
- **MurmurSyncNonce**: SYNC packets in tentative state re-sync the nonce without resetting acquisition progress. Only a full disconnect triggers MurmurResetCounter.
- ISR-safe: bounded to 32 decrypt attempts per packet (~0.7ms worst case at 500Hz)
- 9 new acquisition mode tests (41/41 total)

## v0.6 (2026-05-01)

### Encryption fixes

- Fix OTA4 authentication failure: header byte contamination from crcHigh bits caused every OTA4 packet MAC to fail. OTA4 now uses only packet type bits (2-bit) as AEAD associated data. OTA8 continues to authenticate the full header byte.
- Fix epoch desync: TX and RX could permanently lose sync if TX had been running longer than RX (epoch drift). TX nonce space is now monotonic (never resets epoch). RX enters acquisition mode after SYNC — searches epoch 0-255 with 3-packet confirmation before locking in. No weakening of authentication.
- 3 new OTA header-as-AD tests (32/32 total)

### Upstream sync

- Synced with upstream ExpressLRS (up to cf582b1b)
- Separate FIFO locations for TX & RX on SX1280 (upstream PR #3620)
- Reject unsupported rate switch from SYNC packet instead of crashing (upstream PR #3610)
- Feature flag optimisation for web UI size reduction (upstream PR #3606)
- VTX admin visibility fix (upstream PR #3608)
- Web UI improvements: save button fixes, hardware page float support, lazy loading, reduced asset size, favicons

## v0.5.1 (2026-04-20)

- Synced with upstream ExpressLRS (up to 87d2d4d3)
- Fix screen joystick broken by MSP bind phrase changes (upstream PR #3614)

## v0.5 (2026-04-16)

- Synced with upstream ExpressLRS (up to 34a68884)
- MSP bind phrase support -- configure binding phrase over MSP without rebuilding firmware
- Dynamic power management improvements (flight-tested mean - 1sd for power-down)
- CRSF int16/int32 parameter types
- DCDC logging for LR1121 and SX1280 drivers
- WiFi WebUI password revealer
- elrs.lua folder/sub-folder improvements
- GitHub CI deprecation fixes
- Autoupload safety gate (requires explicit opt-in)
- Vite build fixes for Windows
- Vite dev server proxy plugin

## v0.4 (2026-04-16)

- Replaced AES-128-CTR + AES-CMAC with ASCON-128 AEAD ([NIST SP 800-232](https://csrc.nist.gov/pubs/sp/800/232/ipd))
- Single-pass authenticated encryption: 3.5-4.3x faster than software AES, ~35% faster than hardware-accelerated AES
- ASCON-XOF key derivation replaces AES-CMAC KDF
- Benchmarked on ESP32 at 240 MHz: ~22 us/pkt (Packet4), ~26 us/pkt (Packet8)
- 29/29 crypto tests including official ASCON-128 vectors

## v0.3 (2025-04-15)

- Encryption now auto-enables when a binding phrase is set -- no manual flags needed
- Synced with upstream ExpressLRS (up to 6cd45f56)
- Added community section and badges to README

## v0.2 (2025-04-14)

- Fixed counter desync: counter now derived from OtaNonce with epoch tracking
- Added direction-separated nonces (uplink=0, downlink=1) to prevent keystream reuse
- Full header byte authenticated in MAC (not just 2-bit packet type)
- Added MurmurResetCounter() at all connection lifecycle points (SYNC resync, link loss, rebind, rate change)
- 32/32 crypto tests (added direction validation tests)

## v0.1 (2025-04-13)

- Initial release: AES-128-CTR encryption + AES-128-CMAC authentication
- Zero packet overhead (MAC replaces CRC field)
- 64-packet sliding window replay protection
- AES-CMAC key derivation from binding phrase
- 30/30 crypto tests including NIST and RFC reference vectors
