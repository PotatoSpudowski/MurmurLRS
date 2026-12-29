# Link simulator

Runs a MurmurLRS (or stock ExpressLRS) transmitter and receiver against each other on a PC, slot by slot, over a simulated radio channel, and measures what reaches the flight controller: how long control is lost after a fault, how long a reconnect takes, and whether every RC frame arrives intact. Builds are compared under the same radio conditions and seeds, so a change can be checked against `master` on every packet rate and antenna setup. `reconnect` (below) runs the key handshake alone, fast enough for hundreds of thousands of random reconnects.

## What is real and what is modelled

| Part | Source |
| --- | --- |
| Channel packing, CRC, packet layouts | Real: `src/lib/OTA/OTA.cpp`, `src/lib/CRC` |
| Encryption, tags, counter/epoch acquisition, replay window | Real: `OTA.cpp` MurmurLRS hooks, `src/lib/MurmurEncrypt` |
| Session handshake, fragment mailboxes, rekey rules | Real: `src/lib/MurmurLink`, `src/lib/MurmurSession` |
| Packet interval, telemetry ratio, hop interval, packet size, time on air, sensitivity, timeouts | Real tables from `src/src/common.cpp`, extracted by `gen_tables.py` |
| Which packet goes out in each slot, SYNC timing, telemetry slots, RX connection states and failsafe | Modelled in `endpoint.cpp`, following `tx_main.cpp` and `rx_main.cpp`; each rule names its firmware function. The Makefile reads from `tx_main.cpp` how the transmitter repeats SYNCs around a rate change and when telemetry is overdue, and how long it looks for the receiver on each rate when the rate is changed right after a restart, and from `rx_main.cpp` whether the receiver leaves telemetry slots free for others with the same phrase |
| Saving settings | Modelled in `endpoint.cpp`: the flash write blocks that end's main loop and radio. Both ends save a new packet rate, and the receiver also saves its power-on counter on the first SYNC after a restart. `murmurSaveTentative()` keeps the new connection meanwhile, without it the receiver drops it. `--tx-save-ms` (default 5, about what an ESP32 needs for one entry) and `--rx-save-ms` (default 35, an ESP8285 rewriting a flash sector) |
| How the receiver looks for the transmitter's packet rate | Modelled in `endpoint.cpp`, following `cycleRfMode()`. The Makefile reads its rules and waiting times from `rx_main.cpp`. Only two rates exist here, the current one and `--alt-rate`. A real receiver that has restarted searches up to 20, so if it leaves the right one, it needs much longer to come back than it does here |
| Radio channel | Modelled in `linksim.cpp`: free-space path loss plus environment loss, shared shadowing, slow fading per antenna or frequency, per-packet fading, a packet-error curve around the rate's sensitivity set to [measured values](#radio-model). At the edge of range some packets arrive with wrong bits |
| Dual radios | Modelled in `linksim.cpp` and `endpoint.cpp`: one RF trial per receiving radio, interrupt order, and the second-packet check of `CheckForSecondPacket()` |

Each endpoint is a shared library with its own copy of the firmware globals, so TX and RX run in one process without touching each other's state. The simulator compares CH1–12 with the transmitted values, allowing for quantization. CH6–12 have distinct fixed values so a switch in the wrong channel is detectable. The comparison skips the first second after a detected rate change while auxiliary channels refill.

Not modelled: a second receiver with the same phrase, CPU time (so the ESP8285 interrupt budget is not tested), slot timing (PFD drift, restarting the slot timer), a search through more than two packet rates, dynamic power, a change of the switch mode, the longer announcement of a rate change above 200 Hz (the simulator stops at 10 SYNCs), saving a new rate before the change, MSP/MAVLink traffic, flight-controller failsafe delays, and physical boot time.

## Build and run

The full simulator targets Linux with GNU make, g++, the GNU linker and Python 3. It uses `/proc/self/exe` and `-Bsymbolic`. The standalone `make reconnects` comparison builds only the handshake binaries and also works with Apple Clang. PlatformIO is not required.

Set `BASE_REF` to a locally available Git revision, for example `make bench BASE_REF=origin/master` in a checkout without a local `master`. Run `make baseline` again before using the full simulator after `make reconnects`, which replaces the baseline directory.

```
cd sim
make
./build/linksim --list
./build/linksim --preset v12-xr4-900 --scenario blackout --length 8
./build/linksim --family LR1121 --rate RATE_LORA_DUAL_150HZ --setup xband --scenario rxreboot
make baseline       # MurmurLRS endpoints from BASE_REF (default master) in build/baseline
./build/linksim --preset v12-xr4-900 --firmware murmur --lib-dir build/baseline
make bench          # baseline + everything below, about 5 minutes on 4 cores
```

`make bench` writes `results/benchmark.md` (the presets in detail) and `results/modes.md` (every packet rate of every radio family with every antenna setup) and `results/pairs.md` (a different radio family at each end, on every rate both support), each comparing stock ExpressLRS, MurmurLRS before (`BASE_REF`) and after (the working tree).

The endpoint libraries use `MURMUR_BINDING_PHRASE` if set. Unset it to use the public CI fixture `ci-only-not-a-secret`. Keep real credentials out of simulator builds. The standalone reconnect harness uses its own fixed test key.

Both endpoint builds share the working tree’s simulator, scheduling model and generated rate tables. The Makefile extracts a few RX and TX settings from each revision, but edits to the firmware main loops are not automatically simulated. Check model parity before drawing conclusions about changes there.

To investigate a range result, run the same preset and antenna setup over more paired seeds. The full benchmark still uses five seeds, whose mean differs by 1 to 2 s between two builds by chance. These commands use the same comparison rule and save the per-seed results separately in `results/range-*.json`.

```sh
python3 -I run_benchmarks.py --range-check v12-xr4-900 true --seeds 5
python3 -I run_benchmarks.py --range-check v12-xr4-900 true --seeds 50
python3 -I run_benchmarks.py --range-check v12-xr4-900 gemini --seeds 50
```

## Presets

| Preset | Hardware | Rate |
| --- | --- | --- |
| `v12-xr4-900` | HelloRadio V12 Max (LR1121, 1 W) to RadioMaster XR4 (LR1121, 100 mW telemetry) | 900 MHz 200Hz Full |
| `v12-xr4-2g4` | same pair | 2.4 GHz 333Hz Full |
| `v12-whoop-2g4` | V12 Max at 250 mW to a whoop's onboard ELRS receiver (SX128x, 50 mW assumed) | 2.4 GHz 333Hz Full |
| `v12-xr4-900-250` | V12 Max to XR4 | 900 MHz 250Hz (8-byte packets) |

## Antenna setups (`--setup`)

| Setup | TX | RX |
| --- | --- | --- |
| `single` | one radio | one radio, one antenna |
| `switch` | one radio | one radio, two antennas, switches after a missed packet |
| `true` | two radios, sends on one, receives on both | two radios on one frequency, sends telemetry on one |
| `gemini` | two radios on two frequencies | two radios on two frequencies |
| `xband` | Gemini with 900 MHz and 2.4 GHz at once (Xband rates only) | same |

`--family F --rate RATE_...` runs any row of the rate tables (`--list` shows them) with the same family at both ends, 1 W TX and 100 mW telemetry. `--channels N` sets the number of hop channels, which depends on the region: 13 for EU868, 20 for AU915. The default is 40 (FCC915), or 80 on 2.4 GHz.

## Radio model

How far the received signal is above or below the sensitivity in `src/src/common.cpp` decides how many packets arrive. Two curves, the same for every packet rate, give the share that a radio hears and the share of those without wrong bits:

| Signal against the sensitivity | Good | With wrong bits | Not heard | Measured |
| --- | --- | --- | --- | --- |
| 0 dB | 99% | 0.3% | 0.7% | 1% lost: [SX1280 data sheet](https://www.mouser.com/datasheet/2/761/DS_SX1280-1_V2.2-1511144.pdf) |
| −3 dB | 77% | 5.5% | 17.5% | the same: [ELRS, five hours at −108 dBm](https://www.expresslrs.org/software/testing/crc-testing/), compared with an hour at −100 dBm |
| −4 dB | 50% | 11% | 39% | |
| −5 dB | 20% | 14% | 66% | |
| −6 dB | 5% | 9% | 86% | |

From 96% to 4% good packets it takes 4.8 dB. A [test with an LR1121](https://stuartsprojects.github.io/2025/10/09/LoRa-SX1262-vs-LR1121-for-868Mhz.html) took 6 dB, a [simulation of SF5 to SF10](https://www.tkn.tu-berlin.de/bib/roesler2026open-source/roesler2026open-source.pdf) 4 to 6 dB. How many bits are wrong follows ELRS's count. Below −3 dB the share of damaged packets comes from the curves alone, not from a measurement.

`--env-loss` (default 25 dB) stands for all that free space doesn't have: ground, trees, the aircraft itself, antennas that don't point at each other. The [ELRS distance records](https://www.expresslrs.org/info/long-range/) that ended in a failsafe fit 3 to 18 dB.

Fading has its own random numbers, so with the same seed every build flies through the same fades.

## Scenarios

| Scenario | What happens | Main options |
| --- | --- | --- |
| `blackout` | Perfect uplink; downlink cut completely for a while | `--start`, `--length` |
| `range` | Out-and-back flight to 1.3 times the uplink's 50% point | `--max-km`, `--env-loss`, `--tx-dbm`, `--rx-dbm`, `--seed` |
| `rxreboot`, `txreboot` | One endpoint restarts | `--start` |
| `downlink-loss` | Fixed random loss per direction for 10 minutes | `--dl-loss`, `--ul-loss`, `--seed` |

Common options: `--firmware murmur|stock|both`, `--tlm N` (telemetry ratio enum, 0 = Std, 5 = 1:16), `--duration`, `--csv FILE` (timeline every 100 ms), `--json`.

## Stress tests

`--scenario faults` runs a fault schedule, one `--fault type,key=value,...` per fault (times in seconds; `./build/linksim --help` lists them all):

| Fault | What happens |
| --- | --- |
| `loss,dir=up/dn/both,at,len,p` | random loss, or a full blackout with `p=1` |
| `burst,dir,at,len,good,bad` | link flapping at range edge: lossless and dead periods with these mean lengths |
| `reboot,end=tx/rx,at[,len,every]` | one restart, or a brownout loop |
| `stall,end,kind=loop/cpu,at,len` | main loop blocked (flash write, Lua), or no timer and radio at all |
| `rate,at[,len]` and `tlm,at,value[,len]` | air rate or telemetry ratio change from the radio menu (`--alt-rate` names the second rate) |
| `epoch,at,value` | fast-forward the encryption counters to just before exhaustion |
| `damage,dir,at,len,p[,lost]` | edge of range: a share `p` of the packets arrives with wrong bits, as many as [ELRS counted](https://www.expresslrs.org/software/testing/crc-testing/), and a share `lost` not at all |
| `busy,dir,at,len,p,value[,sync=0]` | another network on part of the band, such as Wi-Fi: a share `p` of the packets is lost on `value` random hop channels. One of them is the channel where a receiver without a link waits for the transmitter, unless `sync=0` |
| `junk,dir,at,len,p[,crc=0]` | noise decoded instead of packets, with a valid checksum unless `crc=0` |
| `pilot2,at,len,db` | a second ELRS link on the same band, this many dB stronger |

`--ppm-tx`, `--ppm-rx` set crystal error and `--ms-offset` starts `millis()` near its wrap. The JSON output lists each fault as it happened and every control gap over 500 ms.

`python3 -I stress.py --builds name=dir,...` runs ten families (flapping, reboots at every handshake step, stalls, rate changes, clock, noise, damaged packets, Wi-Fi on part of the band, an hour at every packet rate, and a random soak with pass/fail rules) on each build and stock, and writes `results/stress.md`: reconnect time after each fault (typical, 95th percentile, worst), runs that never reconnect, unexplained gaps, bad RC frames and failsafes, with a command to reproduce every failure. About a minute and a half on 4 cores. With `--baseline name` it exits with status 1 for more runs ending without control, more unexpected bad frames in a test group, more control gaps in the long flights (damage, busy, hours), or a new or worse soak failure. The default reference is stock.

To repeat selected soak episodes, use their zero-based report IDs and the original `--soak-seed` (default 1). The rates family also runs a fixed 120-second case where both endpoints restart before the transmitter returns to its original rate.

```sh
python3 -I stress.py --families soak --soak-episodes 172 181 --builds tree=build,master=build/baseline --baseline master --out results/selected.md
```

The damage family flies four hours at each of four packet rates under the conditions that ELRS measured in [five hours at −108 dBm](https://www.expresslrs.org/software/testing/crc-testing/): 77% of the packets good, 5.5% with wrong bits, the others not heard. One more hour each is a deep fade: 18% good, 41% with wrong bits, 41% not heard. The check in a packet has only 14 or 16 bits, so a few in 100,000 damaged packets pass it by chance. That can cost a frame with wrong values, but it must not cost control. The report lists every control gap in these hours as unexplained.

The busy family loses the same 15% of all packets in three ways: evenly, on a quarter of the channels, and on a quarter of them with the channel where a receiver without a link waits. At 2.4 GHz that is channel 40 of 80 (2440.4 MHz), inside Wi-Fi channel 6, and 60% is about what LoRa loses [next to Wi-Fi in the worst position](https://cpham.perso.univ-pau.fr/LPWAN24/pdf/Presentation-HOCHET.pdf). A link that is up doesn't notice the difference. A reconnect does, in stock ExpressLRS too: it takes up to three times as long when the waiting channel is busy.

The hours family flies an hour at each of the 24 packet rates under the conditions that ELRS measured, with crystals 20 ppm off and `millis()` wrapping on the way. `--hours 10` flies ten.

The JSON field `channel_errors` counts all wrong RC frames. The stress report lists the subset decoded directly from injected uplink junk or a damaged packet (`junk_channel_errors`) separately. Only this subset is excluded from the integrity check. Downlink noise and scheduled noise that never replaces a packet give no exemption. Errors on later frames still count, except a value that a damaged packet has set, until a packet changes it. `damaged` counts the uplink packets with wrong bits and `damaged_accepted` the RC frames decoded from them.

`make bench` exits with status 1 when any of its runs is noticeably longer without control than the baseline, more often never comes back, or delivers more RC frames with wrong values.

## Random reconnects

`build/reconnect` runs only the key handshake: the transmitter's and the receiver's `MurmurLink` (the real `src/lib/MurmurLink` and `src/lib/MurmurSession` code) on a simple slot loop, without the radio model and endpoints above. Each run picks a packet rate (200, 333, 50 or 25 Hz) and a telemetry ratio, then 2 to 10 faults: loss in either direction, restarts of either end, some of them timed to a handshake message, and in the `noise` profile also frames of noise that pass the packet check. Then the radio is clean, and control must come back by itself: 20 authenticated packets in a row on matching keys, apart from single [envelopes](../src/lib/MurmurSession/README.md#more-than-one-receiver) between them. A run still without control 60 s later counts as never reconnected. It also checks that neither end installs a key for its own packets twice.

```
make reconnects                         # baseline and working tree, 200,000 runs each, about 3 minutes on 4 cores
python3 -I reconnect.py --profile noise --runs 50000
./build/reconnect SEED 1 --trace        # follow one run
```

`reconnect.py` compares the two builds seed by seed and writes `results/reconnect.md`. It fails when the working tree has a run that never reconnects, installs a key twice, or reconnects more than `--margin` seconds (default 0.5) later than the baseline with the same seed. `--allow-slower N` accepts N such runs. A fault timed to a handshake message starts at another moment when a change moves that message, and then the seed is no longer the same test: such runs are listed apart and do not fail the check, and `--trace` on both builds shows what happened. A change that makes the handshake longer on purpose is slower in many seeds; then read the table instead.
