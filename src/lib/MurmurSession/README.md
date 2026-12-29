# Authenticated session core

This module implements the authenticated handshake and message framing used by
[MurmurLink](../MurmurLink/) and the firmware's OTA callbacks. TX/RX install
separate traffic keys only after confirming fresh challenges. Hardware entropy
is collected at boot; handshake cryptography runs in the main loop.

## Threat model and prerequisites

Assume a unique, high-entropy 16-byte pre-shared key per TX/RX pair, a functioning
CSPRNG at each endpoint, and an attacker who can capture, reorder, modify, inject,
and replay RF packets. UID disclosure must not reveal the PSK. A captured old
exchange must not activate its keys after either peer reboots. An authenticated
message retransmission must not reset packet counters or reinstall old keys.

The protocol authenticates possession of the pair's PSK, not a device identity.
Sharing a PSK with other devices makes those devices equally trusted, and all of
them can read the TX's packets, see [More than one receiver](#more-than-one-receiver).
It does not protect against PSK/flash extraction, a compromised endpoint, weak phrases,
traffic analysis, jamming, or resource exhaustion by a nearby transmitter. It
has **no forward secrecy**: captured challenges plus a later PSK compromise are
sufficient to derive past traffic keys. The protocol has not undergone external
security review and is not a standardized key exchange.

## Version 1 messages

All messages are exactly 71 bytes, with explicit byte serialization. Only CONFIRM and
GRANT use bytes 50..70, they are zero in the others:

```
byte 0       version = 1
byte 1       type: HELLO=1, REPLY=2, CONFIRM=3, READY=4, GRANT=5
bytes 2..17  TX challenge (16 bytes)
bytes 18..33 RX challenge (16 bytes; in HELLO zero, or only the short ID of the
             RX that shall answer)
bytes 34..49 first 16 bytes of the HMAC-SHA-256 tag
bytes 50..65 GRANT: the masked uplink key; CONFIRM: zero
bytes 66..69 CONFIRM, GRANT: the count of the TX's latest packet, little endian
byte 70      CONFIRM, GRANT: flags. 1: another RX has the telemetry, 2: leave every
             other telemetry slot free for 30 s, 4: there are other RXs
```

The RX challenge is 94 random bits, two flags and the RX's ID. The flags are bits 0
and 1 of byte 29: the RX has no keys at all, and it has met another RX since it was
switched on. The ID is in bytes 30..33, little endian.

The tag input is ASCII `MurmurLRS/session-auth/v1` (without a terminating NUL),
followed by bytes 0..33, and in CONFIRM and GRANT by bytes 50..70. The HMAC key is
the PSK. Version, role/message type, both challenges and everything that comes with
a key are authenticated. Unsupported versions, wrong message types,
wrong lengths, and invalid tags do not change handshake state. Tag comparison
uses the vendored constant-time comparison routine.

1. TX draws a fresh challenge and sends HELLO.
2. RX verifies HELLO, draws a fresh challenge, and sends REPLY with both values.
3. TX verifies REPLY against its pending challenge and sends CONFIRM, or GRANT if
   another RX may already have the key of its packets.
4. RX verifies that message against its pending pair, installs keys once, and sends
   READY. TX installs the telemetry key once after verifying READY for that same pair.

Lost messages are handled by retries of the same exchange. An RX that receives a
repeated CONFIRM or GRANT for its current session re-sends READY without an `Activated`
event. A delayed confirmation for the current active session also leaves a newer
pending exchange intact. Starting a pending exchange keeps active keys available
until confirmation. The application must interpret the result as bit flags, send
output only on `Send`, and install keys/reset counters **only on `Activated`**, and
those of the TX's packets only on `NewUplink`.

RX and TX activation is not simultaneous. The TX uses a new uplink key from its
CONFIRM on, so the RX can read the sticks as soon as it has the CONFIRM. The new
telemetry key counts from READY on. The adapter must handle that transition explicitly;
this module does not promise uninterrupted traffic during rekeying. A new TX
exchange must be initiated after a peer restart or an expired pending attempt.
The adapter implements peer-restart detection and retry timeouts as described below.

## Key derivation

Use RFC 5869 HKDF-SHA-256:

```
salt = TX challenge || RX challenge
IKM = PSK
uplink key   = HKDF(salt, IKM, "MurmurLRS/session-key/v1/uplink",   32)[0:16]
downlink key = HKDF(salt, IKM, "MurmurLRS/session-key/v1/downlink", 32)[0:16]
mask         = HKDF(salt, IKM, "MurmurLRS/session-key/v1/mask",     32)[0:16]
```

Every exchange makes a downlink key. An exchange that ends with CONFIRM also makes
the uplink key. A GRANT carries the present one, XORed with the mask of its own exchange.
The implementation supports one 32-byte expand block. Traffic directions use
different keys. Challenges are public; the secret PSK supplies key entropy.
RFC 4231 HMAC vectors, RFC 5869 HKDF vectors, and independent Python message/key
vectors test the implementation. SHA-256/HMAC is vendored from a pinned revision
of rweather's Arduino Crypto library; see [vendor/README.md](vendor/README.md).

## Framing and cost

Each fragment is six bytes: four bits of transfer ID, four bits of fragment
index, then five message bytes. The wire leaves out transcript bytes the
receiver already holds: the RX challenge field in HELLO, the TX's own challenge
in REPLY, and both challenges in the other messages. CONFIRM also leaves out the
zero key and all but the lowest byte of the count, because a new key starts to
count at the present slot. HELLO and REPLY take seven fragments (version, type, one
16-byte challenge, tag), CONFIRM and READY four (version, type, tag, and in CONFIRM
count and flags) and GRANT eight. So the four-message handshake requires at least 22
radio packets, 26 with a GRANT, before retries and other RF traffic. An RX takes a
HELLO as one for any RX first, and then as one for itself. Fragment 0 carries the type,
which sets the fragment count. Any other type is sent whole in ten fragments.
This fits the six-byte standard payload and also fits the full-resolution
payload without growing OTA packet sizes. On the radio link the transfer ID is
four bits of the message's random bytes, so a message sent again keeps its ID.
If one of the sender's last four messages has the same one, the peer may still
have fragments of that, so the new message takes the next free ID. An RX that has
restarted doesn't know its last IDs, so the TX forgets all fragments from before
when it starts an exchange. The ID is an assembly aid, not an authentication or
replay mechanism.

Assembly uses two fixed slots, so frames of another message do not discard the
one in progress. A message that has stopped coming gives up its slot after eight
frames of others. Each slot keeps up to two copies of every fragment and uses the
one heard more often lately. Out-of-order fragments are accepted and identical
duplicates ignored. Retransmitting the same message retains its transfer ID and
send position so repeated HELLOs cannot continually restart a pending response.
Fragment assembly alone never authenticates a message; the caller must pass the
complete result through `MurmurSession::receiveFramed()`, which fills the
omitted bytes from the receiver's own pending or completed challenges and then
runs the same checks as `receive()`. The HMAC tag still covers all
bytes, so a filled-in challenge the sender did not use fails exactly
as a wrong challenge on the wire would.

There is no heap allocation. The tests bound a session object to less than 256
bytes and a bidirectional frame object to less than 320 bytes. Cryptography runs
when processing complete handshake messages, not on each data packet. These are
structural bounds, not measurements of device execution time.

## Firmware integration

- OTA type `0b11` carries session fragments with the stock outer CRC. The CRC
  detects corruption; only the complete HMAC-authenticated message can install
  keys. An index of 15 denotes an idle envelope. From an RX it asks for keys. These
  packets never enter RC/data dispatch. Standard and full-resolution packet sizes are
  unchanged.
- Each retransmission rotates its starting fragment to avoid repeatedly losing
  the same fragment under periodic loss.
- An eight-frame mailbox bounds ISR input. The ISR copies one outgoing fragment;
  the main loop consumes at most one incoming fragment per iteration. Handshake
  HMAC/HKDF runs outside the shared critical section. Key publication, counters,
  and mailboxes use an ESP32 critical section or a saved ESP8266 interrupt state.
- TX starts at boot and sends a new HELLO for any RX every ten seconds until an
  attempt completes. Losing the downlink does not end a session: like stock ELRS,
  the TX keeps sending RC. An RX without good keys, e.g. after a reboot, sends idle
  envelopes, and the TX starts an exchange with that RX. It keeps its current key
  meanwhile and sends RC in every other slot, because idle envelopes carry no
  authentication. In Wide mode the slot decides which switch goes with the sticks. So a
  frame doesn't take a slot whose switch had to give way to a frame the last time.
  An exchange beside a running session ends when the called RX is not
  heard for two seconds, ten seconds after its last progress, or when the RX that has
  the telemetry was the one called and its telemetry is back.
- Four idle envelopes in a row after the TX sent CONFIRM or GRANT mean the RX lost
  the exchange (rebooted before that message arrived), so the TX starts over at once.
  A live RX repeats REPLY or READY, and any of its fragments resets that run. Whole
  messages of another exchange after that, nine fragments of them with none of this
  exchange in between, mean that the RX has moved on, and the TX starts over too. If
  the TX is not in an exchange, a fragment of a message that is not a READY starts a
  new one, so an RX that still answers an earlier call is not left waiting. Counter
  exhaustion restarts negotiation and suspends application traffic. No plaintext or
  persistent-master-key data fallback exists.
- RX repeats REPLY as long as fragments of the TX come in, and READY until four valid
  packets in a row prove that the TX received it. It stops after five seconds without
  such fragments or packets. Repeated confirmations never reinstall keys. HELLO replies
  are limited to one in 16 downlink opportunities while the RX has recent authenticated
  traffic. An RX that hears the TX but no valid packet for a second asks for keys.
- Negotiation uses telemetry 1:2. Encrypted mode requires a return channel:
  telemetry Off/Disarmed-Off becomes 1:16, as do configured ratios with more than
  500 ms between opportunities. RX Force Telemetry Off is ignored in encrypted
  mode. Other telemetry behavior is unchanged for stock builds.
- Discovery FHSS continues to use the provisioned master key, independently of
  transient traffic keys. Each traffic direction has its own key; outgoing
  counters and incoming replay state are separate. Rate/disconnect/SYNC handling
  retains replay history. Outgoing counters never rewind, including multiple
  packets in a Gemini slot. Traffic stops and requests rekey before exhaustion.
- RX marks a control connection established only after authenticated data, and
  SYNC and session fragments do not refresh its control-link timeout.
  A new connection that has no such data yet ends 2.5 s after the last SYNC (4 s
  at 25 Hz). There a whole handshake message that fits the exchange counts like a
  SYNC, so that an RX does not give up an exchange that makes progress. Fragments
  that fit together and envelopes of the TX keep the connection too, for half that
  time after the last one. The RX answers at telemetry 1:2 until it has keys, even if
  it missed the SYNC that said so.
  Installing a new uplink key clears channel assembly to avoid mixing old channels.
- Counter acquisition requires three distinct authenticated packets with the
  same distance to the own slot count. Fewer than sixteen failing packets in a
  row between them don't start it over: in a deep fade three good packets in a row
  are rare. Each search revisits the last known neighborhood alongside a bounded
  forward scan, so a damaged first packet cannot strand a new peer far from epoch
  zero. While others have to confirm a match elsewhere, the expected count is
  tried as well, because that match may be chance. Once acquired, the count
  moves elsewhere only when two different packets match there, because a damaged
  packet matches some count by chance now and then. Sixteen failing packets in a
  row start the search again. A packet that fits the expected count is still
  accepted at once, until the count itself may be wrong: after a disconnect, a rate
  change or a SYNC that moves the slot clock. A new key comes with its count, so the
  first packet that fits it is good. After a SYNC that shows that the TX has restarted,
  three packets have to agree: one that fits the old key is only chance.

## More than one receiver

Several receivers may share one phrase, for example those in all aircraft of one pilot.
As in stock ExpressLRS, every one that hears the TX gets the sticks. So a second aircraft
that is switched on near the TX takes nothing away from the one in the air. With separate
keys for each RX, the TX would have to choose one, and it can't: an RX that it doesn't hear
may be switched off, or it may be flying out of telemetry range.

**One key for the TX's packets.** The first RX after a start of the TX makes that key
together with the TX (CONFIRM), and any other one gets the same key (GRANT). It is only in
RAM and stays until the TX restarts or its count runs out. One exception makes a restart
of the aircraft as short as possible: if the only RX that ever had the key comes back
without any keys, the TX makes a new one. While a key stays, its count never goes back. An RX
takes only packets with a later count than the one in its CONFIRM or GRANT, and if it already
has the key, it keeps its replay history.

**One telemetry key per RX and exchange.** Every RX has a 32-bit ID: bytes 12..15 of the
HMAC-SHA-256 of ASCII `MurmurLRS/receiver/v1` and the chip's address, keyed with the PSK. It is
in the RX challenge, so two RXs don't get the same telemetry key, whatever random bits they
draw. The lower half is the short ID, which is never 0. It tells receivers apart and proves
nothing.

**One RX at a time sends telemetry**, at first the one that answered first. It keeps that until
the TX hasn't heard it for six seconds. The others are quiet and have control. An envelope tells
them:

```
byte 0       index = 15
bytes 1..3   from an RX: its short ID and a zero
             from the TX: 22 bits of the tag of READY in the session whose telemetry it reads,
             then a bit that is set if it hears nobody, and one that is always set
```

The TX sends one every second while there is more than one RX, while it hears nobody, and in the
first minute after an exchange if no telemetry slot was free for a second. An RX with another
telemetry key is quiet then, or asks for an exchange if the TX hears nobody.

**Free telemetry slots.** An RX without keys has to be heard beside the one with the telemetry, so
some slots are free for it. Both ends know which, without a message:

| | Free slots | Telemetry ratio |
| --- | --- | --- |
| One RX | the next odd one after a SYNC; also after an envelope if none was free for a second | as set. One step faster while the last two slots brought nothing, if it is slower than 1:16 |
| More than one RX | every other one | one step faster than set, at least 1:16 |
| Thirty seconds after the TX's first exchange | every other one | one step faster than set, at least 1:8 |

Only slots with an odd number are ever free (packet count divided by the ratio). In regions with few
channels a SYNC comes before every telemetry slot, and the RX with the telemetry keeps the others.

The third line is for the other RXs that need the new key. One that was connected first has to
notice that the TX has restarted, and the TX may hear it badly. The line doesn't apply if the first
one had keys and has met no other RX: then the TX has restarted in flight, and that RX is the only
one. After the thirty seconds the second line applies if there is another RX.
An RX ignores whatever it hears in a slot that it leaves free, so the telemetry of one RX can't
become a stick frame of another one. While the TX talks to one RX, the others also leave the next
two slots free. For a minute after an exchange, and while there is more than one RX, SYNC goes out
as often as without a link. Each one takes the next slot of the hop, because an RX that is a slot
behind may have its telemetry slot at the time of the last one. None comes 16 slots after the last
one: in Wide mode it would take one of the two slots of a switch for good, and telemetry may have
the other one.

**RXs that the TX hears equally well** drown each other out when they ask at the same time. So one
that has asked in vain for some time leaves out slots at random: whole blocks of eight during an
exchange, so that the seven fragments of a REPLY fit into one, and single slots at slower ratios.
It is one in four if the RX has met another one. Else it is one in eight, and one in four only after
sixteen times as long, because an RX that is alone and hard to hear loses time by it. It never rests
twice in a row. No other RX answers a HELLO with its ID, so the first four rounds of that answer go
out without rests.

**Team race.** An RX that is not selected sends no telemetry. While it needs a key, it does.
Otherwise it would never get the new key after a restart of the TX, and never see that it is selected.

**Dynamic power.** With more than one RX the TX uses the configured power, because the one that flies
may be another one than the one whose telemetry it reads. In the first minute after an exchange the
power doesn't go down.

Limits:

- All aircraft that are switched on react to the sticks and to the arm switch, as in stock ExpressLRS.
  Switch off those that you don't fly, or give them different Model Match numbers.
- If the TX doesn't hear the aircraft in the air for six seconds, telemetry comes from another RX that
  is on, until the TX doesn't hear that one any more.
- Commands from the Lua script, such as the one for receiver Wi-Fi, reach every RX that is on.
  Stock ExpressLRS does the same.
- In a team race, the sticks change over at once and telemetry after six to eight seconds.
- With more than one RX, one slot in 16 is for telemetry instead of one in 64 or 128. In the first
  thirty seconds after a start of both ends it is one in eight.
- After a restart of the TX, a packet rate that is picked before all RXs are connected again leaves
  the others at the old rate. They come back when the old rate is picked again.
- With more than one RX and 30% packet loss, an RX can take 40 s to get its keys at 25 Hz.
- Someone who can read the memory of one running RX can read all stick packets since the TX was
  switched on.

## Boot entropy

ESP32/S3/C3 enable the SDK's internal entropy source with
`bootloader_random_enable()`, collect a 32-byte seed, then disable that source
before device/ADC/WiFi initialization. ESP8266 temporarily wakes the WiFi RF
subsystem in station mode without joining a network, samples `ESP.random()`, and
turns WiFi off. This operation occurs at the start of `setup()`.

Subsequent challenges are the first 16 bytes of
`HMAC-SHA256(seed, "MurmurLRS/challenge/v1" || LE64(counter))`, with the counter
starting at one and failing closed on exhaustion. Seed material stays in RAM.
Zero/repeating-word seeds and failed initialization block challenge generation;
these checks are not entropy certification. No UID, timestamp, RSSI, or test RNG
is used as firmware entropy. Freshness across boots depends on the SDK entropy
source operating correctly on the target hardware.

## Wi-Fi management

An encrypted image contains the pair's master key. Its `/firmware.bin` export is
therefore disabled, including for authenticated administrators. Obtain recovery
backups through the wired device interface and keep them private.

Wi-Fi management is disabled by default. To enable it, set `MURMUR_WIFI_PASSWORD`
in the build environment to a separately generated 128-bit random value encoded
as 32 hexadecimal characters. For example, generate it locally with
`python3 -c 'import secrets; print(secrets.token_hex(16))'`, store it privately,
and supply it through the environment. Do not reuse the binding phrase or put
the credential in compiler flags or user defines. The build writes it into an
ignored generated header, not logs, options JSON, or compiler command lines.
The credential is compiled into the firmware; rebuilding changes it, and
resetting runtime configuration does not clear or replace it.

Connect directly to the device's AP using this credential, then open its local
IP address (normally `http://10.0.0.1`) and log in as **admin** with the same
credential. All HTTP routes require authentication before upload/JSON callbacks
can run. Cross-origin requests and unexpected Host values are rejected; wildcard
CORS is omitted. Saved home-network credentials are not used in encrypted mode.
State-changing requests use POST. Command-line clients without browser origin
headers must also send `X-Murmur-Request: 1`; that marker does not replace
authentication or bypass origin checks.
TCP/MSP bridging and UDP joystick services are disabled because they have no
equivalent authentication. Wired flashing remains available when management is
unprovisioned or the credential is lost.

This is HTTP Basic authentication over the protected Wi-Fi AP, not HTTPS,
firmware signing, or protection against physical flash extraction. Anyone given
the management credential is trusted to change configuration and install firmware.
Stock builds retain upstream management behavior. Public CI credentials are
test fixtures, never deployment credentials.

## On-device validation

Native tests exercise the production OTA wrappers and recovery adapter; firmware
builds check compilation and size. On-device entropy behavior, RF timing, packet
loss, independent power cycles, and failsafe recovery still require measurements
on the intended hardware. The short data tags, the equally short SYNC tag (a
master-key tag in place of the stock CRC, which a verbatim replay of a genuine
SYNC still passes), denial of service exposure, and lack of forward secrecy
remain protocol limitations.

## Tests

For wired link diagnosis, add `-DMURMUR_LINK_DIAGNOSTICS` to an encrypted
build. The receiver exposes a read-only **Murmur Diagnostics** CRSF info field:
key availability (`K`), receive epoch lock (`L`), send/receive epochs (`E`),
accepted/rejected application packets (`OK`/`FAIL`), maximum validation time
(`MAX`), session key installations (`NEW`), and counter resets (`RESET`).
Rejected counts include acquisition trials and replays. Counters accumulate
until reboot; a read's first chunk refreshes its snapshot. No key material or
channel payload is exported. The timing instrumentation is absent when the
flag is omitted. Run `native_murmur` with the same flag to include the
diagnostic authentication/replay regression.

The separate **Murmur Timing** field reports receiver connection state (`S`),
timer lock state (`T`), current nonce (`N`), hop index (`H`), time since the last
authenticated application packet (`AGE`), and phase-detector offset/derivative
(`PFD`). ESP8285 builds also report maximum timer callback lateness (`LATE`).
These are diagnostic snapshots, not proof that control output is continuous.

`RH` is the FNV-1a fingerprint of the wire bytes of the last rejected application
packet. It helps correlate a bench transmission with a receiver rejection.
It is not an authentication tag and does not identify the reason for rejection.

The optional diagnostics also report `SKIP` and `SH` for radio packets ignored
because their time slot already has accepted data. `SH` fingerprints the original
wire bytes using the same diagnostic hash as `RH`. These packets do not enter
authentication, so this count must not be treated as a MAC or replay-window rejection.

From `src/`:

```
MURMUR_BINDING_PHRASE=ci-only-not-a-secret ../venv/bin/pio test -e native_murmur -f test_murmur_session
```

Coverage includes both reboot directions, full recorded-transcript replay,
wrong PSKs, reflection, mutation of every byte of every message, entropy failure,
key agreement and direction separation, preserved active keys during negotiation,
loss of READY, duplicate activation prevention, fragment loss, reordering,
conflicting duplicates, and transfer-ID wrap. `test_murmur_link` also runs a TX with
up to three RXs through random restarts and signal losses. CI additionally runs AddressSanitizer
and UndefinedBehaviorSanitizer on the core and recovery adapter. The separate
`test_murmur_ota` suite drives the production CRC/AEAD and session mailbox hooks.

References: [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231),
[RFC 5869](https://www.rfc-editor.org/rfc/rfc5869),
[Espressif RNG prerequisites](https://docs.espressif.com/projects/esp-idf/en/v4.4.5/esp32/api-reference/system/random.html),
[ESP8266 RNG implementation](https://github.com/esp8266/Arduino/blob/3.1.2/cores/esp8266/Esp.cpp).
