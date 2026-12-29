# Authenticated session core

This module implements the authenticated handshake and message framing used by
[MurmurLink](../MurmurLink/) and the firmware's OTA callbacks. Each handshake is
an ephemeral X25519 key exchange authenticated with the pair's pre-shared key
(PSK). TX/RX install separate traffic keys, derived from the X25519 shared
secret and the PSK, only after both have proven the exchange. They then erase
the ephemeral private key and shared secret for that exchange. Both endpoints
retain the PSK for future handshakes. Hardware entropy is collected at boot.
Handshake cryptography runs in the main loop.

## Threat model and prerequisites

Assume a unique, high-entropy 16-byte pre-shared key per TX/RX pair, a functioning
CSPRNG at each endpoint, and an attacker who can capture, reorder, modify, inject,
and replay RF packets. UID disclosure must not reveal the PSK. A captured old
exchange must not activate its keys after either peer reboots. An authenticated
message retransmission must not reset packet counters or reinstall old keys.

The protocol authenticates possession of the pair's PSK, not a device identity.
Sharing a PSK with other devices makes those devices equally trusted. It does not
protect against a compromised endpoint, weak phrases, traffic analysis,
jamming, or resource exhaustion by a nearby transmitter. Whoever extracts the
PSK or the flash can impersonate either side from then on, but cannot recover
the traffic keys of completed exchanges (see Forward secrecy). The protocol has
not undergone external security review and is not a standardized key exchange.

## Forward secrecy

Each exchange uses fresh X25519 key pairs ([RFC 7748](https://www.rfc-editor.org/rfc/rfc7748)).
Traffic keys come from the X25519 shared secret and the PSK together, so a
recorded handshake plus the PSK learned later is not enough to recover them:
that also takes one of the two ephemeral secrets, which exist only in RAM and
are erased when the exchange completes. The endpoints retain the public keys,
the current traffic keys and the PSK.

Limits:

- The traffic keys of the session in use stay in RAM until the next exchange
  replaces them or the device powers off. Reading a powered device's RAM
  exposes the current session, and also the next one: each side computes the
  key pair for its next exchange in advance.
- The RX answers every HELLO with the same key pair until an exchange
  completes, and the TX keeps its key pair for one attempt. Until then that
  secret is in RAM, but no traffic uses keys derived from it.
- Authentication is by PSK. Whoever holds the PSK during an exchange can take
  part in it as either side, and so read or forge that session's traffic.
  Listening alone does not reveal the keys, even with the PSK.
- Ephemeral secrets come from the boot-seeded generator (see Boot entropy). A
  predictable seed makes them predictable.
- X25519 is not quantum-resistant. A future quantum computer could solve
  recorded key exchanges, but the keys would still depend on the PSK.

## Version 2 messages

All messages are exactly 86 bytes, with explicit byte serialization:

```
byte 0       version = 2
byte 1       type: HELLO=1, REPLY=2, CONFIRM=3, READY=4
bytes 2..33  TX X25519 public key (32 bytes)
bytes 34..65 RX X25519 public key (32 bytes; zero in HELLO only)
bytes 66..69 reply number (little-endian; zero in HELLO only)
bytes 70..85 first 16 bytes of the HMAC-SHA-256 tag
```

Bytes 2..69 identify an exchange. The tag input is ASCII
`MurmurLRS/session-auth/v2` (without a terminating NUL), followed by bytes
0..69. The HMAC key is the PSK. Version, role/message type, both public keys and
the reply number are authenticated. Unsupported versions, wrong message types,
wrong lengths, and invalid tags do not change handshake state. Tag comparison
uses the vendored constant-time comparison routine. Version 2 replaces version 1
without negotiation, so there is no older version to fall back to, and both
ends need firmware with the same version.

1. TX sends HELLO with the public key of a key pair used for this exchange only.
2. RX verifies HELLO and sends REPLY with both public keys and a reply number.
   It answers every HELLO with the same key pair until an exchange completes, so
   repeated or replayed HELLOs cost no new key pair, and it starts computing the
   shared secret with the TX's key right away. Each new exchange it answers with
   that key pair gets the next reply number, so a replayed HELLO of an exchange
   the TX gave up on starts a different exchange, which the recorded CONFIRM of
   the old one cannot complete.
3. TX verifies REPLY against its pending public key, sends CONFIRM, and starts
   computing the shared secret.
4. RX verifies CONFIRM against its pending exchange, installs keys once, and
   sends READY. TX installs keys once after verifying READY for that same exchange.

A confirmation that arrives while its shared secret is still being computed
waits for it (`Busy`); `work()` then activates the exchange with the same
results `receive()` would have given. Until it does, HELLOs are ignored and no
CONFIRM for another exchange is accepted, so nothing can take the place of a
confirmed exchange. All-zero public keys are rejected.
A low-order public key, which only a PSK holder can authenticate, gives an
all-zero shared secret, and that exchange never activates.

Lost messages are handled by retries of the same exchange. An RX that receives a
repeated CONFIRM for its current session re-sends READY without an `Activated`
event. A delayed confirmation for the current active session also leaves a newer
pending exchange intact. Starting a pending exchange keeps active keys available
until confirmation. The application must interpret the result as bit flags, send
output only on `Send`, and install keys/reset counters **only on `Activated`**.

RX and TX activation is not simultaneous: after CONFIRM, RX can have new keys
while TX is waiting for READY. The adapter must handle that transition explicitly;
this module does not promise uninterrupted traffic during rekeying. A new TX
exchange must be initiated after a peer restart or an expired pending attempt.
The adapter implements peer-restart detection and retry timeouts as described below.

## Key derivation

Use RFC 5869 HKDF-SHA-256:

```
salt = TX public key || RX public key || reply number (68 bytes)
IKM = X25519 shared secret || PSK
uplink key   = HKDF(salt, IKM, "MurmurLRS/session-key/v2/uplink",   32)[0:16]
downlink key = HKDF(salt, IKM, "MurmurLRS/session-key/v2/downlink", 32)[0:16]
```

The implementation supports one 32-byte expand block. Traffic directions use
different keys. Public keys are public; the shared secret and the PSK supply
key entropy. With the PSK in the IKM, the keys are never weaker than version 1's,
which came from the PSK alone. RFC 7748 X25519 vectors, RFC 4231 HMAC vectors,
RFC 5869 HKDF vectors, and independent Python message/key vectors test the
implementation. SHA-256/HMAC is vendored from a pinned revision of rweather's
Arduino Crypto library and the X25519 field arithmetic from a fiat-crypto
release; see [vendor/README.md](vendor/README.md).

## Framing and cost

Each fragment is six bytes: four bits of transfer ID, four bits of fragment
index, then five message bytes. The wire leaves out transcript bytes the
receiver already holds: the zero RX public key and reply number in HELLO, the
TX's own public key in REPLY, and the whole exchange in CONFIRM and READY.
HELLO takes ten fragments (version, type, public key, tag), REPLY eleven (the
same plus the reply number), CONFIRM and READY four (version, type, tag), so the
four-message handshake requires at least 29 radio packets (22 in version 1),
before retries and other RF traffic. Fragment 0 carries the type, which sets the
fragment count. Any other type is sent whole in ten fragments.
This fits the six-byte standard payload and also fits the full-resolution
payload without growing OTA packet sizes. On the radio link the transfer ID is
four bits of the message's tag, so a message sent again keeps its ID; it is an
assembly aid, not an authentication or replay mechanism.

Assembly uses two fixed slots, so frames of another message do not discard the
one in progress. Each slot keeps up to two copies of every fragment and uses the
one heard more often lately. Out-of-order fragments are accepted and identical
duplicates ignored. Retransmitting the same message retains its transfer ID and
send position so repeated HELLOs cannot continually restart a pending response.
Fragment assembly alone never authenticates a message; the caller must pass the
complete result through `MurmurSession::receiveFramed()`, which fills the
omitted bytes from the receiver's own pending or completed exchange and then
runs the same checks as `receive()`. The HMAC tag still covers all 70
transcript bytes, so a filled-in public key or reply number the sender did not
use fails exactly as a wrong one on the wire would.

There is no heap allocation. The tests bound a session object to less than 768
bytes and a bidirectional frame object to less than 352 bytes. Cryptography runs
when processing complete handshake messages and in `work()`, not on each data
packet.

## Key exchange computation

X25519 uses the field arithmetic of [fiat-crypto](https://github.com/mit-plv/fiat-crypto)
(generated from formally verified code, 32-bit C, vendored unmodified in
`vendor/fiat`) and the Montgomery ladder of RFC 7748 with a constant-time
conditional swap. Neither the sequence of field operations nor any memory
address depends on secret data; the final inversion uses the fixed public
exponent p - 2. The source has no branch on secret data either, but compiled
code can: ESP8285 has no carry flag, so its compiler turns each 64-bit carry into
a short branch, and the run time varies slightly with the data. The secrets are
ephemeral, so there is no long-term X25519 key to measure this way.

One scalar multiplication takes 3,057 field multiplications or squarings in
509 steps of at most 10. `MurmurSession::work()` runs as many as it is given,
and MurmurLink gives it about 0.2 ms per main-loop pass (at least one step), so
serial output, failsafe and connection checks keep running while a key is
computed. RC output to a CRSF flight controller is sent from the timer
interrupt and does not wait for it. Each side computes two scalar
multiplications per exchange: its key pair, in advance, and the shared secret,
which the RX starts as soon as it answers a HELLO and the TX as soon as it
receives REPLY. Both mostly overlap the radio transfer of the messages.

### Reboot recovery

The handshake takes longer than version 1 mostly because its messages carry
32-byte public keys. Median extra time to recover from a reboot of either end,
in a simulated link that loses packets in both directions:

| Packet loss | 200 and 333 Hz | 50 Hz | 25 Hz |
| --- | --- | --- | --- |
| 5% | 0.1 s | 0.4 to 0.7 s | 0.7 to 1.1 s |
| 20% | 0.1 to 0.2 s | 0.7 to 1.3 s | 2.0 to 3.2 s |

The RX drops a connection it has not confirmed yet after 2.5 s without SYNC at
50 Hz and 4 s at 25 Hz. With heavy loss the longer handshake more often outlasts
that, and the RX has to find the TX again.

Estimated from instruction counts, not measured on hardware: about 60-90 ms per
scalar multiplication on ESP8285 at 160 MHz (it has no instruction for the high
half of a 32x32-bit product), about 10 ms on ESP32. A real
`Unified_ESP8285_2400_RX` build grows by 9.7 KB of flash and 560 bytes of static
RAM; IRAM use is unchanged because the code runs from flash, in the main loop
only. The X25519 call chain needs about 0.8 KB of stack.

When an exchange activates, the ephemeral secret, the peer's public key and the
shared secret are erased. Field temporaries are erased after every step, and
the X25519 state after each computation, together with 1 KB of stack below it,
where the field arithmetic leaves copies of its last values. That makes the
deepest main-loop call chain about 1.3 KB. The random generator replaces its own
state with every output (see Boot entropy).

## Firmware integration

- OTA type `0b11` carries session fragments with the stock outer CRC. The CRC
  detects corruption; only the complete HMAC-authenticated message can install
  keys. An index of 15 denotes an idle envelope, for a slot with nothing to send.
  These packets never enter RC/data dispatch. Standard and full-resolution packet
  sizes are unchanged.
- Each retransmission rotates its starting fragment to avoid repeatedly losing
  the same fragment under periodic loss.
- Each end says which fragments of the other end's message have come in, and the
  other end then leaves those out. That stands in the last two bytes of an idle
  envelope: the transfer ID in the upper four bits, then one bit per fragment. An
  RX without keys sends it in every telemetry slot until it answers. An RX that
  has keys but gets no RC on them any more takes every other telemetry slot for
  it: the TX may have restarted, and then telemetry says nothing to it. A TX that
  gets a REPLY takes every other frame of its HELLO.
  Nothing vouches for an envelope. So it counts for one round of fragments only,
  and even then one frame in seven takes all of them in turn. A wrong envelope
  costs a round, but it can't hold a fragment back.
- An eight-frame mailbox bounds ISR input. The ISR copies one outgoing fragment;
  the main loop consumes at most one incoming fragment per iteration. Handshake
  HMAC/HKDF runs outside the shared critical section. Key publication, counters,
  and mailboxes use an ESP32 critical section or a saved ESP8266 interrupt state.
- TX starts at boot and normally retries after ten seconds. If the first six
  fragments of one REPLY arrive in order in the last half second, the TX
  waits up to another 440 ms for the rest. At 25 Hz with 1:2 telemetry, the
  remaining five fragments need 400 ms. This wait cannot repeat within an
  attempt. A partial message never authenticates the peer or installs keys.
  An explicit restart still takes priority.
  Once the RX answers a HELLO, CONFIRM and READY get at least three seconds
  before that retry, even when the HELLO took most of the ten: after a TX reboot
  at 25Hz, the RX needs seconds to resync before it hears anything. Only the
  first REPLY to a HELLO moves the retry, so repeated ones cannot hold it off.
  Losing the downlink does not end a session: like stock ELRS, the TX keeps
  sending RC. When the RX reports having no keys (an idle session envelope
  and no accepted encrypted downlink for one second, e.g. after an RX reboot),
  the TX starts a new exchange but keeps its current keys and RC until an
  authenticated REPLY arrives, because idle envelopes carry no
  authentication. Sixteen idle envelopes in a row after the TX sent CONFIRM
  mean the RX lost the exchange (rebooted before CONFIRM arrived), so the TX
  starts over at once instead of waiting for the ten-second retry. A live RX
  repeats REPLY or READY, and any of its fragments resets that run. Whole
  messages of another exchange after CONFIRM, 32 fragments of them with none of
  this exchange in between, mean that the RX has moved on, and the TX starts
  over too. An RX that finished an exchange the TX had dropped repeats its READY;
  without authenticated downlink, a READY that is not the current session's
  starts a new exchange. If authenticated downlink still arrives on the current
  keys when the ten-second retry is due after CONFIRM, the TX gives up that
  exchange and resumes RC. Counter exhaustion restarts negotiation and suspends
  application traffic. No plaintext or persistent-master-key data fallback exists.
- Every loop gives pending X25519 work about 0.2 ms. A TX exchange sends HELLO
  once its key pair is computed; a probe keeps the current keys and RC, and
  its probe state, while it waits. A probe that starts over has dropped its
  previous exchange, so it stops sending that exchange's messages at once: an
  RX that completed it would switch to keys the TX no longer has. Authenticated
  downlink while it waits ends the probe.
- RX repeats READY until authenticated uplink proves the TX received it. Repeated
  confirmations never reinstall keys. HELLO replies are limited to one in 16
  downlink opportunities while the RX has recent authenticated traffic.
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
  that fit together keep the connection too, for half that time after the last
  one. The RX answers at telemetry 1:2 until it has keys, even if it missed the
  SYNC that said so.
  Installing a new session clears channel assembly to avoid mixing old channels.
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
  change or a SYNC that moves the slot clock.

## Boot entropy

ESP32/S3/C3 enable the SDK's internal entropy source with
`bootloader_random_enable()`, collect a 32-byte seed, then disable that source
before device/ADC/WiFi initialization. ESP8266 temporarily wakes the WiFi RF
subsystem in station mode without joining a network, samples `ESP.random()`, and
turns WiFi off. This operation occurs at the start of `setup()`.

Each 16-byte output is the first half of
`HMAC-SHA256(seed, "MurmurLRS/random/v2/output" || LE64(counter))`, with the
counter starting at one and failing closed on exhaustion. The seed is then
replaced by `HMAC-SHA256(seed, "MurmurLRS/random/v2/next-seed" || LE64(counter))`
(fast key erasure), so RAM read later cannot reproduce earlier outputs, which
include past ephemeral secrets. Seed material stays in RAM.
Zero/repeating-word seeds and failed initialization block key generation, and a
key pair that repeats the last session's is refused; these checks are not
entropy certification. No UID, timestamp, RSSI, or test RNG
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
builds check compilation and size. On-device entropy behavior, X25519 timing,
RF timing, packet loss, independent power cycles, and failsafe recovery still
require measurements on the intended hardware. The short data tags, the equally
short SYNC tag (a master-key tag in place of the stock CRC, which a verbatim
replay of a genuine SYNC still passes), and denial of service exposure remain
protocol limitations.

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
conflicting duplicates, and transfer-ID wrap. Key exchange tests add the RFC 7748
vectors (including 1,000 iterations), low-order public keys, a new key pair for
every exchange, confirmations that wait for the shared secret, replayed HELLOs
and other confirmations during that wait, a replayed HELLO and CONFIRM of an
abandoned exchange, sliced work in the session and the link adapter, and a scan
of both session objects after activation for any eight bytes in a row of the
ephemeral or shared secrets. Link adapter tests cover a probe that starts over
while its key pair is computed, a REPLY that crosses the retry deadline,
an incomplete REPLY and an explicit restart during that wait. CI additionally runs AddressSanitizer
and UndefinedBehaviorSanitizer on the core and recovery adapter. The separate
`test_murmur_ota` suite drives the production CRC/AEAD and session mailbox hooks.

References: [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231),
[RFC 5869](https://www.rfc-editor.org/rfc/rfc5869),
[RFC 7748](https://www.rfc-editor.org/rfc/rfc7748),
[Espressif RNG prerequisites](https://docs.espressif.com/projects/esp-idf/en/v4.4.5/esp32/api-reference/system/random.html),
[ESP8266 RNG implementation](https://github.com/esp8266/Arduino/blob/3.1.2/cores/esp8266/Esp.cpp).
