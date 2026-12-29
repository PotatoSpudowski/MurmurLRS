#pragma once

#if defined(MURMUR_ENCRYPT)
#include <stddef.h>
#include <stdint.h>
#include "MurmurX25519.h"

// Protocol core; MurmurLink adapts it to the production radio path.
// Call from the main loop, never an ISR. Random must provide 16 fresh CSPRNG
// bytes per call and return false on failure. Deterministic test RNGs are not
// suitable for firmware. A single instance must not be used concurrently.
class MurmurSession {
public:
    static constexpr size_t MessageSize = 86;
    using Random = bool (*)(void *context, uint8_t out[16]);
    enum Result : uint8_t { Ignored = 0, Send = 1, Activated = 2, EntropyFailed = 4, Busy = 8 };

    MurmurSession(bool isTx, const uint8_t master[16], Random random, void *context);
    ~MurmurSession();
    MurmurSession(const MurmurSession &) = delete;
    MurmurSession &operator=(const MurmurSession &) = delete;

    // TX starts/restarts a pending handshake without discarding an active key.
    // Busy: its key pair is still being computed by work(); call start() again.
    // From receive(), Busy means a valid message waits for that computation.
    // Results are bit flags; reset data counters ONLY on Activated.
    uint8_t start(uint8_t out[MessageSize]);
    // TX abandons a pending handshake (e.g. a cancelled probe), erasing its
    // ephemeral state while keeping the active traffic keys.
    void cancel();
    uint8_t receive(const uint8_t *message, size_t length, uint8_t out[MessageSize]);
    // For a message from MurmurSessionFrames: fills the transcript bytes the
    // wire omits (the receiver's own public keys) before the usual checks.
    uint8_t receiveFramed(const uint8_t message[MessageSize], uint8_t out[MessageSize]);
    bool retry(uint8_t out[MessageSize]) const;
    // Spends about `ops` field multiplications on X25519: the next key pair, or
    // the shared secret of an exchange. Call it on every loop. When the exchange
    // was already confirmed, finishing the shared secret activates it, with the
    // same results receive() gives (READY to send on the RX).
    uint8_t work(uint16_t ops, uint8_t out[MessageSize]);
    // work() has something to compute.
    bool busy() const;
    // Current time in ms, for the age of a displaced exchange (RX). Without calls,
    // every exchange counts as new.
    void tick(uint32_t now) {
        now_ = now;
        if (haveSpare_ && now_ - spareAt_ >= kSpareMs) haveSpare_ = false;
    }
    bool getKeys(uint8_t uplink[16], uint8_t downlink[16]) const;
    bool active() const { return active_; }
    // Whether a READY from MurmurSessionFrames is the active session's. Any other
    // READY comes from an exchange this side dropped.
    bool isCurrentReady(const uint8_t message[MessageSize]) const;

private:
    // An exchange: TX public key || RX public key || reply number (LE32). The RX
    // numbers every new exchange it answers, so a replayed HELLO of an exchange
    // the TX abandoned gets a new number, and its recorded CONFIRM does not match.
    static constexpr size_t kExchange = 68;
    enum Phase : uint8_t { Idle, HelloSent, ReplySent, ConfirmSent, Established };
    enum Type : uint8_t { Hello = 1, Reply = 2, Confirm = 3, Ready = 4 };
    // This side's ephemeral key pair. TX: one per start(), in use by that exchange.
    // RX: answers every HELLO until an exchange completes. Erased on completion.
    enum Pair : uint8_t { NoPair, PairReady, PairInUse };
    enum Job : uint8_t { NoJob, PairJob, SharedJob };
    bool isTx_, active_, haveSpare_;
    Phase phase_;
    Pair pair_;
    Job job_;
    // shared_ holds X25519(secret_, peer_). finish_: the exchange with peer_ is
    // confirmed, so it activates as soon as shared_ is computed. failed_: peer_ is
    // a low-order key that gives no shared secret.
    bool haveShared_, finish_, failed_, noEntropy_;
    Random random_;
    void *randomContext_;
    uint8_t master_[16];
    uint8_t pending_[kExchange], completed_[kExchange];
    uint8_t spare_[kExchange]; // RX: the exchange the latest new HELLO displaced
    uint32_t replies_ = 0; // RX: exchanges answered with the current key pair
    uint8_t secret_[32], public_[32], peer_[32], shared_[32];
    MurmurX25519 x25519_;
    // RX: when pending_ and spare_ were first answered. A displaced exchange stays
    // usable for kSpareMs from then, and repeated HELLOs do not extend it. This is a
    // trade-off: an exchange the TX gave up on can only come back if its HELLO first
    // got through late, and a displaced exchange whose CONFIRM takes longer is lost.
    // Either way the TX's 10 s retry recovers.
    uint32_t now_ = 0, pendingAt_ = 0, spareAt_ = 0;
    static constexpr uint32_t kSpareMs = 5000;
    bool spareFresh() const { return haveSpare_ && now_ - spareAt_ < kSpareMs; }
    uint8_t uplink_[16], downlink_[16];

    bool fresh(uint8_t out[16]);
    bool beginPair();
    void beginShared(const uint8_t peer[32]);
    void speculate(const uint8_t txPublic[32]);
    bool wantPair() const;
    void dropExchange();
    void swapSpare();
    uint8_t complete(const uint8_t exchange[kExchange], uint8_t out[MessageSize]);
    uint8_t activate(const uint8_t exchange[kExchange], uint8_t out[MessageSize]);
    void message(Type type, const uint8_t exchange[kExchange], uint8_t out[MessageSize]) const;
};

// Bounded, allocation-free framing for six-byte OTA payloads. Full-resolution
// packets use the same envelope; the adapter must clear unused bytes and apply
// the existing outer CRC. Only a fully authenticated message may change state.
class MurmurSessionAssembler {
public:
    static constexpr size_t FrameSize = 6;
    static constexpr size_t WireSize = 55; // up to 11 fragments of 5 bytes
    MurmurSessionAssembler();
    // The wire leaves out transcript bytes the receiver already holds: HELLO takes
    // 10 fragments, REPLY 11, CONFIRM and READY 4. pack() returns the fragment
    // count; unpack() restores the message layout with those bytes zero.
    static uint8_t pack(const uint8_t message[MurmurSession::MessageSize], uint8_t wire[WireSize]);
    // The transfer ID MurmurLink sends a packed message under: four bits of its
    // tag, so a message sent again keeps its ID and a different one rarely shares it.
    static uint8_t transferId(const uint8_t wire[WireSize]);
    static void unpack(const uint8_t wire[WireSize], uint8_t message[MurmurSession::MessageSize]);
    static uint8_t fragments(uint8_t type); // of a message of this type on the wire
    // Output is unpacked; pass it to MurmurSession::receiveFramed().
    bool receive(const uint8_t *frame, size_t length,
                 uint8_t out[MurmurSession::MessageSize]);
    // Compare a fragment before receive() updates the stored copy.
    bool matchesFragment(const uint8_t frame[FrameSize]) const;
    // Remaining mod-11 slots from frame0's index to finish an active REPLY
    // that already holds at least five fresh fragments, or 0xFF if none.
    uint8_t stepsToCompleteReply(uint8_t frame0) const;
    // The session used the message receive() returned last: its slot may be reused.
    void used();
private:
    // Per fragment: the copy in use, one other copy, and a balance between them.
    struct Slot {
        uint8_t data[WireSize], alt[WireSize];
        int8_t balance[11];
        uint16_t have, fresh; // have a copy, received since the last delivery
        uint8_t id, votes;
        bool used;
    };
    static constexpr uint8_t kVotes = 4;
    Slot slots_[2]; // two messages assembled at once
    uint8_t last_ = 2; // the slot receive() delivered last (2: none)
};

class MurmurSessionFrames : public MurmurSessionAssembler {
public:
    MurmurSessionFrames();
    void queue(const uint8_t message[MurmurSession::MessageSize]);
    bool next(uint8_t out[FrameSize]);
private:
    uint8_t outgoing_[WireSize];
    uint8_t sendId_, cursor_, count_, pass_;
    bool haveOutgoing_, sending_;
};

// RFC 5869 extract/expand, fixed to SHA-256 and one output block (32 bytes).
// Internal protocol helper exposed for independent RFC known-answer tests.
void murmur_hkdf_sha256_32(const uint8_t *salt, size_t saltLength,
                          const uint8_t *ikm, size_t ikmLength,
                          const uint8_t *info, size_t infoLength, uint8_t out[32]);
#endif
