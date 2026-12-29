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
    // The TX has one key for its packets, for all RXs. The first RX makes it together with the TX, in their
    // exchange. Any other one gets it with a longer CONFIRM (GRANT), masked. Both end with the grant: that masked
    // key or zeros, the count of the TX's latest packet, and flags.
    static constexpr size_t GrantSize = 21, MessageSize = 87 + GrantSize;
    using Random = bool (*)(void *context, uint8_t out[16]);
    enum Result : uint8_t { Ignored = 0, Send = 1, Activated = 2, EntropyFailed = 4, Busy = 8, NewUplink = 16 };

    // receiver: RX only, its ID (receiverId()). Without one it only answers a HELLO for any RX.
    MurmurSession(bool isTx, const uint8_t master[16], Random random, void *context, uint32_t receiver = 0);
    ~MurmurSession();
    MurmurSession(const MurmurSession &) = delete;
    MurmurSession &operator=(const MurmurSession &) = delete;

    // Tells receivers with the same key apart. Made from the chip's address. The lower half, the short ID, is
    // enough to call an RX. It is never 0.
    static uint32_t receiverId(const uint8_t master[16], const void *chip, size_t length);

    // TX starts/restarts a pending handshake without discarding an active key. Only the
    // RX with the short ID in `to` answers, or any RX if it is 0.
    // Busy: its key pair is still being computed by work(); call start() again.
    // From receive(), Busy means a valid message waits for a computation: work()
    // gives the answer to it later, except for a HELLO, which has to come again.
    // Results are bit flags; reset data counters ONLY on Activated.
    uint8_t start(uint8_t out[MessageSize], uint16_t to = 0);
    // TX abandons a pending handshake (e.g. a cancelled probe), erasing its
    // ephemeral state while keeping the active traffic keys.
    void cancel();
    static uint32_t sender(const uint8_t reply[MessageSize]); // the RX that a REPLY claims to be from
    uint16_t receiver() const { return receiver_; } // RX: own short ID, 0 for none
    bool called() const { return called_; } // RX: the HELLO that it has answered last was for this RX alone
    void meet() { met_ = true; } // RX: a GRANT was for another one
    bool met() const { return met_; } // RX: there is another one
    uint8_t receive(const uint8_t *message, size_t length, uint8_t out[MessageSize]);
    // For a message from MurmurSessionFrames: fills the transcript bytes the
    // wire omits (the receiver's own public keys) before the usual checks.
    uint8_t receiveFramed(const uint8_t message[MessageSize], uint8_t out[MessageSize]);
    bool retry(uint8_t out[MessageSize]) const;
    // Spends about `ops` field multiplications on X25519: the next key pair, or
    // the shared secret of an exchange. Call it on every loop. When the exchange
    // was already confirmed, finishing the shared secret activates it, with the
    // same results receive() gives (READY to send on the RX). On the TX it ends
    // with the answer to a REPLY, which needs the shared secret.
    uint8_t work(uint16_t ops, uint8_t out[MessageSize]);
    // work() has something to compute.
    bool busy() const;
    // TX: a REPLY waits for work(). About the RX that has sent it, or the one that a HELLO is for:
    bool answers() const { return phase_ == Answering; }
    uint32_t peer() const;
    bool keyless() const; // whether it says that it has no keys at all
    bool alone() const; // or that it had some, and has met no other RX since then
    // Current time in ms, for the age of a displaced exchange (RX). Without calls,
    // every exchange counts as new.
    void tick(uint32_t now) {
        now_ = now;
        if (haveSpare_ && now_ - spareAt_ >= kSpareMs) haveSpare_ = false;
    }
    // What a CONFIRM or GRANT says besides the key
    enum Flags : uint8_t {
        Mute = 1,    // another RX has the telemetry
        Share = 2,   // others may be waiting for the key
        Several = 4, // there are others
    };
    bool says(Flags flag) const { return grant_[GrantSize - 1] & flag; }
    // TX: for the next CONFIRM: the count of the latest packet, the flags, and whether this exchange makes a new key
    // for our packets. It stays the same when it goes out again, so that its fragments add up.
    void offer(uint32_t count, uint8_t flags, bool renew) { count_ = count; flags_ = flags; renew_ = renew; }
    void getUplink(uint8_t key[16]) const;
    uint32_t uplinkCount() const { return count_; } // RX: from the CONFIRM. Only later packets are good.
    bool getKeys(uint8_t uplink[16], uint8_t downlink[16]) const;
    bool active() const { return active_; }
    // Whether a READY from MurmurSessionFrames is the active session's. Any other
    // READY comes from an exchange this side dropped.
    bool isCurrentReady(const uint8_t message[MessageSize]) const;
    // Tells the active session's telemetry key from others. TagBits long, never 0
    static constexpr unsigned TagBits = 22;
    uint32_t sessionTag() const;

private:
    // An exchange: TX public key || RX public key || reply number and flags || RX ID
    // (LE32). The RX numbers every new exchange it answers, so a replayed HELLO of an
    // exchange the TX abandoned gets a new number, and its recorded CONFIRM does not match.
    static constexpr size_t kExchange = 69;
    enum Phase : uint8_t { Idle, HelloSent, Answering, ReplySent, ConfirmSent, Established };
    enum Type : uint8_t { Hello = 1, Reply = 2, Confirm = 3, Ready = 4, Grant = 5 };
    // This side's ephemeral key pair. TX: one per start(), in use by that exchange.
    // RX: answers every HELLO until an exchange completes. Erased on completion.
    enum Pair : uint8_t { NoPair, PairReady, PairInUse };
    enum Job : uint8_t { NoJob, PairJob, SharedJob };
    bool isTx_, active_, haveSpare_;
    Phase phase_;
    Pair pair_;
    Job job_;
    // shared_ holds X25519(secret_, peer_). finish_ (RX): the exchange with peer_ is
    // confirmed, so it activates as soon as shared_ is computed. failed_: peer_ is
    // a low-order key that gives no shared secret.
    bool haveShared_, finish_, failed_, noEntropy_;
    const uint32_t receiver_;
    Random random_;
    void *randomContext_;
    uint8_t master_[16];
    uint8_t pending_[kExchange], completed_[kExchange];
    uint8_t spare_[kExchange]; // RX: the exchange the latest new HELLO displaced
    static constexpr uint8_t kMaxReplies = 63; // six bits
    uint8_t replies_ = 0; // RX: exchanges answered with the current key pair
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
    uint8_t grant_[GrantSize];
    uint32_t count_ = 0;
    uint8_t flags_ = 0;
    bool renew_ = true, met_ = false, called_ = false;
    Type confirm_ = Confirm; // or Grant, for this exchange

    bool fresh(uint8_t out[16]);
    bool beginPair();
    void beginShared(const uint8_t peer[32]);
    void speculate(const uint8_t txPublic[32]);
    bool wantPair() const;
    void dropExchange();
    void swapSpare();
    void derive(const char *domain, size_t length, uint8_t key[16]) const;
    uint8_t answer(uint8_t out[MessageSize]);
    uint8_t complete(uint8_t out[MessageSize]);
    uint8_t activate(uint8_t out[MessageSize]);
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
    // 10 fragments, REPLY 11, CONFIRM and READY 4, GRANT 8. pack() returns the fragment
    // count; unpack() restores the message layout with those bytes zero.
    static uint8_t pack(const uint8_t message[MurmurSession::MessageSize], uint8_t wire[WireSize]);
    // The tag in a packed message. No other part of it is different in every REPLY.
    static const uint8_t *tag(const uint8_t wire[WireSize]);
    // The transfer ID for a packed message: four bits of its tag, so a message sent
    // again keeps its ID. MurmurLink takes another one if a message just before has it.
    static uint8_t transferId(const uint8_t wire[WireSize]) { return tag(wire)[0] & 15; }
    static void unpack(const uint8_t wire[WireSize], uint8_t message[MurmurSession::MessageSize]);
    static uint8_t fragments(uint8_t type); // of a message of this type on the wire
    // Output is unpacked; pass it to MurmurSession::receiveFramed().
    bool receive(const uint8_t *frame, size_t length,
                 uint8_t out[MurmurSession::MessageSize]);
    // The session used the message receive() returned last: its slot may be reused.
    void used();
    // Forget all messages that are not complete.
    void clear();
    // The last frame was a fragment, and another one of its message is here too. Noise that passed
    // the CRC seldom does that.
    bool fits() const { return at_ < 2 && (slots_[at_].have & (slots_[at_].have - 1)); }
    // The ID of that fragment's message in the upper four bits, and one bit for each of its fragments that
    // has come in since receive() delivered it last. Zero if there are none.
    uint16_t got() const { return at_ < 2 && slots_[at_].fresh ? slots_[at_].id << 12 | slots_[at_].fresh : 0; }
private:
    // Per fragment: the copy in use, one other copy, and a balance between them.
    struct Slot {
        uint8_t data[WireSize], alt[WireSize];
        int8_t balance[11];
        uint16_t have, fresh; // have a copy, received since the last delivery
        uint8_t id, votes;
        uint8_t age; // frames of other messages since the last one of this message
        bool used;
    };
    static constexpr uint8_t kVotes = 4, kOld = 12; // kOld: more than the fragments of a HELLO or a REPLY
    Slot slots_[2]; // two messages assembled at once
    uint8_t last_ = 2; // the slot receive() delivered last (2: none)
    uint8_t at_ = 2; // the slot that the last frame went into (2: none)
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
