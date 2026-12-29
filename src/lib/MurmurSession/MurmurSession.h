#pragma once

#if defined(MURMUR_ENCRYPT)
#include <stddef.h>
#include <stdint.h>

// Protocol core; MurmurLink adapts it to the production radio path.
// Call from the main loop, never an ISR. Random must provide 16 fresh CSPRNG
// bytes per call and return false on failure. Deterministic test RNGs are not
// suitable for firmware. A single instance must not be used concurrently.
class MurmurSession {
public:
    // The TX has one key for its packets, for all RXs. The first RX makes it together with the TX, from the
    // challenges of their exchange. Any other one gets it with a longer CONFIRM (GRANT), masked. Both end with
    // the grant: that masked key or zeros, the count of the TX's latest packet, and flags.
    static constexpr size_t GrantSize = 21, MessageSize = 50 + GrantSize;
    using Random = bool (*)(void *context, uint8_t out[16]);
    enum Result : uint8_t { Ignored = 0, Send = 1, Activated = 2, EntropyFailed = 4, NewUplink = 8 };

    // receiver: RX only, its ID (receiverId()). Without one it has another random ID in every exchange and
    // only answers a HELLO for any RX.
    MurmurSession(bool isTx, const uint8_t master[16], Random random, void *context, uint32_t receiver = 0);
    ~MurmurSession();
    MurmurSession(const MurmurSession &) = delete;
    MurmurSession &operator=(const MurmurSession &) = delete;

    // Tells receivers with the same key apart. Made from the chip's address. The lower half, the short ID, is
    // enough to call an RX. It is never 0.
    static uint32_t receiverId(const uint8_t master[16], const void *chip, size_t length);

    // TX starts/restarts a pending handshake without discarding an active key. Only the
    // RX with the short ID in `to` answers, or any RX if it is 0.
    // Results are bit flags; reset data counters ONLY on Activated.
    uint8_t start(uint8_t out[MessageSize], uint16_t to = 0);
    uint32_t peer() const; // TX: the RX that answered the latest HELLO
    static uint32_t sender(const uint8_t reply[MessageSize]); // the RX that a REPLY claims to be from
    static bool keyless(const uint8_t reply[MessageSize]); // whether that RX says that it has no keys at all
    static bool alone(const uint8_t reply[MessageSize]); // or that it had some, and has met no other RX since then
    void meet() { met_ = true; } // RX: a GRANT was for another one
    bool met() const { return met_; } // RX: there is another one
    uint16_t receiver() const { return receiver_; } // RX: own short ID, 0 for none
    bool called() const { return called_; } // RX: the HELLO that it has answered last was for this RX alone
    uint8_t receive(const uint8_t *message, size_t length, uint8_t out[MessageSize]);
    // For a message from MurmurSessionFrames: fills the transcript bytes the
    // wire omits (the receiver's own challenges) before the usual checks.
    uint8_t receiveFramed(const uint8_t message[MessageSize], uint8_t out[MessageSize]);
    bool retry(uint8_t out[MessageSize]) const;
    // Current time in ms, for the age of a displaced exchange (RX). Without calls,
    // every exchange counts as new.
    void tick(uint32_t now) { now_ = now; }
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
    enum Phase : uint8_t { Idle, HelloSent, ReplySent, ConfirmSent, Established };
    enum Type : uint8_t { Hello = 1, Reply = 2, Confirm = 3, Ready = 4, Grant = 5 };
    bool isTx_, active_, haveNonce_, haveSpare_;
    Phase phase_;
    const uint32_t receiver_;
    Random random_;
    void *randomContext_;
    uint8_t master_[16], lastNonce_[16];
    uint8_t pending_[32], completed_[32]; // TX challenge || RX challenge
    uint8_t spare_[32]; // RX: the exchange the latest new HELLO displaced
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
    Type confirm_ = Confirm; // TX: or Grant, for this exchange
    void derive(const char *domain, size_t length, uint8_t key[16]) const;

    bool fresh(uint8_t out[16]);
    void message(Type type, const uint8_t transcript[32], uint8_t out[MessageSize]) const;
    void activate();
};

// Bounded, allocation-free framing for six-byte OTA payloads. Full-resolution
// packets use the same envelope; the adapter must clear unused bytes and apply
// the existing outer CRC. Only a fully authenticated message may change state.
class MurmurSessionFrames {
public:
    static constexpr size_t FrameSize = 6;
    MurmurSessionFrames();
    // The wire leaves out transcript bytes the receiver already holds: HELLO
    // and REPLY take 7 fragments, CONFIRM and READY 4 and GRANT 8. pack() returns the
    // fragment count; unpack() restores the whole layout with those bytes zero.
    static uint8_t pack(const uint8_t message[MurmurSession::MessageSize], uint8_t wire[50]);
    static void unpack(const uint8_t wire[50], uint8_t message[MurmurSession::MessageSize]);
    static uint8_t fragments(uint8_t type); // of a message of this type on the wire
    void queue(const uint8_t message[MurmurSession::MessageSize]);
    bool next(uint8_t out[FrameSize]);
    // Output is unpacked; pass it to MurmurSession::receiveFramed().
    bool receive(const uint8_t *frame, size_t length,
                 uint8_t out[MurmurSession::MessageSize]);
    // The session used the message receive() returned last: its slot may be reused.
    void used();
    // Forget all messages that are not complete.
    void clear();
    // The last frame was a fragment, and another one of its message is here too. Noise that passed
    // the CRC seldom does that.
    bool fits() const { return fits_; }
private:
    // Per fragment: the copy in use, one other copy, and a balance between them.
    struct Slot {
        uint8_t data[50], alt[50];
        int8_t balance[10];
        uint16_t have, fresh; // have a copy, received since the last delivery
        uint8_t id, votes;
        uint8_t age; // frames of other messages since the last one of this message
        bool used;
    };
    static constexpr uint8_t kVotes = 4, kOld = 8; // kOld: more than the fragments of a HELLO or a REPLY
    uint8_t outgoing_[50];
    Slot slots_[2]; // two messages assembled at once
    uint8_t last_ = 2; // the slot receive() delivered last (2: none)
    uint8_t sendId_, cursor_, count_, pass_;
    bool haveOutgoing_, sending_, fits_ = false;
};

// RFC 5869 extract/expand, fixed to SHA-256 and one output block (32 bytes).
// Internal protocol helper exposed for independent RFC known-answer tests.
void murmur_hkdf_sha256_32(const uint8_t *salt, size_t saltLength,
                          const uint8_t *ikm, size_t ikmLength,
                          const uint8_t *info, size_t infoLength, uint8_t out[32]);
#endif
