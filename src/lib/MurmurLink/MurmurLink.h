#pragma once
#if defined(MURMUR_ENCRYPT)
#include "targets.h"
#include "MurmurSession.h"

// For what interrupts call only when a handshake frame comes in or goes out. The ESP32 TX has hardly any instruction
// RAM left, so there it is in flash, like the cipher. That is safe: the interrupts are off while flash is being
// written, because they are registered without ESP_INTR_FLAG_IRAM.
#if defined(TARGET_TX) && defined(PLATFORM_ESP32)
#define MURMUR_HANDSHAKE_ATTR
#else
#define MURMUR_HANDSHAKE_ATTR ICACHE_RAM_ATTR
#endif

// Main-loop handshake with bounded ISR mailboxes. Call begin/poll only from the
// loop task. The ISRs hold the lock when they call receive/takeFrame/authenticated/requestRestart/sync. What only
// reads flags needs no lock, because the ISRs run on the core of the loop task.
//
// Every RX with the phrase can read the TX's packets. The first one makes their key together with the TX, and any
// other one gets that key in its own exchange. So an exchange with one RX takes nothing away from another.
// Telemetry has a key per RX, and one RX at a time sends it.
class MurmurLink {
public:
    // up, down: nullptr if that key stays as it is. count: of the latest packet of the TX
    using Install = void (*)(const uint8_t *up, const uint8_t *down, uint32_t count);
    using Invalidate = void (*)();
    MurmurLink(bool tx, const uint8_t key[16], MurmurSession::Random random,
               void *context, Install install, Invalidate invalidate, uint32_t receiver = 0);
    // What poll() took in, if it shows that the peer is there and in step with us. Message: a whole one that
    // an exchange can use, so it has a valid tag. Fragment: one that fits others of the same message.
    // Envelope: the TX has said which RX has the telemetry.
    enum Heard : uint8_t { Nothing, Envelope, Fragment, Message };
    // count: TX only, of its latest packet
    Heard poll(uint32_t now, uint32_t count = 0);
    void MURMUR_HANDSHAKE_ATTR receive(const uint8_t frame[6]);
    // part: a bit for what only this slot and few others carry of the RC data (a switch), 0 if they are all the same
    bool ICACHE_RAM_ATTR takeFrame(uint8_t frame[6], uint8_t part = 0);
    void ICACHE_RAM_ATTR authenticated();
    bool ready() const; // not for ISRs
    // The envelope for a slot with nothing to send. From an RX it asks for an exchange. It also says which fragments
    // of the peer's message have come in, so that the peer sends the missing ones first.
    void MURMUR_HANDSHAKE_ATTR idleFrame(uint8_t frame[6]) const;
    // Once per telemetry slot. RX: whether it is ours. TX: whether the RX with the telemetry has to send.
    // slot: its number, the same at both ends. many: the ratio is 1:2, as in an exchange
    bool ICACHE_RAM_ATTR useSlot(uint8_t slot, bool many = true);

    // ISRs call these, too, so they become part of their callers and are in the same memory.
    // RX: a SYNC came in, TX: one goes out. The next odd telemetry slot is for an RX without keys, so that it can
    // ask for them after the SYNC that it has waited for, also when another RX has the telemetry.
    __attribute__((always_inline)) void sync() { if (!tx_) heard_ = true; free_ = true; }
    __attribute__((always_inline)) void requestRestart() { restart_ = true; ready_ = false; }
    __attribute__((always_inline)) bool hasAuthenticatedData() const { return ready_ && haveData_; }
    // The peer can read our packets
    __attribute__((always_inline)) bool sendsData() const { return tx_ ? shared_ : !asks(); }
    // An exchange needs many telemetry slots
    __attribute__((always_inline)) bool busy() const { return output_ || (tx_ ? !ready_ || waits_ : asks()); }
    // RX: it can't read the TX's packets, or is in an exchange
    __attribute__((always_inline)) bool needsKey() const { return !ready_ || wrongKeys_ || output_; }
    // TX: an RX that we don't hear may be waiting for us
    __attribute__((always_inline)) bool company() const { return tx_ && shared_ && (others_ || recent_); }
    // TX: there is more than one RX, so one that we don't hear may be flying
    __attribute__((always_inline)) bool several() const { return tx_ && others_; }
    // TX: it has just started, so other RXs may still need its new key
    __attribute__((always_inline)) bool fresh() const { return tx_ && sharing_; }
#if defined(TARGET_NATIVE)
    // Host builds (tests, simulator) give each poll a fixed amount of X25519 work,
    // in field multiplications, in place of a time slice. 0xFFFF: finish it at once.
    void setWorkPerPoll(uint16_t ops) { workOps_ = ops; }
#endif
private:
    MurmurSession session_;
    MurmurSessionAssembler assembler_;
    Install install_;
    Invalidate invalidate_;
    // A firmware is one end only. As a constant, this leaves the code of the other end out of it. That matters on the
    // ESP32, where the TX has hardly any instruction RAM left.
#if defined(TARGET_NATIVE)
    const bool tx_;
#elif defined(TARGET_TX)
    static constexpr bool tx_ = true;
#else
    static constexpr bool tx_ = false;
#endif
    bool started_ = false;
    bool haveData_ = false, healthy_ = false, ready_ = false, goodData_ = false, restart_ = false;
    bool noEntropy_ = false; // TX: the last start got no key pair; retry after 10 s
    bool waits_ = false; // TX: the key pair for the next HELLO is still being computed
    bool output_ = false; // a message goes out
    uint8_t outgoing_[MurmurSessionAssembler::WireSize] = {}, incoming_[8][6] = {}; // outgoing_: the packed message
    uint8_t id_ = 0, cursor_ = 0, fragments_ = 10, head_ = 0, count_ = 0, sparse_ = 0;
    uint8_t pass_ = 0; // fragments left of the first pass
    uint8_t taken_ = 0; // parts of the RC data that had to give way to a frame last time
    uint8_t idleRun_ = 0; // idle envelopes since the last handshake fragment from the peer
    uint8_t strays_ = 0; // fragments of whole messages after our CONFIRM that this exchange can't use
    static constexpr uint8_t kLostIdleRun = 4, kLostStrays = 13; // more than fit between two REPLYs of the RX
    uint32_t lastGood_ = 0, lastStart_ = 0, lastHeard_ = 0, lastTold_ = 0, lastDone_ = 0;
    bool heard_ = false; // since the last poll: TX: the RX in the exchange, RX: the TX
    uint32_t mine_ = 0; // the tag of our telemetry key (TX: of the one that it reads)
    uint8_t stranger_ = 16; // the transfer ID of a message that is not for us (16: none)
    bool free_ = false; // the next odd telemetry slot
    bool wasFree_ = false; // since the last poll
    uint32_t now_ = 0, lastFree_ = 0;
    // An envelope of the TX has the same effect as a SYNC, if SYNCs are rare at this packet rate
    bool freeIsDue() const { return now_ - lastFree_ >= 1000; }
    // There is more than one RX: another one may have the key of the TX's packets, or may still need it. From then on
    // every other telemetry slot is free, and the TX makes them more frequent.
    bool others_ = false;
    // The same for some time after a start of the TX, because the RX that it has found may not be the only one. Another
    // one that was connected before first has to notice the start, and it may be hard to hear.
    bool sharing_ = false;
    uint32_t sharedAt_ = 0;
    static constexpr uint32_t kShare = 30000;

    // TX
    bool shared_ = false; // an RX may have the key of our packets
    bool offered_ = false; // the RX that we sent it to last has not answered yet
    bool share_ = false; // what the first CONFIRM since our start has told its RX
    bool recent_ = false; // the last exchange ended less than a minute ago
    uint32_t owner_ = 0; // the RX whose telemetry we read
    uint16_t callee_ = 0; // short ID of the one in the exchange, 0: any
    uint16_t asker_ = 0; // and of one that asks for an exchange
    bool asks_ = false;
    uint8_t tell_ = 0;
    bool silent_ = true; // we don't hear the owner any more: another RX may have the telemetry
    // kRetry: from the last message of an exchange on, like the retry of a start without a challenge
    static constexpr uint32_t kRetry = 10000, kCallTimeout = 2000, kPause = 1000, kKeepTelemetry = 6000,
                              kRecent = 60000;
    uint32_t lastFragment_ = 0;
    uint8_t whole_ = 16; // ID of a message that was whole already: its fragments don't put off the retry. 16: none
    bool retryIsDue(uint32_t now) const;
    bool paused_ = false; // after a call without an answer
    uint32_t pausedAt_ = 0;

    // RX
    bool quiet_ = false; // another RX has the telemetry
    bool asking_ = false; // the TX hears nobody and doesn't have our telemetry key
    bool wrongKeys_ = false; // the TX has restarted
    uint8_t hush_ = 0; // telemetry slots to leave free, because the TX talks to another RX
    bool told_ = false; // an envelope came in: we are in step with the TX
    uint8_t run_ = 0; // valid packets since the last fragment
    static constexpr uint8_t kReadyRun = 4;
    // RXs that are equally strong at the TX drown each other out when they ask at the same time, or their fragments get
    // mixed up. So one that has asked in vain for some time leaves out every fourth envelope at random, and with a REPLY
    // every fourth block of slots. All RXs count the slots in the same way: whoever is left alone gets a whole block,
    // and the eleven fragments fit into it. When there are few slots, the TX is not in an exchange with us: a block would
    // take seconds, and any fragment makes the TX call us. So it is single slots then. An RX that has met no other one
    // leaves out half as much: if it is alone and just hard to hear, this only costs time. But three that have never got
    // through can't know of each other either, so this ends after sixteen times as long. Never two rests in a row: an RX
    // that is alone would be silent for seconds, and of two RXs one is left alone sooner.
    static constexpr uint8_t kBlock = 16; // a power of two
    static constexpr uint8_t kVainEnvelopes = 4, kVainFragments = 44, kLongVain = 16;
    uint16_t vain_ = 0; // slots in which we have asked, up to kLongVain * kVainFragments
    bool rest_ = false;
    uint32_t dice_;
    bool rests(uint8_t slot, bool many);
    __attribute__((always_inline)) void startPass(uint8_t fragments);

    // Fragments that have come in, as in MurmurSessionAssembler::got(): of the peer's message, and of ours.
    // Nothing vouches for what the peer says. So it counts for one round, and even then one frame in seven
    // takes all the fragments in turn: none of them is held back for good.
    uint16_t got_ = 0, peerGot_ = 0;
    uint16_t sent_ = 0; // fragments of our message that have gone out
    uint8_t skip_ = 0; // for so many more frames, leave out what the peer has
    uint8_t turn_ = 0; // frames since the last one in turn, plus eight times the next fragment in turn
    bool hinted_ = false; // the last slot said what has come in
    // A REPLY to an earlier HELLO is of no use, so the TX doesn't spend slots of the new HELLO on it.
    uint8_t oldReply_ = 16; // its ID (16: none)
    void MURMUR_HANDSHAKE_ATTR peerHas(const uint8_t frame[6]);

    // Envelope: 15, then from an RX its short ID, and from the TX the tag of the telemetry key that it reads, with
    // these flags above it. The last two bytes say which fragments have come in.
    static constexpr uint8_t kFromTx = 0x80, kSilent = 0x40;
    __attribute__((always_inline)) bool nextFrame(uint8_t frame[6], bool again);
    bool asks() const { return !ready_ || asking_ || wrongKeys_; } // RX
    bool confirms() const { return output_ && (outgoing_[1] == 3 || outgoing_[1] == 5); } // TX: CONFIRM or GRANT
    bool pollTx(uint32_t now);
    void pollRx(uint32_t now);
    void call(uint32_t now, uint16_t to, bool renew);
    void offer(uint32_t count);
    void publish(const uint8_t message[MurmurSession::MessageSize]);
    uint16_t ids_[4] = {}; // of our latest messages: twelve bits of the tag, then the transfer ID (0: none)
    uint8_t nextId_ = 0; // the oldest of them
    uint8_t transferId(const uint8_t wire[MurmurSessionAssembler::WireSize]);
    void finished(uint32_t now, bool newUplink);
    void apply(uint8_t result, const uint8_t out[MurmurSession::MessageSize], uint32_t now);

    // X25519 work per loop: about 0.2 ms, one ladder step at a time (one step takes
    // about that long on ESP8285 at 160 MHz, a fraction of it on ESP32).
    static constexpr uint16_t kSliceOps = 10;
    static constexpr uint32_t kSliceUs = 200;
#if defined(TARGET_NATIVE)
#if !defined(MURMUR_NATIVE_WORK_PER_POLL)
#define MURMUR_NATIVE_WORK_PER_POLL 0xFFFF // a simulator may model a slower CPU
#endif
    uint16_t workOps_ = MURMUR_NATIVE_WORK_PER_POLL;
#endif
    uint8_t work(uint8_t out[MurmurSession::MessageSize]);
};

// Seed once at the very beginning of setup, before ADC, WiFi and devices init.
// Random values thereafter come from a boot-seeded HMAC PRF that replaces its
// seed with every output.
void MurmurEntropyInit();
bool MurmurRandom(void *, uint8_t out[16]);
#endif
