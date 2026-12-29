#pragma once
#if defined(MURMUR_ENCRYPT)
#include "targets.h"
#include "MurmurSession.h"

// Main-loop handshake with bounded ISR mailboxes. Call begin/poll only from the
// loop task. The radio ISR may call receive/takeFrame/authenticated/ready.
class MurmurLink {
public:
    using Install = void (*)(const uint8_t up[16], const uint8_t down[16]);
    using Invalidate = void (*)();
    MurmurLink(bool tx, const uint8_t key[16], MurmurSession::Random random,
               void *context, Install install, Invalidate invalidate);
    // What poll() took in, if it shows that the peer is there and in step with us. Message: a whole one that
    // an exchange can use, so it has a valid tag. Fragment: one that fits others of the same message.
    enum Heard : uint8_t { Nothing, Fragment, Message };
    Heard poll(uint32_t now);
    void ICACHE_RAM_ATTR receive(const uint8_t frame[6]);
    bool ICACHE_RAM_ATTR takeFrame(uint8_t frame[6]);
    // The envelope for a slot with nothing to send. From an RX it asks for keys. It also says which fragments
    // of the peer's message have come in, so that the peer sends the missing ones first.
    void ICACHE_RAM_ATTR idleFrame(uint8_t frame[6]) const;
    void ICACHE_RAM_ATTR authenticated();
    bool ICACHE_RAM_ATTR ready() const;
    bool ICACHE_RAM_ATTR hasAuthenticatedData() const;
    void ICACHE_RAM_ATTR requestRestart();
#if defined(TARGET_NATIVE)
    // Host builds (tests, simulator) give each poll a fixed amount of X25519 work,
    // in field multiplications, in place of a time slice. 0xFFFF: finish it at once.
    void setWorkPerPoll(uint16_t ops) { workOps_ = ops; }
#endif
private:
    MurmurSession session_;
    MurmurSessionFrames assembler_;
    Install install_;
    Invalidate invalidate_;
    bool tx_;
    enum class StartState : uint8_t { Initial, Pending, Done };
    StartState startState_ = StartState::Initial;
    bool haveData_ = false, healthy_ = false, ready_ = false, goodData_ = false, restart_ = false;
    bool probing_ = false; // TX: new handshake pending while the current keys stay in use
    bool noEntropy_ = false; // TX: the last start got no key pair; retry after 10 s
    bool output_ = false;
    uint8_t outgoing_[MurmurSessionFrames::WireSize] = {}, incoming_[8][6] = {}; // outgoing_: the packed message
    uint8_t id_ = 0, cursor_ = 0, fragments_ = 10, head_ = 0, count_ = 0, sparse_ = 0, idle_ = 0;
    uint8_t idleRun_ = 0; // idle envelopes since the last handshake fragment from the peer
    // TX: since the last publish, authenticated downlink or finished exchange, whole
    // messages arrived that no exchange of ours expects: one after a second without
    // authenticated downlink, or kStrayMessages after our CONFIRM.
    bool stray_ = false;
    uint8_t strayRun_ = 0; // fragments in such messages after our CONFIRM, with none of ours between
    uint8_t strayMessages_ = 0; // such messages since our CONFIRM went out
    static constexpr uint8_t kStrayMessages = 2;
    // Idle envelopes in a row after CONFIRM that mean the RX lost the handshake:
    // 160 ms at 200Hz with TLM 1:2, 1.3 s at 25Hz.
    static constexpr uint8_t kLostIdleRun = 16;
    // Fragments in whole messages of other exchanges after CONFIRM that mean the same,
    // when no message of ours came between them. Twice the idle run, because our own
    // messages may be arriving in pieces meanwhile.
    static constexpr uint8_t kLostStrayRun = 32;
    // TX: time CONFIRM and READY get before the 10 s retry once the RX answers a
    // HELLO, however long the HELLO took. Both cross several times in 3 s at 25Hz.
    static constexpr uint32_t kConfirmWindow = 3000;
    uint32_t lastGood_ = 0, lastStart_ = 0;
    // TX: a probe is due but its key pair is still being computed. It stays due,
    // and the exchange the probe replaces is no longer sent.
    bool pairWait_ = false;
    uint8_t lateReply_ = 0; // next expected fragment (ID and index), zero when idle
    // Fragments that have come in, as in MurmurSessionFrames::got(): of the peer's message, and of ours.
    // Nothing vouches for what the peer says. So it counts for one round, and even then one frame in seven
    // takes all the fragments in turn: none of them is held back for good.
    uint16_t got_ = 0, peerGot_ = 0;
    uint8_t skip_ = 0; // for so many more frames, leave out what the peer has
    uint8_t turn_ = 0; // frames since the last one in turn, plus eight times the next fragment in turn
    bool told_ = false; // the last slot said what has come in
    // A REPLY to an earlier HELLO is of no use, so the TX doesn't spend slots of the new HELLO on it.
    uint8_t oldReply_ = 0xFF; // its ID
    uint8_t unsent_ = 0; // fragments of our message that haven't gone out yet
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
    void apply(uint8_t result, const uint8_t out[MurmurSession::MessageSize], uint32_t now);
    void publish(const uint8_t message[MurmurSession::MessageSize]);
};

// Seed once at the very beginning of setup, before ADC, WiFi and devices init.
// Random values thereafter come from a boot-seeded HMAC PRF that replaces its
// seed with every output.
void MurmurEntropyInit();
bool MurmurRandom(void *, uint8_t out[16]);
#endif
