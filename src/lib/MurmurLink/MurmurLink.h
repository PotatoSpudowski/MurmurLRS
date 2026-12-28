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
    void ICACHE_RAM_ATTR authenticated();
    bool ICACHE_RAM_ATTR ready() const;
    bool ICACHE_RAM_ATTR hasAuthenticatedData() const;
    void ICACHE_RAM_ATTR requestRestart();
private:
    MurmurSession session_;
    MurmurSessionFrames assembler_;
    Install install_;
    Invalidate invalidate_;
    bool tx_, started_ = false;
    bool haveData_ = false, healthy_ = false, ready_ = false, goodData_ = false, restart_ = false;
    bool probing_ = false; // TX: new handshake pending while the current keys stay in use
    bool noEntropy_ = false; // TX: the last start got no challenge; retry after 10 s
    bool output_ = false;
    uint8_t outgoing_[50] = {}, incoming_[8][6] = {}; // outgoing_ holds the packed message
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
    uint32_t lastGood_ = 0, lastStart_ = 0;
    void publish(const uint8_t message[50]);
};

// Seed once at the very beginning of setup, before ADC, WiFi and devices init.
// Challenge generation thereafter uses a boot-seeded HMAC counter PRF.
void MurmurEntropyInit();
bool MurmurRandom(void *, uint8_t out[16]);
#endif
