#include "MurmurLink.h"
#if defined(MURMUR_ENCRYPT)
#include "MurmurLock.h"
#include <string.h>
#include "vendor/Crypto.h"
#if defined(PLATFORM_ESP32)
portMUX_TYPE murmurMux = portMUX_INITIALIZER_UNLOCKED;
#endif

MurmurLink::MurmurLink(bool tx, const uint8_t key[16], MurmurSession::Random random,
                     void *context, Install install, Invalidate invalidate)
    : session_(tx, key, random, context), install_(install), invalidate_(invalidate), tx_(tx) {}

void MurmurLink::publish(const uint8_t message[50])
{
    MurmurLock lock;
    if (!output_ || memcmp(message, outgoing_, 50)) {
        memcpy(outgoing_, message, 50);
        id_ = (id_ + 1) & 15;
        cursor_ = 0;
        stray_ = false;
    }
    output_ = true;
}

void ICACHE_RAM_ATTR MurmurLink::receive(const uint8_t frame[6])
{
    MurmurLock lock;
    // A peer without keys fills its slots with idle envelopes (index 15).
    if ((frame[0] & 15) == 15 && idle_ < 255) ++idle_;
    if ((frame[0] & 15) >= 10) return;
    if (count_ == 8) return; // Drop whole frames on overflow; sender cycles them.
    memcpy(incoming_[(head_ + count_) % 8], frame, 6);
    ++count_;
}

bool ICACHE_RAM_ATTR MurmurLink::takeFrame(uint8_t frame[6])
{
    MurmurLock lock;
    // While carrying valid traffic, a replayed HELLO must not monopolize TLM.
    if (!output_ || (healthy_ && outgoing_[1] == 2 && (++sparse_ & 15))) return false;
    // While probing, HELLO takes every other uplink slot so RC keeps flowing on the
    // current keys. The TLM 1:2 boost also halves uplink, so RC gets about a quarter.
    if (probing_ && outgoing_[1] == 1 && (++sparse_ & 1)) return false;
    // Rotate the first fragment on each pass. A periodic RF loss or slow main
    // loop must not discard the same fragment forever on every retransmission.
    const uint8_t index = (cursor_ % 10 + cursor_ / 10) % 10;
    frame[0] = (id_ << 4) | index;
    memcpy(frame + 1, outgoing_ + index * 5, 5);
    cursor_ = (cursor_ + 1) % 100;
    return true;
}

void ICACHE_RAM_ATTR MurmurLink::authenticated()
{
    MurmurLock lock;
    goodData_ = true;
    haveData_ = true;
    idle_ = 0;
    stray_ = false;
    // Valid uplink proves TX received READY. Stop repeating READY only then.
    // It also means the TX still uses our keys, so a REPLY to a probe is not needed.
    if (!tx_ && output_ && (outgoing_[1] == 4 || outgoing_[1] == 2)) output_ = false;
}

bool ICACHE_RAM_ATTR MurmurLink::ready() const
{
    MurmurLock lock;
    return ready_ && !probing_;
}

bool ICACHE_RAM_ATTR MurmurLink::hasAuthenticatedData() const
{
    MurmurLock lock;
    return ready_ && haveData_;
}

void ICACHE_RAM_ATTR MurmurLink::requestRestart()
{
    MurmurLock lock;
    restart_ = true;
    ready_ = false;
}

void MurmurLink::poll(uint32_t now)
{
    bool restart, ready, probing, stray;
    uint8_t idle;
    {
        MurmurLock lock;
        if (goodData_) { lastGood_ = now; goodData_ = false; }
        restart = restart_;
        restart_ = false;
        ready = ready_;
        idle = idle_;
        stray = stray_;
        healthy_ = ready_ && now - lastGood_ < 1000;
        // Authenticated downlink before any REPLY proves the RX still has keys.
        if (probing_ && healthy_ && outgoing_[1] == 1) probing_ = output_ = false;
        probing = probing_;
    }
    uint8_t out[50];
    // Telemetry loss alone keeps the session, like stock ELRS keeps sending RC.
    // Idle envelopes (a keyless RX, e.g. after a reboot) with no authenticated
    // downlink only start a probe: they carry no authentication, so the current keys
    // stay in use until the RX answers a fresh HELLO with an authenticated REPLY.
    // An RX busy with an exchange we are not part of sends no idle envelopes, so its
    // messages start a probe too.
    const bool probe = ready && (idle || stray) && now - lastGood_ >= 1000 &&
                       (!probing || now - lastStart_ >= 10000);
    if (tx_ && (!started_ || restart || probe || (!ready && now - lastStart_ >= 10000))) {
        {
            MurmurLock lock;
            if (!probe) { ready_ = false; invalidate_(); }
            probing_ = probe;
            output_ = false;
        }
        uint8_t result = session_.start(out);
        started_ = true;
        lastStart_ = now;
        if (result & MurmurSession::Send) publish(out);
        // No entropy for a probe: keep the session as it is and retry in 10 s.
        else if (probe) { MurmurLock lock; probing_ = false; }
    } else if (restart) {
        MurmurLock lock;
        invalidate_();
    }

    // At most one received frame per loop, and therefore at most one HMAC
    // exchange step. An unauthenticated RF flood cannot make an unbounded loop.
    uint8_t frame[6], message[50];
    {
        MurmurLock lock;
        if (!count_) return;
        memcpy(frame, incoming_[head_], 6);
        head_ = (head_ + 1) % 8;
        --count_;
    }
    if (!assembler_.receive(frame, 6, message)) return;
    // A REPLY after authenticated downlink cancelled the probe is stale: the RX kept its keys.
    // A REPLY without authenticated downlink for a second: the RX may have rebooted
    // into an exchange we are not part of, even one for our own cancelled HELLO. Note
    // it, so the next poll starts a fresh probe. (A rebooted RX sends idle envelopes
    // or REPLY; READY needs our CONFIRM.) A needless probe keeps the keys and RC.
    {
        MurmurLock lock;
        if (tx_ && ready_ && !probing_) {
            if (message[1] == 2 && !goodData_ && now - lastGood_ >= 1000) stray_ = true; // 2: REPLY
            return;
        }
    }
    const uint8_t result = session_.receive(message, sizeof(message), out);
    if (result & MurmurSession::Activated) {
        uint8_t up[16], down[16];
        session_.getKeys(up, down);
        {
            MurmurLock lock;
            install_(up, down);
            ready_ = true;
            probing_ = false;
            output_ = false;
            goodData_ = false;
            haveData_ = false;
            idle_ = 0;
            lastGood_ = now;
        }
        clean(up); clean(down);
    }
    if (result & MurmurSession::Send) publish(out);
}
#endif
