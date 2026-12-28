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
    uint8_t wire[50];
    const uint8_t fragments = MurmurSessionFrames::pack(message, wire);
    MurmurLock lock;
    if (!output_ || memcmp(wire, outgoing_, 50)) {
        memcpy(outgoing_, wire, 50);
        // Take the ID from the message's random bytes: a rebooted sender does not
        // start again at the IDs of its previous session, and a message sent again
        // after another one keeps its ID, so the peer keeps its fragments.
        id_ = wire[2] & 15;
        // Start a whole pass, at the next pass's first fragment: quick changes between
        // messages still cover every fragment instead of always restarting at 0.
        const uint8_t pass = (cursor_ + fragments_ - 1) / fragments_;
        fragments_ = fragments;
        cursor_ = (pass % fragments) * fragments;
        idle_ = 0; // count idle envelopes per message
        idleRun_ = 0;
        stray_ = false;
        strayMessages_ = 0;
    }
    output_ = true;
}

void ICACHE_RAM_ATTR MurmurLink::receive(const uint8_t frame[6])
{
    MurmurLock lock;
    // A peer without keys fills its slots with idle envelopes (index 15).
    if ((frame[0] & 15) == 15) {
        if (idle_ < 255) ++idle_;
        if (idleRun_ < 255) ++idleRun_;
    }
    if ((frame[0] & 15) >= 10) return;
    idleRun_ = 0;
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
    const uint8_t index = (cursor_ % fragments_ + cursor_ / fragments_) % fragments_;
    frame[0] = (id_ << 4) | index;
    memcpy(frame + 1, outgoing_ + index * 5, 5);
    cursor_ = (cursor_ + 1) % (fragments_ * fragments_);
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

MurmurLink::Heard MurmurLink::poll(uint32_t now)
{
    bool restart, ready, probing, lost, stray;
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
        // Authenticated downlink before any REPLY proves the RX still has keys. So does
        // authenticated downlink when the 10 s retry is due after CONFIRM: the RX is
        // not finishing that exchange.
        if (probing_ && healthy_ && (outgoing_[1] == 1 || now - lastStart_ >= 10000))
            probing_ = output_ = false;
        probing = probing_;
        // Only idle envelopes after our CONFIRM: the RX lost the handshake (rebooted)
        // and can never answer it. Start over now instead of after the 10 s retry.
        // A live RX repeats REPLY or READY, which resets the run, so idle envelopes
        // heard between its frames do not restart the handshake. The same goes for
        // whole messages of another exchange: the RX has moved on from ours.
        lost = tx_ && output_ && outgoing_[1] == 3 && // 3: CONFIRM
               (idleRun_ >= kLostIdleRun || strayRun_ >= kLostStrayRun);
    }
    uint8_t out[50];
    // Telemetry loss alone keeps the session, like stock ELRS keeps sending RC.
    // Idle envelopes (a keyless RX, e.g. after a reboot) with no authenticated
    // downlink only start a probe: they carry no authentication, so the current keys
    // stay in use until the RX answers a fresh HELLO with an authenticated REPLY.
    // An RX busy with an exchange we are not part of sends no idle envelopes, so its
    // messages start a probe too.
    const bool probe = ready && (idle || stray) && now - lastGood_ >= 1000 &&
                       (!probing || lost || now - lastStart_ >= 10000) &&
                       (!noEntropy_ || now - lastStart_ >= 10000);
    if (tx_ && (!started_ || restart || probe || (!ready && (lost || now - lastStart_ >= 10000)))) {
        {
            MurmurLock lock;
            if (!probe) { ready_ = false; invalidate_(); }
            probing_ = probe;
            output_ = false;
        }
        uint8_t result = session_.start(out);
        started_ = true;
        lastStart_ = now;
        noEntropy_ = !(result & MurmurSession::Send);
        if (!noEntropy_) publish(out);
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
        if (!count_) return Nothing;
        memcpy(frame, incoming_[head_], 6);
        head_ = (head_ + 1) % 8;
        --count_;
    }
    if (!assembler_.receive(frame, 6, message)) return assembler_.fits() ? Fragment : Nothing;
    // A REPLY after authenticated downlink cancelled the probe is stale: the RX kept its keys.
    // A REPLY without authenticated downlink for a second: the RX may have rebooted
    // into an exchange we are not part of, even one for our own cancelled HELLO. A
    // READY then, other than the current session's (which the RX repeats until it
    // hears valid uplink): the RX finished an exchange we dropped, on other keys. Note
    // it, so the next poll starts a fresh probe. A needless probe keeps the keys and RC.
    bool keyed, quiet;
    {
        MurmurLock lock;
        keyed = tx_ && ready_ && !probing_;
        quiet = !goodData_ && now - lastGood_ >= 1000;
    }
    if (keyed) {
        // 2: REPLY, 4: READY. Checking a READY takes an HMAC, so not under the lock.
        if (quiet && (message[1] == 2 || (message[1] == 4 && !session_.isCurrentReady(message)))) {
            MurmurLock lock;
            if (!goodData_) stray_ = true;
        }
        return Fragment;
    }
    session_.tick(now);
    const uint8_t result = session_.receiveFramed(message, out);
    if (result != MurmurSession::Ignored) {
        assembler_.used();
        strayRun_ = 0;
    } else if (tx_) {
        // After our CONFIRM, a message of another exchange (see lost, above). A second
        // one also makes a probe due again, as an idle envelope does. One alone does
        // not: a stale message, or one put together from two messages under the same
        // ID, must not drop an exchange that the RX may already have completed.
        MurmurLock lock;
        if (outgoing_[1] == 3) { // 3: CONFIRM
            if (strayRun_ < kLostStrayRun) strayRun_ += MurmurSessionFrames::fragments(message[1]);
            if (strayMessages_ < kStrayMessages) ++strayMessages_;
            if (strayMessages_ >= kStrayMessages) stray_ = true;
        }
    }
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
            stray_ = false; // what arrived during the exchange is settled now
            strayRun_ = strayMessages_ = 0;
            lastGood_ = now;
        }
        clean(up); clean(down);
    }
    if (result & MurmurSession::Send) publish(out);
    return result != MurmurSession::Ignored ? Message : Fragment;
}
#endif
