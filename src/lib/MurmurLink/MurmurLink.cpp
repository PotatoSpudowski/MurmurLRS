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

void MurmurLink::publish(const uint8_t message[MurmurSession::MessageSize])
{
    uint8_t wire[MurmurSessionFrames::WireSize];
    const uint8_t fragments = MurmurSessionFrames::pack(message, wire);
    MurmurLock lock;
    if (!output_ || memcmp(wire, outgoing_, sizeof(wire))) {
        memcpy(outgoing_, wire, sizeof(wire));
        // Take the ID from the message's tag: a rebooted sender does not start
        // again at the IDs of its previous session, and a message sent again
        // after another one keeps its ID, so the peer keeps its fragments.
        id_ = MurmurSessionFrames::transferId(wire);
        // Start a whole pass, at the next pass's first fragment: quick changes between
        // messages still cover every fragment instead of always restarting at 0.
        const uint8_t pass = (cursor_ + fragments_ - 1) / fragments_;
        fragments_ = fragments;
        cursor_ = (pass % fragments) * fragments;
        idle_ = 0; // count idle envelopes per message
        idleRun_ = 0;
        if (got_) oldReply_ = got_ >> 12;
        got_ = peerGot_ = 0;
        skip_ = 0;
        unsent_ = fragments;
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
        if (tx_) got_ = 0; // an RX that answers has no slot to spare
        // Which fragments of our message the peer has. It can't have all of them, or more.
        const uint16_t got = frame[4] << 8 | frame[5];
        if (got >> 12 == id_ && (got & 0xFFF) < (1u << fragments_) - 1) {
            peerGot_ = got;
            skip_ = fragments_;
        }
    }
    if ((frame[0] & 15) >= 11) return; // indices 11-14 are unused
    idleRun_ = 0;
    if (count_ == 8) return; // Drop whole frames on overflow; sender cycles them.
    memcpy(incoming_[(head_ + count_) % 8], frame, 6);
    ++count_;
}

bool ICACHE_RAM_ATTR MurmurLink::takeFrame(uint8_t frame[6])
{
    MurmurLock lock;
    // The TX has restarted, or has other keys, so our telemetry says nothing to it. Use every other slot
    // to say what has come in of its HELLO. Only a HELLO has fragments from 4 on.
    if (!tx_ && !output_ && ready_ && !healthy_ && (got_ & 0x7F0) && (told_ = !told_)) {
        idleFrame(frame);
        return true;
    }
    // While carrying valid traffic, a replayed HELLO must not monopolize TLM.
    if (!output_ || (healthy_ && outgoing_[1] == 2 && (++sparse_ & 15))) return false;
    // While probing, HELLO takes every other uplink slot so RC keeps flowing on the
    // current keys. The TLM 1:2 boost also halves uplink, so RC gets about a quarter.
    if (probing_ && outgoing_[1] == 1 && (++sparse_ & 1)) return false;
    // The RX answers, so it has the whole HELLO. Tell it in every other frame what has come in of its REPLY.
    if (tx_ && outgoing_[1] == 1 && got_ && (told_ = !told_)) {
        idleFrame(frame);
        return true;
    }
    if (turn_ % 8 < 7) ++turn_;
    uint8_t index, tries = fragments_;
    bool there; // so the peer says
    do {
        // Rotate the first fragment on each pass. A periodic RF loss or slow main
        // loop must not discard the same fragment forever on every retransmission.
        index = (cursor_ % fragments_ + cursor_ / fragments_) % fragments_;
        cursor_ = (cursor_ + 1) % (fragments_ * fragments_);
        there = skip_ && peerGot_ >> index & 1;
    } while (there && turn_ % 8 < 7 && --tries);
    if (there) index = turn_++ / 8 % fragments_;
    if (skip_) --skip_;
    if (unsent_) --unsent_;
    frame[0] = (id_ << 4) | index;
    memcpy(frame + 1, outgoing_ + index * 5, 5);
    return true;
}

void ICACHE_RAM_ATTR MurmurLink::idleFrame(uint8_t frame[6]) const
{
    const uint16_t got = got_;
    memset(frame, 0, 6);
    frame[0] = 15; // no fragment has this index
    frame[4] = got >> 8;
    frame[5] = got & 0xFF;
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
    if (!tx_) got_ = 0; // nor is the rest of a HELLO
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
        // authenticated downlink while a probe waits for its key pair, or when the 10 s
        // retry is due after CONFIRM: the RX is not finishing that exchange.
        if (healthy_ && (pairWait_ || (probing_ && (outgoing_[1] == 1 || now - lastStart_ >= 10000))))
            probing_ = output_ = pairWait_ = false;
        probing = probing_;
        // Only idle envelopes after our CONFIRM: the RX lost the handshake (rebooted)
        // and can never answer it. Start over now instead of after the 10 s retry.
        // A live RX repeats REPLY or READY, which resets the run, so idle envelopes
        // heard between its frames do not restart the handshake. The same goes for
        // whole messages of another exchange: the RX has moved on from ours.
        lost = tx_ && output_ && outgoing_[1] == 3 && // 3: CONFIRM
               (idleRun_ >= kLostIdleRun || strayRun_ >= kLostStrayRun);
    }
    uint8_t out[MurmurSession::MessageSize];
    // At 25 Hz with 1:2 telemetry the last five REPLY fragments need
    // 400 ms. Allow one extra slot for polling. No fragment ever moves
    // lastStart_ or counts as authenticated traffic.
    const uint32_t age = now - lastStart_;
    const bool retry = age >= 10000 && (age >= 10000 + 440 || (lateReply_ & 15) < 6);

    // Telemetry loss alone keeps the session, like stock ELRS keeps sending RC.
    // Idle envelopes (a keyless RX, e.g. after a reboot) with no authenticated
    // downlink only start a probe: they carry no authentication, so the current keys
    // stay in use until the RX answers a fresh HELLO with an authenticated REPLY.
    // An RX busy with an exchange we are not part of sends no idle envelopes, so its
    // messages start a probe too.
    const bool probe = ready && (idle || stray) && now - lastGood_ >= 1000 &&
                       (pairWait_ || !probing || lost || retry) &&
                       (!noEntropy_ || now - lastStart_ >= 10000);
    // After Busy, work() advances the pair below. Re-entering start() just
    // drops the same exchange again. An explicit restart still takes priority.
    const bool waiting = (startState_ == StartState::Pending || pairWait_) && session_.busy();
    const bool due = startState_ != StartState::Done || probe || (!ready && (lost || retry));
    if (tx_ && (restart || (due && !waiting))) {
        lateReply_ = 0;
        const uint8_t result = session_.start(out);
        const bool busy = result & MurmurSession::Busy, sent = result & MurmurSession::Send;
        // Busy: the new exchange's key pair is still being computed, a slice per loop
        // (below), so retry once it finishes. start() has dropped the previous
        // exchange: stop sending it, so the RX cannot complete it now. A probe stays
        // due and keeps the keys, RC and probe state meanwhile, so the TLM ratio
        // changes once, when the HELLO goes out.
        pairWait_ = busy && probe;
        {
            MurmurLock lock;
            output_ = false;
            if (!pairWait_) {
                if (!probe) {
                    ready_ = false;
                    // A sliced start spans many polls. Invalidate once, immediately.
                    if (startState_ != StartState::Pending || restart) invalidate_();
                }
                // No entropy for a probe: keep the session as it is and retry in 10 s.
                probing_ = probe && sent;
            }
        }
        if (!pairWait_) {
            startState_ = busy ? StartState::Pending : StartState::Done;
            if (!busy) {
                lastStart_ = now;
                noEntropy_ = !sent;
                if (sent) publish(out);
            }
        }
    } else if (restart) {
        MurmurLock lock;
        invalidate_();
    }

    session_.tick(now);
    apply(work(out), out, now);

    // At most one received frame per loop, and therefore at most one HMAC
    // exchange step. An unauthenticated RF flood cannot make an unbounded loop.
    uint8_t frame[6], message[MurmurSession::MessageSize];
    {
        MurmurLock lock;
        if (!count_) return Nothing;
        memcpy(frame, incoming_[head_], 6);
        head_ = (head_ + 1) % 8;
        --count_;
        // Only a consecutive prefix of one REPLY begun in the final half
        // second qualifies. Old fragments in the assembler cannot extend it.
        if (tx_ && output_ && outgoing_[1] == 1 && now - lastStart_ >= 9500) {
            if ((frame[0] & 15) == 0 && frame[1] == outgoing_[0] && frame[2] == 2)
                lateReply_ = frame[0] + 1;
            else if (lateReply_ && frame[0] == lateReply_)
                ++lateReply_;
            else
                lateReply_ = 0;
        }
    }
    const bool whole = assembler_.receive(frame, 6, message);
    {
        MurmurLock lock;
        got_ = assembler_.got();
        // A REPLY that comes in before all of our HELLO has gone out answers an earlier one.
        if (tx_ && got_) {
            if (unsent_) oldReply_ = got_ >> 12;
            if (got_ >> 12 == oldReply_) got_ = 0;
        }
    }
    if (!whole) return assembler_.fits() ? Fragment : Nothing;
    lateReply_ = 0;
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
    // The RX answered our HELLO, perhaps late: after a TX reboot at 25Hz the RX
    // needs seconds to resync before it hears anything. Do not let the 10 s retry
    // drop the exchange just before READY. Only the first REPLY to the HELLO moves
    // the retry (a repeat finds CONFIRM already out), so repeats cannot hold it off.
    if (tx_ && (result & MurmurSession::Send) && out[1] == 3) { // 3: CONFIRM
        MurmurLock lock;
        if (!(output_ && outgoing_[1] == 3) && now - lastStart_ > 10000 - kConfirmWindow)
            lastStart_ = now - (10000 - kConfirmWindow);
    }
    apply(result, out, now);
    return result != MurmurSession::Ignored ? Message : Fragment;
}

// X25519 work in bounded slices: the rest of the loop (serial output, failsafe,
// connection checks) keeps running while a scalar multiplication, tens of
// milliseconds on ESP8285, is spread over many loops.
uint8_t MurmurLink::work(uint8_t out[MurmurSession::MessageSize])
{
#if defined(TARGET_NATIVE)
    return session_.work(workOps_, out);
#else
    const uint32_t start = micros();
    uint8_t result;
    do result = session_.work(kSliceOps, out);
    while (result == MurmurSession::Ignored && session_.busy() && micros() - start < kSliceUs);
    return result;
#endif
}

void MurmurLink::apply(uint8_t result, const uint8_t out[MurmurSession::MessageSize], uint32_t now)
{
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
        pairWait_ = false;
        clean(up); clean(down);
    }
    if (result & MurmurSession::Send) publish(out);
}
#endif
