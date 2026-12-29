#include "MurmurLink.h"
#if defined(MURMUR_ENCRYPT)
#include "MurmurLock.h"
#include <string.h>
#include "vendor/Crypto.h"
#if defined(PLATFORM_ESP32)
portMUX_TYPE murmurMux = portMUX_INITIALIZER_UNLOCKED;
#endif

MurmurLink::MurmurLink(bool tx, const uint8_t key[16], MurmurSession::Random random,
                     void *context, Install install, Invalidate invalidate, uint32_t receiver)
    : session_(tx, key, random, context, receiver), install_(install), invalidate_(invalidate),
#if defined(TARGET_NATIVE)
      tx_(tx),
#endif
      dice_(receiver | 1) {}

// Start a whole pass, at the next pass's first fragment: quick changes between messages still cover every
// fragment instead of always restarting at 0.
inline void MurmurLink::startPass(uint8_t fragments)
{
    const uint8_t pass = (cursor_ + fragments_ - 1) / fragments_;
    fragments_ = fragments;
    cursor_ = (pass % fragments) * fragments;
}

// Take the ID from the message's tag: a rebooted sender does not start again at the IDs of its previous session, and a
// message sent again after another one keeps its ID, so the peer keeps its fragments. The peer may also still have
// fragments of our messages before this one. With the same ID they would get mixed up, so then it takes another one.
uint8_t MurmurLink::transferId(const uint8_t wire[MurmurSessionAssembler::WireSize])
{
    const uint8_t *tag = MurmurSessionAssembler::tag(wire);
    const uint16_t message = tag[1] << 8 | (tag[0] & 0xF0); // enough to know it again
    uint8_t id = MurmurSessionAssembler::transferId(wire);
    uint16_t taken = 0;
    for (const uint16_t x : ids_) {
        if (x && (x & 0xFFF0) == message) return x & 15;
        if (x) taken |= 1 << (x & 15);
    }
    while (taken >> id & 1) id = (id + 1) & 15;
    ids_[nextId_] = message | id;
    nextId_ = (nextId_ + 1) % (sizeof(ids_) / sizeof(ids_[0]));
    return id;
}

void MurmurLink::publish(const uint8_t message[MurmurSession::MessageSize])
{
    uint8_t wire[MurmurSessionAssembler::WireSize];
    const uint8_t fragments = MurmurSessionAssembler::pack(message, wire);
    MurmurLock lock;
    if (!output_ || memcmp(wire, outgoing_, sizeof(wire))) {
        memcpy(outgoing_, wire, sizeof(wire));
        id_ = transferId(wire);
        // An RX that rests must not do it in the same slots with every REPLY.
        memcpy(&dice_, MurmurSessionAssembler::tag(wire), 4);
        dice_ |= 1;
        startPass(fragments);
        pass_ = fragments;
        idleRun_ = strays_ = 0;
        if (got_) oldReply_ = got_ >> 12;
        got_ = peerGot_ = sent_ = 0;
        skip_ = 0;
        // The TX has heard us and calls no other RX, so none answers at the same time: no rests for this REPLY at first
        if (!tx_ && message[1] == 2 && session_.called()) { vain_ = 0; rest_ = false; }
    }
    output_ = true;
}

void MURMUR_HANDSHAKE_ATTR MurmurLink::receive(const uint8_t frame[6])
{
    const uint8_t index = frame[0] & 15;
    if (index == 15) {
        const uint32_t id = frame[1] | frame[2] << 8 | static_cast<uint32_t>(frame[3] & ~(kFromTx | kSilent)) << 16;
        if (tx_) {
            if (frame[3] & kFromTx) return;
            // An RX without good keys fills its slots with these
            asks_ = true;
            asker_ = id;
            if (!callee_ || asker_ == callee_) {
                heard_ = true;
                if (idleRun_ < 255) ++idleRun_;
                got_ = 0; // an RX that answers has no slot to spare
                peerHas(frame);
            }
        } else if (frame[3] & kFromTx) {
            heard_ = told_ = true;
            if (freeIsDue()) free_ = true;
            peerHas(frame);
            if (ready_ && !output_) { // not while the TX may still wait for our READY
                asking_ = id != mine_ && (frame[3] & kSilent);
                quiet_ = id != mine_ && !asking_;
            }
        }
        return;
    }
    if (index >= 11) return; // indices 11-14 are unused
    run_ = 0;
    const bool stranger = frame[0] >> 4 == stranger_;
    if (!tx_) {
        heard_ = true;
        // The TX talks to another RX: that one needs the next slots
        if (stranger || (healthy_ && !output_ && !asks())) hush_ = 2;
    } else {
        if (!stranger) {
            idleRun_ = 0;
            heard_ = true;
        }
        // Nobody is being called, so some RX still answers an earlier call. The last RX may repeat its READY (4),
        // but that has no such fragment.
        if (!output_ && (!stranger || index >= MurmurSessionAssembler::fragments(4))) { asks_ = true; asker_ = 0; }
    }
    if (count_ && !memcmp(incoming_[(head_ + count_ - 1) % 8], frame, 6)) return;
    if (count_ == 8) return; // Drop whole frames on overflow; sender cycles them.
    memcpy(incoming_[(head_ + count_) % 8], frame, 6);
    ++count_;
}

// Under the lock. An envelope says which fragments of our message the peer has. It can't have all of them, or more.
void MURMUR_HANDSHAKE_ATTR MurmurLink::peerHas(const uint8_t frame[6])
{
    const uint16_t got = frame[4] << 8 | frame[5];
    if (got >> 12 != id_ || (got & 0xFFF) >= (1u << fragments_) - 1) return;
    // What we haven't sent yet is from an older message with this ID, or from noise. So it is wrong there.
    peerGot_ = got & sent_;
    skip_ = fragments_;
}

bool ICACHE_RAM_ATTR MurmurLink::takeFrame(uint8_t frame[6], uint8_t part)
{
    const bool taken = nextFrame(frame, taken_ & part);
    taken_ = taken ? taken_ | part : taken_ & ~part;
    return taken;
}

// again: the RC data that only this slot carries had to give way last time, too
inline bool MurmurLink::nextFrame(uint8_t frame[6], bool again)
{
    if (tell_ && !again) {
        --tell_;
        if (freeIsDue()) free_ = true; // an RX that hears this does the same
        idleFrame(frame);
        return true;
    }
    if (!output_) return false;
    // While carrying valid traffic, a replayed HELLO must not monopolize TLM.
    if (!tx_ && outgoing_[1] == 2 && healthy_ && !asks() && (++sparse_ & 15)) return false;
    // RC goes on for the RXs that have its key, in every other slot. If only the RX that our CONFIRM is for
    // can have it, the first pass takes all slots and the next ones three of four: it may have got it.
    if (tx_ && shared_) {
        const bool alone = !others_ && confirms();
        if (!(alone && pass_) && !(++sparse_ & (alone ? 3 : 1))) return false;
        // The turns fit into the telemetry ratio, so without this one half of the switches would have to wait for
        // as long as we send. Now they change places.
        if (!alone && again) { --sparse_; return false; }
    }
    // The RX answers, so it has the whole HELLO. Tell it in every other frame what has come in of its REPLY.
    if (tx_ && outgoing_[1] == 1 && got_ && (hinted_ = !hinted_)) {
        if (freeIsDue()) free_ = true;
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
    sent_ |= 1 << index;
    if (pass_) --pass_;
    frame[0] = (id_ << 4) | index;
    memcpy(frame + 1, outgoing_ + index * 5, 5);
    return true;
}

void ICACHE_RAM_ATTR MurmurLink::authenticated()
{
    goodData_ = true;
    haveData_ = true;
    if (tx_) return;
    wrongKeys_ = false;
    got_ = 0; // the rest of a HELLO is not needed
    if (!output_) return;
    // Our keys are good, so a REPLY is not needed
    if (outgoing_[1] == 2 && !asking_) output_ = false;
    // The TX sends nothing but packets any more, so it has our READY
    if (outgoing_[1] == 4 && ++run_ >= kReadyRun) output_ = false;
}

bool MurmurLink::ready() const
{
    return ready_ && !(tx_ && output_);
}

void MURMUR_HANDSHAKE_ATTR MurmurLink::idleFrame(uint8_t frame[6]) const
{
    const uint32_t id = tx_ ? mine_ : session_.receiver();
    const uint16_t got = got_;
    frame[0] = 15; // no fragment has this index
    frame[1] = id;
    frame[2] = id >> 8;
    frame[3] = tx_ ? kFromTx | (silent_ ? kSilent : 0) | id >> 16 : 0;
    frame[4] = got >> 8;
    frame[5] = got;
}

bool ICACHE_RAM_ATTR MurmurLink::useSlot(uint8_t slot, bool many)
{
    MurmurLock lock;
    // Only odd slots are ever free. In regions with few channels a SYNC comes before every telemetry slot, and the RX
    // that has the telemetry still needs its share. The slot number is the same at both ends, a count could slip.
    bool free = false;
    if (slot & 1) {
        free = free_ || others_ || sharing_;
        free_ = false;
    }
    if (free) wasFree_ = true;
    if (tx_) return !free;
    if (hush_) {
        --hush_;
        // Without keys, ask in every fourth of these slots: that message may be from before our restart
        if (!output_ && (!asks() || (++sparse_ & 3))) return false;
    }
    if (output_ ? outgoing_[1] == 2 : asks()) return !rests(slot, many);
    vain_ = 0;
    return output_ || !(quiet_ || free);
}

// Under the lock
bool ICACHE_RAM_ATTR MurmurLink::rests(uint8_t slot, bool many)
{
    const bool blocks = output_ && many;
    if (!blocks || slot % kBlock == 0) {
        dice_ ^= dice_ << 13;
        dice_ ^= dice_ >> 17;
        dice_ ^= dice_ << 5;
        const uint8_t patience = output_ ? kVainFragments : kVainEnvelopes;
        const bool vain = vain_ >= patience;
        rest_ = vain && !rest_ && !(dice_ % (session_.met() || vain_ >= kLongVain * patience ? 3 : 7));
        if (vain && blocks) startPass(fragments_);
    }
    if (!rest_ && vain_ < kLongVain * kVainFragments) ++vain_;
    return rest_;
}

// At 25 Hz with 1:2 telemetry the last five REPLY fragments need 400 ms. Allow one extra slot for polling.
bool MurmurLink::retryIsDue(uint32_t now) const
{
    const uint32_t age = now - lastStart_;
    return age >= kRetry && (age >= kRetry + 440 || (lateReply_ & 15) < 6);
}

// Under the lock. Returns true if it has ended a call.
bool MurmurLink::pollTx(uint32_t now)
{
    bool ended = false;
    healthy_ = ready_ && now - lastGood_ < 1000;
    silent_ = !ready_ || now - lastGood_ >= kKeepTelemetry;
    if (heard_) { lastHeard_ = now; heard_ = false; }
    recent_ = now - lastDone_ < kRecent;
    if (now - pausedAt_ >= kPause) paused_ = false;
    const bool silence = output_ && now - lastHeard_ >= kCallTimeout; // the RX that we call doesn't answer
    const bool hello = waits_ || (output_ && outgoing_[1] == 1 && !session_.answers()); // no REPLY has come in
    if ((output_ || waits_) && ready_) {
        // The RX that has our telemetry key is back, or nobody answers, or the exchange doesn't get on
        const bool back = callee_ == (uint16_t)owner_ && (int32_t)(lastGood_ - lastStart_) > 0 && hello && !asks_;
        if (back || silence || retryIsDue(now)) {
            output_ = waits_ = asks_ = false;
            paused_ = !back;
            pausedAt_ = now;
            ended = true;
        }
    } else if (silence && asks_ && callee_ && asker_ != callee_) {
        output_ = false; // but another one is there: poll() calls any RX again
        ended = true;
    }
    // Not during an exchange, except when we have no telemetry key: then the RX may have finished it without us
    if (shared_ && (others_ || silent_ || (recent_ && freeIsDue())) && (!output_ || !ready_) && now - lastTold_ >= 1000) {
        lastTold_ = now;
        tell_ = 1;
    }
    return ended;
}

// Under the lock
void MurmurLink::pollRx(uint32_t now)
{
    healthy_ = ready_ && now - lastGood_ < 250;
    if (heard_ && ready_ && now - lastGood_ >= 1000) wrongKeys_ = true;
    heard_ = false;
    if (output_ && now - lastHeard_ >= 5000) output_ = false;
}

void MurmurLink::call(uint32_t now, uint16_t to, bool renew)
{
    {
        MurmurLock lock;
        output_ = asks_ = false;
        callee_ = to;
        stranger_ = 16;
        if (renew) { ready_ = shared_ = others_ = offered_ = sharing_ = false; mine_ = 0; invalidate_(); }
    }
    lateReply_ = 0;
    assembler_.clear(); // no part of an older message can belong to the answer, but it may have the same ID
    uint8_t out[MurmurSession::MessageSize];
    const uint8_t result = session_.start(out, to);
    {
        // The key pair of this HELLO is still being computed, a slice per loop. poll() goes on when it is there.
        MurmurLock lock;
        waits_ = result & MurmurSession::Busy;
    }
    noEntropy_ = !waits_ && !(result & MurmurSession::Send);
    started_ = true;
    lastStart_ = lastHeard_ = now;
    if (result & MurmurSession::Send) publish(out);
}

// TX: what the answer to a REPLY says. It goes out as soon as its shared secret is computed.
void MurmurLink::offer(uint32_t count)
{
    MurmurLock lock;
    const uint32_t from = session_.peer();
    // The RC key can be a new one if no RX uses it: we have just started, or its only RX has lost it
    const bool renew = !shared_ || (from == owner_ && !others_ && !offered_ && session_.keyless());
    if (renew) share_ = !shared_ && !session_.alone();
    const bool mute = !silent_ && from != owner_;
    // It had keys before our start, and has met another RX. That one may be flying, although we don't hear it.
    const bool several = others_ || (renew ? share_ && !session_.keyless() : from != owner_);
    session_.offer(count, mute * MurmurSession::Mute | (share_ || sharing_) * MurmurSession::Share |
                          several * MurmurSession::Several, renew);
}

MurmurLink::Heard MurmurLink::poll(uint32_t now, uint32_t count)
{
    bool restart, ready, busy, lost, asks, paused, told, ended = false;
    uint16_t asker;
    {
        MurmurLock lock;
        now_ = now;
        if (now - sharedAt_ >= kShare) sharing_ = false;
        if (goodData_) { lastGood_ = now; goodData_ = false; }
        if (wasFree_) { lastFree_ = now; wasFree_ = false; }
        if (tx_) ended = pollTx(now);
        else pollRx(now);
        restart = restart_;
        restart_ = false;
        told = told_;
        told_ = false;
        ready = ready_;
        busy = output_;
        asks = asks_;
        asker = asker_;
        // After our CONFIRM: the RX has restarted, or is in another exchange
        lost = confirms() && (idleRun_ >= kLostIdleRun || strays_ >= kLostStrays);
        paused = paused_;
    }
    if (ended) session_.cancel();
    if (tx_) {
        if (!started_ || restart)
            call(now, 0, true);
        else if (waits_) {
            if (!session_.busy()) call(now, callee_, false);
        } else if (lost)
            call(now, callee_, false);
        else if (!ready && (!busy || retryIsDue(now))) {
            if (!noEntropy_ || now - lastStart_ >= kRetry) call(now, 0, false);
        } else if (ready && !busy && asks && !paused && (!noEntropy_ || now - lastStart_ >= kRetry))
            call(now, asker, false);
    } else if (restart) {
        MurmurLock lock;
        invalidate_();
    }

    uint8_t frame[6], message[MurmurSession::MessageSize], out[MurmurSession::MessageSize];
    session_.tick(now);
    if (session_.answers()) offer(count);
    const uint8_t done = work(out);
    if (waits_ && (done & MurmurSession::EntropyFailed)) {
        MurmurLock lock;
        waits_ = false;
        noEntropy_ = true;
        lastStart_ = now;
    }
    apply(done, out, now);

    // At most one received frame per loop, and therefore at most one HMAC
    // exchange step. An unauthenticated RF flood cannot make an unbounded loop.
    {
        MurmurLock lock;
        if (!count_) return told ? Envelope : Nothing;
        memcpy(frame, incoming_[head_], 6);
        head_ = (head_ + 1) % 8;
        --count_;
        // Only a consecutive prefix of one REPLY begun in the final half
        // second qualifies. Old fragments in the assembler cannot extend it.
        if (tx_ && output_ && outgoing_[1] == 1 && now - lastStart_ >= kRetry - 500) {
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
        if (tx_ && got_ && pass_) oldReply_ = got_ >> 12;
        if (got_ >> 12 == stranger_ || (tx_ && got_ >> 12 == oldReply_)) got_ = 0;
    }
    // Our REPLY goes on while the TX is still at it. At a slow rate its answer can take longer than 5 s.
    if (!tx_ && outgoing_[1] == 2 && (whole || assembler_.fits())) lastHeard_ = now;
    if (!whole) return assembler_.fits() ? Fragment : Nothing;
    lateReply_ = 0;
    const bool reply = tx_ && message[1] == 2; // 2: REPLY
    const uint32_t from = MurmurSession::sender(message); // of a REPLY
    {
        MurmurLock lock;
        if (tx_ && !output_) { // nobody is being called
            if (reply) { asks_ = true; asker_ = from; }
            return Fragment;
        }
        // A HELLO to any RX is for those whose keys are not good. The TX doesn't wait for our READY any more.
        if (!tx_ && message[1] == 1 && healthy_ && !this->asks()) { output_ = false; return Fragment; }
    }
    const uint8_t result = session_.receiveFramed(message, out);
    if (result != MurmurSession::Ignored) {
        assembler_.used();
        strays_ = 0;
        // TX: work() answers this REPLY, so it's too late for a retry
        if (result == MurmurSession::Busy) lastHeard_ = lastStart_ = now;
    } else {
        MurmurLock lock;
        if (tx_) {
            if (reply && (uint16_t)from != callee_) { stranger_ = frame[0] >> 4; asks_ = true; asker_ = from; }
            else if (confirms() && strays_ < kLostStrays) strays_ += MurmurSessionAssembler::fragments(message[1]);
        } else {
            // The TX talks to another RX. That one has the answer it waits for, so ours is of no use.
            stranger_ = frame[0] >> 4;
            hush_ = 2;
            output_ = false;
            if (message[1] == 5) { session_.meet(); others_ = true; } // 5: GRANT
        }
    }
    apply(result, out, now);
    if (tx_ && (result & MurmurSession::Activated)) {
        MurmurLock lock;
        stranger_ = frame[0] >> 4; // the RX may repeat its READY a few times
    }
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
    if (result & MurmurSession::Activated) finished(now, result & MurmurSession::NewUplink);
    if (!(result & MurmurSession::Send)) return;
    {
        MurmurLock lock;
        lastHeard_ = lastStart_ = now;
        run_ = 0;
        stranger_ = 16;
        if (tx_) {
            const uint32_t from = session_.peer();
            callee_ = from;
            if (result & MurmurSession::NewUplink) {
                uint8_t up[16];
                session_.getUplink(up);
                install_(up, nullptr, session_.uplinkCount());
                clean(up);
                owner_ = from;
            } else if (from != owner_)
                others_ = true;
            shared_ = offered_ = true;
            lastTold_ = now;
        }
    }
    publish(out);
}

void MurmurLink::finished(uint32_t now, bool newUplink)
{
    uint8_t up[16], down[16];
    session_.getKeys(up, down);
    const uint32_t tag = session_.sessionTag();
    const bool mute = session_.says(MurmurSession::Mute);
    {
        MurmurLock lock;
        if (tx_ ? share_ : session_.says(MurmurSession::Share)) { sharing_ = true; sharedAt_ = now; }
        share_ = false;
        others_ = session_.says(MurmurSession::Several);
        if (tx_) {
            offered_ = false;
            if (!mute) {
                install_(nullptr, down, 0);
                owner_ = session_.peer();
                mine_ = tag;
                ready_ = true;
                haveData_ = goodData_ = false;
                lastGood_ = now;
            }
            output_ = asks_ = false;
            lastTold_ = now;
        } else {
            install_(newUplink ? up : nullptr, down, session_.uplinkCount());
            mine_ = tag;
            quiet_ = mute;
            asking_ = wrongKeys_ = false;
            if (newUplink) haveData_ = goodData_ = false;
            ready_ = true;
            lastGood_ = now;
        }
        lastDone_ = now;
    }
    clean(up); clean(down);
}
#endif
