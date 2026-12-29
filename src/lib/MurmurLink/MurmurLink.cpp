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
    : session_(tx, key, random, context, receiver), install_(install), invalidate_(invalidate), tx_(tx),
      dice_(receiver | 1) {}

// Start a whole pass, at the next pass's first fragment: quick changes between messages still cover every
// fragment instead of always restarting at 0.
void ICACHE_RAM_ATTR MurmurLink::startPass(uint8_t fragments)
{
    const uint8_t pass = (cursor_ + fragments_ - 1) / fragments_;
    fragments_ = fragments;
    cursor_ = (pass % fragments) * fragments;
}

void MurmurLink::publish(const uint8_t message[MurmurSession::MessageSize])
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
        memcpy(&dice_, wire + 2, 4);
        dice_ |= 1;
        startPass(fragments);
        pass_ = fragments;
        idleRun_ = strays_ = 0;
    }
    output_ = true;
}

void ICACHE_RAM_ATTR MurmurLink::receive(const uint8_t frame[6])
{
    MurmurLock lock;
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
            }
        } else if (frame[3] & kFromTx) {
            heard_ = told_ = true;
            if (freeIsDue()) free_ = true;
            if (ready_ && !output_) { // not while the TX may still wait for our READY
                asking_ = id != mine_ && (frame[3] & kSilent);
                quiet_ = id != mine_ && !asking_;
            }
        }
        return;
    }
    if (index >= 10) return;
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
        if (!output_ && (!stranger || index >= MurmurSessionFrames::fragments(4))) { asks_ = true; asker_ = 0; }
    }
    if (count_ == 8) return; // Drop whole frames on overflow; sender cycles them.
    memcpy(incoming_[(head_ + count_) % 8], frame, 6);
    ++count_;
}

bool ICACHE_RAM_ATTR MurmurLink::takeFrame(uint8_t frame[6], uint8_t part)
{
    MurmurLock lock;
    const bool taken = nextFrame(frame, taken_ & part);
    taken_ = taken ? taken_ | part : taken_ & ~part;
    return taken;
}

// again: the RC data that only this slot carries had to give way last time, too
bool ICACHE_RAM_ATTR MurmurLink::nextFrame(uint8_t frame[6], bool again)
{
    if (tell_ && !again) {
        --tell_;
        if (freeIsDue()) free_ = true;
        memset(frame, 0, 6);
        frame[0] = 15;
        frame[1] = mine_;
        frame[2] = mine_ >> 8;
        frame[3] = kFromTx | (silent_ ? kSilent : 0) | mine_ >> 16;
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
    if (pass_) --pass_;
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
    if (tx_) return;
    wrongKeys_ = false;
    if (!output_) return;
    // Our keys are good, so a REPLY is not needed
    if (outgoing_[1] == 2 && !asking_) output_ = false;
    // The TX sends nothing but packets any more, so it has our READY
    if (outgoing_[1] == 4 && ++run_ >= kReadyRun) output_ = false;
}

bool ICACHE_RAM_ATTR MurmurLink::ready() const
{
    MurmurLock lock;
    return ready_ && !(tx_ && output_);
}

bool ICACHE_RAM_ATTR MurmurLink::busy() const
{
    MurmurLock lock;
    return output_ || (tx_ ? !ready_ : asks());
}

bool ICACHE_RAM_ATTR MurmurLink::needsKey() const
{
    MurmurLock lock;
    return !ready_ || wrongKeys_ || output_;
}

bool ICACHE_RAM_ATTR MurmurLink::hasAuthenticatedData() const
{
    MurmurLock lock;
    return ready_ && haveData_;
}

bool ICACHE_RAM_ATTR MurmurLink::sendsData() const
{
    MurmurLock lock;
    return tx_ ? shared_ : !asks();
}

void ICACHE_RAM_ATTR MurmurLink::requestRestart()
{
    MurmurLock lock;
    restart_ = true;
    ready_ = false;
}

bool ICACHE_RAM_ATTR MurmurLink::company() const
{
    MurmurLock lock;
    return tx_ && shared_ && (others_ || recent_);
}

bool ICACHE_RAM_ATTR MurmurLink::several() const
{
    MurmurLock lock;
    return tx_ && others_;
}

bool ICACHE_RAM_ATTR MurmurLink::fresh() const
{
    MurmurLock lock;
    return tx_ && sharing_;
}

void ICACHE_RAM_ATTR MurmurLink::idleFrame(uint8_t frame[6]) const
{
    memset(frame, 0, 6);
    frame[0] = 15;
    frame[1] = session_.receiver() & 0xFF;
    frame[2] = session_.receiver() >> 8;
    frame[3] = tx_ ? kFromTx : 0;
}

void ICACHE_RAM_ATTR MurmurLink::sync()
{
    MurmurLock lock;
    if (!tx_) heard_ = true;
    free_ = true;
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
        rest_ = vain && !(dice_ & (session_.met() || vain_ >= kLongVain * patience ? 3 : 7));
        if (vain && blocks) startPass(fragments_);
    }
    if (!rest_ && vain_ < kLongVain * kVainFragments) ++vain_;
    return rest_;
}

// Under the lock
void MurmurLink::pollTx(uint32_t now)
{
    healthy_ = ready_ && now - lastGood_ < 1000;
    silent_ = !ready_ || now - lastGood_ >= kKeepTelemetry;
    if (heard_) { lastHeard_ = now; heard_ = false; }
    recent_ = now - lastDone_ < kRecent;
    if (now - pausedAt_ >= kPause) paused_ = false;
    const bool silence = now - lastHeard_ >= kCallTimeout; // the RX that we call doesn't answer
    if (output_ && ready_) {
        // The RX that has our telemetry key is back, or nobody answers, or the exchange doesn't get on
        const bool back = callee_ == (uint16_t)owner_ && (int32_t)(lastGood_ - lastStart_) > 0 && outgoing_[1] == 1 && !asks_;
        if (back || silence || now - lastStart_ >= kRetry) {
            output_ = asks_ = false;
            paused_ = !back;
            pausedAt_ = now;
        }
    } else if (output_ && silence && asks_ && callee_ && asker_ != callee_)
        output_ = false; // but another one is there: poll() calls any RX again
    // Not during an exchange, except when we have no telemetry key: then the RX may have finished it without us
    if (shared_ && (others_ || silent_ || (recent_ && freeIsDue())) && (!output_ || !ready_) && now - lastTold_ >= 1000) {
        lastTold_ = now;
        tell_ = 1;
    }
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
    uint8_t out[MurmurSession::MessageSize];
    noEntropy_ = !(session_.start(out, to) & MurmurSession::Send);
    started_ = true;
    lastStart_ = lastHeard_ = now;
    if (!noEntropy_) publish(out);
}

MurmurLink::Heard MurmurLink::poll(uint32_t now, uint32_t count)
{
    bool restart, ready, busy, lost, asks, paused, told;
    uint16_t asker;
    {
        MurmurLock lock;
        now_ = now;
        if (now - sharedAt_ >= kShare) sharing_ = false;
        if (goodData_) { lastGood_ = now; goodData_ = false; }
        if (wasFree_) { lastFree_ = now; wasFree_ = false; }
        if (tx_) pollTx(now);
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
    if (tx_) {
        if (!started_ || restart)
            call(now, 0, true);
        else if (lost)
            call(now, callee_, false);
        else if (!ready && (!busy || now - lastStart_ >= kRetry)) {
            if (!noEntropy_ || now - lastStart_ >= kRetry) call(now, 0, false);
        } else if (ready && !busy && asks && !paused && (!noEntropy_ || now - lastStart_ >= kRetry))
            call(now, asker, false);
    } else if (restart) {
        MurmurLock lock;
        invalidate_();
    }

    // At most one received frame per loop, and therefore at most one HMAC
    // exchange step. An unauthenticated RF flood cannot make an unbounded loop.
    uint8_t frame[6], message[MurmurSession::MessageSize], out[MurmurSession::MessageSize];
    {
        MurmurLock lock;
        if (!count_) return told ? Envelope : Nothing;
        memcpy(frame, incoming_[head_], 6);
        head_ = (head_ + 1) % 8;
        --count_;
    }
    const bool whole = assembler_.receive(frame, 6, message);
    // Our REPLY goes on while the TX is still at it. At a slow rate its answer can take longer than 5 s.
    if (!tx_ && outgoing_[1] == 2 && (whole || assembler_.fits())) lastHeard_ = now;
    if (!whole) return assembler_.fits() ? Fragment : Nothing;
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
    session_.tick(now);
    if (reply) {
        MurmurLock lock;
        // The RC key can be a new one if no RX uses it: we have just started, or its only RX has lost it
        const bool renew = !shared_ || (from == owner_ && !others_ && !offered_ && MurmurSession::keyless(message));
        if (renew) share_ = !shared_ && !MurmurSession::alone(message);
        const bool mute = !silent_ && from != owner_;
        // It had keys before our start, and has met another RX. That one may be flying, although we don't hear it.
        const bool several = others_ || (renew ? share_ && !MurmurSession::keyless(message) : from != owner_);
        session_.offer(count, mute * MurmurSession::Mute | (share_ || sharing_) * MurmurSession::Share |
                              several * MurmurSession::Several, renew);
    }
    const uint8_t result = session_.receiveFramed(message, out);
    if (result != MurmurSession::Ignored) {
        assembler_.used();
        strays_ = 0;
    } else {
        MurmurLock lock;
        if (tx_) {
            if (reply && (uint16_t)from != callee_) { stranger_ = frame[0] >> 4; asks_ = true; asker_ = from; }
            else if (confirms() && strays_ < kLostStrays) strays_ += MurmurSessionFrames::fragments(message[1]);
        } else {
            // The TX talks to another RX. That one has the answer it waits for, so ours is of no use.
            stranger_ = frame[0] >> 4;
            hush_ = 2;
            output_ = false;
            if (message[1] == 5) { session_.meet(); others_ = true; } // 5: GRANT
        }
    }
    if (result & MurmurSession::Activated) {
        finished(now, result & MurmurSession::NewUplink);
        MurmurLock lock;
        if (tx_) stranger_ = frame[0] >> 4; // the RX may repeat its READY a few times
    }
    if (result & MurmurSession::Send) {
        {
            MurmurLock lock;
            lastHeard_ = lastStart_ = now;
            run_ = 0;
            stranger_ = 16;
            if (tx_) {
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
    return result != MurmurSession::Ignored ? Message : Fragment;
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
