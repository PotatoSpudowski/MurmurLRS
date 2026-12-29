#include "MurmurLink.h"
#include <unity.h>
#include <cstring>
#include <memory>

static uint8_t master[16] = {1,2,3,4};
static uint8_t txUp[16], txDown[16], rxUp[16], rxDown[16];
static unsigned txInstalls, rxInstalls, txInvalidations, rxInvalidations;
static bool txKeyed, rxKeyed; // keys installed in the OTA layer
// The TX has a new key for its packets as soon as it sends CONFIRM, and one for the telemetry after READY.
static void txInstall(const uint8_t *u, const uint8_t *d, uint32_t) {
    if (u) { ++txInstalls; txKeyed = true; memcpy(txUp,u,16); }
    if (d) memcpy(txDown,d,16);
}
static void rxInstall(const uint8_t *u, const uint8_t *d, uint32_t) { ++rxInstalls; rxKeyed = true; if (u) memcpy(rxUp,u,16); memcpy(rxDown,d,16); }
static void txInvalidate() { ++txInvalidations; txKeyed = false; }
static void rxInvalidate() { ++rxInvalidations; rxKeyed = false; }
struct Random {
    MurmurLink *interruptTarget = nullptr;
    bool restoreDownlink = false;
    uint32_t count;
    bool fail = false;
    unsigned failed = 0;
    explicit Random(uint32_t n) : count(n) {}
};
static bool randomBytes(void *ctx, uint8_t out[16]) {
    auto &r = *static_cast<Random *>(ctx);
    if (r.fail) { ++r.failed; return false; }
    if (r.interruptTarget) {
        if (r.restoreDownlink) r.interruptTarget->authenticated();
        else r.interruptTarget->requestRestart();
        r.interruptTarget = nullptr;
    }
    ++r.count;
    memset(out, 0x55, 16);
    for (unsigned i=0; i<4; ++i) out[i] = r.count >> (i*8);
    return true;
}

struct Pair {
    Random a{100}, b{200};
    std::unique_ptr<MurmurLink> tx, rx;
    uint32_t time = 0;
    unsigned rcSlots = 0; // uplink slots that carried RC on installed keys
    unsigned gap = 0, longest = 0; // slots in a row without RC at the RX
    bool heard = true, hears = true; // the RX
    uint8_t rxId = 0; // of its latest fragment
    Pair() {
        txInstalls = rxInstalls = txInvalidations = rxInvalidations = 0;
        bootTx(); bootRx();
    }
    void bootTx() { txKeyed = false; tx.reset(new MurmurLink(true,master,randomBytes,&a,txInstall,txInvalidate)); }
    void bootRx() { rxKeyed = false; rx.reset(new MurmurLink(false,master,randomBytes,&b,rxInstall,rxInvalidate,0xa0001)); }
    bool connected() const { return tx->ready() && rx->ready() && !memcmp(txUp,rxUp,16) && !memcmp(txDown,rxDown,16); }
    // One slot of the TX and one for telemetry. Without good keys the RX sends idle envelopes, as
    // MurmurPrepareSessionPacket does.
    void step(bool loss = false, bool data = true, bool downlink = true) {
        tx->poll(time); rx->poll(time);
        uint8_t f[6];
        const bool txSession = tx->takeFrame(f), rc = !txSession && tx->sendsData();
        if (rc) ++rcSlots;
        if (txSession && hears && (!loss || time % 70 != 0)) {
            rx->receive(f);
            if (loss && time % 110 == 0) rx->receive(f);
        }
        ++gap;
        if (rc && data && hears && rxKeyed && !memcmp(txUp,rxUp,16)) { rx->authenticated(); gap = 0; }
        if (gap > longest) longest = gap;
        const uint8_t number = time / 10 % 128;
        tx->useSlot(number);
        downlink = downlink && heard;
        const bool rxUses = rx->useSlot(number), rxSends = rxUses && rx->takeFrame(f), telemetry = rxUses && !rxSends && rx->sendsData();
        if (rxUses && !rxSends && !telemetry) rx->idleFrame(f);
        if (rxSends) rxId = f[0] >> 4;
        if (rxUses && !telemetry && downlink && (!loss || time % 90 != 0)) {
            tx->receive(f);
            if (loss && time % 130 == 0) tx->receive(f);
        }
        if (telemetry && data && downlink && !memcmp(txDown,rxDown,16)) tx->authenticated();
        time += 10;
    }
    void wait(uint32_t ms) { for (const uint32_t end = time + ms; time != end; ) step(); }
    void connectWithin(uint32_t ms, bool loss = false) {
        for (const uint32_t start = time; !connected(); step(loss))
            if (time - start >= ms) TEST_FAIL_MESSAGE("Session did not converge");
    }
    void connect(bool loss = false) { connectWithin(25000, loss); }
};

void test_link_loss_duplicates_and_no_reinstallation() {
    Pair p; p.connect(true);
    TEST_ASSERT_EQUAL_MEMORY(txUp,rxUp,16);
    TEST_ASSERT_EQUAL_MEMORY(txDown,rxDown,16);
    TEST_ASSERT_NOT_EQUAL(0,memcmp(txUp,txDown,16));
    for (unsigned i=0; i<1000; ++i) p.step(true);
    TEST_ASSERT_EQUAL(1,txInstalls); TEST_ASSERT_EQUAL(1,rxInstalls);
}
void test_independent_reboots_rekey() {
    Pair p; p.connect();
    uint8_t old[16]; memcpy(old,txUp,16);
    p.bootRx(); p.connect(true);
    TEST_ASSERT_NOT_EQUAL(0,memcmp(old,txUp,16));
    memcpy(old,txUp,16);
    p.bootTx(); p.connect(true);
    TEST_ASSERT_NOT_EQUAL(0,memcmp(old,txUp,16));
}
void test_entropy_failure_blocks_data_and_recovers() {
    Pair p; p.a.fail = true;
    for (unsigned i=0;i<100;++i) p.step();
    TEST_ASSERT_FALSE(p.tx->ready()); TEST_ASSERT_FALSE(p.rx->ready());
    TEST_ASSERT_EQUAL(0,txInstalls); TEST_ASSERT_EQUAL(0,rxInstalls);
    p.a.fail=false; p.connect();
    TEST_ASSERT_TRUE(p.tx->ready());
}
// A probe that cannot get entropy must not leave the TX probing (TLM 1:2) for good.
void test_entropy_failure_during_probe_keeps_session() {
    Pair p; p.connect();
    const uint8_t idle[6] = {15};
    p.a.fail = true;
    for (unsigned i=0;i<150;++i) { p.tx->receive(idle); p.step(false,true,false); }
    TEST_ASSERT_EQUAL(1,p.a.failed); // one attempt in 1.5 s, not one per loop
    p.a.fail = false;
    for (unsigned i=0;i<100;++i) p.step();
    TEST_ASSERT_TRUE(p.tx->ready());
    TEST_ASSERT_EQUAL(1,txInstalls);
}
// Issue #26: losing the downlink must not stop the uplink.
void test_downlink_loss_keeps_session() {
    Pair p; p.connect();
    uint8_t old[16]; memcpy(old,txUp,16);
    const unsigned invalidations = txInvalidations;
    for (unsigned i=0;i<6000;++i) {
        p.step(false,true,false);
        TEST_ASSERT_TRUE(p.tx->ready());
    }
    for (unsigned i=0;i<100;++i) p.step();
    TEST_ASSERT_EQUAL(invalidations,txInvalidations);
    TEST_ASSERT_EQUAL(1,txInstalls);
    TEST_ASSERT_EQUAL_MEMORY(old,txUp,16);
}
void test_rx_reboot_rekeys_within_seconds() {
    Pair p; p.connect();
    uint8_t old[16]; memcpy(old,txUp,16);
    p.bootRx();
    unsigned steps = 0;
    while (!p.connected()) {
        p.step();
        TEST_ASSERT_LESS_THAN(300,++steps); // 3 s
    }
    TEST_ASSERT_NOT_EQUAL(0,memcmp(old,txUp,16));
}
void test_idle_envelopes_ignored_while_downlink_authenticates() {
    Pair p; p.connect();
    const unsigned invalidations = txInvalidations;
    const uint8_t idle[6] = {15};
    for (unsigned i=0;i<1000;++i) { p.tx->receive(idle); p.step(); }
    TEST_ASSERT_EQUAL(invalidations,txInvalidations);
    TEST_ASSERT_EQUAL(1,txInstalls);
}
// Idle envelopes carry no authentication. Forged ones while the downlink is
// jammed must not stop RC: the TX keeps its keys until a fresh authenticated REPLY.
void test_forged_idle_envelopes_cannot_drop_keys() {
    Pair p; p.connect();
    uint8_t old[16]; memcpy(old,txUp,16);
    const unsigned invalidations = txInvalidations;
    const uint8_t idle[6] = {15};
    p.rcSlots = 0;
    for (unsigned i=0;i<3000;++i) {
        p.tx->receive(idle);
        p.step(false,true,false);
        TEST_ASSERT_TRUE(txKeyed);
    }
    TEST_ASSERT_GREATER_THAN(1400,p.rcSlots); // every other uplink slot (no TLM slots here)
    TEST_ASSERT_EQUAL_MEMORY(old,txUp,16);
    for (unsigned i=0;i<1000;++i) p.step();
    TEST_ASSERT_TRUE(p.tx->ready());
    TEST_ASSERT_TRUE(txKeyed && rxKeyed && !memcmp(txUp,rxUp,16));
    TEST_ASSERT_EQUAL(invalidations,txInvalidations);
}
// A REPLY that arrives when the TX calls nobody any more is stale. It may start a new call, but that must leave
// RC at least every other slot, and all of them again when nobody answers.
void test_late_reply_keeps_rc() {
    Random d{400};
    MurmurLink other(false, master, randomBytes, &d, [](const uint8_t *, const uint8_t *, uint32_t) {}, [] {}, 0xb0002);
    Pair p; p.connect();
    uint8_t old[16]; memcpy(old,txUp,16);
    const uint8_t idle[6] = {15};
    p.tx->receive(idle);
    uint8_t reply[20][6]; unsigned n = 0;
    for (unsigned i=0;n<20 && i<2000;++i, p.time += 10) {
        p.tx->poll(p.time); other.poll(p.time);
        uint8_t f[6];
        if (p.tx->takeFrame(f)) other.receive(f);
        if (other.takeFrame(f)) memcpy(reply[n++], f, 6); // held back
    }
    TEST_ASSERT_EQUAL(20,n);
    p.wait(3000);
    TEST_ASSERT_TRUE(p.tx->ready()); // that call is over
    for (unsigned i=0;i<n;++i) { p.tx->receive(reply[i]); p.step(); }
    p.rcSlots = 0;
    p.wait(3000);
    TEST_ASSERT_GREATER_THAN(149,p.rcSlots);
    p.rcSlots = 0;
    p.wait(1000);
    TEST_ASSERT_EQUAL(100,p.rcSlots);
    TEST_ASSERT_EQUAL(1,txInstalls);
    TEST_ASSERT_EQUAL_MEMORY(old,txUp,16);
}
// A rebooted RX that answers the HELLO of a call that is over repeats that REPLY and
// sends no idle envelopes. The TX must call it again.
void test_rebooted_rx_answering_old_call_rekeys() {
    Pair p; p.connect();
    const uint8_t idle[6] = {15};
    p.tx->receive(idle);
    uint8_t hello[20][6]; unsigned n = 0; // two passes: every fragment at least once
    for (unsigned i=0;n<20 && i<400;++i) { uint8_t f[6]; p.tx->poll(p.time += 10); if (p.tx->takeFrame(f)) memcpy(hello[n++], f, 6); }
    TEST_ASSERT_EQUAL(20,n);
    p.wait(3000);
    TEST_ASSERT_TRUE(p.tx->ready());
    uint8_t prev[16]; memcpy(prev,txUp,16);
    p.bootRx();
    for (unsigned i=0;i<n;++i) { p.rx->receive(hello[i]); p.rx->poll(p.time); }
    p.connectWithin(3000);
    TEST_ASSERT_NOT_EQUAL(0,memcmp(prev,txUp,16));
}
// The RX reboots after answering a HELLO but before the CONFIRM arrives: it can
// never answer that CONFIRM. Its idle envelopes must restart the handshake at once,
// not after the 10 s retry, with and without current keys on the TX.
static void rebootRxDuringConfirm(Pair &p) {
    for (unsigned i=0; i<2000; ++i, p.time += 10) {
        p.tx->poll(p.time); p.rx->poll(p.time);
        uint8_t f[6];
        if (p.tx->takeFrame(f)) {
            if ((f[0] & 15) == 0 && f[2] == 3) { p.bootRx(); return; } // first CONFIRM fragment
            p.rx->receive(f);
        }
        const bool rxSends = p.rx->takeFrame(f);
        if (!rxSends && !p.rx->ready()) { memset(f, 0, 6); f[0] = 15; }
        if (rxSends || !p.rx->ready()) p.tx->receive(f);
    }
    TEST_FAIL_MESSAGE("TX never sent CONFIRM");
}
void test_rx_reboot_during_handshake_restarts_at_once() {
    for (int keyed = 0; keyed < 2; ++keyed) {
        Pair p;
        if (keyed) { p.connect(); p.bootRx(); }
        rebootRxDuringConfirm(p);
        unsigned steps = 0;
        while (!p.connected()) {
            p.step();
            TEST_ASSERT_LESS_THAN(300,++steps); // 3 s, not 10
        }
    }
}
// The RX has rebooted, the TX calls it and sends CONFIRM. None of its fragments reaches the RX; they are returned.
static void callUntilConfirm(Pair &p, uint8_t confirm[4][6]) {
    p.bootRx();
    unsigned got = 0; // a bit per fragment
    for (unsigned i=0; got != 15 && i<2000; ++i, p.time += 10) {
        p.tx->poll(p.time); p.rx->poll(p.time);
        uint8_t f[6];
        if (p.tx->takeFrame(f)) {
            if (got || ((f[0] & 15) == 0 && f[2] == 3)) { // from the first CONFIRM fragment on
                TEST_ASSERT_LESS_THAN(4,f[0] & 15);
                memcpy(confirm[f[0] & 15],f,6);
                got |= 1 << (f[0] & 15);
            } else p.rx->receive(f);
        }
        if (!p.rx->takeFrame(f)) p.rx->idleFrame(f);
        p.tx->receive(f);
    }
    TEST_ASSERT_EQUAL(15,got);
}
// The RX goes away before it gets the CONFIRM. The call must end, and RC must get every slot again.
void test_unanswered_confirm_ends() {
    Pair p; p.connect();
    uint8_t confirm[4][6]; callUntilConfirm(p,confirm);
    p.heard = p.hears = false;
    p.wait(3000);
    TEST_ASSERT_TRUE(p.tx->ready());
    p.rcSlots = 0;
    p.wait(5000);
    TEST_ASSERT_GREATER_THAN(490,p.rcSlots); // and one envelope per second
}
// The TX has given up on an exchange that it had confirmed. If that CONFIRM reaches the RX late, the RX has
// the sticks, but a telemetry key that the TX does not know, and repeats READY. The TX must call it again.
void test_late_confirm_of_dropped_exchange_brings_telemetry_back() {
    Pair p; p.connect();
    uint8_t confirm[4][6]; callUntilConfirm(p,confirm);
    p.heard = p.hears = false;
    p.wait(3000);
    TEST_ASSERT_TRUE(p.tx->ready());
    p.heard = p.hears = true;
    for (unsigned i=0;i<4;++i) { p.rx->receive(confirm[i]); p.rx->poll(p.time); }
    TEST_ASSERT_EQUAL_MEMORY(txUp,rxUp,16); // the sticks
    TEST_ASSERT_NOT_EQUAL(0,memcmp(txDown,rxDown,16));
    p.step(); p.longest = 0;
    p.connectWithin(9000);
    TEST_ASSERT_LESS_THAN(12,p.longest); // the sticks go on. Only the first pass of a GRANT takes all slots
}
// Right after an RX reboot, an old HELLO from an earlier session reaches the RX
// before any of its idle envelopes reach the TX. The RX then repeats its REPLY and
// sends no idle envelopes; the TX must still start a probe and rekey.
void test_rx_answering_old_hello_after_reboot_still_rekeys() {
    Random c{300};
    MurmurLink old(true, master, randomBytes, &c, [](const uint8_t *, const uint8_t *, uint32_t) {}, [] {});
    old.poll(0); old.poll(0); // computes its key pair, then sends HELLO
    uint8_t hello[10][6]; unsigned n = 0;
    for (uint8_t f[6]; n < 10 && old.takeFrame(f); ) memcpy(hello[n++], f, 6);
    TEST_ASSERT_EQUAL(10,n);
    Pair p; p.connect();
    uint8_t prev[16]; memcpy(prev,txUp,16);
    p.bootRx();
    for (unsigned i=0;i<n;++i) { p.rx->receive(hello[i]); p.rx->poll(p.time); }
    unsigned steps = 0;
    while (!p.connected()) {
        p.step();
        TEST_ASSERT_LESS_THAN(500,++steps); // 5 s
    }
    TEST_ASSERT_NOT_EQUAL(0,memcmp(prev,txUp,16));
}
// The same after the TX sent CONFIRM, with and without current keys on the TX: the RX
// reboots and answers an old HELLO, or even finishes that other exchange. It repeats
// that REPLY or READY and sends no idle envelopes. The TX must start over at once, not
// after the 10 s retry or never.
void test_rx_in_another_exchange_after_confirm_restarts_at_once() {
    for (int mode = 0; mode < 4; ++mode) {
        const bool keyed = mode & 1, finish = mode & 2;
        Random c{300};
        MurmurLink old(true, master, randomBytes, &c, [](const uint8_t *, const uint8_t *, uint32_t) {}, [] {});
        Pair p;
        if (keyed) { p.connect(); p.bootRx(); }
        rebootRxDuringConfirm(p);
        bool answered = false;
        for (unsigned i=0; !(finish ? p.rx->ready() : answered); ++i) {
            TEST_ASSERT_LESS_THAN(200,i);
            uint8_t f[6];
            old.poll(0); p.rx->poll(p.time);
            if (old.takeFrame(f)) p.rx->receive(f);
            if (p.rx->takeFrame(f)) { answered = true; old.receive(f); }
        }
        unsigned steps = 0;
        while (!p.connected()) {
            p.step();
            TEST_ASSERT_LESS_THAN(300,++steps); // 3 s
        }
    }
}
// A live RX repeating READY until it hears valid uplink is not a stray exchange:
// with no authenticated downlink for seconds, the TX must not probe.
void test_ready_repeats_without_downlink_do_not_probe() {
    Pair p;
    for (unsigned i=0; !p.connected(); ++i) {
        p.step(false,false);
        TEST_ASSERT_LESS_THAN(2500,i);
    }
    for (unsigned i=0;i<300;++i) { p.step(false,false); TEST_ASSERT_TRUE(p.tx->ready()); }
    TEST_ASSERT_EQUAL(1,txInstalls);
}
// Idle envelopes are not authenticated. Forged ones between a live RX's frames must
// not restart the handshake: the RX's REPLY and READY repeats reset the idle run.
static unsigned establishSteps(bool forgeIdle) {
    Pair p;
    const uint8_t idle[6] = {15,0,0,0,0,0};
    unsigned steps = 0;
    while (!p.connected()) {
        p.step();
        if (forgeIdle) p.tx->receive(idle);
        TEST_ASSERT_LESS_THAN(2500,++steps);
    }
    return steps;
}
void test_forged_idle_between_live_frames_does_not_restart() {
    const unsigned clean = establishSteps(false);
    const unsigned cleanInvalidations = txInvalidations;
    TEST_ASSERT_EQUAL(clean,establishSteps(true));
    TEST_ASSERT_EQUAL(cleanInvalidations,txInvalidations);
}
// Nor may whole messages of other exchanges between a live RX's frames: each message
// of our own exchange resets that run too.
void test_foreign_messages_between_live_frames_do_not_restart() {
    Pair p;
    bool confirming = false;
    for (unsigned i=0;i<600;++i, p.time += 10) {
        p.tx->poll(p.time); p.rx->poll(p.time);
        uint8_t f[6];
        if (p.tx->takeFrame(f)) {
            if ((f[0] & 15) == 0) {
                if (confirming) TEST_ASSERT_EQUAL(3,f[2]); // no new HELLO
                confirming = f[2] == 3;
            }
            if (!confirming) p.rx->receive(f); // no CONFIRM arrives: the RX repeats REPLY
        }
        if (!p.rx->takeFrame(f)) continue;
        p.tx->receive(f);
        // One fragment of a READY without a valid tag, under another ID than the RX's.
        const uint8_t ready[6] = {uint8_t(((f[0] & 0xF0) ^ 0x80) | (i & 3)),0,uint8_t(i & 3 ? 0 : 4)};
        p.tx->receive(ready); p.tx->poll(p.time);
    }
    TEST_ASSERT_TRUE(confirming);
}
void test_overflow_and_malformed_frames_are_bounded() {
    Pair p;
    uint8_t bad[6] = {15,1,2,3,4,5};
    for (unsigned i=0;i<1000;++i) p.rx->receive(bad);
    bad[0]=0;
    for (unsigned i=0;i<1000;++i) p.rx->receive(bad);
    for (unsigned i=0;i<20;++i) p.step();
    p.connect(true);
    TEST_ASSERT_EQUAL(1,rxInstalls);
    TEST_ASSERT_LESS_OR_EQUAL(1224,sizeof(MurmurLink));
}
void test_counter_exhaustion_requests_fresh_session() {
    Pair p; p.connect();
    uint8_t old[16]; memcpy(old,txUp,16);
    p.tx->requestRestart();
    TEST_ASSERT_FALSE(p.tx->ready());
    p.connect();
    TEST_ASSERT_NOT_EQUAL(0,memcmp(old,txUp,16));
}
void test_millis_wrap_does_not_break_establishment_or_liveness() {
    Pair p; p.time = UINT32_MAX - 300;
    p.connect(true);
    for (unsigned i=0;i<1000;++i) p.step(true);
    TEST_ASSERT_EQUAL(1,txInstalls); TEST_ASSERT_EQUAL(1,rxInstalls);
}

void test_fragments_do_not_count_as_authenticated_data() {
    Pair p;
    for (unsigned i=0;i<500 && !(p.tx->ready() && p.rx->ready());++i) p.step(false,false);
    TEST_ASSERT_TRUE(p.tx->ready()); TEST_ASSERT_TRUE(p.rx->ready());
    TEST_ASSERT_FALSE(p.tx->hasAuthenticatedData());
    TEST_ASSERT_FALSE(p.rx->hasAuthenticatedData());
    p.tx->authenticated(); p.rx->authenticated();
    TEST_ASSERT_TRUE(p.tx->hasAuthenticatedData());
    TEST_ASSERT_TRUE(p.rx->hasAuthenticatedData());
    p.tx->requestRestart();
    TEST_ASSERT_FALSE(p.tx->hasAuthenticatedData());
}

void test_periodic_frame_loss_does_not_starve_same_fragment() {
    Pair p;
    for (unsigned i=0;i<10000;++i) {
        p.tx->poll(i); p.rx->poll(i);
        uint8_t frame[6];
        // Drop exactly the same physical slot on every ten-slot pass.
        if (p.tx->takeFrame(frame) && i%10 != 0) p.rx->receive(frame);
        if (p.rx->takeFrame(frame) && i%10 != 0) p.tx->receive(frame);
        if (p.tx->ready() && p.rx->ready()) break;
        TEST_ASSERT_LESS_THAN(9999,i);
    }
    TEST_ASSERT_TRUE(p.tx->ready()); TEST_ASSERT_TRUE(p.rx->ready());
}

// A restart during a sliced start must invalidate immediately even while
// start() is waiting for the current computation to finish.
void test_restart_during_sliced_start() {
    Pair p;
    p.tx->setWorkPerPoll(10);
    for (unsigned i=0;i<20;++i) p.step();
    TEST_ASSERT_EQUAL(1,txInvalidations);
    p.tx->requestRestart();
    p.step();
    TEST_ASSERT_EQUAL(2,txInvalidations);
    TEST_ASSERT_FALSE(p.tx->ready());
    p.connect();
    TEST_ASSERT_EQUAL(2,txInvalidations);
    TEST_ASSERT_EQUAL(1,txInstalls);
}

// On a device each loop gets a time slice of X25519 work. Here each 10 ms step gets
// one ladder step, far less than a real loop: the link still pairs, and after an RX
// reboot the TX keeps its keys and RC until the new exchange completes.
void test_sliced_key_exchange_pairs_and_rekeys() {
    Pair p;
    p.tx->setWorkPerPoll(10); p.rx->setWorkPerPoll(10);
    unsigned steps = 0;
    while (!p.connected()) {
        p.step();
        TEST_ASSERT_LESS_THAN(1500,++steps); // four scalar multiplications, two at a time
    }
    TEST_ASSERT_EQUAL(1,txInvalidations);
    TEST_ASSERT_GREATER_THAN(400,steps); // the slicing did hold it back
    for (unsigned i=0;i<400;++i) p.step(); // the TX's next key pair, computed ahead
    uint8_t old[16]; memcpy(old,txUp,16);
    const unsigned invalidations = txInvalidations;
    p.bootRx();
    p.rx->setWorkPerPoll(10);
    p.rcSlots = 0;
    steps = 0;
    while (!p.connected()) {
        p.step();
        TEST_ASSERT_TRUE(txKeyed);
        TEST_ASSERT_LESS_THAN(1500,++steps);
    }
    TEST_ASSERT_GREATER_THAN(steps / 8,p.rcSlots);
    TEST_ASSERT_NOT_EQUAL(0,memcmp(old,txUp,16));
    TEST_ASSERT_EQUAL(invalidations,txInvalidations);
}

// The TX calls the RX, the RX answers, and the TX's GRANT does not reach it. Only
// idle envelopes follow (forged ones, here), so the TX starts over: it drops that
// exchange and computes a new key pair, about 300 polls at this work rate.
enum class DuringProbe { Normal, RepeatPair, Restart, Authenticate };
static void restartProbeAfterConfirm(Pair &p, DuringProbe event = DuringProbe::Normal) {
    p.connect();
    p.tx->setWorkPerPoll(10);
    for (unsigned i=0;i<400;++i) p.step(); // the TX's next key pair, computed ahead
    const uint8_t idle[6] = {15,1}; // from the RX
    for (unsigned i=0;i<150 && p.tx->ready();++i) { p.tx->receive(idle); p.step(false,true,false); }
    TEST_ASSERT_FALSE(p.tx->ready()); // probing with a HELLO
    bool confirm = false;
    for (unsigned i=0; !confirm && i<2000; ++i, p.time += 10) {
        p.tx->poll(p.time); p.rx->poll(p.time);
        uint8_t f[6];
        if (p.tx->takeFrame(f)) {
            if ((f[0] & 15) == 0 && f[2] == 5) confirm = true; // first GRANT fragment
            else p.rx->receive(f);
        }
        if (p.rx->takeFrame(f)) p.tx->receive(f);
    }
    TEST_ASSERT_TRUE(confirm);
    if (event == DuringProbe::RepeatPair) p.a.count = 100; // repeat the installed pair, detected after sliced work
    if (event == DuringProbe::Restart || event == DuringProbe::Authenticate) {
        p.a.interruptTarget = p.tx.get();
        p.a.restoreDownlink = event == DuringProbe::Authenticate;
    }
    for (unsigned i=0;i<4;++i) { uint8_t f[6]; p.tx->receive(idle); p.tx->poll(p.time += 10); p.tx->takeFrame(f); }
    TEST_ASSERT_NULL(p.a.interruptTarget);
}
void test_sliced_failure_backs_off_during_probe_and_restart() {
    Pair p; restartProbeAfterConfirm(p, DuringProbe::RepeatPair);
    TEST_ASSERT_TRUE(p.tx->busy());
    for (unsigned i=0; i<1500; ++i) p.tx->poll(++p.time);
    TEST_ASSERT_EQUAL(102, p.a.count); // one attempt
    TEST_ASSERT_TRUE(txKeyed && p.tx->ready());
    TEST_ASSERT_FALSE(p.tx->busy()); // the telemetry ratio is as before
    p.a.count = 100;
    p.tx->requestRestart();
    for (unsigned i=0; i<1500; ++i) p.tx->poll(++p.time);
    TEST_ASSERT_FALSE(txKeyed);
    TEST_ASSERT_EQUAL(102, p.a.count);
    p.time += 10000;
    p.connect();
}
// Interrupts go on while the TX draws a new key pair. The next poll sees what they have left.
void test_restart_during_probe_random_draw() {
    Pair p; restartProbeAfterConfirm(p, DuringProbe::Restart);
    TEST_ASSERT_FALSE(p.tx->ready());
    p.tx->poll(++p.time);
    TEST_ASSERT_FALSE(txKeyed);
    TEST_ASSERT_EQUAL(2, txInvalidations);
    p.connect();
    TEST_ASSERT_EQUAL(2, txInvalidations);
}
void test_downlink_during_probe_random_draw() {
    Pair p; restartProbeAfterConfirm(p, DuringProbe::Authenticate);
    p.tx->poll(++p.time);
    TEST_ASSERT_TRUE(txKeyed && p.tx->ready());
    TEST_ASSERT_FALSE(p.tx->busy());
    TEST_ASSERT_EQUAL(1, txInvalidations);
    uint8_t f[6];
    TEST_ASSERT_FALSE(p.tx->takeFrame(f));
}
void test_cancelled_probe_allows_precomputation() {
    Pair p; p.connect();
    p.tx->setWorkPerPoll(10);
    for (unsigned i=0; i<400; ++i) p.step();
    p.tx->poll(p.time);
    const uint8_t idle[6] = {15,1};
    p.tx->receive(idle);
    p.tx->poll(p.time += 1100);
    TEST_ASSERT_FALSE(p.tx->ready());
    for (unsigned i=0; i<400; ++i) {
        p.tx->authenticated();
        p.tx->poll(++p.time);
    }
    TEST_ASSERT_TRUE(p.tx->ready() && txKeyed);
    p.tx->requestRestart();
    p.tx->poll(++p.time);
    uint8_t frame[6] = {15};
    for (unsigned i=0; i<3 && (frame[0] & 15) == 15; ++i) TEST_ASSERT_TRUE(p.tx->takeFrame(frame));
    TEST_ASSERT_NOT_EQUAL(15, frame[0] & 15); // the new HELLO, at once
}
// While the new key pair is computed, the TX must not keep sending the GRANT of the
// exchange it dropped: a live RX that completed it would take a telemetry key that the
// TX never gets.
void test_restarted_probe_stops_sending_dropped_exchange() {
    Pair p; restartProbeAfterConfirm(p);
    const unsigned installs = rxInstalls, invalidations = txInvalidations;
    unsigned sent = 0, first = 0;
    for (unsigned i=0;i<400;++i, p.time += 10) { // its uplink reaches the RX again
        p.tx->poll(p.time); p.rx->poll(p.time);
        uint8_t f[6];
        if (p.tx->takeFrame(f)) {
            if ((f[0] & 15) != 15 && !sent++) first = i;
            p.rx->receive(f);
        }
        TEST_ASSERT_TRUE(txKeyed); // RC continues on the current keys
    }
    TEST_ASSERT_GREATER_THAN(0,sent);
    TEST_ASSERT_GREATER_THAN(250,first); // nothing until the new HELLO
    TEST_ASSERT_EQUAL(installs,rxInstalls); // the dropped exchange never completed
    // RC goes on, so the RX doesn't need this exchange: the call ends, and both keep their keys.
    for (unsigned i=0;i<200;++i) { p.step(); TEST_ASSERT_TRUE(txKeyed); }
    TEST_ASSERT_TRUE(p.tx->ready() && p.rx->ready() && !memcmp(txUp,rxUp,16));
    TEST_ASSERT_EQUAL(installs,rxInstalls);
    TEST_ASSERT_EQUAL(invalidations,txInvalidations);
}
// Authenticated downlink while the new key pair is computed proves that the RX
// kept its keys: the probe ends at once, and no HELLO follows.
void test_good_downlink_during_pair_wait_ends_probe() {
    Pair p; restartProbeAfterConfirm(p);
    const unsigned installs = rxInstalls, invalidations = txInvalidations;
    p.step(); p.step();
    p.rcSlots = 0;
    for (unsigned i=0;i<500;++i) { p.step(); TEST_ASSERT_TRUE(p.tx->ready()); }
    TEST_ASSERT_GREATER_THAN(496,p.rcSlots); // every uplink slot carried RC, but for an envelope now and then
    TEST_ASSERT_EQUAL(installs,rxInstalls);
    TEST_ASSERT_EQUAL(invalidations,txInvalidations);
}

// After a TX reboot at a slow rate, the RX hears the first HELLO only seconds later
// (it resyncs first), so its REPLY can come just before the TX's 10 s retry. The TX
// must finish that exchange rather than drop it just before READY arrives.
static unsigned lateReplyFinishesAt(unsigned *rxInstallsOut) {
    Pair p;
    for (; !p.connected(); p.time += 10) {
        TEST_ASSERT_LESS_THAN(30000,p.time);
        p.tx->poll(p.time); p.rx->poll(p.time);
        uint8_t f[6];
        if (p.time < 8700) { p.tx->takeFrame(f); continue; } // the RX cannot hear the TX yet
        if (p.time % 50) continue; // then one frame each way per 50 ms
        if (p.tx->takeFrame(f)) p.rx->receive(f);
        const bool rxSends = p.rx->takeFrame(f);
        if (!rxSends && !p.rx->ready()) p.rx->idleFrame(f);
        p.tx->receive(f);
    }
    *rxInstallsOut = rxInstalls;
    return p.time;
}
void test_late_reply_finishes_before_retry() {
    unsigned installs = 0;
    const unsigned done = lateReplyFinishesAt(&installs);
    TEST_ASSERT_LESS_THAN(10600,done); // READY came at about 10.15 s
    TEST_ASSERT_EQUAL(1,installs); // one exchange: the TX did not start over
    TEST_ASSERT_EQUAL(1,txInstalls);
}

// The TX takes a new key pair for each start, two random blocks
static unsigned starts(const Pair &p) { return (p.a.count - 100) / 2; }
// At 25 Hz the receiver locks late. Its first REPLY spans 9.56 to
// 10.36 seconds, with six fragments delivered before the normal retry.
static void replyAcrossRetry(Pair &p, unsigned fragments, unsigned first = 9560) {
    for (; p.time <= 10000; ++p.time) {
        p.tx->poll(p.time); p.rx->poll(p.time);
        uint8_t f[6];
        if (p.time >= 8800 && p.time % 80 == 0 && p.tx->takeFrame(f)) p.rx->receive(f);
        if (p.time >= first && p.time % 80 == 40 && p.rx->takeFrame(f) && fragments) {
            p.tx->receive(f);
            --fragments;
        }
    }
    TEST_ASSERT_EQUAL(0,fragments);
}
void test_reply_crossing_retry_finishes_same_exchange() {
    Pair p; replyAcrossRetry(p,6);
    for (; p.time < 10400; ++p.time) {
        p.tx->poll(p.time); p.rx->poll(p.time);
        uint8_t f[6];
        if (p.time % 80 == 40 && p.rx->takeFrame(f)) p.tx->receive(f);
    }
    TEST_ASSERT_EQUAL(1,starts(p));
    p.connect();
    TEST_ASSERT_EQUAL(1,txInstalls);
    TEST_ASSERT_EQUAL(1,rxInstalls);
}
void test_partial_reply_cannot_keep_deferring_retry() {
    Pair p; replyAcrossRetry(p,6);
    p.tx->poll(10001);
    TEST_ASSERT_EQUAL(1,starts(p));
    TEST_ASSERT_FALSE(p.tx->ready());
    p.tx->poll(10441);
    TEST_ASSERT_EQUAL(2,starts(p));
    TEST_ASSERT_EQUAL(0,txInstalls);
}
// The TX hears a REPLY from this time on, beginning with any fragment, because the ones before are lost. The RX leaves
// out what the TX has, so it still takes eleven slots.
static void checkLateReply(unsigned first, unsigned rotation) {
    Pair p;
    for (; p.time <= 10440; ++p.time) {
        p.tx->poll(p.time); p.rx->poll(p.time);
        uint8_t f[6];
        if (p.time >= first - 1640 && (p.time - first + 1640) % 80 == 0 && p.tx->takeFrame(f)) p.rx->receive(f);
        if (p.time < first - rotation * 80 || (p.time - first + 800) % 80) continue;
        TEST_ASSERT_TRUE(p.rx->takeFrame(f));
        if (p.time == first) TEST_ASSERT_EQUAL(rotation,f[0] & 15);
        for (unsigned copies=0; copies<2 && p.time >= first; ++copies) p.tx->receive(f);
    }
    TEST_ASSERT_EQUAL(1,starts(p));
    p.connect();
    TEST_ASSERT_EQUAL(1,starts(p));
    TEST_ASSERT_EQUAL(1,rxInstalls);
}
void test_late_reply_rotation_duplicates_and_slot_boundaries() {
    for (unsigned rotation=0; rotation<11; ++rotation) checkLateReply(9560,rotation);
    checkLateReply(9480,0);
    checkLateReply(9630,0); // five fragments before the retry
    checkLateReply(9639,0); // the last one waits for the poll at 10440 ms
}
void test_missed_slot_ends_grace() {
    Pair p; replyAcrossRetry(p,6);
    p.tx->poll(10050); // the last fragment came in at 9961
    TEST_ASSERT_EQUAL(1,starts(p));
    p.tx->poll(10052);
    TEST_ASSERT_EQUAL(2,starts(p));
}
void test_short_reply_prefix_does_not_delay_retry() {
    Pair p; replyAcrossRetry(p,5);
    p.tx->poll(10001);
    TEST_ASSERT_EQUAL(2,starts(p));
    Pair q; replyAcrossRetry(q,4,9720); // still coming in, but the other seven take until 10520
    q.tx->poll(10001);
    TEST_ASSERT_EQUAL(2,starts(q));
}
void test_restart_preempts_late_reply() {
    Pair p; replyAcrossRetry(p,6);
    p.tx->requestRestart();
    p.tx->poll(10001);
    TEST_ASSERT_EQUAL(2,txInvalidations);
}

// After our CONFIRM, one message the TX cannot use: a stale one, or one put together
// from two messages under the same ID. Here a READY without a valid tag, under another
// ID than the RX is using.
static void strayReady(Pair &p, uint8_t rxId) {
    const uint8_t id = (rxId ^ 8) << 4;
    const uint8_t ready[4][6] = {{uint8_t(id | 0),1,4,0x11,0x22,0x33},{uint8_t(id | 1),9,9,9,9,9},
                                 {uint8_t(id | 2),7,7,7,7,7},{uint8_t(id | 3),5,5,5,5,5}};
    for (unsigned i=0;i<4;++i) { p.tx->receive(ready[i]); p.tx->poll(p.time); }
}
// The RX has rebooted and hears the TX only after 5.8 s. From its keys on, the downlink fades for some time.
// Returns the time until telemetry is back after that.
static uint32_t lateReady(bool stray, uint32_t fade) {
    Pair p; p.connect();
    p.bootRx(); p.hears = false;
    p.wait(5800);
    p.hears = true;
    for (unsigned i=0; !rxKeyed; ++i) { TEST_ASSERT_LESS_THAN(200,i); p.step(); }
    p.heard = false;
    if (stray) strayReady(p, p.rxId);
    p.gap = p.longest = 0;
    p.wait(fade);
    p.heard = true;
    const uint32_t start = p.time;
    p.connectWithin(5000);
    TEST_ASSERT_LESS_THAN(12,p.longest); // the sticks go on
    return p.time - start;
}
// That one message must not make the TX drop an exchange the RX has completed.
void test_stray_message_after_confirm_does_not_restart_probe() {
    for (int stray = 0; stray < 2; ++stray) {
        TEST_ASSERT_LESS_THAN(200,lateReady(stray, 1500));
        TEST_ASSERT_EQUAL(2,rxInstalls); // once in connect(), once for the probe
        TEST_ASSERT_EQUAL(2,txInstalls);
    }
}
// After 2 s without an answer the TX ends the exchange, so that the sticks get all slots. The RX has them, but a
// telemetry key that the TX doesn't know. After the fade the TX says so, and calls it again.
void test_telemetry_comes_back_after_ready_was_lost() {
    lateReady(false, 2500);
    TEST_ASSERT_EQUAL(3,rxInstalls);
    lateReady(false, 20000);
    TEST_ASSERT_EQUAL(3,rxInstalls);
    TEST_ASSERT_EQUAL(2,txInstalls); // the key of the sticks stays
}
// Nor may it start a probe after the exchange completed, when telemetry then pauses.
void test_stray_message_is_forgotten_once_the_exchange_completes() {
    Pair p;
    bool confirmed = false, strayDone = false; uint8_t rxId = 0;
    for (unsigned i=0; !p.connected(); ++i, p.time += 10) {
        TEST_ASSERT_LESS_THAN(2500,i);
        p.tx->poll(p.time); p.rx->poll(p.time);
        uint8_t f[6];
        if (p.tx->takeFrame(f)) {
            if ((f[0] & 15) == 0 && f[2] == 3) confirmed = true;
            p.rx->receive(f);
        }
        const bool rxSends = p.rx->takeFrame(f);
        if (!rxSends && !p.rx->ready()) { memset(f, 0, 6); f[0] = 15; }
        if (rxSends) rxId = f[0] >> 4;
        if (rxSends || !p.rx->ready()) p.tx->receive(f);
        if (confirmed && !strayDone) { strayReady(p, rxId); strayDone = true; }
    }
    TEST_ASSERT_TRUE(strayDone);
    for (unsigned i=0;i<300;++i) { p.step(false,true,false); TEST_ASSERT_TRUE(p.tx->ready()); } // 3 s
    TEST_ASSERT_EQUAL(1,txInstalls);
}

// The RX reboots while the probing TX waits for READY, and answers an old HELLO
// instead. On a poor downlink eight packets of the RX in a row reach the TX every 3 s: one whole REPLY
// of that other exchange, or idle envelopes. The TX must still start over within 10 s.
void test_rx_in_another_exchange_on_poor_downlink_restarts_by_retry() {
    Random c{300};
    MurmurLink old(true, master, randomBytes, &c, [](const uint8_t *, const uint8_t *, uint32_t) {}, [] {});
    Pair p; p.connect(); p.bootRx();
    uint32_t probeAt = 0;
    for (unsigned i=0; !probeAt; ++i, p.time += 10) { // the TX starts its probe
        TEST_ASSERT_LESS_THAN(300,i);
        p.tx->poll(p.time); p.rx->poll(p.time);
        uint8_t f[6];
        p.tx->takeFrame(f);
        const uint8_t idle[6] = {15};
        p.tx->receive(idle);
        if (!p.tx->ready()) probeAt = p.time;
    }
    rebootRxDuringConfirm(p);
    for (unsigned i=0; ; ++i) { // the RX answers the old HELLO
        TEST_ASSERT_LESS_THAN(200,i);
        uint8_t f[6];
        old.poll(0); p.rx->poll(p.time);
        if (old.takeFrame(f)) p.rx->receive(f);
        if (p.rx->takeFrame(f)) { old.receive(f); break; }
    }
    // One pass of the REPLY's fragments, plus one for the pass boundary: one whole REPLY.
    const unsigned pass = MurmurSessionFrames::fragments(2) + 1;
    bool restarted = false;
    unsigned delivered = 0;
    for (; !restarted; p.time += 10) {
        TEST_ASSERT_LESS_THAN(10500,p.time - probeAt);
        p.tx->poll(p.time); p.rx->poll(p.time);
        uint8_t f[6];
        if (p.tx->takeFrame(f)) {
            if ((f[0] & 15) == 0 && f[2] == 1) restarted = true; // a new HELLO
            p.rx->receive(f);
        }
        if (p.time % 3000 == 0) delivered = 0;
        if (!p.rx->takeFrame(f)) p.rx->idleFrame(f);
        if (delivered < pass) { p.tx->receive(f); ++delivered; }
    }
    p.connect();
}

// A whole message shows the RX that the TX is there and in step with it, so the RX may keep a
// connection that has no other proof yet. Fragments of one message that fit together say nearly as
// much. One alone, idle envelopes and noise show nothing.
void test_message_shows_that_the_peer_is_there() {
    Pair p;
    const unsigned length = MurmurSessionFrames::fragments(1); // HELLO
    uint8_t hello[16][6];
    for (unsigned i=0, polls=0; i<length; ++polls) {
        TEST_ASSERT_LESS_THAN(2500,polls);
        p.tx->poll(p.time);
        if (p.tx->takeFrame(hello[i])) ++i;
    }
    const auto heard = [&p](const uint8_t *frame) { p.rx->receive(frame); return p.rx->poll(p.time); };
    const uint8_t idle[6] = {15};
    TEST_ASSERT_EQUAL(MurmurLink::Nothing,heard(idle));
    for (unsigned pass=0; pass<3; ++pass) {
        for (unsigned i=0; i<length; ++i) {
            uint8_t frame[6]; memcpy(frame,hello[i],6);
            if (pass == 0 && i == length-1) frame[1] ^= 1; // damaged
            const bool first = pass == 0 && i == 0;
            if (first) TEST_ASSERT_EQUAL(MurmurLink::Nothing,heard(frame)); // twice is still only one
            uint8_t noise[6]; memcpy(noise,hello[1],6); noise[0] ^= 0x50 * (i + 1); // of other messages
            if (pass == 0 && (i == 0 || i == 2)) TEST_ASSERT_EQUAL(MurmurLink::Nothing,heard(noise));
            // The same HELLO once more also shows it
            TEST_ASSERT_EQUAL(first ? MurmurLink::Nothing : pass > 0 && i == length-1 ? MurmurLink::Message : MurmurLink::Fragment, heard(frame));
        }
        TEST_ASSERT_EQUAL(MurmurLink::Nothing,p.rx->poll(p.time)); // nothing new
        TEST_ASSERT_EQUAL(MurmurLink::Nothing,heard(idle));
    }
    MurmurLink::Heard last = MurmurLink::Nothing;
    for (unsigned i=0; !p.rx->ready(); ++i, p.time += 10) { // REPLY and CONFIRM
        TEST_ASSERT_LESS_THAN(2500,i);
        uint8_t frame[6];
        p.tx->poll(p.time);
        if (p.tx->takeFrame(frame)) last = heard(frame);
        if (p.rx->takeFrame(frame)) p.tx->receive(frame);
    }
    TEST_ASSERT_EQUAL(MurmurLink::Message,last); // CONFIRM
}

// Each end tells the other which fragments have come in, and the other one sends the rest first.
// A bit per fragment of HELLO that the TX sends in so many frames:
static unsigned sentBy(MurmurLink &link, unsigned frames, unsigned *envelopes = nullptr) {
    unsigned sent = 0;
    uint8_t f[6];
    for (unsigned i=0; i<frames; ++i) {
        TEST_ASSERT_TRUE(link.takeFrame(f));
        if (f[0] != 15) sent |= 1 << (f[0] & 15);
        else if (envelopes) ++*envelopes;
    }
    return sent;
}
struct Hello : Pair {
    static constexpr unsigned kAll = 0x3FF, kLength = 10;
    uint8_t frames[kLength][6]; // by index
    Hello() {
        for (unsigned got=0; got!=kAll; time += 10) {
            TEST_ASSERT_LESS_THAN(1000,time);
            uint8_t f[6];
            tx->poll(time);
            if (tx->takeFrame(f)) { memcpy(frames[f[0] & 15],f,6); got |= 1 << (f[0] & 15); }
        }
    }
    void hears(unsigned fragments) {
        for (unsigned i=0; i<kLength; ++i) if (fragments >> i & 1) { rx->receive(frames[i]); rx->poll(time); }
    }
    void tells() { uint8_t f[6]; rx->idleFrame(f); TEST_ASSERT_EQUAL(15,f[0]); tx->receive(f); }
};
void test_missing_fragments_come_first() {
    Hello p;
    p.hears(0x2F7);
    p.tells();
    // One frame in seven goes on in turn, in case the envelope was wrong.
    TEST_ASSERT_LESS_OR_EQUAL(2,__builtin_popcount(sentBy(*p.tx,Hello::kLength) & ~0x108));
    TEST_ASSERT_EQUAL(Hello::kAll,sentBy(*p.tx,2*Hello::kLength)); // that was for one round
    for (unsigned i=0; i<20; ++i) { // for as long as it says so
        p.tells();
        const unsigned sent = sentBy(*p.tx,2);
        TEST_ASSERT_TRUE(sent & 0x108);
    }
    p.hears(0x108); // now it has the whole HELLO
    p.rx->poll(p.time);
    // The RX sends its REPLY until the TX has all of it, and here the TX says what is missing. While
    // it does so, half of its frames are still the HELLO: the REPLY may be an old one.
    uint8_t f[6];
    unsigned told = 0;
    for (unsigned i=0; i<11; ++i) {
        TEST_ASSERT_TRUE(p.rx->takeFrame(f));
        TEST_ASSERT_NOT_EQUAL(15,f[0]);
        if (i % 3) continue;
        p.tx->receive(f); p.tx->poll(p.time);
        told |= 1 << (f[0] & 15);
    }
    unsigned envelopes = 0;
    TEST_ASSERT_EQUAL(Hello::kAll,sentBy(*p.tx,60,&envelopes));
    TEST_ASSERT_EQUAL(30,envelopes);
    do TEST_ASSERT_TRUE(p.tx->takeFrame(f)); while (f[0] != 15);
    p.rx->receive(f);
    TEST_ASSERT_LESS_OR_EQUAL(2,__builtin_popcount(sentBy(*p.rx,7) & told));
    p.connect();
}
// What an envelope says is about one message. It ends with that message, also halfway in a round.
void test_next_message_starts_with_all_its_fragments() {
    Hello p;
    p.hears(0x0FF); p.tells();
    p.hears(0x300); p.rx->poll(p.time);
    uint8_t f[6];
    for (unsigned i=0; i<11; ++i) { TEST_ASSERT_TRUE(p.rx->takeFrame(f)); p.tx->receive(f); p.tx->poll(p.time); }
    p.tx->poll(p.time);
    TEST_ASSERT_EQUAL(15,sentBy(*p.tx,4)); // CONFIRM
    // A new HELLO doesn't share its slots with news about the REPLY to the old one.
    Hello q;
    q.hears(Hello::kAll); q.rx->poll(q.time);
    TEST_ASSERT_TRUE(q.rx->takeFrame(f)); q.tx->receive(f); q.tx->poll(q.time);
    unsigned envelopes = 0;
    sentBy(*q.tx,20,&envelopes); TEST_ASSERT_EQUAL(10,envelopes);
    q.tx->poll(q.time += 11000); q.tx->poll(q.time);
    TEST_ASSERT_EQUAL(Hello::kAll,sentBy(*q.tx,20,&envelopes)); TEST_ASSERT_EQUAL(10,envelopes);
}
// The TX starts over while the RX still answers the HELLO before. That REPLY is of no use, so the new
// HELLO keeps all of its slots. The answer to the new one is news again.
void test_reply_to_an_earlier_hello_is_no_news() {
    for (int restart=0; restart<2; ++restart) {
        Hello p;
        p.hears(Hello::kAll); p.rx->poll(p.time);
        uint8_t f[6], old[6];
        TEST_ASSERT_TRUE(p.rx->takeFrame(old));
        unsigned envelopes = 0;
        if (restart) {
            p.bootTx(); p.tx->poll(p.time); p.tx->poll(p.time);
            sentBy(*p.tx,3);
            p.tx->receive(old); p.tx->poll(p.time);
        } else { // the 10 s are over, and the TX has heard of it before
            p.tx->receive(old); p.tx->poll(p.time);
            sentBy(*p.tx,20,&envelopes); TEST_ASSERT_EQUAL(10,envelopes);
            p.tx->poll(p.time += 11000); p.tx->poll(p.time);
            envelopes = 0;
        }
        TEST_ASSERT_EQUAL(Hello::kAll,sentBy(*p.tx,20,&envelopes));
        TEST_ASSERT_TRUE(p.rx->takeFrame(old));
        p.tx->receive(old); p.tx->poll(p.time);
        for (unsigned i=0; i<20; ++i) {
            TEST_ASSERT_TRUE(p.tx->takeFrame(f));
            if (f[0] == 15) ++envelopes;
            p.rx->receive(f); p.rx->poll(p.time);
        }
        TEST_ASSERT_EQUAL(0,envelopes);
        TEST_ASSERT_TRUE(p.rx->takeFrame(f));
        TEST_ASSERT_NOT_EQUAL(old[0] >> 4,f[0] >> 4);
        p.tx->receive(f); p.tx->poll(p.time);
        sentBy(*p.tx,20,&envelopes); TEST_ASSERT_EQUAL(10,envelopes);
    }
}
// What came in much earlier counts as well. Here only one fragment is missing, and the RX is in its second pass.
void test_late_reply_pass2_hole_fill_finishes_same_exchange() {
    Hello p;
    p.time = 9000;
    p.hears(Hello::kAll); p.rx->poll(p.time);
    uint8_t reply[11][6];
    for (auto &f : reply) TEST_ASSERT_TRUE(p.rx->takeFrame(f));
    for (unsigned i=0; i<11; ++i) if (i != 3) { p.tx->receive(reply[i]); p.tx->poll(p.time); }
    p.tx->receive(reply[1]); p.tx->poll(9980);
    p.tx->receive(reply[3]); p.tx->poll(10060);
    p.time = 10070; p.connect();
    TEST_ASSERT_EQUAL(1,starts(p));
}
// A REPLY that was whole and wrong comes in once more. The TX doesn't wait for that one, but it does for another one.
void test_rejected_reply_does_not_extend_retry() {
    for (unsigned other=0; other<2; ++other) {
        Pair p; p.connect(); p.bootRx();
        while (starts(p) < 2) p.step(); // the TX calls it by its ID
        const uint32_t start = p.time;
        uint8_t f[6], reply[11][6];
        for (unsigned got=0; got!=0x7FF; p.time += 10) { // the TX doesn't hear it yet
            TEST_ASSERT_LESS_THAN(1000,p.time - start);
            p.tx->poll(p.time); p.rx->poll(p.time);
            if (p.tx->takeFrame(f)) p.rx->receive(f);
            if (p.rx->takeFrame(f)) { memcpy(reply[f[0] & 15],f,6); got |= 1 << (f[0] & 15); }
        }
        reply[1][3] ^= 1;
        for (unsigned i=0; i<8; ++i) { p.tx->receive(reply[0]); p.tx->poll(start + 1500 + i * 1000); }
        for (unsigned i=1; i<11; ++i) { p.tx->receive(reply[i]); p.tx->poll(start + 9000); }
        for (unsigned i=0; i<6; ++i) {
            reply[i][0] ^= other << 4;
            p.tx->receive(reply[i]); p.tx->poll(start + 9560 + i * 80);
        }
        p.tx->poll(start + 10020);
        bool calls = false;
        for (unsigned i=0; i<4; ++i) if (p.tx->takeFrame(f) && f[0] != 15) calls = true;
        TEST_ASSERT_EQUAL(other,calls);
    }
}
// A HELLO that is whole, but not right, is needed once more, all of it. The RX can't tell it from one for another
// RX, so it says nothing more about it.
void test_wrong_message_is_asked_for_as_a_whole() {
    Hello p;
    p.frames[4][3] ^= 1;
    p.hears(0x1FF);
    uint8_t f[6];
    p.rx->idleFrame(f); TEST_ASSERT_EQUAL(0x1FF,(f[4] & 15) << 8 | f[5]);
    p.hears(0x200);
    TEST_ASSERT_FALSE(p.rx->takeFrame(f));
    p.rx->idleFrame(f); TEST_ASSERT_EQUAL(0,f[4] << 8 | f[5]);
    p.frames[4][3] ^= 1;
    p.hears(0x01F);
    p.rx->idleFrame(f); TEST_ASSERT_EQUAL(0,f[4] << 8 | f[5]);
    p.hears(0x3E0);
    TEST_ASSERT_TRUE(p.rx->takeFrame(f) || (p.hears(Hello::kAll),p.rx->takeFrame(f)));
}
// Nothing vouches for an envelope. A wrong one costs a round at most, and even if they never stop,
// each fragment goes out again and again.
void test_wrong_envelopes_hold_nothing_back() {
    Hello p;
    const uint8_t id = p.frames[0][0] >> 4;
    const auto wrong = [&](uint8_t who, unsigned got) {
        const uint8_t f[6] = {15,0,0,0,(uint8_t)(who << 4 | got >> 8),(uint8_t)got};
        p.tx->receive(f);
    };
    // Another message, everything, and fragments that a HELLO doesn't have
    const unsigned masks[] = {0x3F7,0x3FF,0x7F7,0xBF7};
    for (unsigned i=0; i<4; ++i) {
        wrong(i ? id : id ^ 1,masks[i]);
        TEST_ASSERT_EQUAL(5,__builtin_popcount(sentBy(*p.tx,5)));
    }
    for (unsigned missing=1; missing<Hello::kAll; missing <<= 1) {
        unsigned sent = 0;
        for (unsigned i=0; i<100; ++i) { wrong(id,Hello::kAll & ~missing); sent |= sentBy(*p.tx,1); }
        TEST_ASSERT_EQUAL(Hello::kAll,sent);
    }
    // The RX connects all the same.
    for (unsigned i=0; !p.tx->ready(); ++i) {
        TEST_ASSERT_LESS_THAN(400,i);
        wrong(id,0x1FF);
        p.step();
    }
}
// The peer can't have what has never gone out. When it says so, it has that fragment from an older message with the same
// ID, or from noise. Then this one is needed, too.
void test_reported_fragments_that_never_went_out() {
    Pair p;
    for (unsigned n=0; n<50; ++n) {
        p.tx->requestRestart(); // a new HELLO
        for (int k=0; k<3; ++k) p.tx->poll(p.time);
        uint8_t f[6];
        TEST_ASSERT_TRUE(p.tx->takeFrame(f));
        const uint16_t got = Hello::kAll & ~(1 << (f[0] + 5) % 10);
        const uint8_t report[6] = {15,0,0,0,(uint8_t)((f[0] & 0xF0) | got >> 8),(uint8_t)got};
        unsigned sent = 1 << (f[0] & 15);
        for (unsigned i=1; i<Hello::kLength; ++i) { p.tx->receive(report); sent |= sentBy(*p.tx,1); }
        TEST_ASSERT_EQUAL(Hello::kAll,sent);
    }
}
// The peer may still have fragments of our last messages. A new one with the same ID would get mixed up with them, so it
// takes another ID. One that goes out again keeps its own, because then those fragments are good.
void test_messages_in_a_row_have_different_ids() {
    Pair p;
    uint8_t ids[400], hello[2][Hello::kLength][6], reply[2] = {};
    for (unsigned n=0; n<400; ++n) {
        p.tx->requestRestart();
        for (int k=0; k<3; ++k) p.tx->poll(p.time);
        uint8_t f[6];
        for (unsigned sent=0; sent!=Hello::kAll; sent |= 1 << (f[0] & 15)) {
            TEST_ASSERT_TRUE(p.tx->takeFrame(f));
            memcpy(hello[n & 1][f[0] & 15],f,6);
        }
        ids[n] = f[0] >> 4;
        for (unsigned k=1; k<=4 && k<=n; ++k) TEST_ASSERT_NOT_EQUAL(ids[n - k],ids[n]);
        const auto answer = [&](unsigned to) {
            for (auto &x : hello[to & 1]) { p.rx->receive(x); p.rx->poll(p.time); }
            TEST_ASSERT_TRUE(p.rx->takeFrame(f));
            return (uint8_t)(f[0] >> 4);
        };
        if (n >= 60) continue; // the RX takes a new key pair after 63 answers
        reply[n & 1] = answer(n);
        if (!n) continue;
        TEST_ASSERT_NOT_EQUAL(reply[0],reply[1]);
        TEST_ASSERT_EQUAL(reply[(n + 1) & 1],answer(n + 1)); // the HELLO before comes in once more
        TEST_ASSERT_EQUAL(reply[n & 1],answer(n));
    }
}
// The RX can have restarted, so its answer may have the ID of a message from before. The TX forgets that one when it
// calls, and the answer needs only one round.
void test_new_call_forgets_older_fragments() {
    uint8_t id = 0;
    for (int before = 0; before < 2; ++before) {
        Pair p;
        for (uint8_t k=0; k<11; ++k) {
            const uint8_t older[6] = {(uint8_t)(id << 4 | k),1,2,3,4,k};
            if (before && k > 5) p.tx->receive(older); // the first ones of the answer would complete it
            p.tx->poll(p.time);
        }
        p.tx->requestRestart();
        for (int k=0; k<3; ++k) p.tx->poll(p.time);
        uint8_t f[6];
        for (unsigned sent=0; sent!=Hello::kAll; sent |= 1 << (f[0] & 15)) {
            TEST_ASSERT_TRUE(p.tx->takeFrame(f));
            p.rx->receive(f); p.rx->poll(p.time);
        }
        for (int k=0; k<11; ++k) {
            TEST_ASSERT_TRUE(p.rx->takeFrame(f));
            if (before) TEST_ASSERT_EQUAL(id,f[0] >> 4);
            p.tx->receive(f); p.tx->poll(p.time);
        }
        id = f[0] >> 4;
        for (int k=0; k<4; ++k) {
            p.tx->poll(p.time);
            TEST_ASSERT_TRUE(p.tx->takeFrame(f)); // CONFIRM
            p.rx->receive(f); p.rx->poll(p.time);
        }
        p.rx->poll(p.time);
        TEST_ASSERT_TRUE(p.rx->ready());
    }
}
// The TX has restarted. The RX still has keys, but its telemetry says nothing to the TX. After a second without RC it
// sends envelopes, which say what has come in of the HELLO.
void test_rx_with_old_keys_tells_what_is_missing() {
    Pair p; p.connect();
    for (unsigned i=0; i<20; ++i) p.step();
    p.bootTx();
    uint8_t f[6];
    const auto hello = [&](unsigned frames) {
        for (unsigned sent = 0; sent < frames; p.time += 10) {
            p.tx->poll(p.time);
            if (p.tx->takeFrame(f)) { ++sent; p.rx->receive(f); }
            p.rx->poll(p.time);
        }
        p.rx->idleFrame(f);
        return __builtin_popcount((f[4] & 15) << 8 | f[5]);
    };
    TEST_ASSERT_EQUAL(6,hello(6));
    TEST_ASSERT_TRUE(p.rx->sendsData()); // RC may only have a gap
    p.time += 1000;
    TEST_ASSERT_EQUAL(7,hello(1));
    TEST_ASSERT_FALSE(p.rx->sendsData());
    // RC on the same keys: the TX has them after all, and this HELLO is history.
    p.rx->authenticated(); p.rx->poll(p.time);
    TEST_ASSERT_TRUE(p.rx->sendsData());
    TEST_ASSERT_EQUAL(0,hello(0));
}
// While the TX probes, RC keeps half of the slots, and the HELLO goes on beside what the TX says about
// the REPLY. That ends when the RX has nothing to send any more: it has restarted.
void test_probe_tells_what_is_missing() {
    Pair p; p.connect();
    const uint8_t idle[6] = {15};
    p.bootRx();
    for (unsigned i=0; i<150 && p.tx->ready(); ++i) { p.tx->receive(idle); p.step(false,true,false); }
    TEST_ASSERT_FALSE(p.tx->ready());
    uint8_t f[6];
    for (; !p.rx->takeFrame(f); p.time += 10) {
        TEST_ASSERT_LESS_THAN(5000,p.time);
        if (p.tx->takeFrame(f)) p.rx->receive(f);
        p.tx->poll(p.time); p.rx->poll(p.time);
    }
    for (unsigned answered=1; answered<2; --answered) {
        p.tx->receive(answered ? f : idle); p.tx->poll(p.time);
        unsigned rc = 0, envelopes = 0, sent = 0;
        for (unsigned i=0; i<80; ++i) {
            uint8_t g[6];
            if (!p.tx->takeFrame(g)) ++rc;
            else if (g[0] == 15) ++envelopes;
            else sent |= 1 << (g[0] & 15);
        }
        TEST_ASSERT_EQUAL(40,rc);
        TEST_ASSERT_EQUAL(answered ? 20 : 0,envelopes);
        TEST_ASSERT_EQUAL(Hello::kAll,sent);
    }
}

// One TX and up to three RXs with the same phrase, at 200 packets per second. If several RXs send in the same slot,
// the TX hears the last one. An RX is in step with the TX from the first SYNC on that it hears.
struct Air {
    struct End {
        Random random{0};
        std::unique_ptr<MurmurLink> link;
        uint8_t up[16], down[16];
        bool keyed = false, inStep = false;
        bool hears = true, heard = true; // the TX, by the TX
        bool selected = true; // in a team race
        double weak = 0; // part of its packets that the TX doesn't hear
        unsigned gap = 0, longest = 0; // slots in a row without RC
        unsigned installs = 0, sent = 0, telemetry = 0; // slots that it has used, packets with its telemetry that came in
        uint32_t count = 0; // of the TX's latest packet, as it came with the last key
        uint32_t came[8] = {}; unsigned oldest = 0; // the last packet with each switch, slots that one of them has waited for the next
    };
    static End *at; // whose link is polled
    static void install(const uint8_t *u, const uint8_t *d, uint32_t count) {
        if (u) { memcpy(at->up,u,16); at->keyed = true; ++at->installs; }
        if (u || count) at->count = count;
        if (d) memcpy(at->down,d,16);
    }
    static void invalidate() { at->keyed = false; }
    End e[4]; // 0: the TX
    uint32_t slot = 0, lastSync = 0, syncs = 160;
    unsigned rc = 0, fragments = 0, envelopes = 0; // uplink slots
    bool wide = false; // the switches take turns by the slot, as in Wide mode
    static uint8_t carries(uint8_t nonce) { return ((nonce & 7) + (nonce >> 3 & 1)) % 8; }
    double loss = 0;
    double tie = 0; // part of the slots with two senders in which the TX hears neither of them
    uint32_t seed = 1;
    bool chance(double p) { seed = seed * 1664525 + 1013904223; return (seed >> 8) % 1000 < p * 1000; }
    bool lost() { return chance(loss); }
    explicit Air(int rxs = 1) { for (int k=0; k<=rxs; ++k) on(k); }
    void on(int k) {
        e[k] = End(); e[k].random.count = slot * 8 + 1000000 * (k + 1);
        if (k) e[k].link.reset(new MurmurLink(false,master,randomBytes,&e[k].random,install,invalidate,0x10000 * k + 0x1000 + k));
        else { e[0].link.reset(new MurmurLink(true,master,randomBytes,&e[0].random,install,invalidate)); for (int i=1; i<4; ++i) e[i].inStep = false; }
    }
    void off(int k) { e[k].link.reset(); e[k].keyed = false; }
    bool sticks(int k) const { return e[k].link && e[k].gap < 20; }
    bool telemetryOf(int k) const { return e[0].link->ready() && e[k].link->ready() && !memcmp(e[0].down,e[k].down,16); }
    void step() {
        const uint8_t nonce = slot;
        for (End &x : e) if (x.link) { at = &x; x.link->poll(slot * 5, slot); }
        const bool busy = e[0].link && e[0].link->busy();
        const unsigned ratio = busy ? 2 : !e[0].link ? 64 : e[0].link->fresh() ? 8 : e[0].link->several() ? 16 : 64; // as UpdateTlmRatioEffective()
        const uint8_t number = nonce / ratio; // of a telemetry slot
        uint8_t f[6], from[6]; int loudest = 0; bool data = false;
        if (nonce % ratio) { // the TX sends
            const bool sync = e[0].link && slot - lastSync >= syncs;
            bool session = false;
            if (sync) { lastSync = slot; e[0].link->sync(); }
            else if (e[0].link) {
                session = e[0].link->takeFrame(f,wide ? 1 << carries(nonce) : 0);
                data = !session && e[0].keyed && e[0].link->sendsData();
                if (!session && !data) e[0].link->idleFrame(f);
                ++((f[0] & 15) == 15 && !data ? envelopes : data ? rc : fragments);
            }
            for (int k=1; k<4; ++k) if (e[k].link) {
                End &x = e[k];
                ++x.gap;
                if (e[0].link && x.hears && !lost()) {
                    if (sync) { x.inStep = true; x.link->sync(); }
                    else if (!x.inStep) ;
                    else if (!data) x.link->receive(f);
                    else if (x.keyed && !memcmp(x.up,e[0].up,16)) { x.link->authenticated(); x.gap = 0; x.came[carries(nonce)] = slot; }
                }
                if (x.gap > x.longest) x.longest = x.gap;
                for (uint32_t came : x.came) if (slot - came > x.oldest) x.oldest = slot - came;
            }
        } else {
            unsigned senders = 0;
            for (int k=1; k<4; ++k) if (e[k].link && e[k].inStep && e[k].link->useSlot(number)) {
                End &x = e[k];
                if (!x.selected && !x.link->needsKey()) continue; // as HandleSendDataDl()
                ++x.sent; ++senders;
                const bool session = x.link->takeFrame(f);
                const bool tlm = !session && x.link->sendsData();
                if (!session && !tlm) x.link->idleFrame(f);
                if (x.heard && !(x.weak > 0 && chance(x.weak))) { loudest = k; data = tlm; memcpy(from,f,6); }
            }
            if (senders > 1 && chance(tie)) loudest = 0;
            if (e[0].link) {
                e[0].link->useSlot(number);
                if (loudest && !lost()) {
                    if (!data) e[0].link->receive(from);
                    else if (telemetryOf(loudest)) { e[0].link->authenticated(); ++e[loudest].telemetry; }
                }
            }
        }
        ++slot;
    }
    void wait(double seconds) { for (uint32_t end = slot + seconds * 200; slot != end; ) step(); }
    void fresh() {
        for (End &x : e) { x.gap = x.longest = x.sent = x.telemetry = x.oldest = 0; for (uint32_t &came : x.came) came = slot; }
        rc = fragments = envelopes = 0;
    }
    // Seconds until all RXs that are on have the sticks and keep them
    double until(double limit) {
        const uint32_t start = slot;
        uint32_t since = slot;
        for (;;) {
            step();
            bool all = true;
            for (int k=1; k<4; ++k) if (e[k].link && (!sticks(k) || slot < 20)) all = false;
            if (!all) since = slot;
            if (slot - since >= 100) return (since - start) / 200.;
            if (slot - start > limit * 200) TEST_FAIL_MESSAGE("An RX has no control");
        }
    }
};
Air::End *Air::at;

// Another RX with the phrase comes on near the TX, where it is the louder one. It gets the sticks as well, and takes
// neither those nor the telemetry away from the first one.
void test_second_receiver_takes_nothing_from_the_first() {
    Air air; air.until(3); air.wait(5);
    uint8_t up[16], down[16]; memcpy(up,air.e[0].up,16); memcpy(down,air.e[0].down,16);
    air.fresh();
    air.on(2);
    TEST_ASSERT_LESS_THAN(3,air.until(10));
    air.wait(20);
    TEST_ASSERT_LESS_THAN(4,air.e[1].longest); // 20 ms
    TEST_ASSERT_TRUE(air.telemetryOf(1));
    TEST_ASSERT_GREATER_THAN(20,air.e[1].telemetry);
    TEST_ASSERT_EQUAL_MEMORY(up,air.e[2].up,16);
    TEST_ASSERT_EQUAL_MEMORY(up,air.e[0].up,16);
    TEST_ASSERT_EQUAL_MEMORY(down,air.e[0].down,16);
    air.off(2); air.fresh();
    air.wait(20);
    TEST_ASSERT_LESS_THAN(4,air.e[1].longest);
}
// Even if the TX can't hear the first one: it doesn't have to know or do anything.
void test_unheard_receiver_keeps_the_sticks() {
    Air air; air.until(3); air.wait(5);
    air.e[1].heard = false;
    air.fresh();
    air.wait(2);
    air.on(2);
    air.until(5);
    air.wait(60);
    TEST_ASSERT_LESS_THAN(4,air.e[1].longest);
    TEST_ASSERT_TRUE(air.telemetryOf(2)); // the pilot sees that one now
    // The first one is heard again, but the second one keeps the telemetry until it goes off
    air.e[1].heard = true;
    air.wait(20);
    TEST_ASSERT_TRUE(air.telemetryOf(2));
    air.e[1].sent = 0;
    air.wait(5);
    TEST_ASSERT_EQUAL(0,air.e[1].sent); // it doesn't disturb
    air.off(2);
    air.wait(10);
    TEST_ASSERT_TRUE(air.telemetryOf(1));
    TEST_ASSERT_LESS_THAN(4,air.e[1].longest);
    TEST_ASSERT_EQUAL(1,air.e[1].installs); // that exchange was only about the telemetry, the sticks go on with their key
}
// Six seconds without telemetry, so a short fade doesn't pass it on
void test_telemetry_stays_with_the_first_during_a_fade() {
    Air air(2); air.until(5); air.wait(12);
    const int owner = air.telemetryOf(1) ? 1 : 2;
    TEST_ASSERT_TRUE(air.telemetryOf(owner));
    air.e[owner].heard = false; air.wait(5); TEST_ASSERT_TRUE(air.telemetryOf(owner));
    air.e[owner].heard = true; air.wait(2); TEST_ASSERT_TRUE(air.telemetryOf(owner));
    air.e[owner].heard = false; air.wait(10); TEST_ASSERT_TRUE(air.telemetryOf(3 - owner));
}
// Any RX may restart at any time, also the one in the air while another one has the telemetry.
void test_restarts_with_two_receivers() {
    for (int owner = 1; owner < 3; ++owner) for (int restarts = 1; restarts < 3; ++restarts) {
        Air air; air.until(3); air.on(2); air.until(5); air.wait(5);
        if (owner == 2) { air.e[1].heard = false; air.wait(10); air.e[1].heard = true; }
        TEST_ASSERT_TRUE(air.telemetryOf(owner));
        uint8_t up[16]; memcpy(up,air.e[0].up,16);
        air.fresh();
        air.off(restarts); air.wait(.3); air.on(restarts);
        TEST_ASSERT_LESS_THAN(3,air.until(10));
        TEST_ASSERT_LESS_THAN(4,air.e[3 - restarts].longest); // the other one doesn't notice
        TEST_ASSERT_EQUAL_MEMORY(up,air.e[0].up,16);
        air.wait(10);
        TEST_ASSERT_TRUE(air.telemetryOf(1) || air.telemetryOf(2));
    }
}
// A restart of the TX makes a new key, and every RX gets it. Also the one in the air when the TX hears hardly anything
// from it, and the other one is faster: after its start the TX listens in many slots that the other one leaves free.
void test_tx_restart_with_two_receivers() {
    for (int weak = 0; weak < 2; ++weak) {
        double sum = 0;
        for (int n = 0; n < 20; ++n) {
            Air air; air.seed = n + 1; air.until(5); air.on(2); air.until(5); air.wait(5 + n * .05);
            uint8_t up[16]; memcpy(up,air.e[0].up,16);
            air.off(0); air.wait(1); air.on(0);
            air.e[1].weak = weak ? .9 : 0;
            const double seconds = air.until(20);
            TEST_ASSERT_LESS_THAN(weak ? 9 : 3,seconds);
            sum += seconds;
            TEST_ASSERT_NOT_EQUAL(0,memcmp(up,air.e[0].up,16));
            TEST_ASSERT_EQUAL_MEMORY(air.e[1].up,air.e[2].up,16);
        }
        TEST_ASSERT_LESS_THAN(weak ? 90 : 30,sum); // 4.5 and 1.5 s on average
    }
}
// In a team race a switch picks one RX, and the other one sends nothing. After a restart of the TX it has to get the
// new key anyway, or it would never see that it is picked again.
void test_receiver_that_is_not_selected_gets_the_key() {
    for (int alone = 0; alone < 2; ++alone) {
        Air air; air.until(3);
        if (!alone) { air.on(2); air.until(5); }
        air.wait(5);
        air.e[1].selected = false;
        for (int n = 0; n < 3; ++n) {
            air.wait(12);
            if (!alone) TEST_ASSERT_TRUE(air.telemetryOf(2)); // after 6 s of silence
            air.fresh(); air.wait(10);
            TEST_ASSERT_EQUAL(0,air.e[1].sent);
            TEST_ASSERT_LESS_THAN(4,air.e[1].longest);
            TEST_ASSERT_LESS_THAN(4,alone ? 0 : air.e[2].longest);
            TEST_ASSERT_EQUAL(0,air.fragments); // the TX calls nobody
            if (n < 2) { air.off(0); air.wait(1); air.on(0); }
            if (n < 2) TEST_ASSERT_LESS_THAN(3,air.until(10));
        }
        // Also when the TX hears nobody and asks for telemetry
        air.off(2); air.fresh(); air.wait(20);
        TEST_ASSERT_EQUAL(0,air.e[1].sent);
        // But it doesn't leave the TX with half of an exchange: that would go on to call
        air.off(0); air.wait(1); air.on(0);
        while (!air.sticks(1)) air.step();
        air.e[1].heard = false; air.wait(25); air.e[1].heard = true;
        air.wait(5); air.fresh(); air.wait(5);
        TEST_ASSERT_EQUAL(0,air.fragments);
        TEST_ASSERT_EQUAL(0,air.e[1].sent);
        air.e[1].selected = true; air.wait(5);
        TEST_ASSERT_TRUE(air.telemetryOf(1));
        air.e[1].link->requestRestart();
        TEST_ASSERT_TRUE(air.e[1].link->needsKey()); // its count has come to an end
    }
}
// The TX restarts while the RX in the air can't be reached for over a minute. The other one says that it isn't the only
// one, so the TX goes on to help: full power, frequent SYNCs, free slots. Not for an RX that has never met another one.
void test_tx_restart_with_a_receiver_out_of_reach() {
    for (int others = 0; others < 2; ++others) {
        Air air; air.until(3); air.wait(5);
        if (others) { air.on(2); air.until(5); air.wait(5); air.e[1].hears = air.e[1].heard = false; }
        air.off(0); air.wait(1); air.on(0);
        air.wait(90);
        TEST_ASSERT_TRUE(air.sticks(1 + others));
        TEST_ASSERT_TRUE(air.telemetryOf(1 + others));
        TEST_ASSERT_EQUAL(others,air.e[0].link->several());
        TEST_ASSERT_EQUAL(others,air.e[0].link->company());
        air.e[1].hears = air.e[1].heard = true;
        TEST_ASSERT_LESS_THAN(3,air.until(10));
    }
}
// These slots cost sticks. So there are none if the only RX says that it had keys and has met no other one: a restart
// of the TX in flight. After a start of both ends it lasts 30 s.
void test_free_slots_after_a_start() {
    Air air; air.until(3);
    TEST_ASSERT_TRUE(air.e[0].link->fresh());
    TEST_ASSERT_FALSE(air.e[0].link->several());
    TEST_ASSERT_FALSE(air.e[0].link->busy()); // that would be 1:2, and half of the sticks
    air.wait(1); air.fresh(); air.wait(20);
    TEST_ASSERT_UINT_WITHIN(5,250,air.e[1].sent); // it uses every other telemetry slot of 1:8
    TEST_ASSERT_GREATER_THAN(3420,air.rc); // of 4000 slots, 3500 are for the TX
    air.off(1); air.on(1); air.until(3); air.wait(1);
    TEST_ASSERT_TRUE(air.e[0].link->fresh());
    TEST_ASSERT_FALSE(air.e[0].link->several());
    TEST_ASSERT_FALSE(air.e[1].link->useSlot(1)); // it gets to know about these slots after a restart, too
    air.wait(10);
    TEST_ASSERT_FALSE(air.e[0].link->fresh());
    air.fresh(); air.wait(10);
    TEST_ASSERT_GREATER_THAN(1900,air.rc); // of 2000
    air.off(0); air.wait(1); air.on(0);
    air.until(5);
    TEST_ASSERT_FALSE(air.e[0].link->fresh());
    TEST_ASSERT_TRUE(air.telemetryOf(1));
    // It has met another one now
    air.on(2); air.until(5); air.wait(5); air.off(2); air.wait(20);
    air.off(0); air.wait(1); air.on(0);
    air.until(5);
    TEST_ASSERT_TRUE(air.e[0].link->fresh());
    air.wait(31);
    TEST_ASSERT_FALSE(air.e[0].link->fresh());
    TEST_ASSERT_TRUE(air.e[0].link->several());
}
// The only RX restarts: there can be a new key at once, with the short CONFIRM. Never if another one has the old key.
void test_new_key_only_for_the_only_receiver() {
    Air air; air.until(3); air.wait(12);
    uint8_t up[16]; memcpy(up,air.e[0].up,16);
    air.off(1); air.on(1); air.until(3);
    TEST_ASSERT_NOT_EQUAL(0,memcmp(up,air.e[0].up,16));
    // Both ends count from the same slot on. An RX that gets the key later also gets the count of the TX's latest packet,
    // so that it doesn't take older ones.
    TEST_ASSERT_NOT_EQUAL(0,air.e[1].count);
    TEST_ASSERT_EQUAL(air.e[0].count,air.e[1].count);
    air.on(2); air.until(3); air.wait(5);
    TEST_ASSERT_UINT_WITHIN(400,air.slot - 1400,air.e[2].count);
    memcpy(up,air.e[0].up,16);
    air.off(2); air.wait(60); // the TX can't know whether it is off or only not heard
    for (int n = 0; n < 2; ++n) { // and doesn't forget it when the other one gets the key again
        air.off(1); air.on(1); air.until(3);
        TEST_ASSERT_EQUAL_MEMORY(up,air.e[0].up,16);
        TEST_ASSERT_TRUE(air.e[0].link->several());
    }
}
// The slot after a SYNC is for RXs without keys, and if there was no SYNC for a second, the one after an envelope.
void test_free_slot_after_sync_and_envelope() {
    Pair p; p.connect(); p.wait(31000);
    uint8_t f[6];
    for (int k = 0; k < 2; ++k) {
        MurmurLink &link = k ? *p.rx : *p.tx;
        link.useSlot(1); TEST_ASSERT_TRUE(link.useSlot(1));
        link.sync();
        TEST_ASSERT_TRUE(link.useSlot(2)); // only odd ones are free
        TEST_ASSERT_FALSE(link.useSlot(3));
        TEST_ASSERT_TRUE(link.useSlot(5));
    }
    for (unsigned i=0; !p.tx->takeFrame(f); ++i, p.time += 10) { TEST_ASSERT_LESS_THAN(102,i); p.tx->poll(p.time); p.rx->poll(p.time); }
    TEST_ASSERT_EQUAL(15,f[0]); // an envelope
    p.rx->receive(f);
    TEST_ASSERT_FALSE(p.tx->useSlot(1)); TEST_ASSERT_FALSE(p.rx->useSlot(1));
    TEST_ASSERT_TRUE(p.tx->useSlot(3)); TEST_ASSERT_TRUE(p.rx->useSlot(3));
    p.rx->poll(p.time); p.rx->receive(f); // another one at once changes nothing
    TEST_ASSERT_TRUE(p.rx->useSlot(5));
}
// In regions with few channels a SYNC comes before every telemetry slot. The RX with the telemetry keeps every other
// one, also when some SYNCs get lost, and another RX still gets the sticks.
void test_telemetry_with_frequent_syncs() {
    for (double loss : {0., .3}) {
        Air air; air.syncs = 16; air.until(3); air.wait(35);
        air.loss = loss; air.fresh(); air.wait(40);
        TEST_ASSERT_GREATER_THAN(loss ? 30 : 60,air.e[1].telemetry); // of 125 slots
        air.on(2);
        TEST_ASSERT_LESS_THAN(5,air.until(10));
    }
}
// As soon as more than one RX has the key, every other telemetry slot is free, and there are more of them. So an RX that
// restarts finds enough slots to ask in, and the one with the telemetry has at least as many as before.
void test_every_other_slot_is_free_with_several_receivers() {
    Air air; air.until(3); air.wait(70); // the first minute after an exchange has more SYNCs, and free slots after them
    air.fresh(); air.wait(20);
    TEST_ASSERT_FALSE(air.e[0].link->several());
    air.on(2); air.until(3); air.wait(5);
    TEST_ASSERT_TRUE(air.e[0].link->several());
    TEST_ASSERT_TRUE(air.telemetryOf(1));
    for (int silent = 0; silent < 2; ++silent) {
        for (int k = 0; k < 2; ++k) for (unsigned slot = 0; slot < 8; ++slot) TEST_ASSERT_EQUAL(!(slot & 1),air.e[k].link->useSlot(slot));
        for (unsigned slot = 0; slot < 8; ++slot) TEST_ASSERT_FALSE(air.e[2].link->useSlot(slot));
        air.fresh(); air.wait(20);
        TEST_ASSERT_UINT_WITHIN(3,125,air.e[1].sent); // of 250 slots, 1:32
        TEST_ASSERT_UINT_WITHIN(3,125,air.e[1].telemetry);
        TEST_ASSERT_EQUAL(0,air.e[2].sent);
        air.off(2); air.wait(20); // the TX can't know whether it is off, so nothing changes
        if (!silent) { air.on(2); air.until(3); air.wait(5); }
    }
    // After a restart of the TX the first one tells it that there may be another one, until it restarts as well
    air.off(0); air.on(0); air.until(5); air.wait(31);
    TEST_ASSERT_TRUE(air.e[0].link->several());
    TEST_ASSERT_FALSE(air.e[1].link->useSlot(1));
    air.off(0); air.off(1); air.on(0); air.on(1); air.until(5); air.wait(31);
    TEST_ASSERT_FALSE(air.e[0].link->several());
    for (int k = 0; k < 2; ++k) { air.e[k].link->useSlot(1); TEST_ASSERT_TRUE(air.e[k].link->useSlot(1)); }
}
// Two RXs that are equally strong at the TX answer the same HELLO in the same slots, and it hears neither of them, or a
// mix of both. So they leave out some slots, each one others.
void test_equally_strong_receivers() {
    for (double tie : {1., .7, 0.}) {
        double sum = 0;
        for (unsigned n = 1; n <= 60; ++n) {
            Air air(-1); air.slot = n * 1000; // other keys in each round
            for (int k=0; k<3; ++k) air.on(k);
            air.seed = n * 7919; air.tie = tie;
            sum += air.until(6);
            air.wait(n % 7);
            air.off(0); air.wait(.5); air.on(0);
            sum += air.until(6);
        }
        TEST_ASSERT_LESS_THAN(240,sum); // 2 s on average
    }
}
// The TX calls an RX that is gone. Without an answer the call ends after 2 s, so that the sticks get all slots.
void test_call_without_an_answer_ends() {
    Air air; air.until(3); air.wait(31);
    air.on(2);
    for (unsigned i=0; !air.e[0].link->busy(); ++i) { TEST_ASSERT_LESS_THAN(1000,i); air.step(); }
    air.off(2);
    air.fresh(); air.wait(3);
    TEST_ASSERT_LESS_THAN(4,air.e[1].longest);
    TEST_ASSERT_FALSE(air.e[0].link->busy());
    air.fresh(); air.wait(20);
    TEST_ASSERT_LESS_THAN(20,air.fragments);
    TEST_ASSERT_GREATER_THAN(3850,air.rc); // of 4000
}
// An RX that asks but hears nothing is called for ten seconds. In that time all slots are for the sticks and the call:
// the envelope that goes out every second with several RXs has to wait.
void test_no_envelopes_during_a_call() {
    Air air(2); air.until(5); air.wait(31);
    air.off(2); air.on(2);
    while (!air.e[2].inStep) air.step();
    air.e[2].hears = false;
    for (unsigned i=0; !air.e[0].link->busy(); ++i) { TEST_ASSERT_LESS_THAN(1000,i); air.step(); }
    air.fresh(); air.wait(9);
    TEST_ASSERT_TRUE(air.e[0].link->busy());
    TEST_ASSERT_EQUAL(0,air.envelopes);
    TEST_ASSERT_GREATER_THAN(400,air.fragments);
    TEST_ASSERT_LESS_THAN(4,air.e[1].longest);
}
// After its start the TX is in an exchange with an RX that goes off. Another one doesn't have to wait until that is
// given up after ten seconds.
void test_another_receiver_comes_first_when_the_called_one_is_gone() {
    for (int n = 0; n < 10; ++n) {
        Air air(2); air.until(5); air.wait(3 + n * .1);
        air.off(0); air.wait(1); air.on(0);
        air.e[2].heard = false;
        while (!air.e[0].link->sendsData()) air.step(); // the CONFIRM goes out
        air.off(1); air.e[2].heard = true;
        TEST_ASSERT_LESS_THAN(5,air.until(20));
    }
}
// In Wide mode the slot decides which switch goes with the sticks. The TX calls an RX that is hard to hear for a long
// time, in every other slot. That must not be the slots of the same switches again and again.
void test_all_switches_get_through_during_a_call() {
    unsigned oldest[2];
    for (int wide=0; wide<2; ++wide) {
        Air air; air.wide = wide; air.until(3); air.wait(5);
        air.on(2); air.e[2].weak = .98; air.fresh(); air.wait(40);
        TEST_ASSERT_GREATER_THAN(300,air.fragments);
        TEST_ASSERT_LESS_THAN(4,air.e[1].longest); // the last fragment, a SYNC and an envelope
        oldest[wide] = air.e[1].oldest;
    }
    TEST_ASSERT_GREATER_THAN(150,oldest[0]);
    TEST_ASSERT_LESS_THAN(50,oldest[1]); // slots, 0.25 s
}
// One TX (0) and two RXs. Frames go by hand from one to the other.
struct Table {
    Random random[3];
    std::unique_ptr<MurmurLink> link[3];
    uint32_t time = 0;
    explicit Table(uint32_t seed = 0) : random{Random(seed + 1),Random(seed + 20),Random(seed + 300)} {
        for (int k=0; k<3; ++k) boot(k);
        poll();
    }
    void boot(int k) { link[k].reset(new MurmurLink(!k,master,randomBytes,&random[k],[](const uint8_t *, const uint8_t *, uint32_t) {},[] {},k * 0x1001)); }
    void poll(uint32_t ms = 0) { time += ms; for (auto &x : link) x->poll(time); }
    bool sends(int k) { uint8_t f[6]; return link[k]->takeFrame(f); }
    void pass(int from, int to, unsigned frames = 20) {
        for (unsigned i=0; frames; ++i) {
            uint8_t f[6];
            TEST_ASSERT_LESS_THAN(200,i);
            if (link[from]->takeFrame(f)) { link[to]->receive(f); --frames; }
            poll();
        }
    }
};
// Both RXs answer a call for any RX, and the TX takes the first answer. The other RX makes room for that exchange: its
// answer ends, and it asks only in every fourth of the two slots after a fragment.
void test_receiver_that_is_not_called_makes_room() {
    Table t; t.pass(0,1); t.pass(0,2);
    TEST_ASSERT_TRUE(t.sends(1));
    t.pass(2,0); t.pass(0,1,8); // CONFIRM
    TEST_ASSERT_FALSE(t.sends(1));
    unsigned used = 0;
    for (int i=0; i<40; ++i) { t.pass(0,1,1); for (int k=0; k<2; ++k) used += t.link[1]->useSlot(1); }
    TEST_ASSERT_UINT_WITHIN(8,17,used); // it leaves out some of them as well
}
// An answer that nobody hears leaves out blocks of 16 slots at random, for an RX that is just as strong. When telemetry
// slots are rare, a block would be seconds of silence for nothing: then it is single slots, also in the middle of a block.
// It is one in eight, which costs little if there is no other RX, and one in four if nobody has answered for a long time.
void test_rests_are_short_when_slots_are_rare() {
    for (int many = 0; many < 2; ++many) {
        unsigned rests[2] = {}, longest = 0;
        for (unsigned n = 0; n < 60; ++n) {
            Table t(n * 1000); t.pass(0,1);
            for (unsigned slot = 0, rest = 0; slot < 1696; ++slot) {
                if (t.link[1]->useSlot(slot,many)) { TEST_ASSERT_TRUE(t.sends(1)); rest = 0; continue; }
                TEST_ASSERT_GREATER_OR_EQUAL(44,slot);
                if (many && !rest) TEST_ASSERT_EQUAL(0,slot % 16);
                longest = std::max(longest,++rest);
                if (slot < 704) ++rests[0];
                else if (slot >= 1040) ++rests[1]; // in between it depends on the rests so far
            }
        }
        TEST_ASSERT_UINT_WITHIN(1100,60 * 656 / 8,rests[0]);
        TEST_ASSERT_UINT_WITHIN(1400,60 * 656 / 4,rests[1]);
        TEST_ASSERT_EQUAL(many ? 16 : 1,longest); // never two in a row
    }
    Table t; t.pass(0,1);
    unsigned goesOn = 0;
    for (unsigned n = 0, slot = 0; n < 200; ++slot) if (!t.link[1]->useSlot(slot,true) && slot % 16 == 0) { ++n; goesOn += t.link[1]->useSlot(++slot,false); }
    TEST_ASSERT_GREATER_THAN(120,goesOn);
    unsigned rests = 0; // of RXs that know of another one: one in four from the start
    for (unsigned n = 0; n < 40; ++n) {
        Air air(2); air.wait(n * .1); air.on(1); air.until(6); air.wait(2); // rests that differ
        air.off(0); air.wait(2);
        MurmurLink &link = *air.e[1].link;
        link.sync(); air.step(); // the TX is there, but its packets don't fit
        for (unsigned slot = 0; slot < 50; ++slot) rests += !link.useSlot(slot);
    }
    TEST_ASSERT_UINT_WITHIN(100,40 * 50 / 4,rests);
}
// The public key in a REPLY stays the same until an exchange completes. The rests must not, or every call of the TX that
// meets the same ones ends in the same way.
void test_rests_differ_from_reply_to_reply() {
    unsigned same = 0;
    for (unsigned n = 0; n < 20; ++n) {
        Table t(n * 1000);
        uint32_t rests[2] = {};
        for (uint32_t &blocks : rests) {
            t.link[0]->requestRestart(); // a new HELLO
            for (int k=0; k<3; ++k) t.poll();
            t.pass(0,1);
            for (unsigned slot = 0; slot < 20 * 16; ++slot) if (!t.link[1]->useSlot(slot,true) && slot >= 3 * 16) blocks |= 1u << slot / 16;
        }
        same += rests[0] == rests[1];
    }
    TEST_ASSERT_LESS_THAN(4,same); // two without any rest are chance
}
// An RX that has asked in vain for a long time leaves out blocks of its answer as well: the TX may hear another one just
// as well. But that one doesn't answer a call by ID, and then the first four rounds of the answer go out in a row.
void test_no_rests_after_a_call_by_id() {
    unsigned rests[2] = {};
    for (int byId = 0; byId < 2; ++byId) for (unsigned n = 0; n < 40; ++n) {
        Table t(n * 1000);
        if (byId) { for (int k=0; k<4; ++k) t.pass(k & 1,!(k & 1)); t.boot(1); }
        for (unsigned slot = 0; slot < 1000; ++slot) t.link[1]->useSlot(slot);
        if (byId) { uint8_t f[6]; t.link[1]->idleFrame(f); t.link[0]->receive(f); t.poll(); t.poll(); }
        t.pass(0,1);
        for (unsigned slot = 0; slot < 44; ++slot)
            if (t.link[1]->useSlot(slot)) TEST_ASSERT_TRUE(t.sends(1)); else ++rests[byId];
    }
    TEST_ASSERT_UINT_WITHIN(200,40 * 44 / 4,rests[0]);
    TEST_ASSERT_EQUAL(0,rests[1]);
}
// An RX answers for 5 s, and longer if it hears that the TX is still at it.
void test_answer_goes_on_while_the_tx_is_there() {
    for (int there = 0; there < 2; ++there) {
        Table t; t.pass(0,1); t.pass(1,0);
        uint8_t confirm[2][6];
        for (int k=0; k<2; ++k) TEST_ASSERT_TRUE(t.link[0]->takeFrame(confirm[k]));
        for (int half = 0; half < 2; ++half) {
            for (int k=0; k<9; ++k) { t.poll(500); if (there) t.link[1]->receive(confirm[k & 1]); t.poll(); }
            TEST_ASSERT_EQUAL(there || !half,t.sends(1));
        }
    }
}
// While its READY goes out, the TX can't know its telemetry key yet. So an envelope for another one means nothing.
void test_envelope_before_ready_means_nothing() {
    Table t; t.pass(0,1); t.pass(1,0); t.pass(0,1,8);
    TEST_ASSERT_TRUE(t.link[1]->ready());
    const uint8_t silent[6] = {15,1,2,0xC0};
    t.link[1]->receive(silent); t.poll();
    TEST_ASSERT_TRUE(t.link[1]->sendsData());
    for (int k=0; k<4; ++k) t.link[1]->authenticated();
    TEST_ASSERT_FALSE(t.sends(1)); // the READY has ended
    t.link[1]->receive(silent); t.poll();
    TEST_ASSERT_FALSE(t.link[1]->sendsData()); // now it asks
}
// After a second without a packet the TX may have a new key, so the RX asks. One good packet ends that.
void test_good_packet_ends_the_asking() {
    Pair p; p.connect(); p.wait(12000);
    p.rx->poll(p.time); p.time += 1100; p.rx->sync(); p.rx->poll(p.time);
    TEST_ASSERT_FALSE(p.rx->sendsData());
    p.rx->authenticated();
    TEST_ASSERT_TRUE(p.rx->sendsData());
}
// For a minute after an exchange the TX helps other RXs to get in: it can't know whether there are any.
void test_company_for_a_minute() {
    Pair p; p.connect(); p.wait(50000);
    TEST_ASSERT_TRUE(p.tx->company());
    TEST_ASSERT_FALSE(p.tx->several());
    p.wait(12000);
    TEST_ASSERT_FALSE(p.tx->company());
}
// Random troubles with three RXs. Two seconds after the last one all of them have the sticks.
void test_random_troubles_with_three_receivers() {
    for (unsigned n = 1; n <= 300; ++n) {
        Air air; air.seed = n * 7919; air.until(5);
        const auto pick = [&air](unsigned k) { air.chance(0); return (air.seed >> 10) % k; };
        for (unsigned i = 0, m = 2 + pick(6); i < m; ++i) {
            const int k = pick(4); const double seconds = pick(100) * pick(100) * .0005; // up to 5
            air.loss = pick(2) ? .3 : 0;
            if (pick(2)) { air.off(k); air.wait(seconds); if (k < 2 || pick(3)) air.on(k); }
            else if (k) { (pick(2) ? air.e[k].heard : air.e[k].hears) = false; air.wait(seconds * 2); air.e[k].heard = air.e[k].hears = true; }
            air.wait(pick(20) * .1);
        }
        air.loss = 0;
        TEST_ASSERT_LESS_THAN(4,air.until(20));
        air.wait(12);
        TEST_ASSERT_TRUE(air.telemetryOf(1) || (air.e[2].link && air.telemetryOf(2)) || (air.e[3].link && air.telemetryOf(3)));
    }
}

#if defined(MURMUR_SESSION_STANDALONE)
extern "C" void setUp() {}
extern "C" void tearDown() {}
#endif
int main() {
    UNITY_BEGIN();
    RUN_TEST(test_link_loss_duplicates_and_no_reinstallation);
    RUN_TEST(test_independent_reboots_rekey);
    RUN_TEST(test_entropy_failure_blocks_data_and_recovers);
    RUN_TEST(test_entropy_failure_during_probe_keeps_session);
    RUN_TEST(test_downlink_loss_keeps_session);
    RUN_TEST(test_rx_reboot_rekeys_within_seconds);
    RUN_TEST(test_idle_envelopes_ignored_while_downlink_authenticates);
    RUN_TEST(test_forged_idle_envelopes_cannot_drop_keys);
    RUN_TEST(test_late_reply_keeps_rc);
    RUN_TEST(test_rebooted_rx_answering_old_call_rekeys);
    RUN_TEST(test_rx_reboot_during_handshake_restarts_at_once);
    RUN_TEST(test_unanswered_confirm_ends);
    RUN_TEST(test_late_confirm_of_dropped_exchange_brings_telemetry_back);
    RUN_TEST(test_rx_answering_old_hello_after_reboot_still_rekeys);
    RUN_TEST(test_rx_in_another_exchange_after_confirm_restarts_at_once);
    RUN_TEST(test_ready_repeats_without_downlink_do_not_probe);
    RUN_TEST(test_forged_idle_between_live_frames_does_not_restart);
    RUN_TEST(test_foreign_messages_between_live_frames_do_not_restart);
    RUN_TEST(test_overflow_and_malformed_frames_are_bounded);
    RUN_TEST(test_counter_exhaustion_requests_fresh_session);
    RUN_TEST(test_millis_wrap_does_not_break_establishment_or_liveness);
    RUN_TEST(test_fragments_do_not_count_as_authenticated_data);
    RUN_TEST(test_periodic_frame_loss_does_not_starve_same_fragment);
    RUN_TEST(test_restart_during_sliced_start);
    RUN_TEST(test_sliced_key_exchange_pairs_and_rekeys);
    RUN_TEST(test_sliced_failure_backs_off_during_probe_and_restart);
    RUN_TEST(test_restart_during_probe_random_draw);
    RUN_TEST(test_downlink_during_probe_random_draw);
    RUN_TEST(test_cancelled_probe_allows_precomputation);
    RUN_TEST(test_restarted_probe_stops_sending_dropped_exchange);
    RUN_TEST(test_good_downlink_during_pair_wait_ends_probe);
    RUN_TEST(test_late_reply_finishes_before_retry);
    RUN_TEST(test_reply_crossing_retry_finishes_same_exchange);
    RUN_TEST(test_partial_reply_cannot_keep_deferring_retry);
    RUN_TEST(test_late_reply_rotation_duplicates_and_slot_boundaries);
    RUN_TEST(test_missed_slot_ends_grace);
    RUN_TEST(test_late_reply_pass2_hole_fill_finishes_same_exchange);
    RUN_TEST(test_rejected_reply_does_not_extend_retry);
    RUN_TEST(test_short_reply_prefix_does_not_delay_retry);
    RUN_TEST(test_restart_preempts_late_reply);
    RUN_TEST(test_stray_message_after_confirm_does_not_restart_probe);
    RUN_TEST(test_telemetry_comes_back_after_ready_was_lost);
    RUN_TEST(test_stray_message_is_forgotten_once_the_exchange_completes);
    RUN_TEST(test_rx_in_another_exchange_on_poor_downlink_restarts_by_retry);
    RUN_TEST(test_message_shows_that_the_peer_is_there);
    RUN_TEST(test_missing_fragments_come_first);
    RUN_TEST(test_next_message_starts_with_all_its_fragments);
    RUN_TEST(test_reply_to_an_earlier_hello_is_no_news);
    RUN_TEST(test_wrong_message_is_asked_for_as_a_whole);
    RUN_TEST(test_wrong_envelopes_hold_nothing_back);
    RUN_TEST(test_reported_fragments_that_never_went_out);
    RUN_TEST(test_messages_in_a_row_have_different_ids);
    RUN_TEST(test_new_call_forgets_older_fragments);
    RUN_TEST(test_rx_with_old_keys_tells_what_is_missing);
    RUN_TEST(test_probe_tells_what_is_missing);
    RUN_TEST(test_every_other_slot_is_free_with_several_receivers);
    RUN_TEST(test_equally_strong_receivers);
    RUN_TEST(test_second_receiver_takes_nothing_from_the_first);
    RUN_TEST(test_unheard_receiver_keeps_the_sticks);
    RUN_TEST(test_telemetry_stays_with_the_first_during_a_fade);
    RUN_TEST(test_restarts_with_two_receivers);
    RUN_TEST(test_tx_restart_with_two_receivers);
    RUN_TEST(test_receiver_that_is_not_selected_gets_the_key);
    RUN_TEST(test_tx_restart_with_a_receiver_out_of_reach);
    RUN_TEST(test_free_slots_after_a_start);
    RUN_TEST(test_new_key_only_for_the_only_receiver);
    RUN_TEST(test_free_slot_after_sync_and_envelope);
    RUN_TEST(test_telemetry_with_frequent_syncs);
    RUN_TEST(test_call_without_an_answer_ends);
    RUN_TEST(test_no_envelopes_during_a_call);
    RUN_TEST(test_another_receiver_comes_first_when_the_called_one_is_gone);
    RUN_TEST(test_all_switches_get_through_during_a_call);
    RUN_TEST(test_receiver_that_is_not_called_makes_room);
    RUN_TEST(test_rests_are_short_when_slots_are_rare);
    RUN_TEST(test_rests_differ_from_reply_to_reply);
    RUN_TEST(test_no_rests_after_a_call_by_id);
    RUN_TEST(test_answer_goes_on_while_the_tx_is_there);
    RUN_TEST(test_envelope_before_ready_means_nothing);
    RUN_TEST(test_good_packet_ends_the_asking);
    RUN_TEST(test_company_for_a_minute);
    RUN_TEST(test_random_troubles_with_three_receivers);
    return UNITY_END();
}
