#include "MurmurLink.h"
#include <unity.h>
#include <cstring>
#include <memory>
#include <initializer_list>

static uint8_t master[16] = {1,2,3,4};
static uint8_t txUp[16], txDown[16], rxUp[16], rxDown[16];
static unsigned txInstalls, rxInstalls, txInvalidations, rxInvalidations;
static bool txKeyed, rxKeyed; // keys installed in the OTA layer
static void txInstall(const uint8_t *u, const uint8_t *d) { ++txInstalls; txKeyed = true; memcpy(txUp,u,16); memcpy(txDown,d,16); }
static void rxInstall(const uint8_t *u, const uint8_t *d) { ++rxInstalls; rxKeyed = true; memcpy(rxUp,u,16); memcpy(rxDown,d,16); }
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
    Pair() {
        txInstalls = rxInstalls = txInvalidations = rxInvalidations = 0;
        bootTx(); bootRx();
    }
    void bootTx() { txKeyed = false; tx.reset(new MurmurLink(true,master,randomBytes,&a,txInstall,txInvalidate)); }
    void bootRx() { rxKeyed = false; rx.reset(new MurmurLink(false,master,randomBytes,&b,rxInstall,rxInvalidate)); }
    // A keyless RX sends idle envelopes (index 15), as MurmurPrepareSessionPacket does.
    void step(bool loss = false, bool data = true, bool downlink = true) {
        tx->poll(time); rx->poll(time);
        uint8_t f[6];
        const bool txSession = tx->takeFrame(f);
        if (!txSession && txKeyed) ++rcSlots;
        if (txSession && (!loss || time % 70 != 0)) {
            rx->receive(f);
            if (loss && time % 110 == 0) rx->receive(f);
        }
        const bool rxSends = rx->takeFrame(f);
        if (!rxSends && !rx->ready()) { memset(f, 0, 6); f[0] = 15; }
        if ((rxSends || !rx->ready()) && downlink && (!loss || time % 90 != 0)) {
            tx->receive(f);
            if (loss && time % 130 == 0) tx->receive(f);
        }
        if (data && txKeyed && rxKeyed && !memcmp(txUp,rxUp,16)) {
            rx->authenticated();
            if (downlink) tx->authenticated();
        }
        time += 10;
    }
    void connect(bool loss = false) {
        for (unsigned i=0; i<2500; ++i) {
            step(loss);
            if (tx->ready() && rx->ready() && !memcmp(txUp,rxUp,16)) return;
        }
        TEST_FAIL_MESSAGE("Session did not converge");
    }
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
    // The next key pair, computed ahead, then the probe: two attempts in 1.5 s,
    // not one per loop.
    TEST_ASSERT_EQUAL(2,p.a.failed);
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
    while (!(p.tx->ready() && p.rx->ready() && !memcmp(txUp,rxUp,16))) {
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
// A REPLY that arrives after authenticated downlink cancelled the probe is
// stale. It must not start CONFIRM on every slot and stop RC with no retry.
void test_late_reply_after_cancelled_probe_keeps_rc() {
    Pair p; p.connect();
    uint8_t old[16]; memcpy(old,txUp,16);
    const uint8_t idle[6] = {15};
    for (unsigned i=0;i<150;++i) { p.tx->receive(idle); p.step(false,true,false); }
    TEST_ASSERT_FALSE(p.tx->ready()); // probing on the current keys
    // The RX answers the HELLO; its REPLY is held back by the jammed downlink.
    uint8_t reply[40][6]; unsigned n = 0;
    for (unsigned i=0;n<40 && i<2000;++i, p.time += 10) {
        p.tx->poll(p.time); p.rx->poll(p.time);
        uint8_t f[6];
        if (p.tx->takeFrame(f)) p.rx->receive(f);
        if (p.rx->takeFrame(f)) memcpy(reply[n++], f, 6);
    }
    TEST_ASSERT_EQUAL(40,n);
    p.tx->authenticated(); p.tx->poll(p.time += 10); // cancels the probe
    TEST_ASSERT_TRUE(p.tx->ready());
    for (unsigned i=0;i<n;++i) { p.tx->receive(reply[i]); p.tx->poll(p.time += 10); }
    unsigned rc = 0;
    for (unsigned i=0;i<100;++i) { uint8_t f[6]; p.tx->poll(p.time += 10); if (!p.tx->takeFrame(f)) ++rc; }
    TEST_ASSERT_EQUAL(100,rc);
    TEST_ASSERT_EQUAL_MEMORY(old,txUp,16);
}
// A rebooted RX that answers the HELLO of a cancelled probe repeats that REPLY and
// sends no idle envelopes. The TX must start a fresh probe and rekey.
void test_rebooted_rx_answering_cancelled_probe_rekeys() {
    Pair p; p.connect();
    const uint8_t idle[6] = {15};
    for (unsigned i=0;i<150;++i) { p.tx->receive(idle); p.step(false,true,false); }
    TEST_ASSERT_FALSE(p.tx->ready()); // probing on the current keys
    uint8_t hello[20][6]; unsigned n = 0; // two passes: every fragment at least once
    for (unsigned i=0;n<20 && i<400;++i) { uint8_t f[6]; p.tx->poll(p.time += 10); if (p.tx->takeFrame(f)) memcpy(hello[n++], f, 6); }
    TEST_ASSERT_EQUAL(20,n);
    p.tx->authenticated(); p.tx->poll(p.time += 10); // cancels the probe
    TEST_ASSERT_TRUE(p.tx->ready());
    for (unsigned i=0;i<50;++i) p.step();
    uint8_t prev[16]; memcpy(prev,txUp,16);
    p.bootRx();
    for (unsigned i=0;i<n;++i) { p.rx->receive(hello[i]); p.rx->poll(p.time); }
    unsigned steps = 0;
    while (!(p.tx->ready() && p.rx->ready() && !memcmp(txUp,rxUp,16))) {
        p.step();
        TEST_ASSERT_LESS_THAN(500,++steps); // 5 s
    }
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
        while (!(p.tx->ready() && p.rx->ready() && !memcmp(txUp,rxUp,16))) {
            p.step();
            TEST_ASSERT_LESS_THAN(300,++steps); // 3 s, not 10
        }
    }
}
// The TX probes without downlink, the RX answers, and the TX sends CONFIRM. None of
// its fragments reaches the RX; they are returned.
static void probeUntilConfirm(Pair &p, uint8_t confirm[4][6]) {
    const uint8_t idle[6] = {15};
    for (unsigned i=0;i<150 && p.tx->ready();++i) { p.tx->receive(idle); p.step(false,true,false); }
    TEST_ASSERT_FALSE(p.tx->ready());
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
        if (p.rx->takeFrame(f)) p.tx->receive(f);
    }
    TEST_ASSERT_EQUAL(15,got);
}
// The RX no longer takes the CONFIRM, but it still has its keys and sends valid
// downlink. The probe must end, and RC must get every uplink slot again.
void test_unanswered_confirm_ends_with_good_downlink() {
    Pair p; p.connect();
    uint8_t old[16]; memcpy(old,txUp,16);
    uint8_t confirm[4][6]; probeUntilConfirm(p,confirm);
    unsigned steps = 0;
    while (!p.tx->ready()) {
        uint8_t f[6];
        p.tx->authenticated(); p.tx->poll(p.time += 10); p.tx->takeFrame(f);
        TEST_ASSERT_LESS_THAN(1100,++steps); // the 10 s retry
    }
    p.rcSlots = 0;
    for (unsigned i=0;i<100;++i) p.step();
    TEST_ASSERT_EQUAL(100,p.rcSlots);
    TEST_ASSERT_EQUAL_MEMORY(old,txUp,16);
}
// The TX dropped an exchange it had confirmed and, with valid downlink again, went back
// to its keys. If that CONFIRM reaches the RX late, the RX switches to keys the TX does
// not have and repeats READY. The TX must start a new probe and rekey.
void test_late_confirm_of_dropped_exchange_rekeys() {
    Pair p; p.connect();
    uint8_t confirm[4][6]; probeUntilConfirm(p,confirm);
    const uint8_t idle[6] = {15};
    for (unsigned i=0;i<20;++i) { uint8_t f[6]; p.tx->receive(idle); p.tx->poll(p.time += 10); p.tx->takeFrame(f); }
    p.tx->authenticated(); p.tx->poll(p.time += 10);
    TEST_ASSERT_TRUE(p.tx->ready());
    for (unsigned i=0;i<100;++i) p.step();
    TEST_ASSERT_EQUAL_MEMORY(txUp,rxUp,16);
    for (unsigned i=0;i<4;++i) p.rx->receive(confirm[i]);
    for (unsigned i=0;i<4;++i) p.rx->poll(p.time);
    TEST_ASSERT_NOT_EQUAL(0,memcmp(txUp,rxUp,16));
    unsigned steps = 0;
    while (!(p.tx->ready() && p.rx->ready() && !memcmp(txUp,rxUp,16))) {
        p.step();
        TEST_ASSERT_LESS_THAN(500,++steps); // 5 s
    }
}
// Right after an RX reboot, an old HELLO from an earlier session reaches the RX
// before any of its idle envelopes reach the TX. The RX then repeats its REPLY and
// sends no idle envelopes; the TX must still start a probe and rekey.
void test_rx_answering_old_hello_after_reboot_still_rekeys() {
    Random c{300};
    MurmurLink old(true, master, randomBytes, &c, [](const uint8_t *, const uint8_t *) {}, [] {});
    old.poll(0); old.poll(0); // computes its key pair, then sends HELLO
    uint8_t hello[10][6]; unsigned n = 0;
    for (uint8_t f[6]; n < 10 && old.takeFrame(f); ) memcpy(hello[n++], f, 6);
    TEST_ASSERT_EQUAL(10,n);
    Pair p; p.connect();
    uint8_t prev[16]; memcpy(prev,txUp,16);
    p.bootRx();
    for (unsigned i=0;i<n;++i) { p.rx->receive(hello[i]); p.rx->poll(p.time); }
    unsigned steps = 0;
    while (!(p.tx->ready() && p.rx->ready() && !memcmp(txUp,rxUp,16))) {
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
        MurmurLink old(true, master, randomBytes, &c, [](const uint8_t *, const uint8_t *) {}, [] {});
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
        while (!(p.tx->ready() && p.rx->ready() && !memcmp(txUp,rxUp,16))) {
            p.step();
            TEST_ASSERT_LESS_THAN(300,++steps); // 3 s
        }
    }
}
// A live RX repeating READY until it hears valid uplink is not a stray exchange:
// with no authenticated downlink for seconds, the TX must not probe.
void test_ready_repeats_without_downlink_do_not_probe() {
    Pair p;
    for (unsigned i=0; !(p.tx->ready() && p.rx->ready() && !memcmp(txUp,rxUp,16)); ++i) {
        p.step(false,false);
        TEST_ASSERT_LESS_THAN(2500,i);
    }
    for (unsigned i=0;i<300;++i) { p.step(false,false); TEST_ASSERT_TRUE(p.tx->ready()); }
    TEST_ASSERT_EQUAL(1,txInstalls);
}
// A stray REPLY noted during a downlink gap is forgotten once authenticated
// downlink returns: a later telemetry gap alone must not start a probe.
void test_stray_reply_is_forgotten_after_good_downlink() {
    Random c{300}, d{400};
    MurmurLink old(true, master, randomBytes, &c, [](const uint8_t *, const uint8_t *) {}, [] {});
    MurmurLink other(false, master, randomBytes, &d, [](const uint8_t *, const uint8_t *) {}, [] {});
    old.poll(0); old.poll(0);
    for (unsigned i=0;i<10;++i) { uint8_t f[6]; if (old.takeFrame(f)) other.receive(f); other.poll(0); }
    uint8_t reply[11][6]; unsigned n = 0;
    for (uint8_t f[6]; n < 11 && other.takeFrame(f); ) memcpy(reply[n++], f, 6);
    TEST_ASSERT_EQUAL(11,n);
    for (int control = 1; control >= 0; --control) {
        Pair p; p.connect();
        for (unsigned i=0;i<110;++i) p.step(false,true,false); // 1.1 s without downlink
        // One pass of the REPLY's eleven fragments: the last poll completes it.
        for (unsigned i=0;i<11;++i) { p.tx->receive(reply[i]); p.tx->poll(p.time += 10); }
        if (control) { // without downlink, the stray REPLY starts a probe
            p.tx->poll(p.time += 10);
            TEST_ASSERT_FALSE(p.tx->ready());
            continue;
        }
        p.tx->authenticated(); // downlink is back before the next poll
        for (unsigned i=0;i<50;++i) p.step();
        for (unsigned i=0;i<200;++i) { p.step(false,true,false); TEST_ASSERT_TRUE(p.tx->ready()); }
        TEST_ASSERT_EQUAL(1,txInstalls);
    }
}
// Idle envelopes are not authenticated. Forged ones between a live RX's frames must
// not restart the handshake: the RX's REPLY and READY repeats reset the idle run.
static unsigned establishSteps(bool forgeIdle) {
    Pair p;
    const uint8_t idle[6] = {15,0,0,0,0,0};
    unsigned steps = 0;
    while (!(p.tx->ready() && p.rx->ready() && !memcmp(txUp,rxUp,16))) {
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
    TEST_ASSERT_LESS_THAN(1152,sizeof(MurmurLink));
}
void test_counter_exhaustion_requests_fresh_session() {
    Pair p; p.connect();
    uint8_t old[16]; memcpy(old,txUp,16);
    const unsigned before = txInvalidations;
    p.tx->requestRestart();
    TEST_ASSERT_FALSE(p.tx->ready());
    p.step();
    TEST_ASSERT_EQUAL(before + 1,txInvalidations);
    p.connect();
    TEST_ASSERT_EQUAL(before + 1,txInvalidations);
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
    while (!(p.tx->ready() && p.rx->ready() && !memcmp(txUp,rxUp,16))) {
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
    while (!(p.tx->ready() && p.rx->ready() && !memcmp(txUp,rxUp,16))) {
        p.step();
        TEST_ASSERT_TRUE(txKeyed);
        TEST_ASSERT_LESS_THAN(1500,++steps);
    }
    TEST_ASSERT_GREATER_THAN(steps / 8,p.rcSlots);
    TEST_ASSERT_NOT_EQUAL(0,memcmp(old,txUp,16));
    TEST_ASSERT_EQUAL(invalidations,txInvalidations);
}

// The TX probes, the RX answers, and the TX's CONFIRM does not reach the RX. Only
// idle envelopes follow (forged ones, here), so the TX starts over: it drops that
// exchange and computes a new key pair, about 300 polls at this work rate.
enum class DuringProbe { Normal, RepeatPair, Restart, Authenticate };
static void restartProbeAfterConfirm(Pair &p, DuringProbe event = DuringProbe::Normal) {
    p.connect();
    p.tx->setWorkPerPoll(10);
    for (unsigned i=0;i<400;++i) p.step(); // the TX's next key pair, computed ahead
    const uint8_t idle[6] = {15};
    for (unsigned i=0;i<150 && p.tx->ready();++i) { p.tx->receive(idle); p.step(false,true,false); }
    TEST_ASSERT_FALSE(p.tx->ready()); // probing with a HELLO
    bool confirm = false;
    for (unsigned i=0; !confirm && i<2000; ++i, p.time += 10) {
        p.tx->poll(p.time); p.rx->poll(p.time);
        uint8_t f[6];
        if (p.tx->takeFrame(f)) {
            if ((f[0] & 15) == 0 && f[2] == 3) confirm = true; // first CONFIRM fragment
            else p.rx->receive(f);
        }
        if (p.rx->takeFrame(f)) p.tx->receive(f);
    }
    TEST_ASSERT_TRUE(confirm);
    if (event == DuringProbe::RepeatPair) p.a.count = 100; // repeat the installed pair, detected after sliced work
    const bool interrupt = event == DuringProbe::Restart || event == DuringProbe::Authenticate;
    if (interrupt) {
        p.a.interruptTarget = p.tx.get();
        p.a.restoreDownlink = event == DuringProbe::Authenticate;
    }
    for (unsigned i=0; i<20; ++i) {
        uint8_t f[6];
        p.tx->receive(idle);
        p.tx->poll(p.time += 10);
        // Observe the interrupted poll before another poll can handle the restart.
        if (interrupt && !p.a.interruptTarget) return;
        p.tx->takeFrame(f);
    }
}
void test_sliced_failure_backs_off_during_probe_and_restart() {
    Pair p; restartProbeAfterConfirm(p, DuringProbe::RepeatPair);
    for (unsigned i=0; i<1500; ++i) p.tx->poll(++p.time);
    TEST_ASSERT_EQUAL(102, p.a.count);
    TEST_ASSERT_TRUE(txKeyed && p.tx->ready());
    p.a.count = 100;
    p.tx->requestRestart();
    for (unsigned i=0; i<1500; ++i) p.tx->poll(++p.time);
    TEST_ASSERT_FALSE(txKeyed);
    TEST_ASSERT_EQUAL(102, p.a.count);
    p.time += 10000;
    p.connect();
}
void test_restart_during_probe_random_draw() {
    Pair p; restartProbeAfterConfirm(p, DuringProbe::Restart);
    TEST_ASSERT_NULL(p.a.interruptTarget);
    TEST_ASSERT_FALSE(txKeyed);
    TEST_ASSERT_EQUAL(2, txInvalidations);
    p.connect();
    TEST_ASSERT_EQUAL(2, txInvalidations);
}
void test_downlink_during_probe_random_draw() {
    Pair p; restartProbeAfterConfirm(p, DuringProbe::Authenticate);
    TEST_ASSERT_NULL(p.a.interruptTarget);
    TEST_ASSERT_TRUE(txKeyed && p.tx->ready());
    TEST_ASSERT_EQUAL(1, txInvalidations);
    uint8_t f[6];
    TEST_ASSERT_FALSE(p.tx->takeFrame(f));
}
void test_cancelled_probe_allows_precomputation() {
    Pair p; p.connect();
    p.tx->setWorkPerPoll(10);
    for (unsigned i=0; i<400; ++i) p.step();
    p.tx->poll(p.time);
    const uint8_t idle[6] = {15};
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
    uint8_t frame[6];
    TEST_ASSERT_TRUE(p.tx->takeFrame(frame));
}
// While the new key pair is computed, the TX must not keep sending the CONFIRM of
// the exchange it dropped: a live RX that completed it would switch to keys the TX
// no longer has, and RC would stop.
void test_restarted_probe_stops_sending_dropped_exchange() {
    Pair p; restartProbeAfterConfirm(p);
    const unsigned installs = rxInstalls, invalidations = txInvalidations;
    unsigned sent = 0, first = 0;
    for (unsigned i=0;i<400;++i, p.time += 10) { // its uplink reaches the RX again
        p.tx->poll(p.time); p.rx->poll(p.time);
        uint8_t f[6];
        if (p.tx->takeFrame(f)) {
            if (!sent++) first = i;
            p.rx->receive(f);
        }
        TEST_ASSERT_TRUE(txKeyed); // RC continues on the current keys
    }
    TEST_ASSERT_GREATER_THAN(0,sent);
    TEST_ASSERT_GREATER_THAN(250,first); // nothing until the new HELLO
    TEST_ASSERT_EQUAL(installs,rxInstalls); // the dropped exchange never completed
    // Authenticated downlink returns: the probe ends, and both keep their keys.
    for (unsigned i=0;i<100;++i) { p.step(); TEST_ASSERT_TRUE(txKeyed); }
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
    TEST_ASSERT_EQUAL(500,p.rcSlots); // every uplink slot carried RC
    TEST_ASSERT_EQUAL(installs,rxInstalls);
    TEST_ASSERT_EQUAL(invalidations,txInvalidations);
}

// After a TX reboot at a slow rate, the RX hears the first HELLO only seconds later
// (it resyncs first), so its REPLY can come just before the TX's 10 s retry. The TX
// must finish that exchange rather than drop it just before READY arrives.
static unsigned lateReplyFinishesAt(unsigned *rxInstallsOut) {
    Pair p;
    for (; !(p.tx->ready() && p.rx->ready() && !memcmp(txUp,rxUp,16)); p.time += 10) {
        TEST_ASSERT_LESS_THAN(30000,p.time);
        p.tx->poll(p.time); p.rx->poll(p.time);
        uint8_t f[6];
        if (p.time < 8700) { p.tx->takeFrame(f); continue; } // the RX cannot hear the TX yet
        if (p.time % 50) continue; // then one frame each way per 50 ms
        if (p.tx->takeFrame(f)) p.rx->receive(f);
        const bool rxSends = p.rx->takeFrame(f);
        if (!rxSends && !p.rx->ready()) { memset(f, 0, 6); f[0] = 15; }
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

// At 25 Hz the receiver locks late. Its first REPLY spans 9.56 to
// 10.36 seconds, with six fragments delivered before the normal retry.
static void replyAcrossRetry(Pair &p, unsigned fragments) {
    for (; p.time <= 10000; ++p.time) {
        p.tx->poll(p.time); p.rx->poll(p.time);
        uint8_t f[6];
        if (p.time >= 8800 && p.time % 80 == 0 && p.tx->takeFrame(f)) p.rx->receive(f);
        if (p.time >= 9560 && p.time % 80 == 40 && p.rx->takeFrame(f) && fragments) {
            p.tx->receive(f);
            --fragments;
        }
    }
    TEST_ASSERT_EQUAL(0,fragments);
}
static void reachLateConfirm(Pair &p) {
    replyAcrossRetry(p,6);
    for (; p.time < 10400; ++p.time) {
        p.tx->poll(p.time); p.rx->poll(p.time);
        uint8_t f[6];
        if (p.time % 80 == 40 && p.rx->takeFrame(f)) p.tx->receive(f);
    }
}
void test_late_reply_pass2_hole_fill_finishes_same_exchange() {
    Pair p;
    // Deliver HELLO so RX builds its REPLY, then send pass 1 missing fragment 3,
    // followed by pass 2 fragments 1..2 right before 10000 ms (only fragment 3 left).
    for (unsigned t = 0; t <= 8800; t += 80) {
        p.tx->poll(t); p.rx->poll(t);
        uint8_t f[6];
        if (t >= 8000 && p.tx->takeFrame(f)) p.rx->receive(f);
    }
    uint8_t reply[11][6];
    for (unsigned i = 0; i < 11; ++i) {
        p.rx->poll(8800);
        TEST_ASSERT_TRUE(p.rx->takeFrame(reply[i]));
        TEST_ASSERT_EQUAL(i, reply[i][0] & 15);
    }
    // Pass 1: fragments 0..10 except 3, arriving well before 10 s.
    uint32_t t = 8900;
    for (unsigned i = 0; i < 11; ++i) {
        if (i == 3) continue;
        p.tx->receive(reply[i]);
        p.tx->poll(t);
        t += 80;
    }
    // Pass 2 right before the 10 s deadline: only two consecutive fragments (1, 2)
    // arrive before 10000 ms, leaving only fragment 3 (one 80 ms slot away).
    p.tx->receive(reply[1]); p.tx->poll(9919);
    p.tx->receive(reply[2]); p.tx->poll(9999);
    p.tx->poll(10000);
    TEST_ASSERT_EQUAL(1, txInvalidations);
    p.tx->receive(reply[3]); p.tx->poll(10079);
    p.time = 10080;
    p.connect();
    TEST_ASSERT_EQUAL(1, txInvalidations);
    TEST_ASSERT_EQUAL(1, txInstalls);
    TEST_ASSERT_EQUAL(1, rxInstalls);
}
void test_reply_crossing_retry_finishes_same_exchange() {
    Pair p; reachLateConfirm(p);
    p.connect();
    TEST_ASSERT_EQUAL(1,txInvalidations);
    TEST_ASSERT_EQUAL(1,txInstalls);
    TEST_ASSERT_EQUAL(1,rxInstalls);
}
static void checkLateReply(unsigned first, unsigned rotation) {
    Pair p;
    if (rotation) {
        // Send part of an older REPLY to select the next pass start.
        Random oldRandom(300);
        MurmurLink old(true, master, randomBytes, &oldRandom, txInstall, []{});
        old.poll(0); old.poll(0);
        uint8_t f[6];
        for (unsigned i=0; i<10; ++i) {
            TEST_ASSERT_TRUE(old.takeFrame(f));
            p.rx->receive(f); p.rx->poll(0);
        }
        for (unsigned i=0; i<(rotation-1)*11+1; ++i) TEST_ASSERT_TRUE(p.rx->takeFrame(f));
    }
    for (; p.time <= 10440; ++p.time) {
        p.tx->poll(p.time); p.rx->poll(p.time);
        uint8_t f[6];
        if (p.time >= first-760 && (p.time-(first-760))%80 == 0 && p.tx->takeFrame(f))
            p.rx->receive(f);
        if (p.time >= first && (p.time-first)%80 == 0) {
            TEST_ASSERT_TRUE(p.rx->takeFrame(f));
            if (p.time == first) TEST_ASSERT_EQUAL(rotation, f[0] & 15);
            p.tx->receive(f);
            p.tx->receive(f);
        }
    }
    p.connect();
    TEST_ASSERT_EQUAL(1, txInvalidations);
    TEST_ASSERT_EQUAL(1, txInstalls);
}
void test_late_reply_rotation_duplicates_and_slot_boundaries() {
    for (unsigned rotation=0; rotation<11; ++rotation) checkLateReply(9560, rotation);
    checkLateReply(9480, 0); // starts before the old cutoff
    checkLateReply(9630, 0); // five fragments before the retry
    checkLateReply(9639, 0); // last fragment queued for the 10440 ms poll
}
void test_missed_slot_ends_grace() {
    Pair p; replyAcrossRetry(p, 6);
    TEST_ASSERT_EQUAL(1, txInvalidations);
    // Last fragment was processed at 9961. One slot plus 10 ms is the limit.
    p.tx->poll(10052);
    TEST_ASSERT_EQUAL(2, txInvalidations);
}
void test_rejected_reply_does_not_extend_retry() {
    enum class Followup { Repeat, OtherId, ChangedFragment };
    for (auto next : {Followup::Repeat, Followup::OtherId, Followup::ChangedFragment}) {
        Pair p;
        p.tx->poll(0); p.tx->poll(0);
        // A complete REPLY with a bad tag followed by a partial retransmission.
        uint8_t f[6] = {0, 2, 2};
        for (unsigned i=0; i<11; ++i) {
            f[0] = 0x30 | i;
            p.tx->receive(f); p.tx->poll(100+i);
        }
        for (unsigned i=0; i<6; ++i) {
            f[0] = (next == Followup::OtherId ? 0x40 : 0x30) | i;
            // IDs are only four bits. A changed fragment can belong to a new REPLY.
            f[5] = next == Followup::ChangedFragment && i == 3 ? 1 : 0;
            p.tx->receive(f); p.tx->poll(9560+i*80);
        }
        p.tx->poll(10000);
        TEST_ASSERT_EQUAL(next == Followup::Repeat ? 2 : 1, txInvalidations);
        TEST_ASSERT_FALSE(txKeyed);
    }
}
void test_partial_reply_cannot_keep_deferring_retry() {
    Pair p; replyAcrossRetry(p,6);
    p.tx->poll(10001);
    TEST_ASSERT_EQUAL(1,txInvalidations);
    TEST_ASSERT_FALSE(p.tx->ready());
    p.tx->poll(10441);
    TEST_ASSERT_EQUAL(2,txInvalidations);
    TEST_ASSERT_EQUAL(0,txInstalls);
}
void test_short_reply_prefix_does_not_delay_retry() {
    Pair p; replyAcrossRetry(p,5);
    p.tx->poll(10001);
    TEST_ASSERT_EQUAL(2,txInvalidations);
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
// The TX probes after an RX reboot. The RX hears it only after 5.8 s, and its READY
// comes only after the 10 s retry because the downlink fades. Returns how long the
// probe took and how many HELLO passes the TX sent after its CONFIRM.
static uint32_t probeWithLateReady(bool stray, unsigned *hellosAfterConfirm) {
    Pair p; p.connect();
    p.bootRx();
    uint32_t probeAt = 0; bool confirmed = false, strayDone = !stray; uint8_t rxId = 0;
    *hellosAfterConfirm = 0;
    for (; !(p.tx->ready() && p.rx->ready() && !memcmp(txUp,rxUp,16)); p.time += 10) {
        TEST_ASSERT_LESS_THAN(30000,p.time - probeAt);
        p.tx->poll(p.time); p.rx->poll(p.time);
        if (!probeAt && !p.tx->ready()) probeAt = p.time;
        const uint32_t t = probeAt ? p.time - probeAt : 0;
        uint8_t f[6];
        if (p.tx->takeFrame(f)) {
            if ((f[0] & 15) == 0) {
                if (confirmed && f[2] == 1) ++*hellosAfterConfirm;
                if (f[2] == 3) confirmed = true;
            }
            if (probeAt && t >= 5800) p.rx->receive(f);
        }
        const bool rxSends = p.rx->takeFrame(f);
        if (!rxSends && !p.rx->ready()) { memset(f, 0, 6); f[0] = 15; }
        if (rxSends) rxId = f[0] >> 4;
        const bool fade = rxKeyed && t < 10500;
        if ((rxSends || !p.rx->ready()) && !fade) p.tx->receive(f);
        if (confirmed && !strayDone) { strayReady(p, rxId); strayDone = true; }
    }
    TEST_ASSERT_TRUE(strayDone);
    TEST_ASSERT_EQUAL(2,rxInstalls); // once in connect(), once for the probe
    return p.time - probeAt;
}
// That one message must not make the TX drop an exchange the RX has completed.
void test_stray_message_after_confirm_does_not_restart_probe() {
    unsigned hellos;
    const uint32_t clean = probeWithLateReady(false, &hellos);
    TEST_ASSERT_EQUAL(0,hellos);
    const uint32_t done = probeWithLateReady(true, &hellos);
    TEST_ASSERT_EQUAL(0,hellos);
    TEST_ASSERT_LESS_THAN(clean + 200,done);
}
// Nor may it start a probe after the exchange completed, when telemetry then pauses.
void test_stray_message_is_forgotten_once_the_exchange_completes() {
    Pair p;
    bool confirmed = false, strayDone = false; uint8_t rxId = 0;
    for (unsigned i=0; !(p.tx->ready() && p.rx->ready() && !memcmp(txUp,rxUp,16)); ++i, p.time += 10) {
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
// instead. On a poor downlink one whole REPLY of that other exchange reaches
// the TX every 3 s, and none of the RX's idle envelopes. The TX must still start over
// by its 10 s retry.
void test_rx_in_another_exchange_on_poor_downlink_restarts_by_retry() {
    Random c{300};
    MurmurLink old(true, master, randomBytes, &c, [](const uint8_t *, const uint8_t *) {}, [] {});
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
        if (p.rx->takeFrame(f) && delivered < pass) { p.tx->receive(f); ++delivered; }
    }
    p.connect();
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
    RUN_TEST(test_late_reply_after_cancelled_probe_keeps_rc);
    RUN_TEST(test_rebooted_rx_answering_cancelled_probe_rekeys);
    RUN_TEST(test_rx_reboot_during_handshake_restarts_at_once);
    RUN_TEST(test_unanswered_confirm_ends_with_good_downlink);
    RUN_TEST(test_late_confirm_of_dropped_exchange_rekeys);
    RUN_TEST(test_rx_answering_old_hello_after_reboot_still_rekeys);
    RUN_TEST(test_rx_in_another_exchange_after_confirm_restarts_at_once);
    RUN_TEST(test_ready_repeats_without_downlink_do_not_probe);
    RUN_TEST(test_stray_reply_is_forgotten_after_good_downlink);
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
    RUN_TEST(test_cancelled_probe_allows_precomputation);
    RUN_TEST(test_late_reply_rotation_duplicates_and_slot_boundaries);
    RUN_TEST(test_downlink_during_probe_random_draw);
    RUN_TEST(test_missed_slot_ends_grace);
    RUN_TEST(test_rejected_reply_does_not_extend_retry);
    RUN_TEST(test_restarted_probe_stops_sending_dropped_exchange);
    RUN_TEST(test_good_downlink_during_pair_wait_ends_probe);
    RUN_TEST(test_late_reply_finishes_before_retry);
    RUN_TEST(test_late_reply_pass2_hole_fill_finishes_same_exchange);
    RUN_TEST(test_reply_crossing_retry_finishes_same_exchange);
    RUN_TEST(test_partial_reply_cannot_keep_deferring_retry);
    RUN_TEST(test_short_reply_prefix_does_not_delay_retry);
    RUN_TEST(test_restart_preempts_late_reply);
    RUN_TEST(test_stray_message_after_confirm_does_not_restart_probe);
    RUN_TEST(test_stray_message_is_forgotten_once_the_exchange_completes);
    RUN_TEST(test_rx_in_another_exchange_on_poor_downlink_restarts_by_retry);
    return UNITY_END();
}
