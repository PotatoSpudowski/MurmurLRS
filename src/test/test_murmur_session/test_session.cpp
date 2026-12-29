#include <unity.h>
#include <cstring>
#include <cstdio>
#include <initializer_list>
#include "MurmurSession.h"
#include "MurmurX25519.h"
#include "vendor/SHA256.h"

using S = MurmurSession;
static constexpr size_t N = S::MessageSize;
#if defined(MURMUR_SESSION_STANDALONE)
extern "C" void setUp(void) {}
extern "C" void tearDown(void) {}
#endif
static const uint8_t master[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
struct Rng {
    unsigned calls = 0;
    uint8_t seed;
    bool fail = false, stuck = false, zeros = false, repeat = false;
    explicit Rng(uint8_t s) : seed(s) {}
    static bool fill(void *context, uint8_t out[16]) {
        Rng &r = *static_cast<Rng *>(context);
        ++r.calls;
        if (r.fail) return false;
        for (unsigned i = 0; i < 16; ++i)
            out[i] = r.zeros ? 0 : r.seed + i + (r.stuck ? 0 : r.repeat ? r.calls & 1 : r.calls);
        return true;
    }
};
// Runs a session's X25519 work to the end, as its loop would over many polls.
// Returns the results it gave (an exchange it activated) and the last message.
static uint8_t drain(S &s, uint8_t out[N] = nullptr) {
    uint8_t scratch[N], result = 0;
    for (unsigned i = 0; i < 8 && s.busy(); ++i) result |= s.work(0xFFFF, out ? out : scratch);
    TEST_ASSERT_FALSE(s.busy());
    return result;
}
// The TX answers a REPLY as soon as it has computed the shared secret, with a new key for its packets. The RX takes
// that one.
static constexpr uint8_t kConfirms = S::Send | S::NewUplink, kInstalls = S::Send | S::Activated | S::NewUplink;
static uint8_t answer(S &tx, const uint8_t reply[N], uint8_t confirm[N]) {
    TEST_ASSERT_EQUAL(S::Busy, tx.receive(reply, N, confirm));
    return drain(tx, confirm);
}
// A TX start: a new exchange needs a new key pair, so start() can first be Busy.
static void startTx(S &tx, uint8_t hello[N], uint16_t to = 0) {
    drain(tx);
    uint8_t result = tx.start(hello, to);
    if (result == S::Busy) {
        drain(tx);
        result = tx.start(hello, to);
    }
    TEST_ASSERT_EQUAL(S::Send, result);
}
struct Pair {
    Rng tr{10}, rr{60};
    S tx{true, master, Rng::fill, &tr}, rx{false, master, Rng::fill, &rr};
    uint8_t hello[N], reply[N], confirm[N], ready[N];
    void settle() { drain(tx); drain(rx); }
    void establish() {
        settle();
        TEST_ASSERT_EQUAL(S::Send, tx.start(hello));
        TEST_ASSERT_EQUAL(S::Send, rx.receive(hello, N, reply));
        TEST_ASSERT_EQUAL(kConfirms, answer(tx, reply, confirm));
        settle();
        TEST_ASSERT_EQUAL(kInstalls, rx.receive(confirm, N, ready));
        TEST_ASSERT_EQUAL(S::Activated, tx.receive(ready, N, hello));
        settle();
    }
};
static void hex(const char *text, uint8_t *out, size_t length) {
    for (size_t i = 0; i < length; ++i) {
        unsigned value;
        sscanf(text + 2*i, "%2x", &value);
        out[i] = value;
    }
}
static void checkKeys(const S &a, const S &b) {
    uint8_t au[16], ad[16], bu[16], bd[16];
    TEST_ASSERT_TRUE(a.getKeys(au, ad));
    TEST_ASSERT_TRUE(b.getKeys(bu, bd));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(au, bu, 16);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(ad, bd, 16);
    TEST_ASSERT_NOT_EQUAL(0, memcmp(au, ad, 16));
}
static void x25519(uint8_t out[32], const char *scalar, const uint8_t point[32]) {
    uint8_t k[32];
    hex(scalar, k, 32);
    MurmurX25519 e;
    e.begin(k, point);
    while (!e.done()) e.step();
    TEST_ASSERT_TRUE(e.result(out));
}
static void checkHex(const char *expected, const uint8_t *actual, size_t length) {
    uint8_t value[N];
    hex(expected, value, length);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(value, actual, length);
}

void test_rfc4231_hmac_sha256() {
    uint8_t key[20], actual[32], expected[32];
    memset(key, 0x0b, sizeof(key));
    SHA256 hash;
    hash.resetHMAC(key, sizeof(key));
    hash.update("Hi There", 8);
    hash.finalizeHMAC(key, sizeof(key), actual, sizeof(actual));
    hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", expected, 32);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, actual, 32);
}
void test_rfc5869_hkdf() {
    uint8_t ikm[22], salt[13], info[10], expected[32], actual[32];
    memset(ikm, 0x0b, sizeof(ikm));
    for (unsigned i=0; i<sizeof(salt); ++i) salt[i]=i;
    for (unsigned i=0; i<sizeof(info); ++i) info[i]=0xf0+i;
    hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf", expected, 32);
    murmur_hkdf_sha256_32(salt, sizeof(salt), ikm, sizeof(ikm), info, sizeof(info), actual);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, actual, 32);
    hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d", expected, 32);
    murmur_hkdf_sha256_32(nullptr, 0, ikm, sizeof(ikm), nullptr, 0, actual);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, actual, 32);
}
void test_rfc7748_x25519() {
    uint8_t u[32], out[32], alice[32], bob[32];
    // Section 5.2. The second point has its top bit set, which must be ignored.
    hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", u, 32);
    x25519(out, "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", u);
    checkHex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", out, 32);
    hex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493", u, 32);
    x25519(out, "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d", u);
    checkHex("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957", out, 32);
    // Section 6.1: both sides of a Diffie-Hellman exchange.
    const char *a = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    const char *b = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
    x25519(alice, a, MurmurX25519::basePoint);
    checkHex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", alice, 32);
    x25519(bob, b, MurmurX25519::basePoint);
    checkHex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", bob, 32);
    x25519(out, a, bob);
    checkHex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", out, 32);
    x25519(out, b, alice);
    checkHex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", out, 32);
    // Section 5.2, iterated: k = X25519(k, u), u = the previous k.
    uint8_t k[32] = {9}, previous[32] = {9};
    for (unsigned i = 1; i <= 1000; ++i) {
        MurmurX25519 e;
        e.begin(k, previous);
        while (!e.done()) e.step();
        memcpy(previous, k, 32);
        TEST_ASSERT_TRUE(e.result(k));
        if (i == 1) checkHex("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079", k, 32);
    }
    checkHex("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51", k, 32);
}
void test_x25519_low_order_points_give_no_secret() {
    // 0, 1, the two points of order 8, and p - 1, p, p + 1 (the top bit is masked).
    const char *points[] = {
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"};
    uint8_t k[32], u[32], out[32];
    memset(k, 0x5a, 32);
    for (const char *point : points) {
        hex(point, u, 32);
        MurmurX25519 e;
        e.begin(k, u);
        while (!e.done()) e.step();
        TEST_ASSERT_FALSE(e.result(out));
    }
}
void test_x25519_steps_are_bounded() {
    uint8_t scalar[32];
    memset(scalar, 0xA5, sizeof(scalar));
    MurmurX25519 e;
    e.begin(scalar, MurmurX25519::basePoint);
    unsigned steps = 0, ops = 0, largest = 0;
    while (!e.done()) {
        const unsigned cost = e.step();
        ops += cost;
        if (cost > largest) largest = cost;
        ++steps;
    }
    TEST_ASSERT_EQUAL_UINT(0, e.step());
    TEST_ASSERT_EQUAL_UINT(509, steps); // 255 ladder bits, 254 inversion bits
    TEST_ASSERT_EQUAL_UINT(10, largest); // a ladder step: 5 mul, 4 square, 1 small mul
    TEST_ASSERT_EQUAL_UINT(255 * 10 + 254 + 252 + 1, ops);
}
void test_key_agreement_and_confirmation() {
    Pair p;
    uint8_t up[16], down[16];
    TEST_ASSERT_FALSE(p.tx.getKeys(up, down));
    TEST_ASSERT_FALSE(p.rx.getKeys(up, down));
    p.settle();
    p.tx.start(p.hello);
    p.rx.receive(p.hello, N, p.reply);
    answer(p.tx, p.reply, p.confirm);
    p.settle();
    TEST_ASSERT_FALSE(p.tx.active());
    TEST_ASSERT_FALSE(p.rx.active());
    TEST_ASSERT_EQUAL(kInstalls, p.rx.receive(p.confirm, N, p.ready));
    TEST_ASSERT_FALSE(p.tx.active());
    TEST_ASSERT_EQUAL(S::Activated, p.tx.receive(p.ready, N, p.hello));
    checkKeys(p.tx, p.rx);
}
void test_independent_python_wire_and_key_vectors() {
    // Generated with Python integers (RFC 7748 ladder) and hashlib/hmac,
    // independently of the vendored code.
    Pair p; uint8_t up[16], down[16];
    p.settle();
    p.tx.start(p.hello);
    checkHex("02012eba966e388740676ed10c1eb84bdfea0d3e67578fd2ef31d0757d98af8e6f32"
             "00000000000000000000000000000000000000000000000000000000000000000000"
             "000000163ab8861d9863b37ea57327dc259533000000000000000000000000000000"
             "000000000000", p.hello, N);
    p.rx.receive(p.hello, N, p.reply);
    checkHex("02022eba966e388740676ed10c1eb84bdfea0d3e67578fd2ef31d0757d98af8e6f32"
             "90ad5230460619cdfe01fd4280ee94dd876b6ab88f54e68d41d893d431e8ab740500"
             "000000aa0b9bbc8d07930de91237e95f7ec12a000000000000000000000000000000"
             "000000000000", p.reply, N);
    answer(p.tx, p.reply, p.confirm);
    checkHex("02032eba966e388740676ed10c1eb84bdfea0d3e67578fd2ef31d0757d98af8e6f32"
             "90ad5230460619cdfe01fd4280ee94dd876b6ab88f54e68d41d893d431e8ab740500"
             "000000885a92e8cf3f5d249fa6ecab62036b9f000000000000000000000000000000"
             "000000000000", p.confirm, N);
    p.settle();
    p.rx.receive(p.confirm, N, p.ready);
    p.tx.receive(p.ready, N, p.hello);
    p.tx.getKeys(up, down);
    checkHex("0d9220a50779657b6de2fd6f706b0db0", up, 16);
    checkHex("03aaab5d6e1f73da6f53927e8edaf03c", down, 16);
    // A recording plus the PSK is not enough: the same derivation without the
    // X25519 secret gives other keys.
    uint8_t salt[69], pskOnly[32];
    memcpy(salt, p.reply + 2, 69);
    static const char upDomain[] = "MurmurLRS/session-key/v2/uplink";
    murmur_hkdf_sha256_32(salt, 69, master, 16,
        reinterpret_cast<const uint8_t *>(upDomain), sizeof(upDomain) - 1, pskOnly);
    checkHex("afa32285b31fcc3f6df84214b3c82a23", pskOnly, 16);
    TEST_ASSERT_NOT_EQUAL(0, memcmp(pskOnly, up, 16));
}

void test_all_message_bytes_authenticated() {
    Pair p;
    p.settle();
    p.tx.start(p.hello);
    uint8_t altered[N], out[N];
    // The last bytes are zeros that never go on the wire, except in CONFIRM and GRANT
    for (unsigned i=0; i<87; ++i) {
        memcpy(altered, p.hello, N); altered[i] ^= 1;
        TEST_ASSERT_EQUAL(S::Ignored, p.rx.receive(altered, N, out));
    }
    TEST_ASSERT_EQUAL(S::Ignored, p.rx.receive(p.hello, N - 1, out));
    TEST_ASSERT_EQUAL(S::Ignored, p.rx.receive(p.hello, N + 1, out));
    p.rx.receive(p.hello, N, p.reply);
    for (unsigned i=0; i<87; ++i) {
        memcpy(altered, p.reply, N); altered[i] ^= 1;
        TEST_ASSERT_EQUAL(S::Ignored, p.tx.receive(altered, N, out));
    }
    TEST_ASSERT_FALSE(p.tx.active());
    answer(p.tx, p.reply, p.confirm);
    p.settle();
    for (unsigned i=0; i<N; ++i) {
        memcpy(altered, p.confirm, N); altered[i] ^= 1;
        TEST_ASSERT_EQUAL(S::Ignored, p.rx.receive(altered, N, out));
    }
    TEST_ASSERT_FALSE(p.rx.active());
    p.rx.receive(p.confirm, N, p.ready);
    for (unsigned i=0; i<87; ++i) {
        memcpy(altered, p.ready, N); altered[i] ^= 1;
        TEST_ASSERT_EQUAL(S::Ignored, p.tx.receive(altered, N, out));
    }
    TEST_ASSERT_FALSE(p.tx.active());
    p.tx.receive(p.ready, N, out);
    p.settle();
    p.tx.start(p.hello);
    p.rx.receive(p.hello, N, p.reply);
    p.tx.offer(1234, S::Mute, false);
    answer(p.tx, p.reply, p.confirm);
    p.settle();
    TEST_ASSERT_EQUAL_UINT8(5, p.confirm[1]); // GRANT
    for (unsigned i=0; i<N; ++i) {
        memcpy(altered, p.confirm, N); altered[i] ^= 1;
        TEST_ASSERT_EQUAL(S::Ignored, p.rx.receive(altered, N, out));
    }
    TEST_ASSERT_EQUAL(S::Send | S::Activated, p.rx.receive(p.confirm, N, out));
}
void test_wrong_key_and_reflection() {
    Pair p;
    uint8_t other[16] = {}, out[N];
    S stranger(false, other, Rng::fill, &p.rr);
    drain(stranger);
    p.settle();
    p.tx.start(p.hello);
    TEST_ASSERT_EQUAL(S::Ignored, stranger.receive(p.hello, N, out));
    TEST_ASSERT_EQUAL(S::Ignored, p.tx.receive(p.hello, N, out));
    p.rx.receive(p.hello, N, p.reply);
    TEST_ASSERT_EQUAL(S::Ignored, p.rx.receive(p.reply, N, out));
}
void test_loss_retry_and_duplicate_activation() {
    Pair p;
    uint8_t out[N];
    p.settle();
    TEST_ASSERT_EQUAL_UINT(2, p.rr.calls); // the RX key pair, computed ahead
    p.tx.start(p.hello);
    TEST_ASSERT_TRUE(p.tx.retry(out));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(p.hello, out, N);
    p.rx.receive(out, N, p.reply);
    TEST_ASSERT_EQUAL(S::Send, p.rx.receive(p.hello, N, out));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(p.reply, out, N);
    TEST_ASSERT_EQUAL_UINT(2, p.rr.calls);
    answer(p.tx, p.reply, p.confirm);
    TEST_ASSERT_EQUAL(S::Send, p.tx.receive(p.reply, N, out));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(p.confirm, out, N);
    TEST_ASSERT_TRUE(p.tx.retry(out));
    p.settle();
    p.rx.receive(out, N, p.ready); // drop READY
    TEST_ASSERT_EQUAL(S::Send, p.rx.receive(p.confirm, N, out));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(p.ready, out, N);
    TEST_ASSERT_EQUAL(S::Activated, p.tx.receive(out, N, p.hello));
    for (unsigned i=0; i<20; ++i) {
        TEST_ASSERT_EQUAL(S::Send, p.rx.receive(p.confirm, N, out));
        TEST_ASSERT_EQUAL(S::Ignored, p.tx.receive(p.ready, N, out));
    }
    TEST_ASSERT_FALSE(p.tx.retry(out));
    TEST_ASSERT_FALSE(p.rx.retry(out));
    checkKeys(p.tx, p.rx);
}
void test_both_restart_directions_change_keys() {
    Pair p; p.establish();
    uint8_t old[16], down[16], current[16], out[N];
    p.tx.getKeys(old, down);
    Rng rng(100);
    S newRx(false, master, Rng::fill, &rng);
    drain(newRx);
    p.tx.start(p.hello);
    newRx.receive(p.hello, N, p.reply);
    answer(p.tx, p.reply, p.confirm);
    drain(newRx); drain(p.tx);
    newRx.receive(p.confirm, N, p.ready);
    p.tx.receive(p.ready, N, out);
    checkKeys(p.tx, newRx);
    p.tx.getKeys(current, down);
    TEST_ASSERT_NOT_EQUAL(0, memcmp(old, current, 16));
    memcpy(old, current, 16);
    Rng txRng(140);
    S newTx(true, master, Rng::fill, &txRng);
    drain(newTx); drain(newRx);
    newTx.start(p.hello);
    newRx.receive(p.hello, N, p.reply);
    answer(newTx, p.reply, p.confirm);
    drain(newRx); drain(newTx);
    newRx.receive(p.confirm, N, p.ready);
    newTx.receive(p.ready, N, out);
    checkKeys(newTx, newRx);
    newTx.getKeys(current, down);
    TEST_ASSERT_NOT_EQUAL(0, memcmp(old, current, 16));
}
void test_old_transcript_cannot_activate_rebooted_peer() {
    Pair p; p.establish();
    Rng rxRng(110), txRng(150);
    S rx(false, master, Rng::fill, &rxRng), tx(true, master, Rng::fill, &txRng);
    uint8_t out[N];
    drain(rx); drain(tx);
    TEST_ASSERT_EQUAL(S::Send, rx.receive(p.hello, N, out));
    drain(rx);
    TEST_ASSERT_EQUAL(S::Ignored, rx.receive(p.confirm, N, out));
    TEST_ASSERT_FALSE(rx.active());
    tx.start(out);
    TEST_ASSERT_EQUAL(S::Ignored, tx.receive(p.reply, N, out));
    TEST_ASSERT_EQUAL(S::Ignored, tx.receive(p.ready, N, out));
    TEST_ASSERT_FALSE(tx.active());
}
void test_rekey_keeps_active_keys_until_confirmation() {
    Pair p; p.establish();
    uint8_t before[16], after[16], down[16], oldConfirm[N], out[N];
    memcpy(oldConfirm, p.confirm, N);
    p.tx.getKeys(before, down);
    p.tx.start(p.hello);
    p.rx.receive(p.hello, N, p.reply);
    p.tx.getKeys(after, down);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(before, after, 16);
    p.rx.getKeys(after, down);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(before, after, 16);
    // Delayed confirmation of the previous exchange cannot cancel the new one.
    TEST_ASSERT_EQUAL(S::Send, p.rx.receive(oldConfirm, N, out));
    answer(p.tx, p.reply, p.confirm);
    p.settle();
    TEST_ASSERT_EQUAL(kInstalls, p.rx.receive(p.confirm, N, p.ready));
    TEST_ASSERT_EQUAL(S::Activated, p.tx.receive(p.ready, N, out));
    checkKeys(p.tx, p.rx);
    p.tx.getKeys(after, down);
    TEST_ASSERT_NOT_EQUAL(0, memcmp(before, after, 16));
}
void test_entropy_failure_is_closed_and_preserves_active_session() {
    Pair p; uint8_t out[N];
    p.tr.fail = true;
    TEST_ASSERT_EQUAL(S::EntropyFailed, p.tx.start(out));
    drain(p.tx); // no new attempt until the next start()
    TEST_ASSERT_FALSE(p.tx.active());
    p.tr.fail = false;
    TEST_ASSERT_EQUAL(S::Busy, p.tx.start(out)); // a new attempt
    p.establish();
    p.tr.fail = true;
    p.tx.start(p.hello); // uses the key pair computed after the last exchange
    TEST_ASSERT_EQUAL(S::EntropyFailed, p.tx.start(out));
    checkKeys(p.tx, p.rx);
    p.tr.fail = false;
    TEST_ASSERT_EQUAL(S::Busy, p.tx.start(out));
    drain(p.tx);
    TEST_ASSERT_EQUAL(S::Send, p.tx.start(p.hello));
    p.rr.fail = true;
    p.rx.receive(p.hello, N, out); // answered with the RX pair computed ahead
    answer(p.tx, out, p.confirm);
    p.settle();
    TEST_ASSERT_EQUAL(kInstalls, p.rx.receive(p.confirm, N, p.ready));
    TEST_ASSERT_EQUAL(S::Activated, p.tx.receive(p.ready, N, out));
    // The next RX key pair cannot be drawn: HELLOs stay unanswered, keys stay.
    drain(p.rx);
    drain(p.tx);
    p.tx.start(p.hello);
    TEST_ASSERT_EQUAL(S::EntropyFailed, p.rx.receive(p.hello, N, out));
    checkKeys(p.tx, p.rx);
    p.rr.fail = false; p.rr.zeros = true;
    TEST_ASSERT_EQUAL(S::EntropyFailed, p.rx.receive(p.hello, N, out));
}
// Forward secrecy needs the ephemeral secrets gone once the exchange completes. A
// recording RNG with unstructured output gives the secrets, the test computes the
// shared secret from them, and neither session may still hold eight bytes in a row
// of either: right after activation, or after computing its next key pair.
struct Recorder {
    uint8_t outputs[8][16];
    unsigned count = 0;
    uint8_t tag;
    explicit Recorder(uint8_t t) : tag(t) {}
    static bool fill(void *context, uint8_t out[16]) {
        Recorder &r = *static_cast<Recorder *>(context);
        TEST_ASSERT_LESS_THAN(8, r.count);
        uint8_t digest[32], input[2] = {r.tag, static_cast<uint8_t>(r.count)};
        SHA256 hash;
        hash.update(input, 2);
        hash.finalize(digest, 32);
        memcpy(out, digest, 16);
        memcpy(r.outputs[r.count++], digest, 16);
        return true;
    }
};
static bool holds(const void *object, size_t size, const uint8_t *secret, size_t length) {
    const uint8_t *bytes = static_cast<const uint8_t *>(object);
    for (size_t at = 0; at + 8 <= length; ++at)
        for (size_t i = 0; i + 8 <= size; ++i)
            if (!memcmp(bytes + i, secret + at, 8)) return true;
    return false;
}
void test_cancel_erases_pending_values_and_allows_new_pair() {
    Recorder tr{1}, rr{2};
    S tx{true, master, Recorder::fill, &tr}, rx{false, master, Recorder::fill, &rr};
    uint8_t hello[N], reply[N], confirm[N], secret[32], shared[32];
    startTx(tx, hello);
    drain(rx);
    TEST_ASSERT_EQUAL(S::Send, rx.receive(hello, N, reply));
    TEST_ASSERT_EQUAL(kConfirms, answer(tx, reply, confirm));
    memcpy(secret, tr.outputs[0], 16);
    memcpy(secret + 16, tr.outputs[1], 16);
    MurmurX25519 job;
    job.begin(secret, reply + 34);
    while (!job.done()) job.step();
    TEST_ASSERT_TRUE(job.result(shared));
    TEST_ASSERT_TRUE(holds(&tx, sizeof(tx), shared, 32));
    tx.cancel();
    TEST_ASSERT_FALSE(holds(&tx, sizeof(tx), secret, 32));
    TEST_ASSERT_FALSE(holds(&tx, sizeof(tx), shared, 32));
    TEST_ASSERT_FALSE(tx.retry(confirm));
    drain(tx);
    TEST_ASSERT_EQUAL(4, tr.count);
    TEST_ASSERT_EQUAL(S::Send, tx.start(hello));
}
void test_expired_spare_stays_expired_across_wrap() {
    Rng tr(10), rr(60);
    S tx(true, master, Rng::fill, &tr), rx(false, master, Rng::fill, &rr);
    uint8_t ha[N], hb[N], reply[N], confirm[N], out[N];
    drain(rx);
    rx.tick(1000);
    startTx(tx, ha);
    TEST_ASSERT_EQUAL(S::Send, rx.receive(ha, N, reply));
    TEST_ASSERT_EQUAL(kConfirms, answer(tx, reply, confirm));
    startTx(tx, hb);
    TEST_ASSERT_EQUAL(S::Send, rx.receive(hb, N, reply));
    rx.tick(6000);
    rx.tick(UINT32_MAX);
    rx.tick(1001);
    TEST_ASSERT_EQUAL(S::Ignored, rx.receive(confirm, N, out));
    TEST_ASSERT_FALSE(rx.active());
}
void test_ephemeral_secrets_erased() {
    Recorder tr{1}, rr{2};
    S tx{true, master, Recorder::fill, &tr}, rx{false, master, Recorder::fill, &rr};
    uint8_t hello[N], reply[N], confirm[N], ready[N], out[N];
    startTx(tx, hello);
    drain(rx);
    TEST_ASSERT_EQUAL(S::Send, rx.receive(hello, N, reply));
    TEST_ASSERT_EQUAL(kConfirms, answer(tx, reply, confirm));
    drain(tx); drain(rx);
    TEST_ASSERT_EQUAL(kInstalls, rx.receive(confirm, N, ready));
    TEST_ASSERT_EQUAL(S::Activated, tx.receive(ready, N, out));
    TEST_ASSERT_EQUAL(2, tr.count);
    TEST_ASSERT_EQUAL(2, rr.count);
    uint8_t txSecret[32], rxSecret[32], shared[32], check[32];
    memcpy(txSecret, tr.outputs[0], 16); memcpy(txSecret + 16, tr.outputs[1], 16);
    memcpy(rxSecret, rr.outputs[0], 16); memcpy(rxSecret + 16, rr.outputs[1], 16);
    MurmurX25519 e;
    e.begin(txSecret, reply + 34); // the RX public key
    while (!e.done()) e.step();
    TEST_ASSERT_TRUE(e.result(shared));
    e.begin(rxSecret, hello + 2); // the TX public key
    while (!e.done()) e.step();
    TEST_ASSERT_TRUE(e.result(check));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(shared, check, 32);
    for (unsigned round = 0; round < 2; ++round) {
        for (const S *s : {&tx, &rx}) {
            TEST_ASSERT_FALSE(holds(s, sizeof(S), txSecret, 32));
            TEST_ASSERT_FALSE(holds(s, sizeof(S), rxSecret, 32));
            TEST_ASSERT_FALSE(holds(s, sizeof(S), shared, 32));
        }
        drain(tx); drain(rx); // the next key pairs, from new random output
    }
    TEST_ASSERT_EQUAL(4, tr.count);
    TEST_ASSERT_EQUAL(4, rr.count);
}
void test_stuck_rng_rejected() {
    Pair p; uint8_t out[N];
    p.tr.stuck = true; // the second half of a secret repeats the first
    TEST_ASSERT_EQUAL(S::EntropyFailed, p.tx.start(out));
    p.rr.stuck = true;
    drain(p.rx);
    p.tr.stuck = false;
    startTx(p.tx, p.hello);
    TEST_ASSERT_EQUAL(S::EntropyFailed, p.rx.receive(p.hello, N, out));
}
// Two different halves, but the same ones for every key pair: the key pair of a
// finished session must not serve the next one. The keys in use stay.
void test_rng_repeating_a_key_pair_rejected() {
    for (bool txSide : {true, false}) {
        Pair p; uint8_t out[N];
        Rng &rng = txSide ? p.tr : p.rr;
        rng.repeat = true;
        p.establish();
        for (unsigned i = 0; i < 3; ++i) {
            if (txSide) {
                TEST_ASSERT_EQUAL(S::Busy, p.tx.start(out));
                TEST_ASSERT_EQUAL(S::EntropyFailed, drain(p.tx));
            } else {
                startTx(p.tx, p.hello);
                TEST_ASSERT_EQUAL(S::Busy, p.rx.receive(p.hello, N, out));
                TEST_ASSERT_EQUAL(S::EntropyFailed, drain(p.rx));
            }
        }
        checkKeys(p.tx, p.rx);
        rng.repeat = false;
        TEST_ASSERT_EQUAL(S::Busy, p.tx.start(out)); // both sides draw a new pair
        if (!txSide) TEST_ASSERT_EQUAL(S::Busy, p.rx.receive(p.hello, N, out));
        p.establish();
        checkKeys(p.tx, p.rx);
    }
}
// The RX cannot answer before its key pair exists; the TX's repeats get the answer.
void test_hello_waits_for_the_rx_key_pair() {
    Pair p; uint8_t out[N];
    drain(p.tx);
    p.tx.start(p.hello);
    TEST_ASSERT_EQUAL(S::Busy, p.rx.receive(p.hello, N, out));
    TEST_ASSERT_EQUAL(S::Busy, p.rx.receive(p.hello, N, out));
    TEST_ASSERT_EQUAL_UINT(2, p.rr.calls); // one key pair, drawn once
    drain(p.rx);
    TEST_ASSERT_EQUAL(S::Send, p.rx.receive(p.hello, N, p.reply));
}
// The TX's answer to a REPLY waits for the shared secret. So does the RX, if a CONFIRM comes in earlier: finishing the
// computation activates the exchange.
void test_confirmation_waits_for_the_shared_secret() {
    Pair p; uint8_t out[N];
    p.settle();
    p.tx.start(p.hello);
    p.rx.receive(p.hello, N, p.reply);
    TEST_ASSERT_FALSE(p.tx.answers());
    TEST_ASSERT_EQUAL(S::Busy, p.tx.receive(p.reply, N, out));
    TEST_ASSERT_EQUAL(S::Busy, p.tx.receive(p.reply, N, out));
    TEST_ASSERT_TRUE(p.tx.answers());
    TEST_ASSERT_EQUAL(S::Ignored, p.tx.work(1000, out));
    TEST_ASSERT_EQUAL(kConfirms, drain(p.tx, p.confirm));
    TEST_ASSERT_FALSE(p.tx.answers());
    TEST_ASSERT_EQUAL(S::Send, p.tx.receive(p.reply, N, out)); // repeats re-send CONFIRM
    TEST_ASSERT_EQUAL_UINT8_ARRAY(p.confirm, out, N);
    TEST_ASSERT_EQUAL(S::Busy, p.rx.receive(p.confirm, N, out));
    TEST_ASSERT_EQUAL(S::Busy, p.rx.receive(p.confirm, N, out));
    TEST_ASSERT_FALSE(p.rx.active());
    TEST_ASSERT_EQUAL(kInstalls, drain(p.rx, p.ready));
    TEST_ASSERT_FALSE(p.tx.active());
    TEST_ASSERT_EQUAL(S::Activated, p.tx.receive(p.ready, N, out));
    checkKeys(p.tx, p.rx);
    TEST_ASSERT_EQUAL(S::Send, p.rx.receive(p.confirm, N, out)); // repeats re-send READY
    TEST_ASSERT_EQUAL_UINT8_ARRAY(p.ready, out, N);
}
// Each exchange uses new key pairs, and none survives its exchange.
void test_every_exchange_uses_new_key_pairs() {
    Pair p; p.establish();
    uint8_t firstReply[N], out[N];
    memcpy(firstReply, p.reply, N);
    for (unsigned round = 0; round < 3; ++round) {
        p.tx.start(p.hello);
        TEST_ASSERT_NOT_EQUAL(0, memcmp(p.hello + 2, firstReply + 2, 32));
        p.rx.receive(p.hello, N, p.reply);
        TEST_ASSERT_NOT_EQUAL(0, memcmp(p.reply + 34, firstReply + 34, 32));
        memcpy(firstReply, p.reply, N);
        answer(p.tx, p.reply, p.confirm);
        p.settle();
        TEST_ASSERT_EQUAL(kInstalls, p.rx.receive(p.confirm, N, p.ready));
        TEST_ASSERT_EQUAL(S::Activated, p.tx.receive(p.ready, N, out));
        checkKeys(p.tx, p.rx);
        p.settle();
    }
}
// Without new exchanges, the RX answers every HELLO with the same public key, so
// replayed HELLOs cannot make it compute key pairs (one takes 50-80 ms on ESP8285).
void test_rx_answers_hellos_with_one_key_pair_until_an_exchange_completes() {
    Rng tr(10), rr(60);
    S tx(true, master, Rng::fill, &tr), rx(false, master, Rng::fill, &rr);
    uint8_t hellos[4][N], replies[4][N], confirm[N], ready[N], out[N];
    drain(rx);
    for (auto &hello : hellos) startTx(tx, hello);
    for (unsigned i = 0; i < 4; ++i) {
        TEST_ASSERT_EQUAL(S::Send, rx.receive(hellos[i], N, replies[i]));
        TEST_ASSERT_EQUAL_UINT8_ARRAY(replies[0] + 34, replies[i] + 34, 32);
    }
    TEST_ASSERT_EQUAL_UINT(2, rr.calls);
    TEST_ASSERT_EQUAL(kConfirms, answer(tx, replies[3], confirm));
    drain(tx); drain(rx);
    TEST_ASSERT_EQUAL(kInstalls, rx.receive(confirm, N, ready));
    TEST_ASSERT_EQUAL(S::Activated, tx.receive(ready, N, out));
    drain(rx);
    TEST_ASSERT_EQUAL_UINT(4, rr.calls); // a new pair after the exchange
}
// Replayed HELLOs between the slices of a confirmed exchange's computation cannot
// restart it: the exchange the TX is completing still activates.
void test_replayed_hellos_cannot_stall_a_confirmed_exchange() {
    Pair p; uint8_t old[N], out[N];
    startTx(p.tx, old); // an earlier HELLO, replayed below
    startTx(p.tx, p.hello);
    drain(p.rx);
    p.rx.receive(p.hello, N, p.reply);
    answer(p.tx, p.reply, p.confirm);
    drain(p.tx);
    TEST_ASSERT_EQUAL(S::Busy, p.rx.receive(p.confirm, N, out));
    unsigned slices = 0;
    uint8_t result = 0;
    while (!result) {
        TEST_ASSERT_EQUAL(S::Ignored, p.rx.receive(old, N, out));
        TEST_ASSERT_EQUAL(S::Ignored, p.rx.receive(p.hello, N, out));
        result = p.rx.work(10, p.ready);
        TEST_ASSERT_LESS_THAN(400, ++slices);
    }
    TEST_ASSERT_EQUAL(kInstalls, result);
    TEST_ASSERT_EQUAL(S::Activated, p.tx.receive(p.ready, N, out));
    checkKeys(p.tx, p.rx);
}
// work() spends at most one step past its budget; a handshake costs each side two
// scalar multiplications.
void test_work_is_sliced() {
    Pair p; uint8_t out[N];
    unsigned txOps = 0, rxOps = 0, calls = 0;
    auto run = [&](S &s, unsigned &total) {
        uint8_t result = 0;
        while (s.busy() && !result) { result = s.work(10, out); total += 10; ++calls; }
        return result;
    };
    run(p.tx, txOps); run(p.rx, rxOps);
    p.tx.start(p.hello);
    p.rx.receive(p.hello, N, p.reply);
    TEST_ASSERT_EQUAL(S::Busy, p.tx.receive(p.reply, N, out));
    TEST_ASSERT_EQUAL(kConfirms, run(p.tx, txOps));
    memcpy(p.confirm, out, N);
    TEST_ASSERT_EQUAL(S::Busy, p.rx.receive(p.confirm, N, out));
    TEST_ASSERT_EQUAL(kInstalls, run(p.rx, rxOps));
    memcpy(p.ready, out, N);
    TEST_ASSERT_EQUAL(S::Activated, p.tx.receive(p.ready, N, out));
    checkKeys(p.tx, p.rx);
    // 3057 field multiplications per scalar multiplication, in steps of at most 10.
    TEST_ASSERT_UINT_WITHIN(20, 2 * 3057, txOps);
    TEST_ASSERT_UINT_WITHIN(20, 2 * 3057, rxOps);
    TEST_ASSERT_GREATER_THAN(2 * 2 * 300, calls);
}
static void tagMessage(uint8_t message[N]) {
    static const char domain[] = "MurmurLRS/session-auth/v2";
    SHA256 hash;
    hash.resetHMAC(master, 16);
    hash.update(domain, sizeof(domain) - 1);
    hash.update(message, 71);
    if (message[1] == 3 || message[1] == 5) hash.update(message + 87, 21); // CONFIRM, GRANT
    hash.finalizeHMAC(master, 16, message + 71, 16);
}
// A PSK holder could send a low-order public key, which gives every scalar the same
// shared secret. The exchange then never activates.
void test_low_order_public_key_never_activates() {
    Pair p; uint8_t reply[N], confirm[N], ready[N], out[N];
    p.settle();
    p.tx.start(p.hello);
    memcpy(reply, p.hello, N);
    reply[1] = 2;
    memset(reply + 34, 0, 32);
    reply[34] = 1; // u = 1
    reply[66] = 1 << 2; // reply number 1
    tagMessage(reply);
    TEST_ASSERT_EQUAL(0, answer(p.tx, reply, confirm));
    memcpy(ready, reply, N);
    ready[1] = 4;
    tagMessage(ready);
    TEST_ASSERT_EQUAL(S::Ignored, p.tx.receive(ready, N, out));
    drain(p.tx);
    TEST_ASSERT_FALSE(p.tx.active());
    // Same on the RX, for a HELLO with a low-order key.
    uint8_t hello[N];
    memset(hello, 0, N);
    hello[0] = 2; hello[1] = 1;
    hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", hello + 2, 32);
    tagMessage(hello);
    TEST_ASSERT_EQUAL(S::Send, p.rx.receive(hello, N, reply));
    memcpy(confirm, reply, N);
    confirm[1] = 3;
    tagMessage(confirm);
    drain(p.rx);
    TEST_ASSERT_EQUAL(S::Ignored, p.rx.receive(confirm, N, out));
    TEST_ASSERT_EQUAL(0, drain(p.rx));
    TEST_ASSERT_FALSE(p.rx.active());
}
void test_frame_reordering_duplicates_and_missing_chunk() {
    MurmurSessionFrames sender, receiver;
    uint8_t message[N] = {}, out[N], frames[10][6];
    for (unsigned i=0; i<50; ++i) message[i]=i;
    message[1]=0xEE; // not a handshake type: its first 50 bytes in 10 fragments
    sender.queue(message);
    for (auto &frame : frames) TEST_ASSERT_TRUE(sender.next(frame));
    TEST_ASSERT_FALSE(sender.next(frames[0]));
    for (int i=9; i>0; --i) {
        TEST_ASSERT_FALSE(receiver.receive(frames[i], 6, out));
        TEST_ASSERT_FALSE(receiver.receive(frames[i], 6, out));
    }
    sender.queue(message); // same ID; the missing fragment arrives on a retry
    uint8_t frame[6];
    unsigned sent = 0;
    bool complete = false;
    while (!complete && sender.next(frame)) { ++sent; complete = receiver.receive(frame, 6, out); }
    TEST_ASSERT_TRUE(complete);
    TEST_ASSERT_EQUAL_UINT(10, sent); // the retry pass starts one fragment later
    TEST_ASSERT_EQUAL_UINT8_ARRAY(frames[0], frame, 6);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(message, out, N);
}
void test_malformed_and_conflicting_frames() {
    MurmurSessionFrames sender, receiver;
    uint8_t message[N] = {}, first[6], frame[6], other[6], out[N];
    sender.queue(message); sender.next(first);
    TEST_ASSERT_FALSE(receiver.receive(first, 5, out));
    TEST_ASSERT_FALSE(receiver.receive(first, 7, out));
    memcpy(other, first, 6); other[0] |= 15;
    TEST_ASSERT_FALSE(receiver.receive(other, 6, out));
    TEST_ASSERT_FALSE(receiver.receive(first, 6, out));
    // A conflicting copy does not wipe the other fragments. It is used until the
    // original is heard again (the session's tag check rejects the mixed message).
    memcpy(other, first, 6); other[1] ^= 1;
    TEST_ASSERT_FALSE(receiver.receive(other, 6, out));
    for (unsigned i=1; i<10; ++i) {
        sender.next(frame);
        TEST_ASSERT_EQUAL(i == 9, receiver.receive(frame, 6, out));
    }
    TEST_ASSERT_EQUAL_UINT8(1, out[0]);
    sender.queue(message); // the retry pass ends with the original fragment 0
    bool complete = false;
    while (!complete && sender.next(frame)) complete = receiver.receive(frame, 6, out);
    TEST_ASSERT_TRUE(complete);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(message, out, N);
}
// Frames of one message, as MurmurLink sends them: id in the top nibble.
static unsigned framesOf(const uint8_t message[N], uint8_t id, uint8_t frames[11][6]) {
    uint8_t wire[MurmurSessionFrames::WireSize];
    const unsigned count = MurmurSessionFrames::pack(message, wire);
    for (unsigned i=0; i<count; ++i) {
        frames[i][0] = (id << 4) | i;
        memcpy(frames[i] + 1, wire + i * 5, 5);
    }
    return count;
}
// Two HELLOs from one TX, each with its own key pair.
static void twoHellos(S &tx, uint8_t older[N], uint8_t newer[N]) {
    startTx(tx, older);
    startTx(tx, newer);
}
void test_foreign_frames_do_not_reset_assembly() {
    Pair p;
    uint8_t hello[N], oldHello[N], out[N], frames[11][6], old[11][6], junk[6];
    twoHellos(p.tx, oldHello, hello);
    TEST_ASSERT_EQUAL_UINT(10, framesOf(hello, 3, frames));
    framesOf(oldHello, 9, old);
    MurmurSessionFrames receiver;
    // Every other frame is foreign: an older message, or noise frames with
    // changing IDs. The current message still completes on its 10 fragments.
    for (unsigned i=0; i<10; ++i) {
        for (unsigned j=0; j<6; ++j) junk[j] = 37 * i + 11 * j + 5;
        junk[0] = (junk[0] & 0xF0) == 0x30 ? 0x50 | (i % 10) : (junk[0] & 0xF0) | (i % 10);
        TEST_ASSERT_FALSE(receiver.receive(i & 1 ? junk : old[i], 6, out));
        TEST_ASSERT_EQUAL(i == 9, receiver.receive(frames[i], 6, out));
    }
    TEST_ASSERT_EQUAL_UINT8_ARRAY(hello, out, N);
}
void test_two_messages_under_one_id_use_the_majority() {
    Pair p;
    uint8_t hello[N], oldHello[N], out[N], frames[11][6], old[11][6];
    twoHellos(p.tx, oldHello, hello);
    framesOf(hello, 6, frames);
    framesOf(oldHello, 6, old); // an older message that drew the same ID
    MurmurSessionFrames receiver;
    bool good = false;
    unsigned deliveries = 0;
    // Two copies of the current message for every older one.
    for (unsigned n=0; n<90 && !good; ++n) {
        const unsigned i = n % 10;
        const uint8_t *frame = n % 3 == 2 ? old[(i + 3) % 10] : frames[i];
        if (receiver.receive(frame, 6, out)) {
            ++deliveries;
            good = !memcmp(hello, out, N);
        }
    }
    TEST_ASSERT_TRUE(good);
    TEST_ASSERT_LESS_OR_EQUAL_UINT(3, deliveries);
}
void test_used_slot_is_reused_and_stale_one_expires() {
    Pair p;
    uint8_t a[N], b[N], c[N], out[N], fa[11][6], fb[11][6], fc[11][6];
    twoHellos(p.tx, a, b);
    startTx(p.tx, c);
    framesOf(a, 1, fa); framesOf(b, 2, fb); framesOf(c, 4, fc);
    // Both slots hold messages the session has not used. While both still come in, a third
    // waits for one to run out of votes, at most four frames. If one has stopped, its slot is
    // free after more than a whole pass of the other one.
    for (bool stopped : {false, true}) {
        MurmurSessionFrames receiver;
        for (unsigned i=0; i<10; ++i) {
            receiver.receive(fa[i], 6, out);
            receiver.receive(fb[i], 6, out);
        }
        for (unsigned i=0; stopped && i<11; ++i) receiver.receive(fb[i % 10], 6, out);
        unsigned sent = 0;
        bool complete = false;
        while (!complete) complete = receiver.receive(fc[sent++ % 10], 6, out);
        TEST_ASSERT_EQUAL_UINT(stopped ? 10 : 10 + 4, sent);
        TEST_ASSERT_EQUAL_UINT8_ARRAY(c, out, N);
    }
    // A slot whose message the session used is taken at once.
    MurmurSessionFrames used;
    for (unsigned i=0; i<10; ++i) used.receive(fa[i], 6, out);
    used.used();
    for (unsigned i=0; i<10; ++i) used.receive(fb[i], 6, out);
    used.used();
    for (unsigned i=0; i<10; ++i) TEST_ASSERT_EQUAL(i == 9, used.receive(fc[i], 6, out));
}
void test_fragmented_handshake_under_loss_and_duplicates() {
    Pair p;
    MurmurSessionFrames tf, rf;
    uint8_t out[N], assembled[N], frame[6];
    unsigned txActivations=0, rxActivations=0;
    // Each side works a slice per slot, as its loop would.
    auto slice=[&](S &s, MurmurSessionFrames &f, unsigned &activations) {
        const uint8_t result = s.work(40, out);
        activations += !!(result&S::Activated);
        if (result&S::Send) f.queue(out);
    };
    while (p.tx.start(out) == S::Busy) slice(p.tx, tf, txActivations);
    tf.queue(out);
    // A retry goes out in the same slot, as MurmurLink sends without gaps.
    auto take=[&](MurmurSessionFrames &f, S &s) {
        if (f.next(frame)) return true;
        if (!s.retry(out)) return false;
        f.queue(out);
        return f.next(frame);
    };
    for (unsigned slot=0; slot<4000 && !p.tx.active(); ++slot) {
        slice(p.tx, tf, txActivations);
        slice(p.rx, rf, rxActivations);
        if (take(tf, p.tx) && slot%4 != 0 && rf.receive(frame, 6, assembled)) {
            auto result=p.rx.receiveFramed(assembled, out);
            rxActivations += !!(result&S::Activated);
            if (result&S::Send) rf.queue(out);
        }
        if (take(rf, p.rx) && slot%5 != 0) {
            bool complete=tf.receive(frame, 6, assembled);
            tf.receive(frame, 6, out); // duplicate fragment
            if (complete) {
                auto result=p.tx.receiveFramed(assembled, out);
                txActivations += !!(result&S::Activated);
                if (result&S::Send) tf.queue(out);
            }
        }
    }
    TEST_ASSERT_EQUAL_UINT(1, txActivations);
    TEST_ASSERT_EQUAL_UINT(1, rxActivations);
    checkKeys(p.tx, p.rx);
}
// Pass a message through a sender and receiver, return its fragment count.
static unsigned carry(const uint8_t message[N], uint8_t out[N], unsigned drop = 99) {
    MurmurSessionFrames sender, receiver;
    uint8_t frame[6];
    unsigned count = 0;
    bool complete = false;
    sender.queue(message);
    while (sender.next(frame)) {
        if (count++ != drop) complete = receiver.receive(frame, 6, out) || complete;
    }
    TEST_ASSERT_EQUAL(drop >= count, complete);
    return count;
}
void test_packed_handshake_uses_29_fragments() {
    Pair p;
    uint8_t wire[N], hello[N], reply[N], confirm[N], ready[N], out[N];
    p.settle();
    TEST_ASSERT_EQUAL(S::Send, p.tx.start(hello));
    TEST_ASSERT_EQUAL_UINT(10, carry(hello, wire));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(hello, wire, N); // the omitted RX public key is zero
    TEST_ASSERT_EQUAL(S::Send, p.rx.receiveFramed(wire, reply));
    TEST_ASSERT_EQUAL_UINT(11, carry(reply, wire));
    TEST_ASSERT_EQUAL(S::Busy, p.tx.receiveFramed(wire, confirm));
    TEST_ASSERT_EQUAL(kConfirms, drain(p.tx, confirm));
    TEST_ASSERT_EQUAL_UINT(4, carry(confirm, wire));
    p.settle();
    TEST_ASSERT_EQUAL(kInstalls, p.rx.receiveFramed(wire, ready));
    // A repeated CONFIRM re-sends READY without a second activation.
    TEST_ASSERT_EQUAL(S::Send, p.rx.receiveFramed(wire, out));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(ready, out, N);
    TEST_ASSERT_EQUAL_UINT(4, carry(ready, wire));
    TEST_ASSERT_EQUAL(S::Activated, p.tx.receiveFramed(wire, out));
    checkKeys(p.tx, p.rx);
    // A message missing one fragment never completes.
    TEST_ASSERT_EQUAL_UINT(4, carry(ready, wire, 2));
}
void test_packed_messages_stay_authenticated() {
    Pair p, q; // q's TX answers with a GRANT
    uint8_t grant[N];
    q.establish();
    q.tx.start(q.hello);
    q.rx.receive(q.hello, N, q.reply);
    q.tx.offer(0x1234567, S::Mute | S::Several, false);
    answer(q.tx, q.reply, grant);
    q.settle();
    uint8_t hello[N], reply[N], confirm[N], wire[N], packed[MurmurSessionFrames::WireSize], out[N];
    p.settle();
    p.tx.start(hello);
    carry(hello, wire);
    p.rx.receiveFramed(wire, reply);
    carry(reply, wire);
    p.tx.receiveFramed(wire, confirm);
    drain(p.tx, confirm);
    p.settle();
    // p.rx now waits for CONFIRM and p.tx for READY; both would answer an
    // intact HELLO or REPLY repeat. Flip every bit the wire carries.
    const struct { const uint8_t *message; S &to; unsigned bytes; } cases[] = {
        {hello, p.rx, 50}, {reply, p.tx, 55}, {confirm, p.rx, 20}, {grant, q.rx, 39}};
    for (const auto &c : cases) {
        MurmurSessionFrames::pack(c.message, packed);
        MurmurSessionFrames::unpack(packed, wire);
        TEST_ASSERT_NOT_EQUAL(S::Ignored, c.message == confirm || c.message == grant ? S::Send : c.to.receiveFramed(wire, out));
        for (unsigned bit = 0; bit < c.bytes * 8; ++bit) {
            uint8_t bad[sizeof(packed)];
            memcpy(bad, packed, sizeof(packed));
            bad[bit / 8] ^= 1 << (bit % 8);
            MurmurSessionFrames::unpack(bad, wire);
            TEST_ASSERT_EQUAL(S::Ignored, c.to.receiveFramed(wire, out));
        }
    }
    MurmurSessionFrames::pack(confirm, packed);
    MurmurSessionFrames::unpack(packed, wire);
    TEST_ASSERT_EQUAL(kInstalls, p.rx.receiveFramed(wire, out));
    MurmurSessionFrames::pack(grant, packed);
    MurmurSessionFrames::unpack(packed, wire);
    TEST_ASSERT_EQUAL(S::Send | S::Activated, q.rx.receiveFramed(wire, out));
}
// MurmurLink takes the transfer ID from the tag. The RX's REPLYs to different
// HELLOs share its public key but not their IDs (most of the time).
void test_transfer_id_comes_from_the_tag() {
    Pair p;
    uint8_t hello[N], wire[MurmurSessionFrames::WireSize];
    p.settle();
    unsigned same = 0, first = 16;
    for (unsigned i = 0; i < 64; ++i) {
        startTx(p.tx, hello);
        uint8_t reply[N];
        p.rx.receive(hello, N, reply);
        TEST_ASSERT_EQUAL_UINT(11, MurmurSessionFrames::pack(reply, wire));
        const uint8_t id = MurmurSessionFrames::transferId(wire);
        TEST_ASSERT_EQUAL_UINT8(reply[71] & 15, id); // the first tag byte
        TEST_ASSERT_EQUAL_UINT8(wire[39] & 15, id);
        if (first == 16) first = id; else same += id == first;
    }
    TEST_ASSERT_LESS_THAN_UINT(16, same); // about 4 of 63 by chance
    MurmurSessionFrames::pack(hello, wire);
    TEST_ASSERT_EQUAL_UINT8(hello[71] & 15, MurmurSessionFrames::transferId(wire));
    uint8_t confirm[N] = {2, 3};
    memset(confirm + 71, 0xA7, 16);
    TEST_ASSERT_EQUAL_UINT(4, MurmurSessionFrames::pack(confirm, wire));
    TEST_ASSERT_EQUAL_UINT8(7, MurmurSessionFrames::transferId(wire));
    confirm[1] = 5; // GRANT
    TEST_ASSERT_EQUAL_UINT(8, MurmurSessionFrames::pack(confirm, wire));
    TEST_ASSERT_EQUAL_UINT8(7, MurmurSessionFrames::transferId(wire));
}
void test_frame_id_wrap_and_bounded_memory() {
    MurmurSessionFrames sender, receiver;
    uint8_t message[N] = {}, out[N], frame[6];
    for (unsigned generation=0; generation<40; ++generation) {
        message[0]=generation; sender.queue(message);
        for (unsigned index=0; index<10; ++index) {
            TEST_ASSERT_TRUE(sender.next(frame));
            TEST_ASSERT_EQUAL(index==9, receiver.receive(frame, 6, out));
        }
        TEST_ASSERT_EQUAL_UINT8_ARRAY(message, out, N);
        receiver.used();
    }
    TEST_ASSERT_LESS_THAN_UINT(768, sizeof(MurmurSession));
    TEST_ASSERT_LESS_THAN_UINT(352, sizeof(MurmurSessionFrames));
}
// Several RXs may have the same key. A HELLO can be for one of them.
void test_hello_for_one_receiver() {
    Rng tr{10}, ar{60}, br{90}, cr{120};
    S tx{true, master, Rng::fill, &tr}, a{false, master, Rng::fill, &ar, 0xabc1234},
        b{false, master, Rng::fill, &br, 0x8765678}, noId{false, master, Rng::fill, &cr};
    uint8_t hello[N], wire[N], reply[N], confirm[N], ready[N], out[N];
    drain(a); drain(b); drain(noId);
    startTx(tx, hello);
    carry(hello, wire);
    TEST_ASSERT_EQUAL(S::Send, noId.receiveFramed(wire, out));
    TEST_ASSERT_EQUAL(S::Send, a.receiveFramed(wire, out));
    TEST_ASSERT_EQUAL(S::Send, b.receiveFramed(wire, reply));
    TEST_ASSERT_EQUAL_HEX32(0, tx.peer());
    carry(reply, wire);
    TEST_ASSERT_EQUAL_HEX32(0x8765678, S::sender(wire));
    TEST_ASSERT_EQUAL(S::Busy, tx.receiveFramed(wire, confirm));
    TEST_ASSERT_EQUAL_HEX32(0x8765678, tx.peer()); // who answers
    TEST_ASSERT_TRUE(tx.keyless());
    TEST_ASSERT_EQUAL(kConfirms, drain(tx, confirm));

    startTx(tx, hello, 0x1234); // the lower half of the ID is enough
    TEST_ASSERT_EQUAL_HEX32(0x1234, tx.peer());
    TEST_ASSERT_EQUAL_UINT(10, carry(hello, wire));
    TEST_ASSERT_EACH_EQUAL_UINT8(0, wire + 34, 37); // only the tag says who it is for
    TEST_ASSERT_EQUAL(S::Ignored, noId.receiveFramed(wire, out));
    TEST_ASSERT_EQUAL(S::Ignored, b.receiveFramed(wire, out));
    TEST_ASSERT_EQUAL(S::Ignored, b.receive(hello, N, out));
    TEST_ASSERT_EQUAL(S::Send, a.receiveFramed(wire, reply));
    TEST_ASSERT_EQUAL(S::Send, a.receiveFramed(wire, out)); // a repeat gets the same REPLY
    TEST_ASSERT_EQUAL_UINT8_ARRAY(reply, out, N);
    carry(reply, wire);
    TEST_ASSERT_EQUAL(S::Busy, tx.receiveFramed(wire, confirm));
    TEST_ASSERT_EQUAL(kConfirms, drain(tx, confirm));
    drain(a);
    carry(confirm, wire);
    TEST_ASSERT_EQUAL(S::Ignored, b.receiveFramed(wire, out));
    TEST_ASSERT_EQUAL(kInstalls, a.receiveFramed(wire, ready));
    carry(ready, wire);
    TEST_ASSERT_EQUAL(S::Activated, tx.receiveFramed(wire, out));
    TEST_ASSERT_EQUAL_HEX32(0xabc1234, tx.peer());
    checkKeys(tx, a);

    drain(a);
    startTx(tx, hello);
    carry(hello, wire);
    TEST_ASSERT_EQUAL(S::Send, a.receiveFramed(wire, reply));
    TEST_ASSERT_EQUAL(S::Busy, tx.receive(reply, N, out));
    TEST_ASSERT_FALSE(tx.keyless()); // it still has the keys of the exchange before
    // Nothing else may be in the place of the RX public key and the reply number.
    startTx(tx, hello, 0x1234);
    for (unsigned i = 34; i < 71; ++i) {
        if (i == 67 || i == 68) continue; // the ID
        uint8_t bad[N];
        memcpy(bad, hello, N); bad[i] = 1;
        tagMessage(bad);
        TEST_ASSERT_EQUAL(S::Ignored, a.receive(bad, N, out));
    }
    TEST_ASSERT_EQUAL(S::Send, a.receive(hello, N, out));
}
void test_receiver_id_depends_on_chip_and_key() {
    // Expected values from Python's hmac, as above
    const uint8_t chip[6] = {0x24,0x6f,0x28,1,2,3}, other[6] = {0x24,0x6f,0x28,1,2,4};
    TEST_ASSERT_EQUAL_HEX32(0x89405fa9, S::receiverId(master, chip, 6));
    TEST_ASSERT_EQUAL_HEX32(0x9108d581, S::receiverId(master, other, 6));
    uint8_t key[16];
    memcpy(key, master, 16); key[0] ^= 1;
    TEST_ASSERT_TRUE(S::receiverId(key, chip, 6) != 0x89405fa9);
    const uint8_t zero[4] = {0x86,0x73,0x04,0x00}; // the lower half would be 0
    TEST_ASSERT_EQUAL_HEX32(0x88750001, S::receiverId(master, zero, 4));
}
static bool contains(const uint8_t *message, size_t length, const uint8_t key[16]) {
    for (size_t i = 0; i + 16 <= length; ++i) if (!memcmp(message + i, key, 16)) return true;
    return false;
}
// The first RX makes the key of the TX's packets together with the TX. Any other one gets the same key.
void test_another_receiver_gets_the_same_key() {
    Rng tr{10}, ar{60}, br{90};
    S tx{true, master, Rng::fill, &tr}, a{false, master, Rng::fill, &ar, 0x1a2b1234}, b{false, master, Rng::fill, &br, 0x3c4d5678};
    uint8_t hello[N], reply[N], confirm[N], ready[N], wire[N], out[N], up[16], down[16], bUp[16], bDown[16];
    drain(a); drain(b);
    startTx(tx, hello);
    carry(hello, wire);
    a.receiveFramed(wire, reply);
    tx.offer(0xabcd37, S::Mute | S::Share | S::Several, true); // the one that gets a new key has the telemetry
    TEST_ASSERT_EQUAL(kConfirms, answer(tx, reply, confirm));
    // Reference messages and keys from Python, as above
    checkHex("02032eba966e388740676ed10c1eb84bdfea0d3e67578fd2ef31d0757d98af8e6f32"
             "90ad5230460619cdfe01fd4280ee94dd876b6ab88f54e68d41d893d431e8ab740534"
             "122b1a472c19d0f81a5f88f5d535b2f01e279a000000000000000000000000000000"
             "003700000006", confirm, N);
    TEST_ASSERT_EQUAL_UINT(4, carry(confirm, wire));
    drain(a);
    TEST_ASSERT_EQUAL(kInstalls, a.receiveFramed(wire, ready));
    TEST_ASSERT_EQUAL_HEX32(0x37, a.uplinkCount()); // a new key: the epoch starts at 0
    TEST_ASSERT_FALSE(a.says(S::Mute));
    TEST_ASSERT_TRUE(a.says(S::Share));
    TEST_ASSERT_TRUE(a.says(S::Several));
    TEST_ASSERT_EQUAL(S::Activated, tx.receive(ready, N, out));
    checkKeys(tx, a);
    a.getKeys(up, down);
    checkHex("c51a8251f6d64b9b7ded69edd3925102", up, 16);
    checkHex("9c0a05b536966e96b1df8e4d259b88a8", down, 16);

    startTx(tx, hello);
    carry(hello, wire);
    b.receiveFramed(wire, reply);
    tx.offer(0x12345678, S::Mute | S::Several, false);
    TEST_ASSERT_EQUAL(S::Busy, tx.receive(reply, N, confirm));
    TEST_ASSERT_TRUE(tx.keyless());
    TEST_ASSERT_FALSE(tx.alone()); // it has just started, so it can't know
    TEST_ASSERT_EQUAL(S::Send, drain(tx, confirm)); // no new key
    checkHex("0205de3cddac850723c3768dae0821b84d4f1a40b411303ccda418252cf283915d75"
             "906ce40740a722d6b8c83b238e678b6d5a87ebb53f6734d7f923af7b5da43f4e0578"
             "564d3c4c6780c2c79f8d496d8341ef5a2ae6d3e324ec4f38ea03a20ac146577ad72c"
             "cf7856341205", confirm, N);
    TEST_ASSERT_FALSE(contains(confirm, N, up)); // masked
    tx.offer(0x99999999, 0, false); // the slots go on, the GRANT stays as it is
    TEST_ASSERT_EQUAL(S::Send, tx.receive(reply, N, out));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(confirm, out, N);
    TEST_ASSERT_EQUAL_UINT(8, carry(confirm, wire));
    drain(b);
    TEST_ASSERT_EQUAL(S::Ignored, a.receiveFramed(wire, out));
    TEST_ASSERT_EQUAL(kInstalls, b.receiveFramed(wire, ready));
    TEST_ASSERT_EQUAL_HEX32(0x12345678, b.uplinkCount());
    TEST_ASSERT_TRUE(b.says(S::Mute));
    TEST_ASSERT_FALSE(b.says(S::Share));
    TEST_ASSERT_TRUE(b.says(S::Several));
    TEST_ASSERT_TRUE(tx.says(S::Mute));
    TEST_ASSERT_EQUAL(S::Activated, tx.receive(ready, N, out));
    checkKeys(tx, b);
    b.getKeys(bUp, bDown);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(up, bUp, 16);
    checkHex("a1ab8a367224b3bf1550cae695f5326f", bDown, 16);
    TEST_ASSERT_TRUE(a.sessionTag() != b.sessionTag());
    TEST_ASSERT_EQUAL_HEX32(tx.sessionTag(), b.sessionTag());

    // An RX that has the key already hears that it is the same one, and gets a new key for its telemetry
    drain(a);
    startTx(tx, hello);
    a.receive(hello, N, reply);
    TEST_ASSERT_EQUAL(S::Busy, tx.receive(reply, N, confirm));
    TEST_ASSERT_FALSE(tx.keyless());
    TEST_ASSERT_FALSE(tx.alone()); // the CONFIRM has told it
    drain(tx, confirm); drain(a);
    TEST_ASSERT_EQUAL(S::Send | S::Activated, a.receive(confirm, N, ready));
    a.getKeys(bUp, bDown);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(up, bUp, 16);
    TEST_ASSERT_NOT_EQUAL(0, memcmp(down, bDown, 16));

    // A key is no sign of others, unless the TX says so. meet(): or it was for another RX
    for (int told = 0; told < 2; ++told) {
        Pair p; p.establish();
        p.tx.start(hello);
        p.rx.receive(hello, N, reply);
        TEST_ASSERT_EQUAL(S::Busy, p.tx.receive(reply, N, out));
        TEST_ASSERT_FALSE(p.tx.keyless());
        TEST_ASSERT_TRUE(p.tx.alone()); // as far as it knows
        if (!told) p.rx.meet();
        p.tx.offer(0x99999999, told ? S::Several : 0, false);
        drain(p.tx, confirm); drain(p.rx);
        p.rx.receive(confirm, N, ready);
        p.settle();
        startTx(p.tx, hello);
        p.rx.receive(hello, N, reply);
        TEST_ASSERT_EQUAL(S::Busy, p.tx.receive(reply, N, out));
        TEST_ASSERT_FALSE(p.tx.keyless());
        TEST_ASSERT_FALSE(p.tx.alone());
    }
}
// A GRANT is of no use in another exchange, neither for the same RX nor for one that has restarted.
void test_old_grant_is_refused() {
    Pair p; p.establish();
    uint8_t old[N], out[N], wire[N];
    p.tx.start(p.hello);
    p.rx.receive(p.hello, N, p.reply);
    p.tx.offer(500, 0, false);
    TEST_ASSERT_EQUAL(S::Send, answer(p.tx, p.reply, old));
    p.settle();
    TEST_ASSERT_EQUAL(S::Send | S::Activated, p.rx.receive(old, N, p.ready));
    TEST_ASSERT_EQUAL(S::Activated, p.tx.receive(p.ready, N, out));
    // A repeated one only gets READY again
    TEST_ASSERT_EQUAL(S::Send, p.rx.receive(old, N, out));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(p.ready, out, N);
    p.settle();
    p.tx.start(p.hello);
    p.rx.receive(p.hello, N, p.reply);
    carry(old, wire);
    TEST_ASSERT_EQUAL(S::Send, p.rx.receiveFramed(wire, out)); // READY of the exchange before
    Rng rng(130);
    S rx(false, master, Rng::fill, &rng);
    drain(rx);
    TEST_ASSERT_EQUAL(S::Ignored, rx.receiveFramed(wire, out));
    rx.receive(p.hello, N, p.reply);
    drain(rx);
    TEST_ASSERT_EQUAL(S::Ignored, rx.receiveFramed(wire, out));
    TEST_ASSERT_EQUAL(S::Ignored, rx.receive(old, N, out));
    TEST_ASSERT_FALSE(rx.active());
}
// One key pair of the RX answers 63 different HELLOs at most, so that no reply number comes twice with the same keys.
// The next HELLO waits for a new key pair, and what the old one has answered is over.
void test_reply_numbers_are_unique_for_a_key_pair() {
    Rng tr(10), rr(60);
    S tx(true, master, Rng::fill, &tr), rx(false, master, Rng::fill, &rr);
    uint8_t hello[N], reply[N], first[N], confirm[N], ready[N], out[N];
    drain(rx);
    for (unsigned i = 1; i <= 63; ++i) {
        startTx(tx, hello);
        TEST_ASSERT_EQUAL(S::Send, rx.receive(hello, N, reply));
        if (i == 1) memcpy(first, reply, N);
        TEST_ASSERT_EQUAL_UINT8_ARRAY(first + 34, reply + 34, 32);
        TEST_ASSERT_EQUAL_UINT8(i << 2 | 1, reply[66]);
    }
    TEST_ASSERT_EQUAL_UINT(2, rr.calls);
    TEST_ASSERT_EQUAL(kConfirms, answer(tx, reply, confirm));
    startTx(tx, hello);
    TEST_ASSERT_EQUAL(S::Busy, rx.receive(hello, N, out));
    TEST_ASSERT_EQUAL_UINT(4, rr.calls);
    TEST_ASSERT_EQUAL(S::Ignored, rx.receive(confirm, N, out));
    drain(rx);
    TEST_ASSERT_EQUAL(S::Send, rx.receive(hello, N, reply));
    TEST_ASSERT_NOT_EQUAL(0, memcmp(first + 34, reply + 34, 32));
    TEST_ASSERT_EQUAL_UINT8(1 << 2 | 1, reply[66]);
    TEST_ASSERT_EQUAL(kConfirms, answer(tx, reply, confirm));
    drain(rx);
    TEST_ASSERT_EQUAL(kInstalls, rx.receive(confirm, N, ready));
    TEST_ASSERT_EQUAL(S::Activated, tx.receive(ready, N, out));
    checkKeys(tx, rx);
}
// The TX gives up on an exchange (10 s retry) and starts a new one. A copy of the
// old exchange's CONFIRM must not complete it: the new exchange must still complete.
void test_abandoned_exchange_cannot_complete_later() {
    Rng tr(10), rr(60);
    S tx(true, master, Rng::fill, &tr), rx(false, master, Rng::fill, &rr);
    uint8_t ha[N], ra[N], ca[N], hb[N], rb[N], cb[N], ready[N], out[N];
    drain(tx); drain(rx);
    rx.tick(1000);
    tx.start(ha);
    TEST_ASSERT_EQUAL(S::Send, rx.receive(ha, N, ra));
    TEST_ASSERT_EQUAL(kConfirms, answer(tx, ra, ca)); // this CONFIRM never arrives
    rx.tick(9000);
    TEST_ASSERT_EQUAL(S::Send, rx.receive(ha, N, out)); // a late copy does not refresh it
    rx.tick(11000);
    TEST_ASSERT_EQUAL(S::Busy, tx.start(hb));
    drain(tx);
    tx.start(hb);
    TEST_ASSERT_EQUAL(S::Send, rx.receive(hb, N, rb));
    TEST_ASSERT_EQUAL(kConfirms, answer(tx, rb, cb));
    drain(tx); drain(rx);
    TEST_ASSERT_EQUAL(S::Ignored, rx.receive(ca, N, out));
    TEST_ASSERT_EQUAL(kInstalls, rx.receive(cb, N, ready));
    TEST_ASSERT_EQUAL(S::Activated, tx.receive(ready, N, out));
    checkKeys(tx, rx);
}
// The RX answers every HELLO with one key pair until an exchange completes, so a
// replayed HELLO of an exchange the TX abandoned rebuilds the same public keys.
// Its new reply number keeps the recorded CONFIRM from completing it.
void test_replayed_abandoned_exchange_stays_dead() {
    Rng tr(10), rr(60);
    S tx(true, master, Rng::fill, &tr), rx(false, master, Rng::fill, &rr);
    uint8_t ha[N], ra[N], ca[N], hb[N], rb[N], cb[N], ready[N], out[N];
    drain(tx); drain(rx);
    rx.tick(1000);
    tx.start(ha);
    TEST_ASSERT_EQUAL(S::Send, rx.receive(ha, N, ra));
    TEST_ASSERT_EQUAL(kConfirms, answer(tx, ra, ca)); // recorded; never arrives
    rx.tick(11000);
    startTx(tx, hb); // the TX gives up on A
    TEST_ASSERT_EQUAL(S::Send, rx.receive(hb, N, rb));
    rx.tick(12000); // A's spare window is over
    TEST_ASSERT_EQUAL(S::Send, rx.receive(ha, N, out)); // replayed: answered again
    TEST_ASSERT_EQUAL_UINT8_ARRAY(ra + 2, out + 2, 64); // the same public keys
    TEST_ASSERT_NOT_EQUAL(ra[66], out[66]); // a new number
    drain(rx);
    TEST_ASSERT_EQUAL(S::Ignored, rx.receive(ca, N, out));
    TEST_ASSERT_FALSE(rx.active());
    // The TX's own exchange, displaced a moment ago, still completes.
    TEST_ASSERT_EQUAL(kConfirms, answer(tx, rb, cb));
    drain(tx);
    rx.tick(12500);
    // The RX computed its shared secret for the replayed HELLO, so B's comes now.
    TEST_ASSERT_EQUAL(S::Busy, rx.receive(cb, N, out));
    TEST_ASSERT_EQUAL(kInstalls, drain(rx, ready));
    TEST_ASSERT_EQUAL(S::Activated, tx.receive(ready, N, out));
    checkKeys(tx, rx);
}
// Once a CONFIRM has been accepted, its exchange activates when its shared secret
// is ready. A CONFIRM for another exchange, even a valid one, cannot take its place.
void test_confirmed_exchange_keeps_its_place() {
    Rng t1(10), t2(30), rr(60);
    S a(true, master, Rng::fill, &t1), b(true, master, Rng::fill, &t2);
    S rx(false, master, Rng::fill, &rr);
    uint8_t ha[N], ra[N], ca[N], hb[N], rb[N], cb[N], ready[N], out[N];
    drain(rx);
    rx.tick(1000);
    startTx(a, ha);
    startTx(b, hb);
    TEST_ASSERT_EQUAL(S::Send, rx.receive(ha, N, ra));
    TEST_ASSERT_EQUAL(S::Send, rx.receive(hb, N, rb)); // A becomes the spare
    TEST_ASSERT_EQUAL(kConfirms, answer(a, ra, ca));
    TEST_ASSERT_EQUAL(kConfirms, answer(b, rb, cb));
    drain(a); drain(b);
    TEST_ASSERT_EQUAL(S::Busy, rx.receive(cb, N, out)); // B's secret is still computing
    TEST_ASSERT_EQUAL(S::Ignored, rx.receive(ca, N, out));
    TEST_ASSERT_EQUAL(kInstalls, drain(rx, ready));
    TEST_ASSERT_EQUAL(S::Activated, b.receive(ready, N, out));
    checkKeys(b, rx);
}
// Within a few seconds of its last HELLO, a displaced exchange still completes.
void test_recent_displaced_exchange_completes() {
    Rng tr(10), rr(60);
    S tx(true, master, Rng::fill, &tr), rx(false, master, Rng::fill, &rr);
    uint8_t oldHello[N], hello[N], reply[N], confirm[N], ready[N], out[N];
    twoHellos(tx, oldHello, hello);
    drain(rx);
    rx.tick(5000);
    TEST_ASSERT_EQUAL(S::Send, rx.receive(hello, N, reply));
    rx.tick(6000);
    TEST_ASSERT_EQUAL(S::Send, rx.receive(hello, N, out)); // repeated: still current
    rx.tick(9500);
    TEST_ASSERT_EQUAL(S::Send, rx.receive(oldHello, N, out));
    TEST_ASSERT_EQUAL(kConfirms, answer(tx, reply, confirm));
    drain(tx);
    TEST_ASSERT_EQUAL(S::Busy, rx.receive(confirm, N, ready)); // computing for oldHello
    TEST_ASSERT_EQUAL(kInstalls, drain(rx, ready));
    TEST_ASSERT_EQUAL(S::Activated, tx.receive(ready, N, out));
    checkKeys(tx, rx);
}
void test_older_hello_does_not_displace_the_exchange() {
    Rng tr(10), rr(60);
    S tx(true, master, Rng::fill, &tr), rx(false, master, Rng::fill, &rr);
    uint8_t oldHello[N], hello[N], reply[N], confirm[N], ready[N], out[N], wire[MurmurSessionFrames::WireSize];
    twoHellos(tx, oldHello, hello); // the first from an earlier exchange
    drain(rx);
    TEST_ASSERT_EQUAL(S::Send, rx.receive(hello, N, reply));
    TEST_ASSERT_EQUAL(S::Send, rx.receive(oldHello, N, out)); // arrives late
    // The current HELLO, repeated, gets the same answer as before.
    TEST_ASSERT_EQUAL(S::Send, rx.receive(hello, N, out));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(reply, out, N);
    TEST_ASSERT_EQUAL(S::Send, rx.receive(oldHello, N, out));
    TEST_ASSERT_EQUAL_UINT(2, rr.calls); // one key pair answers both HELLOs
    // Its CONFIRM still completes it, on the wire too (tag only).
    TEST_ASSERT_EQUAL(kConfirms, answer(tx, reply, confirm));
    drain(tx); drain(rx);
    MurmurSessionFrames::pack(confirm, wire);
    MurmurSessionFrames::unpack(wire, out);
    const uint8_t result = rx.receiveFramed(out, ready);
    TEST_ASSERT_TRUE(result == (S::Send | S::Activated) || result == S::Busy);
    if (result == S::Busy) TEST_ASSERT_EQUAL(kInstalls, drain(rx, ready));
    TEST_ASSERT_EQUAL(S::Activated, tx.receive(ready, N, out));
    checkKeys(tx, rx);
}
int main() {
    UNITY_BEGIN();
    RUN_TEST(test_rfc4231_hmac_sha256);
    RUN_TEST(test_rfc5869_hkdf);
    RUN_TEST(test_rfc7748_x25519);
    RUN_TEST(test_x25519_low_order_points_give_no_secret);
    RUN_TEST(test_x25519_steps_are_bounded);
    RUN_TEST(test_key_agreement_and_confirmation);
    RUN_TEST(test_independent_python_wire_and_key_vectors);
    RUN_TEST(test_all_message_bytes_authenticated);
    RUN_TEST(test_wrong_key_and_reflection);
    RUN_TEST(test_loss_retry_and_duplicate_activation);
    RUN_TEST(test_both_restart_directions_change_keys);
    RUN_TEST(test_old_transcript_cannot_activate_rebooted_peer);
    RUN_TEST(test_rekey_keeps_active_keys_until_confirmation);
    RUN_TEST(test_entropy_failure_is_closed_and_preserves_active_session);
    RUN_TEST(test_stuck_rng_rejected);
    RUN_TEST(test_rng_repeating_a_key_pair_rejected);
    RUN_TEST(test_cancel_erases_pending_values_and_allows_new_pair);
    RUN_TEST(test_expired_spare_stays_expired_across_wrap);
    RUN_TEST(test_ephemeral_secrets_erased);
    RUN_TEST(test_hello_waits_for_the_rx_key_pair);
    RUN_TEST(test_confirmation_waits_for_the_shared_secret);
    RUN_TEST(test_every_exchange_uses_new_key_pairs);
    RUN_TEST(test_rx_answers_hellos_with_one_key_pair_until_an_exchange_completes);
    RUN_TEST(test_replayed_hellos_cannot_stall_a_confirmed_exchange);
    RUN_TEST(test_work_is_sliced);
    RUN_TEST(test_low_order_public_key_never_activates);
    RUN_TEST(test_frame_reordering_duplicates_and_missing_chunk);
    RUN_TEST(test_malformed_and_conflicting_frames);
    RUN_TEST(test_fragmented_handshake_under_loss_and_duplicates);
    RUN_TEST(test_packed_handshake_uses_29_fragments);
    RUN_TEST(test_packed_messages_stay_authenticated);
    RUN_TEST(test_hello_for_one_receiver);
    RUN_TEST(test_receiver_id_depends_on_chip_and_key);
    RUN_TEST(test_another_receiver_gets_the_same_key);
    RUN_TEST(test_old_grant_is_refused);
    RUN_TEST(test_reply_numbers_are_unique_for_a_key_pair);
    RUN_TEST(test_transfer_id_comes_from_the_tag);
    RUN_TEST(test_frame_id_wrap_and_bounded_memory);
    RUN_TEST(test_foreign_frames_do_not_reset_assembly);
    RUN_TEST(test_two_messages_under_one_id_use_the_majority);
    RUN_TEST(test_used_slot_is_reused_and_stale_one_expires);
    RUN_TEST(test_older_hello_does_not_displace_the_exchange);
    RUN_TEST(test_abandoned_exchange_cannot_complete_later);
    RUN_TEST(test_recent_displaced_exchange_completes);
    RUN_TEST(test_replayed_abandoned_exchange_stays_dead);
    RUN_TEST(test_confirmed_exchange_keeps_its_place);
    return UNITY_END();
}
