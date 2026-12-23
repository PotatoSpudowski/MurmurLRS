#include "MurmurX25519.h"
#if defined(MURMUR_ENCRYPT)
#include "vendor/Crypto.h"
#include <string.h>
#include "vendor/fiat/curve25519_32.h"

// The ladder follows BoringSSL's x25519_scalar_mult_generic(), whose loop and
// ladder step were transcribed to Coq and proven correct in fiat-crypto
// (src/Curves/Montgomery/XZProofs.v). fiat_25519_add/sub return loose elements;
// carry_mul/carry_square/carry_scmul_121666 take loose and return tight ones,
// and a tight element is also a valid loose one.

const uint8_t MurmurX25519::basePoint[32] = {9};

namespace {
typedef uint32_t fe[10];

// Swaps a and b when bit is 1, without a branch on bit.
void cswap(fe a, fe b, uint32_t bit)
{
    const uint32_t mask = fiat_25519_value_barrier_u32(0u - bit);
    for (int i = 0; i < 10; ++i) {
        const uint32_t t = mask & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}

// The bits of p - 2 = 2^255 - 21, the exponent of the inversion: 254..5 are set,
// and of the low five (01011) bits 3, 1 and 0. The exponent is public.
bool exponentBit(int pos)
{
    return pos >= 5 || pos == 3 || pos == 1 || pos == 0;
}

// Clears temporaries that held values derived from the scalar, a word at a time
// (clean() goes byte by byte, which would add about 5% to a ladder step on ESP8266).
void wipeWords(void *p, size_t bytes)
{
    volatile uint32_t *w = static_cast<volatile uint32_t *>(p);
    for (size_t i = 0; i < bytes / 4; ++i) w[i] = 0;
}
}

void MurmurX25519::begin(const uint8_t scalar[32], const uint8_t point[32])
{
    memcpy(scalar_, scalar, 32);
    scalar_[0] &= 248;
    scalar_[31] &= 127;
    scalar_[31] |= 64;
    uint8_t u[32];
    memcpy(u, point, 32);
    u[31] &= 127; // RFC 7748: implementations must mask the most significant bit
    fiat_25519_from_bytes(x1_, u);
    clean(u);
    memset(x2_, 0, sizeof(x2_));
    x2_[0] = 1;
    memset(z2_, 0, sizeof(z2_));
    memcpy(x3_, x1_, sizeof(x3_));
    memset(z3_, 0, sizeof(z3_));
    z3_[0] = 1;
    swap_ = 0;
    pos_ = 254;
    stage_ = Ladder;
}

uint8_t MurmurX25519::step()
{
    if (stage_ == Ladder) {
        // One ladder step: (x2, z2) and (x3, z3) are r*P and (r+1)*P for the top
        // scalar bits seen so far, in the order that the last bit chose.
        const uint32_t bit = 1 & (scalar_[pos_ >> 3] >> (pos_ & 7));
        swap_ ^= bit;
        cswap(x2_, x3_, swap_);
        cswap(z2_, z3_, swap_);
        swap_ = bit;
        struct { fe tmp0, tmp1, tmp0l, tmp1l, x2l, z2l, x3l; } t;
        fe &tmp0 = t.tmp0, &tmp1 = t.tmp1, &tmp0l = t.tmp0l, &tmp1l = t.tmp1l;
        fe &x2l = t.x2l, &z2l = t.z2l, &x3l = t.x3l;
        fiat_25519_sub(tmp0l, x3_, z3_);
        fiat_25519_sub(tmp1l, x2_, z2_);
        fiat_25519_add(x2l, x2_, z2_);
        fiat_25519_add(z2l, x3_, z3_);
        fiat_25519_carry_mul(z3_, tmp0l, x2l);
        fiat_25519_carry_mul(z2_, z2l, tmp1l);
        fiat_25519_carry_square(tmp0, tmp1l);
        fiat_25519_carry_square(tmp1, x2l);
        fiat_25519_add(x3l, z3_, z2_);
        fiat_25519_sub(z2l, z3_, z2_);
        fiat_25519_carry_mul(x2_, tmp1, tmp0);
        fiat_25519_sub(tmp1l, tmp1, tmp0);
        fiat_25519_carry_square(z2_, z2l);
        fiat_25519_carry_scmul_121666(z3_, tmp1l);
        fiat_25519_carry_square(x3_, x3l);
        fiat_25519_add(tmp0l, tmp0, z3_);
        fiat_25519_carry_mul(z3_, x1_, z2_);
        fiat_25519_carry_mul(z2_, tmp1l, tmp0l);
        wipeWords(&t, sizeof(t));
        if (pos_-- == 0) {
            // All bits done: (x2, z2) is scalar * P. Invert z2 next, into x3
            // (free now), starting from z2 itself for the top exponent bit.
            cswap(x2_, x3_, swap_);
            cswap(z2_, z3_, swap_);
            memcpy(x3_, z2_, sizeof(x3_));
            pos_ = 253;
            stage_ = Invert;
        }
        return 10;
    }
    if (stage_ == Invert) {
        // Left-to-right square and multiply over the public exponent p - 2, so
        // x3 ends as z2^(p-2) = 1/z2 (0 when z2 is 0).
        fe t;
        fiat_25519_carry_square(t, x3_);
        uint8_t ops = 1;
        if (exponentBit(pos_)) {
            fiat_25519_carry_mul(x3_, t, z2_);
            ++ops;
        } else {
            memcpy(x3_, t, sizeof(t));
        }
        wipeWords(t, sizeof(t));
        if (pos_-- == 0) {
            fiat_25519_carry_mul(t, x2_, x3_);
            memcpy(x2_, t, sizeof(t));
            wipeWords(t, sizeof(t));
            ++ops;
            stage_ = Done;
        }
        return ops;
    }
    return 0;
}

bool MurmurX25519::result(uint8_t out[32]) const
{
    fiat_25519_to_bytes(out, x2_);
    uint8_t any = 0;
    for (int i = 0; i < 32; ++i) any |= out[i];
    return stage_ == Done && any != 0;
}

void MurmurX25519::wipe()
{
    clean(x1_); clean(x2_); clean(z2_); clean(x3_); clean(z3_);
    clean(scalar_);
    pos_ = 0;
    swap_ = 0;
    stage_ = Done;
}
#endif
