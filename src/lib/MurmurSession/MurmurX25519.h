#pragma once

#if defined(MURMUR_ENCRYPT)
#include <stdint.h>

// X25519 (RFC 7748) as a computation that can stop and resume. One step() is one
// bit of the Montgomery ladder or of the final inversion, so the main loop can
// spread a scalar multiplication (tens of milliseconds on ESP8285) over many
// iterations. Field arithmetic is fiat-crypto's verified 32-bit code
// (vendor/fiat). In this C++ code, branches and memory accesses do not depend on
// the scalar; a compiler may still add short branches on carries (see README).
class MurmurX25519 {
public:
    static const uint8_t basePoint[32];
    MurmurX25519() { wipe(); }
    ~MurmurX25519() { wipe(); }
    // Copies and clamps the scalar. The point is a u-coordinate; its top bit is ignored.
    void begin(const uint8_t scalar[32], const uint8_t point[32]);
    // Runs one step and returns the field multiplications and squarings it took
    // (0 once finished).
    uint8_t step();
    bool done() const { return stage_ == Done; }
    // The u-coordinate of scalar * point once done. False when it is zero: the
    // point had low order, and the result must not be used as a shared secret.
    bool result(uint8_t out[32]) const;
    void wipe();

private:
    enum Stage : uint8_t { Done, Ladder, Invert };
    uint32_t x1_[10], x2_[10], z2_[10], x3_[10], z3_[10];
    uint8_t scalar_[32];
    int16_t pos_;
    uint8_t swap_;
    Stage stage_;
};
#endif
