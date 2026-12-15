#include <cstdint>
#include <FHSS.h>
#include <unity.h>
extern "C" {
#include "murmur.h"
}

void setUp() {}
void tearDown() {}

void test_single_band_2g4_matches_dual_band_2g4_stream()
{
    const uint8_t key[16] = {1, 2, 3, 4};
    uint8_t fhssKey[16], peer[240];
    murmur_derive_fhss_key(key, fhssKey);
    // LR1121/LR2021 use domain 1 for their 80-channel 2.4 GHz band.
    murmur_fhss_fill_sequence(fhssKey, 1, peer, sizeof(peer), 80, 40);
    FHSSrandomiseFHSSsequenceSecure(key);
    TEST_ASSERT_EQUAL_UINT16(sizeof(peer), primaryBandCount);
    TEST_ASSERT_EQUAL_MEMORY(peer, FHSSsequence, sizeof(peer));
}

void test_br915_secure_blocks_skip_excluded_channels()
{
    const fhss_config_t config = {"BR915", 902700000, 927300000, 42, 921000000, 1, {{8, 20}}};
    const uint8_t key[16] = {1, 2, 3, 4};
    uint8_t sequence[FHSS_SEQUENCE_LEN];
    const uint16_t length = FHSSbuildSecureSequence(key, 0, &config, sequence);
    TEST_ASSERT_EQUAL_UINT16(8 * 29, length);
    for (uint16_t block = 0; block < length; block += 29)
    {
        bool seen[42] = {};
        TEST_ASSERT_EQUAL_UINT8(21, sequence[block]);
        for (unsigned i = 0; i < 29; ++i)
        {
            const uint8_t channel = sequence[block + i];
            TEST_ASSERT_TRUE(channel < 8 || (channel > 20 && channel < 42));
            TEST_ASSERT_FALSE(seen[channel]);
            seen[channel] = true;
        }
    }
}

int main()
{
    UNITY_BEGIN();
    RUN_TEST(test_single_band_2g4_matches_dual_band_2g4_stream);
    RUN_TEST(test_br915_secure_blocks_skip_excluded_channels);
    return UNITY_END();
}
