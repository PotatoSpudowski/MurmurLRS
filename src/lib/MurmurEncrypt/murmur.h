/*
 * murmur.h — MurmurLRS encryption module
 *
 * Authenticated encryption for ExpressLRS OTA packets.
 * ASCON-128 AEAD:
 *   - 128-bit key, 128-bit nonce
 *   - Authenticated Encryption with Associated Data
 *   - 32-bit counter reconstructed from 8-bit OtaNonce
 *   - 64-packet sliding window for replay protection
 *
 * Designed for ELRS Packet4 (6-byte payload, 14-bit MAC) and
 * Packet8 (10-byte payload, 16-bit MAC).
 */
#ifndef MURMUR_H
#define MURMUR_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>

/* ------------------------------------------------------------------ */
/*  Key derivation                                                     */
/* ------------------------------------------------------------------ */

void murmur_derive_keys(const char *binding_phrase,
                        uint8_t enc_key[16],
                        uint8_t uid[6]);

/* ------------------------------------------------------------------ */
/*  Packet encryption (ASCON-128 AEAD)                                 */
/* ------------------------------------------------------------------ */

uint16_t murmur_encrypt_packet(const uint8_t enc_key[16],
                               uint32_t counter,
                               uint8_t packet_type,
                               uint8_t direction,
                               uint8_t *payload, uint8_t payload_len,
                               uint8_t mac_bits);

bool murmur_decrypt_packet(const uint8_t enc_key[16],
                           uint32_t counter,
                           uint8_t header,
                           uint8_t direction,
                           uint8_t *payload, uint8_t payload_len,
                           uint16_t received_mac, uint8_t mac_bits);

/* ------------------------------------------------------------------ */
/*  Keyed authenticator for cleartext control frames (SYNC)            */
/* ------------------------------------------------------------------ */

/* Authenticate-only tag over `data` (as associated data) with the shared
 * master key and a fixed, domain-separated nonce. Replaces the stock CRC on
 * SYNC packets, so only a peer holding the binding phrase can produce a SYNC
 * the receiver accepts. The frame stays cleartext; nothing is encrypted.
 * Returns the tag truncated to mac_bits (14 or 16), keeping the high bits, as
 * the packet MAC does. */
uint16_t murmur_frame_mac(const uint8_t key[16],
                          const uint8_t *data, uint8_t data_len,
                          uint8_t mac_bits);

/* ------------------------------------------------------------------ */
/*  FHSS sequence generation (ASCON-XOF keyed CSPRNG)                  */
/* ------------------------------------------------------------------ */

void murmur_derive_fhss_key(const uint8_t enc_key[16], uint8_t fhss_key[16]);

void murmur_fhss_fill_sequence(const uint8_t fhss_key[16],
                               uint8_t domain_id,
                               uint8_t *sequence, uint16_t seq_len,
                               uint8_t num_channels, uint8_t sync_channel);

/* ------------------------------------------------------------------ */
/*  Counter reconstruction                                             */
/* ------------------------------------------------------------------ */

uint32_t murmur_reconstruct_counter(uint32_t expected, uint8_t nonce);

/* ------------------------------------------------------------------ */
/*  Replay protection                                                  */
/* ------------------------------------------------------------------ */

typedef struct {
    uint32_t highest;
    uint64_t window;
    bool     initialized;
} murmur_replay_t;

void murmur_replay_init(murmur_replay_t *r);
bool murmur_replay_check(murmur_replay_t *r, uint32_t counter);

#ifdef __cplusplus
}
#endif

#endif /* MURMUR_H */
