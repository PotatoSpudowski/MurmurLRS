/**
 * This file is part of ExpressLRS
 * See https://github.com/AlessandroAU/ExpressLRS
 *
 * This file provides utilities for packing and unpacking the data to
 * be sent over the radio link.
 */

#include "OTA.h"
#include <cassert>

// ==================== MurmurLRS Encryption ====================
#if defined(MURMUR_ENCRYPT)
extern "C" {
#include "murmur.h"
#include "ascon.h"
}
#include "murmur_key_generated.h"
#include "MurmurLink.h"
#include "MurmurLock.h"
#include <new>

static uint8_t murmur_send_key[16], murmur_receive_key[16];
static uint32_t murmur_send_epoch, murmur_last_sent;
static uint8_t murmur_send_prev;
static bool murmur_have_sent;
alignas(MurmurLink) static uint8_t murmur_link_storage[sizeof(MurmurLink)];
static MurmurLink *murmur_link;
static uint32_t murmur_nonce_epoch;
static uint8_t  murmur_prev_nonce;
#if defined(TARGET_NATIVE)
static bool     murmur_is_tx = false;
#elif defined(TARGET_TX) // see tx_ in MurmurLink.h
static constexpr bool murmur_is_tx = true;
#else
static constexpr bool murmur_is_tx = false;
#endif
static bool     murmur_key_ready = false; // for our packets, and on the RX for those of the peer as well
static bool     murmur_receive_ready = false;
static murmur_replay_t murmur_replay_state;

static bool     murmur_epoch_locked = false;
static uint8_t  murmur_acquire_count = 0;
static uint32_t murmur_acquire_epoch = 0;
static murmur_replay_t murmur_acquire_replay;
static uint32_t murmur_acquire_scan_pos = 0;
static uint32_t murmur_acquire_revisit_pos = 0;
static uint8_t murmur_revisit_nonce_offset = 0, murmur_nearby_step = 0;
static uint8_t murmur_search_step = 0;
static uint8_t murmur_candidate_nonce_offset = 0;
static uint32_t murmur_acquire_clock_epoch = 0;
static uint8_t  murmur_lock_fail_count = 0; // packets in a row that did not fit
static bool     murmur_count_kept = false; // no lock, but only because of failing packets: our count may still be right
static bool     murmur_in_step = false; // packets have fitted since the last disconnect, rate change or SYNC that moved our count
static volatile bool murmur_out_of_step = false; // then they fitted only whole epochs away
#define MURMUR_ACQUIRE_THRESHOLD 3
#define MURMUR_DECRYPT_ATTEMPTS_PER_PACKET 2
#define MURMUR_LOCK_FAIL_MAX 16
#define MURMUR_MAX_EPOCH 0xFFFFFFU

// A packet that did not fit our count of the other end. Without a link the two counts drift apart:
// the RX's telemetry count stands still, the handset restarts, or the TX sends at a faster packet
// rate than the one the RX is on. From then on both count the same slots again and the distance stays
// the same. MurmurPoll() looks for it, because telemetry comes only a few times a second and RC at
// 25Hz not much more often, too rarely for a search with two tries per packet.
struct MurmurUnmatched {
    uint8_t payload[OTA8_CRC_CALC_LEN - 1];
    uint8_t payload_len, header, nonce, mac_bits;
    uint16_t mac;
    uint32_t expected, epoch;
    volatile bool waiting, dropped; // only loop() frees a place, it may be working on the packet
};
static MurmurUnmatched murmur_unmatched[2]; // with Gemini each radio receives its own copy
static uint8_t murmur_unmatched_next = 0;
static uint32_t murmur_found_counter = 0;
static int32_t murmur_found_shift = 0; // in epochs, of the last one found
static uint32_t murmur_count_shift = 0; // in packets, where the next ones are tried
static uint8_t murmur_shift_tries = 0;
static bool murmur_counting = false; // not between a disconnect or rate change and the next slot
// The count fits again or starts anew, so what we stored and found for the old one no longer holds.
static void ICACHE_RAM_ATTR MurmurForgetUnmatched()
{
    murmur_unmatched[0].dropped = murmur_unmatched[1].dropped = true;
    murmur_found_shift = murmur_shift_tries = 0;
}

#if defined(MURMUR_LINK_DIAGNOSTICS)
static MurmurDiagnostics murmur_diagnostics = {};
static uint32_t ICACHE_RAM_ATTR MurmurWireHash(const OTA_Packet_s *packet)
{
    uint32_t hash = 2166136261U;
    const auto *wire = reinterpret_cast<const uint8_t *>(packet);
    for (unsigned i = 0; i < (OtaIsFullRes ? OTA8_PACKET_SIZE : OTA4_PACKET_SIZE); ++i)
        hash = (hash ^ wire[i]) * 16777619U;
    return hash;
}
void ICACHE_RAM_ATTR MurmurRecordSlotIgnored(const OTA_Packet_s *packet)
{
    const uint32_t hash = MurmurWireHash(packet);
    MurmurLock lock;
    ++murmur_diagnostics.slotIgnored;
    murmur_diagnostics.lastSlotIgnoredHash = hash;
}

MurmurDiagnostics MurmurGetDiagnostics()
{
    MurmurLock lock;
    auto result = murmur_diagnostics;
    result.sendEpoch = murmur_send_epoch;
    result.receiveEpoch = murmur_nonce_epoch;
    result.keysReady = murmur_key_ready;
    result.epochLocked = murmur_epoch_locked;
    return result;
}
#endif

#if defined(UNIT_TEST)
void MurmurTestSetSendEpoch(uint32_t epoch) { murmur_send_epoch = epoch; }
static uint8_t murmur_test_decrypt_attempts;
uint8_t MurmurTestDecryptAttempts() { return murmur_test_decrypt_attempts; }
#endif

static ValidatePacketCrc_t OriginalValidateCrc;
static GeneratePacketCrc_t OriginalGenerateCrc;

static uint32_t ICACHE_RAM_ATTR MurmurGetCounter()
{
    const uint8_t nonce = OtaNonce;
    if (nonce < murmur_prev_nonce && (murmur_prev_nonce - nonce) > 128) {
        murmur_nonce_epoch++;
    }
    murmur_prev_nonce = nonce;
    return (murmur_nonce_epoch << 8) | (uint32_t)nonce;
}

static void MurmurInvalidateSession()
{
    MurmurLock lock;
    murmur_key_ready = murmur_receive_ready = false;
    memset(murmur_send_key, 0, 16);
    memset(murmur_receive_key, 0, 16);
}

// first: the nonce of the slot in which the count of this key begins
static void MurmurInstallSendKey(const uint8_t key[16], uint8_t first)
{
    memcpy(murmur_send_key, key, 16);
    murmur_send_epoch = OtaNonce < first;
    murmur_send_prev = OtaNonce;
    murmur_have_sent = false;
}

static void MurmurInstallReceiveKey(const uint8_t key[16])
{
    memcpy(murmur_receive_key, key, 16);
    murmur_nonce_epoch = 0;
    murmur_prev_nonce = OtaNonce;
    // Both directions acquire independently: peers install at different slots.
    murmur_epoch_locked = murmur_count_kept = murmur_in_step = murmur_out_of_step = false;
    murmur_acquire_count = 0;
    murmur_acquire_epoch = 0;
    murmur_acquire_scan_pos = 0;
    murmur_acquire_revisit_pos = 0;
    murmur_revisit_nonce_offset = murmur_nearby_step = 0;
    murmur_search_step = 0;
    murmur_candidate_nonce_offset = 0;
    murmur_acquire_clock_epoch = 0;
    murmur_lock_fail_count = 0;
    MurmurForgetUnmatched();
    murmur_replay_init(&murmur_replay_state);
    murmur_replay_init(&murmur_acquire_replay);
}

// RX: a packet of the TX had this count. Only later ones are good, and they follow it closely.
static void MurmurSetReceiveCount(uint32_t count)
{
    if (murmur_replay_state.initialized && count <= murmur_replay_state.highest) return; // we have a later one
    murmur_replay_state.highest = count;
    murmur_replay_state.window = ~0ULL;
    murmur_replay_state.initialized = true;
    murmur_nonce_epoch = (count >> 8) + (OtaNonce < (uint8_t)count);
    murmur_prev_nonce = OtaNonce;
    murmur_epoch_locked = murmur_in_step = murmur_out_of_step = false;
    murmur_acquire_count = 0;
    murmur_count_kept = true;
    MurmurForgetUnmatched();
}

// up, down: nullptr if that key stays as it is. count: of the TX's latest packet
void MurmurInstallSessionKeys(const uint8_t *up, const uint8_t *down, uint32_t count)
{
    MurmurLock lock;
#if defined(MURMUR_LINK_DIAGNOSTICS)
    ++murmur_diagnostics.installs;
#endif
    if (murmur_is_tx) {
        if (up) { MurmurInstallSendKey(up, count); murmur_key_ready = true; }
        if (down) {
            MurmurInstallReceiveKey(down);
            murmur_count_kept = true; // the RX has just started to count as well, so one fitting packet is enough
            murmur_receive_ready = true;
        }
        return;
    }
    MurmurInstallSendKey(down, 0);
    if (up) {
        MurmurInstallReceiveKey(up);
#if defined(TARGET_RX)
        extern void ChannelDataReset();
        ChannelDataReset();
        OtaResetChannelDataComplete();
#endif
    }
    MurmurSetReceiveCount(count);
    murmur_receive_ready = murmur_key_ready = true;
}

static bool murmur_last_busy; // MurmurSessionChanged()

uint32_t MurmurReceiverId(const void *chip, size_t length)
{
    return MurmurSession::receiverId(murmur_build_key, chip, length);
}

void MurmurInit(bool is_tx, MurmurSession::Random random, void *context, uint32_t receiver)
{
    // Called before radio callbacks can run. Reinitialization in native tests
    // models reboot; firmware never resets a live link from cleartext SYNC.
    if (murmur_link) murmur_link->~MurmurLink();
#if defined(TARGET_NATIVE)
    murmur_is_tx = is_tx;
#endif
    murmur_last_busy = true;
    MurmurInvalidateSession();
    murmur_link = new (murmur_link_storage) MurmurLink(is_tx, murmur_build_key,
        random, context, MurmurInstallSessionKeys, MurmurInvalidateSession, receiver);
}

void MurmurGetEncKey(uint8_t out[16])
{
    // Discovery FHSS remains stable while traffic keys change per session.
    memcpy(out, murmur_build_key, 16);
}

// A few tries per loop() pass, up to 1024 epochs ahead of our count, which is as far as a TX at 1000Hz
// gets in four minutes.
static void MurmurFindCount()
{
    for (MurmurUnmatched &packet : murmur_unmatched) {
        uint8_t key[16];
        {
            MurmurLock lock;
            if (packet.dropped) packet.waiting = false;
            if (!packet.waiting) continue;
            memcpy(key, murmur_receive_key, 16);
        }
        for (uint8_t i = 0; i < 4; ++i) {
            const uint32_t counter = (packet.epoch << 8) | packet.nonce;
            const bool found = murmur_decrypt_packet(key, counter, packet.header, murmur_is_tx,
                                                     packet.payload, packet.payload_len, packet.mac, packet.mac_bits);
            if (found) {
                MurmurLock lock;
                if (packet.dropped) break;
                const int32_t shift = (int32_t)(packet.epoch - packet.expected);
                // A damaged packet can match by chance. Try the next ones there only when two different
                // packets agree (with Gemini both radios receive the same one).
                if (shift == murmur_found_shift && counter != murmur_found_counter) {
                    murmur_count_shift = (uint32_t)shift << 8;
                    murmur_shift_tries = 8;
                }
                murmur_found_shift = shift;
                murmur_found_counter = counter;
            }
            if (found || packet.epoch++ >= packet.expected + 1024) {
                packet.waiting = false;
                break;
            }
        }
    }
}

MurmurLink::Heard MurmurPoll(uint32_t now)
{
    uint32_t count;
    {
        MurmurLock lock;
        count = (murmur_send_epoch << 8) | OtaNonce;
        if (murmur_have_sent) count = std::max(count, murmur_last_sent);
    }
    const MurmurLink::Heard heard = murmur_link ? murmur_link->poll(now, count) : MurmurLink::Nothing;
    MurmurFindCount();
    return heard;
}

bool MurmurSessionReady()
{
    return murmur_link && murmur_link->ready();
}

bool ICACHE_RAM_ATTR MurmurNeedsTelemetry()
{
    return murmur_link && murmur_link->busy();
}

// True once each time MurmurNeedsTelemetry() changes. The TX announces the new
// ratio with sync spam instead of waiting for the next SYNC.
bool MurmurSessionChanged()
{
    const bool busy = MurmurNeedsTelemetry();
    if (busy == murmur_last_busy) return false;
    murmur_last_busy = busy;
    return true;
}

bool ICACHE_RAM_ATTR MurmurHasAuthenticatedData()
{
    return murmur_link && murmur_link->hasAuthenticatedData();
}

bool ICACHE_RAM_ATTR MurmurNonceAligned()
{
    // Locked since the last counter reset (a disconnect or rate change), and the
    // last authenticated packet used OtaNonce itself, not the slot before it.
    return murmur_epoch_locked && murmur_candidate_nonce_offset == 0;
}

static inline uint8_t ICACHE_RAM_ATTR HybridWideNonceToSwitchIndex(uint8_t const nonce);

bool ICACHE_RAM_ATTR MurmurPrepareSessionPacket(OTA_Packet_s *packet)
{
    MurmurLock lock;
    if (!murmur_link) return false;
    uint8_t frame[6];
    // In Wide mode the slot decides which switch an RC packet carries
    const bool wide = !OtaIsFullRes && OtaSwitchModeCurrent == smWideOr8ch;
    const bool have = murmur_link->takeFrame(frame, wide ? 1 << HybridWideNonceToSwitchIndex(OtaNonce) : 0);
    if (!have && murmur_key_ready && murmur_link->sendsData()) return false;
    memset(packet, 0, sizeof(*packet));
    packet->std.type = PACKET_TYPE_SESSION;
    // Invalid fragment index is an idle envelope, never an RC/data packet.
    if (!have) murmur_link->idleFrame(frame);
    memcpy(reinterpret_cast<uint8_t *>(packet) + 1, frame, 6);
    return true;
}

bool ICACHE_RAM_ATTR MurmurUseTelemetrySlot(uint8_t denom)
{
    return !murmur_link || murmur_link->useSlot(OtaNonce / denom, denom == 2);
}

bool ICACHE_RAM_ATTR MurmurNeedsKey()
{
    return murmur_link && murmur_link->needsKey();
}

bool ICACHE_RAM_ATTR MurmurCompany()
{
    return murmur_link && murmur_link->company();
}

bool ICACHE_RAM_ATTR MurmurSeveralReceivers()
{
    return murmur_link && murmur_link->several();
}

bool ICACHE_RAM_ATTR MurmurHasJustStarted()
{
    return murmur_link && murmur_link->fresh();
}

bool ICACHE_RAM_ATTR MurmurKeyIsShared()
{
    return murmur_link && murmur_link->sendsData();
}

void MurmurResetCounter()
{
    MurmurLock lock;
    if (!murmur_key_ready) return;
    // Rate/disconnect events do not clear accepted history or reinstall keys.
#if defined(MURMUR_LINK_DIAGNOSTICS)
    ++murmur_diagnostics.resets;
#endif
    ++murmur_send_epoch;
    murmur_send_prev = OtaNonce;
    murmur_prev_nonce = OtaNonce;
    murmur_epoch_locked = murmur_count_kept = murmur_in_step = murmur_out_of_step = false;
    murmur_acquire_count = 0;
    murmur_counting = false;
    MurmurForgetUnmatched();
    // Keep cooperative search progress across repeated disconnect/SYNC resets.
    if (murmur_replay_state.initialized && murmur_acquire_scan_pos < (murmur_replay_state.highest >> 8))
        murmur_acquire_scan_pos = murmur_replay_state.highest >> 8;
}

// RX resync after a disconnect. Its slot timer stopped but the TX kept counting,
// so move the expected epoch by the slots missed. Acquisition then starts near
// the TX counter instead of scanning epoch by epoch (seconds after long losses).
void MurmurResyncCounter(uint32_t missedSlots)
{
    {
        MurmurLock lock;
        if (murmur_key_ready) {
            const int64_t ahead = ((int64_t)murmur_nonce_epoch << 8) + murmur_prev_nonce + missedSlots - OtaNonce + 128;
            murmur_nonce_epoch = ahead < 0 ? 0 : (uint32_t)std::min<int64_t>(ahead >> 8, MURMUR_MAX_EPOCH);
        }
    }
    MurmurResetCounter();
}

void ICACHE_RAM_ATTR MurmurTrackNonce()
{
    MurmurLock lock;
    if (!murmur_key_ready) return;
    if (OtaNonce < murmur_send_prev) ++murmur_send_epoch;
    murmur_send_prev = OtaNonce;
    murmur_counting = true;
    (void)MurmurGetCounter();
    if (murmur_send_epoch >= 0xFFFF00U) {
        murmur_key_ready = false;
        if (murmur_link) murmur_link->requestRestart();
    }
}

// The TX has probably restarted and has a new key. A packet that fits the old one by chance would be a wrong
// stick frame, so from now on several have to agree.
void MurmurExpectNewKey()
{
    MurmurLock lock;
    murmur_epoch_locked = murmur_count_kept = murmur_in_step = false;
    murmur_acquire_count = 0;
}

void MurmurSyncNonce()
{
    MurmurLock lock;
    // SYNC may adjust the slot clock, never receive history or traffic keys.
    if (murmur_prev_nonce != OtaNonce) murmur_count_kept = murmur_in_step = false;
    if ((uint8_t)(OtaNonce - murmur_prev_nonce + 1) > 2) MurmurExpectNewKey(); // more than one slot out of step
    murmur_out_of_step = false;
    murmur_prev_nonce = OtaNonce;
}

// Both ends count the same slots, and a slot slip is only one. So when the packets go on fitting whole epochs away,
// the TX has stood still or started anew, and its hopping doesn't fit ours any more. What we hear are the few channels
// that are the same by chance.
bool MurmurOutOfStep()
{
    return murmur_out_of_step;
}

static void ICACHE_RAM_ATTR MurmurGeneratePacketCrc(OTA_Packet_s * const otaPktPtr)
{
    MurmurLock lock;
    uint8_t raw_header = ((uint8_t*)otaPktPtr)[0];
    uint8_t ptype = raw_header & 0x03;

    if (ptype == PACKET_TYPE_SESSION) {
        OriginalGenerateCrc(otaPktPtr);
        return;
    }
    if (ptype == PACKET_TYPE_SYNC) {
        // Authenticate SYNC with the shared master key, so only a peer holding
        // the binding phrase can produce a SYNC the RX accepts. The tag covers
        // the same bytes the stock CRC did and replaces that CRC field; SYNC
        // stays cleartext. Only the TX sends SYNC.
        uint8_t *data = (uint8_t*)otaPktPtr;
        if (OtaIsFullRes) {
            otaPktPtr->full.crc = murmur_frame_mac(murmur_build_key, data, OTA8_CRC_CALC_LEN, 16);
        } else {
            otaPktPtr->std.crcHigh = 0;
            uint16_t mac = murmur_frame_mac(murmur_build_key, data, OTA4_CRC_CALC_LEN, 14);
            otaPktPtr->std.crcHigh = (mac >> 8);
            otaPktPtr->std.crcLow = mac & 0xFF;
        }
        if (murmur_link) murmur_link->sync();
        return;
    }
    MurmurTrackNonce();
    if (!murmur_key_ready) {
        MurmurPrepareSessionPacket(otaPktPtr);
        OriginalGenerateCrc(otaPktPtr);
        return;
    }
    uint32_t counter = (murmur_send_epoch << 8) | OtaNonce;
    // Multiple packets in a Gemini slot and backwards SYNC corrections also
    // need distinct nonces. Only this transmit high-water mark allocates them.
    if (murmur_have_sent && counter <= murmur_last_sent) {
        ++murmur_send_epoch;
        if (murmur_send_epoch >= 0xFFFF00U) {
            murmur_key_ready = false;
            if (murmur_link) murmur_link->requestRestart();
            MurmurPrepareSessionPacket(otaPktPtr);
            OriginalGenerateCrc(otaPktPtr);
            return;
        }
        counter = (murmur_send_epoch << 8) | OtaNonce;
    }
    murmur_last_sent = counter;
    murmur_have_sent = true;
    /* TX sends uplink (dir=0), RX sends downlink (dir=1) */
    uint8_t direction = murmur_is_tx ? 0 : 1;
    uint8_t *payload = ((uint8_t*)otaPktPtr) + 1;

    if (OtaIsFullRes) {
        /* OTA8: full byte 0 is stable — authenticate all header bits */
        uint8_t payload_len = OTA8_CRC_CALC_LEN - 1;
        uint16_t mac = murmur_encrypt_packet(murmur_send_key, counter,
                                             raw_header, direction,
                                             payload, payload_len, 16);
        otaPktPtr->full.crc = mac;
    } else {
        /* OTA4: byte 0 upper 6 bits are crcHigh (changes after encrypt).
         * Use only the type bits as AD so TX and RX agree. */
        otaPktPtr->std.crcHigh = 0;
        uint8_t payload_len = OTA4_CRC_CALC_LEN - 1;
        uint16_t mac = murmur_encrypt_packet(murmur_send_key, counter,
                                             ptype, direction,
                                             payload, payload_len, 14);
        otaPktPtr->std.crcHigh = (mac >> 8);
        otaPktPtr->std.crcLow = mac & 0xFF;
    }
}

static bool ICACHE_RAM_ATTR MurmurValidatePacketCrcImpl(OTA_Packet_s * const otaPktPtr)
{
    MurmurLock lock;
    uint8_t raw_header = ((uint8_t*)otaPktPtr)[0];
    uint8_t ptype = raw_header & 0x03;

    if (ptype == PACKET_TYPE_SYNC) {
        // Verify the master-key tag instead of the stock CRC. Only the RX
        // accepts SYNC. The tag is as short as the CRC it replaces (14 or 16
        // bits), so a random guess passes with the same odds as for a data
        // packet. It is deterministic: a verbatim replay of a genuine past
        // SYNC still validates, as it did under the stock CRC.
        if (murmur_is_tx) return false;
        uint8_t *data = (uint8_t*)otaPktPtr;
        bool valid;
        if (OtaIsFullRes) {
            uint16_t received_mac = otaPktPtr->full.crc;
            valid = murmur_frame_mac(murmur_build_key, data, OTA8_CRC_CALC_LEN, 16) == received_mac;
        } else {
            uint16_t received_mac = ((uint16_t)otaPktPtr->std.crcHigh << 8) | otaPktPtr->std.crcLow;
            otaPktPtr->std.crcHigh = 0;
            valid = murmur_frame_mac(murmur_build_key, data, OTA4_CRC_CALC_LEN, 14) == received_mac;
        }
        if (valid && murmur_link) murmur_link->sync();
        return valid;
    }
    if (ptype == PACKET_TYPE_SESSION) {
        if (!OriginalValidateCrc(otaPktPtr)) return false;
        if (murmur_link) murmur_link->receive(reinterpret_cast<uint8_t *>(otaPktPtr) + 1);
        return true; // Caller must dispatch by type; never counts as data auth.
    }
    if (!murmur_receive_ready) return false;

    uint8_t *payload = ((uint8_t*)otaPktPtr) + 1;
    uint16_t received_mac;
    uint8_t payload_len;
    uint8_t mac_bits;
    uint8_t ad_header;

    if (OtaIsFullRes) {
        received_mac = otaPktPtr->full.crc;
        payload_len = OTA8_CRC_CALC_LEN - 1;
        mac_bits = 16;
        ad_header = raw_header;
    } else {
        received_mac = ((uint16_t)otaPktPtr->std.crcHigh << 8) | otaPktPtr->std.crcLow;
        otaPktPtr->std.crcHigh = 0;
        payload_len = OTA4_CRC_CALC_LEN - 1;
        mac_bits = 14;
        ad_header = ptype;
    }

    uint8_t nonce = OtaNonce;
    uint8_t direction = murmur_is_tx ? 1 : 0;

    // Timer service on ESP8285 cannot tolerate a whole epoch search in one ISR.
    // Spend at most two decryptions: the best hypothesis, then one cooperative
    // probe. Only authenticated counters, never the speculative clock, anchor
    // the fallback search's lower bound.
    const uint32_t expected_epoch = murmur_epoch_locked
        ? MurmurGetCounter() >> 8 : murmur_nonce_epoch;
    const uint32_t trusted_epoch = murmur_replay_state.initialized
        ? murmur_replay_state.highest >> 8 : 0;
    if (murmur_acquire_scan_pos < trusted_epoch)
        murmur_acquire_scan_pos = trusted_epoch;
    uint32_t epoch = expected_epoch;
    uint8_t candidate_nonce = nonce;
    if (murmur_epoch_locked) {
        candidate_nonce = (uint8_t)(nonce - murmur_candidate_nonce_offset);
        epoch -= nonce < murmur_candidate_nonce_offset && epoch > 0;
    }
    if (!murmur_epoch_locked && murmur_acquire_count) {
        candidate_nonce = (uint8_t)(nonce - murmur_candidate_nonce_offset);
        const uint32_t clock_epoch = expected_epoch -
            (nonce < murmur_candidate_nonce_offset && expected_epoch > 0);
        epoch = murmur_acquire_epoch + (clock_epoch - murmur_acquire_clock_epoch);
    }
    const uint32_t expected = (expected_epoch << 8) | nonce;
    const bool try_shift = murmur_shift_tries;
    const uint32_t first = (epoch << 8) | candidate_nonce;
    // While others have to confirm a packet that fitted elsewhere, the second try is for our own count.
    const bool try_expected = !murmur_epoch_locked && murmur_acquire_count && first != expected;
#if defined(UNIT_TEST)
    murmur_test_decrypt_attempts = 0;
#endif
    for (uint8_t attempt = 0; attempt < MURMUR_DECRYPT_ATTEMPTS_PER_PACKET; ++attempt) {
        if (attempt) {
            const uint8_t step = murmur_search_step++ & 7;
            candidate_nonce = nonce;
            if (try_shift) {
                --murmur_shift_tries;
                epoch = (expected + murmur_count_shift) >> 8;
                candidate_nonce = (uint8_t)(expected + murmur_count_shift);
            } else if (try_expected)
                epoch = expected_epoch;
            else if (murmur_is_tx)
                break; // MurmurPoll() searches
            else if (step == 0)
                epoch = expected_epoch + !(murmur_epoch_locked && murmur_candidate_nonce_offset);
            else if (step == 4) {
                // Revisit nearby estimates in both directions instead of
                // depending on the forward scanner catching a moving peer.
                const uint8_t nearby = murmur_nearby_step++ & 7;
                const uint32_t distance = nearby / 2 + 1;
                epoch = nearby & 1
                    ? (expected_epoch >= distance ? expected_epoch - distance : 0)
                    : expected_epoch + distance + 1;
            }
            else if (step == 1 || step == 5) {
                candidate_nonce = (uint8_t)(nonce - 1);
                epoch = expected_epoch - (nonce == 0 && expected_epoch > 0);
            } else if (murmur_epoch_locked) {
                epoch = expected_epoch ? expected_epoch - 1 : 0;
            } else if (step == 2 || step == 6) {
                // A wrong slot phase can make a scan pass the true epoch.
                // Revisit a bounded window covering trusted history and the
                // speculative estimate; keep a separate wide scan for gaps.
                const uint32_t upper = std::min((uint32_t)MURMUR_MAX_EPOCH,
                    std::max(expected_epoch + 8, trusted_epoch + 64));
                if (murmur_acquire_revisit_pos < trusted_epoch ||
                    murmur_acquire_revisit_pos > upper)
                    murmur_acquire_revisit_pos = trusted_epoch;
                epoch = murmur_acquire_revisit_pos;
                candidate_nonce = (uint8_t)(nonce - murmur_revisit_nonce_offset);
                if (murmur_revisit_nonce_offset) ++murmur_acquire_revisit_pos;
                murmur_revisit_nonce_offset ^= 1;
            } else {
                epoch = murmur_acquire_scan_pos;
                if (step == 7) {
                    candidate_nonce = (uint8_t)(nonce - 1);
                    if (++murmur_acquire_scan_pos > MURMUR_MAX_EPOCH)
                        murmur_acquire_scan_pos = trusted_epoch;
                }
            }
        }
        if (epoch > MURMUR_MAX_EPOCH) continue;
        const uint32_t candidate = (epoch << 8) | candidate_nonce;
#if defined(UNIT_TEST)
        ++murmur_test_decrypt_attempts;
#endif
        if (!murmur_decrypt_packet(murmur_receive_key, candidate, ad_header, direction,
                                  payload, payload_len, received_mac, mac_bits)) continue;
        const bool kept = !murmur_epoch_locked && murmur_count_kept && candidate == expected;
        const bool moved = !murmur_is_tx && murmur_in_step && candidate - expected + 1 > 1;
        // On the TX a match at the second attempt is the third packet with this distance.
        if (murmur_epoch_locked || (murmur_is_tx && attempt) || kept) {
            murmur_replay_t replay = murmur_replay_state;
            if (!murmur_replay_check(&replay, candidate)) return false;
            // A damaged packet can match by chance. That must not move our count: the next packets would
            // look like old ones, for up to 1280 of them. So a second packet has to match there, too
            // (with Gemini both radios receive the same one).
            if (attempt && !kept && (!try_shift || candidate == murmur_found_counter)) {
                murmur_found_counter = candidate;
                murmur_count_shift = candidate - expected;
                murmur_shift_tries = 8;
                return false;
            }
            murmur_replay_state = replay;
            murmur_epoch_locked = murmur_in_step = true;
            if (moved) murmur_out_of_step = true;
            MurmurForgetUnmatched();
            murmur_nonce_epoch = epoch;
            murmur_prev_nonce = candidate_nonce;
            murmur_candidate_nonce_offset = (uint8_t)(nonce - candidate_nonce);
            murmur_lock_fail_count = 0;
            if (murmur_link) murmur_link->authenticated();
            return true;
        }
        // Only packets with the same distance to our slot count confirm each other. One slot more or less is
        // our own slot clock falling into step.
        if (!murmur_acquire_count || candidate - first + 1 > 2) {
            murmur_acquire_count = 0;
            murmur_acquire_replay = murmur_replay_state;
        }
        if (!murmur_replay_check(&murmur_acquire_replay, candidate)) return false;
        murmur_acquire_epoch = epoch;
        murmur_candidate_nonce_offset = (uint8_t)(nonce - candidate_nonce);
        murmur_acquire_clock_epoch = expected_epoch -
            (nonce < murmur_candidate_nonce_offset && expected_epoch > 0);
        murmur_lock_fail_count = 0;
        if (++murmur_acquire_count < MURMUR_ACQUIRE_THRESHOLD) return false;
        murmur_nonce_epoch = epoch;
        murmur_prev_nonce = candidate_nonce;
        murmur_epoch_locked = true;
        if (moved) murmur_out_of_step = true;
        MurmurForgetUnmatched();
        murmur_replay_state = murmur_acquire_replay;
        if (murmur_link) murmur_link->authenticated();
        return true;
    }
    if (murmur_counting && (murmur_is_tx || !murmur_epoch_locked)) {
        MurmurUnmatched &packet = murmur_unmatched[murmur_unmatched_next ^= 1];
        if (!packet.waiting) {
            memcpy(packet.payload, payload, payload_len);
            packet.payload_len = payload_len;
            packet.header = ad_header;
            packet.nonce = nonce;
            packet.mac_bits = mac_bits;
            packet.mac = received_mac;
            packet.expected = packet.epoch = expected_epoch;
            // Only telemetry can be far behind our count, the RX adds the slots that it has missed.
            if (murmur_is_tx) packet.epoch = murmur_replay_state.initialized ? (murmur_replay_state.highest + 256 - nonce) >> 8 : 0;
            packet.dropped = false;
            packet.waiting = true;
        }
    }
    if ((murmur_epoch_locked || murmur_acquire_count) && ++murmur_lock_fail_count >= MURMUR_LOCK_FAIL_MAX) {
        // In a deep fade that takes no more than damaged packets, and three good ones in a row are rare there.
        // So we search from now on, but still take every packet that fits our count. For the same reason a
        // single damaged packet doesn't end the search around one that fitted.
        if (murmur_epoch_locked) murmur_count_kept = true;
        murmur_epoch_locked = false;
        murmur_acquire_count = 0;
        murmur_lock_fail_count = 0;
    }
    return false;
}
static bool ICACHE_RAM_ATTR MurmurValidatePacketCrc(OTA_Packet_s * const otaPktPtr)
{
#if defined(MURMUR_LINK_DIAGNOSTICS)
    const uint8_t type = otaPktPtr->std.type;
    const uint32_t start = micros();
    // Diagnostic correlation only: fingerprint the wire bytes before decrypting.
    const uint32_t wireHash = MurmurWireHash(otaPktPtr);
#endif
    const bool accepted = MurmurValidatePacketCrcImpl(otaPktPtr);
#if defined(MURMUR_LINK_DIAGNOSTICS)
    MurmurLock lock;
    const uint32_t elapsed = micros() - start;
    if (elapsed > murmur_diagnostics.maxValidationUs)
        murmur_diagnostics.maxValidationUs = elapsed;
    if (type == PACKET_TYPE_RCDATA || type == PACKET_TYPE_DATA) {
        if (accepted) ++murmur_diagnostics.accepted;
        else {
            ++murmur_diagnostics.rejected;
            murmur_diagnostics.lastRejectedHash = wireHash;
        }
    }
#endif
    return accepted;
}
#endif // MURMUR_ENCRYPT
// ================ End MurmurLRS Encryption ================

static_assert(sizeof(OTA_Packet4_s) == OTA4_PACKET_SIZE, "OTA4 packet struct is invalid!");
static_assert(sizeof(OTA_Packet8_s) == OTA8_PACKET_SIZE, "OTA8 packet struct is invalid!");

uint8_t UID[UID_LEN] {};  // "bind phrase" ID
elrsLinkStatistics_t linkStats {};
bool isArmed = false;       // global arming status for other functions
bool OtaIsFullRes;
uint8_t OtaNumChannels;
volatile uint8_t OtaNonce;
uint16_t OtaCrcInitializer;
OtaSwitchMode_e OtaSwitchModeCurrent;

// CRC
static Crc2Byte ota_crc;
ValidatePacketCrc_t OtaValidatePacketCrc;
GeneratePacketCrc_t OtaGeneratePacketCrc;

void OtaUpdateCrcInitFromUid()
{
#if OTA_VERSION_ID > 15
#error "OTA version can't be > 15"
#endif

    OtaCrcInitializer = (UID[4] << 8) | UID[5];

    // shift OTA_VERSION_ID to the high byte to leave room for
    // xor-ing in the nonce in the GenerateCRC and ValidateCRC function
    OtaCrcInitializer ^= (uint16_t)OTA_VERSION_ID << 8;
}

uint32_t OtaGetUidSeed()
{
    return ((uint32_t)UID[2] << 24) + ((uint32_t)UID[3] << 16) +
           ((uint32_t)UID[4] << 8) + (UID[5]^OTA_VERSION_ID);
}

bool OtaUidIsBound(const uint8_t uid[UID_LEN])
{
    return (uid[2] != 0 || uid[3] != 0 || uid[4] != 0 || uid[5] != 0);
}

static inline uint8_t ICACHE_RAM_ATTR HybridWideNonceToSwitchIndex(uint8_t const nonce)
{
    // Returns the sequence (0 to 7, then 0 to 7 rotated left by 1):
    // 0, 1, 2, 3, 4, 5, 6, 7,
    // 1, 2, 3, 4, 5, 6, 7, 0
    // Because telemetry can occur on every 2, 4, 8, 16, 32, 64, 128th packet
    // this makes sure each of the 8 values is sent at least once every 16 packets
    // regardless of the TLM ratio
    // Index 7 also can never fall on a telemetry slot
    return ((nonce & 0b111) + ((nonce >> 3) & 0b1)) % 8;
}

#if defined(TARGET_TX) || defined(UNIT_TEST)

// Current ChannelData generator function being used by TX
PackChannelData_t OtaPackChannelData;
#if defined(DEBUG_RCVR_LINKSTATS)
static uint32_t packetCnt;
#endif

/******** Decimate 11bit to 10bit functions ********/
typedef uint32_t (*Decimate11to10_fn)(uint32_t ch11bit);

static uint32_t ICACHE_RAM_ATTR Decimate11to10_Limit(uint32_t ch11bit)
{
    // Limit 10-bit result to the range CRSF_CHANNEL_VALUE_STD_MIN/MAX
    return CRSF_to_UINT10(constrain(ch11bit, CRSF_CHANNEL_VALUE_STD_MIN, CRSF_CHANNEL_VALUE_STD_MAX));
}

static uint32_t ICACHE_RAM_ATTR Decimate11to10_Div2(uint32_t ch11bit)
{
    // Simple divide-by-2 to discard the bit
    return ch11bit >> 1;
}

/***
 * @brief: Pack 4x 11-bit channel array into 4x 10 bit channel struct
 * @desc: Values are packed little-endianish such that bits A987654321 -> 87654321, 000000A9
 *        which is compatible with the 10-bit CRSF subset RC frame structure (0x17) in
 *        Betaflight, but depends on which decimate function is used if it is legacy or CRSFv3 10-bit
 *        destChannels4x10 must be zeroed before this call, the channels are ORed into it
 ***/
static void ICACHE_RAM_ATTR PackUInt11ToChannels4x10(uint32_t const * const src, OTA_Channels_4x10 * const destChannels4x10, Decimate11to10_fn decimate)
{
    const unsigned DEST_PRECISION = 10; // number of bits for each dest, must be <SRC
    uint8_t *dest = (uint8_t *)destChannels4x10;
    *dest = 0;
    unsigned destShift = 0;
    for (unsigned ch=0; ch<4; ++ch)
    {
        // Convert to DEST_PRECISION value
        unsigned chVal = decimate(src[ch]);

        // Put the low bits in any remaining dest capacity
        *dest++ |= chVal << destShift;

        // Shift the high bits down and place them into the next dest byte
        unsigned srcBitsLeft = DEST_PRECISION - 8 + destShift;
        *dest = chVal >> (DEST_PRECISION - srcBitsLeft);
        // Next dest should be shifted up by the bits consumed
        // if destShift == 8 then everything should reset for another set
        // but this code only expects to do the 4 channels -> 5 bytes evenly
        destShift = srcBitsLeft;
    }
}

static void ICACHE_RAM_ATTR PackChannelDataHybridCommon(OTA_Packet4_s * const ota4, const uint32_t *channelData)
{
    ota4->type = PACKET_TYPE_RCDATA;
#if defined(DEBUG_RCVR_LINKSTATS)
    // Incremental packet counter for verification on the RX side, 32 bits shoved into CH1-CH4
    ota4->dbg_linkstats.packetNum = packetCnt++;
#else
    // CRSF input is 11bit and OTA will carry only 10bit. Discard the Extended Limits (E.Limits)
    // range and use the full 10bits to carry only 998us - 2012us
    PackUInt11ToChannels4x10(&channelData[0], &ota4->rc.ch, &Decimate11to10_Limit);

    // send armed status to receiver
    #if defined(UNIT_TEST)
    ota4->rc.isArmed = CRSF_to_BIT(channelData[4]);
    #else
    ota4->rc.isArmed = isArmed;
    #endif
#endif /* !DEBUG_RCVR_LINKSTATS */
}

/**
 * Hybrid switches packet encoding for sending over the air
 *
 * Analog channels are reduced to 10 bits to allow for switch encoding
 * Switch[0] is sent on every packet.
 * A 3 bit switch index and 3-4 bit value is used to send the remaining switches
 * in a round-robin fashion.
 *
 * Inputs: channelData, stubbornAck
 * Outputs: OTA_Packet4_s, side-effects the sentSwitch value
 */
// The next switch index to send, where 0=AUX2 and 6=AUX8
static uint8_t Hybrid8NextSwitchIndex;
#if defined(UNIT_TEST)
void OtaSetHybrid8NextSwitchIndex(uint8_t idx) { Hybrid8NextSwitchIndex = idx; }
#endif
void ICACHE_RAM_ATTR GenerateChannelDataHybrid8(OTA_Packet_s * const otaPktPtr, const uint32_t *channelData,
                                                bool const stubbornAck)
{
    OTA_Packet4_s * const ota4 = &otaPktPtr->std;
    PackChannelDataHybridCommon(ota4, channelData);

    // Actually send switchIndex - 1 in the packet, to shift down 1-7 (0b111) to 0-6 (0b110)
    // If the two high bits are 0b11, the receiver knows it is the last switch and can use
    // that bit to store data
    uint8_t bitclearedSwitchIndex = Hybrid8NextSwitchIndex;
    uint8_t value;
    // AUX8 is High Resolution 16-pos (4-bit)
    if (bitclearedSwitchIndex == 6)
        value = CRSF_to_N(channelData[6 + 1 + 4], 16);
    else
        value = CRSF_to_SWITCH3b(channelData[bitclearedSwitchIndex + 1 + 4]);

    ota4->rc.switches =
        stubbornAck << 6 |
        // tell the receiver which switch index this is
        bitclearedSwitchIndex << 3 |
        // include the switch value
        value;

    // update the sent value
    Hybrid8NextSwitchIndex = (bitclearedSwitchIndex + 1) % 7;
}

/**
 * Return the OTA value respresentation of the switch contained in ChannelData
 * Switches 1-6 (AUX2-AUX7) are 6 bit
 */
static uint8_t ICACHE_RAM_ATTR HybridWideSwitchToOta(const uint32_t *channelData, uint8_t const switchIdx)
{
    uint16_t ch = channelData[switchIdx + 4];
    ch = CRSF_to_N(ch, 64);
    return ch & 0b111111; // 6-bit
}

/**
 * HybridWide switches packet encoding for sending over the air
 *
 * Analog channels are reduced to 10 bits to allow for switch encoding
 * Switch[0] is sent on every packet.
 * A 6 bit switch value is used to send the remaining switches
 * in a round-robin fashion.
 *
 * Inputs: cchannelData, stubbornAck
 * Outputs: OTA_Packet4_s
 **/
void ICACHE_RAM_ATTR GenerateChannelDataHybridWide(OTA_Packet_s * const otaPktPtr, const uint32_t *channelData,
                                                   bool const stubbornAck)
{
    OTA_Packet4_s * const ota4 = &otaPktPtr->std;
    PackChannelDataHybridCommon(ota4, channelData);

    uint8_t nextSwitchIndex = HybridWideNonceToSwitchIndex(OtaNonce);
    uint8_t value = stubbornAck << 6;
    // There are only 7 switches to round robin through, so the 8th slot is used to send TX power
    if (nextSwitchIndex == 7)
    {
        value |= linkStats.uplink_TX_Power;
    }
    else
    {
        value |= HybridWideSwitchToOta(channelData, nextSwitchIndex + 1);
    }

    ota4->rc.switches = value;
}

static void ICACHE_RAM_ATTR GenerateChannelData8ch12ch(OTA_Packet8_s * const ota8, const uint32_t *channelData, bool const stubbornAck, bool const isHighAux)
{
    // All channel data is 10 bit apart from AUX1 which is 1 bit
    ota8->rc.packetType = PACKET_TYPE_RCDATA;
    ota8->rc.stubbornAck = stubbornAck;
    // uplinkPower has 8 items but only 3 bits, but 0 is 0 power which we never use, shift 1-8 -> 0-7
    ota8->rc.uplinkPower = constrain(linkStats.uplink_TX_Power, 1, 8) - 1;
    ota8->rc.isHighAux = isHighAux;
    // send armed status to receiver
    #if defined(UNIT_TEST)
    ota8->rc.isArmed = CRSF_to_BIT(channelData[4]);
    #else
    ota8->rc.isArmed = isArmed;
    #endif
#if defined(DEBUG_RCVR_LINKSTATS)
    // Incremental packet counter for verification on the RX side, 32 bits shoved into CH1-CH4
    ota8->dbg_linkstats.packetNum = packetCnt++;
#else
    // Sources:
    // 8ch always: low=0 high=4
    // 12ch isHighAux=false: low=0 high=4
    // 12ch isHighAux=true:  low=0 high=8
    // 16ch isHighAux=false: low=0 high=4
    // 16ch isHighAux=true:  low=8 high=12
    uint8_t chSrcLow;
    uint8_t chSrcHigh;
    if (OtaSwitchModeCurrent == smHybridOr16ch)
    {
        // 16ch mode
        if (isHighAux)
        {
            chSrcLow = 8;
            chSrcHigh = 12;
        }
        else
        {
            chSrcLow = 0;
            chSrcHigh = 4;
        }
    }
    else
    {
        chSrcLow = 0;
        chSrcHigh = isHighAux ? 8 : 4;
    }
    PackUInt11ToChannels4x10(&channelData[chSrcLow], &ota8->rc.chLow, &Decimate11to10_Div2);
    PackUInt11ToChannels4x10(&channelData[chSrcHigh], &ota8->rc.chHigh, &Decimate11to10_Div2);
#endif
}

static void ICACHE_RAM_ATTR GenerateChannelData8ch(OTA_Packet_s * const otaPktPtr, const uint32_t *channelData, bool const stubbornAck)
{
    GenerateChannelData8ch12ch((OTA_Packet8_s * const)otaPktPtr, channelData, stubbornAck, false);
}

static bool FullResIsHighAux;
#if defined(UNIT_TEST)
void OtaSetFullResNextChannelSet(bool next) { FullResIsHighAux = next; }
#endif
static void ICACHE_RAM_ATTR GenerateChannelData12ch(OTA_Packet_s * const otaPktPtr, const uint32_t *channelData, bool const stubbornAck)
{
    // Every time this function is called, the opposite high Aux channels are sent
    // This tries to ensure a fair split of high and low aux channels packets even
    // at 1:2 ratio and around sync packets
    GenerateChannelData8ch12ch((OTA_Packet8_s * const)otaPktPtr, channelData, stubbornAck, FullResIsHighAux);
    FullResIsHighAux = !FullResIsHighAux;
}
#endif


#if TARGET_RX || defined(UNIT_TEST)

// Current ChannelData unpacker function being used by RX
UnpackChannelData_t OtaUnpackChannelData;
static bool OtaChannelDataComplete;

#if defined(DEBUG_RCVR_LINKSTATS)
// Sequential PacketID from the TX
uint32_t debugRcvrLinkstatsPacketId;
#else

static void UnpackChannels4x10ToUInt11(OTA_Channels_4x10 const * const srcChannels4x10, uint32_t * const dest)
{
    uint8_t const * const payload = (uint8_t const * const)srcChannels4x10;
    constexpr unsigned numOfChannels = 4;
    constexpr unsigned srcBits = 10;
    constexpr unsigned dstBits = 11;
    constexpr unsigned inputChannelMask = (1 << srcBits) - 1;
    constexpr unsigned precisionShift = dstBits - srcBits;

    // code from BetaFlight rx/crsf.cpp / bitpacker_unpack
    uint8_t bitsMerged = 0;
    uint32_t readValue = 0;
    unsigned readByteIndex = 0;
    for (uint8_t n = 0; n < numOfChannels; n++)
    {
        while (bitsMerged < srcBits)
        {
            uint8_t readByte = payload[readByteIndex++];
            readValue |= ((uint32_t) readByte) << bitsMerged;
            bitsMerged += 8;
        }
        //printf("rv=%x(%x) bm=%u\n", readValue, (readValue & channelMask), bitsMerged);
        dest[n] = (readValue & inputChannelMask) << precisionShift;
        readValue >>= srcBits;
        bitsMerged -= srcBits;
    }
}
#endif /* !DEBUG_RCVR_LINKSTATS */

static void ICACHE_RAM_ATTR UnpackChannelDataHybridCommon(OTA_Packet4_s const * const ota4, uint32_t *channelData)
{
    isArmed = ota4->rc.isArmed;

#if defined(DEBUG_RCVR_LINKSTATS)
    debugRcvrLinkstatsPacketId = ota4->dbg_linkstats.packetNum;
#else
    // The analog channels, encoded as 10bit where 0 = 998us and 1023 = 2012us
    uint32_t rawChannelData[4];
    UnpackChannels4x10ToUInt11(&ota4->rc.ch, rawChannelData);
    // The unpacker simply does a << 1 to convert 10 to 11bit, but Hybrid/Wide modes
    // only pack a subset of the full range CRSF data, so properly expand it
    // This is ~80 bytes less code than passing an 10-to-11 expander fn to the unpacker
    for (unsigned ch=0; ch<4; ++ch)
    {
        channelData[ch] = UINT10_to_CRSF(rawChannelData[ch] >> 1);
    }
    channelData[4] = BIT_to_CRSF(isArmed);
    // Copy the armed flag into CH14/AUX10 for consistency with fullres
    channelData[13] = channelData[4];
#endif
}

/**
 * Hybrid switches decoding of over the air data
 *
 * Hybrid switches uses 10 bits for each analog channel,
 * 2 bits for the low latency switch[0]
 * 3 bits for the round-robin switch index and 2 bits for the value
 *
 * Input: Buffer
 * Output: channelData
 * Returns: stubbornAck bit
 */
bool ICACHE_RAM_ATTR UnpackChannelDataHybridSwitch8(OTA_Packet_s const * const otaPktPtr, uint32_t *channelData)
{
    OTA_Packet4_s const * const ota4 = (OTA_Packet4_s const * const)otaPktPtr;
    UnpackChannelDataHybridCommon(ota4, channelData);

    // The round-robin switch, switchIndex is actually index-1
    // to leave the low bit open for switch 7 (sent as 0b11x)
    // where x is the high bit of switch 7
    const uint8_t switchByte = ota4->rc.switches;
    uint8_t switchIndex = (switchByte & 0b111000) >> 3;
    if (switchIndex >= 6)
    {
        // Because AUX1 (index 0) is the low latency switch, the low bit
        // of the switchIndex can be used as data, and arrives as index "6"
        channelData[11] = N_to_CRSF(switchByte & 0b1111, 15);
    }
    else
    {
        channelData[5+switchIndex] = SWITCH3b_to_CRSF(switchByte & 0b111);
    }

    // stubbornAck bit
    return switchByte & (1 << 6);
}

/**
 * HybridWide switches decoding of over the air data
 *
 * Hybrid switches uses 10 bits for each analog channel,
 * 1 bits for the low latency switch[0]
 * 6 bit for the round-robin switch
 * 1 bit for the stubbornAck
 * depending on TelemetryRatio
 *
 * Output: channelData
 * Returns: stubbornAck bit
 */
bool ICACHE_RAM_ATTR UnpackChannelDataHybridWide(OTA_Packet_s const * const otaPktPtr, uint32_t *channelData)
{
    OTA_Packet4_s const * const ota4 = (OTA_Packet4_s const * const)otaPktPtr;
    UnpackChannelDataHybridCommon(ota4, channelData);

    // The round-robin switch, 6-7 bits with the switch index implied by the nonce
    const uint8_t switchByte = ota4->rc.switches;
    uint8_t nonce = OtaNonce;
#if defined(MURMUR_ENCRYPT)
    // Go by the slot the packet was sent in. After a signal loss it can be the one before ours.
    nonce -= murmur_candidate_nonce_offset;
#endif
    uint8_t switchIndex = HybridWideNonceToSwitchIndex(nonce);
    bool stubbornAck = (switchByte & 0b01000000) >> 6;
    if (switchIndex == 7)
    {
        linkStats.uplink_TX_Power = switchByte & 0b111111;
    }
    else
    {
        uint16_t switchValue = switchByte & 0b111111; // 6-bit
        channelData[5 + switchIndex] = N_to_CRSF(switchValue, 63);
    }

    return stubbornAck;
}

bool ICACHE_RAM_ATTR UnpackChannelData8ch(OTA_Packet_s const * const otaPktPtr, uint32_t *channelData)
{
    OTA_Packet8_s const * const ota8 = (OTA_Packet8_s const * const)otaPktPtr;

    isArmed = ota8->rc.isArmed;

#if defined(DEBUG_RCVR_LINKSTATS)
    debugRcvrLinkstatsPacketId = ota8->dbg_linkstats.packetNum;
#else
    uint8_t chDstLow;
    uint8_t chDstHigh;
    if (OtaSwitchModeCurrent == smHybridOr16ch)
    {
        if (ota8->rc.isHighAux)
        {
            chDstLow = 8;
            chDstHigh = 12;
        }
        else
        {
            chDstLow = 0;
            chDstHigh = 4;
        }
        // Nowhere to put Arm status, CH17 in future CRSF versions?
    }
    else
    {
        chDstLow = 0;
        chDstHigh = (ota8->rc.isHighAux) ? 8 : 4;
        if (ota8->rc.isHighAux)
        {
            OtaNumChannels = 12;
        }
        // For 8ch and 12ch mode, Arm status is placed in CH14/AUX10 just like non-fullres
        channelData[13] = BIT_to_CRSF(isArmed);
    }

    // Analog channels packed 10bit covering the entire CRSF extended range (i.e. not just 988-2012)
    // ** Different than the 10bit encoding in Hybrid/Wide mode **
    UnpackChannels4x10ToUInt11(&ota8->rc.chLow, &channelData[chDstLow]);
    UnpackChannels4x10ToUInt11(&ota8->rc.chHigh, &channelData[chDstHigh]);
#endif
    // Restore the uplink_TX_Power range 0-7 -> 1-8
    linkStats.uplink_TX_Power = constrain(ota8->rc.uplinkPower + 1, 1, 8);
    return ota8->rc.stubbornAck;
}

void OtaResetChannelDataComplete()
{
    OtaChannelDataComplete = false;
}

/**
 * @brief True if the current packet mode carries this channel (0-based)
 * Hybrid/Wide and full res 12ch carry CH1-12, full res 8ch CH1-8, full res 16ch CH1-16
 */
bool OtaIsChannelInCurrentMode(uint8_t channel)
{
    // Every mode except full res 16ch also puts the arm status in CH14 (AUX10)
    return channel < OtaNumChannels || channel == 13;
}

bool ICACHE_RAM_ATTR OtaIsChannelDataComplete(uint32_t const *channelData)
{
#if defined(DEBUG_RCVR_LINKSTATS)
    (void)channelData;
    OtaChannelDataComplete = true;
    return true;
#else
    if (!OtaChannelDataComplete) {
        for (uint8_t ch = 0; ch < OtaNumChannels; ++ch)
        {
            if (channelData[ch] == CRSF_CHANNEL_VALUE_UNSET)
            {
                return false;
            }
        }

        OtaChannelDataComplete = true;
    }
    return OtaChannelDataComplete;
#endif
}
#endif

bool ICACHE_RAM_ATTR ValidatePacketCrcFull(OTA_Packet_s * const otaPktPtr)
{
    uint16_t nonceValidator = (otaPktPtr->std.type == PACKET_TYPE_SYNC) ? 0 : OtaNonce;
    uint16_t const calculatedCRC =
        ota_crc.calc((uint8_t*)otaPktPtr, OTA8_CRC_CALC_LEN, OtaCrcInitializer ^ nonceValidator);
    return otaPktPtr->full.crc == calculatedCRC;
}

bool ICACHE_RAM_ATTR ValidatePacketCrcStd(OTA_Packet_s * const otaPktPtr)
{
    uint16_t const inCRC = ((uint16_t)otaPktPtr->std.crcHigh << 8) + otaPktPtr->std.crcLow;

    // Zero the crcHigh bits, as the CRC is calculated before it is ORed in
    otaPktPtr->std.crcHigh = 0;

    uint16_t nonceValidator = (otaPktPtr->std.type == PACKET_TYPE_SYNC) ? 0 : OtaNonce;
    uint16_t const calculatedCRC =
        ota_crc.calc((uint8_t*)otaPktPtr, OTA4_CRC_CALC_LEN, OtaCrcInitializer ^ nonceValidator);

    return inCRC == calculatedCRC;
}

void ICACHE_RAM_ATTR GeneratePacketCrcFull(OTA_Packet_s * const otaPktPtr)
{
    uint16_t nonceValidator = (otaPktPtr->std.type == PACKET_TYPE_SYNC) ? 0 : OtaNonce;
    otaPktPtr->full.crc = ota_crc.calc((uint8_t*)otaPktPtr, OTA8_CRC_CALC_LEN, OtaCrcInitializer ^ nonceValidator);
}

void ICACHE_RAM_ATTR GeneratePacketCrcStd(OTA_Packet_s * const otaPktPtr)
{
    uint16_t nonceValidator = (otaPktPtr->std.type == PACKET_TYPE_SYNC) ? 0 : OtaNonce;
    uint16_t crc = ota_crc.calc((uint8_t*)otaPktPtr, OTA4_CRC_CALC_LEN, OtaCrcInitializer ^ nonceValidator);
    otaPktPtr->std.crcHigh = (crc >> 8);
    otaPktPtr->std.crcLow  = crc;
}

void OtaUpdateSerializers(OtaSwitchMode_e const switchMode, uint8_t packetSize)
{
    OtaIsFullRes = (packetSize == OTA8_PACKET_SIZE);
    if (OtaIsFullRes)
    {
        OtaValidatePacketCrc = &ValidatePacketCrcFull;
        OtaGeneratePacketCrc = &GeneratePacketCrcFull;
        ota_crc.init(16, ELRS_CRC16_POLY);

        #if defined(TARGET_TX) || defined(UNIT_TEST)
        if (switchMode == smWideOr8ch)
            OtaPackChannelData = &GenerateChannelData8ch;
        else
            OtaPackChannelData = &GenerateChannelData12ch;
        #endif
        #if defined(TARGET_RX) || defined(UNIT_TEST)
        OtaUnpackChannelData = &UnpackChannelData8ch;
        #endif

        switch (switchMode)
        {
        case smWideOr8ch:
            OtaNumChannels = 8;
            break;
        case sm12ch:
            OtaNumChannels = 12;
            break;
        case smHybridOr16ch:
            OtaNumChannels = 16;
            break;
        }
    } // is8ch
    else
    {
        OtaValidatePacketCrc = &ValidatePacketCrcStd;
        OtaGeneratePacketCrc = &GeneratePacketCrcStd;
        ota_crc.init(14, ELRS_CRC14_POLY);

        if (switchMode == smWideOr8ch)
        {
            #if defined(TARGET_TX) || defined(UNIT_TEST)
            OtaPackChannelData = &GenerateChannelDataHybridWide;
            #endif
            #if defined(TARGET_RX) || defined(UNIT_TEST)
            OtaUnpackChannelData = &UnpackChannelDataHybridWide;
            #endif
        } // !is8ch and smWideOr8ch
        else
        {
            #if defined(TARGET_TX) || defined(UNIT_TEST)
            OtaPackChannelData = &GenerateChannelDataHybrid8;
            #endif
            #if defined(TARGET_RX) || defined(UNIT_TEST)
            OtaUnpackChannelData = &UnpackChannelDataHybridSwitch8;
            #endif
        } // !is8ch and smHybridOr16ch
        OtaNumChannels = 12;
    }

    OtaSwitchModeCurrent = switchMode;

#if defined(MURMUR_ENCRYPT)
    OriginalValidateCrc = OtaValidatePacketCrc;
    OriginalGenerateCrc = OtaGeneratePacketCrc;
    OtaValidatePacketCrc = &MurmurValidatePacketCrc;
    OtaGeneratePacketCrc = &MurmurGeneratePacketCrc;
#endif
}

void OtaPackAirportData(OTA_Packet_s * const otaPktPtr, FIFO<AP_MAX_BUF_LEN> *inputBuffer)
{
    otaPktPtr->std.type = PACKET_TYPE_DATA;

    inputBuffer->lock();
    uint8_t count = inputBuffer->size();
    if (OtaIsFullRes)
    {
        count = std::min(count, (uint8_t)ELRS8_DATA_DL_BYTES_PER_CALL);
        otaPktPtr->full.airport.count = count;
        inputBuffer->popBytes(otaPktPtr->full.airport.payload, count);
    }
    else
    {
        count = std::min(count, (uint8_t)ELRS4_DATA_DL_BYTES_PER_CALL);
        otaPktPtr->std.airport.count = count;
        inputBuffer->popBytes(otaPktPtr->std.airport.payload, count);
    }
    inputBuffer->unlock();
}

void OtaUnpackAirportData(OTA_Packet_s const * const otaPktPtr, FIFO<AP_MAX_BUF_LEN> *outputBuffer)
{
    if (OtaIsFullRes)
    {
        // count comes off the air and its 5 bits can exceed the payload size
        const uint8_t count = std::min((uint8_t)otaPktPtr->full.airport.count, (uint8_t)sizeof(otaPktPtr->full.airport.payload));
        outputBuffer->atomicPushBytes(otaPktPtr->full.airport.payload, count);
    }
    else
    {
        // count comes off the air and its 6 bits can exceed the payload size
        const uint8_t count = std::min((uint8_t)otaPktPtr->std.airport.count, (uint8_t)sizeof(otaPktPtr->std.airport.payload));
        outputBuffer->atomicPushBytes(otaPktPtr->std.airport.payload, count);
    }
}
