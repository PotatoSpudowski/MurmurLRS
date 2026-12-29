// One ExpressLRS endpoint (TX or RX) for the link simulator.
//
// Production code linked into every endpoint, unmodified:
//   lib/OTA        channel packing, CRC, and with MURMUR_ENCRYPT the MurmurLRS
//                  encryption, counter/epoch acquisition, replay window and
//                  session packet hooks
//   lib/MurmurLink, lib/MurmurSession, lib/MurmurEncrypt, lib/CRC
//
// Modelled in this file: the parts of src/src/tx_main.cpp and src/src/rx_main.cpp
// that decide what goes out in each slot and when the receiver gives up. Each rule
// names the firmware function it follows. Things not modelled: PFD timing drift,
// a search through more than two packet rates, dynamic power and
// MSP/MAVLink data. DVDA needs nothing extra here: every slot carries a freshly
// encrypted RC packet. Gemini: the TX sends one packet on both radios; the RX
// sends two telemetry packets or one on both radios, as rx_main.cpp
// GenerateOtaDataDl() does for the source tree being built.
//
// Build twice per firmware: -DSIM_TX or -DSIM_RX, with or without MURMUR_ENCRYPT.
#include "endpoint_api.h"
#include "common.h"
#include "crsf_protocol.h"
#include "OTA.h"
#include <cstring>
#include <algorithm>

#define EXPORT extern "C" __attribute__((visibility("default")))

#if defined(MURMUR_ENCRYPT)
extern void MurmurTrackNonce();
extern void MurmurResetCounter();
extern void MurmurResyncCounter(uint32_t) __attribute__((weak)); // absent in older firmware
extern bool MurmurSessionChanged() __attribute__((weak)); // absent in older firmware
extern bool MurmurNeedsTelemetry() __attribute__((weak)); // these five are absent in older firmware
extern bool MurmurSeveralReceivers() __attribute__((weak));
extern bool MurmurHasJustStarted() __attribute__((weak));
extern bool MurmurCompany() __attribute__((weak));
extern bool MurmurKeyIsShared() __attribute__((weak));
extern void MurmurSyncNonce();
extern bool MurmurNonceAligned() __attribute__((weak)); // absent in older firmware
extern bool MurmurOutOfStep() __attribute__((weak)); // absent in older firmware
#endif

// common.cpp is not linked (it pulls in radio drivers); OTA.cpp needs this on RX.
uint32_t ChannelData[CRSF_NUM_CHANNELS];
void ChannelDataReset()
{
    for (auto &ch : ChannelData) ch = CRSF_CHANNEL_VALUE_UNSET;
}

namespace {

EpConfig cfg;
EpConfig alt;                     // second air rate (stress tests), valid when have_alt
bool have_alt;
EpStatus st;
uint32_t now_ms, lost_ms;
uint8_t tlm_denom = 1;            // ExpressLRS_currTlmDenom
uint8_t usual_denom;              // usualTlmDenom, 0 with older firmware
connectionState_e state = disconnected;
uint8_t fhss_index;               // FHSSgetCurrIndex()
uint16_t fhss_seq_len;            // 256 with 4 or 8 channels
uint64_t rng_state, rng_boot;
bool last_ready;
bool slot_is_free;                // the telemetry slot is left to another receiver
bool saving;                      // in config.Commit(): main loop blocked, radio idle
uint32_t save_since;
uint8_t saved_rate;               // config.GetRate() or GetRateInitialIdx(): in flash, so it survives a reboot

// TX
uint32_t tx_channels[CRSF_NUM_CHANNELS];
uint32_t sync_last_sent;          // SyncPacketLastSent
uint8_t sync_slot, sync_nonce;    // syncSlot and syncNonce in SendRCdataToRF()
uint8_t sync_spam;                // syncSpamCounter
uint32_t last_tlm_ms;             // LastTLMpacketRecv_Ms
bool tx_listening;                // TelemetryRcvPhase == ttrpExpectingTelem
bool rate_pending;                // WantedRate() != current rate, waiting for the spam to end
bool rate_unsaved;                // config.IsModified()
constexpr uint8_t kNoRate = 0xFF;
uint8_t left_rate;                // leftRate in SetRFLinkRate()
uint8_t left_nonce;               // leftNonce
uint32_t left_ms;                 // leftMs
uint8_t waiting_rate;             // waitingRate: picked in the menu when the RX could miss the change
uint8_t last_picked;              // lastPicked in CheckWaitingRate()
uint32_t uart_connected_ms;       // UartConnected_Ms: when the TX started to send
uint32_t no_answer_since;         // NoAnswerSince_Ms
bool rx_answered;                 // rxAnswered
uint8_t sync_spam_after;          // syncSpamCounterAfterRateChange
bool tlm_since_rate_change;       // tlmSinceRateChange
#if defined(SIM_TX_SYNC_BURST)
constexpr bool kSpamUntilTlm = true;
#else
constexpr bool kSpamUntilTlm = false; // stock, and MurmurLRS before tlmSinceRateChange
#endif
constexpr uint8_t kSpamAfter = kSpamUntilTlm ? 40 : 10; // syncSpamAmountAfterRateChange
#if defined(SIM_TX_LONG_ANNOUNCE)
constexpr bool kLongAnnounce = true;
#else
constexpr bool kLongAnnounce = false; // stock, and MurmurLRS before SyncSpamAmountBeforeChange()
#endif
#if defined(SIM_TX_SPAM_SLOT3)
constexpr uint8_t kSecondSpamSlot = 3;
#else
constexpr uint8_t kSecondSpamSlot = 2; // stock, and MurmurLRS before secondSpamSlot. Telemetry at 1:2
#endif
#if defined(SIM_TX_COUNT_AWAY)
constexpr bool kCountAway = true;
#else
constexpr bool kCountAway = false; // stock, and MurmurLRS before leftRate: the count starts at 0 on every rate
#endif

// RX
bool timer_running;
uint32_t last_valid_ms;           // LastValidPacket
uint32_t tentative_ms;            // murmurTentativeMillis
uint32_t last_sync_ms;            // LastSyncPacket
uint32_t last_fragment_ms;        // murmurFragmentMillis
uint8_t lq_bits[13];              // LQCalc over the last 100 slots
uint8_t lq_pos;
bool lq_current;
bool model_match;
WORD_ALIGNED_ATTR OTA_Packet_s gemini_pkt;
bool gemini_pending;
bool rate_next;                   // ExpressLRS_nextAirRateIndex != current
bool rf_locked;                   // LockRFmode: set on the first connection (lock-on-first-connection)
uint32_t rf_last_cycled;          // RFmodeLastCycled
uint8_t rf_multiplier;            // RFmodeCycleMultiplier
uint8_t locked_rate;              // murmurLockedRate: the rate of the last connection
bool rate_moved;                  // murmurAltRate != murmurLockedRate: the TX may be on the other rate
bool alt_is_old;                  // murmurAltIsOld
uint32_t got_connection_ms;       // GotConnectionMillis
uint32_t alt_since;               // murmurAltSince
uint8_t seen_rate;                // murmurSeenRate
bool counting_boots;              // config.GetPowerOnCounter() != 0: from boot to the first SYNC, or 2 s
uint32_t boot_ms;
bool save_pending;                // config.IsModified()
#if defined(SIM_RX_KEEPS_LINK)
constexpr bool kKeepsLink = true;
#else
constexpr bool kKeepsLink = false; // stock, and MurmurLRS without murmurSaveTentative()
#endif
#if defined(SIM_RX_TENTATIVE_STAYS)
constexpr bool kTentativeStays = true;
#else
constexpr bool kTentativeStays = false; // cycleRfMode() leaves the rate while the session is being keyed
#endif
#if defined(SIM_RX_NEEDS_NEW_DATA)
constexpr bool kNeedsNewData = true;
#else
constexpr bool kNeedsNewData = false; // MurmurLRS before murmurTentativeMillis: data from before the SYNC will do
#endif
#if !defined(SIM_RX_OLD_RATE_MEMORY)
#define SIM_RX_OLD_RATE_MEMORY 0 // murmurOldRateMemory; MurmurLRS without it forgets the old rate at once
#endif
#if !defined(SIM_RX_MIN_RATE_WAIT)
#define SIM_RX_MIN_RATE_WAIT 0 // murmurMinRateWait; 0 for MurmurLRS without it
#endif
#if !defined(SIM_RX_HEARD_WAIT)
#define SIM_RX_HEARD_WAIT 0 // murmurHeardWait; 0 for stock and for MurmurLRS without it
#endif
bool heard;                       // murmurHeard

bool rng(void *, uint8_t out[16])
{
    // Simulation only: a splitmix64 stream, distinct per endpoint and boot.
    for (int i = 0; i < 16; i += 8) {
        uint64_t z = (rng_state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        z ^= z >> 31;
        memcpy(out + i, &z, 8);
    }
    return true;
}

bool session_ready()
{
#if defined(MURMUR_ENCRYPT)
    return MurmurSessionReady();
#else
    return true;
#endif
}

// Whether an exchange of the keys needs telemetry at 1:2
bool needs_telemetry()
{
#if defined(MURMUR_ENCRYPT)
    if (MurmurNeedsTelemetry) return MurmurNeedsTelemetry();
#endif
    return !session_ready();
}

void track_session()
{
    const bool ready = session_ready();
    if (ready && !last_ready) ++st.sessions;
    if (!ready && last_ready) ++st.key_drops;
    last_ready = ready;
}

bool on_sync_channel() { return fhss_index % cfg.fhss_channels == 0; }

// Physical channel for a sequence position. As in FHSSv2/stock FHSS, every block of
// fhss_channels positions starts on the sync channel and visits each other channel
// once; the order inside a block is a fixed permutation (not the keyed one).
int physical_channel(uint8_t index)
{
    const int n = cfg.fhss_channels, pos = index % n;
    // Use a step coprime to the block length, including n=36 and n=71.
    const int step = (n - 1) % 7 ? 7 : (n - 1) % 5 ? 5 : 1;
    return pos == 0 ? 0 : 1 + ((pos - 1) * step + (index / n) * 13) % (n - 1);
}

void nonce_advance()
{
    OtaNonce++;
#if defined(MURMUR_ENCRYPT)
    MurmurTrackNonce();
#endif
    // TXdoneISR()/HandleFHSS(): hop when the new slot starts a hop period.
    if (OtaNonce % cfg.hop_interval == 0)
        fhss_index = (fhss_index + 1) % fhss_seq_len;
}

// SetRFLinkRate(): swap the current rate parameters with the alternative ones.
void apply_alt_rate()
{
    EpConfig next = cfg;
    next.interval_us = alt.interval_us;
    next.hop_interval = alt.hop_interval;
    next.packet_size = alt.packet_size;
    next.tlm_default = alt.tlm_default;
    next.rate_enum = alt.rate_enum;
    next.fhss_channels = alt.fhss_channels;
    next.switch_mode = alt.switch_mode;
    next.disconnect_ms = alt.disconnect_ms;
    next.rx_lock_ms = alt.rx_lock_ms;
    next.sync_disconnected_ms = alt.sync_disconnected_ms;
    next.sync_connected_ms = alt.sync_connected_ms;
    alt = cfg;
    cfg = next;
    fhss_seq_len = (256 / cfg.fhss_channels) * cfg.fhss_channels;
    OtaUpdateSerializers((OtaSwitchMode_e)cfg.switch_mode, cfg.packet_size);
}

void start_save()
{
    saving = true;
    save_since = now_ms;
}

// ----------------------------------------------------------------- TX model
#if defined(SIM_TX)
uint8_t ratio_value(uint8_t e) { return e == TLM_RATIO_NO_TLM ? 1 : 1 << (8 + TLM_RATIO_NO_TLM - e); }

// tx_main.cpp UpdateTlmRatioEffective(), including the MurmurLRS override.
uint8_t update_tlm_ratio()
{
    uint8_t ratio = cfg.tlm_configured;
    if (ratio == TLM_RATIO_STD || ratio == TLM_RATIO_DISARMED) ratio = cfg.tlm_default;
    bool faster = false; // than before, without the extra slots
#if defined(MURMUR_ENCRYPT)
    if (ratio == TLM_RATIO_NO_TLM || (uint32_t)ratio_value(ratio) * cfg.interval_us > 500000)
        ratio = TLM_RATIO_1_16;
    if (MurmurHasJustStarted) {
        faster = usual_denom > ratio_value(ratio);
        usual_denom = ratio_value(ratio);
        const bool silent = sync_last_sent - last_tlm_ms > 2U * usual_denom * cfg.interval_us / 1000U;
        if (MurmurSeveralReceivers() || MurmurHasJustStarted()) ratio = std::max<uint8_t>(MurmurHasJustStarted() ? TLM_RATIO_1_8 : TLM_RATIO_1_16, std::min<uint8_t>(ratio + 1, TLM_RATIO_1_2));
        else if (ratio < TLM_RATIO_1_16 && silent) ++ratio;
    }
    if (needs_telemetry()) ratio = TLM_RATIO_1_2;
#endif
    const uint8_t denom = ratio_value(ratio);
    if (!usual_denom) faster = tlm_denom > denom;
    if (state == connected && faster) last_tlm_ms = sync_last_sent;
    tlm_denom = denom;
    return ratio;
}

// tx_main.cpp UpdateConnectDisconnectStatus()
void update_connection()
{
    const uint32_t timeout = std::max<uint32_t>(512U, (uint32_t)std::max(tlm_denom, usual_denom) * cfg.interval_us / (1000U / 5)) + 2U;
    if (last_tlm_ms && now_ms - last_tlm_ms <= timeout) state = connected;
    else if (state == connected) state = disconnected;
}

// tx_main.cpp RxMayMissRateChange()
bool rx_may_miss_rate_change()
{
#if defined(SIM_TX_WAITS_FOR_RX)
    const EpConfig &saved = cfg.rate_enum == saved_rate ? cfg : alt;
    return !last_tlm_ms && now_ms - uart_connected_ms < SIM_TX_WAITS_FOR_RX * (uint32_t)saved.disconnect_ms;
#else
    return false; // stock, and MurmurLRS before waitingRate
#endif
}

// tx_main.cpp SetSyncSpam() after a rate change
void announce_rate()
{
    rate_pending = true;
    sync_spam = 3;
    if (kLongAnnounce) { // SyncSpamAmountBeforeChange()
        const uint32_t hop_cycle = alt.fhss_channels * alt.hop_interval * alt.interval_us;
        const uint32_t slots_per_sync = tlm_denom == 2 && kSecondSpamSlot == 2 ? cfg.hop_interval : 2;
        const uint32_t after_first = std::min<uint32_t>(120000, hop_cycle) / (slots_per_sync * cfg.interval_us);
        sync_spam = std::min<uint32_t>(std::max<uint32_t>(1 + after_first, 3), 10);
    }
    sync_spam_after = kSpamAfter;
}

// tx_main.cpp CheckWaitingRate(): go to the picked rate, and look for the RX on both in turns until it answers.
void check_waiting_rate()
{
#if defined(SIM_TX_LOOK_MS)
    if (waiting_rate == kNoRate) {
        last_picked = kNoRate;
        return;
    }
    if (rate_pending) return;
    const bool is_there = waiting_rate == cfg.rate_enum;
    const bool no_answer = now_ms - no_answer_since > std::max<uint32_t>(SIM_TX_LOOK_MS, SIM_TX_LOOK_SLOTS * cfg.interval_us / 1000);
    const bool answering = rx_answered && !no_answer;
    if (rx_may_miss_rate_change() ? is_there && rx_answered && session_ready() : is_there || last_tlm_ms || !answering) {
        rate_unsaved = waiting_rate != saved_rate; // SavePacketRate()
        if (!is_there) announce_rate();
        else if (rate_unsaved) sync_spam = 3;
        waiting_rate = kNoRate;
        return;
    }
    uint8_t next = cfg.rate_enum;
    if (!answering && (next != saved_rate || !session_ready())) {
        if (waiting_rate != last_picked) next = waiting_rate;
        else if (no_answer) next = next == saved_rate ? waiting_rate : saved_rate;
    }
    last_picked = waiting_rate;
    if (next != cfg.rate_enum) announce_rate();
#endif
}

// tx_main.cpp SendRCdataToRF()
int send_rc(uint8_t *buf)
{
    WORD_ALIGNED_ATTR OTA_Packet_s pkt = {};
    uint32_t interval = state == connected ? cfg.sync_connected_ms : cfg.sync_disconnected_ms;
#if defined(SIM_TX_SYNC_OVERDUE)
    const uint32_t spare = slot_is_free ? tlm_denom * cfg.interval_us / 1000U : 0;
    if (now_ms - last_tlm_ms > spare + (uint32_t)tlm_denom * cfg.interval_us * SIM_TX_SYNC_OVERDUE) interval = cfg.sync_disconnected_ms;
#endif
#if defined(MURMUR_ENCRYPT)
    const bool company = MurmurCompany && MurmurCompany();
    if (company) interval = cfg.sync_disconnected_ms;
    const bool skip = MurmurKeyIsShared && MurmurKeyIsShared() && (uint8_t)(OtaNonce - sync_nonce) == 16;
#else
    const bool company = false, skip = false;
#endif
    const uint8_t nonce_hop = OtaNonce % cfg.hop_interval;
    // syncSpamCounter, or syncSpamCounterAfterRateChange on the sync channel.
    const bool spam = (sync_spam || (sync_spam_after && on_sync_channel())) && (nonce_hop == 1 || nonce_hop == kSecondSpamSlot);
    if (spam || (!skip && sync_slot / 2 <= nonce_hop && now_ms - sync_last_sent > interval && on_sync_channel())) {
        // GenerateSyncPacketData(): while spamming, announce the configured rate.
        const uint8_t rate = sync_spam && rate_pending ? alt.rate_enum : cfg.rate_enum;
        if (sync_spam) --sync_spam;
        if (sync_spam_after && rate == cfg.rate_enum) {
            --sync_spam_after;
            // connected again after the change
            if (state == connected && (tlm_since_rate_change || !kSpamUntilTlm)) sync_spam_after = 0;
        }
        if (spam) sync_slot = 0;
        pkt.std.type = PACKET_TYPE_SYNC;
        OTA_Sync_s *sync = OtaIsFullRes ? &pkt.full.sync.sync : &pkt.std.sync;
        sync_last_sent = now_ms;
        const uint8_t ratio = update_tlm_ratio();
        sync->fhssIndex = fhss_index;
        sync->nonce = OtaNonce;
        sync->rfRateEnum = rate;
        sync->switchEncMode = cfg.switch_mode & 1;
        sync->switchEncMode12 = cfg.switch_mode >> 1;
        sync->newTlmRatio = ratio - TLM_RATIO_NO_TLM;
        sync->UID4 = UID[4];
        sync->UID5 = UID[5];
        if (!spam) {
            sync_slot = (company ? (nonce_hop + 1) * 2 : sync_slot + 1) % (cfg.hop_interval * 2);
            sync_nonce = OtaNonce;
        }
        ++st.sent_sync;
    }
#if defined(MURMUR_ENCRYPT)
    else if (MurmurPrepareSessionPacket(&pkt)) {
        ++st.sent_session;
    }
#endif
    else {
        OtaPackChannelData(&pkt, tx_channels, false);
        ++st.sent_rc;
    }
    OtaGeneratePacketCrc(&pkt);
    memcpy(buf, &pkt, cfg.packet_size);
    return cfg.packet_size;
}

// tx_main.cpp ProcessDownlinkPacket()
bool tx_receive(OTA_Packet_s *pkt)
{
    if (!OtaValidatePacketCrc(pkt)) { ++st.recv_bad; return false; }
    ++st.recv_ok;
#if defined(MURMUR_ENCRYPT)
    if (pkt->std.type == PACKET_TYPE_SESSION) {
        no_answer_since = now_ms;
        rx_answered = true;
        return true;
    }
#endif
    last_tlm_ms = now_ms;
    tlm_since_rate_change = true;
    return true;
}
#endif

// ----------------------------------------------------------------- RX model
#if defined(SIM_RX)
void lq_reset() { memset(lq_bits, 0, sizeof(lq_bits)); lq_current = false; }
unsigned lq_count()
{
    unsigned n = 0;
    for (unsigned i = 0; i < 100; ++i) n += (lq_bits[i / 8] >> (i % 8)) & 1;
    return n;
}

// rx_main.cpp LostConnection()
void lost_connection()
{
    if (state == disconnected) return;
    if (state == connected) {
        seen_rate = UINT8_MAX;
        if ((int32_t)(last_valid_ms - got_connection_ms) > SIM_RX_OLD_RATE_MEMORY) rate_moved = false;
    }
    state = disconnected;
    timer_running = false;
    lost_ms = now_ms;
    ++st.lost_connections;
    lq_reset();
    OtaResetChannelDataComplete(); // no RC out until every channel has arrived again
#if defined(MURMUR_ENCRYPT)
    MurmurResetCounter();
#endif
}

// config.SetRateInitialIdx()
void set_saved_rate(uint8_t rate)
{
    save_pending |= rate != saved_rate;
    saved_rate = rate;
}

// rx_main.cpp TentativeConnection()
void tentative_connection()
{
    state = tentative;
    tentative_ms = now_ms;
    ChannelDataReset();
    OtaResetChannelDataComplete();
    timer_running = true;
    rf_last_cycled = now_ms; // give another 3 sec for lock to occur
    set_saved_rate(rate_next ? alt.rate_enum : cfg.rate_enum);
    save_pending |= counting_boots; // SetPowerOnCounter(0)
    counting_boots = false;
}

#if defined(SIM_RX_SYNC_GUARD)
// rx_main.cpp murmurLinkProven()
bool link_proven() { return state != disconnected && MurmurNonceAligned() && now_ms - last_valid_ms < 500; }
#endif

// rx_main.cpp ProcessRfPacket_SYNC()
void process_sync(const OTA_Sync_s *sync)
{
    if (sync->UID4 != UID[4]) return;
    if ((sync->UID5 & ~MODELMATCH_MASK) != (UID[5] & ~MODELMATCH_MASK)) return;
    // Only the two configured rates exist here; another one would be an error.
    if (sync->rfRateEnum != cfg.rate_enum && !(have_alt && sync->rfRateEnum == alt.rate_enum)) { ++st.recv_bad; return; }
#if defined(SIM_RX_SYNC_GUARD)
    if (link_proven() && (sync->nonce != OtaNonce || sync->fhssIndex != fhss_index)) return;
#endif
    last_sync_ms = now_ms;
    // ExpressLRS_nextAirRateIndex: loop() switches when it differs from the current rate.
    rate_next = sync->rfRateEnum != cfg.rate_enum;
    const uint8_t ratio = sync->newTlmRatio + TLM_RATIO_NO_TLM;
    tlm_denom = ratio == TLM_RATIO_NO_TLM ? 1 : 1 << (8 + TLM_RATIO_NO_TLM - ratio);
    const bool matched = sync->UID5 == UID[5];
    if (state == disconnected || OtaNonce != sync->nonce || fhss_index != sync->fhssIndex || model_match != matched) {
        fhss_index = sync->fhssIndex;
        const bool was_disconnected = state == disconnected;
        OtaNonce = sync->nonce;
#if defined(MURMUR_ENCRYPT)
        if (was_disconnected && MurmurResyncCounter)
            MurmurResyncCounter((uint32_t)((uint64_t)(now_ms - lost_ms) * 1000 / cfg.interval_us));
        else if (was_disconnected) MurmurResetCounter();
        else MurmurSyncNonce();
#endif
        tentative_connection();
        model_match = matched;
    }
}

// rx_main.cpp ProcessRFPacket()
bool rx_receive(OTA_Packet_s *pkt)
{
    if (!OtaValidatePacketCrc(pkt)) { ++st.recv_bad; return false; }
    ++st.recv_ok;
    rf_multiplier = 10; // RFmodeCycleMultiplierSlow: a packet at this rate
#if defined(MURMUR_ENCRYPT)
    // CRC-only SYNC/fragments cannot postpone control-link failsafe.
    if (pkt->std.type == PACKET_TYPE_RCDATA || pkt->std.type == PACKET_TYPE_DATA)
#endif
        last_valid_ms = now_ms;
    lq_current = true;
    switch (pkt->std.type) {
    case PACKET_TYPE_RCDATA: // ProcessRfPacket_RC()
        if (state != connected) break;
        OtaUnpackChannelData(pkt, ChannelData);
        if (model_match && OtaIsChannelDataComplete(ChannelData)) {
            ++st.rc_frames;
            st.last_rc_ms = now_ms;
            for (int i = 0; i < 16; ++i) st.channels[i] = ChannelData[i];
        }
        break;
    case PACKET_TYPE_SYNC:
        process_sync(OtaIsFullRes ? &pkt->full.sync.sync : &pkt->std.sync);
        break;
    default:
        break;
    }
    return true;
}

// rx_main.cpp HandleSendDataDl()
int send_tlm(uint8_t *buf)
{
    if (state == disconnected || tlm_denom == 1 || OtaNonce % tlm_denom != 0) return 0;
#if defined(SIM_RX_ID)
    slot_is_free = !MurmurUseTelemetrySlot(tlm_denom);
    if (slot_is_free) return 0;
#endif
    WORD_ALIGNED_ATTR OTA_Packet_s pkt = {};
    bool gemini = false;
#if defined(MURMUR_ENCRYPT)
    if (MurmurPrepareSessionPacket(&pkt)) ++st.sent_session;
    else
#endif
    {
        pkt.std.type = PACKET_TYPE_LINKSTATS;
        ++st.sent_tlm;
        // GenerateOtaDataDl(): in Gemini each radio carries half of a span buffer,
        // unless OTA.h says to send one packet on both (OTA_GEMINI_SPLIT_DL 0).
#if !defined(OTA_GEMINI_SPLIT_DL)
#define OTA_GEMINI_SPLIT_DL 1
#endif
        if (cfg.gemini && OTA_GEMINI_SPLIT_DL) {
            gemini = true;
            gemini_pkt = pkt;
            reinterpret_cast<uint8_t *>(&gemini_pkt)[2] ^= 0x5A;
        }
    }
    OtaGeneratePacketCrc(&pkt);
    if (gemini) OtaGeneratePacketCrc(&gemini_pkt);
    gemini_pending = gemini;
    memcpy(buf, &pkt, cfg.packet_size);
    return cfg.packet_size;
}

// rx_main.cpp loop(): timeouts and the tentative -> connected test
void rx_loop()
{
    saving = false;
    if (save_pending) { // CheckConfigChangePending()
        save_pending = false;
        if (kKeepsLink && state == tentative && !rate_next) { // murmurSaveTentative(), api_slot() ends it
            start_save();
            return;
        }
        lost_connection(); // saving drops the link
        if (rate_next) apply_alt_rate();
        rate_next = false;
        start_save();
        return;
    }
    if (counting_boots && now_ms - boot_ms > 2000) { // setupConfigAndPocCheck()
        counting_boots = false;
        start_save();
        return;
    }
    if (state != disconnected && rate_next) { // forced air rate change
        lost_connection();
        apply_alt_rate();
        rate_next = false;
        last_sync_ms = rf_last_cycled = now_ms;
    }
    if (state == tentative && now_ms - last_sync_ms > cfg.rx_lock_ms && now_ms - last_fragment_ms > cfg.rx_lock_ms / 2) {
        lost_connection();
        last_sync_ms = now_ms;
        rf_last_cycled = now_ms;
    }
    // cycleRfMode(): before the first connection, try the other rate (only two exist here).
    const uint32_t cycle_ms = 11U * cfg.fhss_channels * cfg.hop_interval * cfg.interval_us / 10000U;
#if defined(SIM_RX_SYNC_GUARD)
    // cycleRfMode(): a locked receiver alternates with its locked rate after a SYNC moved it, and
    // with the old rate for a while after a change.
    if (have_alt && rf_locked && state == disconnected) {
        const uint32_t wait = alt_is_old && cfg.rate_enum != locked_rate
            ? cycle_ms + cfg.sync_disconnected_ms : std::max<uint32_t>(4 * cycle_ms, SIM_RX_MIN_RATE_WAIT);
        if (cfg.rate_enum != seen_rate) {
            seen_rate = cfg.rate_enum;
            alt_since = now_ms;
            if (cfg.rate_enum != locked_rate) {
                rate_moved = true;
                alt_is_old = false;
            }
        } else if (rate_moved && now_ms - alt_since > wait) {
            alt_since = last_sync_ms = now_ms;
            apply_alt_rate();
            seen_rate = cfg.rate_enum;
            lq_reset();
        }
    }
#endif
    const uint32_t stay = std::max<uint32_t>(cycle_ms * rf_multiplier, heard ? SIM_RX_HEARD_WAIT : 0);
    if (have_alt && (state == disconnected || (state == tentative && !kTentativeStays)) && !rf_locked && now_ms - rf_last_cycled > stay) {
        rf_last_cycled = last_sync_ms = now_ms;
        apply_alt_rate();
        heard = false;
        lq_reset();
        rf_multiplier = 1;
    }
    if (state == connected && (now_ms - last_valid_ms > cfg.disconnect_ms
#if defined(MURMUR_ENCRYPT)
        || (MurmurOutOfStep && MurmurOutOfStep())
#endif
        ))
        lost_connection();
    // GotConnection(): PFD lock assumed; LQ must exceed minLqForChaos() (4 here).
    if (state == tentative &&
#if defined(MURMUR_ENCRYPT)
        MurmurHasAuthenticatedData() && now_ms - last_valid_ms <= cfg.disconnect_ms &&
        (!kNeedsNewData || (int32_t)(last_valid_ms - tentative_ms) >= 0) &&
#endif
        lq_count() > 4) {
        state = connected;
        got_connection_ms = now_ms;
        if (rf_locked && cfg.rate_enum != locked_rate) rate_moved = alt_is_old = SIM_RX_OLD_RATE_MEMORY;
        else rate_moved &= alt_is_old;
        locked_rate = seen_rate = cfg.rate_enum;
        rf_locked = true; // GotConnection(): lock-on-first-connection (the default)
    }
}
#endif

void boot(uint32_t t)
{
    now_ms = t;
    memset(&st, 0, sizeof(st));
    st.encrypted =
#if defined(MURMUR_ENCRYPT)
        1;
#else
        0;
#endif
    if (cfg.rate_enum != saved_rate) apply_alt_rate(); // starts on the saved rate
    ++rng_boot;
    rng_state = cfg.seed ^ (rng_boot * 0xD1B54A32D192ED03ULL);
    memcpy(UID, cfg.uid, 6);
    OtaNonce = 0;
    OtaUpdateCrcInitFromUid();
    OtaUpdateSerializers((OtaSwitchMode_e)cfg.switch_mode, cfg.packet_size);
    ChannelDataReset();
    OtaResetChannelDataComplete();
    fhss_seq_len = (256 / cfg.fhss_channels) * cfg.fhss_channels;
    fhss_index = 0;
    tlm_denom = 1;
    usual_denom = 0;
    state = disconnected;
    last_ready = false;
    gemini_pending = false;
    saving = false;
#if defined(SIM_TX)
    sync_last_sent = 0;
    sync_slot = 0;
    sync_spam = 0;
    sync_spam_after = 0;
    rate_pending = false;
    rate_unsaved = false;
    waiting_rate = last_picked = left_rate = kNoRate;
    uart_connected_ms = no_answer_since = t;
    tlm_since_rate_change = rx_answered = false;
    last_tlm_ms = 0;
    tx_listening = false;
#else
    timer_running = false;
    last_valid_ms = last_sync_ms = t;
    model_match = false;
    rate_next = false;
    save_pending = false;
    counting_boots = true;
    boot_ms = t;
    rf_locked = false;
    heard = false;
    rate_moved = false;
    rf_last_cycled = t;
    rf_multiplier = 5; // RFmodeCycleMultiplierSlow / 2 at boot
    lq_reset();
#endif
#if defined(MURMUR_ENCRYPT)
#if defined(SIM_RX_ID)
    // The seed stands in for the chip's address
    MurmurInit(cfg.is_tx, rng, nullptr, MurmurReceiverId(&cfg.seed, sizeof(cfg.seed)));
#else
    MurmurInit(cfg.is_tx, rng, nullptr);
#endif
#endif
}

// ----------------------------------------------------------------- API
void api_init(const EpConfig *c) { cfg = *c; saved_rate = cfg.rate_enum; rng_boot = 0; boot(0); }
void api_reboot(uint32_t t) { boot(t); }

void api_slot(uint32_t t)
{
    now_ms = t;
#if defined(SIM_TX)
    nonce_advance();
    // TXdoneISR(): the slot after nonce N-1 is telemetry when N % denom == 0.
    tx_listening = tlm_denom != 1 && OtaNonce % tlm_denom == 0;
#if defined(SIM_RX_ID)
    if (tx_listening) slot_is_free = !MurmurUseTelemetrySlot(tlm_denom);
#endif
#else
    if (timer_running) nonce_advance(); // HWtimerCallbackTock()
    slot_is_free = false;
    if (saving && timer_running) { // murmurSaveTentative() goes on at the next hop after the save
        if (t - save_since > cfg.save_ms && OtaNonce % cfg.hop_interval == 0) saving = false;
        return;
    }
    if (lq_current) lq_bits[lq_pos / 8] |= 1 << (lq_pos % 8);
    else lq_bits[lq_pos / 8] &= ~(1 << (lq_pos % 8));
    lq_pos = (lq_pos + 1) % 100;
    lq_current = false;
#endif
}

int api_transmit(uint8_t *buf)
{
    if (saving) return 0;
#if defined(SIM_TX)
    return tx_listening ? 0 : send_rc(buf);
#else
    return timer_running ? send_tlm(buf) : 0;
#endif
}

int api_transmit2(uint8_t *buf)
{
    if (!gemini_pending) return 0;
    gemini_pending = false;
    memcpy(buf, &gemini_pkt, cfg.packet_size);
    return cfg.packet_size;
}

int api_channel()
{
#if defined(SIM_RX)
    // LostConnection() parks a receiver on the sync channel until a SYNC arrives.
    if (!timer_running) return 0;
#endif
    return physical_channel(fhss_index);
}

// FHSSgetGeminiFreq(): a second frequency derived from the same index. Xband uses
// the other band's channel list (numbered from 1000 here).
int api_channel2()
{
    return (api_channel() + cfg.fhss_channels / 2) % cfg.fhss_channels + (cfg.gemini == 2 ? 1000 : 0);
}

bool process(const uint8_t *buf)
{
    if (saving) return false;
    WORD_ALIGNED_ATTR OTA_Packet_s pkt = {};
    memcpy(&pkt, buf, cfg.packet_size);
#if defined(SIM_TX)
    return tx_listening && tx_receive(&pkt);
#else
    if (slot_is_free) return false; // the telemetry of another receiver
    heard = true;
    return rx_receive(&pkt);
#endif
}

void api_receive(const uint8_t *a, const uint8_t *b, uint32_t t)
{
    now_ms = t;
    if (!process(a)) {
        if (b) process(b);
        return;
    }
    if (b) {
        // CheckForSecondPacket(): the second radio's packet is validated as well.
        WORD_ALIGNED_ATTR OTA_Packet_s second = {};
        memcpy(&second, b, cfg.packet_size);
        OtaValidatePacketCrc(&second);
    }
}

void api_loop(uint32_t t)
{
    now_ms = t;
    if (saving && (timer_running || t - save_since < cfg.save_ms)) return;
#if defined(SIM_RX_HANDSHAKE_COUNTS)
    // A whole handshake message shows as well as a SYNC that the link is there, fragments that fit together
    // show it for half the time, and without keys the TX listens at 1:2, also if the SYNC that said so was lost.
    const auto heard = MurmurPoll(t);
    if (heard && state == tentative) {
#if defined(SIM_RX_FRAGMENTS_COUNT)
        last_fragment_ms = t;
        if (heard == MurmurLink::Message)
#endif
            last_sync_ms = t;
#if defined(SIM_RX_ID)
        if (heard >= MurmurLink::Fragment)
#endif
            if (needs_telemetry()) tlm_denom = 2;
    }
#elif defined(MURMUR_ENCRYPT)
    MurmurPoll(t);
#endif
#if defined(SIM_TX)
#if defined(MURMUR_ENCRYPT)
    // tx_main.cpp loop(): announce a session change with sync spam (absent in older revisions).
    if (MurmurSessionChanged && MurmurSessionChanged() && !(kLongAnnounce && sync_spam)) sync_spam = 1; // RequestSync()
#endif
    check_waiting_rate();
    // CheckConfigChangePending()/ChangeRadioParams(): switch once the spam has gone out.
    if ((rate_pending || rate_unsaved) && (saving || !sync_spam)) {
        if (!saving && rate_unsaved) { // ConfigChangeCommit() saves first
            start_save();
            return;
        }
        saving = false;
        if (rate_pending) {
            const uint8_t old_rate = cfg.rate_enum, old_nonce = OtaNonce;
            apply_alt_rate();
            fhss_index = 0;
            // Half a round of the count away from an RX that has missed the change away from this rate
            OtaNonce = kCountAway && cfg.rate_enum == left_rate
                ? (left_nonce + (now_ms - left_ms) * 1000 / cfg.interval_us + 128) & 0xF8 : 0;
            left_rate = old_rate;
            left_nonce = old_nonce;
            left_ms = now_ms;
#if defined(MURMUR_ENCRYPT)
            MurmurResetCounter();
#endif
            tlm_since_rate_change = false;
            no_answer_since = now_ms;
            rx_answered = false;
            sync_spam_after = kSpamAfter;
        }
        if (rate_unsaved) saved_rate = cfg.rate_enum;
        rate_pending = rate_unsaved = false;
    }
    update_connection();
#else
    rx_loop();
#endif
    track_session();
}

void api_set_channels(const uint32_t *ch)
{
#if defined(SIM_TX)
    memcpy(tx_channels, ch, sizeof(uint32_t) * 16);
#else
    (void)ch;
#endif
}

void api_status(EpStatus *out)
{
    st.state = state;
    st.session_ready = session_ready();
    st.tlm_denom = tlm_denom;
    st.nonce = OtaNonce;
#if defined(SIM_TX)
    st.last_tlm_ms = last_tlm_ms;
#endif
    st.rate_enum = cfg.rate_enum;
    st.interval_us = cfg.interval_us;
    *out = st;
}

void api_set_alt_rate(const EpConfig *c) { alt = *c; have_alt = true; }

void api_switch_rate()
{
#if defined(SIM_TX)
    // TXModuleEndpoint::SetPacketRateIdx() from the Lua menu, for the rate that is not selected there.
    const bool waiting = waiting_rate != kNoRate;
    if (!have_alt || ((rate_pending || rate_unsaved) && !waiting)) return;
    if (waiting || rx_may_miss_rate_change()) {
        const uint8_t selected = waiting ? waiting_rate : cfg.rate_enum;
        waiting_rate = selected == cfg.rate_enum ? alt.rate_enum : cfg.rate_enum;
    } else {
        rate_unsaved = true;
        announce_rate();
    }
#endif
}

void api_set_tlm(uint8_t tlm)
{
#if defined(SIM_TX)
    cfg.tlm_configured = tlm;
    sync_spam = 3; // the new ratio goes out with the next SYNCs
#else
    (void)tlm;
#endif
}

int api_craft(uint8_t *buf, uint8_t nonce)
{
    WORD_ALIGNED_ATTR OTA_Packet_s pkt = {};
    memcpy(&pkt, buf, cfg.packet_size);
    const uint8_t own = OtaNonce;
    OtaNonce = nonce;
    OtaGeneratePacketCrc(&pkt);
    OtaNonce = own;
    memcpy(buf, &pkt, cfg.packet_size);
    return cfg.packet_size;
}

void api_advance_epochs(uint32_t epochs)
{
#if defined(MURMUR_ENCRYPT)
    // Uses only the public counter calls: the receive side moves forward through the
    // resync, the send side one epoch per reset. Receive acquisition then relocks.
    if (!epochs || !MurmurSessionReady()) return;
    if (MurmurResyncCounter) MurmurResyncCounter(epochs * 256U);
    else MurmurResetCounter();
    for (uint32_t i = 1; i < epochs; ++i) MurmurResetCounter();
#else
    (void)epochs;
#endif
}

const EpApi api = {api_init, api_reboot, api_slot, api_transmit, api_transmit2, api_channel,
                   api_channel2, api_receive, api_loop, api_set_channels, api_status, api_set_alt_rate,
                   api_switch_rate, api_set_tlm, api_craft, api_advance_epochs};
} // namespace

EXPORT const EpApi *ep_get_api() { return &api; }
