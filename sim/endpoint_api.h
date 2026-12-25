// Interface between the link simulator and one ExpressLRS/MurmurLRS endpoint.
// Each endpoint is a shared library with its own copy of the firmware globals,
// so a TX and an RX can run side by side in one process.
#pragma once
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    int is_tx;
    uint32_t interval_us;       // ExpressLRS_AirRateConfig[].interval
    uint8_t hop_interval;       // FHSShopInterval
    uint8_t packet_size;        // 8 (OTA4) or 13 (OTA8)
    uint8_t tlm_default;        // expresslrs_tlm_ratio_e from the rate table
    uint8_t tlm_configured;     // user telemetry setting, 0 = Std
    uint8_t rate_enum;          // expresslrs_RFrates_e, carried in SYNC
    uint8_t fhss_channels;      // 40 for FCC915, 13 for EU868, 80 for ISM2400
    uint8_t switch_mode;        // OtaSwitchMode_e: 0 8ch/wide, 1 16ch/hybrid, 2 12ch
    uint16_t disconnect_ms;     // RFperf DisconnectTimeoutMs
    uint16_t rx_lock_ms;        // RFperf RxLockTimeoutMs
    uint16_t sync_disconnected_ms;
    uint16_t sync_connected_ms;
    uint16_t save_ms;           // config.Commit(): how long saving the settings blocks
    uint8_t gemini;             // 1: Gemini (two frequencies), 2: Gemini Xband (900 MHz + 2.4 GHz)
    uint8_t uid[6];
    uint64_t seed;              // simulation-only challenge RNG seed
} EpConfig;

typedef struct {
    int state;                  // connectionState_e: 0 connected, 1 tentative, 3 disconnected
    int encrypted;
    int session_ready;          // MurmurSessionReady() (always 1 for stock)
    uint8_t tlm_denom;
    uint8_t nonce;
    uint32_t rc_frames;         // RX: complete RC frames delivered to the flight controller
    uint32_t last_rc_ms;        // RX: time of the last delivered frame
    uint32_t channels[16];      // RX: last delivered channel values
    uint32_t lost_connections;  // RX: LostConnection() calls (receiver failsafe)
    uint32_t key_drops;         // times the session went from ready to not ready
    uint32_t sessions;          // times a session became ready
    uint32_t sent_rc, sent_sync, sent_session, sent_tlm;
    uint32_t recv_ok, recv_bad;
    uint32_t last_tlm_ms;       // TX: last accepted telemetry
    uint8_t rate_enum;          // air rate in use (changes after a rate switch)
    uint32_t interval_us;       // slot interval of that rate
} EpStatus;

typedef struct {
    void (*init)(const EpConfig *cfg);
    void (*reboot)(uint32_t now_ms);
    void (*slot)(uint32_t now_ms);                 // timer tick at the start of a slot
    int (*transmit)(uint8_t *buf);                 // packet for this slot: length, or 0
    int (*transmit2)(uint8_t *buf);                // Gemini: packet for the second frequency, or 0 (same packet)
    int (*channel)(void);                          // physical FHSS channel in use (0 = sync channel)
    int (*channel2)(void);                         // Gemini: channel of the second radio
    // One RX-done interrupt per radio that decoded a packet, in the order they fired.
    // b may be null. Follows ProcessRFPacket()/ProcessDownlinkPacket() with
    // CheckForSecondPacket(): if a fails, the other radio's interrupt processes b.
    void (*receive)(const uint8_t *a, const uint8_t *b, uint32_t now_ms);
    void (*loop)(uint32_t now_ms);                 // one main-loop pass
    void (*set_channels)(const uint32_t *ch16);
    void (*status)(EpStatus *out);
    // Stress tests.
    // Second air rate both ends know. The TX switches to it (and back) on switch_rate(),
    // announcing it with SYNC spam first; the RX follows when a SYNC names it.
    void (*set_alt_rate)(const EpConfig *alt);
    void (*switch_rate)(void);                     // TX only
    void (*set_tlm)(uint8_t tlm_configured);       // TX only: user telemetry ratio, as from the Lua menu
    // Overwrite the packet checksum with this endpoint's own for the given nonce, so
    // random noise passes the receiver's checksum. Returns the packet size.
    int (*craft)(uint8_t *buf, uint8_t nonce);
    // Fast-forward the encryption counters by this many epochs (256 slots each), as if the
    // link had been up that long. No effect without keys or on stock.
    void (*advance_epochs)(uint32_t epochs);
} EpApi;

typedef const EpApi *(*EpGetApi)(void);

#ifdef __cplusplus
}
#endif
