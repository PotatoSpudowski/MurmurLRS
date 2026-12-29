#ifndef H_OTA
#define H_OTA

#include <cstddef>

#include "crc.h"
#include "crsf_protocol.h"
#include "telemetry_protocol.h"
#include "FIFO.h"

#define UID_LEN             6

#define OTA4_PACKET_SIZE     8U
#define OTA4_CRC_CALC_LEN    offsetof(OTA_Packet4_s, crcLow)
#define OTA8_PACKET_SIZE     13U
#define OTA8_CRC_CALC_LEN    offsetof(OTA_Packet8_s, crc)

// Packet header types
#define PACKET_TYPE_DATA        0b01
// Uplink only header types
#define PACKET_TYPE_RCDATA      0b00
#define PACKET_TYPE_SYNC        0b10
// Downlink only header types
#define PACKET_TYPE_LINKSTATS   0b00

// Mask used to XOR the ModelId into the SYNC packet for ModelMatch
#define MODELMATCH_MASK 0x3f

typedef struct {
    uint8_t fhssIndex;
    uint8_t nonce;
    uint8_t rfRateEnum;
    uint8_t switchEncMode:1,
            newTlmRatio:3,
            geminiMode:1,
            otaProtocol:2,
            switchEncMode12:1;
    uint8_t UID4;
    uint8_t UID5;
} PACKED OTA_Sync_s;

typedef struct {
    uint8_t uplink_RSSI_1:7,
            antenna:1;
    uint8_t uplink_RSSI_2:7,
            modelMatch:1;
    uint8_t lq:7,
            trueDiversityAvailable:1;
    int8_t SNR;
} PACKED OTA_LinkStats_s;

typedef struct {
    uint8_t raw[5]; // 4x 10-bit channels, see PackUInt11ToChannels4x10 for encoding
} PACKED OTA_Channels_4x10;

typedef struct {
    // The packet type must always be the low two bits of the first byte of the
    // packet to match the same placement in OTA_Packet8_s
    uint8_t type: 2,
            crcHigh: 6;
    union {
        /** PACKET_TYPE_RCDATA **/
        struct {
            OTA_Channels_4x10 ch;
            uint8_t switches:7, // includes stubbornAck
                    isArmed:1;
        } rc;
        /** PACKET_TYPE_RCDATA w/ DEBUG_RCVR_LINKSTATS **/
        struct {
            uint32_t packetNum; // LittleEndian
            uint8_t free[2];
        } PACKED dbg_linkstats;
        /** PACKET_TYPE_DATA uplink (to RX) **/
        struct {
            uint8_t packageIndex:7,
                    stubbornAck:1;
            uint8_t payload[ELRS4_DATA_UL_BYTES_PER_CALL];
        } data_ul;
        /** PACKET_TYPE_SYNC **/
        OTA_Sync_s sync;
        /** PACKET_TYPE_DATA / PACKET_TYPE_LINKSTATS downlink (to TX) **/
        struct {
            uint8_t packageIndex:7,
                    stubbornAck:1;
            union {
                struct {
                    OTA_LinkStats_s stats;
                    uint8_t payload[ELRS4_DATA_DL_BYTES_PER_CALL - sizeof(OTA_LinkStats_s)];
                } PACKED ul_link_stats;
                uint8_t payload[ELRS4_DATA_DL_BYTES_PER_CALL];
            };
        } data_dl;
        /** PACKET_TYPE_DATA w/ firmwareOptions.is_airport **/
        struct {
            uint8_t free:2,
                    count:6;
            uint8_t payload[ELRS4_DATA_DL_BYTES_PER_CALL];
        } PACKED airport;
    };
    uint8_t crcLow;
} PACKED OTA_Packet4_s;

typedef struct {
    // Like OTA_Packet4_s **the type is always the low two bits of the first byte**,
    // but they are speficied in each type in the union as the other bits there
    // are not universal
    union {
        /** PACKET_TYPE_RCDATA **/
        struct {
            uint8_t packetType: 2,
                    stubbornAck: 1,
                    uplinkPower: 3,     // CRSF_power_level - 1 (1-8 is 0-7 in the air)
                    isHighAux: 1,       // true if chHigh are AUX6-9
                    isArmed: 1;         // Arm
            OTA_Channels_4x10 chLow;    // CH0-CH3
            OTA_Channels_4x10 chHigh;   // AUX2-5 or AUX6-9
        } PACKED rc;
        /** PACKET_TYPE_RCDATA w/ DEBUG_RCVR_LINKSTATS **/
        struct {
            uint8_t packetType; // actually struct rc's first byte
            uint32_t packetNum; // LittleEndian
            uint8_t free[6];
        } PACKED dbg_linkstats;
        /** PACKET_TYPE_DATA uplink (to RX) **/
        struct {
            uint8_t packetType: 2,
                    stubbornAck: 1,
                    packageIndex: 5;
            uint8_t payload[ELRS8_DATA_UL_BYTES_PER_CALL];
        } data_ul;
        /** PACKET_TYPE_SYNC **/
        struct {
            uint8_t packetType; // only low 2 bits
            OTA_Sync_s sync;
            uint8_t free[ELRS8_DATA_DL_BYTES_PER_CALL - sizeof(OTA_Sync_s)]; // 4
        } PACKED sync;
        /** PACKET_TYPE_DATA / PACKET_TYPE_LINKSTATS downlink (to TX) **/
        struct {
            uint8_t packetType: 2,
                    stubbornAck: 1,
                    packageIndex: 5;
            union {
                struct {
                    OTA_LinkStats_s stats;
                    uint8_t payload[ELRS8_DATA_DL_BYTES_PER_CALL - sizeof(OTA_LinkStats_s)];
                } PACKED ul_link_stats;
                uint8_t payload[ELRS8_DATA_DL_BYTES_PER_CALL];
            };
        } PACKED data_dl;
        /** PACKET_TYPE_DATA w/ firmwareOptions.is_airport **/
        struct {
            uint8_t packetType: 2,
                    free: 1,
                    count: 5;
            uint8_t payload[ELRS8_DATA_DL_BYTES_PER_CALL];
        } PACKED airport;
    };
    uint16_t crc;  // crc16 LittleEndian
} PACKED OTA_Packet8_s;

typedef struct {
    union {
        OTA_Packet4_s std;
        OTA_Packet8_s full;
    };
} PACKED OTA_Packet_s;

enum OtaSwitchMode_e { smWideOr8ch = 0, smHybridOr16ch = 1, sm12ch = 2 };

extern uint8_t UID[UID_LEN];
extern elrsLinkStatistics_t linkStats;
extern bool isArmed;
extern bool OtaIsFullRes;
extern uint8_t OtaNumChannels;
extern volatile uint8_t OtaNonce;
extern uint16_t OtaCrcInitializer;
extern OtaSwitchMode_e OtaSwitchModeCurrent;

void OtaUpdateCrcInitFromUid();
uint32_t OtaGetUidSeed();
void OtaUpdateSerializers(OtaSwitchMode_e const mode, uint8_t packetSize);
bool OtaUidIsBound(const uint8_t uid[UID_LEN]);

// CRC
typedef bool (*ValidatePacketCrc_t)(OTA_Packet_s * const otaPktPtr);
typedef void (*GeneratePacketCrc_t)(OTA_Packet_s * const otaPktPtr);
extern ValidatePacketCrc_t OtaValidatePacketCrc;
extern GeneratePacketCrc_t OtaGeneratePacketCrc;
// Value is implicit leading 1, comment is Koopman formatting (implicit trailing 1) https://users.ece.cmu.edu/~koopman/crc/
#define ELRS_CRC14_POLY 0x2E57 // 0x372b
#define ELRS_CRC16_POLY 0x3D65 // 0x9eb2

#if defined(TARGET_TX) || defined(UNIT_TEST)
typedef void (*PackChannelData_t)(OTA_Packet_s * const otaPktPtr, const uint32_t *channelData, bool stubbornAck);
extern PackChannelData_t OtaPackChannelData;
#if defined(UNIT_TEST)
void OtaSetHybrid8NextSwitchIndex(uint8_t idx);
void OtaSetFullResNextChannelSet(bool next);
#endif
#endif

#if defined(TARGET_RX) || defined(UNIT_TEST)
typedef bool (*UnpackChannelData_t)(OTA_Packet_s const * const otaPktPtr, uint32_t *channelData);
extern UnpackChannelData_t OtaUnpackChannelData;
void OtaResetChannelDataComplete();
bool OtaIsChannelDataComplete(uint32_t const *channelData);
// True if the current packet mode carries this 0-based channel
bool OtaIsChannelInCurrentMode(uint8_t channel);
#endif

void OtaPackAirportData(OTA_Packet_s * const otaPktPtr, FIFO<AP_MAX_BUF_LEN> *inputBuffer);
void OtaUnpackAirportData(OTA_Packet_s const * const otaPktPtr, FIFO<AP_MAX_BUF_LEN> *outputBuffer);

#if defined(DEBUG_RCVR_LINKSTATS)
extern uint32_t debugRcvrLinkstatsPacketId;
#endif

#if defined(MURMUR_ENCRYPT)
#include "MurmurLink.h"
#define PACKET_TYPE_SESSION 0b11
// receiver: RX only, MurmurReceiverId() of the chip's address
void MurmurInit(bool is_tx, MurmurSession::Random random = MurmurRandom, void *context = nullptr, uint32_t receiver = 0);
uint32_t MurmurReceiverId(const void *chip, size_t length);
void MurmurGetEncKey(uint8_t out[16]);
void MurmurResetCounter();
void MurmurSyncNonce();
void MurmurExpectNewKey(); // RX: the TX is in another place of the hop sequence than we thought
void MurmurTrackNonce();
MurmurLink::Heard MurmurPoll(uint32_t now);
#if defined(MURMUR_LINK_DIAGNOSTICS)
struct MurmurDiagnostics {
    uint32_t accepted, rejected, maxValidationUs, installs, resets;
    uint32_t sendEpoch, receiveEpoch;
    uint32_t lastRejectedHash;
    uint32_t slotIgnored, lastSlotIgnoredHash;
    bool keysReady, epochLocked;
};
MurmurDiagnostics MurmurGetDiagnostics();
void MurmurRecordSlotIgnored(const OTA_Packet_s *packet);
#endif
bool MurmurSessionReady();
bool MurmurNeedsTelemetry(); // an RX needs many slots to get its keys, so use 1:2
bool MurmurSessionChanged();
bool MurmurHasAuthenticatedData();
bool MurmurNonceAligned();
bool MurmurOutOfStep();
bool MurmurPrepareSessionPacket(OTA_Packet_s *packet);
// Once per telemetry slot. RX: false to leave it free for another RX. TX: false if the RX does that
bool MurmurUseTelemetrySlot(uint8_t denom);
bool MurmurNeedsKey(); // RX: it has to send, or it can't read the packets of the TX
bool MurmurCompany(); // TX: an RX that we don't hear may be waiting for us
bool MurmurSeveralReceivers(); // TX: an RX that we don't hear may be flying
bool MurmurHasJustStarted(); // TX: the RX that it has found may not be the only one that needs the new key
bool MurmurKeyIsShared(); // TX: an RX may have the key of our packets, also during an exchange with another one
// Gemini telemetry: one encrypted packet on both radios. Two different packets
// per slot need two counters, which pushes the RX ahead faster than the TX follows.
#define OTA_GEMINI_SPLIT_DL 0
#else
#define OTA_GEMINI_SPLIT_DL 1
#endif

#endif // H_OTA
