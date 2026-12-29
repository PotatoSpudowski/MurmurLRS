// Exercise the production OTA hooks, not a second implementation of the protocol.
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <chrono>
#include <cstdio>
#include <vector>
#include "common.h"
#include <unity.h>
#include "OTA.h"
#include "CRSFEndpoint.h"
extern "C" {
#include "murmur.h"
}
extern void MurmurTestSetSendEpoch(uint32_t epoch);
extern uint8_t MurmurTestDecryptAttempts();

CRSFEndpoint *crsfEndpoint = nullptr;
uint32_t ChannelData[CRSF_NUM_CHANNELS];
extern void MurmurInstallSessionKeys(const uint8_t *up, const uint8_t *down, uint32_t count);
extern void MurmurResetCounter();
// known: the RX has just got the TX's count along with the key. Otherwise it has to find it, as after a disconnect.
static void initSession(bool tx, bool known = false)
{
    const uint8_t up[16] = {1,2,3,4}, down[16] = {5,6,7,8};
    MurmurInit(tx);
    MurmurInstallSessionKeys(up, down, 0);
    if (!known) MurmurResetCounter();
}
extern void MurmurTrackNonce();
extern void MurmurResyncCounter(uint32_t missedSlots);

static OTA_Packet_s packets[24];
static uint8_t payloadSize;

static void prepare(uint8_t packetSize, bool senderTx = true, uint32_t start = 10)
{
    OtaUpdateSerializers(smWideOr8ch, packetSize);
    payloadSize = (packetSize == OTA4_PACKET_SIZE ? OTA4_CRC_CALC_LEN : OTA8_CRC_CALC_LEN) - 1;
    OtaNonce = 0;
    initSession(senderTx, true);
    for (uint32_t counter = 0; counter < start; ++counter) {
        OtaNonce = counter;
        MurmurTrackNonce();
    }
    for (unsigned i = 0; i < 24; ++i) {
        OtaNonce = start + i;
        std::memset(&packets[i], 0, sizeof(packets[i]));
        packets[i].std.type = PACKET_TYPE_DATA;
        std::memset(reinterpret_cast<uint8_t *>(&packets[i]) + 1, 0x30 + i, payloadSize);
        OtaGeneratePacketCrc(&packets[i]);
    }
    initSession(!senderTx);
}

static bool receive(unsigned i, uint8_t nonce)
{
    OtaNonce = nonce;
    OTA_Packet_s copy = packets[i];
    bool accepted = OtaValidatePacketCrc(&copy);
    if (accepted) {
        const auto *payload = reinterpret_cast<const uint8_t *>(&copy) + 1;
        for (unsigned j = 0; j < payloadSize; ++j)
            TEST_ASSERT_EQUAL_UINT8(0x30 + i, payload[j]);
    }
    return accepted;
}

void test_uplink_both_sizes()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        prepare(size);
        TEST_ASSERT_FALSE(receive(0, 10));
        TEST_ASSERT_FALSE(receive(1, 11));
        TEST_ASSERT_TRUE(receive(2, 12));
        TEST_ASSERT_TRUE(receive(4, 14)); // packet loss
        TEST_ASSERT_FALSE(receive(4, 14)); // replay
        TEST_ASSERT_TRUE(receive(5, 15));
    }
}

void test_repeated_packet_cannot_acquire()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        prepare(size);
        for (unsigned i = 0; i < 8; ++i)
            TEST_ASSERT_FALSE(receive(0, 10));
    }
}

void test_acquisition_packets_remain_replay_protected()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        prepare(size);
        receive(0, 10); receive(1, 11);
        TEST_ASSERT_TRUE(receive(2, 12));
        TEST_ASSERT_FALSE(receive(0, 10));
        TEST_ASSERT_FALSE(receive(1, 11));
    }
}

void test_nonce_aligned_only_while_packets_use_otanonce()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        prepare(size);
        TEST_ASSERT_FALSE(MurmurNonceAligned());
        receive(0, 10); receive(1, 11);
        TEST_ASSERT_TRUE(receive(2, 12));
        TEST_ASSERT_TRUE(MurmurNonceAligned());
        // The receiver's slot clock runs one ahead: packets still decrypt, one slot
        // back, within a few packets.
        unsigned i = 3;
        while (i < 12 && !receive(i, 10 + i + 1)) ++i;
        TEST_ASSERT_LESS_THAN_UINT(12, i);
        TEST_ASSERT_FALSE(MurmurNonceAligned());
        // Clock corrected: back to OtaNonce itself within a few packets.
        ++i;
        while (i < 24 && !receive(i, 10 + i)) ++i;
        TEST_ASSERT_LESS_THAN_UINT(24, i);
        TEST_ASSERT_TRUE(MurmurNonceAligned());
        MurmurResetCounter(); // disconnect or rate change
        TEST_ASSERT_FALSE(MurmurNonceAligned());
    }
}

void test_downlink_both_sizes()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        prepare(size, false);
        TEST_ASSERT_FALSE(receive(0, 10));
        TEST_ASSERT_FALSE(receive(1, 11));
        TEST_ASSERT_TRUE(receive(2, 12));
        TEST_ASSERT_FALSE(receive(2, 12));
    }
}

void test_tampering_does_not_consume_counter()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        prepare(size, false);
        OTA_Packet_s damaged = packets[0];
        reinterpret_cast<uint8_t *>(&damaged)[2] ^= 0x80;
        OtaNonce = 10;
        TEST_ASSERT_FALSE(OtaValidatePacketCrc(&damaged));
        TEST_ASSERT_FALSE(receive(0, 10));
        TEST_ASSERT_FALSE(receive(1, 11));
        TEST_ASSERT_TRUE(receive(2, 12));
    }
}

void test_nonce_wrap()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        prepare(size, true, 252);
        receive(0, 252); receive(1, 253);
        TEST_ASSERT_TRUE(receive(2, 254));
        TEST_ASSERT_TRUE(receive(3, 255));
        TEST_ASSERT_TRUE(receive(4, 0));
        TEST_ASSERT_TRUE(receive(5, 1));
    }
}

void test_relock_does_not_accept_previous_acquisition()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        prepare(size);
        receive(0, 10); receive(1, 11);
        TEST_ASSERT_TRUE(receive(2, 12));
        for (unsigned i = 0; i < 16; ++i) {
            OTA_Packet_s damaged = packets[3];
            reinterpret_cast<uint8_t *>(&damaged)[2] ^= 0x80;
            OtaNonce = 13;
            TEST_ASSERT_FALSE(OtaValidatePacketCrc(&damaged));
        }
        TEST_ASSERT_FALSE(receive(0, 10));
        TEST_ASSERT_FALSE(receive(1, 11));
        TEST_ASSERT_FALSE(receive(2, 12));
        receive(3, 13); receive(4, 14);
        TEST_ASSERT_TRUE(receive(5, 15));
    }
}

void test_late_join_beyond_epoch_255()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        prepare(size, true, 70000);
        bool acquired = false;
        for (unsigned attempt = 0; attempt < 1024 && !acquired; ++attempt) {
            for (unsigned i = 0; i < 3 && !acquired; ++i)
                acquired = receive(i, static_cast<uint8_t>(70000 + i));
        }
        TEST_ASSERT_TRUE(acquired);
    }
}

void test_rate_reset_reserves_fresh_counters()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        OtaUpdateSerializers(smWideOr8ch, size);
        initSession(true, true);
        OTA_Packet_s first{};
        first.std.type = PACKET_TYPE_DATA;
        OtaNonce = 0;
        OtaGeneratePacketCrc(&first);
        for (unsigned reset = 0; reset < 3; ++reset) {
            OtaNonce = 0;
            MurmurResetCounter();
            OTA_Packet_s next{};
            next.std.type = PACKET_TYPE_DATA;
            OtaGeneratePacketCrc(&next);
            TEST_ASSERT_NOT_EQUAL(0, std::memcmp(&first, &next, size));
            first = next;
        }
        // A two-attempt ISR budget spreads an unknown epoch search across
        // packets. Use advancing packets rather than reinstalling a sender.
        std::vector<OTA_Packet_s> afterReset(64);
        for (unsigned i = 0; i < afterReset.size(); ++i) {
            OtaNonce = i + 1;
            afterReset[i].std.type = PACKET_TYPE_DATA;
            OtaGeneratePacketCrc(&afterReset[i]);
        }
        initSession(false);
        bool acquired = false;
        for (unsigned i = 0; i < afterReset.size(); ++i) {
            OtaNonce = i + 1;
            acquired |= OtaValidatePacketCrc(&afterReset[i]);
            TEST_ASSERT_LESS_OR_EQUAL_UINT8(2, MurmurTestDecryptAttempts());
        }
        TEST_ASSERT_TRUE(acquired);
    }
}

void test_silent_ticks_preserve_nonce_epoch()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        OtaUpdateSerializers(smWideOr8ch, size);
        initSession(true, true);
        OTA_Packet_s first{};
        first.std.type = PACKET_TYPE_DATA;
        OtaNonce = 0;
        OtaGeneratePacketCrc(&first);
        // Mirror timer ticks while transmitting no packets (e.g. flash commit).
        for (unsigned i = 1; i <= 768; ++i) {
            OtaNonce = i;
            MurmurTrackNonce();
        }
        OTA_Packet_s afterGap{};
        afterGap.std.type = PACKET_TYPE_DATA;
        OtaGeneratePacketCrc(&afterGap);
        TEST_ASSERT_NOT_EQUAL(0, std::memcmp(&first, &afterGap, size));
    }
}

void test_production_packet_timing()
{
    // Host-only baseline, not an ESP32 latency claim or a flaky speed threshold.
    // Pre-encrypt outside the timed region; measure the actual OTA verifier.
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        const unsigned count = 4096;
        std::vector<OTA_Packet_s> frames(count);
        OtaUpdateSerializers(smWideOr8ch, size);
        OtaNonce = 0;
        initSession(true, true);
        for (unsigned i = 0; i < count; ++i) {
            OtaNonce = i;
            frames[i].std.type = PACKET_TYPE_DATA;
            OtaGeneratePacketCrc(&frames[i]);
        }
        OtaNonce = 0;
        initSession(false);
        for (unsigned i = 0; i < 4; ++i) {
            OtaNonce = i;
            bool accepted = OtaValidatePacketCrc(&frames[i]);
            TEST_ASSERT_EQUAL(i == 3, accepted);
        }
        unsigned accepted = 0;
        auto start = std::chrono::steady_clock::now();
        for (unsigned i = 4; i < count; ++i) {
            OtaNonce = i;
            accepted += OtaValidatePacketCrc(&frames[i]);
        }
        auto elapsed = std::chrono::duration<double, std::micro>(
            std::chrono::steady_clock::now() - start).count();
        TEST_ASSERT_EQUAL_UINT(count - 4, accepted);
        std::printf("Host OTA%u locked validation: %.3f us/packet (%u packets)\n",
                    size == OTA4_PACKET_SIZE ? 4 : 8, elapsed / (count - 4), count - 4);
    }
}


static bool fixtureRandom(void *context, uint8_t out[16])
{
    uint8_t &value = *static_cast<uint8_t *>(context);
    memset(out, ++value, 16);
    return true;
}

void test_unconfirmed_firmware_never_sends_or_accepts_data()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        prepare(size);
        MurmurInit(false); // reboot, no session keys installed
        TEST_ASSERT_FALSE(receive(2, 12));
        OTA_Packet_s packet{};
        packet.std.type = PACKET_TYPE_RCDATA;
        memset(reinterpret_cast<uint8_t *>(&packet) + 1, 0xAB, 6);
        OtaGeneratePacketCrc(&packet);
        TEST_ASSERT_EQUAL(PACKET_TYPE_SESSION, packet.std.type);
        TEST_ASSERT_EQUAL_UINT8(15, reinterpret_cast<uint8_t *>(&packet)[1]);
        TEST_ASSERT_EQUAL_UINT8(0, reinterpret_cast<uint8_t *>(&packet)[2]);
    }
}

void test_rate_and_sync_cannot_clear_replay_history()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        prepare(size);
        receive(0,10); receive(1,11); TEST_ASSERT_TRUE(receive(2,12));
        MurmurResetCounter();
        OtaNonce=10; MurmurSyncNonce();
        for (unsigned i=0; i<10; ++i) {
            TEST_ASSERT_FALSE(receive(0,10));
            TEST_ASSERT_FALSE(receive(1,11));
            TEST_ASSERT_FALSE(receive(2,12));
        }
        receive(3,13); receive(4,14); TEST_ASSERT_TRUE(receive(5,15));
    }
}

void test_repeated_slot_and_backwards_sync_use_distinct_nonces()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        OtaUpdateSerializers(smWideOr8ch,size);
        OtaNonce=100; initSession(false);
        OTA_Packet_s a{},b{},c{};
        a.std.type=b.std.type=c.std.type=PACKET_TYPE_DATA;
        OtaGeneratePacketCrc(&a); OtaGeneratePacketCrc(&b);
        OtaNonce=99; MurmurSyncNonce(); OtaGeneratePacketCrc(&c);
        TEST_ASSERT_NOT_EQUAL(0,memcmp(&a,&b,size));
        TEST_ASSERT_NOT_EQUAL(0,memcmp(&a,&c,size));
        TEST_ASSERT_NOT_EQUAL(0,memcmp(&b,&c,size));
    }
}

void test_handshake_through_production_ota_hooks()
{
    // Every pass is a reboot of both ends: the same PSK, new random values.
    uint8_t localRandom=10, peerRandom=60, used[8][16];
    unsigned usedCount=0;
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        for (bool localTx : {false,true}) {
            OtaUpdateSerializers(smWideOr8ch,size);
            uint8_t master[16], message[MurmurSession::MessageSize];
            MurmurInit(localTx,fixtureRandom,&localRandom);
            MurmurGetEncKey(master);
            MurmurSession peer(!localTx,master,fixtureRandom,&peerRandom);
            MurmurSessionFrames frames;
            unsigned changes=0; // MurmurSessionChanged() fires once, when nobody needs many telemetry slots any more
            if (!localTx) {
                // A TX computes its key pair before its first HELLO.
                while (peer.start(message)==MurmurSession::Busy) peer.work(0xFFFF,message);
                frames.queue(message);
            }
            for (unsigned step=0; step<1000; ++step) {
                OtaNonce=step;
                MurmurTrackNonce();
                MurmurPoll(step*2);
                if (MurmurSessionChanged()) ++changes;
                OTA_Packet_s packet{};
                if (MurmurPrepareSessionPacket(&packet)) {
                    OtaGeneratePacketCrc(&packet);
                    TEST_ASSERT_EQUAL(PACKET_TYPE_SESSION,packet.std.type);
                    if (step%7 && frames.receive(reinterpret_cast<uint8_t *>(&packet)+1,6,message)) {
                        uint8_t reply[MurmurSession::MessageSize];
                        if (peer.receiveFramed(message,reply) & MurmurSession::Send) frames.queue(reply);
                    }
                }
                // The peer's key pair and shared secret, as its main loop would compute them.
                uint8_t done[MurmurSession::MessageSize];
                if (peer.work(0xFFFF,done) & MurmurSession::Send) frames.queue(done);
                uint8_t frame[6];
                if (frames.next(frame)) {
                    packet={}; packet.std.type=PACKET_TYPE_SESSION;
                    memcpy(reinterpret_cast<uint8_t *>(&packet)+1,frame,6);
                    OtaGeneratePacketCrc(&packet);
                    if (step%13) TEST_ASSERT_TRUE(OtaValidatePacketCrc(&packet));
                } else if (peer.retry(message)) frames.queue(message);
                if (MurmurSessionReady() && peer.active()) break;
                TEST_ASSERT_LESS_THAN(999,step);
            }
            TEST_ASSERT_TRUE(MurmurSessionReady());
            TEST_ASSERT_TRUE(peer.active());
            TEST_ASSERT_EQUAL(localTx,changes);
            uint8_t up[16], down[16]; // of this exchange
            peer.getKeys(up,down);
            // Counters start again in every session, so no two sessions may share a key.
            for (const uint8_t *key : {up,down}) {
                for (unsigned i=0; i<usedCount; ++i) TEST_ASSERT_NOT_EQUAL(0,memcmp(used[i],key,16));
                memcpy(used[usedCount++],key,16);
            }
            const unsigned payload=(size==OTA4_PACKET_SIZE ? OTA4_CRC_CALC_LEN : OTA8_CRC_CALC_LEN)-1;
            // The RX repeats its READY until some data comes in
            uint32_t counter=OtaNonce;
            for (unsigned ms=2000; MurmurNeedsTelemetry(); ms+=100) {
                TEST_ASSERT_FALSE(localTx);
                TEST_ASSERT_LESS_THAN(2500,ms);
                {
                    OtaNonce=++counter;
                    MurmurTrackNonce();
                    OTA_Packet_s sticks{};
                    sticks.std.type=PACKET_TYPE_DATA;
                    const uint16_t tag=murmur_encrypt_packet(up,counter,PACKET_TYPE_DATA,0,
                        reinterpret_cast<uint8_t *>(&sticks)+1,payload,size==OTA4_PACKET_SIZE ? 14 : 16);
                    if (size==OTA4_PACKET_SIZE) { sticks.std.crcHigh=tag>>8; sticks.std.crcLow=tag; }
                    else sticks.full.crc=tag;
                    TEST_ASSERT_TRUE(OtaValidatePacketCrc(&sticks));
                }
                MurmurPoll(ms);
                if (MurmurSessionChanged()) ++changes;
            }
            TEST_ASSERT_EQUAL(1,changes);
            TEST_ASSERT_FALSE(MurmurSessionChanged());
            OTA_Packet_s data{};
            data.std.type=PACKET_TYPE_DATA;
            memset(reinterpret_cast<uint8_t *>(&data)+1,0x44,payload);
            OtaGeneratePacketCrc(&data);
            const uint16_t mac = size==OTA4_PACKET_SIZE ? (data.std.crcHigh<<8)|data.std.crcLow : data.full.crc;
            bool decrypted=false;
            for (uint32_t epoch=0; epoch<4 && !decrypted; ++epoch) {
                OTA_Packet_s copy=data;
                decrypted=murmur_decrypt_packet(localTx ? up : down,(epoch<<8)|OtaNonce,
                    PACKET_TYPE_DATA,localTx ? 0 : 1,reinterpret_cast<uint8_t *>(&copy)+1,
                    payload,mac,size==OTA4_PACKET_SIZE ? 14 : 16);
                if (decrypted) {
                    for (unsigned i=0;i<payload;++i)
                        TEST_ASSERT_EQUAL_UINT8(0x44,reinterpret_cast<uint8_t *>(&copy)[i+1]);
                }
            }
            TEST_ASSERT_TRUE_MESSAGE(decrypted,"OTA must use the negotiated directional key");
        }
    }
}


void test_counter_exhaustion_blocks_application_packets()
{
    for (bool tx : {false,true}) {
        for (uint8_t size : {OTA4_PACKET_SIZE,OTA8_PACKET_SIZE}) {
            OtaUpdateSerializers(smWideOr8ch,size);
            OtaNonce=0; initSession(tx);
            MurmurTestSetSendEpoch(0xFFFF00U);
            OTA_Packet_s packet{};
            packet.std.type=PACKET_TYPE_DATA;
            OtaGeneratePacketCrc(&packet);
            TEST_ASSERT_EQUAL(PACKET_TYPE_SESSION,packet.std.type);
            for (unsigned i=0;i<3;++i) {
                packet={}; packet.std.type=PACKET_TYPE_RCDATA;
                OtaGeneratePacketCrc(&packet);
                TEST_ASSERT_EQUAL(PACKET_TYPE_SESSION,packet.std.type);
            }
        }
    }
}

void test_sparse_downlink_acquires_across_epochs()
{
    for (uint8_t size : {OTA4_PACKET_SIZE,OTA8_PACKET_SIZE}) {
        OtaUpdateSerializers(smWideOr8ch,size);
        OtaNonce=0; initSession(false, true);
        for (unsigned slot=0;slot<=256;++slot) {
            OtaNonce=slot; MurmurTrackNonce();
            if (slot%128==0) {
                packets[slot/128]={}; packets[slot/128].std.type=PACKET_TYPE_DATA;
                OtaGeneratePacketCrc(&packets[slot/128]);
            }
        }
        OtaNonce=0; initSession(true);
        for (unsigned slot=0;slot<=256;++slot) {
            OtaNonce=slot; MurmurTrackNonce();
            if (slot%128==0) {
                OTA_Packet_s packet=packets[slot/128];
                TEST_ASSERT_EQUAL(slot==256,OtaValidatePacketCrc(&packet));
            }
        }
    }
}


// Generate the remote peer's traffic independently, preserving the production
// receiver's keys, replay history and timer state throughout a transition.
static OTA_Packet_s peerPacket(uint32_t counter, uint8_t size, bool telemetry = false)
{
    const uint8_t up[16] = {1,2,3,4}, down[16] = {5,6,7,8};
    OTA_Packet_s packet{};
    packet.std.type = PACKET_TYPE_DATA;
    const uint8_t length = (size == OTA4_PACKET_SIZE ? OTA4_CRC_CALC_LEN : OTA8_CRC_CALC_LEN) - 1;
    auto *payload = reinterpret_cast<uint8_t *>(&packet) + 1;
    memset(payload, 0x5a, length);
    const uint16_t mac = murmur_encrypt_packet(telemetry ? down : up, counter, PACKET_TYPE_DATA, telemetry,
        payload, length, size == OTA4_PACKET_SIZE ? 14 : 16);
    if (size == OTA4_PACKET_SIZE) {
        packet.std.crcHigh = mac >> 8;
        packet.std.crcLow = mac;
    } else packet.full.crc = mac;
    return packet;
}

static bool receivePeer(uint32_t counter, uint8_t size, bool telemetry = false)
{
    OTA_Packet_s packet = peerPacket(counter, size, telemetry);
    const bool accepted = OtaValidatePacketCrc(&packet);
    TEST_ASSERT_LESS_OR_EQUAL_UINT8(2, MurmurTestDecryptAttempts());
    if (accepted) {
        const uint8_t length = (size == OTA4_PACKET_SIZE ? OTA4_CRC_CALC_LEN : OTA8_CRC_CALC_LEN) - 1;
        for (unsigned i = 1; i <= length; ++i)
            TEST_ASSERT_EQUAL_UINT8(0x5a, reinterpret_cast<uint8_t *>(&packet)[i]);
    }
    return accepted;
}

void test_rate_recovery_preserves_live_history_with_clock_overshoot()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        for (unsigned overshoot : {0U, 10U, 50U}) {
            OtaUpdateSerializers(smWideOr8ch, size);
            OtaNonce = 0; initSession(false);
            for (unsigned slot = 1; slot < 1000; ++slot) {
                OtaNonce = slot; MurmurTrackNonce();
                TEST_ASSERT_EQUAL(slot >= 3, receivePeer(slot, size));
            }
            for (unsigned tick = 1; tick <= overshoot * 256; ++tick) {
                OtaNonce = 999 + tick; MurmurTrackNonce();
            }
            // TX reserves its next epoch; RX keeps its existing replay window.
            OtaNonce = 0; MurmurSyncNonce(); MurmurResetCounter();
            unsigned accepted = 0;
            for (unsigned slot = 1024; slot < 1536; ++slot) {
                OtaNonce = slot; MurmurTrackNonce();
                if (receivePeer(slot, size)) ++accepted;
                if (slot >= 1056) TEST_ASSERT_TRUE(accepted > 0);
            }
            TEST_ASSERT_GREATER_THAN_UINT32(480, accepted);
            // Neither the reset nor acquisition reopens previously accepted data.
            OtaNonce = static_cast<uint8_t>(999); MurmurSyncNonce();
            TEST_ASSERT_FALSE(receivePeer(999, size));
        }
    }
}

void test_acquisition_revisits_epochs_after_nonce_phase_recovers()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        for (uint32_t peerEpoch : {3U, 20U}) {
            OtaUpdateSerializers(smWideOr8ch, size);
            OtaNonce = 0; initSession(false);
            for (unsigned slot = 1; slot <= 3; ++slot) {
                OtaNonce = slot; MurmurTrackNonce();
                TEST_ASSERT_EQUAL(slot == 3, receivePeer(slot, size));
            }
            MurmurResetCounter();
            const uint32_t start = peerEpoch << 8;
            // Wrong slot phase prevents matches while the cooperative scanner
            // moves beyond the actual peer epoch. Keep existing replay history.
            for (uint32_t counter = start; counter < start + 256; ++counter) {
                OtaNonce = counter + 2; MurmurTrackNonce();
                TEST_ASSERT_FALSE(receivePeer(counter, size));
            }
            bool acquired = false;
            for (uint32_t counter = start + 256; counter < start + 1280; ++counter) {
                OtaNonce = counter; MurmurTrackNonce();
                acquired |= receivePeer(counter, size);
            }
            TEST_ASSERT_TRUE(acquired);
        }
    }
}

// A Wide packet does not say which switch it carries, that follows from the slot it was sent in.
static void checkSwitch(uint8_t slot)
{
    uint32_t sent[CRSF_NUM_CHANNELS], received[CRSF_NUM_CHANNELS] = {};
    for (unsigned i = 0; i < CRSF_NUM_CHANNELS; ++i) sent[i] = CRSF_CHANNEL_VALUE_1000 + 100 * i;
    linkStats.uplink_TX_Power = 3;
    OTA_Packet_s packet{};
    const uint8_t receiverSlot = OtaNonce;
    OtaNonce = slot;
    OtaPackChannelData(&packet, sent, false);
    OtaNonce = receiverSlot;
    OtaUnpackChannelData(&packet, received);
    for (unsigned i = 5; i < 12; ++i)
        if (received[i]) TEST_ASSERT_UINT32_WITHIN(25, sent[i], received[i]);
    TEST_ASSERT_EQUAL_UINT8(3, linkStats.uplink_TX_Power);
}

void test_learned_nonce_offset_remains_fast_across_wrap()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        OtaUpdateSerializers(smWideOr8ch, size);
        OtaNonce = 253; initSession(false);
        for (unsigned counter = 252; counter < 520; ++counter) {
            OtaNonce = counter + 1; MurmurTrackNonce();
            const bool accepted = receivePeer(counter, size);
            if (counter >= 255) {
                TEST_ASSERT_TRUE(accepted);
                TEST_ASSERT_EQUAL_UINT8(1, MurmurTestDecryptAttempts());
                if (size == OTA4_PACKET_SIZE) checkSwitch(counter);
            }
        }
        // A later clock correction may remove the one-slot offset.
        bool recovered = false;
        for (unsigned counter = 520; counter < 536; ++counter) {
            OtaNonce = counter; MurmurSyncNonce();
            recovered |= receivePeer(counter, size);
        }
        TEST_ASSERT_TRUE(recovered);
        if (size == OTA4_PACKET_SIZE) checkSwitch(OtaNonce);
    }
}

static uint32_t lockReceiver(uint8_t size, bool tx = false)
{
    OtaUpdateSerializers(smWideOr8ch, size);
    OtaNonce = 0; initSession(tx);
    uint32_t counter = 1;
    for (; counter < 600; ++counter) {
        OtaNonce = counter; MurmurTrackNonce();
        TEST_ASSERT_EQUAL(counter >= 3, receivePeer(counter, size, tx));
    }
    return counter;
}

// At the edge of range damaged packets come in, and one in some thousands matches another count by chance.
// It carries no control data, and the real packets that follow must not look like old ones.
void test_one_match_elsewhere_does_not_move_the_count()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        for (int distance : {-1, 256, 2 * 256, 5 * 256}) {
            uint32_t counter = lockReceiver(size);
            auto slot = [&]() { OtaNonce = ++counter; MurmurTrackNonce(); };
            // The search takes 64 packets to try all its counts
            for (unsigned i = 0; i < 130; ++i) {
                slot(); // nothing heard
                slot();
                TEST_ASSERT_FALSE(receivePeer(counter + distance, size));
                // With Gemini the other radio can have the same packet
                if (i & 1) TEST_ASSERT_FALSE(receivePeer(counter + distance, size));
                slot();
                TEST_ASSERT_TRUE(receivePeer(counter, size));
                TEST_ASSERT_EQUAL_UINT8(1, MurmurTestDecryptAttempts());
            }
            TEST_ASSERT_FALSE(MurmurOutOfStep());
        }
    }
}

// The TX has moved its count, or our slot clock has slipped: how many good packets does the RX need to follow?
static unsigned followCount(uint8_t size, int distance, unsigned replayed, unsigned damagedBefore)
{
    uint32_t counter = lockReceiver(size);
    auto slot = [&]() { OtaNonce = counter; MurmurTrackNonce(); };
    unsigned good = 1;
    for (;; ++good, ++counter) {
        TEST_ASSERT_LESS_OR_EQUAL_UINT(9, good);
        for (unsigned i = 0; i < replayed; ++i, ++counter) {
            slot();
            TEST_ASSERT_FALSE(receivePeer(counter - 256, size));
        }
        for (unsigned i = 0; i < 5 && good == damagedBefore; ++i, ++counter) {
            slot();
            OTA_Packet_s packet = peerPacket(counter + distance, size);
            reinterpret_cast<uint8_t *>(&packet)[3] ^= 0x10;
            TEST_ASSERT_FALSE(OtaValidatePacketCrc(&packet));
        }
        slot();
        if (receivePeer(counter + distance, size)) break;
    }
    for (unsigned i = 0; i < 300; ++i) {
        ++counter; slot();
        TEST_ASSERT_TRUE(receivePeer(counter + distance, size));
        TEST_ASSERT_EQUAL_UINT8(1, MurmurTestDecryptAttempts());
    }
    TEST_ASSERT_EQUAL(distance != -1, MurmurOutOfStep());
    return good;
}

void test_second_match_moves_the_count()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        for (int distance : {-1, 256}) {
            // The search gets there within 8 packets, and the next good one confirms it.
            const unsigned good = followCount(size, distance, 0, 0);
            TEST_ASSERT_GREATER_THAN_UINT(1, good);
            TEST_ASSERT_EQUAL_UINT(good, followCount(size, distance, 0, good));
            followCount(size, distance, 2, 0);
        }
    }
}

// A deep fade: most packets come in damaged, and now and then one of them matches another count by chance.
static void fade(uint32_t &counter, uint8_t size, bool telemetry, unsigned packets)
{
    for (unsigned i = 1; i <= packets; ++i) {
        OtaNonce = ++counter; MurmurTrackNonce();
        const unsigned match = i > 16 ? i % 41 == 1 : i % 4 ? 0 : i / 4; // distance in epochs, 0 = damaged
        OTA_Packet_s packet = peerPacket(counter + match * 256, size, telemetry);
        if (!match) reinterpret_cast<uint8_t *>(&packet)[3] ^= 0x10;
        TEST_ASSERT_FALSE(OtaValidatePacketCrc(&packet));
        MurmurSyncNonce(); // a SYNC that fits our slot clock
    }
}

void test_every_good_packet_counts_in_a_deep_fade()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        for (bool telemetry : {false, true}) {
            uint32_t counter = lockReceiver(size, telemetry);
            for (unsigned packets : {1, 15, 17, 19, 51, 301}) {
                fade(counter, size, telemetry, packets);
                OtaNonce = ++counter; MurmurTrackNonce();
                TEST_ASSERT_TRUE(receivePeer(counter, size, telemetry));
            }
        }
    }
}

// Once our count may be wrong, one packet that fits it is no proof any more. New keys come with their count.
void test_fade_does_not_vouch_for_a_new_count()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        for (unsigned change = 0; change < 3; ++change) {
            uint32_t counter = lockReceiver(size);
            fade(counter, size, false, 17);
            counter += 3;
            OtaNonce = counter;
            if (change == 0) MurmurSyncNonce();       // a SYNC moves the slot clock
            else if (change == 1) MurmurResetCounter(); // disconnect or rate change
            else {
                const uint8_t up[16] = {1,2,3,4}, down[16] = {5,6,7,8};
                MurmurInstallSessionKeys(up, down, 0);
                counter = OtaNonce;
            }
            for (unsigned i = 1; i <= 3; ++i) {
                TEST_ASSERT_EQUAL(i == 3 || change == 2, receivePeer(counter, size));
                OtaNonce = ++counter; MurmurTrackNonce();
            }
        }
    }
}

static void receiveDamaged(uint32_t &counter, uint8_t size, bool telemetry, unsigned packets)
{
    for (unsigned i = 0; i < packets; ++i) {
        OtaNonce = ++counter; MurmurTrackNonce();
        OTA_Packet_s packet = peerPacket(counter, size, telemetry);
        reinterpret_cast<uint8_t *>(&packet)[3] ^= 0x10;
        TEST_ASSERT_FALSE(OtaValidatePacketCrc(&packet));
        TEST_ASSERT_LESS_OR_EQUAL_UINT8(2, MurmurTestDecryptAttempts());
    }
}

// New keys in a deep fade: the third good packet is enough, with up to 15 damaged ones between them, and
// also when so much is not heard at all that the packet count has gone on by several epochs.
void test_search_goes_on_through_damaged_packets()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        for (bool telemetry : {false, true}) {
            for (unsigned damaged : {0, 1, 15, 16}) {
                for (unsigned unheard : {0, 40, 700}) {
                    OtaUpdateSerializers(smWideOr8ch, size);
                    OtaNonce = 0; initSession(telemetry);
                    uint32_t counter = 0;
                    for (unsigned good = 1; good <= 5; ++good) {
                        receiveDamaged(counter, size, telemetry, damaged);
                        for (unsigned i = 0; i < unheard; ++i) { OtaNonce = ++counter; MurmurTrackNonce(); }
                        OtaNonce = ++counter; MurmurTrackNonce();
                        TEST_ASSERT_EQUAL(good >= 3 && damaged < 16, receivePeer(counter, size, telemetry));
                    }
                }
            }
        }
    }
}

// A packet that fits elsewhere by chance, in any phase of the search, doesn't hide our own count.
void test_match_elsewhere_does_not_hide_our_count()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        for (unsigned phase = 0; phase < 8; ++phase) {
            OtaUpdateSerializers(smWideOr8ch, size);
            OtaNonce = 0; initSession(false);
            uint32_t counter = 0;
            receiveDamaged(counter, size, false, phase);
            OtaNonce = ++counter; MurmurTrackNonce();
            TEST_ASSERT_FALSE(receivePeer(counter + 256, size));
            for (unsigned good = 1; good <= 3; ++good) {
                receiveDamaged(counter, size, false, 3);
                OtaNonce = ++counter; MurmurTrackNonce();
                TEST_ASSERT_EQUAL(good == 3, receivePeer(counter, size));
            }
            // And in a fade on a running link the first good packet is still enough
            receiveDamaged(counter, size, false, 16 + phase);
            OtaNonce = ++counter; MurmurTrackNonce();
            TEST_ASSERT_FALSE(receivePeer(counter + 256, size));
            OtaNonce = ++counter; MurmurTrackNonce();
            TEST_ASSERT_TRUE(receivePeer(counter, size));
        }
    }
}

// Our slot clock slips by one while we search, then a fade follows. A single packet doesn't move it back.
void test_slot_slip_during_the_search()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        for (unsigned phase = 0; phase < 8; ++phase) {
            OtaUpdateSerializers(smWideOr8ch, size);
            OtaNonce = 0; initSession(false);
            uint32_t counter = 1;
            auto slot = [&]() { OtaNonce = ++counter; MurmurTrackNonce(); };
            receiveDamaged(counter, size, false, phase);
            for (unsigned i = 0; i < 2; ++i) { slot(); TEST_ASSERT_FALSE(receivePeer(counter, size)); }
            // Our clock is one slot ahead now. Every fourth try is for the slot before.
            ++counter;
            unsigned good = 1;
            for (slot(); !receivePeer(counter - 1, size); slot()) ++good;
            TEST_ASSERT_LESS_OR_EQUAL_UINT(4, good);
            for (unsigned fades = 0; fades < 2; ++fades) {
                slot(); TEST_ASSERT_FALSE(receivePeer(counter, size));
                slot(); TEST_ASSERT_TRUE(receivePeer(counter - 1, size));
                receiveDamaged(counter, size, false, 16);
                for (slot(); !receivePeer(counter - 1, size); slot());
            }
        }
    }
}

// Two packets fit our count, and the next one fits another count, in any phase of the search. That's no proof.
void test_different_counts_do_not_confirm_each_other()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        for (uint32_t distance : {256, 2 * 256}) {
            for (unsigned phase = 0; phase < 16; ++phase) {
                OtaUpdateSerializers(smWideOr8ch, size);
                OtaNonce = 0; initSession(false);
                uint32_t counter = 0;
                receiveDamaged(counter, size, false, phase);
                for (uint32_t elsewhere : {0U, 0U, distance}) {
                    OtaNonce = ++counter; MurmurTrackNonce();
                    TEST_ASSERT_FALSE(receivePeer(counter + elsewhere, size));
                }
                unsigned good = 1;
                for (;; ++good) {
                    OtaNonce = ++counter; MurmurTrackNonce();
                    if (receivePeer(counter, size)) break;
                }
                TEST_ASSERT_LESS_OR_EQUAL_UINT(3, good);
            }
        }
    }
}

// The TX has stood still, or started anew. When its packets fit again, whole epochs away, it is on other channels,
// so the RX must not stay connected with the few that it hears.
void test_packets_whole_epochs_away_are_out_of_step()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        for (int distance : {-4 * 256, -256, -256 - 1, 256, 256 - 1, 4 * 256}) {
            for (unsigned found = 0; found < 3; ++found) {
                uint32_t counter = lockReceiver(size);
                if (found == 1) receiveDamaged(counter, size, false, 20); // then it is another search
                // Nothing is heard for so long that the TX doesn't use a number twice.
                for (unsigned i = 0; i < 1100; ++i) { OtaNonce = ++counter; MurmurTrackNonce(); }
                TEST_ASSERT_FALSE(MurmurOutOfStep());
                unsigned good = 0;
                do {
                    TEST_ASSERT_LESS_THAN_UINT(100, ++good);
                    OtaNonce = ++counter; MurmurTrackNonce();
                } while (!receivePeer(counter + distance, size));
                TEST_ASSERT_TRUE(MurmurOutOfStep());
                // It stays so until the RX gives up the connection or hears a SYNC.
                OtaNonce = ++counter; MurmurTrackNonce();
                TEST_ASSERT_TRUE(receivePeer(counter + distance, size));
                TEST_ASSERT_TRUE(MurmurOutOfStep());
                if (found == 2) MurmurSyncNonce();
                else MurmurResetCounter();
                TEST_ASSERT_FALSE(MurmurOutOfStep());
            }
        }
    }
}

// Our count may be whole epochs behind when a SYNC has moved it, after a disconnect or a rate change, and with new keys.
void test_finding_the_count_is_not_out_of_step()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        for (unsigned change = 0; change < 3; ++change) {
            uint32_t counter = lockReceiver(size);
            if (change == 0) {
                // Our slots have stood still over the end of an epoch, and the SYNC tells only the lower eight bits.
                counter = 2 * 256 + 250;
                OtaNonce = counter; MurmurTrackNonce();
                counter += 9;
                OtaNonce = counter; MurmurSyncNonce();
            } else if (change == 1) {
                MurmurResetCounter();
                counter += 3 * 256;
            } else {
                const uint8_t up[16] = {1,2,3,4}, down[16] = {5,6,7,8};
                MurmurInstallSessionKeys(up, down, 0);
                counter = 2 * 256 + OtaNonce;
            }
            unsigned good = 0;
            do {
                TEST_ASSERT_LESS_THAN_UINT(200, ++good);
                OtaNonce = ++counter; MurmurTrackNonce();
            } while (!receivePeer(counter, size));
            TEST_ASSERT_FALSE(MurmurOutOfStep());
            // From now on the count is right, and the next move is one too many.
            for (unsigned i = 0; i < 300; ++i) {
                OtaNonce = ++counter; MurmurTrackNonce();
                TEST_ASSERT_TRUE(receivePeer(counter, size));
                TEST_ASSERT_FALSE(MurmurOutOfStep());
            }
            do {
                TEST_ASSERT_LESS_THAN_UINT(500, ++good);
                OtaNonce = ++counter; MurmurTrackNonce();
            } while (!receivePeer(counter + 256, size));
            TEST_ASSERT_TRUE(MurmurOutOfStep());
        }
    }
}

// The count of the TX's latest packet comes along with the key. So the first packet after it is good at once, and an
// older one never.
void test_first_packet_counts_when_the_count_came_with_the_key()
{
    const uint8_t up[16] = {1,2,3,4}, down[16] = {5,6,7,8};
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) for (uint32_t count : {40U, 255U, 1000U, 70143U}) {
        OtaUpdateSerializers(smWideOr8ch, size);
        for (unsigned later : {1U, 2U, 30U, 255U}) {
            OtaNonce = count + later;
            MurmurInit(false);
            MurmurInstallSessionKeys(up, down, count);
            TEST_ASSERT_TRUE(receivePeer(count + later, size));
            TEST_ASSERT_EQUAL_UINT8(1, MurmurTestDecryptAttempts());
            TEST_ASSERT_FALSE(receivePeer(count + later, size));
        }
        for (unsigned before : {0U, 1U, 30U}) {
            OtaNonce = count - before;
            MurmurInit(false);
            MurmurInstallSessionKeys(up, down, count);
            for (unsigned i = 0; i < 20; ++i) TEST_ASSERT_FALSE(receivePeer(count - before, size));
        }
        // With a new key it is the TX's slot. The message may have been on its way for longer than the slots repeat.
        OtaNonce = count;
        MurmurInit(false);
        for (unsigned slot = 0; slot < 700; ++slot) { ++OtaNonce; MurmurTrackNonce(); }
        MurmurInstallSessionKeys(up, down, count);
        unsigned refused = 0;
        for (uint32_t counter = count + 701; ; ++counter) {
            OtaNonce = counter; MurmurTrackNonce();
            const bool good = receivePeer(counter, size);
            MurmurPoll(0);
            if (good) break;
            TEST_ASSERT_LESS_THAN(8, ++refused);
        }
    }
}

// The TX counts with a new key from the slot in which it sends that key for the first time. The key goes in a moment
// later, perhaps in the next epoch.
void test_count_of_a_new_key_begins_with_the_exchange()
{
    const uint8_t up[16] = {1,2,3,4}, down[16] = {5,6,7,8};
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        OtaUpdateSerializers(smWideOr8ch, size);
        const unsigned payload = (size == OTA4_PACKET_SIZE ? OTA4_CRC_CALC_LEN : OTA8_CRC_CALC_LEN) - 1;
        for (uint8_t first : {250, 3}) {
            const uint32_t expected = first == 250 ? 0x103 : 0x03;
            MurmurInit(true);
            OtaNonce = 3;
            MurmurInstallSessionKeys(up, nullptr, first);
            TEST_ASSERT_FALSE(receivePeer(expected, size, true)); // no key for telemetry yet
            OTA_Packet_s packet{};
            packet.std.type = PACKET_TYPE_DATA;
            OtaGeneratePacketCrc(&packet);
            const uint16_t mac = size == OTA4_PACKET_SIZE ? (packet.std.crcHigh << 8) | packet.std.crcLow : packet.full.crc;
            TEST_ASSERT_TRUE(murmur_decrypt_packet(up, expected, PACKET_TYPE_DATA, 0,
                reinterpret_cast<uint8_t *>(&packet) + 1, payload, mac, size == OTA4_PACKET_SIZE ? 14 : 16));
            // Telemetry with the key of that exchange. The RC key and its count stay.
            MurmurInstallSessionKeys(nullptr, down, 0);
            TEST_ASSERT_TRUE(receivePeer(3, size, true));
            OtaNonce = 4;
            packet = {};
            packet.std.type = PACKET_TYPE_DATA;
            OtaGeneratePacketCrc(&packet);
            const uint16_t next = size == OTA4_PACKET_SIZE ? (packet.std.crcHigh << 8) | packet.std.crcLow : packet.full.crc;
            TEST_ASSERT_TRUE(murmur_decrypt_packet(up, expected + 1, PACKET_TYPE_DATA, 0,
                reinterpret_cast<uint8_t *>(&packet) + 1, payload, next, size == OTA4_PACKET_SIZE ? 14 : 16));
        }
    }
}

// An exchange in flight, for example after the TX hasn't heard the RX for a while: only the telemetry key is new.
// The packets with the sticks go on to count, and none of them counts twice.
void test_new_telemetry_key_keeps_the_count_of_the_sticks()
{
    const uint8_t down[16] = {9,9,9};
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        uint32_t counter = lockReceiver(size);
        for (uint32_t count : {counter - 1, counter - 100}) { // it may be on its way for some time
            MurmurInstallSessionKeys(nullptr, down, count);
            OtaNonce = counter - 1;
            TEST_ASSERT_FALSE(receivePeer(counter - 1, size));
            OtaNonce = counter; MurmurTrackNonce();
            TEST_ASSERT_TRUE(receivePeer(counter++, size));
        }
        // The RX has heard nothing for 300 slots
        for (unsigned i = 0; i < 300; ++i) { OtaNonce = counter++; MurmurTrackNonce(); }
        MurmurInstallSessionKeys(nullptr, down, counter - 1);
        for (unsigned i = 1; i <= 10; ++i) TEST_ASSERT_FALSE(receivePeer(counter - i, size));
        OtaNonce = counter; MurmurTrackNonce();
        TEST_ASSERT_TRUE(receivePeer(counter, size));
    }
}

// If a SYNC moves the count of the RX by more than one slot, the TX has probably restarted. It will have a new key then,
// and a single packet that fits the old one by chance must not move the sticks.
void test_sync_out_of_step_needs_three_packets()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) for (int moved : {-1, 0, 1, 2, 5, 100}) {
        uint32_t counter = lockReceiver(size) - 1 + moved;
        OtaNonce = counter; MurmurSyncNonce();
        counter += 2;
        for (unsigned i = 1; i <= 3; ++i, ++counter) {
            OtaNonce = counter; MurmurTrackNonce();
            TEST_ASSERT_EQUAL(moved < 2 || i == 3, receivePeer(counter, size));
        }
    }
}

// The same without a SYNC, also if the count has just come with a key: then one packet would be enough otherwise.
void test_expecting_a_new_key_needs_three_packets()
{
    const uint8_t up[16] = {1,2,3,4}, down[16] = {5,6,7,8};
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        OtaUpdateSerializers(smWideOr8ch, size);
        OtaNonce = 100;
        MurmurInit(false);
        MurmurInstallSessionKeys(up, down, 100);
        MurmurExpectNewKey();
        for (unsigned i = 1; i <= 3; ++i) {
            OtaNonce = 100 + i; MurmurTrackNonce();
            TEST_ASSERT_EQUAL(i == 3, receivePeer(100 + i, size));
        }
    }
}

// An exchange through the production hooks. Then the keys of peerPacket() go in. Returns the count of the next packet.
// answers: the RX stops there, because its answer to the HELLO doesn't get through
static uint32_t connect(bool tx, uint8_t size, bool answers = false)
{
    static uint8_t localRandom, peerRandom;
    localRandom = 10; peerRandom = 60;
    const uint8_t up[16] = {1,2,3,4}, down[16] = {5,6,7,8};
    uint8_t master[16], message[MurmurSession::MessageSize], frame[6];
    OtaUpdateSerializers(smWideOr8ch, size);
    OtaNonce = 0;
    MurmurInit(tx, fixtureRandom, &localRandom);
    MurmurGetEncKey(master);
    MurmurSession peer(!tx, master, fixtureRandom, &peerRandom, tx ? 0x12345 : 0);
    MurmurSessionFrames in, out;
    if (!tx) { while (peer.start(message) == MurmurSession::Busy) peer.work(0xFFFF, message); out.queue(message); }
    while (!peer.active() || !MurmurSessionReady()) {
        TEST_ASSERT_LESS_THAN(200, OtaNonce);
        ++OtaNonce; MurmurTrackNonce();
        OTA_Packet_s packet{};
        if (out.next(frame)) {
            packet.std.type = PACKET_TYPE_SESSION;
            memcpy(reinterpret_cast<uint8_t *>(&packet) + 1, frame, 6);
            OtaGeneratePacketCrc(&packet);
            TEST_ASSERT_TRUE(OtaValidatePacketCrc(&packet));
        }
        // The key pairs and shared secrets: here a slice per loop, at the peer all at once
        for (unsigned loop = 0; loop < 500; ++loop) MurmurPoll(0);
        if (peer.work(0xFFFF, message) & MurmurSession::Send) out.queue(message);
        packet = {};
        if (!MurmurPrepareSessionPacket(&packet)) continue;
        if (answers && (reinterpret_cast<uint8_t *>(&packet)[1] & 15) != 15) return 0;
        if (in.receive(reinterpret_cast<uint8_t *>(&packet) + 1, 6, message)) {
            uint8_t reply[MurmurSession::MessageSize];
            if (peer.receiveFramed(message, reply) & MurmurSession::Send) out.queue(reply);
        }
    }
    uint32_t counter = OtaNonce;
    MurmurInstallSessionKeys(up, down, counter);
    while (MurmurNeedsTelemetry()) { // until some packets have come in, the READY goes out again
        TEST_ASSERT_LESS_THAN(200, counter);
        OtaNonce = ++counter; MurmurTrackNonce();
        TEST_ASSERT_TRUE(receivePeer(counter, size));
    }
    MurmurPoll(0);
    return counter + 1;
}
static OTA_Packet_s syncPacket(uint8_t size)
{
    OtaUpdateSerializers(smWideOr8ch, size);
    MurmurInit(true);
    OTA_Packet_s sync{};
    sync.std.type = PACKET_TYPE_SYNC;
    OtaGeneratePacketCrc(&sync);
    return sync;
}

// A SYNC frees the next odd telemetry slot, at both ends. The packet count and the ratio give the number of a slot.
void test_sync_frees_a_telemetry_slot()
{
    const auto used = [](uint8_t nonce) { OtaNonce = nonce; return MurmurUseTelemetrySlot(64); };
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) for (bool tx : {true, false}) {
        OTA_Packet_s sync = syncPacket(size);
        if (tx) MurmurInit(true); else connect(false, size);
        for (unsigned nonce : {0, 64, 128, 192}) TEST_ASSERT_TRUE(used(nonce));
        if (tx) OtaGeneratePacketCrc(&sync); else TEST_ASSERT_TRUE(OtaValidatePacketCrc(&sync));
        TEST_ASSERT_TRUE(used(128));
        TEST_ASSERT_FALSE(used(192));
        TEST_ASSERT_TRUE(used(64));
    }
}

// An answer that doesn't get through leaves out some slots, in case another RX is just as strong. During an exchange
// (1:2) it leaves out whole blocks, but single ones when there are only a few per second.
void test_ratio_decides_how_an_answer_rests()
{
    for (uint8_t denom : {2, 64}) {
        connect(false, OTA8_PACKET_SIZE, true);
        unsigned inside = 0;
        bool last = true;
        for (unsigned slot = 0; slot < 4000; ++slot) {
            OtaNonce = slot * denom;
            const bool used = MurmurUseTelemetrySlot(denom);
            if (used != last && slot % 4) ++inside;
            last = used;
        }
        if (denom == 2) TEST_ASSERT_EQUAL(0, inside); else TEST_ASSERT_GREATER_THAN(100, inside);
    }
}

// An RX that hears the TX but can't read its packets for a second asks for the new key. Until then its telemetry could
// not be read either.
void test_receiver_with_an_old_key_asks()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        OTA_Packet_s sync = syncPacket(size), packet{};
        const uint32_t counter = connect(false, size);
        TEST_ASSERT_FALSE(MurmurPrepareSessionPacket(&packet)); // telemetry
        TEST_ASSERT_TRUE(OtaValidatePacketCrc(&sync));
        MurmurPoll(1100);
        TEST_ASSERT_TRUE(MurmurPrepareSessionPacket(&packet));
        TEST_ASSERT_EQUAL_UINT8(PACKET_TYPE_SESSION, packet.std.type);
        TEST_ASSERT_EQUAL_UINT8(15, reinterpret_cast<uint8_t *>(&packet)[1]);
        OtaNonce = counter; MurmurTrackNonce();
        TEST_ASSERT_TRUE(receivePeer(counter, size)); // the key is good after all
        TEST_ASSERT_FALSE(MurmurPrepareSessionPacket(&packet));
    }
}

// In Wide mode the slot decides which switch goes with the sticks. A call for another RX takes every other slot, but
// leaves out one whose switch had to give way the last time. The packets of the other modes are all the same.
void test_switches_take_turns_with_a_call()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        connect(true, size);
        unsigned came[8] = {}, oldest = 0, fragments = 0, sticks = 0;
        for (unsigned slot = 0; slot < 1600; ++slot) {
            ++OtaNonce; MurmurTrackNonce();
            MurmurPoll(slot * 5);
            OTA_Packet_s packet{};
            if (OtaNonce % 2 == 0) { // the other RX goes on to ask
                packet.std.type = PACKET_TYPE_SESSION;
                reinterpret_cast<uint8_t *>(&packet)[1] = 15;
                reinterpret_cast<uint8_t *>(&packet)[2] = 7;
                OtaGeneratePacketCrc(&packet);
                TEST_ASSERT_TRUE(OtaValidatePacketCrc(&packet));
                continue;
            }
            if (MurmurPrepareSessionPacket(&packet)) { ++fragments; continue; }
            ++sticks;
            came[((OtaNonce & 7) + (OtaNonce >> 3 & 1)) % 8] = slot;
            if (slot > 100) for (unsigned last : came) if (slot - last > oldest) oldest = slot - last;
        }
        if (size == OTA4_PACKET_SIZE) TEST_ASSERT_LESS_THAN(60, oldest);
        else TEST_ASSERT_UINT_WITHIN(20, sticks, fragments);
        TEST_ASSERT_GREATER_THAN(250, fragments);
    }
}

// While the TX gives its key to another RX, it sends the sticks in every other slot: with the same key, and no count twice.
void test_sticks_go_on_while_another_receiver_gets_the_key()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        OtaUpdateSerializers(smWideOr8ch, size);
        const uint8_t length = (size == OTA4_PACKET_SIZE ? OTA4_CRC_CALC_LEN : OTA8_CRC_CALC_LEN) - 1;
        uint8_t localRandom = 10, peerRandom = 60, master[16], up[16], unused[16];
        bool known = false;
        OtaNonce = 0;
        MurmurInit(true, fixtureRandom, &localRandom);
        MurmurGetEncKey(master);
        TEST_ASSERT_FALSE(MurmurKeyIsShared());
        uint32_t now = 0, counter = 0;
        const auto fits = [&](const OTA_Packet_s &packet, uint32_t count) {
            OTA_Packet_s copy = packet;
            uint8_t *bytes = reinterpret_cast<uint8_t *>(&copy);
            const bool wide = size == OTA4_PACKET_SIZE;
            return murmur_decrypt_packet(up, count, wide ? PACKET_TYPE_DATA : bytes[0], 0, bytes + 1, length,
                wide ? packet.std.crcHigh << 8 | packet.std.crcLow : packet.full.crc, wide ? 14 : 16) != 0;
        };
        for (uint32_t id : {0x12345U, 0x23456U, 0x34567U}) {
            MurmurSession peer(false, master, fixtureRandom, &peerRandom, id);
            MurmurSessionFrames in, out;
            uint8_t message[MurmurSession::MessageSize], reply[MurmurSession::MessageSize];
            const bool shared = MurmurKeyIsShared();
            TEST_ASSERT_EQUAL(id != 0x12345U, shared);
            unsigned sticks = 0, fragments = 0;
            for (unsigned step = 0; !peer.active() || !MurmurSessionReady() || MurmurNeedsTelemetry(); ++step) {
                TEST_ASSERT_LESS_THAN(4000, step);
                now += 5; ++OtaNonce; ++counter;
                MurmurTrackNonce();
                MurmurPoll(now);
                // The peer's key pair and shared secret, as its main loop would compute them.
                if (peer.work(0xFFFF, reply) & MurmurSession::Send) out.queue(reply);
                OTA_Packet_s packet{};
                if (step & 1) { // an answer of the RX
                    uint8_t frame[6];
                    packet.std.type = PACKET_TYPE_SESSION;
                    if (!out.next(frame)) {
                        if (peer.active()) continue;
                        const uint8_t envelope[6] = {15, (uint8_t)id, (uint8_t)(id >> 8), 0, 0, 0};
                        if (peer.retry(message)) { out.queue(message); out.next(frame); }
                        else memcpy(frame, envelope, 6);
                    }
                    memcpy(reinterpret_cast<uint8_t *>(&packet) + 1, frame, 6);
                    OtaGeneratePacketCrc(&packet);
                    OtaValidatePacketCrc(&packet);
                    continue;
                }
                if (MurmurPrepareSessionPacket(&packet)) {
                    ++fragments;
                    if (in.receive(reinterpret_cast<uint8_t *>(&packet) + 1, 6, message) &&
                        (peer.receiveFramed(message, reply) & MurmurSession::Send)) out.queue(reply);
                    continue;
                }
                TEST_ASSERT_TRUE(MurmurKeyIsShared());
                ++sticks;
                packet.std.type = PACKET_TYPE_DATA;
                memset(reinterpret_cast<uint8_t *>(&packet) + 1, 0x5a, length);
                OtaGeneratePacketCrc(&packet);
                TEST_ASSERT_EQUAL(PACKET_TYPE_DATA, packet.std.type);
                if (!shared && !peer.active()) continue; // the key isn't known here yet
                if (!shared && !known) {
                    peer.getKeys(up, unused);
                    for (counter = OtaNonce; !fits(packet, counter); counter += 256) TEST_ASSERT_LESS_THAN(1024, counter);
                    known = true;
                }
                TEST_ASSERT_TRUE(fits(packet, counter)); // one more in every slot
            }
            uint8_t key[16];
            peer.getKeys(key, unused);
            TEST_ASSERT_EQUAL_MEMORY(up, key, 16);
            if (shared) TEST_ASSERT_GREATER_THAN(fragments, sticks + 5);
        }
    }
}

void test_failed_validation_has_fixed_crypto_budget()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        OtaUpdateSerializers(smWideOr8ch, size);
        OtaNonce = 0; initSession(false);
        for (unsigned slot = 1; slot <= 3; ++slot) {
            OtaNonce = slot; MurmurTrackNonce();
            TEST_ASSERT_EQUAL(slot == 3, receivePeer(slot, size));
        }
        // Exercise both locked fallback and unlocked scanning after failures.
        for (unsigned slot = 4; slot < 512; ++slot) {
            OtaNonce = slot; MurmurTrackNonce();
            auto packet = peerPacket(slot, size);
            reinterpret_cast<uint8_t *>(&packet)[2] ^= 0x80;
            TEST_ASSERT_FALSE(OtaValidatePacketCrc(&packet));
            TEST_ASSERT_LESS_OR_EQUAL_UINT8(2, MurmurTestDecryptAttempts());
        }
    }
}

void test_disconnect_resets_preserve_cooperative_search_progress()
{
    OtaUpdateSerializers(smWideOr8ch, OTA4_PACKET_SIZE);
    OtaNonce = 0; initSession(false);
    // Remote peer is far ahead. Resets are closer together than a full scan.
    bool acquired = false;
    for (unsigned slot = 0; slot < 512 && !acquired; ++slot) {
        OtaNonce = slot;
        if (slot % 16 == 0) MurmurResetCounter();
        acquired = receivePeer((40U << 8) | OtaNonce, OTA4_PACKET_SIZE);
    }
    TEST_ASSERT_TRUE(acquired);
}

// Telemetry comes only a few times a second. Whatever the distance between the two counts
// (in epochs), two packets that get through have to agree on it and the third is accepted.
static void findTelemetry(uint8_t size, unsigned silence, int distance, unsigned damaged, bool rateChange)
{
    const uint8_t up[16] = {1,2,3,4}, down[16] = {5,6,7,8};
    uint8_t random = 0;
    OtaUpdateSerializers(smWideOr8ch, size);
    OtaNonce = 0;
    MurmurInit(true, fixtureRandom, &random);
    for (unsigned i = 0; i < 1000; ++i) MurmurPoll(0); // the first HELLO drops the keys
    MurmurInstallSessionKeys(up, down, 0);
    MurmurResetCounter();
    uint32_t counter = 0;
    auto pass = [&](unsigned slots) {
        while (slots--) {
            OtaNonce = ++counter; MurmurTrackNonce();
            for (unsigned i = 0; i < 8; ++i) MurmurPoll(0); // loop() runs several times per slot
        }
    };
    for (unsigned i = 1; i <= 3; ++i) {
        pass(64);
        TEST_ASSERT_EQUAL(i == 3, receivePeer(counter, size, true));
    }
    const uint32_t old = counter;
    if (rateChange) MurmurResetCounter();
    pass(silence * 256);
    for (unsigned i = 1; i <= 4; ++i) {
        // Damaged packets don't match, and an old one is never accepted again.
        for (unsigned j = 0; j < damaged; ++j) {
            pass(64);
            OTA_Packet_s packet = peerPacket(counter + distance * 256, size, true);
            reinterpret_cast<uint8_t *>(&packet)[3] ^= j + 1;
            TEST_ASSERT_FALSE(OtaValidatePacketCrc(&packet));
        }
        while (OtaNonce != (uint8_t)old) pass(1);
        TEST_ASSERT_FALSE(receivePeer(old, size, true));
        pass(64);
        // With Gemini the other radio gets its own copy in the same slot, sometimes a damaged one.
        OTA_Packet_s copy = peerPacket(counter + distance * 256, size, true);
        if (i > 1) reinterpret_cast<uint8_t *>(&copy)[4] ^= 0x10;
        TEST_ASSERT_FALSE(OtaValidatePacketCrc(&copy));
        TEST_ASSERT_EQUAL(i > 2, receivePeer(counter + distance * 256, size, true));
        if (i != 2) continue;
        pass(64);
        TEST_ASSERT_FALSE(receivePeer(counter + (distance + 3) * 256, size, true)); // a match by chance
    }
    TEST_ASSERT_EQUAL_UINT8(1, MurmurTestDecryptAttempts());
}

// The TX was at a faster packet rate for a while, so its count is far ahead when it comes back to a
// slow one. A search across packets takes minutes at 25Hz, this one six packets at most.
static void findRc(uint8_t size, unsigned ahead)
{
    OtaUpdateSerializers(smWideOr8ch, size);
    OtaNonce = 0; initSession(false);
    uint32_t counter = 0;
    for (; counter < 600; ++counter) { OtaNonce = counter; MurmurTrackNonce(); receivePeer(counter, size); }
    const uint32_t old = counter - 1;
    MurmurResetCounter();               // LostConnection()
    counter += ahead * 256;
    OtaNonce = counter; MurmurSyncNonce();
    unsigned packets = 0;
    while (!receivePeer(counter, size)) {
        OtaNonce = ++counter; MurmurTrackNonce();
        for (unsigned i = 0; i < 300; ++i) MurmurPoll(0); // loop() runs many times per slot
        TEST_ASSERT_LESS_THAN(6, ++packets);
    }
    OtaNonce = ++counter; MurmurTrackNonce();
    TEST_ASSERT_FALSE(receivePeer(counter + ahead * 256, size)); // the distance no longer counts
    TEST_ASSERT_TRUE(receivePeer(counter, size));
    OtaNonce = old;
    TEST_ASSERT_FALSE(receivePeer(old, size)); // replayed
    // The RX looks ahead of its estimate only, for older packets it needs far more of them.
    MurmurResetCounter();
    counter += 50 * 256;
    OtaNonce = counter; MurmurResyncCounter(100 * 256);
    for (unsigned i = 0; i < 20; ++i) {
        OtaNonce = ++counter; MurmurTrackNonce();
        for (unsigned j = 0; j < 300; ++j) MurmurPoll(0);
        TEST_ASSERT_FALSE(receivePeer(counter, size));
    }
}

// A long full-link loss: the RX timer stops, the TX keeps counting. Resync must
// land on the TX epoch, not scan up to it (that took seconds after 30 s+ losses).
void test_resync_after_long_disconnect_acquires_quickly()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        for (int error : {0, -9, 9}) {
            OtaUpdateSerializers(smWideOr8ch, size);
            OtaNonce = 0; initSession(false);
            uint32_t counter = 0;
            for (; counter < 600; ++counter) { OtaNonce = counter; MurmurTrackNonce(); receivePeer(counter, size); }
            MurmurResetCounter();               // LostConnection()
            counter += 40000;                   // 2 minutes at 333 Hz
            OtaNonce = counter;                 // SYNC
            MurmurResyncCounter(40000 + error);
            unsigned packets = 0;
            while (!receivePeer(counter, size)) {
                OtaNonce = ++counter; MurmurTrackNonce();
                TEST_ASSERT_LESS_THAN(10, ++packets);
            }
        }
        findTelemetry(size, 100, -100, 0, false); // the RX's timer stood still
        findTelemetry(size, 100, -100, 3, false); // the same with a weak downlink
        findTelemetry(size, 0, 11, 0, false);     // our timer stood still at 1000 Hz
        findTelemetry(size, 0, 2, 0, true);
        findTelemetry(size, 0, 500, 0, false);    // the RX had to start anew for many minutes
        findRc(size, 5);
        findRc(size, 100);
        findRc(size, 1000);
    }
}

void test_cleartext_sync_is_discovery_only()
{
    for (uint8_t size : {OTA4_PACKET_SIZE,OTA8_PACKET_SIZE}) {
        OtaUpdateSerializers(smWideOr8ch,size);
        MurmurInit(true);
        OTA_Packet_s packet{};
        packet.std.type=PACKET_TYPE_SYNC;
        OtaGeneratePacketCrc(&packet);
        OTA_Packet_s copy=packet;
        TEST_ASSERT_FALSE(OtaValidatePacketCrc(&copy)); // no downlink SYNC
        MurmurInit(false);
        TEST_ASSERT_TRUE(OtaValidatePacketCrc(&packet));
        TEST_ASSERT_FALSE(MurmurSessionReady());
        TEST_ASSERT_FALSE(MurmurHasAuthenticatedData());
    }
}

#if defined(MURMUR_LINK_DIAGNOSTICS)
void test_diagnostics_preserve_authentication_and_replay_results()
{
    for (uint8_t size : {OTA4_PACKET_SIZE, OTA8_PACKET_SIZE}) {
        prepare(size);
        const auto before = MurmurGetDiagnostics();
        TEST_ASSERT_TRUE(before.keysReady);
        TEST_ASSERT_FALSE(before.epochLocked);
        TEST_ASSERT_FALSE(receive(0, 10));
        TEST_ASSERT_FALSE(receive(1, 11));
        TEST_ASSERT_TRUE(receive(2, 12));
        TEST_ASSERT_FALSE(receive(2, 12));
        const auto after = MurmurGetDiagnostics();
        TEST_ASSERT_EQUAL_UINT32(before.accepted + 1, after.accepted);
        TEST_ASSERT_EQUAL_UINT32(before.rejected + 3, after.rejected);
        uint32_t wireHash = 2166136261U;
        const auto *wire = reinterpret_cast<const uint8_t *>(&packets[2]);
        for (unsigned i = 0; i < size; ++i)
            wireHash = (wireHash ^ wire[i]) * 16777619U;
        TEST_ASSERT_EQUAL_UINT32(wireHash, after.lastRejectedHash);
        const OTA_Packet_s unchanged = packets[2];
        MurmurRecordSlotIgnored(&packets[2]);
        const auto skipped = MurmurGetDiagnostics();
        TEST_ASSERT_EQUAL_UINT32(after.slotIgnored + 1, skipped.slotIgnored);
        TEST_ASSERT_EQUAL_UINT32(wireHash, skipped.lastSlotIgnoredHash);
        TEST_ASSERT_EQUAL_UINT32(after.accepted, skipped.accepted);
        TEST_ASSERT_EQUAL_UINT32(after.rejected, skipped.rejected);
        TEST_ASSERT_EQUAL_MEMORY(&unchanged, &packets[2], size);
        TEST_ASSERT_EQUAL(after.keysReady, skipped.keysReady);
        TEST_ASSERT_EQUAL(after.epochLocked, skipped.epochLocked);
        TEST_ASSERT_TRUE(after.epochLocked);
        MurmurResetCounter();
        const auto reset = MurmurGetDiagnostics();
        TEST_ASSERT_EQUAL_UINT32(after.resets + 1, reset.resets);
        TEST_ASSERT_TRUE(reset.keysReady);
        TEST_ASSERT_FALSE(reset.epochLocked);
    }
}
#endif

int main()
{
    UNITY_BEGIN();
    RUN_TEST(test_uplink_both_sizes);
    RUN_TEST(test_repeated_packet_cannot_acquire);
    RUN_TEST(test_acquisition_packets_remain_replay_protected);
    RUN_TEST(test_nonce_aligned_only_while_packets_use_otanonce);
    RUN_TEST(test_downlink_both_sizes);
    RUN_TEST(test_tampering_does_not_consume_counter);
    RUN_TEST(test_nonce_wrap);
    RUN_TEST(test_relock_does_not_accept_previous_acquisition);
    RUN_TEST(test_late_join_beyond_epoch_255);
    RUN_TEST(test_rate_reset_reserves_fresh_counters);
    RUN_TEST(test_silent_ticks_preserve_nonce_epoch);
    RUN_TEST(test_production_packet_timing);
    RUN_TEST(test_unconfirmed_firmware_never_sends_or_accepts_data);
    RUN_TEST(test_rate_and_sync_cannot_clear_replay_history);
    RUN_TEST(test_repeated_slot_and_backwards_sync_use_distinct_nonces);
    RUN_TEST(test_handshake_through_production_ota_hooks);
    RUN_TEST(test_counter_exhaustion_blocks_application_packets);
    RUN_TEST(test_sparse_downlink_acquires_across_epochs);
    RUN_TEST(test_resync_after_long_disconnect_acquires_quickly);
    RUN_TEST(test_cleartext_sync_is_discovery_only);
    RUN_TEST(test_rate_recovery_preserves_live_history_with_clock_overshoot);
    RUN_TEST(test_one_match_elsewhere_does_not_move_the_count);
    RUN_TEST(test_second_match_moves_the_count);
    RUN_TEST(test_every_good_packet_counts_in_a_deep_fade);
    RUN_TEST(test_fade_does_not_vouch_for_a_new_count);
    RUN_TEST(test_search_goes_on_through_damaged_packets);
    RUN_TEST(test_match_elsewhere_does_not_hide_our_count);
    RUN_TEST(test_slot_slip_during_the_search);
    RUN_TEST(test_different_counts_do_not_confirm_each_other);
    RUN_TEST(test_packets_whole_epochs_away_are_out_of_step);
    RUN_TEST(test_finding_the_count_is_not_out_of_step);
    RUN_TEST(test_first_packet_counts_when_the_count_came_with_the_key);
    RUN_TEST(test_count_of_a_new_key_begins_with_the_exchange);
    RUN_TEST(test_new_telemetry_key_keeps_the_count_of_the_sticks);
    RUN_TEST(test_sync_out_of_step_needs_three_packets);
    RUN_TEST(test_expecting_a_new_key_needs_three_packets);
    RUN_TEST(test_sync_frees_a_telemetry_slot);
    RUN_TEST(test_ratio_decides_how_an_answer_rests);
    RUN_TEST(test_receiver_with_an_old_key_asks);
    RUN_TEST(test_switches_take_turns_with_a_call);
    RUN_TEST(test_sticks_go_on_while_another_receiver_gets_the_key);
    RUN_TEST(test_failed_validation_has_fixed_crypto_budget);
    RUN_TEST(test_acquisition_revisits_epochs_after_nonce_phase_recovers);
    RUN_TEST(test_learned_nonce_offset_remains_fast_across_wrap);
    RUN_TEST(test_disconnect_resets_preserve_cooperative_search_progress);
#if defined(MURMUR_LINK_DIAGNOSTICS)
    RUN_TEST(test_diagnostics_preserve_authentication_and_replay_results);
#endif
    return UNITY_END();
}
