#include "CRSFRouter.h"
#include "LowPassFilter.h"
#include "rxtx_common.h"

#include "crc.h"
#include "stubborn_sender.h"
#include "stubborn_receiver.h"

#include "CRSFParameters.h"
#include "MeanAccumulator.h"
#include "PFD.h"
#include "PWM.h"
#include "RateSearch.h"
#include "dynpower.h"
#include "freqTable.h"
#include "msp.h"
#include "msptypes.h"
#include "options.h"

#include "rx-serial/SerialIO.h"
#include "rx-serial/SerialNOOP.h"
#include "rx-serial/SerialCRSF.h"
#include "rx-serial/SerialSBUS.h"
#include "rx-serial/SerialSUMD.h"
#include "rx-serial/SerialAirPort.h"
#include "rx-serial/SerialHoTT_TLM.h"
#include "rx-serial/SerialScorpion_TLM.h"
#include "rx-serial/SerialMavlink.h"
#include "rx-serial/SerialTramp.h"
#include "rx-serial/SerialSmartAudio.h"
#include "rx-serial/SerialDisplayport.h"
#include "rx-serial/SerialGPS.h"
#include "rx-serial/SecondarySerial.h"

#include "devAnalogVbat.h"
#include "devBaro.h"
#include "devButton.h"
#include "devLED.h"
#include "devRXLUA.h"
#include "devServoOutput.h"
#include "devWIFI.h"
#include "RXEndpoint.h"
#include "RXOTAConnector.h"
#include "rx-serial/devSerialIO.h"
#if defined(MURMUR_ENCRYPT) && defined(MURMUR_LINK_DIAGNOSTICS)
#include "MurmurLock.h"
#endif

#include <LittleFS.h>
#if defined(PLATFORM_ESP8266)
#include <user_interface.h>
#elif defined(PLATFORM_ESP32)
#include "devSerialUpdate.h"
#include "devVTXSPI.h"
#include "devMSPVTX.h"
#include "devThermal.h"
#include "esp_task_wdt.h"
#endif

//
// Code encapsulated by the ARDUINO_CORE_INVERT_FIX #ifdef temporarily fixes EpressLRS issue #2609 which is caused
// by the Arduino core (see https://github.com/espressif/arduino-esp32/issues/9896) and fixed
// by Espressif with Arduino core release 3.0.3 (see https://github.com/espressif/arduino-esp32/pull/9950)
//
// With availability of Arduino core 3.0.3 and upgrading ExpressLRS to Arduino core 3.0.3 the temporary fix
// should be deleted again
//
// ARDUINO_CORE_INVERT_FIX PT1
#define ARDUINO_CORE_INVERT_FIX

#if defined(PLATFORM_ESP32) && defined(ARDUINO_CORE_INVERT_FIX)
#include "driver/uart.h"
#endif
// ARDUINO_CORE_INVERT_FIX PT1 end

//// CONSTANTS ////
#define SEND_LINK_STATS_TO_FC_INTERVAL 100
#define DIVERSITY_ANTENNA_INTERVAL 5
#define DIVERSITY_ANTENNA_RSSI_TRIGGER 5
#define PACKET_TO_TOCK_SLACK 200 // Desired buffer time between Packet ISR and Tock ISR
///////////////////

device_affinity_t ui_devices[] = {
  {&Serial0_device, 1},
#if defined(PLATFORM_ESP32)
  {&Serial1_device, 1},
#if defined(HAS_SERIAL3)
  {&Serial2_device, 1},
#endif
  {&SerialUpdate_device, 1},
#endif
  {&LED_device, 0},
  {&RXLUA_device, 0},
  {&RGB_device, 0},
  {&WIFI_device, 0},
  {&Button_device, 0},
  {&AnalogVbat_device, 0},
  {&ServoOut_device, 1},
  {&Baro_device, 0}, // must come after AnalogVbat_device to slow updates
#if defined(PLATFORM_ESP32) && !defined(PLATFORM_ESP32_C3)
  {&VTxSPI_device, 0},
  {&MSPVTx_device, 0}, // dependency on VTxSPI_device
  {&Thermal_device, 0},
#endif
};

uint8_t antenna = 0;    // which antenna is currently in use
uint8_t geminiMode = 0;

PFD PFDloop;
Crc2Byte ota_crc;
ELRS_EEPROM eeprom;
RxConfig config;

CRSFRouter crsfRouter;
RXEndpoint crsfReceiver;
RXOTAConnector otaConnector;

bool crsfBatterySensorDetected = false;
bool crsfBaroSensorDetected = false;

extern bool webserverPreventAutoStart;
bool pwmSerialDefined = false;
uint32_t serialBaud;

/* SERIAL_PROTOCOL_TX is used by CRSF output */
#define SERIAL_PROTOCOL_TX Serial

SerialIO *serialIO = nullptr;
// serialIO when it is a SerialMavlink, else nullptr. The TX can switch the protocol to MAVLink on a
// receiver with no serial port (serialIO is then a SerialNOOP), so casting serialIO is not safe
static SerialMavlink *serialMavlink = nullptr;

#define SERIAL_PROTOCOL_RX Serial

StubbornSender DataDlSender;
uint8_t DataDlBuffer[CRSF_MAX_PACKET_LEN];
static uint8_t telemetryBurstCount;
static uint8_t telemetryBurstMax;

StubbornReceiver DataUlReceiver;
uint8_t DataUlBuffer[ELRS_DATA_UL_BUFFER];

static uint8_t NextTelemetryType = PACKET_TYPE_LINKSTATS;
static bool telemBurstValid;
/// PFD Filters ////////////////
LPF LPF_Offset(2);
LPF LPF_OffsetDx(4);

/// LQ/RSSI/SNR Calculation //////////
LQCALC<100> LQCalc;
LQCALC<100> LQCalcDVDA;
uint8_t uplinkLQ;
LPF LPF_UplinkRSSI0(5);  // track rssi per antenna
LPF LPF_UplinkRSSI1(5);
MeanAccumulator<int32_t, int8_t, -16> SnrMean;

static uint8_t scanIndex;
uint8_t ExpressLRS_nextAirRateIndex;
int8_t SwitchModePending;

int32_t PfdPrevRawOffset;
RXtimerState_e RXtimerState;
uint32_t GotConnectionMillis = 0;
const uint32_t ConsiderConnGoodMillis = 1000; // minimum time before we can consider a connection to be 'good'
bool doStartTimer = false;

///////////////////////////////////////////////

static bool alreadyTLMresp = false;
// The serial protocol in use before the TX switched us to MAVLink, restored when it switches back
static eSerialProtocol protocolBeforeMavlink = PROTOCOL_CRSF;

//////////////////////////////////////////////////////////////

///////Variables for Telemetry and Link Quality///////////////
uint32_t LastValidPacket = 0;           //Time the last valid packet was recv
uint32_t LastSyncPacket = 0;            //Time the last valid packet was recv

#if defined(MURMUR_ENCRYPT) && defined(MURMUR_LINK_DIAGNOSTICS)
void MurmurFormatRxTiming(char *text, size_t size)
{
    uint8_t state, timer, nonce, hop;
    uint32_t age;
    int32_t offset, derivative;
    {
        MurmurLock lock;
        state = connectionState;
        timer = RXtimerState;
        nonce = OtaNonce;
        hop = FHSSgetCurrIndex();
        age = millis() - LastValidPacket;
        offset = LPF_Offset.value();
        derivative = LPF_OffsetDx.value();
    }
    snprintf(text, size, "S:%u T:%u N:%u H:%u AGE:%lums PFD:%ld/%ld",
        unsigned(state), unsigned(timer), unsigned(nonce), unsigned(hop),
        (unsigned long)age, (long)offset, (long)derivative);
#if defined(PLATFORM_ESP8266)
    extern uint32_t MurmurGetTimerMaxLateUs();
    const size_t used = strlen(text);
    if (used < size)
        snprintf(text + used, size - used, " LATE:%luus",
            (unsigned long)MurmurGetTimerMaxLateUs());
#endif
}
#endif

static uint32_t SendLinkStatstoFCintervalLastSent;

int16_t RFnoiseFloor; //measurement of the current RF noise floor
#if defined(DEBUG_RX_SCOREBOARD)
static bool lastPacketCrcError;
#endif
///////////////////////////////////////////////////////////////

/// Variables for Sync Behaviour ////
uint32_t cycleInterval; // in ms
uint32_t RFmodeLastCycled = 0;
#define RFmodeCycleMultiplierSlow 10
uint8_t RFmodeCycleMultiplier;
bool LockRFmode = false;
///////////////////////////////////////

#if defined(DEBUG_BF_LINK_STATS)
// Debug vars
uint8_t debug1 = 0;
uint8_t debug2 = 0;
uint8_t debug3 = 0;
int8_t debug4 = 0;
///////////////////////////////////////
#endif

#if defined(DEBUG_RCVR_LINKSTATS)
static bool debugRcvrLinkstatsPending;
static uint8_t debugRcvrLinkstatsFhssIdx;
#endif

bool BindingModeRequest = false;

extern void setWifiUpdateModeLinkActive();

uint8_t getLq()
{
    return LQCalc.getLQ();
}

bool getGpsTelemetry(gps_telemetry_t &out)
{
    return SerialGPS::getTelemetryInfo(out);
}

static inline void checkGeminiMode()
{
    if (isDualRadio())
    {
        geminiMode = config.GetAntennaMode() || FHSSuseDualBand; // Force Gemini when in DualBand mode.  Whats the point of using a single frequency!
    }
}

static uint8_t minLqForChaos()
{
    // Determine the most number of CRC-passing packets we could receive on
    // a single channel out of 100 packets that fill the LQcalc span.
    // The LQ must be GREATER THAN this value, not >=
    // The amount of time we coexist on the same channel is
    // 100 divided by the total number of packets in a FHSS loop (rounded up)
    // and there would be 4x packets received each time it passes by so
    // FHSShopInterval * ceil(100 / FHSShopInterval * numfhss) or
    // FHSShopInterval * trunc((100 + (FHSShopInterval * numfhss) - 1) / (FHSShopInterval * numfhss))
    // With a interval of 4 this works out to: 2.4=4, FCC915=4, AU915=8, EU868=8, EU/AU433=36
    const uint32_t numfhss = FHSSgetChannelCount();
    const uint8_t interval = ExpressLRS_currAirRate_Modparams->FHSShopInterval;
    return interval * ((interval * numfhss + 99) / (interval * numfhss));
}

void ICACHE_RAM_ATTR getRFlinkInfo()
{
    int32_t rssiDBM = Radio.LastPacketRSSI;

    if (GPIO_PIN_NSS_2 != UNDEF_PIN)
    {
        int32_t rssiDBM2 = Radio.LastPacketRSSI2;

        #if !defined(DEBUG_RCVR_LINKSTATS)
        rssiDBM = LPF_UplinkRSSI0.update(rssiDBM);
        rssiDBM2 = LPF_UplinkRSSI1.update(rssiDBM2);
        #endif
        rssiDBM = (rssiDBM > 0) ? 0 : rssiDBM;
        rssiDBM2 = (rssiDBM2 > 0) ? 0 : rssiDBM2;

        // BetaFlight/iNav expect positive values for -dBm (e.g. -80dBm -> sent as 80)
        linkStats.uplink_RSSI_1 = -rssiDBM;
        linkStats.uplink_RSSI_2 = -rssiDBM2;
        antenna = (Radio.GetProcessingPacketRadio() == SX12XX_Radio_1) ? 0 : 1;
    }
    else if (antenna == 0)
    {
        #if !defined(DEBUG_RCVR_LINKSTATS)
        rssiDBM = LPF_UplinkRSSI0.update(rssiDBM);
        #endif
        if (rssiDBM > 0) rssiDBM = 0;
        // BetaFlight/iNav expect positive values for -dBm (e.g. -80dBm -> sent as 80)
        linkStats.uplink_RSSI_1 = -rssiDBM;
    }
    else
    {
        #if !defined(DEBUG_RCVR_LINKSTATS)
        rssiDBM = LPF_UplinkRSSI1.update(rssiDBM);
        #endif
        if (rssiDBM > 0) rssiDBM = 0;
        // BetaFlight/iNav expect positive values for -dBm (e.g. -80dBm -> sent as 80)
        // May be overwritten below if DEBUG_BF_LINK_STATS is set
        linkStats.uplink_RSSI_2 = -rssiDBM;
    }

    SnrMean.add(Radio.LastPacketSNRRaw);

    linkStats.active_antenna = antenna;
    linkStats.uplink_SNR = SNR_DESCALE(Radio.LastPacketSNRRaw); // possibly overriden below
    //linkStats.uplink_Link_quality = uplinkLQ; // handled in Tick
    linkStats.rf_Mode = ExpressLRS_currAirRate_Modparams->enum_rate;
    //DBGLN(linkStats.uplink_RSSI_1);
    #if defined(DEBUG_BF_LINK_STATS)
    linkStats.downlink_RSSI_1 = debug1;
    linkStats.downlink_Link_quality = debug2;
    linkStats.downlink_SNR = debug3;
    linkStats.uplink_RSSI_2 = debug4;
    #endif

    #if defined(DEBUG_RCVR_LINKSTATS)
    // DEBUG_RCVR_LINKSTATS gets full precision SNR, override the value
    linkStats.uplink_SNR = Radio.LastPacketSNRRaw;
    debugRcvrLinkstatsFhssIdx = FHSSusePrimaryFreqBand ? FHSSsequence[FHSSptr] : FHSSsequence_DualBand[FHSSptr];
    #endif
}

void SetRFLinkRate(uint8_t index, bool bindMode) // Set speed of RF link
{
    expresslrs_mod_settings_s *const ModParams = get_elrs_airRateConfig(index);
    expresslrs_rf_pref_params_s *const RFperf = get_elrs_RFperfParams(index);

    // Binding always uses invertIQ
    bool invertIQ = bindMode || (UID[5] & 0x01);

    uint32_t interval = ModParams->interval;
#if defined(DEBUG_FREQ_CORRECTION) && defined(RADIO_SX128X)
    interval = interval * 12 / 10; // increase the packet interval by 20% to allow adding packet header
#endif

    hwTimer::updateInterval(interval);

#if defined(RADIO_LR1121) || defined(RADIO_LR2021)
    FHSSusePrimaryFreqBand = !RadioBandMod::isB2G4(ModParams->radio_type);
    FHSSuseDualBand = RadioBandMod::isBDUAL(ModParams->radio_type);
#endif

    Radio.Config(ModParams->bw, ModParams->sf, ModParams->cr, FHSSgetInitialFreq(),
                 ModParams->PreambleLen, invertIQ, ModParams->PayloadLength
#if defined(RADIO_SX128X)
                 , OtaGetUidSeed(), OtaCrcInitializer, ModParams->radio_type
#elif defined(RADIO_LR1121)
                 , ModParams->radio_type, (uint8_t)UID[5], (uint8_t)UID[4]
#elif defined(RADIO_LR2021)
                 , ModParams->radio_type, (uint8_t)UID[5], (uint8_t)UID[4]
                 , OtaGetUidSeed(), OtaCrcInitializer
#endif
                 );

#if defined(RADIO_LR1121) || defined(RADIO_LR2021)
    if (FHSSuseDualBand)
    {
        Radio.Config(ModParams->bw2, ModParams->sf2, ModParams->cr2, FHSSgetInitialGeminiFreq(),
                    ModParams->PreambleLen2, invertIQ, ModParams->PayloadLength,
                    ModParams->radio_type, (uint8_t)UID[5], (uint8_t)UID[4],
#if defined(RADIO_LR2021)
                    OtaGetUidSeed(), OtaCrcInitializer,
#endif
                    SX12XX_Radio_2);
    }
#endif

    Radio.FuzzySNRThreshold = (RFperf->DynpowerSnrThreshUp == DYNPOWER_SNR_THRESH_NONE) ? 0 : (RFperf->DynpowerSnrThreshDn - RFperf->DynpowerSnrThreshUp);

    checkGeminiMode();
    if (geminiMode)
    {
        Radio.SetFrequencyReg(FHSSgetInitialGeminiFreq(), SX12XX_Radio_2, false);
    }

    OtaUpdateSerializers(smWideOr8ch, ModParams->PayloadLength);
    DataUlReceiver.setMaxPackageIndex(ELRS_MSP_MAX_PACKAGES);
    DataDlSender.setMaxPackageIndex(OtaIsFullRes ? ELRS8_DATA_DL_MAX_PACKAGES : ELRS4_DATA_DL_MAX_PACKAGES);

    // Wait for (11/10) 110% of time it takes to cycle through all freqs in FHSS table (in ms)
    cycleInterval = ((uint32_t)11U * FHSSgetChannelCount() * ModParams->FHSShopInterval * interval) / (10U * 1000U);

    ExpressLRS_currAirRate_Modparams = ModParams;
    ExpressLRS_currAirRate_RFperfParams = RFperf;
    ExpressLRS_nextAirRateIndex = index; // presumably we just handled this
    telemBurstValid = false;

    LbtEnableIfRequired();
}

static void ICACHE_RAM_ATTR HandleFHSS()
{
    uint8_t modresultFHSS = OtaNonce % ExpressLRS_currAirRate_Modparams->FHSShopInterval;

    if ((ExpressLRS_currAirRate_Modparams->FHSShopInterval == 0) || InBindingMode || (modresultFHSS != 0) || (connectionState == disconnected))
    {
        return;
    }

    if (geminiMode)
    {
        if (((OtaNonce / ExpressLRS_currAirRate_Modparams->FHSShopInterval) % 2 == 0) || FHSSuseDualBand) // When in DualBand do not switch between radios.  The OTA modulation paramters and HighFreq/LowFreq Tx amps are set during Config.

        {
            Radio.SetFrequencyReg(FHSSgetNextFreq(), SX12XX_Radio_1, false);
            Radio.SetFrequencyReg(FHSSgetGeminiFreq(), SX12XX_Radio_2, false);
        }
        else
        {
            // Write radio1 first. This optimises the SPI traffic order.
            uint32_t freqRadio2 = FHSSgetNextFreq();
            Radio.SetFrequencyReg(FHSSgetGeminiFreq(), SX12XX_Radio_1, false);
            Radio.SetFrequencyReg(freqRadio2, SX12XX_Radio_2, false);
        }
    }
    else
    {
        Radio.SetFrequencyReg(FHSSgetNextFreq(), SX12XX_Radio_All, false);
    }

#if defined(RADIO_SX127X)
    // SX127x radio has to reset receive mode after hopping
    uint8_t modresultTLM = OtaNonce % ExpressLRS_currTlmDenom;
    if (modresultTLM != 0 || ExpressLRS_currTlmDenom == 1) // if we are about to send a tlm response don't bother going back to rx
    {
        Radio.RXnb();
    }
#endif
    LbtCcaTimerStart();
}

void ICACHE_RAM_ATTR LinkStatsToOta(OTA_LinkStats_s * const ls)
{
    // The value in linkstatistics is "positivized" (inverted polarity)
    // and must be inverted on the TX side. Positive values are used
    // so save a bit to encode which antenna is in use
    ls->uplink_RSSI_1 = linkStats.uplink_RSSI_1;
    ls->uplink_RSSI_2 = linkStats.uplink_RSSI_2;
    ls->antenna = antenna;
    ls->modelMatch = connectionHasModelMatch;
    ls->lq = linkStats.uplink_Link_quality;
    ls->trueDiversityAvailable = isDualRadio();
#if defined(DEBUG_FREQ_CORRECTION)
    ls->SNR = FreqCorrection * 127 / FreqCorrectionMax;
#else
    if (SnrMean.getCount())
    {
        ls->SNR = SnrMean.mean();
    }
    else
    {
        ls->SNR = SnrMean.previousMean();
    }
#endif
}

#define GenerateOtaDataDl(ota, member, ls)  {\
   const size_t dataLen = sizeof(otaPkt.ota.member.payload); \
   otaPkt.ota.data_dl.stubbornAck = DataUlReceiver.GetCurrentConfirm(); \
   if (geminiMode && OTA_GEMINI_SPLIT_DL) \
    { \
        sendGeminiBuffer = true; \
        WORD_ALIGNED_ATTR uint8_t geminiSpanBuffer[2 * dataLen] = {0}; \
\
        otaPkt.ota.data_dl.packageIndex = DataDlSender.GetCurrentPayload(geminiSpanBuffer, sizeof(geminiSpanBuffer)); \
        memcpy(otaPkt.ota.member.payload, geminiSpanBuffer, dataLen); \
        if (ls) LinkStatsToOta(ls); \
\
        otaPktGemini = otaPkt; \
        memcpy(otaPktGemini.ota.member.payload, &geminiSpanBuffer[dataLen], dataLen); \
    } \
    else \
    { \
        otaPkt.ota.data_dl.packageIndex = DataDlSender.GetCurrentPayload(otaPkt.ota.member.payload, dataLen); \
        if (ls) LinkStatsToOta(ls); \
    } \
}

#if defined(MURMUR_ENCRYPT)
static bool murmurSlotIsFree = false; // a telemetry slot that we leave to another receiver with the same phrase
#endif

bool ICACHE_RAM_ATTR HandleSendDataDl()
{
    uint8_t modresult = OtaNonce % ExpressLRS_currTlmDenom;

#if defined(MURMUR_ENCRYPT)
    murmurSlotIsFree = false;
#endif
    if ((connectionState == disconnected) || (ExpressLRS_currTlmDenom == 1) || (alreadyTLMresp == true) || (modresult != 0)
#if !defined(MURMUR_ENCRYPT)
        || !teamraceHasModelMatch
#endif
        )
    {
        return false; // don't bother sending tlm if disconnected or TLM is off
    }
#if defined(MURMUR_ENCRYPT)
    // In a team race the receiver that isn't selected is silent, too. But after a restart of the TX it has to get
    // the new key, or it would never see that it is selected again.
    if (!MurmurUseTelemetrySlot(ExpressLRS_currTlmDenom) || !(teamraceHasModelMatch || MurmurNeedsKey()))
    {
        murmurSlotIsFree = true;
        alreadyTLMresp = true; // the TX doesn't send now, so don't count a missed packet
#if defined(RADIO_SX127X)
        Radio.RXnb(); // when this slot has a new channel, HandleFHSS() has left the radio in standby for the telemetry
#endif
        return false;
    }
#endif

    // ESP requires word aligned buffer
    WORD_ALIGNED_ATTR OTA_Packet_s otaPkt = {0};
    WORD_ALIGNED_ATTR OTA_Packet_s otaPktGemini = {0};
    alreadyTLMresp = true;
    bool sendGeminiBuffer = false;

    bool tlmQueued = false;
    if (firmwareOptions.is_airport)
    {
        tlmQueued = ((SerialAirPort *)serialIO)->isTlmQueued();
    }
    else
    {
        tlmQueued = DataDlSender.IsActive();
    }

#if defined(MURMUR_ENCRYPT)
    if (MurmurPrepareSessionPacket(&otaPkt))
    {
        // Session packets use one common envelope on both radios.
    }
    else
#endif
    if (NextTelemetryType == PACKET_TYPE_LINKSTATS || !tlmQueued)
    {
        otaPkt.std.type = PACKET_TYPE_LINKSTATS;
        if (OtaIsFullRes)
        {
            GenerateOtaDataDl(full, data_dl.ul_link_stats,
                &otaPkt.full.data_dl.ul_link_stats.stats);
        }
        else
        {
            GenerateOtaDataDl(std, data_dl.ul_link_stats,
                &otaPkt.std.data_dl.ul_link_stats.stats);
        }

        NextTelemetryType = PACKET_TYPE_DATA;
        // Start the count at 1 because the next will be DATA and doing +1 before checking
        // against Max below is for some reason 10 bytes more code
        telemetryBurstCount = 1;
    }
    else // if tlmQueued
    {
        if (telemetryBurstCount < telemetryBurstMax)
        {
            telemetryBurstCount++;
        }
        else
        {
            NextTelemetryType = PACKET_TYPE_LINKSTATS;
        }

        otaPkt.std.type = PACKET_TYPE_DATA;
        if (firmwareOptions.is_airport)
        {
            OtaPackAirportData(&otaPkt, &((SerialAirPort *)serialIO)->apInputBuffer);
        }
        else if (OtaIsFullRes)
        {
            GenerateOtaDataDl(full, data_dl, nullptr);
        }
        else
        {
            GenerateOtaDataDl(std, data_dl, nullptr);
        }
    }

    OtaGeneratePacketCrc(&otaPkt);
    if (sendGeminiBuffer)
    {
        OtaGeneratePacketCrc(&otaPktGemini);
    }

    SX12XX_Radio_Number_t transmittingRadio;
#if !defined(MURMUR_ENCRYPT)
    if (config.GetForceTlmOff())
    {
        transmittingRadio = SX12XX_Radio_NONE;
    }
    else
#endif
    {
        transmittingRadio = LbtChannelIsClear(SX12XX_Radio_All);   // weed out the radio(s) if channel in use
        if (isDualRadio() && !geminiMode && transmittingRadio == SX12XX_Radio_All) // If the receiver is in diversity mode, only send TLM on a single radio.
        {
            transmittingRadio = Radio.GetStrongestReceivingRadio(); // Pick the radio with best rf connection to the tx.
        }
    }

    // Gemini flips frequencies between radios on the rx side only.  This is to help minimise antenna cross polarization.
    // The payloads need to be switch when this happens.
    // GemX does not switch due to the time required to reconfigure the LR1121 params.
    if ((OtaNonce/ExpressLRS_currAirRate_Modparams->FHSShopInterval) % 2 == 0 || !sendGeminiBuffer || FHSSuseDualBand)
    {
        Radio.TXnb((uint8_t*)&otaPkt, sendGeminiBuffer, (uint8_t*)&otaPktGemini, transmittingRadio);
    }
    else
    {
        Radio.TXnb((uint8_t*)&otaPktGemini, sendGeminiBuffer, (uint8_t*)&otaPkt, transmittingRadio);
    }

    if (transmittingRadio == SX12XX_Radio_NONE)
    {
        // No packet will be sent due to LBT / Telem forced off.
        // Defer TXdoneCallback() to prepare for TLM when the IRQ is normally triggered.
        deferExecutionMicros(ExpressLRS_currAirRate_RFperfParams->TOA, Radio.TXdoneCallback);
    }

    return true;
}

int32_t ICACHE_RAM_ATTR HandleFreqCorr(bool value, SX12XX_Radio_Number_t radio)
{
    int32_t tempFC = FreqCorrection;
    if (radio == SX12XX_Radio_2)
    {
        tempFC = FreqCorrection_2;
    }

    if (value)
    {
        if (tempFC > FreqCorrectionMin)
        {
            tempFC--; // FREQ_STEP units
            if (tempFC == FreqCorrectionMin)
            {
                DBGLN("Max -FreqCorrection reached!");
            }
        }
    }
    else
    {
        if (tempFC < FreqCorrectionMax)
        {
            tempFC++; // FREQ_STEP units
            if (tempFC == FreqCorrectionMax)
            {
                DBGLN("Max +FreqCorrection reached!");
            }
        }
    }

    if (radio == SX12XX_Radio_1)
    {
        FreqCorrection = tempFC;
    }
    else
    {
        FreqCorrection_2 = tempFC;
    }

    return tempFC;
}

void ICACHE_RAM_ATTR updatePhaseLock()
{
    if (connectionState != disconnected && PFDloop.hasResult())
    {
        int32_t RawOffset = PFDloop.calcResult();
        int32_t Offset = LPF_Offset.update(RawOffset);
        int32_t OffsetDx = LPF_OffsetDx.update(RawOffset - PfdPrevRawOffset);
        PfdPrevRawOffset = RawOffset;

        if (RXtimerState == tim_locked)
        {
            // limit rate of freq offset adjustment
            if (OtaNonce % 8 == 0)
            {
                if (Offset > 0)
                {
                    hwTimer::incFreqOffset();
                }
                else if (Offset < 0)
                {
                    hwTimer::decFreqOffset();
                }
            }
        }

        if (connectionState != connected)
        {
            hwTimer::phaseShift(RawOffset >> 1);
        }
        else
        {
            hwTimer::phaseShift(Offset >> 2);
        }

        DBGVLN("%d:%d:%d:%d:%d", Offset, RawOffset, OffsetDx, hwTimer::getFreqOffset(), uplinkLQ);
        UNUSED(OffsetDx); // complier warning if no debug
    }

    PFDloop.reset();
}

void ICACHE_RAM_ATTR HWtimerCallbackTick() // this is 180 out of phase with the other callback, occurs mid-packet reception
{
    if (ExpressLRS_currAirRate_Modparams->numOfSends == 1)
    {
        // Save the LQ value before the inc() reduces it by 1
        uplinkLQ = LQCalc.getLQ();
    } else
    if (!((OtaNonce - 1) % ExpressLRS_currAirRate_Modparams->numOfSends))
    {
        uplinkLQ = LQCalcDVDA.getLQ();
        LQCalcDVDA.inc();
    }

    linkStats.uplink_Link_quality = uplinkLQ;
    // Only advance the LQI period counter if we didn't send Telemetry this period
    if (!alreadyTLMresp)
        LQCalc.inc();

    alreadyTLMresp = false;
}

//////////////////////////////////////////////////////////////
// flip to the other antenna
// no-op if GPIO_PIN_ANT_CTRL not defined
static inline void switchAntenna()
{
    if (GPIO_PIN_ANT_CTRL != UNDEF_PIN && config.GetAntennaMode() == 2)
    {
        // 0 and 1 is use for gpio_antenna_select
        // 2 is diversity
        antenna = !antenna;
        (antenna == 0) ? LPF_UplinkRSSI0.reset() : LPF_UplinkRSSI1.reset(); // discard the outdated value after switching
        digitalWrite(GPIO_PIN_ANT_CTRL, antenna);
    }
}

static void ICACHE_RAM_ATTR updateDiversity()
{

    if (GPIO_PIN_ANT_CTRL != UNDEF_PIN)
    {
        if(config.GetAntennaMode() == 2)
        {
            // 0 and 1 is use for gpio_antenna_select
            // 2 is diversity
            static int32_t prevRSSI;        // saved rssi so that we can compare if switching made things better or worse
            static int32_t antennaLQDropTrigger;
            static int32_t antennaRSSIDropTrigger;
            int32_t rssi = (antenna == 0) ? LPF_UplinkRSSI0.value() : LPF_UplinkRSSI1.value();
            int32_t otherRSSI = (antenna == 0) ? LPF_UplinkRSSI1.value() : LPF_UplinkRSSI0.value();

            //if rssi dropped by the amount of DIVERSITY_ANTENNA_RSSI_TRIGGER
            if ((rssi < (prevRSSI - DIVERSITY_ANTENNA_RSSI_TRIGGER)) && antennaRSSIDropTrigger >= DIVERSITY_ANTENNA_INTERVAL)
            {
                switchAntenna();
                antennaLQDropTrigger = 1;
                antennaRSSIDropTrigger = 0;
            }
            else if (rssi > prevRSSI || antennaRSSIDropTrigger < DIVERSITY_ANTENNA_INTERVAL)
            {
                prevRSSI = rssi;
                antennaRSSIDropTrigger++;
            }

            // if we didn't get a packet switch the antenna
            if (!LQCalc.currentIsSet() && antennaLQDropTrigger == 0)
            {
                switchAntenna();
                antennaLQDropTrigger = 1;
                antennaRSSIDropTrigger = 0;
            }
            else if (antennaLQDropTrigger >= DIVERSITY_ANTENNA_INTERVAL)
            {
                // We switched antenna on the previous packet, so we now have relatively fresh rssi info for both antennas.
                // We can compare the rssi values and see if we made things better or worse when we switched
                if (rssi < otherRSSI)
                {
                    // things got worse when we switched, so change back.
                    switchAntenna();
                    antennaLQDropTrigger = 1;
                    antennaRSSIDropTrigger = 0;
                }
                else
                {
                    // all good, we can stay on the current antenna. Clear the flag.
                    antennaLQDropTrigger = 0;
                }
            }
            else if (antennaLQDropTrigger > 0)
            {
                antennaLQDropTrigger ++;
            }
        }
        else
        {
            digitalWrite(GPIO_PIN_ANT_CTRL, config.GetAntennaMode());
            antenna = config.GetAntennaMode();
        }
    }
    if (GPIO_PIN_ANT_GROUP != UNDEF_PIN)
    {
        digitalWrite(GPIO_PIN_ANT_GROUP, config.GetAntennaGroup());
    }
}

void ICACHE_RAM_ATTR HWtimerCallbackTock()
{
    PFDloop.intEvent(micros()); // our internal osc just fired

    bool const channelDataComplete = OtaIsChannelDataComplete(ChannelData);
    if (channelDataComplete)
    {
        if (ExpressLRS_currAirRate_Modparams->numOfSends > 1 && !(OtaNonce % ExpressLRS_currAirRate_Modparams->numOfSends))
        {
            if (connectionHasModelMatch)
            {
                if (LQCalcDVDA.currentIsSet())
                {
                    crsfRCFrameAvailable();
                    if (teamraceHasModelMatch)
                        servoNewChannelsAvailable();
                }
                else
                {
                    crsfRCFrameMissed();
                }
            }
        }
        else if (ExpressLRS_currAirRate_Modparams->numOfSends == 1)
        {
            if (!LQCalc.currentIsSet())
            {
                crsfRCFrameMissed();
            }
        }

        // For any serial drivers that need to send on a regular cadence (i.e. CRSF to betaflight)
        sendImmediateRC();
    }

    OtaNonce++;
#if defined(MURMUR_ENCRYPT)
    extern void MurmurTrackNonce();
    MurmurTrackNonce();
#endif
    HandleFHSS();
    updateDiversity();
    bool tlmSent = HandleSendDataDl();
    updatePhaseLock();

    #if defined(DEBUG_RX_SCOREBOARD)
    static bool lastPacketWasTelemetry = false;
    if (!LQCalc.currentIsSet() && !lastPacketWasTelemetry)
        DBGW(lastPacketCrcError ? '.' : '_');
    lastPacketCrcError = false;
    lastPacketWasTelemetry = tlmSent;
    #else
    UNUSED(tlmSent);
    #endif
}

#if defined(MURMUR_ENCRYPT)
static volatile bool murmurSavedAhead; // the saved rate was only announced, the TX has not been heard there yet
static bool murmurSavedTooLate; // the TX did not turn up on such a rate in time, so don't save ahead again
static uint32_t murmurLostMillis; // when the slot timer stopped, for MurmurResyncCounter()
static volatile uint32_t murmurTentativeMillis; // when a SYNC started this connection
static uint32_t murmurFragmentMillis; // when fragments that fit together came in last
static uint8_t murmurLockedRate, murmurAltRate; // rate we connected on, other rate the TX may be on
static bool murmurAltIsOld; // the other rate is the one we came from, not one a SYNC moved us to
static uint8_t murmurSeenRate; // rate the locked-rate fallback last saw
static uint32_t murmurAltSince; // when the locked receiver last changed rate
// Wait at least this long for a SYNC on either rate. With few hop channels or at 1000Hz, 4 hop
// cycles can be over before the TX has announced a change and saved it. The TX then sends one
// SYNC, and if that is lost, the next one can take almost 2 s.
static constexpr uint32_t murmurMinRateWait = 2000;
// The pilot may go straight back to the old rate. A receiver that misses that would stay on the new
// one for good, so it also tries the old rate until the new one has worked for this long.
static constexpr int32_t murmurOldRateMemory = 10000;
// A restarted receiver can't check any packet until it has a SYNC, and the TX takes up to 2 s to
// notice the restart and send them often. So while searching all rates, wait at least this long
// where its packets come in. Coming back to that rate can take half a minute.
static constexpr uint32_t murmurHeardWait = 5000;
static volatile bool murmurHeard; // packets have come in since the search moved to this rate, and they fit it
static RateSearch murmurSearch;

// Rates with the same modulation hear each other: the packets of 200Hz Full come in at 250Hz too, and the
// wait would be in vain. There they are not a whole number of slots apart, or go on when the TX would have
// hopped already.
static void ICACHE_RAM_ATTR murmurHear(uint32_t const timeUs)
{
    static uint32_t first; // packet since the TX came to this channel
    uint32_t const slot = ExpressLRS_currAirRate_Modparams->interval;
    uint32_t const since = timeUs - first;
    bool const isFirst = since >= 2 * slot * ExpressLRS_currAirRate_Modparams->FHSShopInterval;
    if (isFirst)
        first = timeUs;
    // Right after the start any packet will do, because this rate worked last. With one radio on each band,
    // the two copies of a packet don't end at the same time.
    if (isFirst || RFmodeCycleMultiplier != 1 || FHSSuseDualBand)
        murmurHeard = true;
    else if (since > 1500) // not just the same packet from the second radio
        murmurHeard = since + 500 < 4 * slot && (since + 500) % slot <= 1000;
}

// Authenticated packets in the last half second, decrypted at OtaNonce itself, prove
// our nonce and FHSS position. The TX's current SYNC always agrees with them, so one
// that does not is stale and is ignored. Only authenticated packets update
// LastValidPacket. A disconnect or rate change resets the counter lock, so the proof
// never carries over; a slot slip (packets decrypting at OtaNonce - 1) lets SYNC
// correct the clock as before.
static bool ICACHE_RAM_ATTR murmurLinkProven(uint32_t now)
{
    return connectionState != disconnected && MurmurNonceAligned() && now - LastValidPacket < 500;
}

// Some rates have the same modulation, for example 200Hz and 50Hz DVDA. After a change between two
// of them we can still hear the TX on the old rate, where it goes on announcing the change for up to
// 120ms. Don't take such a SYNC for one of the new rate: when the TX changes, its nonce and its
// hopping start again at 0. Until then both go on from the first announcement.
static bool ICACHE_RAM_ATTR murmurOldRateSync(uint8_t rateIdx, OTA_Sync_s const * const otaSync)
{
    static uint32_t announcedMicros;
    static const expresslrs_mod_settings_s *oldRate; // nullptr: no change announced
    static uint8_t announcedNonce, announcedFhss;

    const uint32_t now = micros();
    if (rateIdx != ExpressLRS_currAirRate_Modparams->index)
    {
        // If the SYNC does not fit our own count, the TX is on that rate already
        const bool inStep = connectionState == connected
            && otaSync->nonce == OtaNonce && otaSync->fhssIndex == FHSSgetCurrIndex();
        oldRate = inStep ? ExpressLRS_currAirRate_Modparams : nullptr;
        announcedMicros = now;
        announcedNonce = otaSync->nonce;
        announcedFhss = otaSync->fhssIndex;
        return false;
    }

    const uint32_t passed = now - announcedMicros;
    if (passed > 200000)
        oldRate = nullptr;
    if (oldRate == nullptr || connectionState != disconnected)
        return false;
    const uint32_t nonce = announcedNonce + (passed + oldRate->interval / 2) / oldRate->interval;
    const uint32_t hops = nonce / oldRate->FHSShopInterval - announcedNonce / oldRate->FHSShopInterval;
    return otaSync->nonce == (uint8_t)nonce && otaSync->fhssIndex == (announcedFhss + hops) % FHSSgetSequenceCount();
}

// Stop the slot timer just after a tock(), when no packet is about to end. A tock() that sends
// telemetry can take longer than 250us itself, so don't wait past the next one.
static void murmurStopTimer()
{
    const uint32_t lastTock = PFDloop.getIntEventTime();
    if (hwTimer::running)
    {
        // The web server runs in its own task and may stop the timer meanwhile
        while(hwTimer::running && micros() - lastTock > 250 && PFDloop.getIntEventTime() == lastTock);
        hwTimer::stop();
    }
    // An ESP8285 stops its servo outputs after 50ms without this, and a save often follows
    PWM.feedWatchdog();
}

// The link is lost, or a SYNC that does not fit starts it over
static void ICACHE_RAM_ATTR murmurConnectionEnds()
{
    if (connectionState != connected)
        return;
    murmurSeenRate = UINT8_MAX; // cycleRfMode() starts with a full wait on this rate
    if ((int32_t)(LastValidPacket - GotConnectionMillis) > murmurOldRateMemory)
        murmurAltRate = murmurLockedRate;
}
#endif

void LostConnection(bool resumeRx)
{
    DBGLN("lost conn fc=%d fo=%d", FreqCorrection, hwTimer::getFreqOffset());

#if defined(MURMUR_ENCRYPT)
    // Do this while still connected. Once disconnected, a SYNC that arrives before the next tock()
    // would start a new connection, which the rest of this function then cuts short.
    if (!InBindingMode)
        murmurStopTimer();
    extern void MurmurResetCounter();
    MurmurResetCounter();
    if (connectionState != disconnected) murmurLostMillis = millis();
    murmurConnectionEnds();
#endif

    setConnectionState(disconnected); //set lost connection
    RXtimerState = tim_disconnected;
    hwTimer::resetFreqOffset();
    PfdPrevRawOffset = 0;
    GotConnectionMillis = 0;
    uplinkLQ = 0;
    LQCalc.reset();
    LQCalcDVDA.reset();
    LPF_Offset.init(0);
    LPF_OffsetDx.init(0);
    alreadyTLMresp = false;
    OtaResetChannelDataComplete();

    if (!InBindingMode)
    {
        if (hwTimer::running)
        {
            while(micros() - PFDloop.getIntEventTime() > 250); // time it just after the tock()
            hwTimer::stop();
        }
        SetRFLinkRate(ExpressLRS_nextAirRateIndex, false); // also sets to initialFreq
        // If not resumRx, Radio will be left in SX127x_OPMODE_STANDBY / SX1280_MODE_STDBY_XOSC
        if (resumeRx)
        {
            Radio.RXnb();
        }
    }
}

void ICACHE_RAM_ATTR TentativeConnection(unsigned long now)
{
#if defined(MURMUR_ENCRYPT)
    murmurConnectionEnds();
    murmurTentativeMillis = now;
#endif
    PFDloop.reset();
    setConnectionState(tentative);
    connectionHasModelMatch = false;
    ChannelDataReset();
    OtaResetChannelDataComplete();
    RXtimerState = tim_disconnected;
    DBGLN("tentative conn");
    PfdPrevRawOffset = 0;
    LPF_Offset.init(0);
    SnrMean.reset();
    RFmodeLastCycled = now; // give another 3 sec for lock to occur

    // Use this rate as the initial rate next time if we connected on it
    config.SetRateInitialIdx(ExpressLRS_nextAirRateIndex);
#if defined(MURMUR_ENCRYPT)
    murmurSavedAhead = ExpressLRS_nextAirRateIndex != ExpressLRS_currAirRate_Modparams->index;
#endif
    // And stop counting toward binding mode
    if (config.GetPowerOnCounter() != 0)
    {
        config.SetPowerOnCounter(0);
    }

    // The caller MUST call hwTimer::resume(). It is not done here because
    // the timer ISR will fire immediately and preempt any other code
}

void GotConnection(unsigned long now)
{
    if (connectionState == connected)
    {
        return; // Already connected
    }

#if defined(MURMUR_ENCRYPT)
    const uint8_t rate = ExpressLRS_currAirRate_Modparams->index;
    if (LockRFmode && rate != murmurLockedRate)
    {
        murmurAltRate = murmurLockedRate;
        murmurAltIsOld = true;
    }
    else if (!murmurAltIsOld) // after a dropout, keep the old rate if we still remember it
        murmurAltRate = rate;
    murmurLockedRate = murmurSeenRate = rate;
#endif
    LockRFmode = firmwareOptions.lock_on_first_connection;

    setConnectionState(connected); //we got a packet, therefore no lost connection
    RXtimerState = tim_tentative;
    GotConnectionMillis = now;
    webserverPreventAutoStart = true;

    if (firmwareOptions.is_airport)
    {
        ((SerialAirPort *)serialIO)->apInputBuffer.flush();
        ((SerialAirPort *)serialIO)->apOutputBuffer.flush();
    }

    DBGLN("got conn");
}

static void ICACHE_RAM_ATTR ProcessRfPacket_RC(OTA_Packet_s const * const otaPktPtr)
{
    // Must be fully connected to process RC packets, prevents processing RC
    // during sync, where packets can be received before connection
    if (connectionState != connected || SwitchModePending)
        return;

    bool telemetryConfirmValue = OtaUnpackChannelData(otaPktPtr, ChannelData);
    DataDlSender.ConfirmCurrentPayload(telemetryConfirmValue);

    bool const channelDataComplete = OtaIsChannelDataComplete(ChannelData);

    // No channels packets to the FC or PWM pins if no model match
    if (connectionHasModelMatch && channelDataComplete)
    {
        if (ExpressLRS_currAirRate_Modparams->numOfSends == 1)
        {
            crsfRCFrameAvailable();
            // teamrace is only checked for servos because the teamrace model select logic only runs
            // when new frames are available, and will decide later if the frame will be forwarded
            if (teamraceHasModelMatch)
                servoNewChannelsAvailable();
        }
        else if (!LQCalcDVDA.currentIsSet())
        {
            LQCalcDVDA.add();
        }
        #if defined(DEBUG_RCVR_LINKSTATS)
        debugRcvrLinkstatsPending = true;
        #endif
    }
}

void ICACHE_RAM_ATTR OnELRSBindMSP(uint8_t* newUid4)
{
    // Binding over MSP only contains 4 bytes due to packet size limitations, clear out any leading bytes
    UID[0] = 0;
    UID[1] = 0;
    for (unsigned i = 0; i < 4; i++)
    {
        UID[i + 2] = newUid4[i];
    }

    DBGLN("New UID = %u, %u, %u, %u, %u, %u", UID[0], UID[1], UID[2], UID[3], UID[4], UID[5]);

    // Set new UID in eeprom
    // EEPROM commit will happen on the main thread in ExitBindingMode()
    config.SetUID(UID);
}

static void ICACHE_RAM_ATTR ProcessRfPacket_DataUl(OTA_Packet_s const * const otaPktPtr)
{
    if (firmwareOptions.is_airport)
    {
        OtaUnpackAirportData(otaPktPtr, &((SerialAirPort *)serialIO)->apOutputBuffer);
        return;
    }

    uint8_t packageIndex;
    uint8_t const * payload;
    uint8_t dataLen;
    if (OtaIsFullRes)
    {
        packageIndex = otaPktPtr->full.data_ul.packageIndex;
        payload = otaPktPtr->full.data_ul.payload;
        dataLen = sizeof(otaPktPtr->full.data_ul.payload);
        if (config.GetSerialProtocol() == PROTOCOL_MAVLINK)
        {
            DataDlSender.ConfirmCurrentPayload(otaPktPtr->full.data_ul.stubbornAck);
        }
    }
    else
    {
        packageIndex = otaPktPtr->std.data_ul.packageIndex;
        payload = otaPktPtr->std.data_ul.payload;
        dataLen = sizeof(otaPktPtr->std.data_ul.payload);
        if (config.GetSerialProtocol() == PROTOCOL_MAVLINK)
        {
            DataDlSender.ConfirmCurrentPayload(otaPktPtr->std.data_ul.stubbornAck);
        }
    }

    // Always examine DATA type packets for bind information if in bind mode
    // [1] is the package index, first packet of the MSP
    if (InBindingMode && packageIndex == 1 && payload[0] == MSP_ELRS_BIND)
    {
        OnELRSBindMSP((uint8_t *)&payload[1]);
        return;
    }

    // Must be fully connected to process uplink data, prevents processing data
    // during sync, where packets can be received before connection
    if (connectionState == connected)
    {
        DataUlReceiver.ReceiveData(packageIndex, payload, dataLen);
    }
}

static void ICACHE_RAM_ATTR updateSwitchModePendingFromOta(uint8_t newSwitchMode)
{
    if (OtaSwitchModeCurrent == newSwitchMode)
    {
        // Cancel any switch if pending
        SwitchModePending = 0;
        return;
    }

#if defined(MURMUR_ENCRYPT)
    // The switch is decided and only waits for loop(). Another SYNC can arrive first, for
    // example while murmurSaveTentative() waits for the slot to end. Don't ask for a new confirm.
    if (SwitchModePending == newSwitchMode + 1)
        return;
#endif

    // One is added to the mode because SwitchModePending==0 means no switch pending
    // and that's also a valid switch mode. The 1 is removed when this is handled.
    // A negative SwitchModePending means not to switch yet
    int8_t newSwitchModePending = -(int8_t)newSwitchMode - 1;

    // Switch mode can be changed while disconnected
    // OR there are two sync packets with the same new switch mode,
    // as a "confirm". No RC packets are processed until
    if (connectionState == disconnected ||
        SwitchModePending == newSwitchModePending)
    {
        // Add one to the mode because SwitchModePending==0 means no switch pending
        // and that's also a valid switch mode. The 1 is removed when this is handled
        SwitchModePending = newSwitchMode + 1;
    }
    else
    {
        // Save the negative version of the new switch mode to compare
        // against on the next SYNC packet, but do not switch yet
        SwitchModePending = newSwitchModePending;
    }
}

static bool ICACHE_RAM_ATTR ProcessRfPacket_SYNC(uint32_t const now, OTA_Sync_s const * const otaSync)
{
    // Verify the first byte of the binding ID, which should always match
    if (otaSync->UID4 != UID[4])
        return false;

    // The third byte will be XORed with inverse of the ModelId if ModelMatch is on
    // Only require the first 18 bits of the UID to match to establish a connection
    // but the last 6 bits must modelmatch before sending any data to the FC
    if ((otaSync->UID5 & ~MODELMATCH_MASK) != (UID[5] & ~MODELMATCH_MASK))
        return false;

    // Check the any proposed packet rate switch and verify the hardware has a valid config
    // and hardware frontend for it. Ignore the mode switch if not valid.
    uint8_t proposedRateIdx;
    expresslrs_RFrates_e proposedRateEnum = (expresslrs_RFrates_e)otaSync->rfRateEnum;
    if (!enumRatetoIndex(proposedRateEnum, proposedRateIdx)
        || !isSupportedRFRate(proposedRateIdx))
    {
        DBGLN("Unsupported rate %u", proposedRateEnum);
        return false;
    }

#if defined(MURMUR_ENCRYPT)
    if (murmurLinkProven(now) && (otaSync->nonce != OtaNonce || otaSync->fhssIndex != FHSSgetCurrIndex()))
        return false;
    if (murmurOldRateSync(proposedRateIdx, otaSync))
        return false;
#endif

    LastSyncPacket = now;
#if defined(DEBUG_RX_SCOREBOARD)
    DBGW('s');
#endif

    if (otaSync->otaProtocol == TX_MAVLINK_MODE)
    {
        if (config.GetSerialProtocol() != PROTOCOL_MAVLINK)
        {
            protocolBeforeMavlink = config.GetSerialProtocol();
        }
        config.SetSerialProtocol(PROTOCOL_MAVLINK);
    }
    else if (config.GetSerialProtocol() == PROTOCOL_MAVLINK)
    {
        config.SetSerialProtocol(protocolBeforeMavlink);
    }

    if (isDualRadio())
    {
        config.SetAntennaMode(otaSync->geminiMode);
    }

    // Will change the packet air rate in loop() if this changes
    ExpressLRS_nextAirRateIndex = proposedRateIdx;
    const uint8_t switchEncMode = otaSync->switchEncMode | otaSync->switchEncMode12 << 1;
    // Both bits set is not a valid OtaSwitchMode_e, ignore it
    if (switchEncMode <= sm12ch)
    {
        updateSwitchModePendingFromOta(switchEncMode);
    }

    // Update TLM ratio, should never be TLM_RATIO_STD/DISARMED, the TX calculates the correct value for the RX
    expresslrs_tlm_ratio_e TLMrateIn = (expresslrs_tlm_ratio_e)(otaSync->newTlmRatio + (uint8_t)TLM_RATIO_NO_TLM);
    uint8_t TlmDenom = TLMratioEnumToValue(TLMrateIn);
    if (ExpressLRS_currTlmDenom != TlmDenom)
    {
        DBGLN("New TLMrate 1:%u", TlmDenom);
        ExpressLRS_currTlmDenom = TlmDenom;
        telemBurstValid = false;
    }

    // modelId = 0xff indicates modelMatch is disabled, the XOR does nothing in that case
    uint8_t modelXor = (~config.GetModelId()) & MODELMATCH_MASK;
    bool modelMatched = otaSync->UID5 == (UID[5] ^ modelXor);
    DBGVLN("MM %u=%u %d", otaSync->UID5, UID[5], modelMatched);

    if (connectionState == disconnected
        || OtaNonce != otaSync->nonce
        || FHSSgetCurrIndex() != otaSync->fhssIndex
        || connectionHasModelMatch != modelMatched)
    {
        //DBGLN("\r\n%ux%ux%u", OtaNonce, otaSync->nonce, otaSync->fhssIndex);
#if defined(MURMUR_ENCRYPT)
        if (connectionState == disconnected) {
            FHSSsetCurrIndex(otaSync->fhssIndex);
            OtaNonce = otaSync->nonce;
            extern void MurmurResyncCounter(uint32_t missedSlots);
            // millis() wraps after 49 days; micros() would wrap after 71 minutes.
            const uint64_t missed = (uint64_t)(millis() - murmurLostMillis) * 1000 / ExpressLRS_currAirRate_Modparams->interval;
            MurmurResyncCounter(missed > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)missed);
        } else {
            if (FHSSgetCurrIndex() != otaSync->fhssIndex)
                MurmurExpectNewKey();
            FHSSsetCurrIndex(otaSync->fhssIndex);
            OtaNonce = otaSync->nonce;
            extern void MurmurSyncNonce();
            MurmurSyncNonce();
        }
#else
        FHSSsetCurrIndex(otaSync->fhssIndex);
        OtaNonce = otaSync->nonce;
#endif
        TentativeConnection(now);
        // connectionHasModelMatch must come after TentativeConnection, which resets it
        connectionHasModelMatch = modelMatched;
        return true;
    }

    return false;
}

bool ICACHE_RAM_ATTR ProcessRFPacket(SX12xxDriverCommon::rx_status const status)
{
    if (status != SX12xxDriverCommon::SX12XX_RX_OK)
    {
        DBGVLN("HW CRC error");
        #if defined(DEBUG_RX_SCOREBOARD)
            lastPacketCrcError = true;
        #endif
        return false;
    }
    uint32_t const beginProcessing = micros();
#if defined(MURMUR_ENCRYPT)
    if (murmurSlotIsFree && hwTimer::running) // without the timer the slots stand still
        return false; // the telemetry of the other receiver
    if (connectionState == disconnected)
        murmurHear(beginProcessing);
#endif

    OTA_Packet_s * const otaPktPtr = (OTA_Packet_s * const)Radio.RXdataBuffer;
    OTA_Packet_s * const otaPktPtrSecond = (OTA_Packet_s * const)Radio.RXdataBufferSecond;

    if (!OtaValidatePacketCrc(otaPktPtr))
    {
        DBGVLN("CRC error");
        #if defined(DEBUG_RX_SCOREBOARD)
            lastPacketCrcError = true;
        #endif
        return false;
    }

    // The extEvent defines where TOCK timer ISR is to be synced to, i.e. where the packet period begins.
    // For rates where the TOA is longer than half the packet period schedule the TOCK for rougly 1x TOA before
    // the TX's end of the period so telemetry is received by the TX in the correct period. For all others,
    // schedule TOCK to be PACKET_TO_TOCK_SLACK (us) after RX packet reception.
    int32_t slack = std::max(ExpressLRS_currAirRate_Modparams->interval - 2 * ExpressLRS_currAirRate_RFperfParams->TOA, (int32_t)PACKET_TO_TOCK_SLACK);
#if defined(MURMUR_ENCRYPT)
    // While the signal is lost the timer runs on its own. When it gets ahead, the TOCK of this packet's
    // slot comes before the packet, which then decrypts with the count of the slot before. The next TOCK
    // is due a whole period later. Without this it would look almost a period late, and the correction
    // would run through a slot that the TX does not have.
    if ((otaPktPtr->std.type == PACKET_TYPE_RCDATA || otaPktPtr->std.type == PACKET_TYPE_DATA) && !MurmurNonceAligned())
        slack += ExpressLRS_currAirRate_Modparams->interval;
#endif
    PFDloop.extEvent(beginProcessing + slack);

    doStartTimer = false;
    unsigned long now = millis();

#if defined(MURMUR_ENCRYPT)
    // CRC-only SYNC/fragments cannot postpone control-link failsafe.
    if (otaPktPtr->std.type == PACKET_TYPE_RCDATA || otaPktPtr->std.type == PACKET_TYPE_DATA)
#endif
        LastValidPacket = now;

    Radio.CheckForSecondPacket();
    if (Radio.hasSecondRadioGotData)
    {
        if (!OtaValidatePacketCrc(otaPktPtrSecond))
        {
            Radio.hasSecondRadioGotData = false;
        }
    }

    switch (otaPktPtr->std.type)
    {
    case PACKET_TYPE_RCDATA: //Standard RC Data Packet
        ProcessRfPacket_RC(otaPktPtr);
        break;
    case PACKET_TYPE_SYNC: //sync packet from master
        doStartTimer = ProcessRfPacket_SYNC(now,
            OtaIsFullRes ? &otaPktPtr->full.sync.sync : &otaPktPtr->std.sync)
            && !InBindingMode;
        break;
    case PACKET_TYPE_DATA:
        ProcessRfPacket_DataUl(otaPktPtr);
        break;
    default:
        break;
    }

    // Store the LQ/RSSI/Antenna
    Radio.GetLastPacketStats();
    getRFlinkInfo();

    // Adjusts FreqCorrection for RX freq offset
    if (Radio.FrequencyErrorAvailable())
    {
    #if defined(RADIO_SX127X)
        int32_t tempFreqCorrection = HandleFreqCorr(Radio.GetFrequencyErrorbool(Radio.GetProcessingPacketRadio()), Radio.GetProcessingPacketRadio());
        // Teamp900 also needs to adjust its demood PPM
        Radio.SetPPMoffsetReg(tempFreqCorrection, Radio.GetProcessingPacketRadio());

        if (Radio.hasSecondRadioGotData)
        {
            SX12XX_Radio_Number_t secondRadio = Radio.GetProcessingPacketRadio() == SX12XX_Radio_1 ? SX12XX_Radio_2 : SX12XX_Radio_1;
            tempFreqCorrection = HandleFreqCorr(Radio.GetFrequencyErrorbool(secondRadio), secondRadio);
            Radio.SetPPMoffsetReg(tempFreqCorrection, secondRadio);
        }
    #else
        HandleFreqCorr(Radio.GetFrequencyErrorbool(Radio.GetProcessingPacketRadio()), Radio.GetProcessingPacketRadio());

        if (Radio.hasSecondRadioGotData)
        {
            SX12XX_Radio_Number_t secondRadio = Radio.GetProcessingPacketRadio() == SX12XX_Radio_1 ? SX12XX_Radio_2 : SX12XX_Radio_1;
            HandleFreqCorr(Radio.GetFrequencyErrorbool(secondRadio), secondRadio);
        }
    #endif
    }

    // Received a packet, that's the definition of LQ
    LQCalc.add();
    // Extend sync duration since we've received a packet at this rate
    // but do not extend it indefinitely
    RFmodeCycleMultiplier = RFmodeCycleMultiplierSlow;

#if defined(DEBUG_RX_SCOREBOARD)
    if (otaPktPtr->std.type != PACKET_TYPE_SYNC) DBGW(connectionHasModelMatch ? 'R' : 'r');
#endif

    return true;
}

bool ICACHE_RAM_ATTR RXdoneISR(SX12xxDriverCommon::rx_status const status)
{
    if (LQCalc.currentIsSet() && connectionState == connected)
    {
#if defined(MURMUR_ENCRYPT) && defined(MURMUR_LINK_DIAGNOSTICS)
        if (status == SX12xxDriverCommon::SX12XX_RX_OK)
            MurmurRecordSlotIgnored(reinterpret_cast<const OTA_Packet_s *>(Radio.RXdataBuffer));
#endif
        return false; // Already received a packet, do not run ProcessRFPacket() again.
    }

    if (ProcessRFPacket(status))
    {
        if (doStartTimer)
        {
            doStartTimer = false;
            // When the TX has restarted, the timer of the lost connection can still run, with slots that start
            // at another time than the new ones. At 1:2 no packet would come through to correct that.
            hwTimer::stop();
            hwTimer::phaseShift(0);
            hwTimer::resume(); // will throw an interrupt immediately
        }

        return true;
    }
    return false;
}

void ICACHE_RAM_ATTR TXdoneISR()
{
    Radio.RXnb();
    LbtCcaTimerStart();
#if defined(DEBUG_RX_SCOREBOARD)
    DBGW('T');
#endif
}

/**
 * Process the assembled uplink data packet in DataUlBuffer[]
 **/
void DataUlReceiveComplete()
{
    switch (DataUlBuffer[0])
    {
    case MSP_ELRS_SET_RX_WIFI_MODE: //0x0E
        // The MSP packet needs to be ACKed so the TX doesn't
        // keep sending it, so defer the switch to wifi
        deferExecutionMillis(500, []() {
            setWifiUpdateModeLinkActive();
        });
        break;
    case MSP_ELRS_MAVLINK_TLM: // 0xFD
        // raw mavlink data, [1] is the byte count
        if (!firmwareOptions.is_airport && serialMavlink != nullptr && crsfFrameFitsBuffer(DataUlBuffer, sizeof(DataUlBuffer)))
        {
            serialMavlink->forwardMessage(DataUlBuffer);
        }
        break;
    default:
        //handle received CRSF package
        const auto receivedHeader = (crsf_header_t *) DataUlBuffer;
        // the frame size comes off the air, the frame must at least have a type and crc and fit the buffer
        if (receivedHeader->frame_size >= 2 && crsfFrameFitsBuffer(DataUlBuffer, sizeof(DataUlBuffer)))
        {
            crsfRouter.processMessage(&otaConnector, receivedHeader);
        }

    }

    DataUlReceiver.Unlock();
}

/**
 * @brief Pins for the primary Serial: the target's own serial pins, or else the UART0 pins among the
 * outputs that are set to Serial. Either of those can be on its own, so a protocol that only needs
 * one direction leaves the other pin free as an output.
 */
static void getSerialPins(int8_t &rxPin, int8_t &txPin)
{
    rxPin = GPIO_PIN_RCSIGNAL_RX;
    txPin = GPIO_PIN_RCSIGNAL_TX;
    if (rxPin != UNDEF_PIN || txPin != UNDEF_PIN || !OPT_HAS_SERVO_OUTPUT)
    {
        return;
    }

    for (int ch = 0 ; ch < GPIO_PIN_PWM_OUTPUTS_COUNT ; ch++)
    {
        if (config.GetPwmChannel(ch)->getMode() != somSerial)
        {
            continue;
        }
        if (GPIO_PIN_PWM_OUTPUTS[ch] == U0RXD_GPIO_NUM)
        {
            rxPin = U0RXD_GPIO_NUM;
        }
        else if (GPIO_PIN_PWM_OUTPUTS[ch] == U0TXD_GPIO_NUM)
        {
            txPin = U0TXD_GPIO_NUM;
        }
    }

#if defined(DEBUG_LOG) || defined(DEBUG_RCVR_LINKSTATS)
    // Logging needs the TX pin, and the outputs leave both UART0 pins alone in debug builds
    if (rxPin != UNDEF_PIN || txPin != UNDEF_PIN)
    {
        rxPin = U0RXD_GPIO_NUM;
        txPin = U0TXD_GPIO_NUM;
    }
#endif
}

/**
 * @brief True if the primary Serial has the pins the configured protocol needs
 */
static bool serialHasRequiredPins(int8_t rxPin, int8_t txPin)
{
    if (firmwareOptions.is_airport)
    {
        return rxPin != UNDEF_PIN || txPin != UNDEF_PIN;
    }

    switch (config.GetSerialProtocol())
    {
        case PROTOCOL_CRSF:
        case PROTOCOL_INVERTED_CRSF:
        case PROTOCOL_MAVLINK:
            // Bidirectional, but either direction alone is still useful
            return rxPin != UNDEF_PIN || txPin != UNDEF_PIN;
        case PROTOCOL_GPS:
        case PROTOCOL_SCORPION_TLM:
            // RX is required. GPS also uses TX when there is one, to configure the module.
            return rxPin != UNDEF_PIN;
        case PROTOCOL_HOTT_TLM:
#if defined(PLATFORM_ESP32)
            // Half-duplex on the TX pin
            return txPin != UNDEF_PIN;
#else
            // No pin switching on the ESP8266, TX and RX are joined externally
            return rxPin != UNDEF_PIN && txPin != UNDEF_PIN;
#endif
        default:
            // Transmit only (SBUS, SUMD, DisplayPort)
            return txPin != UNDEF_PIN;
    }
}

static void updatePwmSerialDefined()
{
    // If serial is not already defined, then see if there is serial pin configured in the PWM configuration.
    // Checked on every (re)start of Serial, as the outputs can be changed at runtime
    pwmSerialDefined = false;
    if (OPT_HAS_SERVO_OUTPUT && GPIO_PIN_RCSIGNAL_RX == UNDEF_PIN && GPIO_PIN_RCSIGNAL_TX == UNDEF_PIN)
    {
        for (int i = 0 ; i < GPIO_PIN_PWM_OUTPUTS_COUNT ; i++)
        {
            eServoOutputMode pinMode = config.GetPwmChannel(i)->getMode();
            if (pinMode == somSerial)
            {
                pwmSerialDefined = true;
                break;
            }
        }
    }
}

static void setupSerial()
{
    updatePwmSerialDefined();

    bool sbusSerialOutput = false;
	bool sumdSerialOutput = false;
    bool mavlinkSerialOutput = false;
    bool hottTlmSerial = false;

    int8_t serialRxPin;
    int8_t serialTxPin;
    getSerialPins(serialRxPin, serialTxPin);

    const bool noSerialPins = serialRxPin == UNDEF_PIN && serialTxPin == UNDEF_PIN;
    if (OPT_CRSF_RCVR_NO_SERIAL || noSerialPins || !serialHasRequiredPins(serialRxPin, serialTxPin))
    {
        if (!OPT_CRSF_RCVR_NO_SERIAL && !noSerialPins)
        {
            DBGLN("Serial protocol %u set without its Serial pin", (unsigned)config.GetSerialProtocol());
        }
        // For PWM receivers with no serial pins defined, only turn on the Serial port if logging is on
        #if defined(DEBUG_LOG) || defined(DEBUG_RCVR_LINKSTATS)
        #if defined(PLATFORM_ESP32_S3) && !defined(ESP32_S3_USB_JTAG_ENABLED)
        // Requires pull-down on GPIO3.  If GPIO3 has a pull-up (for JTAG) this doesn't work.
        USBSerial.begin(serialBaud);
        BackpackOrLogStrm = &USBSerial;
        #else
        Serial.begin(serialBaud);
        BackpackOrLogStrm = &Serial;
        #endif
        #else
        BackpackOrLogStrm = new NullStream();
        #endif
        serialIO = new SerialNOOP();
        return;
    }
    if (config.GetSerialProtocol() == PROTOCOL_CRSF || config.GetSerialProtocol() == PROTOCOL_INVERTED_CRSF || firmwareOptions.is_airport)
    {
        serialBaud = firmwareOptions.uart_baud;
    }
    else if (config.GetSerialProtocol() == PROTOCOL_SBUS || config.GetSerialProtocol() == PROTOCOL_INVERTED_SBUS || config.GetSerialProtocol() == PROTOCOL_DJI_RS_PRO)
    {
        sbusSerialOutput = true;
        serialBaud = 100000;
    }
    else if (config.GetSerialProtocol() == PROTOCOL_SUMD)
    {
        sumdSerialOutput = true;
        serialBaud = 115200;
    }
    else if (config.GetSerialProtocol() == PROTOCOL_MAVLINK)
    {
        mavlinkSerialOutput = true;
        serialBaud = 460800;
    }
    else if (config.GetSerialProtocol() == PROTOCOL_MSP_DISPLAYPORT)
    {
        serialBaud = 115200;
    }
    else if (config.GetSerialProtocol() == PROTOCOL_HOTT_TLM)
    {
        hottTlmSerial = true;
        serialBaud = 19200;
    }
    else if (config.GetSerialProtocol() == PROTOCOL_SCORPION_TLM)
    {
        serialBaud = 38400;
    }
    else if (config.GetSerialProtocol() == PROTOCOL_GPS)
    {
        serialBaud = 115200;
    }
    bool invert = config.GetSerialProtocol() == PROTOCOL_SBUS || config.GetSerialProtocol() == PROTOCOL_INVERTED_CRSF || config.GetSerialProtocol() == PROTOCOL_DJI_RS_PRO;

#if defined(PLATFORM_ESP8266)
    SerialConfig serialConfig = SERIAL_8N1;

    if(sbusSerialOutput)
    {
        serialConfig = SERIAL_8E2;
    }
    else if(hottTlmSerial)
    {
        serialConfig = SERIAL_8N2;
    }

    // Only claim the pins that are in use, the other one can be an output
    SerialMode mode = SERIAL_FULL;
    if (sbusSerialOutput || sumdSerialOutput || serialRxPin == UNDEF_PIN)
    {
        mode = SERIAL_TX_ONLY;
    }
    else if (serialTxPin == UNDEF_PIN)
    {
        mode = SERIAL_RX_ONLY;
    }
    Serial.begin(serialBaud, serialConfig, mode, -1, invert);
#elif defined(PLATFORM_ESP32)
    uint32_t serialConfig = SERIAL_8N1;

    if(sbusSerialOutput)
    {
        serialConfig = SERIAL_8E2;
    }
    else if(hottTlmSerial)
    {
        serialConfig = SERIAL_8N2;
    }

    // ARDUINO_CORE_INVERT_FIX PT2
    #if defined(ARDUINO_CORE_INVERT_FIX)
    if(invert == false)
    {
        uart_set_line_inverse(0, UART_SIGNAL_INV_DISABLE);
    }
    #endif
    // ARDUINO_CORE_INVERT_FIX PT2 end

    // Only one pin may be set, then only that one is claimed (the core only falls back to its default
    // pins when both are undefined, which getSerialPins() and the check above rule out)
    Serial.begin(serialBaud, serialConfig, serialRxPin, serialTxPin, invert);
#endif

    if (firmwareOptions.is_airport)
    {
        serialIO = new SerialAirPort(SERIAL_PROTOCOL_TX, SERIAL_PROTOCOL_RX);
    }
    else if (sbusSerialOutput)
    {
        serialIO = new SerialSBUS(SERIAL_PROTOCOL_TX, SERIAL_PROTOCOL_RX, config.GetSerialProtocol() == PROTOCOL_DJI_RS_PRO);
    }
    else if (sumdSerialOutput)
    {
        serialIO = new SerialSUMD(SERIAL_PROTOCOL_TX, SERIAL_PROTOCOL_RX);
    }
    else if (mavlinkSerialOutput)
    {
        serialMavlink = new SerialMavlink(SERIAL_PROTOCOL_TX, SERIAL_PROTOCOL_RX);
        serialIO = serialMavlink;
    }
    else if (config.GetSerialProtocol() == PROTOCOL_MSP_DISPLAYPORT)
    {
        serialIO = new SerialDisplayport(SERIAL_PROTOCOL_TX, SERIAL_PROTOCOL_RX);
    }
    else if (config.GetSerialProtocol() == PROTOCOL_GPS)
    {
        // Without a TX pin the GPS can be read but not configured
        serialIO = new SerialGPS(SERIAL_PROTOCOL_RX, serialTxPin);
    }
    else if (hottTlmSerial)
    {
        // Half-duplex on the UART0 TX pin (ESP32)
        const int8_t hottPin = (GPIO_PIN_RCSIGNAL_TX == UNDEF_PIN) ? U0TXD_GPIO_NUM : GPIO_PIN_RCSIGNAL_TX;
        serialIO = new SerialHoTT_TLM(SERIAL_PROTOCOL_TX, SERIAL_PROTOCOL_RX, hottPin, 0);
    }
    else if (config.GetSerialProtocol() == PROTOCOL_SCORPION_TLM)
    {
        serialIO = new SerialScorpion_TLM(SERIAL_PROTOCOL_TX, SERIAL_PROTOCOL_RX);
    }
    else
    {
        serialIO = new SerialCRSF(SERIAL_PROTOCOL_TX, SERIAL_PROTOCOL_RX);
    }

#if defined(DEBUG_ENABLED)
#if defined(PLATFORM_ESP32_S3) || defined(PLATFORM_ESP32_C3)
    USBSerial.begin(460800);
    BackpackOrLogStrm = &USBSerial;
#else
    BackpackOrLogStrm = &Serial;
#endif
#else
    BackpackOrLogStrm = new NullStream();
#endif
}

static void serialShutdown()
{
    BackpackOrLogStrm = new NullStream();
    if(serialIO != nullptr)
    {
        Serial.end();
        serialMavlink = nullptr;
        delete serialIO;
        serialIO = nullptr;
    }
}

void reconfigureSerial()
{
    serialShutdown();
    setupSerial();
}

static void setupConfigAndPocCheck()
{
    eeprom.Begin();
    config.SetStorageProvider(&eeprom); // Pass pointer to the Config class for access to storage
    config.Load();

    // If bound, track number of plug/unplug cycles to go to binding mode in eeprom
    if (config.GetIsBound() && config.GetPowerOnCounter() < 3)
    {
        config.SetPowerOnCounter(config.GetPowerOnCounter() + 1);
        config.Commit();
    }

    // Set a deferred function to clear the power on counter if the RX has been running for more than 2s
    deferExecutionMillis(2000, []() {
        if (connectionState != connected && config.GetPowerOnCounter() != 0)
        {
            config.SetPowerOnCounter(0);
            config.Commit();
        }
    });
}

static void setupTarget()
{
    if (GPIO_PIN_ANT_CTRL != UNDEF_PIN)
    {
        pinMode(GPIO_PIN_ANT_CTRL, OUTPUT);
        digitalWrite(GPIO_PIN_ANT_CTRL, LOW);
    }
    if (GPIO_PIN_ANT_GROUP != UNDEF_PIN)
    {
        pinMode(GPIO_PIN_ANT_GROUP, OUTPUT);
        digitalWrite(GPIO_PIN_ANT_GROUP, LOW);
    }

    setupTargetCommon();
}

static void setupBindingFromConfig()
{
    // VolatileBind's only function is to prevent loading the stored UID into RAM
    // which makes the RX boot into bind mode every time
    if (config.GetIsBound())
    {
        memcpy(UID, config.GetUID(), UID_LEN);
    }

    DBGLN("UID=(%u, %u, %u, %u, %u, %u) ModelId=%u",
        UID[0], UID[1], UID[2], UID[3], UID[4], UID[5], config.GetModelId());

    OtaUpdateCrcInitFromUid();
}

static void setupRadio()
{
    ChannelDataReset();

    Radio.currFreq = FHSSgetInitialFreq();
#if defined(RADIO_SX127X)
    //Radio.currSyncWord = UID[3];
    bool init_success = Radio.Begin();
#elif defined(RADIO_SX128X)
    bool init_success = Radio.Begin();
#elif defined(RADIO_LR1121)
    bool init_success = Radio.Begin(FHSSgetMinimumFreq(), FHSSgetMaximumFreq());
#elif defined(RADIO_LR2021)
    bool init_success = Radio.Begin(FHSSconfig->freq_center, FHSSconfigDualBand->freq_center);
#endif
    POWERMGNT::init();
    if (!init_success)
    {
        DBGLN("Failed to detect RF chipset!!!");
        setConnectionState(radioFailed);
        return;
    }

    DynamicPower_UpdateRx(true);  // Call before SetRFLinkRate(). The LR1121 Radio lib can now set the correct output power in Config().

    Radio.RXdoneCallback = &RXdoneISR;
    Radio.TXdoneCallback = &TXdoneISR;

    scanIndex = config.GetRateInitialIdx();
    for (int i=0 ; i<RATE_MAX ; i++)
    {
        if (isSupportedRFRate(scanIndex))
        {
            break;
        }
        scanIndex = (scanIndex + 1) % RATE_MAX;
    }
    SetRFLinkRate(scanIndex, false);
    // Start slow on the selected rate to give it the best chance
    // to connect before beginning rate cycling
    RFmodeCycleMultiplier = RFmodeCycleMultiplierSlow / 2;
}

static void updateTelemetryBurst()
{
    if (telemBurstValid)
        return;
    telemBurstValid = true;

    uint16_t hz = 1000000 / ExpressLRS_currAirRate_Modparams->interval;
    telemetryBurstMax = TLMBurstMaxForRateRatio(hz, ExpressLRS_currTlmDenom);

    // Notify the sender to adjust its expected throughput
    DataDlSender.UpdateTelemetryRate(hz, ExpressLRS_currTlmDenom, telemetryBurstMax);
}

/* If not connected will rotate through the RF modes looking for sync
 * and blink LED
 */
static void cycleRfMode(unsigned long now)
{
    if (connectionState == connected || connectionState == wifiUpdate || InBindingMode)
        return;

#if defined(MURMUR_ENCRYPT)
    // The TX is on this rate, so stay for as long as its SYNCs arrive. Keying the session can take
    // longer than the wait below, because the TX first has to notice that the RX has restarted.
    if (connectionState == tentative)
        return;

    // A locked receiver keeps the rate it connected on, but a SYNC can move it. If
    // nothing answers there, alternate with the locked rate, so the receiver always
    // returns to the rate it connected on. After a change, alternate with the old rate
    // for a while, but stay there only for as long as it takes to hear one SYNC.
    if (LockRFmode && connectionState == disconnected)
    {
        const uint8_t rate = ExpressLRS_currAirRate_Modparams->index;
        // After a change, the TX sends one SYNC per hop cycle. If one and a half cycles on a rate that it
        // has only announced so far bring none, it has probably gone back.
        const uint32_t noAnswer = cycleInterval * 3 / 2;
        const bool isOldRate = murmurSavedAhead ? rate == murmurLockedRate : murmurAltIsOld && rate == murmurAltRate;
        const uint32_t wait = isOldRate
            ? cycleInterval + ExpressLRS_currAirRate_RFperfParams->SyncPktIntervalDisconnected
            : std::max(murmurSavedAhead ? noAnswer : 4 * cycleInterval, murmurMinRateWait);
        const uint32_t waited = now - murmurAltSince;
        // Its own timer, restarted on every rate change: tentative connections and
        // aborted syncs restart RFmodeLastCycled, so that one could never run out.
        if (rate != murmurSeenRate)
        {
            murmurSeenRate = rate; // just moved or lost the link: give this rate a full period
            murmurAltSince = now;
            if (rate != murmurLockedRate)
            {
                murmurAltRate = rate;
                murmurAltIsOld = false;
            }
            return;
        }
        // The TX is there within 0.3s and sends a SYNC at once. If a slow save makes us miss that one, the
        // next takes a whole hop cycle, so from now on save on the new link again.
        if (murmurSavedAhead && waited > 300)
            murmurSavedTooLate = true;
        if (murmurSavedAhead && waited > std::max(noAnswer, (uint32_t)1000))
        {
            // The TX does not answer on the new rate. Next time, start on the one that worked.
            // A TX that has just arrived sends SYNC once per cycle, this is halfway between two of them.
            config.SetRateInitialIdx(murmurLockedRate);
            if (!murmurSavedAhead) // it did just now, in the radio's interrupt
                config.SetRateInitialIdx(ExpressLRS_nextAirRateIndex);
            else if (config.IsModified())
                return; // save it first: the time on the other rate is only just enough for one SYNC
        }
        if (murmurAltRate != murmurLockedRate && waited > wait)
        {
            murmurSeenRate = rate == murmurLockedRate ? murmurAltRate : murmurLockedRate;
            murmurAltSince = now;
            LastSyncPacket = now;
            SetRFLinkRate(murmurSeenRate, false);
            LQCalc.reset100();
            LQCalcDVDA.reset100();
            Radio.RXnb();
        }
        return;
    }

    if (murmurHeard && now - RFmodeLastCycled <= murmurHeardWait)
        return;
#endif

    // Actually cycle the RF mode if not LOCK_ON_FIRST_CONNECTION
    if (LockRFmode == false && (now - RFmodeLastCycled) > (cycleInterval * RFmodeCycleMultiplier))
    {
        uint8_t nextRate = scanIndex % RATE_MAX;
#if defined(MURMUR_ENCRYPT)
        const uint8_t rate = ExpressLRS_currAirRate_Modparams->index;
        // A longer stay is the first one on the saved rate, or packets of the TX have come in here
        const bool isLonger = RFmodeCycleMultiplier != 1;
        if (isLonger)
            murmurSearch.setHome(rate);
        // A look at that rate takes one cycle, too, so the time of the longer stay doesn't count
        nextRate = murmurSearch.next(rate, isLonger ? cycleInterval : now - RFmodeLastCycled, nextRate, now);
#endif
        RFmodeLastCycled = now;
        LastSyncPacket = now;           // reset this variable
        // Display the current air rate to the user as an indicator something is happening
        SetRFLinkRate(nextRate, false); // switch between rates
#if defined(MURMUR_ENCRYPT)
        murmurHeard = false;
#endif
        LQCalc.reset100();
        LQCalcDVDA.reset100();
        if (nextRate == scanIndex % RATE_MAX)
            scanIndex++;
        Radio.RXnb();
        DBGLN("%u", ExpressLRS_currAirRate_Modparams->interval);

        // Skip unsupported modes for hardware with only a single LR1121 or with a single RF path
        while (!isSupportedRFRate(scanIndex % RATE_MAX))
        {
            DBGLN("Skip %u", get_elrs_airRateConfig(scanIndex % RATE_MAX)->interval);
            scanIndex++;
        }

        // Switch to FAST_SYNC if not already in it (won't be if was just connected)
        RFmodeCycleMultiplier = 1;
    } // if time to switch RF mode
}

static void EnterBindingMode()
{
    if (InBindingMode)
    {
        DBGLN("Already in binding mode");
        return;
    }

    // never enter binding mode if binding is supposed to only be administered through the web UI
    if (config.GetBindStorage() == BINDSTORAGE_ADMINISTERED) {
        return;
    }

    // Any method of entering bind resets a loan
    // Model can be reloaned immediately by binding now
    config.ReturnLoan();
    config.Commit();

    // Binding uses 50Hz, and InvertIQ
    OtaCrcInitializer = OTA_VERSION_ID;
    OtaNonce = 0;
#if defined(MURMUR_ENCRYPT)
    extern void MurmurResetCounter();
    MurmurResetCounter();
#endif
    InBindingMode = true;

    // Start attempting to bind
    // Lock the RF rate and freq while binding
    SetRFLinkRate(enumRatetoIndexSafe(RATE_BINDING), true);

    // If the Radio Params (including InvertIQ) parameter changed, need to restart RX to take effect
    Radio.RXnb();

    DBGLN("Entered binding mode at freq = %d", Radio.currFreq);
    devicesTriggerEvent(EVENT_ENTER_BIND_MODE);
}

static void ExitBindingMode()
{
    if (!InBindingMode)
    {
        DBGLN("Not in binding mode");
        return;
    }

    DataUlReceiver.ResetState();

    // Prevent any new packets from coming in
    Radio.SetTxIdleMode();
    // Write the values to eeprom
    config.Commit();

    OtaUpdateCrcInitFromUid();
#if defined(MURMUR_ENCRYPT)
    { extern void MurmurGetEncKey(uint8_t out[16]); uint8_t ek[16]; MurmurGetEncKey(ek); FHSSrandomiseFHSSsequenceSecure(ek); }
#else
    FHSSrandomiseFHSSsequence(OtaGetUidSeed());
#endif

    webserverPreventAutoStart = true;

    // Force RF cycling to start at the beginning immediately
    scanIndex = RATE_MAX;
    RFmodeLastCycled = 0;
#if defined(MURMUR_ENCRYPT)
    RFmodeCycleMultiplier = 1; // the TX leaves the binding rate now, so the search must not come back to it
#endif
    LockRFmode = false;
    LostConnection(false);

    // Do this last as LostConnection() will wait for a tock that never comes
    // if we're in binding mode
    InBindingMode = false;
    DBGLN("Exiting binding mode");
    devicesTriggerEvent(EVENT_EXIT_BIND_MODE);
}

static void updateBindingMode(unsigned long now)
{
#if defined(RADIO_LR1121) || defined(RADIO_LR2021)
    static uint32_t BindingRateChangeMs;
    constexpr uint32_t BindingRateChangeCyclePeriodMs = 125U;
#endif

    // Exit binding mode if the config has been modified, indicating UID has been set
    if (InBindingMode && config.IsModified())
    {
        ExitBindingMode();
    }

#if defined(RADIO_LR1121) || defined(RADIO_LR2021)
    // Change frequency domains every 500ms.  This will allow single LR1121 receivers to receive bind packets from SX12XX Tx modules.
    else if (InBindingMode && (now - BindingRateChangeMs) > BindingRateChangeCyclePeriodMs)
    {
        BindingRateChangeMs = now;
        if (ExpressLRS_currAirRate_Modparams->enum_rate == RATE_DUALBAND_BINDING)
        {
            SetRFLinkRate(enumRatetoIndexSafe(RATE_BINDING), true);
        }
        else
        {
            SetRFLinkRate(enumRatetoIndexSafe(RATE_DUALBAND_BINDING), true);
        }

        Radio.RXnb();
    }
#endif

    // If the power on counter is >=3, enter binding, the counter will be reset after 2s
    else if (!InBindingMode && config.GetPowerOnCounter() >= 3)
    {
        // Never enter wifi if forced to binding mode
        webserverPreventAutoStart = true;
        DBGLN("Power on counter >=3, enter binding mode");
        EnterBindingMode();
    }

    // If the eeprom is indicating that we're not bound, enter binding
    else if (!OtaUidIsBound(UID) && !InBindingMode)
    {
        DBGLN("RX has not been bound, enter binding mode");
        EnterBindingMode();
    }

    else if (BindingModeRequest)
    {
        DBGLN("Connected request to enter binding mode");
        BindingModeRequest = false;
        if (connectionState == connected)
        {
            LostConnection(false);
            // Skip entering bind mode if on loan. This comes from an OTA request
            // and the model is assumed to be inaccessible, do not want the receiver
            // sitting in a field ready to be bound to anyone within 10km
            if (config.IsOnLoan())
            {
                DBGLN("Model was on loan, becoming inert");
                config.ReturnLoan();
                config.Commit(); // prevents CheckConfigChangePending() re-enabling radio
                Radio.End();
                // Enter a completely invalid state for a receiver, to prevent wifi or radio enabling
                setConnectionState(noCrossfire);
                return;
            }
            // if the InitRate config item was changed by LostConnection
            // save the config before entering bind, as the modified config
            // will immediately boot it out of bind mode
            config.Commit();
        }
        EnterBindingMode();
    }
}

void EnterBindingModeSafely()
{
    // Will not enter Binding mode if in the process of a passthrough update
    // or currently binding
    if (connectionState == serialUpdate || InBindingMode)
        return;

    // Never enter wifi mode after requesting to enter binding mode
    webserverPreventAutoStart = true;

    // If the radio and everything is shut down, better to reboot and boot to binding mode
    if (connectionState == wifiUpdate || connectionState == bleJoystick)
    {
        // Force 3-plug binding mode
        config.SetPowerOnCounter(3);
        config.Commit();
        ESP.restart();
        // Unreachable
    }

    // If connected, handle that in updateBindingMode()
    if (connectionState == connected)
    {
        BindingModeRequest = true;
        return;
    }

    EnterBindingMode();
}

static void checkSendLinkStatsToFc(uint32_t now)
{
    if (now - SendLinkStatstoFCintervalLastSent > SEND_LINK_STATS_TO_FC_INTERVAL)
    {
        if (connectionState == disconnected)
        {
            getRFlinkInfo();
        }

        if ((connectionState != disconnected && connectionHasModelMatch && teamraceHasModelMatch) ||
            connectionState == disconnected)
        {
            CRSF_MK_FRAME_T(crsfLinkStatistics_t) linkStatisticsFrame;
            crsfRouter.makeLinkStatisticsPacket(&linkStatisticsFrame.h);
            // the linkStats 'originates' from the OTA connector so we don't send it back there.
            crsfRouter.deliverMessage(&otaConnector, &linkStatisticsFrame.h);
        }
        SendLinkStatstoFCintervalLastSent = now;
    }
}

static void debugRcvrLinkstats()
{
#if defined(DEBUG_RCVR_LINKSTATS)
    if (debugRcvrLinkstatsPending)
    {
        debugRcvrLinkstatsPending = false;

        // Copy the data out of the ISR-updating bits ASAP
        // While YOLOing (const void *) away the volatile
        crsfLinkStatistics_t ls = *(crsfLinkStatistics_t *)((const void *)&linkStats);
        uint32_t packetCounter = debugRcvrLinkstatsPacketId;
        uint8_t fhss = debugRcvrLinkstatsFhssIdx;
        // actually the previous packet's offset since the update happens in tick, and this will
        // fire right after packet reception (a little before tock)
        int32_t pfd = PfdPrevRawOffset;

        // Use serial instead of DBG() because do not necessarily want all the debug in our logs
        char buf[50];
        snprintf(buf, sizeof(buf), "%u,%u,-%u,%u,%d,%u,%u,%d\r\n",
            packetCounter, ls.active_antenna,
            ls.active_antenna ? ls.uplink_RSSI_2 : ls.uplink_RSSI_1,
            ls.uplink_Link_quality, ls.uplink_SNR,
            ls.uplink_TX_Power, fhss, pfd);
        Serial.write(buf);
    }
#endif
}

static void debugRcvrSignalStats(uint32_t now)
{
#if defined(DEBUG_RCVR_SIGNAL_STATS)
    static uint32_t lastReport = 0;

    // log column header:  cnt1, rssi1, snr1, snr1_max, telem1, fail1, cnt2, rssi2, snr2, snr2_max, telem2, fail2, or, both
    if(now - lastReport >= 1000 && connectionState == connected)
    {
        for (int i = 0 ; i < (isDualRadio()?2:1) ; i++)
        {
            DBG("%d\t%f\t%f\t%f\t%d\t%d\t",
                Radio.rxSignalStats[i].irq_count,
                (Radio.rxSignalStats[i].irq_count==0) ? 0 : double(Radio.rxSignalStats[i].rssi_sum)/Radio.rxSignalStats[i].irq_count,
                (Radio.rxSignalStats[i].irq_count==0) ? 0 : double(Radio.rxSignalStats[i].snr_sum)/Radio.rxSignalStats[i].irq_count/RADIO_SNR_SCALE,
                float(Radio.rxSignalStats[i].snr_max)/RADIO_SNR_SCALE,
                Radio.rxSignalStats[i].telem_count,
                Radio.rxSignalStats[i].fail_count);

                Radio.rxSignalStats[i].irq_count = 0;
                Radio.rxSignalStats[i].snr_sum = 0;
                Radio.rxSignalStats[i].rssi_sum = 0;
                Radio.rxSignalStats[i].snr_max = INT8_MIN;
                Radio.rxSignalStats[i].telem_count = 0;
                Radio.rxSignalStats[i].fail_count = 0;
        }
        if (isDualRadio())
        {
            DBGLN("%d\t%d", Radio.irq_count_or, Radio.irq_count_both);
        }
        else
        {
            DBGLN("");
        }
        Radio.irq_count_or = 0;
        Radio.irq_count_both = 0;

        lastReport = now;
    }
#endif
}

static void updateSwitchMode()
{
    // Negative value means waiting for confirm of the new switch mode while connected
    if (SwitchModePending <= 0)
        return;

    OtaUpdateSerializers((OtaSwitchMode_e)(SwitchModePending - 1), ExpressLRS_currAirRate_Modparams->PayloadLength);
    ChannelDataReset();
    OtaResetChannelDataComplete();
    SwitchModePending = 0;
}

#if defined(MURMUR_ENCRYPT)
// The first SYNC of a connection changes settings: the start rate, the power on counter. The
// timer and the radio have to stop for the 5 to 100 ms it takes to save them. Dropping the
// connection as well would cost 1 to 3 s more, until the next SYNC. The TX keeps sending, so
// count the slots that pass and carry on at its next hop. No control is lost, because it only
// starts once we are connected. Returns false if the connection has to be dropped after all.
static bool murmurSaveTentative()
{
    const expresslrs_mod_settings_s * const rate = ExpressLRS_currAirRate_Modparams;
    if (connectionState != tentative || !hwTimer::running || rate->index != ExpressLRS_nextAirRateIndex)
        return false;

    murmurStopTimer();
    Radio.SetTxIdleMode();

    const uint32_t changes = config.Commit();
    devicesTriggerEvent(changes);
    LbtEnableIfRequired();

    // Do what the missed tocks would have done, up to the next one that hops. That one is
    // left to the timer, because HandleFHSS() then also sets the channel.
    extern void MurmurTrackNonce();
    // The timer started right at the end of the SYNC. Only packets that pass the check move it
    // to its place behind them, and until then a small drift can make it count one of them
    // twice. The SYNC says where that place is, so go there at once. It can be more than half a
    // slot away (F500), so first find out how long after the end of a packet the tocks come.
    const int32_t slack = std::max(rate->interval - 2 * ExpressLRS_currAirRate_RFperfParams->TOA, (int32_t)PACKET_TO_TOCK_SLACK);
    int32_t behind = (int32_t)(PFDloop.getIntEventTime() + slack - PFDloop.getExtEventTime()) % rate->interval;
    if (behind > rate->interval * 3 / 4)
        behind -= rate->interval;
    else if (behind < -rate->interval / 4)
        behind += rate->interval;
    hwTimer::phaseShift(0); // included here
    uint32_t nextTock = PFDloop.getIntEventTime() + rate->interval + slack - behind;
    while ((int32_t)(nextTock - micros()) < 500 || (uint8_t)(OtaNonce + 1) % rate->FHSShopInterval != 0)
    {
        OtaNonce++;
        MurmurTrackNonce();
        if (OtaNonce % rate->FHSShopInterval == 0)
            FHSSgetNextFreq();
        nextTock += rate->interval;
    }
    while ((int32_t)(nextTock - micros()) > 100)
        PWM.feedWatchdog();

    // WiFi runs in its own task and may have stopped the radio by now
    if (connectionState != tentative)
        return true;
    // These restart the serial port or need a new SYNC
    if (changes & (EVENT_CONFIG_SERIAL_CHANGE | EVENT_CONFIG_PWM_CHANGE | EVENT_CONFIG_UID_CHANGED))
        return false;

    alreadyTLMresp = false;
    PFDloop.reset();
    Radio.RXnb();
    while ((int32_t)(nextTock - micros()) > 0);
    hwTimer::resume(); // will throw that tock immediately
    return true;
}

// The TX has announced another rate. Save it before the change, while the TX still announces it and
// there is nothing else to hear: a receiver that loses power before the save starts on the old rate and
// has to search. The save, about 35ms on an ESP8285, has to end before the TX changes, 90ms after its
// first announcement. So that one must not be lost: 99 of the last 100 packets allow for one loss.
// Otherwise, also right after connecting or once a save has taken too long, save on the new link.
static bool murmurCanSaveAhead()
{
    return LockRFmode && connectionState == connected && !murmurSavedTooLate && LQCalc.getLQRaw() >= 99
        && ExpressLRS_nextAirRateIndex != ExpressLRS_currAirRate_Modparams->index
        && ExpressLRS_nextAirRateIndex != config.GetRateInitialIdx();
}
#endif

static void CheckConfigChangePending()
{
#if defined(MURMUR_ENCRYPT)
    if (murmurCanSaveAhead())
    {
        config.SetRateInitialIdx(ExpressLRS_nextAirRateIndex);
        murmurSavedAhead = true;
    }
#endif
    if (config.IsModified() && !InBindingMode && connectionState < NO_CONFIG_SAVE_STATES)
    {
#if defined(MURMUR_ENCRYPT)
        if (murmurSaveTentative())
            return;
#endif
        LostConnection(false);
        uint32_t changes = config.Commit();
        devicesTriggerEvent(changes);
        LbtEnableIfRequired();
        Radio.RXnb();
    }
}

#if defined(PLATFORM_ESP8266)
// Called from core's user_rf_pre_init() function (which is called by SDK) before setup()
RF_PRE_INIT()
{
    // Set whether the chip will do RF calibration or not when power up.
    // I believe the Arduino core fakes this (byte 114 of phy_init_data.bin)
    // to be 1, but the TX power calibration can pull over 300mA which can
    // lock up receivers built with a underspeced LDO (such as the EP2 "SDG")
    // Option 2 is just VDD33 measurement
    #if defined(RF_CAL_MODE)
    system_phy_set_powerup_option(RF_CAL_MODE);
    #else
    system_phy_set_powerup_option(2);
    #endif
}
#endif

void resetConfigAndReboot()
{
    config.SetDefaults(true);
    // Prevent WDT from rebooting too early if
    // all this flash write is taking too long
    yield();
    // Remove options.json and hardware.json
    LittleFS.format();
    yield();
    LittleFS.begin();
    options_SetTrueDefaults();

    ESP.restart();
}

void setup()
{
#if defined(MURMUR_ENCRYPT)
    MurmurEntropyInit();
#endif
    if (!options_init())
    {
        // In the failure case we set the logging to the null logger so nothing crashes
        // if it decides to log something
        BackpackOrLogStrm = new NullStream();

        // Register the WiFi with the framework
        static device_affinity_t wifi_device[] = {
            {&WIFI_device, 1}
        };
        devicesRegister(wifi_device, ARRAY_SIZE(wifi_device));
        devicesInit();

        setConnectionState(hardwareUndefined);
    }
    else
    {
#if defined(PLATFORM_ESP32)
        // arduino-espressif32 HardwareSerial's constructor for UART0 saves and attaches to GPIO 1 and 3, which
        // will reset any other use of them when begin() is actually called for UART0 by CRSFHandset/SerialIO.
        // Calling end() here, will call _uartDetachPins() on the underlying UART implementation so they won't
        // be saved later (fixed upstream, coming someday)
        Serial.end();
#endif

        // default to CRSF protocol and the compiled baud rate
        serialBaud = firmwareOptions.uart_baud;

        // pre-initialise serial must be done before anything as some libs write
        // to the serial port and they'll block if the buffer fills
        #if defined(DEBUG_LOG)
        Serial.begin(serialBaud);
        BackpackOrLogStrm = &Serial;
        #else
        BackpackOrLogStrm = new NullStream();
        #endif

        // Init EEPROM and load config, checking powerup count
        setupConfigAndPocCheck();
        setupTarget();
        crsfRouter.addEndpoint(&crsfReceiver);
        crsfRouter.addConnector(&otaConnector);
        setupSerial();
#if defined(PLATFORM_ESP32)
        serial1Port.setup();
#if defined(HAS_SERIAL3)
        serial2Port.setup();
#endif
#endif

        devicesRegister(ui_devices, ARRAY_SIZE(ui_devices));
        devicesInit();

        setupBindingFromConfig();
#if defined(MURMUR_ENCRYPT)
        extern void MurmurGetEncKey(uint8_t out[16]);
        // The chip's address tells this RX from others with the same phrase
#if defined(PLATFORM_ESP8266)
        const uint32_t chip = ESP.getChipId();
#else
        const uint64_t chip = ESP.getEfuseMac();
#endif
        MurmurInit(false, MurmurRandom, nullptr, MurmurReceiverId(&chip, sizeof(chip)));
        { uint8_t ek[16]; MurmurGetEncKey(ek); FHSSrandomiseFHSSsequenceSecure(ek); }
        DBGLN("MurmurLRS: encryption + FHSSv2 active (RX)");
#else
        FHSSrandomiseFHSSsequence(OtaGetUidSeed());
#endif

        setupRadio();

        if (connectionState != radioFailed)
        {
            // RFnoiseFloor = MeasureNoiseFloor(); //TODO move MeasureNoiseFloor to driver libs
            // DBGLN("RF noise floor: %d dBm", RFnoiseFloor);

            DataUlReceiver.SetDataToReceive(DataUlBuffer, ELRS_DATA_UL_BUFFER);
            Radio.RXnb();
            hwTimer::init(HWtimerCallbackTick, HWtimerCallbackTock);
        }
    }

    registerButtonFunction(ACTION_BIND, EnterBindingModeSafely);
    registerButtonFunction(ACTION_RESET_REBOOT, resetConfigAndReboot);

    devicesStart();

    // setup() eats up some of this time, which can cause the first mode connection to fail.
    // Resetting the time here give the first mode a better chance of connection.
    RFmodeLastCycled = millis();
}

#if defined(PLATFORM_ESP32_C3)
void main_loop()
#else
void loop()
#endif
{
    unsigned long now = millis();
#if defined(MURMUR_ENCRYPT)
    const MurmurLink::Heard handshakeHeard = MurmurPoll(now);
#endif

    if (DataUlReceiver.HasFinishedData())
    {
        DataUlReceiveComplete();
    }

    devicesUpdate(now);

    // read and process any data from serial ports, send any queued non-RC data
    handleSerialIO();

    checkRebootTime(now);

    CheckConfigChangePending();
    executeDeferredFunction(micros());
#if defined(MURMUR_ENCRYPT)
    // A SYNC sets its times from the radio's interrupt, and saving settings takes a while. A clock
    // older than theirs would look like a timeout below and end the new connection.
    now = millis();
#endif

    if (connectionState > MODE_STATES)
    {
        return;
    }

    if ((connectionState != disconnected) && (ExpressLRS_currAirRate_Modparams->index != ExpressLRS_nextAirRateIndex) // forced change
#if defined(MURMUR_ENCRYPT)
        && !murmurCanSaveAhead() // CheckConfigChangePending() does this change
#endif
        )
    {
        DBGLN("Req air rate change %u->%u", ExpressLRS_currAirRate_Modparams->index, ExpressLRS_nextAirRateIndex);
        LostConnection(true);
        LastSyncPacket = now;           // reset this variable to stop rf mode switching and add extra time
        RFmodeLastCycled = now;         // reset this variable to stop rf mode switching and add extra time
    }

#if defined(MURMUR_ENCRYPT)
    // Without keys, the RX can only tell from a SYNC that it is in step with the TX, and with many hop
    // channels or at a slow rate the next one is seconds away. A whole message of the handshake shows
    // it as well, so don't end the connection while the handshake makes progress. On a very weak link a
    // whole message takes longer than the timeout, but some of its fragments come in all the time.
    if (handshakeHeard != MurmurLink::Nothing && connectionState == tentative)
    {
        murmurFragmentMillis = now;
        if (handshakeHeard == MurmurLink::Message && (int32_t)(now - LastSyncPacket) > 0)
            LastSyncPacket = now;
        // The TX listens in every other slot until there are keys. It says so in a single SYNC, and if
        // that one is lost, our answer would go out at the old ratio, a fragment every 64 slots.
        if (handshakeHeard >= MurmurLink::Fragment && MurmurNeedsTelemetry() && ExpressLRS_currTlmDenom != 2)
        {
            ExpressLRS_currTlmDenom = 2;
            telemBurstValid = false;
        }
    }
#endif

    // A SYNC may have come in since the clock was read. The difference is negative then, not a timeout.
    if (connectionState == tentative && ((int32_t)(now - LastSyncPacket) > (int32_t)ExpressLRS_currAirRate_RFperfParams->RxLockTimeoutMs)
#if defined(MURMUR_ENCRYPT)
        // Fragments get half the time. That is plenty while they come in, and when the TX is gone, the RX
        // hardly ever starts to look for it later than without them.
        && now - murmurFragmentMillis > ExpressLRS_currAirRate_RFperfParams->RxLockTimeoutMs / 2
#endif
        )
    {
        DBGLN("Bad sync, aborting");
        LostConnection(true);
        RFmodeLastCycled = now;
        LastSyncPacket = now;
    }

    cycleRfMode(now);

    uint32_t localLastValidPacket = LastValidPacket; // Required to prevent race condition due to LastValidPacket getting updated from ISR
    if ((connectionState == connected) && (((int32_t)ExpressLRS_currAirRate_RFperfParams->DisconnectTimeoutMs < (int32_t)(now - localLastValidPacket)) // check if we lost conn.
#if defined(MURMUR_ENCRYPT)
        || MurmurOutOfStep() // only a SYNC tells where the TX is
#endif
        ))
    {
        LostConnection(true);
    }

    // The state comes first: a SYNC in between would otherwise start a connection with the times of the one before
    if ((connectionState == tentative) &&
#if defined(MURMUR_ENCRYPT)
        // Since the SYNC, not from a connection before it. That one is about to time out if the TX has restarted
        MurmurHasAuthenticatedData() && (int32_t)(LastValidPacket - murmurTentativeMillis) >= 0 &&
        (now - LastValidPacket <= ExpressLRS_currAirRate_RFperfParams->DisconnectTimeoutMs) &&
#endif
        (abs(LPF_OffsetDx.value()) <= 10) && (LPF_Offset.value() < 100) && (LQCalc.getLQRaw() > minLqForChaos())) //detects when we are connected
    {
        GotConnection(now);
    }

    checkSendLinkStatsToFc(now);

    if ((RXtimerState == tim_tentative) && ((now - GotConnectionMillis) > ConsiderConnGoodMillis) && (abs(LPF_OffsetDx.value()) <= 5))
    {
        RXtimerState = tim_locked;
        DBGLN("Timer locked");
    }

    uint8_t nextPlayloadSize = 0;
    if (!DataDlSender.IsActive() && otaConnector.GetNextPayload(&nextPlayloadSize, DataDlBuffer))
    {
        DataDlSender.SetDataToTransmit(DataDlBuffer, nextPlayloadSize);
    }

    // AirPort owns serialIO even when saved or OTA serial protocol is MAVLink.
    if (!firmwareOptions.is_airport && serialMavlink != nullptr && !DataDlSender.IsActive() && serialMavlink->GetNextPayload(&nextPlayloadSize, DataDlBuffer))
    {
        DataDlSender.SetDataToTransmit(DataDlBuffer, nextPlayloadSize);
    }

    updateTelemetryBurst();
    updateBindingMode(now);
    updateSwitchMode();
    checkGeminiMode();
    DynamicPower_UpdateRx(false);
    debugRcvrLinkstats();
    debugRcvrSignalStats(now);
}

#if defined(PLATFORM_ESP32_C3)
[[noreturn]] void loop()
{
    // We have to do this dodgy hack because on the C3 the Arduino main loop calls
    // a yield function (vTaskDelay) every 2 seconds, which causes us to lose connection!
    extern bool loopTaskWDTEnabled;
    for (;;) {
        if (loopTaskWDTEnabled) {
            esp_task_wdt_reset();
        }
        main_loop();
    }
}
#endif

void reset_into_bootloader(void)
{
    // Safety first, only go to bootloader mode if not connected.
    if (connectionState == connected) return;

#if defined(PLATFORM_ESP8266) && defined(MURMUR_ENCRYPT)
    // Radio/timer callbacks must not enter flash during the ROM handoff.
    hwTimer::stop();
    Radio.End();
#endif
    SERIAL_PROTOCOL_TX.println((const char *)&target_name[4]);
    SERIAL_PROTOCOL_TX.flush();
#if defined(PLATFORM_ESP8266)
    delay(100);
    ESP.rebootIntoUartDownloadMode();
#elif defined(PLATFORM_ESP32)
    delay(100);
    setConnectionState(serialUpdate);
#endif
}
