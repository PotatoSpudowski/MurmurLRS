// MurmurLRS / ExpressLRS link simulator.
//
// Runs a TX endpoint and an RX endpoint (each a shared library built from the
// real OTA, encryption and session code, see endpoint.cpp) slot by slot over a
// simulated radio channel, and reports what reaches the flight controller.
//
//   linksim --preset v12-xr4-900 --scenario blackout --firmware both
//   linksim --family LR1121 --rate RATE_LORA_DUAL_150HZ --setup xband --scenario rxreboot
//   linksim --list
#include "endpoint_api.h"
#include "sim_tables.h"
#include <dlfcn.h>
#include <unistd.h>
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iterator>
#include <map>
#include <numeric>
#include <random>
#include <set>
#include <string>
#include <vector>

namespace {

struct Preset {
    const char *name, *description, *tx_family, *rx_family, *rate;
    double mhz;
    int channels;          // FHSS channels: FCC915 40, ISM2400 80
    double tx_dbm, rx_dbm; // TX module power, receiver telemetry power
    int switch_mode;       // OtaSwitchMode_e
};

// Target hardware: HelloRadio V12 Max (internal LR1121, up to 1 W), RadioMaster XR4
// (two LR1121, 100 mW telemetry), and 2.4 GHz whoops with onboard ELRS (SX128x family).
const Preset presets[] = {
    {"v12-xr4-900", "V12 Max (LR1121) -> XR4 (LR1121), 900 MHz 200Hz Full", "LR1121", "LR1121",
     "RATE_LORA_900_200HZ_8CH", 915, 40, 30, 20, 2},
    {"v12-xr4-2g4", "V12 Max (LR1121) -> XR4 (LR1121), 2.4 GHz 333Hz Full", "LR1121", "LR1121",
     "RATE_LORA_2G4_333HZ_8CH", 2440, 80, 30, 20, 2},
    {"v12-whoop-2g4", "V12 Max (LR1121) -> onboard whoop RX (SX128x), 2.4 GHz 333Hz Full", "LR1121", "SX128X",
     "RATE_LORA_2G4_333HZ_8CH", 2440, 80, 24, 17, 2},
    {"v12-xr4-900-250", "V12 Max (LR1121) -> XR4 (LR1121), 900 MHz 250Hz (8-byte packets)", "LR1121", "LR1121",
     "RATE_LORA_900_250HZ", 915, 40, 30, 20, 0},
};

// Antenna and radio arrangements. "switch": single-radio RX with two antennas that
// switches after a missed packet. "true": dual-radio TX and RX in diversity mode, both
// radios listen on one frequency and each side transmits on one radio. "gemini": both
// sides send on two frequencies at once. "xband": Gemini Xband, 900 MHz + 2.4 GHz.
struct Setup { const char *name, *description; int rx_branches, tx_branches, gemini; bool rx_switch; };
const Setup setups[] = {
    {"single", "single antenna", 1, 1, 0, false},
    {"switch", "RX antenna diversity (switching)", 2, 1, 0, true},
    {"true", "true diversity (dual-radio TX and RX)", 2, 2, 0, false},
    {"gemini", "Gemini (dual-radio, two frequencies)", 2, 2, 1, false},
    {"xband", "Gemini Xband (900 MHz + 2.4 GHz)", 2, 2, 2, false},
};

struct Options {
    std::string preset = "v12-xr4-900", scenario = "blackout", firmware = "both", csv;
    std::string setup = "single", family, rate, lib_dir, tx_family, rx_family;
    double duration = 0, start = 10, length = 8, max_km = 0, env_loss = 25, gain = 2;
    double shadow_db = 4, shadow_tau = 2, fast_db = 2, dl_loss = 0.5, ul_loss = 0.02;
    double tx_dbm = NAN, rx_dbm = NAN;
    int tlm = 0;           // expresslrs_tlm_ratio_e, 0 = Std
    int channels = 0;      // FHSS channels, 0 = the preset's
    int save_ms[2] = {5, 35}; // settings save at the TX (ESP32, one entry) and the RX (ESP8285, a flash sector)
    unsigned seed = 1;
    bool json = false;
    std::vector<std::string> faults; // --fault specs, see usage()
    std::string alt_rate;            // second air rate for "rate" faults
    double ppm_tx = 0, ppm_rx = 0;   // crystal error of each end's millis()
    uint64_t ms_offset = 0;          // both ends' millis() start here (wrap tests)
    long fault_seed = -1;            // random fault patterns (bursts); default: --seed
};

// A scheduled fault (--fault type,key=value,...). Times in seconds.
struct Fault {
    std::string type;
    int dir = 2;               // up, dn, both
    int end = 1;               // tx, rx
    double at = 0, len = 0, p = 1, good = 1, bad = 0.5, db = 6, every = 0, lost = 0;
    int value = 0;
    bool cpu = false, crc = true, sync = true;
    std::map<std::string, std::string> extra; // keys only a plugin knows
    // runtime
    std::mt19937_64 rng;
    std::set<int> channels; // busy: where the other network is
    bool bad_state = false, done = false, done2 = false, logged = false;
    double next_toggle = 0, next_fire = 0, bad_start = 0;
};

Fault parse_fault(const std::string &spec, unsigned seed, int index)
{
    Fault f;
    std::string item;
    size_t pos = 0;
    bool first = true;
    while (pos <= spec.size()) {
        const size_t comma = spec.find(',', pos);
        item = spec.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
        pos = comma == std::string::npos ? spec.size() + 1 : comma + 1;
        if (first) { f.type = item; first = false; continue; }
        const size_t eq = item.find('=');
        const std::string k = item.substr(0, eq), v = eq == std::string::npos ? "" : item.substr(eq + 1);
        if (k == "dir") f.dir = v == "up" ? 0 : v == "dn" ? 1 : 2;
        else if (k == "end") f.end = v == "tx" ? 0 : 1;
        else if (k == "at") f.at = atof(v.c_str());
        else if (k == "len") f.len = atof(v.c_str());
        else if (k == "p") f.p = atof(v.c_str());
        else if (k == "good") f.good = atof(v.c_str());
        else if (k == "bad") f.bad = atof(v.c_str());
        else if (k == "db") f.db = atof(v.c_str());
        else if (k == "lost") f.lost = atof(v.c_str());
        else if (k == "every") f.every = atof(v.c_str());
        else if (k == "value") f.value = atoi(v.c_str());
        else if (k == "kind") f.cpu = v == "cpu";
        else if (k == "crc") f.crc = atoi(v.c_str()) != 0;
        else if (k == "sync") f.sync = atoi(v.c_str()) != 0;
        else f.extra[k] = v;
    }
    f.rng.seed((uint64_t)seed * 2654435761ULL + (uint64_t)index * 40503ULL + 1);
    f.next_fire = f.at;
    return f;
}

// Flips bits as ELRS counted them in five hours at -108 dBm, 2.4 GHz 500Hz: packets with 0, 1, 2, ... of their 50
// data bits wrong (0: only the checksum). https://www.expresslrs.org/software/testing/crc-testing/
void flip_bits(uint8_t *packet, int len, std::mt19937_64 &rng)
{
    static const std::vector<double> counted = {
        55438, 68262, 81015, 37478, 32451, 18546, 20082, 12698, 12433, 9803, 8900, 7462, 6105, 4721, 3858, 3170, 2674, 2159,
        1981, 1746, 1704, 1449, 1332, 1076, 833, 565, 454, 353, 288, 210, 168, 92, 39, 25, 5, 2};
    std::uniform_real_distribution<double> uni(0, 1);
    const int wrong = std::discrete_distribution<int>(counted.begin(), counted.end())(rng);
    std::vector<int> data, checksum; // bit numbers. 8 bytes: the checksum is in the first and the last byte
    for (int bit = 0; bit < len * 8; ++bit)
        ((len == 8 ? (bit >= 2 && bit < 8) || bit >= 56 : bit >= 88) ? checksum : data).push_back(bit);
    auto flip = [&](int bit) { packet[bit / 8] ^= 1 << (bit % 8); };
    if (!wrong) { flip(checksum[rng() % checksum.size()]); return; }
    std::shuffle(data.begin(), data.end(), rng);
    // The same share of the bits in a longer packet
    const int n = std::max(1, (int)lround(wrong * data.size() / 50.0));
    for (int i = 0; i < n; ++i) flip(data[i]);
    for (int bit : checksum) if (uni(rng) < wrong / 50.0) flip(bit);
}

// Hop channels under another network on part of the band. The firmware's hop order is random, so these are random ones,
// but never both of a Gemini packet, which are half a band apart. A receiver without a link waits on channel 0.
std::set<int> busy_channels(int count, bool sync, int channels, std::mt19937_64 &rng)
{
    std::vector<int> order(channels - 1);
    std::iota(order.begin(), order.end(), 1);
    std::shuffle(order.begin(), order.end(), rng);
    if (sync) order.insert(order.begin(), 0);
    const int half = channels / 2;
    std::set<int> busy;
    for (int c : order) {
        const bool pair = busy.count((c + half) % channels) || busy.count((c + channels - half) % channels);
        if ((int)busy.size() < count && !pair) busy.insert(c);
    }
    return busy;
}

struct Endpoint {
    const EpApi *api = nullptr;
};

std::string exe_dir()
{
    char buf[4096];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return ".";
    buf[n] = 0;
    std::string s(buf);
    return s.substr(0, s.rfind('/'));
}

Endpoint load_path(const std::string &path)
{
    void *h = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!h) { fprintf(stderr, "dlopen %s: %s\n", path.c_str(), dlerror()); exit(2); }
    auto get = reinterpret_cast<EpGetApi>(dlsym(h, "ep_get_api"));
    if (!get) { fprintf(stderr, "%s has no ep_get_api\n", path.c_str()); exit(2); }
    return Endpoint{get()};
}

Endpoint load(const std::string &dir, const std::string &file)
{
    return load_path((dir.empty() ? exe_dir() : dir) + "/" + file);
}

// A private copy of an endpoint library, with its own firmware globals (a library
// loaded twice from one path would share them).
Endpoint load_copy(const std::string &file)
{
    const std::string src = exe_dir() + "/" + file;
    char path[] = "/tmp/linksim-ep-XXXXXX";
    const int out = mkstemp(path);
    FILE *in = fopen(src.c_str(), "rb");
    if (out < 0 || !in) { fprintf(stderr, "cannot copy %s\n", src.c_str()); exit(2); }
    char buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0)
        if (write(out, buf, n) != (ssize_t)n) { fprintf(stderr, "cannot copy %s\n", src.c_str()); exit(2); }
    fclose(in);
    close(out);
    Endpoint e = load_path(path);
    unlink(path);
    return e;
}

const SimRate *find_rate(const char *family, const char *rate)
{
    for (unsigned i = 0; i < sim_rate_count; ++i)
        if (!strcmp(sim_rates[i].family, family) && !strcmp(sim_rates[i].rate, rate)) return &sim_rates[i];
    fprintf(stderr, "rate %s not in the %s table\n", rate, family);
    exit(2);
}

double fspl(double km, double mhz) { return 20 * log10(std::max(km, 0.001)) + 20 * log10(mhz) + 32.44; }

// Share of the packets that a radio hears at this margin over the rate's sensitivity, and share of those without wrong
// bits. Set to measured values: 1% are lost at the sensitivity (SX1280 data sheet), 3 dB below it 82.5% are heard and
// 77% are good (ELRS, five hours at -108 dBm, see flip_bits). README.md has the table and the sources.
double heard_share(double margin) { return 1 / (1 + exp(-1.116 * (margin + 4.39))); }
double good_share(double margin) { return 1 / (1 + exp(-1.116 * (margin + 5.36))); }
constexpr double kHalfLostDb = -4; // margin where half of the packets arrive without wrong bits

struct Result {
    std::string firmware;
    uint32_t rc_frames = 0, expected = 0, gaps_over_500 = 0, failsafes = 0, key_drops = 0, sessions = 0;
    uint32_t channel_errors = 0, junk_channel_errors = 0;
    uint32_t damaged = 0, damaged_accepted = 0; // uplink packets with wrong bits, RC frames decoded from them
    double longest_gap_ms = 0, no_control_s = 0, recovery_s = -1, loss_km = -1, first_rc_s = -1;
    double up_ok = 0, down_ok = 0, tlm_accepted = 0;
    std::vector<std::pair<double, double>> gaps; // control gaps over 500 ms: last frame, next frame (-1: none)
    bool end_connected = false;                  // RX connected, both ends keyed, RC flowing at the end
    struct Event { std::string type; double start, end; };
    std::vector<Event> events;                   // faults as they happened (burst dead periods, reboots, ...)
};

// Optional extra fault types: build with -DSIM_PLUGIN='"file.h"' defining a Plugin
// with fault() and exchange() hooks.
#ifdef SIM_PLUGIN
#include SIM_PLUGIN
#endif

class Sim {
public:
    Sim(const Options &o, const Preset &p, const Setup &su, bool murmur)
        : o_(o), p_(p), su_(su), murmur_(murmur), rng_(o.seed), damage_rng_(o.seed + 0x5eedULL), fade_rng_(o.seed + 0xfadeULL)
    {
        up_ = find_rate(p.tx_family, p.rate);
        rx_rate_ = find_rate(p.rx_family, p.rate);
        const std::string dir = murmur ? o.lib_dir : "";
        tx_ = load(dir, murmur ? "ep_tx_murmur.so" : "ep_tx_stock.so");
        rx_ = load(dir, murmur ? "ep_rx_murmur.so" : "ep_rx_stock.so");
        mhz_b_ = su.gemini == 2 ? 2440 : p.mhz;
        tx_dbm_ = std::isnan(o.tx_dbm) ? p.tx_dbm : o.tx_dbm;
        rx_dbm_ = std::isnan(o.rx_dbm) ? p.rx_dbm : o.rx_dbm;
        for (int i = 0; i < 2; ++i) {
            EpConfig c = {};
            const SimRate *r = i == 0 ? up_ : rx_rate_;
            c.is_tx = i == 0;
            c.interval_us = r->interval_us;
            c.hop_interval = r->hop_interval;
            c.packet_size = r->packet_size;
            c.tlm_default = r->tlm_default;
            c.tlm_configured = o.tlm;
            c.rate_enum = r->enum_rate;
            c.fhss_channels = o.channels ? o.channels : p.channels;
            c.switch_mode = p.switch_mode;
            c.disconnect_ms = r->disconnect_ms;
            c.rx_lock_ms = r->rx_lock_ms;
            c.sync_disconnected_ms = r->sync_disconnected_ms;
            c.sync_connected_ms = r->sync_connected_ms;
            c.save_ms = o.save_ms[i];
            c.gemini = su.gemini;
            const uint8_t uid[6] = {0x4d, 0x75, 0x72, 0x6d, 0x75, 0x72};
            memcpy(c.uid, uid, 6);
            c.seed = (uint64_t)o.seed * 1000003ULL + i * 7919ULL + (murmur ? 17 : 0);
            (i == 0 ? tx_ : rx_).api->init(&c);
            if (i == 0) tx_cfg_ = c;
            if (!o.alt_rate.empty()) {
                const SimRate *ar = find_rate(i == 0 ? p.tx_family : p.rx_family, o.alt_rate.c_str());
                if (ar->band != r->band) { fprintf(stderr, "--alt-rate must be in the same band\n"); exit(2); }
                EpConfig a = c;
                a.interval_us = ar->interval_us;
                a.hop_interval = ar->hop_interval;
                a.packet_size = ar->packet_size;
                a.tlm_default = ar->tlm_default;
                a.rate_enum = ar->enum_rate;
                a.switch_mode = ar->packet_size == 13 ? 2 : 0;
                a.disconnect_ms = ar->disconnect_ms;
                a.rx_lock_ms = ar->rx_lock_ms;
                a.sync_disconnected_ms = ar->sync_disconnected_ms;
                a.sync_connected_ms = ar->sync_connected_ms;
                (i == 0 ? tx_ : rx_).api->set_alt_rate(&a);
                alt_enum_ = ar->enum_rate;
                alt_size_ = ar->packet_size;
            }
        }
        ppm_[0] = o.ppm_tx;
        ppm_[1] = o.ppm_rx;
        bool need_noise = false, need_pilot = false;
        for (size_t i = 0; i < o.faults.size(); ++i) {
            faults_.push_back(parse_fault(o.faults[i], o.fault_seed >= 0 ? (unsigned)o.fault_seed : o.seed, (int)i));
            Fault &f = faults_.back();
            if (f.type == "busy") f.channels = busy_channels(f.value, f.sync, tx_cfg_.fhss_channels, f.rng);
            need_noise |= f.type == "junk";
            need_pilot |= f.type == "pilot2";
        }
#ifdef SIM_PLUGIN
        need_noise = true;
#endif
        if (need_noise) {
            // A stock TX with the same UID but no binding phrase: makes CRC-valid noise.
            noise_ = load_copy("ep_tx_stock.so");
            noise_.api->init(&tx_cfg_);
            noise_len_ = tx_cfg_.packet_size;
        }
        if (need_pilot) {
            // Another pilot's link nearby: its own UID, on another rate of the same band.
            const SimRate *fr = nullptr;
            for (unsigned i = 0; i < sim_rate_count && !fr; ++i)
                if (!strcmp(sim_rates[i].family, p.tx_family) && sim_rates[i].band == up_->band &&
                    sim_rates[i].interval_us != up_->interval_us && sim_rates[i].num_sends == 1)
                    fr = &sim_rates[i];
            if (!fr) fr = up_;
            pilot_ = load_copy("ep_tx_stock.so");
            EpConfig c = tx_cfg_;
            c.interval_us = fr->interval_us;
            c.hop_interval = fr->hop_interval;
            c.packet_size = fr->packet_size;
            c.tlm_default = fr->tlm_default;
            c.rate_enum = fr->enum_rate;
            c.switch_mode = fr->packet_size == 13 ? 2 : 0;
            const uint8_t uid[6] = {0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc};
            memcpy(c.uid, uid, 6);
            c.seed ^= 0x5eed;
            pilot_.api->init(&c);
            pilot_interval_ = fr->interval_us;
        }
    }

    // Uplink budget at which half the packets arrive, in km of free space plus env loss.
    double uplink_limit_km() const
    {
        const double budget = tx_dbm_ + 2 * o_.gain - rx_rate_->sensitivity_dbm - kHalfLostDb - o_.env_loss;
        return pow(10, (budget - 20 * log10(p_.mhz) - 32.44) / 20);
    }
    double downlink_limit_km() const
    {
        const double budget = rx_dbm_ + 2 * o_.gain - up_->sensitivity_dbm - kHalfLostDb - o_.env_loss;
        return pow(10, (budget - 20 * log10(p_.mhz) - 32.44) / 20);
    }

    Result run(FILE *csv)
    {
        Result res;
        res.firmware = murmur_ ? "murmurlrs" : "stock";
        const std::string &sc = o_.scenario;
        double duration = o_.duration;
        if (duration <= 0) {
            if (sc == "blackout" || sc == "full-blackout") duration = o_.start + o_.length + 20;
            else if (sc == "range") duration = 600;
            else if (sc == "downlink-loss") duration = 600;
            else if (sc == "faults") duration = std::max(30.0, last_fault_end() + 20);
            else duration = o_.start + 30;
        }
        const bool geometry = sc == "range";
        const double max_km = o_.max_km > 0 ? o_.max_km : 1.3 * uplink_limit_km();
        const uint64_t duration_us = (uint64_t)(duration * 1e6);
        std::normal_distribution<double> norm(0, 1), slow(0, 1);
        std::uniform_real_distribution<double> uni(0, 1);
        double shadow = 0, next_shadow = 0, next_branch = 0;
        uint32_t last_frames = 0, last_rc_ms = 0, up_sent = 0, up_got = 0, dn_sent = 0, dn_got = 0;
        bool rebooted = false, in_gap = false, have_rc = false;
        uint32_t failsafes_before_rc = 0;
        double next_csv = 0;
        uint32_t ch[16];
        EpStatus rs = {}, ts = {};
        tx_.api->status(&ts);
        rx_.api->status(&rs);
        uint64_t t_us = 0, f_us = 0; // our slot clock, second pilot's slot clock
        uint8_t f_pkt[16];
        int f_len = 0, f_ch = -1;

        for (;;) {
            const uint32_t interval = ts.interval_us ? ts.interval_us : up_->interval_us;
            if (t_us + interval > duration_us) break; // whole slots only
            const double t = t_us / 1e6;
            const uint32_t ms = (uint32_t)(t_us / 1000);
            const bool window = t >= o_.start && t < o_.start + o_.length;
            const bool last = t_us + 2 * (uint64_t)interval > duration_us;
            // Endpoint clocks: millis() with crystal error and an optional starting offset (wrap tests).
            auto ems = [&](int e, uint64_t us) -> uint32_t {
                const uint64_t local_us = us + (uint64_t)(int64_t)(us * ppm_[e] * 1e-6);
                return (uint32_t)(local_us / 1000 + o_.ms_offset);
            };
            const uint32_t ms_tx = ems(0, t_us), ms_rx = ems(1, t_us);

            if (!rebooted && t >= o_.start && (sc == "rxreboot" || sc == "txreboot")) {
                if (sc == "rxreboot") reboot(1, ms_rx);
                else reboot(0, ms_tx);
                rebooted = true;
            }
            const FaultEffects fx = apply_faults(t, interval, ms_tx, ms_rx, ts, rs);
            if (geometry && t >= next_shadow) {
                const double a = exp(-0.1 / o_.shadow_tau);
                shadow = a * shadow + sqrt(1 - a * a) * o_.shadow_db * slow(fade_rng_);
                next_shadow += 0.1;
            }
            const double km = geometry ? std::max(0.05, max_km * sin(M_PI * t / duration)) : 0.1;
            if (geometry && t >= next_branch) {
                // Per-antenna / per-frequency slow fading (polarisation, pattern, multipath).
                const double a = exp(-0.1 / 0.5);
                for (double &b : branch) b = a * b + sqrt(1 - a * a) * 3.0 * slow(fade_rng_);
                next_branch += 0.1;
            }
            const double path_a = fspl(km, p_.mhz) + o_.env_loss - shadow;
            const double path_b = fspl(km, mhz_b_) + o_.env_loss - shadow;
            const double m_up = tx_dbm_ + 2 * o_.gain - path_a - rx_rate_->sensitivity_dbm;
            const double m_dn = rx_dbm_ + 2 * o_.gain - path_a - up_->sensitivity_dbm;
            const double m_up_b = m_up - (path_b - path_a), m_dn_b = m_dn - (path_b - path_a);

            // Sticks: slow sweeps on CH1-4, arm high on CH5. Keep CH6-12 distinct and static so a
            // misplaced switch is visible even when auxiliary updates are interleaved.
            for (int i = 0; i < 16; ++i) ch[i] = 992;
            for (int i = 0; i < 4; ++i) ch[i] = 992 + (uint32_t)lround(700 * sin(2 * M_PI * (t / (2.0 + i)) + i));
            ch[4] = 1811;
            for (int i = 5; i < 12; ++i) ch[i] = 992 + 200 * (i - 8);
            tx_.api->set_channels(ch);

            // A CPU stall (interrupts off) skips the slot timer: the endpoint misses this slot.
            if (!fx.cpu_stall[0]) tx_.api->slot(ms_tx);
            if (!fx.cpu_stall[1]) rx_.api->slot(ms_rx);
            uint8_t up[16], up2[16], dn[16], dn2[16];
            const int nu = fx.cpu_stall[0] ? 0 : tx_.api->transmit(up);
            const int nd = fx.cpu_stall[1] ? 0 : rx_.api->transmit(dn);
            const bool nu2 = nu && tx_.api->transmit2(up2);
            const bool nd2 = nd && rx_.api->transmit2(dn2);
            // Second pilot: its own TX on its own slot clock; the packet in the air now.
            if (pilot_.api) {
                while (f_us <= t_us) {
                    pilot_.api->slot((uint32_t)(f_us / 1000));
                    f_len = pilot_.api->transmit(f_pkt);
                    f_ch = pilot_.api->channel();
                    f_us += pilot_interval_;
                }
            }
            // Receivers listen on the sender's air rate only.
            const bool same_rate = ts.rate_enum == rs.rate_enum;
            // One RF trial per receiving radio. Branch k of a direction uses slow-fade
            // branch[k] (uplink) or branch[2 + k] (downlink); Gemini branch 1 is the
            // second frequency. Delivery also needs the radio on the sender's channel.
            auto trial = [&](bool uplink, int k, int channel, bool &damaged) {
                const bool second = su_.gemini && k == 1;
                const double m = uplink ? (second ? m_up_b : m_up) : (second ? m_dn_b : m_dn);
                if (fx.lost[uplink ? 0 : 1]) return false;
                if (fx.loss_p[uplink ? 0 : 1] > 0 && uni(rng_) < fx.loss_p[uplink ? 0 : 1]) return false;
                for (const Fault *f : fx.busy)
                    if (f->dir != (uplink ? 1 : 0) && f->channels.count(channel) && uni(rng_) < f->p) return false;
                if (sc == "downlink-loss") return uni(rng_) >= (uplink ? o_.ul_loss : o_.dl_loss);
                if (window && (sc == "full-blackout" || (!uplink && sc == "blackout"))) return false;
                const double fade = geometry ? branch[(uplink ? 0 : 2) + k] + o_.fast_db * norm(rng_) : 0;
                const double heard = heard_share(m + fade), luck = uni(rng_);
                damaged = luck >= heard * good_share(m + fade);
                return luck < heard;
            };
            // RC frames are delivered synchronously by receive(). Only this slot's
            // uplink can account for a wrong frame decoded from injected junk or a damaged packet.
            bool junk_uplink = false, damaged_uplink = false, intact_uplink = false;
            auto exchange = [&](bool uplink, const uint8_t *a, const uint8_t *b, int len, const Endpoint &to,
                                const Endpoint &from, uint32_t &sent, uint32_t &got) {
                const int branches = uplink ? su_.rx_branches : su_.tx_branches;
                const uint8_t *pkt[2] = {nullptr, nullptr};
                bool rf = false;
                for (int k = 0; k < branches; ++k) {
                    if (uplink && su_.rx_switch && k != rx_ant_) continue;
                    const bool second = su_.gemini && k == 1;
                    const int to_ch = second ? to.api->channel2() : to.api->channel();
                    bool damaged = false;
                    if (trial(uplink, k, to_ch, damaged) && same_rate) {
                        const double damage = fx.damage_p[uplink ? 0 : 1];
                        damaged |= damage > 0 && uni(*fx.damage_rng) < damage;
                        rf |= !damaged;
                        const bool on = to_ch == (second ? from.api->channel2() : from.api->channel());
                        if (on) pkt[k] = second ? b : a;
                        if (on && damaged) {
                            memcpy(damaged_[k], pkt[k], len);
                            flip_bits(damaged_[k], len, *fx.damage_rng);
                            pkt[k] = damaged_[k];
                            res.damaged += uplink;
                        }
                    }
                    // Second pilot on the same channel: the stronger packet is captured
                    // (3 dB), otherwise both are lost.
                    if (fx.pilot2 && f_len && f_ch == to_ch) {
                        if (fx.pilot2_db >= 3) pkt[k] = f_pkt;
                        else if (fx.pilot2_db > -3) pkt[k] = nullptr;
                    }
                }
                if (uplink && su_.rx_switch && !rf) rx_ant_ ^= 1; // updateDiversity(): switch after a miss
                ++sent;
                if (rf && (pkt[0] == a || pkt[0] == b || pkt[1] == a || pkt[1] == b)) ++got;
                // Noise decoded instead of the genuine packet.
                const int d = uplink ? 0 : 1;
                if (fx.junk_p[d] > 0 && uni(rng_) < fx.junk_p[d]) {
                    for (int i = 0; i < len; ++i) junk_[i] = (uint8_t)(rng_() & 0xFF);
                    if (fx.junk_crc[d] && noise_.api && same_rate && len == noise_len_) {
                        EpStatus peer;
                        to.api->status(&peer);
                        noise_.api->craft(junk_, peer.nonce);
                    }
                    pkt[0] = junk_;
                    pkt[1] = nullptr;
                }
#ifdef SIM_PLUGIN
                plugin_.exchange(*this, uplink, a, len, to, from, t, pkt);
#endif
                if (pkt[0] && pkt[1] && !getenv("SIM_FIXED_ORDER") && uni(rng_) < 0.5) std::swap(pkt[0], pkt[1]); // which IRQ fires first
                if (!pkt[0]) std::swap(pkt[0], pkt[1]);
                junk_uplink = uplink && pkt[0] == junk_ && !pkt[1];
                for (int k = 0; k < 2 && uplink; ++k) {
                    damaged_uplink |= pkt[k] == damaged_[0] || pkt[k] == damaged_[1];
                    intact_uplink |= pkt[k] == a || pkt[k] == b;
                }
                if (pkt[0]) to.api->receive(pkt[0], pkt[1], uplink ? ms_rx : ms_tx);
            };
            const bool rx_listens = !fx.cpu_stall[1], tx_listens = !fx.cpu_stall[0];
            if (nu && !nd && rx_listens) exchange(true, up, nu2 ? up2 : up, nu, rx_, tx_, up_sent, up_got);
            if (nd && !nu && tx_listens) exchange(false, dn, nd2 ? dn2 : dn, nd, tx_, rx_, dn_sent, dn_got);
            const int loops = std::max<int>(1, interval / 1000);
            for (int i = 0; i < loops; ++i) {
                const uint64_t lus = t_us + (uint64_t)i * interval / loops;
                // A CPU stall freezes the main loop too, not only the slot timer and radio.
                if (!fx.loop_stall[0] && !fx.cpu_stall[0]) tx_.api->loop(ems(0, lus));
                if (!fx.loop_stall[1] && !fx.cpu_stall[1]) rx_.api->loop(ems(1, lus));
            }

            {
                const bool keyed = ts.session_ready && rs.session_ready;
                rx_.api->status(&rs);
                tx_.api->status(&ts);
                // The planned rekey when the fast-forwarded counters run out.
                if (epoch_armed_ && keyed && !(ts.session_ready && rs.session_ready)) {
                    events_.push_back({"epoch-rekey", t, t});
                    epoch_armed_ = false;
                }
            }
            if (getenv("SIM_TRACE") && t >= o_.start - 0.05) {
                static int pst = -1, prd = -1, pts = -1, ptr = -1, ptd = -1; static uint32_t pss = 0, prs = 0, prc = 0;
                const bool first_rc = rs.rc_frames && !prc;
                if (rs.state != pst || rs.session_ready != prd || ts.state != ptd || ts.session_ready != ptr ||
                    ts.tlm_denom != (uint8_t)pts || first_rc || (ts.sent_session != pss && !pss) || (rs.sent_session != prs && !prs))
                    printf("t=%.3f rx[state=%d ready=%d sess_tx=%u rc=%u] tx[state=%d ready=%d tlm=1:%u sess_tx=%u sessions=%u]\n",
                           t - o_.start, rs.state, rs.session_ready, rs.sent_session, rs.rc_frames, ts.state, ts.session_ready,
                           ts.tlm_denom, ts.sent_session, ts.sessions);
                pst = rs.state; prd = rs.session_ready; ptd = ts.state; ptr = ts.session_ready; pts = ts.tlm_denom;
                pss = ts.sent_session; prs = rs.sent_session; prc = rs.rc_frames;
            }
            const bool uplink_rc_slot = nu > 0;
            if (uplink_rc_slot) ++res.expected;
            // A reboot resets the RX counters; any change in the count is a delivery.
            if (rs.rc_frames != last_frames && rs.rc_frames != 0) {
                // CH1-12 are carried in the 8- and 13-byte modes used here. CH1-4 are full
                // resolution; on 8-byte packets the arm and aux switches are quantised (up to 19).
                const uint8_t size = ts.rate_enum == alt_enum_ ? alt_size_ : up_->packet_size;
                // After a rate switch the aux channels refill at the new packing: skip 1 s.
                if (ts.rate_enum != last_rate_) { last_rate_ = ts.rate_enum; rate_switch_s_ = t; }
                // Some damaged packets pass the check by chance. On 8-byte packets a switch that one
                // of them has set stays wrong until its next turn, several frames later.
                for (int i = 0; i < 12; ++i)
                    if (rs.channels[i] != last_channels_[i]) by_damage_[i] = damaged_uplink;
                std::copy(rs.channels, rs.channels + 12, last_channels_);
                res.damaged_accepted += damaged_uplink && !intact_uplink;
                bool wrong = false, by_damage = true;
                if (t - rate_switch_s_ >= 1.0)
                for (int i = 0; i < 12; ++i)
                    if (std::abs((int)rs.channels[i] - (int)ch[i]) > (i < 4 || size == 13 ? 3 : 24)) {
                        wrong = true;
                        by_damage &= damaged_uplink || by_damage_[i];
                        if (getenv("SIM_TRACE_BAD"))
                            printf("t=%.3f bad CH%d got %u sent %u (rate %u)\n", t, i + 1, rs.channels[i], ch[i], ts.rate_enum);
                    }
                res.channel_errors += wrong;
                res.junk_channel_errors += wrong && (junk_uplink || by_damage);
                res.rc_frames += rs.rc_frames > last_frames ? rs.rc_frames - last_frames : rs.rc_frames;
                if (res.first_rc_s < 0) {
                    res.first_rc_s = t;
                    failsafes_before_rc = before_.failsafes + rs.lost_connections;
                }
                if (have_rc) {
                    const double gap = ms - last_rc_ms;
                    if (gap > res.longest_gap_ms) res.longest_gap_ms = gap;
                    if (gap > 500) {
                        ++res.gaps_over_500;
                        res.no_control_s += gap / 1000.0;
                        res.gaps.push_back({last_rc_ms / 1000.0, t});
                        if (sc == "blackout" && res.recovery_s < 0 && t >= o_.start + o_.length)
                            res.recovery_s = t - (o_.start + o_.length);
                    }
                }
                if ((sc == "rxreboot" || sc == "txreboot") && rebooted && res.recovery_s < 0 && t > o_.start)
                    res.recovery_s = t - o_.start;
                // Full blackout: first RC frame after the link returns.
                if (sc == "full-blackout" && res.recovery_s < 0 && t >= o_.start + o_.length)
                    res.recovery_s = t - (o_.start + o_.length);
                have_rc = true;
                last_rc_ms = ms;
                in_gap = false;
            }
            last_frames = rs.rc_frames;
            if (have_rc && ms - last_rc_ms > 500 && !in_gap) {
                in_gap = true;
                if (geometry && res.loss_km < 0 && t < duration / 2) res.loss_km = km;
            }
            if (csv && t >= next_csv) {
                fprintf(csv, "%s,%.2f,%.3f,%.1f,%.1f,%d,%d,%d,%u,%u,%u\n", res.firmware.c_str(), t, km, m_up, m_dn,
                        rs.state, ts.session_ready, rs.session_ready, have_rc ? ms - last_rc_ms : 0,
                        ts.tlm_denom, rs.tlm_denom);
                next_csv += 0.1;
            }
            if (last) {
                // A gap still open at the end counts too.
                if (have_rc && ms - last_rc_ms > 500) {
                    const double gap = ms - last_rc_ms;
                    if (gap > res.longest_gap_ms) res.longest_gap_ms = gap;
                    ++res.gaps_over_500;
                    res.no_control_s += gap / 1000.0;
                    res.gaps.push_back({last_rc_ms / 1000.0, -1});
                }
                if (!have_rc) { // never any control: the whole run is one gap
                    res.longest_gap_ms = ms;
                    ++res.gaps_over_500;
                    res.no_control_s = t;
                    res.gaps.push_back({0, -1});
                }
                // Failsafes count from the first RC frame on; while the link first comes up the
                // receiver may drop a tentative connection, stock included.
                res.failsafes = before_.failsafes + rs.lost_connections - failsafes_before_rc;
                res.tlm_accepted = dn_got ? 100.0 * (before_.recv_ok + ts.recv_ok) / dn_got : 0;
                res.key_drops = before_.key_drops + ts.key_drops;
                res.sessions = before_.sessions + ts.sessions;
                res.end_connected = rs.state == 0 && ts.session_ready && rs.session_ready && have_rc && ms - last_rc_ms <= 500;
                for (auto &f : faults_)
                    if (f.type == "burst" && f.bad_state) events_.push_back({"burst", f.bad_start, -1});
                res.events = events_;
            }
            t_us += interval;
        }
        res.up_ok = up_sent ? 100.0 * up_got / up_sent : 0;
        res.down_ok = dn_sent ? 100.0 * dn_got / dn_sent : 0;
        (void)max_km;
        return res;
    }

    // An endpoint clears its counters when it restarts; keep what they held.
    struct Counts { uint32_t failsafes = 0, key_drops = 0, sessions = 0, recv_ok = 0; } before_;
    void reboot(int end, uint32_t ms)
    {
        EpStatus s;
        Endpoint &e = end == 0 ? tx_ : rx_;
        e.api->status(&s);
        if (end == 0) {
            before_.key_drops += s.key_drops;
            before_.sessions += s.sessions;
            before_.recv_ok += s.recv_ok;
        } else before_.failsafes += s.lost_connections;
        e.api->reboot(ms);
    }

    // ---------------------------------------------------------------- faults
    struct FaultEffects {
        bool lost[2] = {false, false};        // direction fully lost (blackout, burst in its bad state)
        double loss_p[2] = {0, 0};            // extra random loss per direction
        bool cpu_stall[2] = {false, false};   // TX, RX: no slot timer, no radio
        bool loop_stall[2] = {false, false};  // TX, RX: main loop blocked
        double damage_p[2] = {0, 0};          // per direction: packets that arrive with wrong bits
        std::mt19937_64 *damage_rng = nullptr;
        std::vector<const Fault *> busy;      // networks on part of the band
        double junk_p[2] = {0, 0};            // per direction: noise decoded instead of the packet
        bool junk_crc[2] = {false, false};    // noise with a valid outer checksum
        bool pilot2 = false;
        double pilot2_db = 0;
    };

    double last_fault_end() const
    {
        double e = 0;
        for (const auto &f : faults_) e = std::max(e, f.at + f.len);
        return e;
    }

    FaultEffects apply_faults(double t, uint32_t interval, uint32_t ms_tx, uint32_t ms_rx, const EpStatus &ts, const EpStatus &rs)
    {
        FaultEffects fx;
        fx.damage_rng = &damage_rng_;
        for (auto &f : faults_) {
            const bool active = t >= f.at && t < f.at + f.len;
            if (active && !f.logged && (f.type == "loss" || f.type == "stall" || f.type == "junk" || f.type == "pilot2")) {
                f.logged = true;
                const std::string name = f.type == "stall" ? std::string(f.cpu ? "cpu-stall-" : "loop-stall-") + (f.end == 0 ? "tx" : "rx")
                                                           : f.type;
                events_.push_back({name, f.at, f.at + f.len});
            }
            auto dirs = [&](auto fn) { if (f.dir != 1) fn(0); if (f.dir != 0) fn(1); };
            if (f.type == "loss" && active) {
                dirs([&](int d) { if (f.p >= 1) fx.lost[d] = true; else fx.loss_p[d] = std::max(fx.loss_p[d], f.p); });
            } else if (f.type == "damage" && active) {
                // p counts all packets, damage_p those that are heard. Not an event, so a control gap stays unexplained.
                dirs([&](int d) { fx.loss_p[d] = std::max(fx.loss_p[d], f.lost); fx.damage_p[d] = f.p / (1 - std::min(f.lost, 0.99)); });
                fx.damage_rng = &f.rng;
            } else if (f.type == "busy" && active) {
                fx.busy.push_back(&f); // Not an event either
            } else if (f.type == "burst" && active) {
                // Gilbert-Elliott: good and bad periods with exponential lengths (means good/bad s).
                if (t >= f.next_toggle) {
                    if (f.next_toggle > 0) {
                        f.bad_state = !f.bad_state;
                        if (f.bad_state) f.bad_start = t;
                        else events_.push_back({"burst", f.bad_start, t});
                    }
                    std::exponential_distribution<double> e(1.0 / (f.bad_state ? f.bad : f.good));
                    f.next_toggle = (f.next_toggle > 0 ? f.next_toggle : t) + e(f.rng);
                }
                if (f.bad_state) dirs([&](int d) { fx.lost[d] = true; });
            } else if (f.type == "burst" && f.bad_state && !active) {
                f.bad_state = false; // window over: the link comes back
                events_.push_back({"burst", f.bad_start, t});
            } else if (f.type == "reboot") {
                // One reboot at `at`, or one every `every` seconds through the window (brownouts).
                while (!f.done && t >= f.next_fire) {
                    reboot(f.end == 0 ? 0 : 1, f.end == 0 ? ms_tx : ms_rx);
                    events_.push_back({f.end == 0 ? "reboot-tx" : "reboot-rx", t, t});
                    f.next_fire = f.every > 0 ? f.next_fire + f.every : 1e18;
                    if (f.next_fire >= f.at + std::max(f.len, 1e-9)) f.done = true;
                }
            } else if (f.type == "stall" && active) {
                (f.cpu ? fx.cpu_stall : fx.loop_stall)[f.end] = true;
            } else if (f.type == "rate") {
                if (!f.done && t >= f.at) { tx_.api->switch_rate(); f.done = true; events_.push_back({"rate", t, t}); }
                if (f.len > 0 && !f.done2 && t >= f.at + f.len) {
                    tx_.api->switch_rate();
                    f.done2 = true;
                    events_.push_back({"rate", t, t});
                }
            } else if (f.type == "tlm") {
                if (!f.done && t >= f.at) { tx_.api->set_tlm((uint8_t)f.value); f.done = true; events_.push_back({"tlm", t, t}); }
                if (f.len > 0 && !f.done2 && t >= f.at + f.len) {
                    tx_.api->set_tlm((uint8_t)o_.tlm);
                    f.done2 = true;
                    events_.push_back({"tlm", t, t});
                }
            } else if (f.type == "epoch") {
                // Fast-forward both ends' counters so the send epoch runs out about `value` epochs later.
                if (!f.done && t >= f.at && ts.session_ready && rs.session_ready) {
                    const uint32_t n = 0xFFFF00U - (uint32_t)f.value;
                    tx_.api->advance_epochs(n);
                    rx_.api->advance_epochs(n);
                    f.done = true;
                    events_.push_back({"epoch", t, t});
                    epoch_armed_ = true;
                }
            } else if (f.type == "junk" && active) {
                dirs([&](int d) { fx.junk_p[d] = f.p; fx.junk_crc[d] = f.crc; });
            } else if (f.type == "pilot2" && active) {
                fx.pilot2 = true;
                fx.pilot2_db = f.db;
            }
#ifdef SIM_PLUGIN
            else plugin_.fault(*this, f, t, active);
#endif
        }
        (void)interval;
        return fx;
    }

    const Endpoint &tx() const { return tx_; }
    const Endpoint &rx() const { return rx_; }
    const Endpoint &noise() const { return noise_; }
    std::mt19937_64 &rng() { return rng_; }

private:
    const Options &o_;
    const Preset &p_;
    const Setup &su_;
    bool murmur_;
    double mhz_b_;
    double branch[4] = {0, 0, 0, 0};
    int rx_ant_ = 0;
    std::mt19937_64 rng_, damage_rng_, fade_rng_; // fading has its own, so that every build flies through the same
    const SimRate *up_, *rx_rate_;
    Endpoint tx_, rx_;
    double tx_dbm_, rx_dbm_;
    EpConfig tx_cfg_ = {};
    std::vector<Fault> faults_;
    std::vector<Result::Event> events_;
    bool epoch_armed_ = false;
    double ppm_[2] = {0, 0};
    uint8_t alt_enum_ = 0xFF, alt_size_ = 0, last_rate_ = 0xFF;
    double rate_switch_s_ = -10;
    Endpoint noise_, pilot_;
    int noise_len_ = 0;
    uint32_t pilot_interval_ = 0;
    uint8_t junk_[16] = {}, damaged_[2][16] = {};
    uint32_t last_channels_[12] = {};
    bool by_damage_[12] = {}; // the channel has its value from a damaged packet
#ifdef SIM_PLUGIN
    Plugin plugin_;
#endif
};

std::string gap_list(const Result &r)
{
    std::string s;
    char buf[64];
    for (const auto &g : r.gaps) {
        snprintf(buf, sizeof(buf), "%s[%.3f,%.3f]", s.empty() ? "" : ",", g.first, g.second);
        s += buf;
    }
    return s;
}

std::string event_list(const Result &r)
{
    std::string s;
    char buf[96];
    for (const auto &e : r.events) {
        snprintf(buf, sizeof(buf), "%s[\"%s\",%.3f,%.3f]", s.empty() ? "" : ",", e.type.c_str(), e.start, e.end);
        s += buf;
    }
    return s;
}

void usage()
{
    puts("linksim [--preset NAME] [--scenario blackout|full-blackout|range|rxreboot|txreboot|downlink-loss]\n"
         "        [--firmware murmur|stock|both] [--start S] [--length S] [--duration S]\n"
         "        [--tlm N] [--max-km KM] [--env-loss DB] [--tx-dbm DBM] [--rx-dbm DBM]\n"
         "        [--dl-loss P] [--ul-loss P] [--seed N] [--csv FILE] [--json] [--list]\n"
         "        [--setup single|switch|true|gemini|xband] [--family F --rate RATE_...] [--lib-dir DIR]\n"
         "        [--tx-family F] [--rx-family F] [--channels N] [--tx-save-ms MS] [--rx-save-ms MS]\n"
         "        [--scenario faults] [--fault SPEC]... [--fault-seed N] [--alt-rate RATE_...] [--ppm-tx N] [--ppm-rx N] [--ms-offset MS]\n"
         "Fault SPEC is type,key=value,... with at=S len=S (seconds), e.g.\n"
         "  loss,dir=up|dn|both,p=P         random loss, p=1 is a blackout\n"
         "  burst,dir=..,good=S,bad=S       link flapping: lossless and dead periods with these mean lengths\n"
         "  reboot,end=tx|rx[,every=S]      one reboot at `at`, or one every S seconds for len (brownouts)\n"
         "  stall,end=tx|rx,kind=loop|cpu   main loop blocked, or CPU frozen (slot timer and radio too)\n"
         "  rate                            TX switches to --alt-rate at `at` (and back after len)\n"
         "  tlm,value=N                     TX telemetry ratio set to N (restored after len)\n"
         "  epoch,value=N                   counters fast-forwarded so they run out about N epochs later\n"
         "  damage,dir=..,p=P[,lost=L]      a share P of the packets arrives with wrong bits, L is not heard (edge of range)\n"
         "  busy,dir=..,p=P,value=N         Wi-Fi: a share P is lost on N hop channels, also where a receiver without\n"
         "                                  a link waits, unless sync=0\n"
         "  junk,dir=..,p=P[,crc=0|1]       noise decoded instead of the packet; crc=1: valid outer checksum\n"
         "  pilot2,db=D                     second pilot's link nearby, D dB stronger than ours at our radios");
}

} // namespace

int main(int argc, char **argv)
{
    Options o;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&]() -> const char * {
            if (i + 1 >= argc) { usage(); exit(2); }
            return argv[++i];
        };
        if (a == "--preset") o.preset = next();
        else if (a == "--scenario") o.scenario = next();
        else if (a == "--firmware") o.firmware = next();
        else if (a == "--start") o.start = atof(next());
        else if (a == "--length") o.length = atof(next());
        else if (a == "--duration") o.duration = atof(next());
        else if (a == "--tlm") o.tlm = atoi(next());
        else if (a == "--max-km") o.max_km = atof(next());
        else if (a == "--env-loss") o.env_loss = atof(next());
        else if (a == "--tx-dbm") o.tx_dbm = atof(next());
        else if (a == "--rx-dbm") o.rx_dbm = atof(next());
        else if (a == "--dl-loss") o.dl_loss = atof(next());
        else if (a == "--ul-loss") o.ul_loss = atof(next());
        else if (a == "--seed") o.seed = atoi(next());
        else if (a == "--csv") o.csv = next();
        else if (a == "--setup") o.setup = next();
        else if (a == "--family") o.family = next();
        else if (a == "--tx-family") o.tx_family = next();
        else if (a == "--rx-family") o.rx_family = next();
        else if (a == "--rate") o.rate = next();
        else if (a == "--channels") o.channels = atoi(next());
        else if (a == "--tx-save-ms") o.save_ms[0] = atoi(next());
        else if (a == "--rx-save-ms") o.save_ms[1] = atoi(next());
        else if (a == "--lib-dir") o.lib_dir = next();
        else if (a == "--json") o.json = true;
        else if (a == "--fault") o.faults.push_back(next());
        else if (a == "--alt-rate") o.alt_rate = next();
        else if (a == "--ppm-tx") o.ppm_tx = atof(next());
        else if (a == "--ppm-rx") o.ppm_rx = atof(next());
        else if (a == "--ms-offset") o.ms_offset = strtoull(next(), nullptr, 0);
        else if (a == "--fault-seed") o.fault_seed = atol(next());
        else if (a == "--list") {
            for (const auto &p : presets) printf("%-16s %s\n", p.name, p.description);
            for (const auto &su : setups) printf("setup %-10s %s\n", su.name, su.description);
            for (unsigned i = 0; i < sim_rate_count; ++i) printf("rate  %-7s %s\n", sim_rates[i].family, sim_rates[i].rate);
            return 0;
        } else { usage(); return 2; }
    }
    const char *const scenarios[] = {"blackout", "full-blackout", "range", "rxreboot", "txreboot", "downlink-loss", "faults"};
    if (std::none_of(std::begin(scenarios), std::end(scenarios), [&](const char *s) { return o.scenario == s; })) {
        fprintf(stderr, "unknown scenario %s\n", o.scenario.c_str());
        return 2;
    }
    if (o.firmware != "stock" && o.firmware != "murmur" && o.firmware != "both") {
        fprintf(stderr, "unknown firmware %s\n", o.firmware.c_str());
        return 2;
    }
    if (o.channels && (o.channels < 3 || o.channels > 80)) { fprintf(stderr, "--channels must be 3 to 80\n"); return 2; }
    const Preset *preset = nullptr;
    Preset custom;
    std::string custom_desc;
    if (!o.rate.empty()) {
        // Same chip family at both ends unless --tx-family/--rx-family; 1 W TX, 100 mW telemetry.
        if (o.family.empty()) o.family = "LR1121";
        if (o.tx_family.empty()) o.tx_family = o.family;
        if (o.rx_family.empty()) o.rx_family = o.family;
        const SimRate *r = find_rate(o.tx_family.c_str(), o.rate.c_str());
        find_rate(o.rx_family.c_str(), o.rate.c_str()); // both ends must support the rate
        const bool g24 = r->band == 2;
        custom_desc = o.tx_family == o.rx_family ? o.tx_family + " " + o.rate
                                                 : o.tx_family + " to " + o.rx_family + " " + o.rate;
        custom = {"custom", custom_desc.c_str(), o.tx_family.c_str(), o.rx_family.c_str(), o.rate.c_str(),
                  g24 ? 2440.0 : 915.0, g24 ? 80 : 40, 30, 20, r->packet_size == 13 ? 2 : 0};
        preset = &custom;
    } else {
        for (const auto &p : presets)
            if (o.preset == p.name) preset = &p;
    }
    if (!preset) { fprintf(stderr, "unknown preset %s (try --list)\n", o.preset.c_str()); return 2; }
    const Setup *setup = nullptr;
    for (const auto &su : setups)
        if (o.setup == su.name) setup = &su;
    if (!setup) { fprintf(stderr, "unknown setup %s (try --list)\n", o.setup.c_str()); return 2; }
    if ((find_rate(preset->tx_family, preset->rate)->band == 3) != (setup->gemini == 2)) {
        fprintf(stderr, "Xband rates need --setup xband, and xband needs an Xband rate\n");
        return 2;
    }

    FILE *csv = nullptr;
    if (!o.csv.empty()) {
        csv = fopen(o.csv.c_str(), "w");
        if (!csv) { perror(o.csv.c_str()); return 2; }
        fprintf(csv, "firmware,t_s,km,up_margin_db,down_margin_db,rx_state,tx_session,rx_session,rc_age_ms,tx_denom,rx_denom\n");
    }
    std::vector<bool> runs;
    if (o.firmware == "stock" || o.firmware == "both") runs.push_back(false);
    if (o.firmware == "murmur" || o.firmware == "both") runs.push_back(true);
    for (bool murmur : runs) {
        Sim sim(o, *preset, *setup, murmur);
        Result r = sim.run(csv);
        if (o.json) {
            printf("{\"preset\":\"%s\",\"tx_family\":\"%s\",\"rx_family\":\"%s\",\"setup\":\"%s\",\"scenario\":\"%s\",\"firmware\":\"%s\",\"tlm\":%d,\"seed\":%u,"
                   "\"rc_frames\":%u,\"expected_uplink\":%u,\"longest_gap_ms\":%.0f,\"gaps_over_500ms\":%u,"
                   "\"no_control_s\":%.2f,\"rx_failsafes\":%u,\"tx_key_drops\":%u,\"sessions\":%u,"
                   "\"recovery_s\":%.2f,\"loss_km\":%.2f,\"first_rc_s\":%.2f,\"uplink_ok_pct\":%.1f,"
                   "\"downlink_ok_pct\":%.1f,\"tlm_accepted_pct\":%.1f,\"channel_errors\":%u,\"junk_channel_errors\":%u,\"damaged\":%u,\"damaged_accepted\":%u,"
                   "\"uplink_limit_km\":%.2f,\"downlink_limit_km\":%.2f,\"end_connected\":%s,\"gaps\":[%s],\"events\":[%s]}\n",
                   preset->name, preset->tx_family, preset->rx_family, setup->name, o.scenario.c_str(), r.firmware.c_str(), o.tlm, o.seed, r.rc_frames, r.expected,
                   r.longest_gap_ms, r.gaps_over_500, r.no_control_s, r.failsafes, r.key_drops, r.sessions,
                   r.recovery_s, r.loss_km, r.first_rc_s, r.up_ok, r.down_ok, r.tlm_accepted, r.channel_errors, r.junk_channel_errors, r.damaged, r.damaged_accepted,
                   sim.uplink_limit_km(), sim.downlink_limit_km(), r.end_connected ? "true" : "false", gap_list(r).c_str(), event_list(r).c_str());
        } else {
            printf("%s | %s | %s | %s\n", preset->description, setup->description, o.scenario.c_str(),
                   r.firmware.c_str());
            printf("  RC frames delivered   %u (first at %.2f s)\n", r.rc_frames, r.first_rc_s);
            printf("  longest control gap   %.0f ms, gaps over 500 ms: %u, time without control %.2f s\n",
                   r.longest_gap_ms, r.gaps_over_500, r.no_control_s);
            printf("  receiver failsafes    %u, TX key drops %u, sessions %u\n", r.failsafes, r.key_drops, r.sessions);
            printf("  packets received      uplink %.1f%%, downlink %.1f%%, channel errors %u\n",
                   r.up_ok, r.down_ok, r.channel_errors);
            printf("  telemetry accepted    %.1f%% of received downlink slots\n", r.tlm_accepted);
            if (r.recovery_s >= 0) printf("  recovery              %.2f s\n", r.recovery_s);
            if (!o.faults.empty() || !r.end_connected) {
                printf("  connected at the end  %s\n", r.end_connected ? "yes" : "NO");
                if (!r.gaps.empty()) printf("  gaps over 500 ms      %s (s, -1 = never ended)\n", gap_list(r).c_str());
            }
            if (o.scenario == "range")
                printf("  control lost at       %.2f km (uplink limit %.2f km, downlink limit %.2f km)\n",
                       r.loss_km, sim.uplink_limit_km(), sim.downlink_limit_km());
        }
    }
    if (csv && fclose(csv) != 0) { perror(o.csv.c_str()); return 2; }
    return 0;
}
