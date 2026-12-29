// Reconnect test for the session handshake. Random loss, restarts and noise hit a
// transmitter and a receiver MurmurLink (the real src/lib/MurmurLink and MurmurSession
// code) on a simulated slot loop. Then the radio is clean, and control must come back by
// itself within --limit seconds. It also checks that neither side installs a key
// for its own packets twice.
//
//   reconnect FIRST COUNT [--profile natural|noise] [--limit S] [--each] [--trace]
//
// Runs seeds FIRST .. FIRST+COUNT-1. --each prints "S seed seconds" for every run (-1:
// never reconnected), so two builds can be compared seed by seed (see reconnect.py).
// --trace follows one run.
#include "MurmurLink.h"
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <random>
#include <set>
#include <string>
#include <vector>

typedef std::array<uint8_t, 6> Frame;
typedef std::array<uint8_t, 16> Key;
static const uint8_t master[16] = {9, 8, 7, 6, 5, 4, 3, 2, 1};

// What each side's OTA layer would hold: the installed traffic keys.
struct Side {
    bool keyed = false, dup = false;
    Key up{}, down{};
    unsigned acquire = 0; // authenticated data frames in a row, as the counter acquisition needs
    std::set<Key> seen;
};
static Side S[2]; // 0: TX, 1: RX
static bool trace_;
static double now_s;

template <int W> static void install(const uint8_t *u, const uint8_t *d, uint32_t)
{
    Side &s = S[W];
    // Each end must send with a fresh key, including across reboots. The RX can get the TX's key again.
    if (u) {
        memcpy(s.up.data(), u, 16);
        if (!W && !s.seen.insert(s.up).second) s.dup = true;
    }
    if (d) {
        memcpy(s.down.data(), d, 16);
        if (!s.seen.insert(s.down).second) s.dup = true;
    }
    s.keyed = true;
    if (W ? !!u : !!d) s.acquire = 0;
    if (trace_) printf("%9.3f %s installs%s%s\n", now_s, W ? "RX" : "TX", u ? " up" : "", d ? " down" : "");
}

template <int W> static void invalidate()
{
    if (trace_ && S[W].keyed) printf("%9.3f %s drops its keys\n", now_s, W ? "RX" : "TX");
    S[W].keyed = false;
}

// The receiver's ID
static const uint16_t rxId = 0x1234;

struct Entropy { uint64_t n; };
static bool randomBytes(void *c, uint8_t out[16])
{
    uint64_t &n = static_cast<Entropy *>(c)->n;
    for (int k = 0; k < 2; ++k) { // splitmix64
        uint64_t z = (n += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        z ^= z >> 31;
        memcpy(out + 8 * k, &z, 8);
    }
    return true;
}

// Trees whose handshake does slow key computations spread them over the loop; model a
// slow and a fast chip there. Other trees have no setWorkPerPoll().
template <class L> static auto setWork(L &l, int work, int) -> decltype(l.setWorkPerPoll(work), void()) { l.setWorkPerPoll(work); }
template <class L> static void setWork(L &, int, long) {}

// The baseline can be a tree with separate keys for each receiver: no receiver ID, no free telemetry slots, always
// both keys at once.
template <int W> static void installBoth(const uint8_t *u, const uint8_t *d) { install<W>(u, d, 0); }
template <class L> static auto newLink(int w, void *c, int)
    -> decltype(new L(false, master, randomBytes, c, install<1>, invalidate<1>, rxId))
{
    return w ? new L(false, master, randomBytes, c, install<1>, invalidate<1>, rxId)
             : new L(true, master, randomBytes, c, install<0>, invalidate<0>);
}
template <class L> static L *newLink(int w, void *c, long)
{
    return w ? new L(false, master, randomBytes, c, installBoth<1>, invalidate<1>)
             : new L(true, master, randomBytes, c, installBoth<0>, invalidate<0>);
}
template <class L> static auto usesSlot(L &l, uint8_t slot, bool many, int) -> decltype(l.useSlot(slot, many)) { return l.useSlot(slot, many); }
template <class L> static bool usesSlot(L &, uint8_t, bool, long) { return true; }
template <class L> static auto busy(const L &l, int) -> decltype(l.busy()) { return l.busy(); }
template <class L> static bool busy(const L &l, long) { return !l.ready(); }
template <class L> static auto sendsData(const L &l, bool, int) -> decltype(l.sendsData()) { return l.sendsData(); }
template <class L> static bool sendsData(const L &, bool keyed, long) { return keyed; }
template <class L> static auto idleFrame(const L &l, uint8_t *f, int) -> decltype(l.idleFrame(f)) { l.idleFrame(f); }
template <class L> static void idleFrame(const L &, uint8_t *f, long) { f[0] = 15; }

enum { LossUp, LossDn, RebootRx, RebootTx, Junk };
static const char *names[] = {"loss up", "loss down", "reboot rx", "reboot tx", "noise"};

struct Event {
    int kind;
    double at, len, p; // start (s), length (s), probability per frame
    int trig;          // 1..4: wait up to 4 s until a message of this type is on the air
    bool started = false, over = false;
};

struct Result { double recovery; bool dup; uint32_t faults; }; // faults: when each fault started

static Result run(uint64_t seed, double limit, bool noise)
{
    std::mt19937_64 g(seed * 1000003 + 17);
    auto uni = [&](double a, double b) { return a + (b - a) * (g() >> 11) * 0x1.0p-53; };
    auto pick = [&](int n) { return (int)(g() % n); };
    S[0] = Side();
    S[1] = Side();
    Entropy ent[2] = {{g()}, {g()}};
    std::unique_ptr<MurmurLink> link[2];
    // Packet interval (200, 333, 50 and 25 Hz) and telemetry ratio.
    const double slotMs[] = {5, 3, 20, 40};
    const int tlms[] = {2, 8, 16, 64};
    const double slot = slotMs[pick(4)];
    const int tlm = tlms[pick(slot > 10 ? 2 : 4)];
    const int works[] = {35, 300, 0xFFFF};
    const int work[2] = {works[pick(3)], works[pick(3)]};
    auto boot = [&](int w) {
        S[w].keyed = false;
        S[w].acquire = 0;
        link[w].reset(newLink<MurmurLink>(w, &ent[w], 0));
        setWork(*link[w], work[w], 0);
    };
    boot(0);
    boot(1);
    // millis() offset; now and then the run crosses the 32-bit wrap.
    const uint32_t ms0 = pick(4) ? (uint32_t)(g() % 1000000) : UINT32_MAX - (uint32_t)(g() % 40000);

    // 2 to 10 faults from 3 to 9 s on, some of them overlapping.
    std::vector<Event> ev;
    const int n = 2 + pick(9);
    const double t0 = uni(3, 9);
    const double lens[] = {0.03, 0.1, 0.3, 0.6, 1.1, 1.6, 3, 6, 11, 14};
    double at = t0;
    for (int i = 0; i < n; ++i) {
        Event e;
        const int k = pick(7); // one fault in seven is noise in the noise profile
        e.kind = k == 6 && noise ? Junk : k < 4 ? k : pick(4);
        at += pick(3) ? uni(0, 0.8) : uni(0, 6);
        e.at = at;
        e.len = lens[pick(10)] * uni(0.8, 1.2);
        e.p = pick(2) ? 1.0 : uni(0.1, 0.95);
        e.trig = pick(2) ? 1 + pick(4) : 0;
        if (e.kind == RebootRx || e.kind == RebootTx) e.len = 0;
        ev.push_back(e);
        at += pick(2) ? 0 : e.len;
    }
    if (trace_) printf("seed %llu: %.0f ms slots, telemetry 1:%d\n", (unsigned long long)seed, slot, tlm);

    int lastType[2] = {0, 0}, lastId[2] = {-1, -1}, seenType = 0;
    long slotNo = 0;
    double clean = -1;
    unsigned okRun = 0;
    uint8_t stateKey[2] = {255, 255};
    // Loss and noise of a slot depend only on the seed and the slot, so two builds meet the
    // same radio even after their handshakes went different ways.
    auto bits = [&](uint32_t what) {
        uint64_t z = (seed * 0x9E3779B97F4A7C15ULL) ^ ((uint64_t)slotNo * 4 + what) * 0xD1B54A32D192ED03ULL;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    };
    auto chance = [&](uint32_t what) { return (bits(what) >> 11) * 0x1.0p-53; };
    uint32_t faults = 2166136261u; // FNV-1a over (fault, slot) at each start
    const double hard = 200;
    for (now_s = 0; now_s < hard; ++slotNo, now_s += slot / 1000) {
        for (int i = 0; i < (int)slot; ++i) {
            const uint32_t ms = ms0 + (uint32_t)(now_s * 1000) + i;
            link[0]->poll(ms);
            link[1]->poll(ms);
        }
        // Faults active in this slot
        double loss[2] = {0, 0}, junk = 0;
        bool pending = false;
        for (size_t i = 0; i < ev.size(); ++i) {
            Event &e = ev[i];
            if (e.over) continue;
            pending = true;
            if (!e.started) {
                if (now_s < e.at) continue;
                if (i && !ev[i - 1].started && ev[i - 1].trig && ev[i - 1].at <= e.at) continue; // keep the order
                if (e.trig && seenType != e.trig && now_s < e.at + 4) continue;
                e.started = true;
                e.at = now_s;
                for (const uint32_t x : {(uint32_t)i, (uint32_t)slotNo}) faults = (faults ^ x) * 16777619u;
                if (trace_) printf("%9.3f FAULT %s p=%.2f len=%.2f\n", now_s, names[e.kind], e.p, e.len);
                if (e.kind == RebootRx) boot(1);
                if (e.kind == RebootTx) boot(0);
            }
            if (now_s >= e.at + e.len) e.over = true;
            else if (e.kind == LossUp || e.kind == LossDn) loss[e.kind == LossDn] = std::max(loss[e.kind == LossDn], e.p);
            else if (e.kind == Junk) junk = std::max(junk, e.p * 0.3);
        }
        if (!pending && clean < 0) {
            clean = now_s;
            okRun = 0;
            if (trace_) printf("%9.3f clean radio from here\n", now_s);
        }
        seenType = 0;
        // One transmission per slot: the TX, or the RX in its telemetry slot.
        const int period = busy(*link[0], 0) ? 2 : tlm;
        const int w = slotNo % period == period - 1; // 0: uplink
        Frame f;
        f.fill(0);
        if (w) {
            usesSlot(*link[0], slotNo / period, period == 2, 0);
            if (!usesSlot(*link[1], slotNo / period, period == 2, 0)) continue;
        }
        const bool session = link[w]->takeFrame(f.data());
        const bool data = !session && sendsData(*link[w], S[w].keyed, 0);
        if (!session && !data) idleFrame(*link[w], f.data(), 0);
        if (session) {
            if ((f[0] & 15) == 0) { lastType[w] = f[2]; lastId[w] = f[0] >> 4; }
            if (lastId[w] == (f[0] >> 4)) seenType = lastType[w];
        }
        const bool delivered = !(loss[w] > 0 && chance(w) < loss[w]);
        Side &peer = S[!w];
        if (delivered) {
            if (data) {
                const bool match = peer.keyed && (w ? peer.down == S[1].down : peer.up == S[0].up);
                if (match) {
                    if (peer.acquire < 3) ++peer.acquire;
                    if (peer.acquire >= 3) {
                        link[!w]->authenticated();
                        if (!w) ++okRun;
                    }
                } else if (!w) okRun = 0;
            } else {
                link[!w]->receive(f.data());
                if (!w && (f[0] & 15) != 15) okRun = 0; // a single envelope takes no control away
            }
        } else if (!w) okRun = 0;
        // Noise that passes the packet check; half of it carries the message ID on the air.
        if (junk > 0 && chance(2) < junk) {
            const uint64_t r = bits(3);
            Frame x;
            for (size_t i = 0; i < x.size(); ++i) x[i] = r >> (8 * i);
            if (r >> 48 & 1) x[0] = (f[0] & 0xF0) | (x[0] & 15);
            link[r >> 49 & 1]->receive(x.data());
        }
        if (trace_) {
            for (int k = 0; k < 2; ++k) {
                const uint8_t s = (link[k]->ready() ? 1 : 0) | (S[k].keyed ? 2 : 0) | (lastType[k] << 2);
                if (s != stateKey[k]) {
                    stateKey[k] = s;
                    printf("%9.3f %s ready=%d keyed=%d last message type=%d\n", now_s, k ? "RX" : "TX", link[k]->ready(), S[k].keyed, lastType[k]);
                }
            }
        }
        // Control is back after 20 authenticated uplink frames in a row on matching keys.
        if (clean >= 0) {
            if (okRun >= 20 && link[0]->ready() && S[0].up == S[1].up) return {now_s - clean, S[0].dup || S[1].dup, faults};
            if (now_s - clean > limit) return {-1, S[0].dup || S[1].dup, faults};
        }
    }
    return {-2, S[0].dup || S[1].dup, faults};
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s FIRST COUNT [--profile natural|noise] [--limit S] [--each] [--trace]\n", argv[0]);
        return 2;
    }
    const uint64_t first = strtoull(argv[1], 0, 10), count = strtoull(argv[2], 0, 10);
    double limit = 60;
    bool each = false, noise = false;
    for (int i = 3; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--trace") trace_ = true;
        else if (a == "--each") each = true;
        else if (a == "--limit" && i + 1 < argc) limit = atof(argv[++i]);
        else if (a == "--profile" && i + 1 < argc) {
            const std::string p = argv[++i];
            if (p != "natural" && p != "noise") { fprintf(stderr, "unknown profile %s\n", p.c_str()); return 2; }
            noise = p == "noise";
        } else { fprintf(stderr, "unknown option %s\n", a.c_str()); return 2; }
    }
    unsigned never = 0, dups = 0, unfinished = 0;
    std::vector<std::pair<double, uint64_t>> v;
    for (uint64_t s = first; s < first + count; ++s) {
        const Result r = run(s, limit, noise);
        if (each) printf("S %llu %.3f %08x\n", (unsigned long long)s, r.recovery < 0 ? -1.0 : r.recovery, r.faults);
        if (r.dup) { ++dups; printf("DUPLICATE KEY seed %llu\n", (unsigned long long)s); }
        if (r.recovery == -1) { ++never; if (never <= 40) printf("NEVER seed %llu\n", (unsigned long long)s); }
        else if (r.recovery < 0) ++unfinished;
        else v.push_back({r.recovery, s});
    }
    std::sort(v.begin(), v.end());
    if (!v.empty())
        printf("runs %zu never %u dup %u unfinished %u | median %.2f p99 %.2f p99.9 %.2f max %.2f (seed %llu)\n", v.size() + never + unfinished, never, dups, unfinished,
               v[v.size() / 2].first, v[v.size() * 99 / 100].first, v[v.size() * 999 / 1000].first, v.back().first, (unsigned long long)v.back().second);
    else
        printf("runs %u never %u dup %u unfinished %u\n", never + unfinished, never, dups, unfinished);
    return 0;
}
