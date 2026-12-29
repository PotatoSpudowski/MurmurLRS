#!/usr/bin/env python3
"""Stress tests for the link simulator, written to results/stress.md.

Each test schedules faults that could cause a long loss of control, a failsafe or a
link that never comes back, and runs stock ExpressLRS and each MurmurLRS build under
the same schedule. For every fault the runner measures the reconnect time: from the
end of the fault to the first RC frame after it (0 when control was never lost). A
link still without control at the end counts as "never reconnected". The default
observation window is 20 s after the last fault.

Families (--families, default all):
  flap        link flapping at the range edge: dead and clean periods of 0.25-3 s
  reboots     a second reboot at every step of the key handshake, and brownout loops
  stalls      main loop blocked 50 ms-1 s, CPU frozen 5-100 ms, steady and mid-handshake
  rates       air rate and telemetry ratio changes, steady, mid-handshake and on a lossy link
  clock       crystal error, millis() wrap mid-flight, blackout and handshake, counter exhaustion
  noise       frames with a valid outer checksum, a second pilot's link nearby
  damage      hours at the edge of range, where packets arrive with wrong bits, and reboots there
  busy        flying, reboots and a signal loss next to Wi-Fi, which covers a quarter of the channels
  hours       an hour (--hours) at every packet rate at the edge of range
  soak        random mixes of all the above with pass/fail rules

  python3 -I stress.py                                   # all families, build/ vs stock
  python3 -I stress.py --builds tree=build,master=build/baseline --baseline master

Exit status 1 when a build other than the baseline ends without control more often than the
baseline (default: stock), has more control gaps in the long flights (damage, busy, hours), or
fails a soak rule in an episode where the baseline passes.
"""
import argparse
import json
import math
import random
import statistics
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
SIM = HERE / "build" / "linksim"
OUT = HERE / "results"
PRESETS = {"900": "v12-xr4-900", "2g4": "v12-xr4-2g4"}
NAMES = {"v12-xr4-900": "900 MHz 200Hz Full", "v12-xr4-2g4": "2.4 GHz 333Hz Full",
         "v12-whoop-2g4": "2.4 GHz 333Hz Full to SX128x"}
ALT_RATES = {"v12-xr4-900": ["RATE_LORA_900_250HZ", "RATE_LORA_900_100HZ_8CH"],
             "v12-xr4-2g4": ["RATE_LORA_2G4_500HZ", "RATE_LORA_2G4_250HZ"],
             "v12-whoop-2g4": ["RATE_LORA_2G4_500HZ", "RATE_LORA_2G4_250HZ"]}
WRAP = 1 << 32
TAIL = 20.0   # fault-free seconds at the end of every run
SLOW = 3.0    # soak: a reconnect this much slower than stock fails (median of the link seeds)
LINK_SEEDS = 3  # soak: radio randomness seeds per episode, same faults
# Shares that ELRS measured in five hours at -108 dBm, 2.4 GHz 500Hz: 77% of the packets good, 5.5% with
# wrong bits, the others not heard. https://www.expresslrs.org/software/testing/crc-testing/
EDGE = "damage,dir=both,p=0.055,lost=0.175"


def linksim(args):
    out = subprocess.run([str(SIM), "--json", *map(str, args)], check=True, capture_output=True, text=True).stdout
    return json.loads(out.splitlines()[-1])


def case(family, group, preset, faults, *extra, events=None, last=False, seed=1, setup="single"):
    """One fault schedule. events: fault types whose reconnect time is measured (default all);
    last: only the last fault of those types (e.g. the end of a brownout loop)."""
    args = ["--scenario", "faults", "--preset", preset, "--setup", setup, "--seed", seed, *extra]
    for f in faults:
        args += ["--fault", f]
    return {"family": family, "group": group, "preset": preset, "args": [str(a) for a in args], "events": events,
            "last": last}


def command(c, build):
    """Reproduce command, run from sim/."""
    if build is not None:
        try:
            build = str(Path(build).relative_to(HERE))
        except ValueError:
            pass
    fw = ["--firmware", "stock"] if build is None else ["--firmware", "murmur", "--lib-dir", build]
    return "build/linksim " + " ".join(c["args"] + fw)


# ------------------------------------------------------------------ analysis
def reconnect_list(run):
    """(type, start, reconnect) for each finished fault in order. Reconnect is math.inf when control
    never came back, None when a later fault that ends inside the same gap explains the rest of it."""
    gaps = run["gaps"]
    evs = run["events"]
    out = []
    for typ, start, end in (e for e in evs if e[2] >= 0):
        g = next((g for g in gaps if g[0] <= end + 0.5 and (g[1] < 0 or g[1] > end)), None)
        if g is None:
            out.append((typ, start, 0.0))
        elif any(e[2] > end and (g[1] < 0 or e[2] <= g[1]) for e in evs if e[2] >= 0):
            out.append((typ, start, None))
        else:
            out.append((typ, start, math.inf if g[1] < 0 else round(g[1] - end, 3)))
    return out


def reconnects(run, types, last=False):
    """Reconnect time after each fault of these types; math.inf when control never came back."""
    chosen = [e for e in reconnect_list(run) if not types or e[0] in types]
    if last:
        chosen = chosen[-1:]
    return [v for _, _, v in chosen if v is not None]


def unexplained(run):
    """Control gaps that no fault explains: they start more than 0.5 s after every fault ended."""
    n = 0
    for g in run["gaps"]:
        if not any(e[1] - 0.5 <= g[0] and (e[2] < 0 or g[0] <= e[2] + 0.5) for e in run["events"]):
            n += 1
    return n


def pct(values, q):
    if not values:
        return None
    v = sorted(values)
    return v[min(len(v) - 1, int(math.ceil(q * len(v))) - 1)]


def fmt(x):
    if x is None:
        return "-"
    if x == math.inf:
        return "never"
    return f"{x:.2f}"


# ------------------------------------------------------------------ families
def flap():
    out = []
    for key, preset in PRESETS.items():
        for d in ("both", "dn", "up"):
            for good, bad in ((0.5, 0.25), (1, 0.5), (2, 1), (1, 1.5), (3, 3)):
                for seed in range(1, 5):
                    out.append(case("flap", f"{NAMES[preset]}, {d}, clean {good} s / dead {bad} s", preset,
                                    [f"burst,dir={d},at=10,len=60,good={good},bad={bad}"], seed=seed))
    return out


def reboots():
    out = []
    for preset in PRESETS.values():
        for first in ("rx", "tx"):
            for second in ("rx", "tx"):
                for i in range(40):
                    d = 0.05 + i * 0.1
                    out.append(case("reboots", f"{NAMES[preset]}, {first.upper()} reboot, then {second.upper()} "
                                    "reboot 0.05-4 s later", preset,
                                    [f"reboot,end={first},at=10", f"reboot,end={second},at={10 + d:.2f}"],
                                    events=[f"reboot-{second}"], last=True))
        for end in ("rx", "tx"):
            for every in (0.3, 0.5, 0.8, 1.2, 2.0):
                for seed in range(1, 4):
                    out.append(case("reboots", f"{NAMES[preset]}, {end.upper()} brownout loop, a reboot every "
                                    f"{every} s for 6 s", preset,
                                    [f"reboot,end={end},at={10 + 0.37 * seed:.2f},len=6,every={every}"], seed=seed,
                                    events=[f"reboot-{end}"], last=True))
    return out


def stalls():
    out = []
    for preset in PRESETS.values():
        for kind, lens in (("loop", (0.05, 0.1, 0.2, 0.5, 1.0)), ("cpu", (0.005, 0.02, 0.05, 0.1))):
            for end in ("tx", "rx"):
                for ln in lens:
                    ev = [f"{kind}-stall-{end}"]
                    out.append(case("stalls", f"{NAMES[preset]}, {end.upper()} {kind} stall {ln * 1000:.0f} ms, steady",
                                    preset, [f"stall,end={end},kind={kind},at=15,len={ln}"], events=ev))
                    for off in (0.5, 1.0, 1.5, 2.0):
                        out.append(case("stalls", f"{NAMES[preset]}, {end.upper()} {kind} stall {ln * 1000:.0f} ms, "
                                        "during the handshake after an RX reboot", preset,
                                        ["reboot,end=rx,at=10", f"stall,end={end},kind={kind},at={10 + off},len={ln}"],
                                        events=ev))
    return out


def rates():
    out = []
    for preset in PRESETS.values():
        for alt in ALT_RATES[preset]:
            a = ["--alt-rate", alt]
            name = alt.replace("RATE_LORA_", "").replace("_8CH", " Full")
            out.append(case("rates", f"{NAMES[preset]}, switch to {name} and back, steady", preset,
                            ["rate,at=10,len=10"], *a, events=["rate"]))
            for off in (0.3, 0.8, 1.5, 2.5):
                out.append(case("rates", f"{NAMES[preset]}, switch to {name} during the handshake after an RX reboot",
                                preset, ["reboot,end=rx,at=10", f"rate,at={10 + off}"], *a, events=["rate"]))
            for seed in range(1, 4):
                out.append(case("rates", f"{NAMES[preset]}, switch to {name} and back with 30% loss", preset,
                                ["loss,dir=both,at=8,len=16,p=0.3", "rate,at=10,len=10"], *a, seed=seed,
                                events=["rate"]))
                # The receiver restarts on the rate it saved last, so that has to be the right one.
                out.append(case("rates", f"{NAMES[preset]}, switch to {name} undone after 1 s with 50% loss, then an RX "
                                "reboot", preset, ["loss,dir=both,at=10,len=10,p=0.5", "rate,at=10,len=1",
                                "reboot,end=rx,at=40"], *a, seed=seed, events=["reboot-rx"]))
            for length, dark, when in ((0.4, 10.03, "during"), (0.05, 10.08, "just before")):
                out.append(case("rates", f"{NAMES[preset]}, switch to {name} undone {when} a 50 s blackout, with an RX "
                                "reboot at its end", preset, [f"rate,at=10,len={length}",
                                f"loss,dir=both,at={dark},len=50", "reboot,end=rx,at=60"], *a, events=["loss"]))
            for off in (0.1, 0.3, 1, 2, 10):
                out.append(case("rates", f"{NAMES[preset]}, switch to {name}, then an RX reboot 0.1 to 10 s later",
                                preset, ["rate,at=10", f"reboot,end=rx,at={10 + off}"], *a, events=["reboot-rx"]))
        for value, name in ((1, "off"), (2, "1:128"), (5, "1:16"), (8, "1:2")):
            out.append(case("rates", f"{NAMES[preset]}, telemetry ratio to {name} and back, steady", preset,
                            [f"tlm,at=10,len=10,value={value}"], events=["tlm"]))
            for off in (0.3, 1.0, 2.0):
                out.append(case("rates", f"{NAMES[preset]}, telemetry ratio to {name} during the handshake", preset,
                                ["reboot,end=rx,at=10", f"tlm,at={10 + off},value={value}"], events=["tlm"]))
    # Reduced soak episode 181. The TX returns to 200 Hz after both ends
    # restart. Allow a long observation window to distinguish slow recovery
    # from a receiver that stays on 100 Hz.
    for seed in (182, 1182, 2182):
        out.append(case("rates", "900 MHz 200 Hz to 100 Hz and back across RX and TX restarts (120 s run)",
                        PRESETS["900"], ["rate,at=18.71,len=7.9", "reboot,end=rx,at=20.47",
                                         "reboot,end=tx,at=21.51,len=2.1,every=1.27"],
                        "--alt-rate", "RATE_LORA_900_100HZ_8CH", "--fault-seed", 182,
                        "--duration", 120, events=["rate"], last=True, seed=seed))
    # Few hop channels and a big step in rate: the receiver has the least time to find the TX again.
    for region, channels in (("EU868", 13), ("AU915", 20), ("FCC915", 40)):
        for old, new in (("LORA_900_25HZ", "FSK_900_1000HZ_8CH"), ("LORA_900_25HZ", "LORA_900_200HZ_8CH")):
            name = " to ".join(r.split("_900_")[1].replace("HZ", "Hz").replace("_8CH", " Full") for r in (old, new))
            a = ["--rate", f"RATE_{old}", "--alt-rate", f"RATE_{new}", "--channels", channels]
            out.append(case("rates", f"{region} ({channels} channels), {name} and back, steady", PRESETS["900"],
                            ["rate,at=10,len=10"], *a, events=["rate"]))
            for seed in range(1, 4):
                out.append(case("rates", f"{region} ({channels} channels), {name} and back with 30% loss",
                                PRESETS["900"], ["loss,dir=both,at=8,len=16,p=0.3", "rate,at=10,len=10"], *a,
                                seed=seed, events=["rate"]))
    return out


def clock():
    out = []
    for preset in PRESETS.values():
        for ppm in ((50, -50), (-50, 50), (200, -200), (500, -500)):
            c = ["--ppm-tx", ppm[0], "--ppm-rx", ppm[1]]
            out.append(case("clock", f"{NAMES[preset]}, crystal error {ppm[0]:+d}/{ppm[1]:+d} ppm, RX reboot and "
                            "2 s blackout", preset, ["reboot,end=rx,at=10", "loss,dir=both,at=20,len=2"], *c))
        # millis() wraps at t=20 s: steady, inside a blackout, and inside a handshake
        w = ["--ms-offset", WRAP - 20000]
        out.append(case("clock", f"{NAMES[preset]}, millis() wraps mid-flight", preset,
                        ["loss,dir=dn,at=19.9,len=0.2,p=0"], *w))
        for at, ln in ((18, 4), (19.5, 1), (19.99, 0.5)):
            out.append(case("clock", f"{NAMES[preset]}, millis() wraps inside a full blackout", preset,
                            [f"loss,dir=both,at={at},len={ln}"], *w))
        for off in (0.2, 1.0, 1.8):
            out.append(case("clock", f"{NAMES[preset]}, millis() wraps during the handshake after an RX reboot",
                            preset, [f"reboot,end=rx,at={20 - off}"], *w))
            out.append(case("clock", f"{NAMES[preset]}, millis() wraps during the handshake after a TX reboot",
                            preset, [f"reboot,end=tx,at={20 - off}"], *w))
        # Counters fast-forwarded to run out about 12 epochs later (about 15 s at 200Hz, 4 s at 333Hz... per slot rate)
        # Counters fast-forwarded to run out about 12 epochs (3072 slots) later; the rekey is measured.
        out.append(case("clock", f"{NAMES[preset]}, encryption counters run out (planned rekey)", preset,
                        ["epoch,at=8,value=12"], "--duration", 60, events=["epoch-rekey"]))
        for seed in range(1, 4):
            out.append(case("clock", f"{NAMES[preset]}, encryption counters run out with 50% telemetry loss",
                            preset, ["epoch,at=8,value=12", "loss,dir=dn,at=8,len=40,p=0.5"], "--duration", 60,
                            seed=seed, events=["epoch-rekey"]))
    return out


def noise():
    out = []
    for preset in PRESETS.values():
        for p in (0.05, 0.2, 0.5):
            for d in ("up", "dn", "both"):
                out.append(case("noise", f"{NAMES[preset]}, noise with a valid checksum in {int(p * 100)}% of "
                                f"{d} slots, 60 s", preset, [f"junk,dir={d},at=10,len=60,p={p},crc=1"]))
        for off in (0.0, 0.5, 1.5):
            out.append(case("noise", f"{NAMES[preset]}, RX reboot while noise hits 30% of slots", preset,
                            ["junk,dir=both,at=8,len=20,p=0.3,crc=1", f"reboot,end=rx,at={10 + off}"],
                            events=["reboot-rx"]))
        for db in (-6, 0, 6, 12):
            out.append(case("noise", f"{NAMES[preset]}, second pilot nearby ({db:+d} dB), 60 s", preset,
                            [f"pilot2,at=10,len=60,db={db}"]))
            out.append(case("noise", f"{NAMES[preset]}, RX reboot with a second pilot nearby ({db:+d} dB)", preset,
                            [f"pilot2,at=8,len=20,db={db}", "reboot,end=rx,at=10"], events=["reboot-rx"]))
    return out


def damage():
    out = []
    for name, preset, extra in (("900 MHz 200Hz Full", "v12-xr4-900", []), ("900 MHz 250Hz", "v12-xr4-900-250", []),
                                ("2.4 GHz 333Hz Full", "v12-xr4-2g4", []),
                                ("2.4 GHz 500Hz", "v12-xr4-2g4", ["--rate", "RATE_LORA_2G4_500HZ"])):
        for seed in range(1, 5):
            out.append(case("damage", f"{name}, an hour at the edge of range", preset, [f"{EDGE},at=5,len=3600"], *extra,
                            seed=seed))
        out.append(case("damage", f"{name}, an hour in a deep fade", preset,
                        ["damage,dir=both,at=5,len=3600,p=0.41,lost=0.41"], *extra))
        for end in ("rx", "tx"):
            for seed in range(1, 11):
                out.append(case("damage", f"{name}, {end.upper()} reboot at the edge of range", preset,
                                [f"{EDGE},at=5,len=40", f"reboot,end={end},at=15"], *extra, seed=seed))
    return out


def busy():
    # The same 15% of all packets lost in three ways: evenly, on a quarter of the channels, and on a quarter of them
    # with the one where a receiver without a link waits. At 2.4 GHz that one is in Wi-Fi channel 6. LoRa loses about
    # 60% there in the worst position: https://cpham.perso.univ-pau.fr/LPWAN24/pdf/Presentation-HOCHET.pdf
    out = []
    for preset, quarter in (("v12-xr4-900", 10), ("v12-xr4-2g4", 20)):
        for name, loss in (("15% loss on every channel", "damage,p=0,lost=0.15"),
                           ("60% loss on a quarter of the channels", f"busy,p=0.6,value={quarter},sync=0"),
                           ("60% loss on a quarter with the waiting channel", f"busy,p=0.6,value={quarter}")):
            loss += ",dir=both,at=5,len=3600"
            for seed in range(1, 5):
                out.append(case("busy", f"{NAMES[preset]}, {name}, 10 minutes", preset, [loss], "--duration", 600,
                                seed=seed))
            for what, fault, event in (("RX reboot", "reboot,end=rx", "reboot-rx"),
                                       ("TX reboot", "reboot,end=tx", "reboot-tx"),
                                       ("3 s blackout", "loss,dir=both,len=3", "loss")):
                for seed in range(1, 31):
                    out.append(case("busy", f"{NAMES[preset]}, {name}, {what}", preset,
                                    [loss, f"{fault},at={15 + 0.037 * seed:.2f}"], "--duration", 80, events=[event],
                                    seed=seed))
    return out


def hours(n):
    # Every packet rate once, because it runs the same on every radio chip. The crystals are 20 ppm off, and
    # millis() wraps after half an hour.
    chips = {}
    for line in subprocess.run([str(SIM), "--list"], check=True, capture_output=True, text=True).stdout.splitlines():
        if line.startswith("rate "):
            _, chip, rate = line.split()
            chips.setdefault(rate, chip)
    out = []
    for rate, chip in chips.items():
        name = rate[5:].replace("HZ", "Hz").replace("_8CH", " Full").replace("_", " ")
        for seed in range(1, n + 1):
            out.append(case("hours", f"{name}, {n} h at the edge of range", PRESETS["900" if "_900_" in rate else "2g4"],
                            [f"{EDGE},at=60,len=3600"], "--family", chip, "--rate", rate, "--ppm-tx", 20, "--ppm-rx", -20,
                            "--ms-offset", WRAP - 1800000, seed=seed, setup="xband" if "DUAL" in rate else "single"))
    return out


def soak(n, seed0, episodes=None):
    """Random fault mixes. Stock runs the same schedule; see check_soak() for the rules."""
    out = []
    presets = [("v12-xr4-900", "single"), ("v12-xr4-2g4", "single"), ("v12-whoop-2g4", "single"),
               ("v12-xr4-2g4", "true"), ("v12-xr4-2g4", "gemini"), ("v12-xr4-900", "gemini")]
    for i in (range(n) if episodes is None else episodes):
        r = random.Random(seed0 * 100003 + i)
        preset, setup = r.choice(presets)
        faults, extra = [], []
        t = 6.0
        for _ in range(r.randint(3, 6)):
            t += r.uniform(0.2, 6)
            kind = r.choice(["loss", "burst", "reboot", "reboot", "stall", "rate", "tlm", "junk", "pilot2"])
            if kind == "loss":
                d = r.choice(["up", "dn", "both"])
                faults.append(f"loss,dir={d},at={t:.2f},len={r.uniform(0.1, 8):.2f},p={r.choice([0.3, 0.7, 1])}")
            elif kind == "burst":
                faults.append(f"burst,dir={r.choice(['up', 'dn', 'both'])},at={t:.2f},len={r.uniform(3, 15):.1f},"
                              f"good={r.uniform(0.3, 3):.2f},bad={r.uniform(0.1, 2):.2f}")
            elif kind == "reboot":
                every = r.choice([0, 0, 0, r.uniform(0.3, 2)])
                faults.append(f"reboot,end={r.choice(['rx', 'tx'])},at={t:.2f}" +
                              (f",len={r.uniform(1, 5):.1f},every={every:.2f}" if every else ""))
            elif kind == "stall":
                cpu = r.random() < 0.4
                ln = r.uniform(0.005, 0.1) if cpu else r.uniform(0.05, 1.0)
                faults.append(f"stall,end={r.choice(['rx', 'tx'])},kind={'cpu' if cpu else 'loop'},at={t:.2f},len={ln:.3f}")
            elif kind == "rate" and not extra:
                extra = ["--alt-rate", r.choice(ALT_RATES[preset])]
                faults.append(f"rate,at={t:.2f}" + (f",len={r.uniform(2, 10):.1f}" if r.random() < 0.5 else ""))
            elif kind == "tlm":
                faults.append(f"tlm,at={t:.2f},value={r.choice([1, 2, 3, 5, 7, 8])}")
            elif kind == "junk":
                # crc=0: a valid outer checksum only by chance, so the rules can require no bad frames.
                faults.append(f"junk,dir={r.choice(['up', 'dn', 'both'])},at={t:.2f},len={r.uniform(2, 20):.1f},"
                              f"p={r.uniform(0.05, 0.5):.2f},crc=0")
            elif kind == "pilot2":
                faults.append(f"pilot2,at={t:.2f},len={r.uniform(5, 30):.1f},db={r.choice([-6, 0, 6, 12])}")
        if r.random() < 0.3:
            extra += ["--ppm-tx", r.choice([-50, 50, 200]), "--ppm-rx", r.choice([-200, -50, 50])]
        if r.random() < 0.2:
            extra += ["--ms-offset", WRAP - int(r.uniform(5, t + 10) * 1000)]
        for k in range(LINK_SEEDS):
            c = case("soak", f"episode {i}", preset, faults, *extra, "--fault-seed", seed0 + i,
                     seed=seed0 + i + 1000 * k, setup=setup)
            c["episode"] = i
            out.append(c)
    return out


FAMILIES = {"flap": flap, "reboots": reboots, "stalls": stalls, "rates": rates, "clock": clock, "noise": noise,
            "damage": damage, "busy": busy, "hours": hours}
LONG = ("damage", "busy", "hours")  # long flights in which control must not be lost


# ------------------------------------------------------------------ running
def run_all(cases, builds, workers):
    """Results[case index][build name] = linksim JSON; build "stock" is stock ExpressLRS."""
    jobs = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for i, c in enumerate(cases):
            jobs.append((i, "stock", ex.submit(linksim, c["args"] + ["--firmware", "stock"])))
            for name, d in builds.items():
                jobs.append((i, name, ex.submit(linksim, c["args"] + ["--firmware", "murmur", "--lib-dir", d])))
        res = [dict() for _ in cases]
        for i, name, fut in jobs:
            res[i][name] = fut.result()
    return res


def unexpected_errors(run):
    # Older simulator output has no attribution. Keep all errors in that case.
    return run["channel_errors"] - run.get("junk_channel_errors", 0)


def summarize(cases, res, builds):
    names = ["stock", *builds]
    groups = {}
    for c, r in zip(cases, res):
        g = groups.setdefault((c["family"], c["group"]), {n: {"delays": [], "never": 0, "unexpl": 0, "chan": 0, "junk": 0,
                                                              "fs": 0, "runs": 0, "worst": (None, -1)} for n in names})
        for n in names:
            run = r[n]
            d = reconnects(run, c["events"], c["last"])
            s = g[n]
            s["delays"] += d
            s["runs"] += 1
            s["never"] += (not run["end_connected"]) or any(x == math.inf for x in d)
            s["unexpl"] += unexplained(run)
            s["chan"] += unexpected_errors(run)
            s["junk"] += run.get("junk_channel_errors", 0)
            s["fs"] += run["rx_failsafes"]
            w = max(d) if d else 0
            if w > s["worst"][1]:
                s["worst"] = (c, w)
    return groups


def write_report(groups, builds, extra_lines, path):
    names = ["stock", *builds]
    lines = ["# Link simulator stress tests", "",
             "Generated by `sim/stress.py`. Reconnect time: from the end of a fault to the first RC frame "
             "after it, over all faults of the test (seconds; 0 when control was never lost). "
             "\"Never\": still without control at the end of the run. \"Unexplained\": control gaps that "
             "start more than 0.5 s after every fault ended. \"Bad frames from junk\": decoded from injected noise or "
             "from a damaged packet. Stock ExpressLRS runs the same schedules.", ""]
    families = []
    for fam, _ in groups:
        if fam not in families:
            families.append(fam)
    for fam in families:
        lines += [f"## {fam}", "",
                  "| Test | Firmware | Faults | Reconnect typical | 95th pct | Worst | Never | Unexplained | "
                  "Bad frames | Bad frames from junk | Failsafes |",
                  "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
        for (f, grp), g in groups.items():
            if f != fam:
                continue
            for n in names:
                s = g[n]
                d = s["delays"]
                lines.append(f"| {grp} | {n} | {len(d)} | {fmt(statistics.median(d) if d else None)} | "
                             f"{fmt(pct(d, 0.95))} | {fmt(max(d) if d else None)} | {s['never']} | {s['unexpl']} | "
                             f"{s['chan']} | {s['junk']} | {s['fs']} |")
        lines.append("")
        # Worst cases slower than stock, with the command to reproduce them.
        notes = []
        for (f, grp), g in groups.items():
            if f != fam:
                continue
            for n in builds:
                c, w = g[n]["worst"]
                sw = max(g["stock"]["delays"]) if g["stock"]["delays"] else 0
                if c is not None and w > sw + 1.0:
                    notes.append(f"- {grp}, {n}: worst {fmt(w)} s vs stock {fmt(sw)} s. "
                                 f"Reproduce: `{command(c, builds[n])}`")
        if notes:
            lines += ["Slower than stock by more than 1 s:", "", *notes, ""]
    lines += extra_lines
    path.write_text("\n".join(lines) + "\n")


def check_soak(cases, res, builds):
    """Rules, per MurmurLRS build and episode (each episode runs LINK_SEEDS radio seeds with
    the same faults; a single unexpected wrong frame fails rule 2):
    1. connected with keys and RC flowing at the end, whenever stock is;
    2. no RC frame with wrong channel values, except from injected noise that passed the
       checks by chance (counted separately: stock's CRC and the 14/16-bit tags both let
       about one random frame in 2^13-2^16 through);
    3. no control gap that no fault explains, unless stock has one too;
    4. no reconnect more than SLOW s slower than stock's after the same fault (median)."""
    episodes = {}
    for c, r in zip(cases, res):
        episodes.setdefault(c["episode"], []).append((c, r))
    fails = {n: [] for n in builds}
    chance = {n: 0 for n in ["stock", *builds]}
    for ep, runs in sorted(episodes.items()):
        for n in ["stock", *builds]:
            chance[n] += sum(r[n].get("junk_channel_errors", 0) for _, r in runs)
        for n in builds:
            votes = {"end": 0, "unexpl": 0}
            why = {}  # failed rule: (how bad, text)
            for c, r in runs:
                st, run = r["stock"], r[n]
                votes["end"] += st["end_connected"] and not run["end_connected"]
                votes["unexpl"] += unexplained(run) > unexplained(st)
                errors = unexpected_errors(run)
                if errors:
                    count = errors + why.get("values", (0,))[0]
                    why["values"] = (count, f"{count} RC frames with wrong values")
            half = len(runs) // 2 + 1
            if votes["end"] >= half:
                why["end"] = (votes["end"], "not connected at the end")
            if votes["unexpl"] >= half:
                why["gaps"] = (votes["unexpl"], "control gaps that no fault explains")
            # Compare fault by fault, matched by type and start time (the schedule is the same
            # for every firmware and seed). A gap a later fault explains is judged at that fault.
            md = [{(t, round(st, 3)): v for t, st, v in reconnect_list(r[n])} for _, r in runs]
            sd = [{(t, round(st, 3)): v for t, st, v in reconnect_list(r["stock"])} for _, r in runs]
            worst = None
            for k in sorted(set().union(*md, *sd)):
                a = [d[k] for d in md if d.get(k) is not None]
                b = [d[k] for d in sd if d.get(k) is not None]
                if len(a) < half or len(b) < half:
                    continue
                a, b = statistics.median(a), statistics.median(b)
                if a > b + SLOW and (worst is None or a - b > worst[0] - worst[1]):
                    worst = (a, b)
            if worst:
                why["slow"] = (worst[0], "reconnect " + " vs stock ".join("never" if x == math.inf else f"{x:.2f} s" for x in worst) + " (median)")
            if why:
                fails[n].append((runs[0][0], why))
    lines = ["## soak", "", f"{len(episodes)} random fault mixes (3-6 faults each, plus crystal error and millis() "
             f"wrap in some), each with {LINK_SEEDS} radio seeds. Rules: connected at the end whenever stock is; "
             "no RC frame with wrong values unless injected noise passed by chance; no control gap that no "
             f"fault explains and stock doesn't have; no reconnect more than {SLOW:.0f} s slower than stock's "
             "after the same fault (median over the seeds).", "",
             "Wrong RC frames decoded from injected uplink junk: " +
             ", ".join(f"{n} {chance[n]}" for n in chance) + ".", ""]
    for n in builds:
        lines.append(f"- **{n}**: {len(episodes) - len(fails[n])} of {len(episodes)} episodes pass.")
        for c, why in fails[n][:20]:
            lines.append(f"  - {c['group']} ({NAMES.get(c['preset'], c['preset'])}): "
                         f"{'; '.join(text for _, text in why.values())}. "
                         f"Reproduce: `{command(c, builds[n])}`")
    return lines + [""], fails


def compare(groups, fails, builds, baseline):
    """What decides the exit status: more unexpected wrong RC frames, more runs ending without control than in the
    baseline (default: stock), more unexplained control gaps in the long flights, and soak rules that fail while the
    baseline passes them in the same episode, or fail by more than it does."""
    ref = baseline or "stock"
    known = {c["episode"]: why for c, why in fails.get(ref, [])}
    worse = []
    for n in builds:
        if n == ref:
            continue
        for (fam, grp), g in groups.items():
            if g[n]["chan"] > g[ref]["chan"]:
                worse.append(f"- {n}, {fam}, {grp}: {g[n]['chan']} wrong RC frames ({ref}: {g[ref]['chan']})")
            if g[n]["never"] > g[ref]["never"]:
                worse.append(f"- {n}, {fam}, {grp}: {g[n]['never']} runs never reconnected ({ref}: {g[ref]['never']})")
            if fam in LONG and g[n]["unexpl"] > g[ref]["unexpl"]:
                worse.append(f"- {n}, {fam}, {grp}: {g[n]['unexpl']} control gaps ({ref}: {g[ref]['unexpl']})")
        for c, why in fails[n]:
            before = known.get(c["episode"], {})
            new = [text for rule, (size, text) in why.items() if rule not in before or size > before[rule][0] + (0 if rule == "values" else 1)]
            if new:
                worse.append(f"- {n}, soak, {c['group']}: {'; '.join(new)}")
    return worse


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--families", default="flap,reboots,stalls,rates,clock,noise,damage,busy,hours,soak")
    ap.add_argument("--builds", default="current=build",
                    help="name=dir of MurmurLRS endpoint libraries (relative to sim/), comma separated")
    ap.add_argument("--hours", type=int, default=1, help="hours family: flight time at each packet rate")
    selection = ap.add_mutually_exclusive_group()
    selection.add_argument("--soak", type=int, default=200, help="number of soak episodes")
    selection.add_argument("--soak-episodes", type=int, nargs="+", metavar="ID",
                           help="repeat specific zero-based soak episodes with the same radio seeds")
    ap.add_argument("--soak-seed", type=int, default=1)
    ap.add_argument("--baseline", help="one of the --builds; fail only on what the others do worse than it")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--out", default=str(OUT / "stress.md"))
    a = ap.parse_args()
    builds = {}
    for item in a.builds.split(","):
        name, sep, d = item.partition("=")
        if not sep or not d or not name or name == "stock" or name in builds:
            ap.error("use unique name=dir entries, reserving stock for ExpressLRS")
        builds[name] = str((HERE / d).resolve())
    if a.baseline and a.baseline not in builds:
        ap.error(f"--baseline {a.baseline} is not one of the --builds")
    if a.baseline and len(builds) == 1:
        ap.error("include a candidate build to compare with the baseline")
    if "soak" in a.families.split(",") and a.soak < 1:
        ap.error("--soak must be positive when running soak")
    fams = a.families.split(",")
    if "hours" in fams and a.hours < 1:
        ap.error("--hours must be positive")
    if a.soak_episodes is not None:
        if "soak" not in fams or min(a.soak_episodes) < 0 or len(set(a.soak_episodes)) != len(a.soak_episodes):
            ap.error("--soak-episodes requires the soak family and distinct nonnegative IDs")
    unknown = [f for f in fams if f not in FAMILIES and f != "soak"]
    if unknown:
        ap.error("unknown families: " + ", ".join(unknown))
    cases = [c for f in fams if f in FAMILIES for c in (hours(a.hours) if f == "hours" else FAMILIES[f]())]
    res = run_all(cases, builds, a.workers) if cases else []
    groups = summarize(cases, res, builds)
    extra, fails = [], {n: [] for n in builds}
    if "soak" in fams:
        sc = soak(a.soak, a.soak_seed, a.soak_episodes)
        sr = run_all(sc, builds, a.workers)
        extra, fails = check_soak(sc, sr, builds)
    Path(a.out).parent.mkdir(exist_ok=True)
    write_report(groups, builds, extra, Path(a.out))
    print(f"wrote {a.out}")
    worse = compare(groups, fails, builds, a.baseline)
    print("\n".join(["Failed:", *worse]) if worse else "Pass.")
    return 1 if worse else 0


if __name__ == "__main__":
    sys.exit(main())
