#!/usr/bin/env python3
"""Run the link simulator benchmarks and write results/benchmark.md, modes.md and pairs.md.

Every run executes the real OTA, encryption and session code for both ends
(see endpoint.cpp). Three firmwares run under identical radio conditions and
seeds: stock ExpressLRS, MurmurLRS built from BASE_REF ("before", build/baseline,
see `make baseline`) and MurmurLRS built from the working tree ("after").

  benchmark.md  the presets, in detail
  modes.md      every packet rate of every radio family, with single antenna,
                antenna diversity, true diversity, Gemini and Gemini Xband
"""
import argparse
import json
import math
import statistics
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
SIM = HERE / "build" / "linksim"
BASELINE = HERE / "build" / "baseline"
OUT = HERE / "results"
PRESETS = ["v12-xr4-900", "v12-xr4-2g4", "v12-whoop-2g4"]
NAMES = {
    "v12-xr4-900": "900 MHz 200Hz Full, V12 Max to XR4 (LR1121 to LR1121)",
    "v12-xr4-2g4": "2.4 GHz 333Hz Full, V12 Max to XR4 (LR1121 to LR1121)",
    "v12-whoop-2g4": "2.4 GHz 333Hz Full, V12 Max to whoop onboard RX (LR1121 to SX128x)",
    "v12-xr4-900-250": "900 MHz 250Hz, V12 Max to XR4 (8-byte packets)",
}
SETUP_NAMES = {"single": "Single antenna", "switch": "RX antenna diversity", "true": "True diversity",
               "gemini": "Gemini", "xband": "Gemini Xband"}
SEEDS = range(1, 6)
PROC = ThreadPoolExecutor(max_workers=4)    # linksim processes
TASKS = ThreadPoolExecutor(max_workers=32)  # scenarios waiting on PROC; never submit to TASKS from TASKS


def linksim(args):
    out = subprocess.run([str(SIM), "--json", *map(str, args)], check=True, capture_output=True, text=True).stdout
    return [json.loads(line) for line in out.splitlines() if line.startswith("{")]


def run(*args):
    """One scenario with all three firmwares: {"stock", "before", "after"}."""
    both = PROC.submit(linksim, ["--firmware", "both", *args])
    before = PROC.submit(linksim, ["--firmware", "murmur", "--lib-dir", BASELINE, *args])
    rows = {r["firmware"]: r for r in both.result()}
    return {"stock": rows["stock"], "before": before.result()[0], "after": rows["murmurlrs"]}


def run_seeds(seeds, *args):
    return [run(*args, "--seed", seed) for seed in seeds]


def run_reboots(n, *args):
    """A reboot lands at a random point of the sync and telemetry cycles, so one run is noise.
    Reboot at n moments spread over 1.5 s; recovery_s is the median, recovery_max the worst."""
    runs = keep([run(*args, "--start", f"{10 + i * 1.5 / n:.4f}") for i in range(n)])
    out = {}
    for fw in ("stock", "before", "after"):
        values = [r[fw]["recovery_s"] for r in runs]
        median = statistics.median(math.inf if v < 0 else v for v in values)  # -1: never
        out[fw] = dict(runs[0][fw], recovery_s=-1 if median == math.inf else median,
                       recovery_max=-1 if min(values) < 0 else max(values),
                       recovery_never=sum(v < 0 for v in values))
    return out


def mean(rows, fw, key):
    values = [r[fw][key] for r in rows]
    return statistics.mean(values) if values else float("nan")


def sec(x):
    return "n/a" if x < 0 else f"{x:.2f} s"


RAW = []
WORSE = []  # where the working tree does worse than the baseline: exit status 1


def compare(name, rows, control=True, recovery=False, slack=0.3):
    """Note in WORSE when the working tree is without control for more than 10% and slack
    seconds longer than the baseline (mean over rows), or, with recovery, when it more often
    never comes back or takes more than 10% and 0.5 s longer (rows where both come back)."""
    rows = rows if isinstance(rows, list) else [rows]
    before, after = (mean(rows, fw, "no_control_s") for fw in ("before", "after"))
    if control and after > before * 1.1 + slack:
        WORSE.append(f"{name}: {after:.1f} s without control (baseline {before:.1f} s)")
    if recovery:
        never = {fw: sum(r[fw].get("recovery_never", r[fw]["recovery_s"] < 0) for r in rows) for fw in ("before", "after")}
        both = [r for r in rows if r["before"]["recovery_s"] >= 0 and r["after"]["recovery_s"] >= 0]
        if never["after"] > never["before"]:
            WORSE.append(f"{name}: control never came back in {never['after']} runs (baseline {never['before']})")
        elif both and mean(both, "after", "recovery_s") > mean(both, "before", "recovery_s") * 1.1 + 0.5:
            WORSE.append(f"{name}: back in control after {mean(both, 'after', 'recovery_s'):.1f} s "
                         f"(baseline {mean(both, 'before', 'recovery_s'):.1f} s)")


def wrong_frames(run):
    """RC frames with wrong values, except those from a damaged packet that passed the check by chance."""
    return run["channel_errors"] - run.get("junk_channel_errors", 0)


def keep(results):
    for r in results if isinstance(results, list) else [results]:
        before, after = r["before"], r["after"]
        if wrong_frames(after) > wrong_frames(before):
            label = " ".join(str(after[k]) for k in ("preset", "tx_family", "rx_family", "setup", "scenario", "seed"))
            WORSE.append(f"{label}: {wrong_frames(after)} RC frames with wrong values (baseline {wrong_frames(before)})")
        for fw, row in r.items():
            RAW.append(dict(row, firmware=fw))
    return results


def benchmark():
    md = ["# MurmurLRS link simulator benchmark", "",
          "Generated by `sim/run_benchmarks.py`. Stock ExpressLRS, MurmurLRS before (the baseline,",
          "`BASE_REF`) and MurmurLRS after (the working tree) run the same radio conditions and random seeds.",
          "\"Without control\" adds up every gap longer than 500 ms between complete RC frames",
          "reaching the flight controller. \"RX failsafes\" counts the receiver declaring the link",
          "lost (DisconnectTimeoutMs). \"Key drops\" counts the TX discarding its session keys.", ""]

    md += ["## 1. Telemetry blackout (issue #26)", "",
           "Uplink perfect; downlink cut completely from 10 s for the given length.", "",
           "| Setup | Blackout | Longest gap: stock | before | after | RX failsafes: before | after |",
           "| --- | --- | --- | --- | --- | --- | --- |"]
    jobs = [(p, n, TASKS.submit(run, "--preset", p, "--scenario", "blackout", "--length", n))
            for p in PRESETS + ["v12-xr4-900-250"] for n in (3, 6, 8, 12, 30)]
    for p, n, f in jobs:
        r = keep(f.result())
        compare(f"{NAMES[p]}, {n:g} s telemetry blackout", r)
        md.append(f'| {NAMES[p]} | {n} s | {r["stock"]["longest_gap_ms"]:.0f} ms | {r["before"]["longest_gap_ms"]:.0f} ms | '
                  f'{r["after"]["longest_gap_ms"]:.0f} ms | {r["before"]["rx_failsafes"]} | {r["after"]["rx_failsafes"]} |')

    md += ["", "## 2. Endpoint restarts (issue #27)", "",
           "One endpoint reboots (boot time itself not modelled); time to the first RC frame after the reboot.",
           "Each reboot is repeated at 21 moments spread over 1.5 s: median, with the worst in brackets.", "",
           "| Setup | Reboot | Stock | Before | After |", "| --- | --- | --- | --- | --- |"]
    jobs = [(p, s, TASKS.submit(run_reboots, 21, "--preset", p, "--scenario", s))
            for p in PRESETS for s in ("rxreboot", "txreboot")]
    for p, s, f in jobs:
        r = f.result()
        compare(f"{NAMES[p]}, {s[:2].upper()} reboot", r, control=False, recovery=True)
        md.append(f'| {NAMES[p]} | {s[:2].upper()} | ' + " | ".join(
            f'{sec(r[fw]["recovery_s"])} ({sec(r[fw]["recovery_max"])})' for fw in ("stock", "before", "after")) + " |")

    md += ["", "## 3. Random downlink loss, 10-minute flights", "",
           "Uplink loses 2% of packets; the downlink loses the given share, independently per packet.",
           f"Mean over {len(SEEDS)} seeds. Std = the rate's default telemetry ratio.", "",
           "| Setup | Telemetry ratio | Downlink loss | Without control: stock | before | after | RX failsafes: before | after | Key drops: before | after |",
           "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    jobs = [(p, name, loss, TASKS.submit(run_seeds, SEEDS, "--preset", p, "--scenario", "downlink-loss",
                                        "--dl-loss", loss, "--tlm", tlm))
            for p in PRESETS for tlm, name in ((0, "Std"), (5, "1:16")) for loss in (0.5, 0.7, 0.8, 0.9)]
    for p, name, loss, f in jobs:
        rows = keep(f.result())
        compare(f"{NAMES[p]}, {name} telemetry, {loss:.0%} downlink loss", rows, slack=1)
        md.append(f'| {NAMES[p]} | {name} | {loss:.0%} | ' +
                  " | ".join(f'{mean(rows, fw, "no_control_s"):.1f} s' for fw in ("stock", "before", "after")) +
                  f' | {mean(rows, "before", "rx_failsafes"):.1f} | {mean(rows, "after", "rx_failsafes"):.1f}'
                  f' | {mean(rows, "before", "tx_key_drops"):.1f} | {mean(rows, "after", "tx_key_drops"):.1f} |')

    md += ["", "## 4. Out-and-back flight", "",
           "Distance follows a 10-minute out-and-back path to 1.3 times the uplink's 50% point.",
           "Free-space path loss plus 25 dB environment loss, 4 dB shadowing shared by both directions",
           "(2 s correlation), 3 dB slow fading per antenna or frequency (0.5 s correlation), 2 dB",
           "per-packet fading, 2 dBi antennas. Lost and damaged packets as measured, see sim/README.md.",
           "Powers: see assumptions. Gemini Xband carries the second copy at 2.4 GHz with its higher path loss.",
           f"Mean over {len(SEEDS)} seeds. \"Control lost at\" is the first gap over 500 ms on the way out.", "",
           "| Setup | Antennas | Control lost at: stock | before | after | Without control: stock | before | after |",
           "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    cases = [(NAMES[p], su, ["--preset", p, "--setup", su]) for p in PRESETS
             for su in ("single", "switch", "true", "gemini")]
    cases += [(f"Gemini Xband {r}, LR1121 to LR1121", "xband",
               ["--family", "LR1121", "--rate", r, "--setup", "xband"])
              for r in ("RATE_LORA_DUAL_150HZ", "RATE_LORA_DUAL_100HZ_8CH")]
    jobs = [(n, su, TASKS.submit(run_seeds, SEEDS, *a, "--scenario", "range")) for n, su, a in cases]
    for n, su, f in jobs:
        rows = keep(f.result())
        compare(f"{n}, {SETUP_NAMES[su]}, out-and-back flight", rows, slack=1)
        md.append(f'| {n} | {SETUP_NAMES[su]} | ' +
                  " | ".join(f'{mean(rows, fw, "loss_km"):.1f} km' for fw in ("stock", "before", "after")) + " | " +
                  " | ".join(f'{mean(rows, fw, "no_control_s"):.0f} s' for fw in ("stock", "before", "after")) + " |")

    md += ["", "## 5. Full link blackout", "",
           "Uplink and downlink both cut from 10 s for the given length, as when flying behind a hill.",
           "\"Back in control\" is the time from the link returning to the next RC frame at the flight controller.", "",
           "| Setup | Blackout | Back in control: stock | before | after | RX failsafes: stock | before | after |",
           "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    jobs = [(p, n, TASKS.submit(run, "--preset", p, "--scenario", "full-blackout", "--length", n))
            for p in PRESETS for n in (0.2, 0.5, 1, 2, 3, 5, 10, 30, 60, 120)]
    for p, n, f in jobs:
        r = keep(f.result())
        compare(f"{NAMES[p]}, {n:g} s full blackout", r, control=False, recovery=True)
        md.append(f'| {NAMES[p]} | {n:g} s | ' + " | ".join(sec(r[fw]["recovery_s"]) for fw in ("stock", "before", "after")) +
                  " | " + " | ".join(str(r[fw]["rx_failsafes"]) for fw in ("stock", "before", "after")) + " |")

    md += ["", "## Assumptions", "",
           "- HelloRadio V12 Max: internal LR1121, 1 W (30 dBm). RadioMaster XR4: two LR1121, 100 mW (20 dBm) telemetry.",
           "- Whoop onboard receivers: SX128x family, 50 mW (17 dBm) telemetry, assumed; V12 Max at 250 mW for that pairing.",
           "- The V12 Max has one LR1121, so the dual-radio rows (true diversity, Gemini, Xband) stand for a dual-radio TX module talking to the XR4.",
           "- Packet intervals, telemetry ratios, hop intervals, packet sizes, sensitivities and timeouts come from `src/src/common.cpp` via `gen_tables.py`.",
           "- Not modelled: CPU time (ESP8285 interrupt budget), PFD drift, a search through more than two packet rates, dynamic power, MSP/MAVLink traffic, flight-controller failsafe delays.", ""]
    return md


def list_rates():
    rates = {}
    for line in subprocess.run([str(SIM), "--list"], check=True, capture_output=True, text=True).stdout.splitlines():
        if line.startswith("rate "):
            _, family, rate = line.split()
            rates.setdefault(family, []).append(rate)
    return rates


def setups_for(rate):
    return ("xband",) if "DUAL" in rate else ("single", "switch", "true", "gemini")


def modes():
    cases = [(f, f, r, su) for f, rs in list_rates().items() for r in rs for su in setups_for(r)]
    return matrix(cases, ["# MurmurLRS across every ExpressLRS mode", "",
                          "Generated by `sim/run_benchmarks.py`. Every packet rate of every radio family in",
                          "`src/src/common.cpp`, with each antenna arrangement the rate can use. Each cell is",
                          "stock ExpressLRS / MurmurLRS before (the baseline) / MurmurLRS after (the working tree)."])


def pairs():
    rates = list_rates()
    cases = [(tf, rf, r, su) for tf in rates for rf in rates if tf != rf
             for r in rates[tf] if r in rates[rf] for su in setups_for(r)]
    return matrix(cases, ["# MurmurLRS with a different radio chip at each end", "",
                          "Generated by `sim/run_benchmarks.py`. Every ordered pair of radio families (TX chip",
                          "first) on every packet rate both chips support, with each antenna arrangement the rate",
                          "can use. SX127x (900 MHz only) and SX128x (2.4 GHz only) share no rates. Each cell is",
                          "stock ExpressLRS / MurmurLRS before (the baseline) / MurmurLRS after (the working tree)."])


def matrix(cases, title):
    def one(case):
        tf, rf, r, su = case
        a = ["--tx-family", tf, "--rx-family", rf, "--rate", r, "--setup", su]
        return {
            "blackout": run(*a, "--scenario", "blackout", "--length", 8),
            "rxreboot": run_reboots(5, *a, "--scenario", "rxreboot"),
            "txreboot": run_reboots(5, *a, "--scenario", "txreboot"),
            "loss": [run(*a, "--scenario", "downlink-loss", "--dl-loss", 0.8, "--duration", 300, "--seed", s)
                     for s in (1, 2, 3)],
            "clean": run(*a, "--scenario", "downlink-loss", "--dl-loss", 0, "--ul-loss", 0, "--duration", 120),
            "full": run(*a, "--scenario", "full-blackout", "--length", 2),
        }
    results = list(TASKS.map(one, cases))

    def trio(r, key, fmt):
        return " / ".join(fmt(r[fw][key]) for fw in ("stock", "before", "after"))

    rows, problems = [], []
    by_setup = {}
    for (tf, rf, r, su), res in zip(cases, results):
        f = tf if tf == rf else f"{tf} to {rf}"
        for k in ("blackout", "clean", "full"):
            keep(res[k])
        keep(res["loss"])
        b, c, loss = res["blackout"], res["clean"], res["loss"]
        s = by_setup.setdefault(su, {"modes": 0, "fixed": 0, "before_drop": 0, "worst_after_loss": 0.0,
                                     "worst_after_gap": 0.0, "tlm_low": 0, "full_extra": 0.0})
        fb = res["full"]
        extra = fb["after"]["recovery_s"] - fb["stock"]["recovery_s"]
        s["full_extra"] = max(s["full_extra"], extra)
        if extra > 1.0 or fb["after"]["recovery_s"] < 0:
            problems.append(f"- {f} {r}, {SETUP_NAMES[su]}: back in control {fb['after']['recovery_s']:.2f} s after a 2 s "
                            f"full blackout (stock {fb['stock']['recovery_s']:.2f} s).")
        s["modes"] += 1
        after_ok = b["after"]["longest_gap_ms"] <= b["stock"]["longest_gap_ms"] + 50 and b["after"]["rx_failsafes"] == 0
        name = f"{f} {r}, {SETUP_NAMES[su]}"
        for reboot in ("rxreboot", "txreboot"):
            if res[reboot]["after"]["recovery_max"] < 0:
                problems.append(f"- {name}: no control after some of the {reboot[:2].upper()} reboots.")
            compare(f"{name}, {reboot[:2].upper()} reboot", res[reboot], control=False, recovery=True)
        compare(f"{name}, 8 s telemetry blackout", b)
        compare(f"{name}, 2 s full blackout", fb, control=False, recovery=True)
        compare(f"{name}, clean link", c)
        compare(f"{name}, 80% downlink loss", loss, slack=1)
        s["fixed"] += after_ok
        s["before_drop"] += b["before"]["longest_gap_ms"] > 500
        s["worst_after_gap"] = max(s["worst_after_gap"], b["after"]["longest_gap_ms"])
        s["worst_after_loss"] = max(s["worst_after_loss"], mean(loss, "after", "no_control_s"))
        s["tlm_low"] += c["after"]["tlm_accepted_pct"] < 90
        if not after_ok:
            problems.append(f"- {f} {r}, {SETUP_NAMES[su]}: 8 s blackout gap {b['after']['longest_gap_ms']:.0f} ms after.")
        if c["after"]["no_control_s"] > 0 or c["before"]["no_control_s"] > 0:
            problems.append(f"- {f} {r}, {SETUP_NAMES[su]}: clean link loses control for "
                            f"{c['before']['no_control_s']:.1f} s before / {c['after']['no_control_s']:.1f} s after "
                            f"in 120 s ({c['before']['tx_key_drops']} key drops before).")
        rows.append(
            f"| {f} | {r.replace('RATE_', '')} | {SETUP_NAMES[su]} | "
            f"{trio(b, 'longest_gap_ms', lambda x: f'{x:.0f}')} ms | "
            f"{trio(res['rxreboot'], 'recovery_s', lambda x: f'{x:.1f}' if x >= 0 else 'n/a')} s | "
            f"{trio(res['txreboot'], 'recovery_s', lambda x: f'{x:.1f}' if x >= 0 else 'n/a')} s | "
            + " / ".join(f'{mean(loss, fw, "no_control_s"):.1f}' for fw in ("stock", "before", "after")) + " s | "
            f"{c['stock']['tlm_accepted_pct']:.0f} / {c['before']['tlm_accepted_pct']:.0f} / {c['after']['tlm_accepted_pct']:.0f} % | "
            f"{trio(fb, 'recovery_s', lambda x: f'{x:.2f}' if x >= 0 else 'n/a')} s |")

    md = title + ["",
          "- **8 s blackout**: downlink cut from 10 s to 18 s, uplink perfect. Longest gap between RC frames.",
          "- **RX reboot, TX reboot**: time from the reboot to the next RC frame (boot time not modelled), median of 5 reboot moments.",
          "- **80% downlink loss**: 5-minute flight, uplink loses 2%, downlink 80% per radio. Time without control, mean of 3 seeds.",
          "- **Clean link telemetry**: share of received telemetry slots the TX accepted with no RF loss at all, 120 s.",
          "- **2 s full blackout**: uplink and downlink cut for 2 s. Time from the link returning to the next RC frame.", "",
          "Setups: single antenna; RX antenna diversity (one radio, switches antenna after a miss);",
          "true diversity (dual-radio TX and RX on one frequency); Gemini (both sides send on two",
          "frequencies); Gemini Xband (900 MHz and 2.4 GHz at once, Xband rates only).", "",
          "## Summary", "",
          "| Setup | Modes | Blackout drops control before | Blackout matches stock after | Worst blackout gap after | Worst 80% loss, without control after | Telemetry under 90% after | Worst extra time to control after a 2 s full blackout, vs stock |",
          "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for su, s in by_setup.items():
        md.append(f"| {SETUP_NAMES[su]} | {s['modes']} | {s['before_drop']} | {s['fixed']} | {s['worst_after_gap']:.0f} ms | "
                  f"{s['worst_after_loss']:.1f} s | {s['tlm_low']} | {s['full_extra']:+.2f} s |")
    md += ["", "## Findings flagged by the run", ""] + (problems or ["- None."])
    md += ["", "## All modes", "",
           "| Radios | Rate | Setup | 8 s blackout | RX reboot | TX reboot | 80% downlink loss | Clean link telemetry | 2 s full blackout |",
           "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"] + rows + [""]
    return md


def range_check(preset, setup, count):
    """Rerun one out-and-back comparison without overwriting the full benchmark."""
    def one(seed):
        return run("--preset", preset, "--setup", setup, "--scenario", "range", "--seed", seed)

    rows = keep(list(TASKS.map(one, range(1, count + 1))))
    name = f"{preset}-{setup}-{count}"
    path = OUT / f"range-{name}.json"
    path.write_text(json.dumps(rows, indent=1))
    compare(name, rows, slack=1)
    diffs = [r["after"]["no_control_s"] - r["before"]["no_control_s"] for r in rows]
    print(f"{name}, mean seconds without control over {count} paired seeds")
    for fw in ("stock", "before", "after"):
        print(f"  {fw}: {mean(rows, fw, 'no_control_s'):.3f}")
    print(f"Working tree worse on {sum(d > 0 for d in diffs)}, better on {sum(d < 0 for d in diffs)}, "
          f"tied on {diffs.count(0)}. Wrote {path}")
    for problem in WORSE:
        print(problem)
    return 1 if WORSE else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--range-check", nargs=2, metavar=("PRESET", "SETUP"),
                        help="repeat one out-and-back comparison, starting at seed 1")
    parser.add_argument("--seeds", type=int, help="number of paired seeds for --range-check (default 50)")
    args = parser.parse_args()
    if args.seeds is not None and (not args.range_check or args.seeds < 1):
        parser.error("--seeds requires --range-check and a positive count")
    if args.range_check:
        preset, setup = args.range_check
        if preset not in NAMES or setup not in ("single", "switch", "true", "gemini"):
            parser.error("use a named preset and single, switch, true or gemini")
    if not (BASELINE / "ep_tx_murmur.so").exists():
        sys.exit("build/baseline is missing: run `make baseline` first")
    OUT.mkdir(exist_ok=True)
    if args.range_check:
        return range_check(preset, setup, args.seeds or 50)
    md = benchmark()
    mm = modes()
    pp = pairs()
    errors, chance = sum(map(wrong_frames, RAW)), sum(r["junk_channel_errors"] for r in RAW)
    note = (f"Integrity check: {errors} decoded RC frames differed from what the TX sent, across {len(RAW)} runs. "
            f"Another {chance} came from damaged packets that passed the check by chance.")
    (OUT / "benchmark.md").write_text("\n".join(md + [f"- {note}", ""]))
    (OUT / "modes.md").write_text("\n".join(mm + [note, ""]))
    (OUT / "pairs.md").write_text("\n".join(pp + [note, ""]))
    (OUT / "benchmark.json").write_text(json.dumps(RAW, indent=1))
    print("\n".join(md[:12] + mm[:40] + pp[:40]))
    print(note)
    print("\nWorse than the baseline:\n- " + "\n- ".join(WORSE) if WORSE else "\nNothing worse than the baseline.")
    return 1 if WORSE else 0


if __name__ == "__main__":
    sys.exit(main())
