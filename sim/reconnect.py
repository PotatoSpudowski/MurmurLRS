#!/usr/bin/env python3
"""Random reconnects of the session handshake, two builds compared seed by seed.

Runs build/reconnect (the working tree) and build/baseline/reconnect (BASE_REF, see
`make baseline`) over the same seeds, and writes results/reconnect.md: runs that never
reconnected, duplicate keys, reconnect times, and every seed where one build took more
than --margin seconds longer than the other, with the command to follow that run.

Exit status 1 when the working tree has a run that never reconnects or a duplicate key,
or reconnects more than --margin seconds later than the baseline with the same seed and
the faults at the same moments, in more seeds than --allow-slower. A change that makes
the handshake longer on purpose is slower in many seeds; then read the table instead.

  python3 -I reconnect.py                          # 200,000 runs, natural profile
  python3 -I reconnect.py --profile noise --runs 50000
  python3 -I reconnect.py --base none              # the working tree alone
"""
import argparse
import math
import os
import statistics
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "results"


def run(binary, first, count, profile):
    """Per-seed (reconnect time or -1 for never, when the faults started) and the seeds with a duplicate key."""
    out = subprocess.run([str(binary), str(first), str(count), "--profile", profile, "--each"],
                         check=True, capture_output=True, text=True).stdout
    times, dups = {}, set()
    for line in out.splitlines():
        if line.startswith("S "):
            _, seed, t, faults = line.split()
            seed, t = int(seed), float(t)
            if not first <= seed < first + count or seed in times:
                raise ValueError(f"{binary}: unexpected or duplicate seed {seed}")
            if not math.isfinite(t) or (t < 0 and t != -1):
                raise ValueError(f"{binary}: invalid recovery time {t} for seed {seed}")
            times[seed] = (t, faults)
        elif line.startswith("DUPLICATE KEY seed "):
            dups.add(int(line.split()[-1]))
    if len(times) != count:
        raise ValueError(f"{binary}: expected {count} results from seed {first}, got {len(times)}")
    return times, dups


def runs(binary, total, first, profile, jobs):
    chunk = -(-total // jobs)
    parts = [(s, min(chunk, first + total - s)) for s in range(first, first + total, chunk)]
    times, dups = {}, set()
    with ThreadPoolExecutor(jobs) as pool:
        for t, d in pool.map(lambda p: run(binary, p[0], p[1], profile), parts):
            times.update(t)
            dups |= d
    return times, dups


def summary(name, times, dups):
    ok = sorted(t for t, _ in times.values() if t >= 0)
    never = sum(1 for t, _ in times.values() if t < 0)
    pct = lambda q: ok[min(len(ok) - 1, int(len(ok) * q))] if ok else float("nan")
    return (f"| {name} | {len(times):,} | {never} | {len(dups)} | {statistics.median(ok) if ok else float('nan'):.2f} | "
            f"{pct(0.99):.2f} | {pct(0.999):.2f} | {ok[-1] if ok else float('nan'):.2f} |"), never


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--head", default=str(HERE / "build" / "reconnect"), help="reconnect binary of the working tree")
    ap.add_argument("--base", default=str(HERE / "build" / "baseline" / "reconnect"), help="baseline binary, or none")
    ap.add_argument("--runs", type=int, default=200000)
    ap.add_argument("--first", type=int, default=1, help="first seed")
    ap.add_argument("--profile", choices=["natural", "noise"], default="natural",
                    help="natural: loss and restarts; noise: also frames of noise that pass the packet check")
    ap.add_argument("--margin", type=float, default=0.5, help="seconds; a seed slower than this counts")
    ap.add_argument("--allow-slower", type=int, default=0, help="how many slower seeds to accept")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    a = ap.parse_args()

    if a.runs < 1 or a.jobs < 1 or a.first < 0 or a.first + a.runs >= 2**64:
        ap.error("require positive runs and jobs and a valid unsigned 64-bit seed range")
    if not math.isfinite(a.margin) or a.margin < 0 or a.allow_slower < 0:
        ap.error("margin and allow-slower must be finite and nonnegative")
    head, hdups = runs(a.head, a.runs, a.first, a.profile, a.jobs)
    lines = [f"# Random reconnects, {a.profile} profile",
             "",
             f"{a.runs:,} runs from seed {a.first}. Reconnect time in seconds, from a clean radio to "
             "20 authenticated packets in a row; \"never\": no control 60 s later.",
             "",
             "| Build | Runs | Never | Duplicate key | Median | 99% | 99.9% | Max |",
             "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    failed = []
    if a.base != "none":
        base, bdups = runs(a.base, a.runs, a.first, a.profile, a.jobs)
        lines.append(summary("baseline", base, bdups)[0])
    row, never = summary("working tree", head, hdups)
    lines.append(row)
    if never:
        failed.append(f"{never} runs never reconnected")
    if hdups:
        failed.append(f"{len(hdups)} runs installed a key twice")
    lost = sorted(s for s, (t, _) in head.items() if t < 0)
    for what, seeds in (("Never reconnected", lost), ("Installed a key twice", sorted(hdups))):
        if seeds:
            lines += ["", f"{what}: seeds " + ", ".join(map(str, seeds[:20])) + (" ..." if len(seeds) > 20 else "")]
    bad = lost[:3] + sorted(hdups)[:3]
    if a.base != "none":
        fmt = lambda t: "never" if t < 0 else f"{t:.2f}"
        same = sum(1 for s in head if base.get(s) == head[s])
        moved = sum(1 for s in head if s in base and base[s][1] != head[s][1])
        # Slower: never reconnected, or later by more than the margin, with the faults at the same moments.
        # When a change moves a handshake message, a fault timed to it moves too, and the seed
        # is no longer the same test; those are listed apart.
        slower, shifted, faster = [], [], 0
        for s, (t, f) in head.items():
            if base.get(s, (-1, ""))[0] < 0:
                continue
            b, bf = base[s]
            if t >= 0 and b - t > a.margin:
                faster += 1
            elif t < 0 or t - b > a.margin:
                (slower if f == bf else shifted).append((float("inf") if t < 0 else t - b, s))
        slower.sort(reverse=True)
        shifted.sort(reverse=True)
        lines += ["", f"Same time in both builds: {same:,} runs. Faults at other moments (a handshake message moved): {moved}.",
                  f"Working tree slower by more than {a.margin} s: {len(slower)} runs, with faults at other moments "
                  f"{len(shifted)} more; faster: {faster}.", ""]
        for title, rows in (("Slower", slower), ("Slower, with faults at other moments", shifted)):
            if rows:
                lines += [f"| {title}: seed | Baseline | Working tree | Slower by |", "| --- | --- | --- | --- |"]
                lines += [f"| {s} | {fmt(base[s][0])} | {fmt(head[s][0])} | {fmt(-1 if d == float('inf') else d)} |"
                          for d, s in rows[:20]]
                lines.append("")
        if len(slower) > a.allow_slower:
            failed.append(f"{len(slower)} runs more than {a.margin} s slower than the baseline")
        bad += [s for _, s in slower[:3]] + [s for _, s in shifted[:2]]
    if bad:
        lines += ["Follow a run:", "", "```"]
        lines += [f"./build/reconnect {s} 1 --profile {a.profile} --trace" for s in dict.fromkeys(bad)]
        lines += ["```"]
    lines += ["", "Result: " + ("; ".join(failed) if failed else "pass"), ""]
    OUT.mkdir(exist_ok=True)
    (OUT / "reconnect.md").write_text("\n".join(lines))
    print("\n".join(lines))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
