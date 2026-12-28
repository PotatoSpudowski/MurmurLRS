import unittest
from unittest.mock import patch

import run_benchmarks as bench
import stress


class ComparisonTests(unittest.TestCase):
    def test_improvement_elsewhere_cannot_cancel_new_errors(self):
        def row(seed, errors):
            return dict(preset="test", tx_family="a", rx_family="b", setup="single",
                        scenario="clean", seed=seed, channel_errors=errors)
        with patch.object(bench, "WORSE", []), patch.object(bench, "RAW", []):
            bench.keep([{"before": row(1, 1), "after": row(1, 0)},
                        {"before": row(2, 0), "after": row(2, 1)}])
            self.assertEqual(len(bench.WORSE), 1)

    def test_noise_group_only_exempts_direct_junk_frames(self):
        case = stress.case("noise", "test", "example", ["junk,dir=up,at=5,len=1,p=0.2"])
        clean = dict(channel_errors=0, end_connected=True, events=[], gaps=[], rx_failsafes=0)
        for total in (1, 2):
            tree = dict(clean, channel_errors=total, junk_channel_errors=1)
            groups = stress.summarize([case], [{"stock": clean, "tree": tree}], ["tree"])
            worse = stress.compare(groups, {"tree": []}, ["tree"], None)
            self.assertEqual(bool(worse), total > 1)

    def test_unexplained_gap_fails_with_damaged_packets_and_next_to_wifi(self):
        clean = dict(channel_errors=0, end_connected=True, events=[], gaps=[], rx_failsafes=0)
        for family, fails in (("damage", True), ("busy", True), ("noise", False)):
            case = stress.case(family, "test", "example", [])
            groups = stress.summarize([case], [{"stock": clean, "tree": dict(clean, gaps=[[20, 21.5]])}], ["tree"])
            self.assertEqual(bool(stress.compare(groups, {"tree": []}, ["tree"], None)), fails)

    def test_soak_keeps_unrelated_errors_in_noisy_episodes(self):
        clean = dict(channel_errors=0, end_connected=True, events=[], gaps=[])
        for direction, probability, total, direct in (
                ("dn", 0.2, 1966, 0), ("up", 0, 1, 0), ("up", 0.2, 1, 1),
                ("up", 0.2, 2, 1), ("dn", 0.2, 0, 0)):
            fault = f"junk,dir={direction},at=5,len=1,p={probability}"
            case = stress.case("soak", "test", "example", [fault])
            case.update(episode=1, noise=True)
            tree = dict(clean, channel_errors=total, junk_channel_errors=direct)
            rows = [{"stock": clean, "tree": candidate} for candidate in (clean, tree, clean)]
            _, fails = stress.check_soak([case] * 3, rows, {"tree": "build"})
            self.assertEqual(bool(fails["tree"]), total > direct)
            if total > direct:
                self.assertEqual(fails["tree"][0][1]["values"][0], total - direct)

    def test_selected_episodes_match_full_soak(self):
        selected = stress.soak(200, 1, [172, 181])
        self.assertEqual(len(selected), 2 * stress.LINK_SEEDS)
        self.assertEqual(selected, [c for c in stress.soak(200, 1) if c["episode"] in (172, 181)])

    def test_rate_return_requires_reconnection(self):
        cases = [c for c in stress.rates() if "rate,at=18.71,len=7.9" in c["args"]]
        self.assertEqual(len(cases), 3)
        clean = dict(channel_errors=0, end_connected=True, events=[["rate", 26.61, 26.61]],
                     gaps=[], rx_failsafes=0)
        stuck = dict(clean, end_connected=False, gaps=[[22.77, -1]])
        rows = [{"stock": clean, "base": clean, "tree": run} for run in (clean, stuck, clean)]
        groups = stress.summarize(cases, rows, ["base", "tree"])
        self.assertTrue(stress.compare(groups, {"tree": []}, ["base", "tree"], "base"))
