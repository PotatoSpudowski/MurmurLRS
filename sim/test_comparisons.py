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

    def test_stress_flags_bad_values_outside_noise(self):
        group = {"base": dict(chan=0, never=0), "tree": dict(chan=1, never=0)}
        for family in ("rates", "noise"):
            worse = stress.compare({(family, "case"): group}, {"tree": []}, group, "base")
            self.assertEqual(bool(worse), family == "rates")
