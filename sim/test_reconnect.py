"""Run from sim/ with python3 -m unittest test_reconnect."""
import subprocess
import unittest
from unittest.mock import patch

import reconnect


class ResultsTest(unittest.TestCase):
    def parse(self, output):
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, output)):
            return reconnect.run("fixture", 8, 2, "natural")

    def test_complete_results(self):
        times, dups = self.parse("S 8 0.125 12345678\nS 9 -1 abcdefab\nDUPLICATE KEY seed 9\n")
        self.assertEqual(times, {8: (0.125, "12345678"), 9: (-1, "abcdefab")})
        self.assertEqual(dups, {9})

    def test_incomplete_or_invalid_results(self):
        first = "S 8 0.125 12345678\n"
        for output in ("", first, first * 2, first + "S 10 0.1 12345678",
                       first + "S 9 nan 12345678", first + "S 9 -2 12345678"):
            with self.subTest(output=output), self.assertRaises(ValueError):
                self.parse(output)
