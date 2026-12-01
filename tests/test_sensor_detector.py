import os
import sys
import unittest

import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "demo", "sensor"))

import detector  # noqa: E402


def _feats(pps_by_src: dict) -> pd.DataFrame:
    return pd.DataFrame({"source_ip": list(pps_by_src), "packets_per_second": list(pps_by_src.values())})


class TestDetector(unittest.TestCase):
    def test_flags_only_the_heavy_source(self):
        feats = _feats({"172.16.0.1": 640.0, "192.168.10.5": 12.0, "192.168.10.6": 9.0, "192.168.10.7": 15.0})
        flagged = detector.flag_sources(feats)
        self.assertEqual(list(flagged["source_ip"]), ["172.16.0.1"])

    def test_no_flags_when_traffic_is_uniform(self):
        feats = _feats({"a": 50.0, "b": 55.0, "c": 60.0})
        self.assertTrue(detector.flag_sources(feats).empty)

    def test_absolute_minimum_applies(self):
        feats = _feats({"a": 5.0, "b": 150.0})  # 150 supera 10x la mediana, pero no el mínimo de 200
        self.assertTrue(detector.flag_sources(feats).empty)

    def test_empty_window(self):
        self.assertTrue(detector.flag_sources(_feats({})).empty)
        self.assertEqual(detector.window_stats(_feats({}))["origenes"], 0)


if __name__ == "__main__":
    unittest.main()
