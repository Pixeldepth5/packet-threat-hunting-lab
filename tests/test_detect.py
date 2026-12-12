"""Check the detector against the committed captures and the lab's answer key."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "detector"), str(ROOT / "lab")]
import detect
import traffic_lab

ATTACK, BASELINE = ROOT / "captures/attack.pcap", ROOT / "captures/baseline.pcap"
TRUTH = json.loads((ROOT / "captures/attack.truth.json").read_text())["stages"]


class AttackCapture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        results = detect.analyze(ATTACK, ["LabMonitor"], extract_to=Path(cls.tmp.name))
        cls.rules = [f["rule"] for f in results]
        cls.by_rule = {f["rule"]: f["evidence"] for f in results}

    def test_each_rule_fires_once(self):
        self.assertEqual(sorted(self.rules), ["beaconing", "brute_force", "cleartext_credentials",
                                              "dns_tunnel", "port_scan"])

    def test_port_scan_covers_probed_range(self):
        # The rule groups by source IP, so the same host's ordinary HTTPS
        # connection to 18443 is counted alongside the 120 scanned ports.
        self.assertEqual(self.by_rule["port_scan"]["distinct_ports"],
                         TRUTH["port_scan"]["ports_probed"] + 1)

    def test_brute_force_counts(self):
        self.assertEqual(self.by_rule["brute_force"]["failures"], TRUTH["brute_force"]["failures"])
        self.assertTrue(self.by_rule["brute_force"]["succeeded"])

    def test_beacon_counts(self):
        self.assertEqual(self.by_rule["beaconing"]["requests"], TRUTH["beacon"]["requests"])

    def test_stolen_file_is_recovered_exactly(self):
        self.assertEqual((Path(self.tmp.name) / "dns_recovered.bin").read_text(),
                         traffic_lab.STOLEN)

    def test_password_is_never_reported(self):
        self.assertNotIn(traffic_lab.PASSWORD, json.dumps(detect.analyze(ATTACK)))


class BaselineCapture(unittest.TestCase):
    def test_health_check_is_the_only_false_positive(self):
        results = detect.analyze(BASELINE)
        self.assertEqual([f["evidence"]["user_agent"] for f in results], ["LabMonitor/2.1"])

    def test_quiet_once_monitor_is_allowed(self):
        self.assertEqual(detect.analyze(BASELINE, ["LabMonitor"]), [])


if __name__ == "__main__":
    unittest.main()
