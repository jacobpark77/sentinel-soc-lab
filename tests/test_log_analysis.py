from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from log_analysis import (  # noqa: E402
    analyze,
    detect_encoded_powershell,
    detect_failed_logon_burst,
    detect_new_admin_persistence,
    load_events,
)


class DetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events = load_events(ROOT / "sample-logs" / "security_events.csv")

    def test_password_spray_detected(self):
        findings = detect_failed_logon_burst(self.events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].entity, "203.0.113.50")

    def test_encoded_powershell_detected(self):
        findings = detect_encoded_powershell(self.events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")

    def test_new_admin_persistence_detected(self):
        findings = detect_new_admin_persistence(self.events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].entity, "svc_patch")

    def test_combined_analysis(self):
        self.assertEqual(len(analyze(self.events)), 3)


if __name__ == "__main__":
    unittest.main()
