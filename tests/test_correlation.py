"""Tests for explainable multi-event security correlation."""

import unittest

from correlation import correlate_incidents
from parser import parse_line


class CorrelationTests(unittest.TestCase):
    def test_detects_failed_login_burst(self):
        entries = [
            parse_line(
                f"2025-01-15 10:30:{i:02d} Failed password for user alice from 203.0.113.10",
                line_number=i + 1,
            )
            for i in range(5)
        ]
        findings = correlate_incidents(entries)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "MEDIUM")
        self.assertIn("T1110", findings[0].mitre_techniques)
        self.assertEqual(findings[0].risk_score, 45)

    def test_detects_success_after_failed_login_burst(self):
        entries = [
            parse_line(f"Failed password for user alice from 203.0.113.11", line_number=i)
            for i in range(1, 6)
        ]
        entries.append(
            parse_line(
                "Accepted password for user alice from 203.0.113.11",
                line_number=6,
            )
        )
        finding = correlate_incidents(entries)[0]
        self.assertEqual(finding.risk_score, 85)
        self.assertEqual(finding.severity, "CRITICAL")
        self.assertIn("T1078", finding.mitre_techniques)

    def test_detects_privilege_escalation(self):
        entries = [
            parse_line("sudo: alice : COMMAND=/usr/bin/id from 192.0.2.8", line_number=9)
        ]
        finding = correlate_incidents(entries)[0]
        self.assertEqual(finding.finding_type, "privilege_escalation")
        self.assertIn("T1548", finding.mitre_techniques)

    def test_detects_repeated_web_probe_indicators(self):
        paths = ["/.env", "/wp-admin", "/../../etc/passwd", "/phpmyadmin", "union select"]
        entries = [
            parse_line(f"GET {path} from 198.51.100.7", line_number=i)
            for i, path in enumerate(paths, 1)
        ]
        finding = correlate_incidents(entries)[0]
        self.assertEqual(finding.finding_type, "web_attack_probe")
        self.assertIn("T1190", finding.mitre_techniques)

    def test_does_not_alert_below_threshold(self):
        entries = [
            parse_line("Failed password for user alice from 203.0.113.12")
            for _ in range(4)
        ]
        self.assertEqual(correlate_incidents(entries), [])

    def test_rejects_non_positive_thresholds(self):
        with self.assertRaises(ValueError):
            correlate_incidents([], failed_login_threshold=0)

    def test_finding_is_json_serializable(self):
        entries = [
            parse_line("Failed password for user alice from 203.0.113.13")
            for _ in range(5)
        ]
        finding = correlate_incidents(entries)[0].to_dict()
        self.assertIsInstance(finding["evidence"], list)
        self.assertIsInstance(finding["mitre_techniques"], list)


if __name__ == "__main__":
    unittest.main()
