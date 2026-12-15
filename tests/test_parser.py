"""Regression tests for the security log parser."""

import unittest

from parser import (
    LogEntry,
    classify_log_entry,
    detect_brute_force,
    extract_ip_address,
    extract_timestamp,
    extract_username,
    parse_line,
)


class ParserTests(unittest.TestCase):
    def test_extracts_supported_timestamp(self):
        self.assertEqual(
            extract_timestamp("2025-01-15 10:30:45 sshd: Failed password"),
            "2025-01-15 10:30:45",
        )

    def test_extracts_valid_ipv4_and_rejects_invalid(self):
        self.assertEqual(extract_ip_address("Failed login from 192.168.1.25"), "192.168.1.25")
        self.assertEqual(extract_ip_address("Invalid address 999.1.1.1"), "")

    def test_extracts_username(self):
        self.assertEqual(extract_username("Failed password for user alice"), "alice")

    def test_classifies_critical_event(self):
        result = classify_log_entry("CRITICAL malware detected")
        self.assertEqual(result[:3], ("CRITICAL", "critical_event", True))

    def test_classifies_failed_login_as_suspicious(self):
        result = classify_log_entry("Failed password for user alice")
        self.assertEqual(result[:3], ("WARNING", "failed_login", True))

    def test_parse_line_skips_blank_input(self):
        self.assertIsNone(parse_line("   "))

    def test_parse_line_populates_metadata(self):
        entry = parse_line(
            "2025-01-15 10:30:45 Failed password for user alice from 10.0.0.8",
            line_number=7,
            source_file="/tmp/auth.log",
        )
        self.assertIsInstance(entry, LogEntry)
        self.assertEqual(entry.line_number, 7)
        self.assertEqual(entry.username, "alice")
        self.assertEqual(entry.ip_address, "10.0.0.8")
        self.assertTrue(entry.is_suspicious)

    def test_brute_force_threshold_is_inclusive(self):
        entries = [
            parse_line("Failed password for user bob from 203.0.113.9")
            for _ in range(5)
        ]
        self.assertEqual(detect_brute_force(entries, threshold=5), {"203.0.113.9": 5})


if __name__ == "__main__":
    unittest.main()
