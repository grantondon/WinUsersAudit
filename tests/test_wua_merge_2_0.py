"""Lightweight production-aggregator regression tests (no host data)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from WUA_Merge_2_0 import (  # noqa: E402
    access_errors, datefield, duration, ipv4_config, is_access_error, read_raw,
    unescape,
)


class TestMerge20(unittest.TestCase):
    def test_unescape(self):
        self.assertEqual(unescape(r"a\tb\nc\\d"), "a\tb\nc\\d")
        with self.assertRaises(ValueError):
            unescape(r"\q")

    def test_ipv4_alignment(self):
        cfg = {
            "IPAddress": ["fe80::1", "192.0.2.10", "2001:db8::1", "198.51.100.2"],
            "IPSubnet": ["64", "255.255.255.0", "64", "255.255.255.128"],
        }
        self.assertEqual(ipv4_config(cfg), (
            "192.0.2.10, 198.51.100.2", "255.255.255.0, 255.255.255.128"))

    def test_plural_age(self):
        self.assertIn("21 день", duration(21 * 86400))
        self.assertIn("22 дня", duration(22 * 86400))
        self.assertIn("11 дней", duration(11 * 86400))

    def test_access_denied_not_process_missing(self):
        self.assertTrue(is_access_error({"code": "740", "description": ""}))
        self.assertTrue(is_access_error({"code": "-2147024891", "description": ""}))
        self.assertFalse(is_access_error({"code": "-2147217406", "description": "Not found"}))

    def test_ntp_command_access(self):
        report = {
            "errors": [],
            "sections": {"NTP": [{"commands": [{
                "line": "w32tm.exe /query /source", "exit_code": "-2147024891"}]}]},
        }
        self.assertTrue(any("NTP" in message for message in access_errors(report, None)))

    def test_parse_minimal_raw(self):
        records = [
            "WUA-RAW\t1",
            "RUN_BEGIN\tRUN1\t2026-01-01 10:00:00\t\tHOST\t2.0.0",
            "SECTION_BEGIN\ts1\tSYSTEM\tWMI\t2026-01-01 10:00:00",
            "SECTION_END\ts1\tOK_EMPTY\t0\t0\t2026-01-01 10:00:01",
            "RUN_END\tRUN1\tOK_DATA\t1\t2026-01-01 10:00:01\t3",
        ]
        raw = ("\r\n".join(records) + "\r\n").encode("utf-16")
        result = read_raw(raw)
        self.assertEqual(result["hostname"], "HOST")
        self.assertEqual(result["run_status"], "OK_DATA")
        with self.assertRaises(ValueError):
            read_raw(raw[:-2])


if __name__ == "__main__":
    unittest.main()
