"""Synthetic protocol tests; run: python -m unittest discover -s tests -v.

No live host data or legacy CSV files are used.
"""
import io
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "WUA_Merge"))
from raw_parser import (  # noqa: E402
    IncompleteRawLog, RawFormatError, escape, load_raw, parse_raw, unescape,
)


def pack(records):
    lines = ["WUA-RAW\t1"]
    for kind, *fields in records:
        lines.append("\t".join([kind, *(escape(str(x)) for x in fields)]))
    return ("\r\n".join(lines) + "\r\n").encode("utf-16")


def sample():
    items = [
        ("RUN_BEGIN", "RUN-1", "2026-01-01 12:00", "2026-01-01T09:00:00Z", "HOST", "2.0"),
        ("META", "os", "STR", "Windows XP"),
        ("SECTION_BEGIN", "s1", "USERS", "WMI", "2026-01-01 12:00"),
        ("QUERY", "s1", "q1", "WMI", r"root\cimv2", "SELECT * FROM Win32_UserAccount"),
        ("OBJECT_BEGIN", "s1", "q1", "o1", "SID-1"),
        ("VALUE", "o1", "Name", "STR", "Иван\tПетров\nтест\\"),
        ("VALUE", "o1", "NullValue", "NULL", ""),
        ("VALUE", "o1", "EmptyValue", "EMPTY", ""),
        ("VALUE", "o1", "NoValue", "MISSING", ""),
        ("VALUE", "o1", "Boolean", "BOOL", "false"),
        ("VALUE", "o1", "Zero", "INT", "0"),
        ("OBJECT_END", "o1"),
        ("SECTION_END", "s1", "OK_DATA", "1", "0", "2026-01-01 12:01"),
    ]
    items.append(("RUN_END", "RUN-1", "OK_DATA", "1", "2026-01-01 12:01", str(len(items))))
    return items


class TestRawProtocol(unittest.TestCase):
    def test_roundtrip(self):
        log = parse_raw(pack(sample()))
        self.assertEqual(log.hostname, "HOST")
        self.assertEqual(log.section_names, ("USERS",))
        values = {r.fields[1]: r.fields[3] for r in log.records if r.kind == "VALUE"}
        self.assertEqual(values["Name"], "Иван\tПетров\nтест\\")
        self.assertEqual(values["Zero"], "0")
        self.assertEqual(values["Boolean"], "false")
        self.assertEqual(values["NullValue"], "")
        self.assertEqual(load_raw(io.BytesIO(pack(sample()))).run_id, "RUN-1")

    def test_escape_roundtrip(self):
        text = "русский\t\r\n\\\x00\x1f"
        self.assertEqual(unescape(escape(text)), text)
        for payload in ("\\", "\\x", "\\uXXXX", "raw\tcharacter"):
            with self.assertRaises(RawFormatError):
                unescape(payload)

    def test_missing_finish_marker(self):
        with self.assertRaises(IncompleteRawLog):
            parse_raw(pack(sample()[:-1]))

    def test_invalid_value_type(self):
        items = sample()
        items[10] = ("VALUE", "o1", "Zero", "INT", "bad")
        with self.assertRaises(RawFormatError):
            parse_raw(pack(items))

    def test_false_cannot_replace_null(self):
        items = sample()
        items[6] = ("VALUE", "o1", "NullValue", "NULL", "false")
        with self.assertRaises(RawFormatError):
            parse_raw(pack(items))

    def test_incomplete_object(self):
        items = sample()
        items.pop(11)  # OBJECT_END
        items[-1] = ("RUN_END", "RUN-1", "OK_DATA", "1", "now", str(len(items) - 1))
        with self.assertRaises(RawFormatError):
            parse_raw(pack(items))

    def test_duplicate_object(self):
        items = sample()
        items.insert(12, ("OBJECT_BEGIN", "s1", "q1", "o1", "SID-1"))
        items[-1] = ("RUN_END", "RUN-1", "OK_DATA", "1", "now", str(len(items) - 1))
        with self.assertRaises(RawFormatError):
            parse_raw(pack(items))

    def test_wrong_section_count(self):
        items = sample()
        items[-1] = ("RUN_END", "RUN-1", "OK_DATA", "2", "now", str(len(items) - 1))
        with self.assertRaises(RawFormatError):
            parse_raw(pack(items))

    def test_invalid_encoding_and_limits(self):
        blob = pack(sample())
        with self.assertRaises(RawFormatError):
            parse_raw(blob[2:])
        with self.assertRaises(RawFormatError):
            parse_raw(blob, max_bytes=10)
        with self.assertRaises(RawFormatError):
            parse_raw(blob, max_records=2)
        with self.assertRaises(RawFormatError):
            parse_raw(blob[:-1])

    def test_command_stream(self):
        items = [
            ("RUN_BEGIN", "R2", "", "", "PC", "2.0"),
            ("SECTION_BEGIN", "s1", "NETSTAT", "COMMAND", ""),
            ("COMMAND_BEGIN", "s1", "c1", "netstat -ano", ""),
            ("COMMAND_TEXT", "c1", "combined", "0", "TCP 0.0.0.0:80"),
            ("COMMAND_TEXT", "c1", "combined", "1", "\nUDP 0.0.0.0:53"),
            ("COMMAND_END", "c1", "INT", "0", "50", "OK_DATA"),
            ("SECTION_END", "s1", "OK_DATA", "0", "0", ""),
        ]
        items.append(("RUN_END", "R2", "OK_DATA", "1", "", str(len(items))))
        self.assertEqual(parse_raw(pack(items)).section_names, ("NETSTAT",))
        items[4] = ("COMMAND_TEXT", "c1", "combined", "2", "bad")
        with self.assertRaises(RawFormatError):
            parse_raw(pack(items))


if __name__ == "__main__":
    unittest.main()
