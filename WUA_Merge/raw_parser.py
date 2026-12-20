"""Experimental strict reader for WinUsersAudit 2.x WUA-RAW/1.

This is a protocol prototype, NOT the production WUA_Merge 2.0 converter.
The format is still under review in docs/RAW_LOG_FORMAT.md.
No Windows dependency: runs only on the analyst's machine.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import BinaryIO


MAGIC = ("WUA-RAW", "1")
RECORD_WIDTHS = {
    "RUN_BEGIN": 5,
    "META": 3,
    "SECTION_BEGIN": 4,
    "QUERY": 5,
    "OBJECT_BEGIN": 4,
    "VALUE": 4,
    "ARRAY_INFO": 3,
    "ARRAY_ITEM": 5,
    "OBJECT_END": 1,
    "COMMAND_BEGIN": 4,
    "COMMAND_TEXT": 4,
    "COMMAND_END": 5,
    "ERROR": 8,
    "EVENT": 4,
    "SECTION_END": 5,
    "RUN_END": 5,
}
END_STATUSES = {"OK_DATA", "OK_EMPTY", "PARTIAL", "ERROR", "UNSUPPORTED", "TIMEOUT"}
VALUE_TYPES = {"STR", "BOOL", "INT", "FLOAT", "DATE", "NULL", "EMPTY",
               "MISSING", "ERROR", "ARRAY", "BYTES"}
TEXT_ESCAPE = {"t": "\t", "r": "\r", "n": "\n", "\\": "\\"}
INT_RE = re.compile(r"-?(?:0|[1-9][0-9]*)\Z")
FLOAT_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?\Z")
HEX4_RE = re.compile("[0-9A-Fa-f]{4}\\Z")


class RawFormatError(ValueError):
    """Invalid or inconsistent RAW record."""


class IncompleteRawLog(RawFormatError):
    """A journal ends before RUN_END or has an open structure."""


@dataclass(frozen=True)
class RawRecord:
    kind: str
    fields: tuple[str, ...]
    line: int


@dataclass(frozen=True)
class RawLog:
    run_id: str
    hostname: str
    records: tuple[RawRecord, ...]
    section_names: tuple[str, ...]


def unescape(value: str) -> str:
    """Decode escaping in one pass. Unknown/truncated escapes are invalid."""
    result = []
    i = 0
    while i < len(value):
        ch = value[i]
        if ch != "\\":
            if ord(ch) < 32:
                raise RawFormatError("unescaped control character")
            result.append(ch)
            i += 1
            continue
        i += 1
        if i >= len(value):
            raise RawFormatError("trailing backslash")
        token = value[i]
        if token in TEXT_ESCAPE:
            result.append(TEXT_ESCAPE[token])
            i += 1
        elif token == "u":
            digits = value[i + 1:i + 5]
            if not HEX4_RE.fullmatch(digits):
                raise RawFormatError("bad \\uXXXX escape")
            result.append(chr(int(digits, 16)))
            i += 5
        else:
            raise RawFormatError("unknown escape: " + token)
    return "".join(result)


def escape(value: str) -> str:
    """Reference encoder for synthetic fixtures (not a VBScript encoder)."""
    out = []
    for ch in value:
        if ch == "\\":
            out.append("\\\\")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\n":
            out.append("\\n")
        elif ord(ch) < 32:
            out.append("\\u%04X" % ord(ch))
        else:
            out.append(ch)
    return "".join(out)


def validate_value(kind: str, payload: str) -> None:
    if kind not in VALUE_TYPES:
        raise RawFormatError("unsupported value type " + kind)
    if kind in {"NULL", "EMPTY", "MISSING", "ERROR", "ARRAY"} and payload != "":
        raise RawFormatError(kind + " must have an empty payload")
    if kind == "BOOL" and payload not in {"true", "false"}:
        raise RawFormatError("invalid BOOL payload")
    if kind == "INT" and not INT_RE.fullmatch(payload):
        raise RawFormatError("invalid INT payload")
    if kind == "FLOAT" and not FLOAT_RE.fullmatch(payload):
        raise RawFormatError("invalid FLOAT payload")
    # DATE/BYTES are intentionally not interpreted before their wire encoding
    # is finalized. This is a structure validator, not a fully typed decoder.


def parse_raw(data: bytes, *, max_bytes: int = 64 * 1024 * 1024,
              max_records: int = 500_000, max_line_chars: int = 131_072) -> RawLog:
    """Parse UTF-16 LE WUA-RAW/1, rejecting corrupt and incomplete records."""
    if len(data) > max_bytes:
        raise RawFormatError("RAW exceeds size limit")
    if not data.startswith(b"\xff\xfe"):
        raise RawFormatError("missing UTF-16 LE BOM")
    if len(data) % 2:
        raise RawFormatError("odd UTF-16 byte length")
    try:
        text = data[2:].decode("utf-16-le", errors="strict")
    except UnicodeError as exc:
        raise RawFormatError("invalid UTF-16") from exc
    if not text.endswith("\r\n"):
        raise IncompleteRawLog("journal lacks final CRLF")
    lines = text[:-2].split("\r\n")
    if not lines or lines[0].split("\t") != list(MAGIC):
        raise RawFormatError("unsupported RAW magic/version")
    if len(lines) - 1 > max_records:
        raise RawFormatError("too many records")

    records: list[RawRecord] = []
    run_id = ""
    hostname = ""
    started = False
    finished = False
    active_section: str | None = None
    section_names: list[str] = []
    section_ids: set[str] = set()
    queries: set[str] = set()
    objects: set[str] = set()
    seen_objects: set[str] = set()
    commands: set[str] = set()
    seen_commands: set[str] = set()
    object_count = 0
    error_count = 0
    chunk_counts: dict[tuple[str, str], int] = {}
    section_ends = 0
    record_count = 0

    for line_no, line in enumerate(lines[1:], start=2):
        if len(line) > max_line_chars:
            raise RawFormatError(f"line {line_no}: line too long")
        cells = line.split("\t")
        kind = cells[0]
        if kind not in RECORD_WIDTHS or len(cells) != RECORD_WIDTHS[kind] + 1:
            raise RawFormatError(f"line {line_no}: unknown type or bad field count: {kind}")
        try:
            fields = tuple(unescape(cell) for cell in cells[1:])
        except RawFormatError as exc:
            raise RawFormatError(f"line {line_no}: {exc}") from exc
        if finished:
            raise RawFormatError(f"line {line_no}: trailing record after RUN_END")
        if not started and kind != "RUN_BEGIN":
            raise RawFormatError("first record must be RUN_BEGIN")
        if kind == "RUN_BEGIN":
            if started or not fields[0] or not fields[3]:
                raise RawFormatError("duplicate or invalid RUN_BEGIN")
            started = True
            run_id, _, _, hostname, _ = fields
        elif kind == "SECTION_BEGIN":
            sec_id, sec_name, _, _ = fields
            if active_section is not None or not sec_id or sec_id in section_ids:
                raise RawFormatError("nested or repeated section")
            active_section = sec_id
            section_ids.add(sec_id)
            section_names.append(sec_name)
            queries = set()
            object_count = 0
            error_count = 0
        elif kind == "QUERY":
            sec_id, query_id, _, _, _ = fields
            if sec_id != active_section or not query_id or query_id in queries:
                raise RawFormatError("orphaned or repeated QUERY")
            queries.add(query_id)
        elif kind == "OBJECT_BEGIN":
            sec_id, query_id, obj_id, _ = fields
            if sec_id != active_section or query_id not in queries:
                raise RawFormatError("orphaned OBJECT_BEGIN")
            if obj_id in seen_objects or not obj_id or objects:
                raise RawFormatError("duplicate or nested object")
            seen_objects.add(obj_id)
            objects.add(obj_id)
        elif kind == "VALUE":
            obj_id, _, value_type, payload = fields
            if obj_id not in objects:
                raise RawFormatError("VALUE outside its object")
            validate_value(value_type, payload)
        elif kind == "ARRAY_INFO":
            obj_id, _, _ = fields
            if obj_id not in objects:
                raise RawFormatError("ARRAY_INFO outside its object")
        elif kind == "ARRAY_ITEM":
            obj_id, _, _, value_type, payload = fields
            if obj_id not in objects:
                raise RawFormatError("ARRAY_ITEM outside its object")
            validate_value(value_type, payload)
        elif kind == "OBJECT_END":
            if fields[0] not in objects:
                raise RawFormatError("OBJECT_END without matching object")
            objects.remove(fields[0])
            object_count += 1
        elif kind == "COMMAND_BEGIN":
            sec_id, cmd_id, _, _ = fields
            if sec_id != active_section or not cmd_id or cmd_id in seen_commands:
                raise RawFormatError("orphaned or repeated COMMAND_BEGIN")
            seen_commands.add(cmd_id)
            commands.add(cmd_id)
        elif kind == "COMMAND_TEXT":
            cmd_id, stream, index, _ = fields
            if cmd_id not in commands or stream not in {"stdout", "stderr", "combined"}:
                raise RawFormatError("orphaned COMMAND_TEXT or bad stream")
            k = (cmd_id, stream)
            try:
                n = int(index)
            except ValueError as exc:
                raise RawFormatError("invalid chunk index") from exc
            if n != chunk_counts.get(k, 0) or str(n) != index:
                raise RawFormatError("non-sequential chunk index")
            chunk_counts[k] = n + 1
        elif kind == "COMMAND_END":
            cmd_id, exit_type, exit_code, duration, status = fields
            if cmd_id not in commands:
                raise RawFormatError("COMMAND_END without COMMAND_BEGIN")
            if exit_type not in {"INT", "MISSING"}:
                raise RawFormatError("invalid command exit type")
            if exit_type == "MISSING" and exit_code != "":
                raise RawFormatError("MISSING exit must be empty")
            if exit_type == "INT" and not INT_RE.fullmatch(exit_code):
                raise RawFormatError("invalid command exit")
            if not duration.isdecimal() or status not in END_STATUSES:
                raise RawFormatError("invalid command duration/status")
            commands.remove(cmd_id)
        elif kind == "ERROR":
            if fields[0] != active_section:
                raise RawFormatError("ERROR outside section")
            error_count += 1
        elif kind == "EVENT":
            if fields[0] != active_section:
                raise RawFormatError("EVENT outside section")
        elif kind == "META":
            validate_value(fields[1], fields[2])
        elif kind == "SECTION_END":
            sec_id, status, objects_str, errors_str, _ = fields
            if sec_id != active_section or objects or commands:
                raise RawFormatError("SECTION_END with open structures or wrong section")
            if status not in END_STATUSES:
                raise RawFormatError("invalid section status")
            if not objects_str.isdecimal() or int(objects_str) != object_count:
                raise RawFormatError("section object count mismatch")
            if not errors_str.isdecimal() or int(errors_str) != error_count:
                raise RawFormatError("section error count mismatch")
            active_section = None
            section_ends += 1
        elif kind == "RUN_END":
            got_id, status, count_sections, _, count_records = fields
            if active_section is not None or objects or commands or got_id != run_id:
                raise RawFormatError("RUN_END with open structures or different run_id")
            if status not in END_STATUSES:
                raise RawFormatError("invalid RUN_END status")
            if not count_sections.isdecimal() or int(count_sections) != section_ends:
                raise RawFormatError("run section count mismatch")
            if not count_records.isdecimal() or int(count_records) != record_count:
                raise RawFormatError("run record count mismatch")
            finished = True
        records.append(RawRecord(kind, fields, line_no))
        if kind != "RUN_END":
            record_count += 1

    if not finished:
        raise IncompleteRawLog("missing RUN_END")
    return RawLog(run_id, hostname, tuple(records), tuple(section_names))


def load_raw(stream: BinaryIO, *, max_bytes: int = 64 * 1024 * 1024) -> RawLog:
    """Bounded read; suitable for already-validated ZIP member streams."""
    data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise RawFormatError("RAW exceeds size limit")
    return parse_raw(data, max_bytes=max_bytes)
