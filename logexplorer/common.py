"""Shared parsing and validation helpers used by every job.

Two record formats are used:
  RAW   - one line of the original CSV (read by Job 0)
  CLEAN - one tab-separated line written by Job 0 and read by every other job:
          event_id, timestamp, host, user, event_type, source_ip, severity

Data-quality counts are reported on stderr in Hadoop Streaming's counter
format: "reporter:counter:<group>,<name>,<amount>".
"""
import argparse
import csv
import ipaddress
import sys
from collections import Counter
from datetime import datetime, timedelta

RAW_FIELDS = ["event_id", "timestamp", "host", "user",
              "event_type", "source_ip", "severity"]
EVENT_TYPES = {"login_failed", "login_success", "file_access",
               "malware_alert", "privilege_change"}
SEVERITIES = {"low", "medium", "high"}
UNKNOWN = "unknown"
COUNTER_GROUP = "DataQuality"


class Counters:
    """Collects counts in memory and flushes them once, in Hadoop format."""

    def __init__(self, group=COUNTER_GROUP):
        self.group = group
        self.c = Counter()

    def inc(self, name, amount=1):
        self.c[name] += amount

    def flush(self):
        for name, amount in sorted(self.c.items()):
            print(f"reporter:counter:{self.group},{name},{amount}", file=sys.stderr)


def _clean_text(value):
    """Strip whitespace and remove characters that would break TSV output."""
    return value.replace("\t", " ").replace("\r", " ").replace("\n", " ").strip()


def parse_raw_line(line):
    """Parse and validate one raw CSV line.

    Returns (record, None, notes) on success, or (None, reason, notes) on
    rejection. `record` is a dict with normalised values. `notes` lists
    non-fatal fixes (e.g. a missing user filled with "unknown").

    Policy:
      * Fields used as grouping keys in most jobs (timestamp, host,
        event_type, severity) must be valid, otherwise the row is rejected.
      * `user` and `source_ip` are only keys in some jobs, so a missing or
        invalid value is replaced with "unknown" and the row is kept. Jobs
        keyed by user skip "unknown" rows.
    """
    notes = []
    stripped = line.strip().lstrip("﻿")
    if not stripped:
        return None, "blank_line", notes
    try:
        fields = next(csv.reader([stripped]))
    except csv.Error:
        return None, "csv_parse_error", notes
    if fields and fields[0].strip().lower() == "event_id":
        return None, "header", notes
    if len(fields) != len(RAW_FIELDS):
        return None, "wrong_field_count", notes
    fields = [_clean_text(f) for f in fields]
    event_id, ts, host, user, event_type, ip, severity = fields

    if not event_id.isdigit():
        return None, "bad_event_id", notes
    try:
        ts_parsed = datetime.fromisoformat(ts)
    except ValueError:
        return None, "bad_timestamp", notes
    if not host:
        return None, "missing_host", notes
    event_type = event_type.lower()
    if event_type not in EVENT_TYPES:
        return None, "unknown_event_type", notes
    severity = severity.lower()
    if severity not in SEVERITIES:
        return None, "invalid_severity", notes

    user = user.lower()
    if not user:
        user = UNKNOWN
        notes.append("missing_user_filled")
    try:
        ip = str(ipaddress.IPv4Address(ip))
    except ValueError:
        ip = UNKNOWN
        notes.append("bad_ip_filled")

    record = {
        "event_id": int(event_id),
        "timestamp": ts_parsed.strftime("%Y-%m-%dT%H:%M:%S"),
        "host": host,
        "user": user,
        "event_type": event_type,
        "source_ip": ip,
        "severity": severity,
    }
    return record, None, notes


def record_to_tsv(record):
    return "\t".join(str(record[f]) for f in RAW_FIELDS)


def parse_clean_line(line):
    """Parse one CLEAN (tab-separated) line. Returns a dict or None."""
    parts = line.rstrip("\n").split("\t")
    if len(parts) != len(RAW_FIELDS) or parts[0] == "REJECT":
        return None
    rec = dict(zip(RAW_FIELDS, parts))
    try:
        rec["event_id"] = int(rec["event_id"])
        rec["dt"] = datetime.strptime(rec["timestamp"], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None
    return rec


def window_start(dt, minutes, origin=datetime(1970, 1, 1)):
    """Start of the tumbling window that contains dt.

    Windows are [start, start + minutes): the start is included and the end
    is excluded, so an event exactly on a boundary goes to the later window.
    """
    size = timedelta(minutes=minutes)
    n = (dt - origin) // size
    return origin + n * size


def fmt_ts(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S")


def read_key_groups(stream, sep="\t"):
    """Yield (key, [values...]) from sorted 'key<TAB>value' lines.

    Mirrors the classic streaming-reducer pattern: Hadoop delivers lines
    sorted by key, so a key's values are contiguous.
    """
    current_key, values = None, []
    for line in stream:
        line = line.rstrip("\n")
        if not line:
            continue
        key, _, value = line.partition(sep)
        if key != current_key:
            if current_key is not None:
                yield current_key, values
            current_key, values = key, []
        values.append(value)
    if current_key is not None:
        yield current_key, values


def positive_int(text):
    """argparse type for options such as --k that must be at least 1."""
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected a whole number, got {text!r}")
    if value < 1:
        raise argparse.ArgumentTypeError(f"must be at least 1, got {value}")
    return value
