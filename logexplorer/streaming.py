"""Batch vs streaming comparison for failed logins per event-time window.

Not a MapReduce job: it replays the raw file in arrival (line) order like a
stream processor. The watermark is the latest event time seen minus the
allowed lateness; a window is emitted once the watermark passes its end, and
an event whose window is already closed is counted as late. Duplicate
event_ids are dropped while their id is still remembered.

    python3 -m logexplorer.streaming data/sample_logs.csv
"""
import argparse
import json
from collections import Counter
from datetime import datetime, timedelta

from .common import fmt_ts, parse_raw_line, window_start


def simulate(lines, window_minutes=60, lateness_minutes=0, event_type="login_failed",
             dedupe=True):
    size = timedelta(minutes=window_minutes)
    lateness = None if lateness_minutes is None else timedelta(minutes=lateness_minutes)
    open_windows, emitted = Counter(), {}
    seen_ids = {}                       # event_id -> event time (bounded by watermark)
    max_time = watermark = None
    late, duplicates, emit_order = [], 0, []

    for line in lines:
        rec, _reason, _notes = parse_raw_line(line)
        if rec is None:
            continue
        dt = datetime.strptime(rec["timestamp"], "%Y-%m-%dT%H:%M:%S")
        if dedupe and rec["event_id"] in seen_ids:
            duplicates += 1
            continue
        ws = window_start(dt, window_minutes)
        if watermark is not None and ws + size <= watermark:
            late.append({"event_id": rec["event_id"], "timestamp": rec["timestamp"],
                         "event_type": rec["event_type"], "window": fmt_ts(ws)})
            continue
        seen_ids[rec["event_id"]] = dt
        if rec["event_type"] == event_type:
            open_windows[ws] += 1
        else:
            open_windows.setdefault(ws, 0)
        max_time = dt if max_time is None else max(max_time, dt)
        if lateness is not None:
            watermark = max_time - lateness
            for w in sorted(w for w in open_windows if w + size <= watermark):
                emitted[fmt_ts(w)] = open_windows.pop(w)
                emit_order.append(fmt_ts(w))
            # forget ids that can no longer arrive on time (bounded memory)
            for eid in [e for e, t in seen_ids.items() if t < watermark - size]:
                del seen_ids[eid]
    for w in sorted(open_windows):      # end of stream: flush what is still open
        emitted[fmt_ts(w)] = open_windows.pop(w)
    return {"window_minutes": window_minutes, "lateness_minutes": lateness_minutes,
            "dedupe": dedupe, "windows": dict(sorted(emitted.items())),
            "late_events": late, "duplicates_dropped": duplicates,
            "ids_remembered_at_end": len(seen_ids)}


def batch_counts(lines, window_minutes=60, event_type="login_failed"):
    """Reference batch answer: whole file, duplicates removed by event_id."""
    seen, counts = set(), Counter()
    for line in lines:
        rec, _, _ = parse_raw_line(line)
        if rec is None or rec["event_id"] in seen:
            continue
        seen.add(rec["event_id"])
        dt = datetime.strptime(rec["timestamp"], "%Y-%m-%dT%H:%M:%S")
        ws = fmt_ts(window_start(dt, window_minutes))
        counts[ws] += rec["event_type"] == event_type
    return dict(sorted(counts.items()))


def compare(lines, window_minutes=60):
    batch = batch_counts(lines, window_minutes)
    rows = []
    for lateness, dedupe in [(0, True), (60, True), (None, True), (None, False)]:
        r = simulate(lines, window_minutes, lateness, dedupe=dedupe)
        diff = sum(abs(r["windows"].get(w, 0) - c) for w, c in batch.items())
        rows.append({"lateness_minutes": "unbounded" if lateness is None else lateness,
                     "dedupe": dedupe, "late_events": len(r["late_events"]),
                     "late_event_ids": [e["event_id"] for e in r["late_events"]],
                     "duplicates_dropped": r["duplicates_dropped"],
                     "windows_differing_from_batch": sum(
                         1 for w, c in batch.items() if r["windows"].get(w, 0) != c),
                     "total_abs_difference": diff,
                     "ids_remembered_at_end": r["ids_remembered_at_end"]})
    return {"window_minutes": window_minutes, "batch_failed_logins": sum(batch.values()),
            "runs": rows}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("input")
    ap.add_argument("--window-minutes", type=int, default=60)
    a = ap.parse_args()
    with open(a.input) as f:
        print(json.dumps(compare(f.readlines(), a.window_minutes), indent=2))
