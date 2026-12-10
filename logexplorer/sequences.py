"""Time-based jobs: tumbling and hopping windows (Job 4a), sliding-window
alerts with a secondary sort (Job 4b) and session windows (Job 4c)."""
import argparse
import sys
from collections import Counter, deque
from datetime import datetime, timedelta

from .common import UNKNOWN, Counters, fmt_ts, parse_clean_line, window_start


def _parse_ts(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S")


def window_map(argv):
    """Job 4a: <window_start>[|<entity>]|<event_type> -> 1 (reduce with `sum`).
    Windows are [start, start + size). With --hop-minutes smaller than the
    size, windows overlap and an event is emitted once per window."""
    ap = argparse.ArgumentParser(prog="window-map")
    ap.add_argument("--window-minutes", type=int, default=360)
    ap.add_argument("--hop-minutes", type=int, default=0)
    ap.add_argument("--event-type", default="")
    ap.add_argument("--group", choices=["", "host", "user"], default="")
    args = ap.parse_args(argv)
    size = timedelta(minutes=args.window_minutes)
    hop_min = args.hop_minutes or args.window_minutes
    if args.window_minutes % hop_min:
        sys.exit("window size must be a multiple of the hop")
    hop = timedelta(minutes=hop_min)
    counters = Counters("Job4a")
    for line in sys.stdin:
        rec = parse_clean_line(line)
        if rec is None:
            counters.inc("skipped_non_clean")
            continue
        if args.event_type and rec["event_type"] != args.event_type:
            continue
        # latest window start <= t, then step back while the window still covers t
        start = window_start(rec["dt"], hop_min)
        entity = f"|{rec[args.group]}" if args.group else ""
        while start + size > rec["dt"]:
            print(f"{fmt_ts(start)}{entity}|{rec['event_type']}\t1")
            start -= hop
    counters.flush()


def seq_map(argv):
    """Jobs 4b/4c: <entity>|<timestamp> -> <event_type>,<host>,<event_id>.
    Partitioning on the first key field only sends all of an entity's events
    to one reducer, sorted by time (secondary sort). 'unknown' is skipped."""
    ap = argparse.ArgumentParser(prog="seq-map")
    ap.add_argument("--entity", choices=["user", "host", "source_ip"], default="user")
    args = ap.parse_args(argv)
    counters = Counters("Job4b")
    for line in sys.stdin:
        rec = parse_clean_line(line)
        if rec is None:
            counters.inc("skipped_non_clean")
            continue
        entity = rec[args.entity]
        if entity == UNKNOWN:
            counters.inc("skipped_unknown_entity")
            continue
        print(f"{entity}|{rec['timestamp']}\t{rec['event_type']},{rec['host']},{rec['event_id']}")
    counters.flush()


def _sorted_events(stream):
    """Yield (entity, time, value) from sorted seq-map output."""
    for line in stream:
        line = line.rstrip("\n")
        if not line:
            continue
        key, _, value = line.partition("\t")
        entity, _, ts_text = key.rpartition("|")
        try:
            yield entity, _parse_ts(ts_text), value
        except ValueError:
            continue


class _AlertState:
    """One entity's sliding window of failed logins."""

    def __init__(self, name, window, threshold, min_fails):
        self.name, self.window = name, window
        self.threshold, self.min_fails = threshold, min_fails
        self.fails = deque()          # times of failed logins in the window
        self.burst = None             # [start, end, peak, n_fails]
        self.prev_type = None
        self.transitions = Counter()
        self.last_fts = None          # time of the latest FAIL_THEN_SUCCESS

    def close_burst(self):
        if self.burst:
            s, e, peak, n = self.burst
            print(f"BURST\t{self.name}\t{fmt_ts(s)}\t{fmt_ts(e)}\t{peak}\t{n}")
            self.burst = None

    def add(self, ts, event_type, host):
        # drop failures that slid out of the window, which is (ts - W, ts]
        while self.fails and ts - self.fails[0] >= self.window:
            self.fails.popleft()
        if event_type == "login_failed":
            self.fails.append(ts)
            n = len(self.fails)
            if n >= self.threshold:
                if self.burst is None:
                    self.burst = [self.fails[0], ts, n, n]
                else:
                    self.burst[1] = ts
                    self.burst[2] = max(self.burst[2], n)
                    self.burst[3] += 1
            else:
                self.close_burst()
        elif event_type == "login_success" and len(self.fails) >= self.min_fails:
            print(f"FAIL_THEN_SUCCESS\t{self.name}\t{fmt_ts(ts)}\t"
                  f"{len(self.fails)}\t{fmt_ts(self.fails[0])}\t{host}")
            self.last_fts = ts
        elif (event_type == "privilege_change" and self.last_fts is not None
              and ts - self.last_fts < self.window):
            print(f"ESCALATION\t{self.name}\t{fmt_ts(self.last_fts)}\t{fmt_ts(ts)}\t{host}")
            self.last_fts = None      # report each suspicious login once
        if self.prev_type is not None:
            self.transitions[f"{self.prev_type}>{event_type}"] += 1
        self.prev_type = event_type

    def finish(self):
        self.close_burst()
        for pair, n in sorted(self.transitions.items()):
            print(f"TRANSITION\t{self.name}\t{pair}\t{n}")


def alerts_reduce(argv):
    """Job 4b reducer. Reads each entity's events in time order and emits:
      BURST              >= --threshold failed logins within --window-minutes
      FAIL_THEN_SUCCESS  a success after >= --min-fails failures in the window
      ESCALATION         a privilege change within the window after FAIL_THEN_SUCCESS
      TRANSITION         counts of consecutive event-type pairs (A>B)"""
    ap = argparse.ArgumentParser(prog="alerts-reduce")
    ap.add_argument("--window-minutes", type=int, default=60)
    ap.add_argument("--threshold", type=int, default=3)
    ap.add_argument("--min-fails", type=int, default=2)
    args = ap.parse_args(argv)
    window = timedelta(minutes=args.window_minutes)
    state = None
    for entity, ts, value in _sorted_events(sys.stdin):
        try:
            event_type, host, _event_id = value.split(",")
        except ValueError:
            continue
        if state is None or entity != state.name:
            if state is not None:
                state.finish()
            state = _AlertState(entity, window, args.threshold, args.min_fails)
        state.add(ts, event_type, host)
    if state is not None:
        state.finish()


def session_reduce(argv):
    """Job 4c reducer: a new session starts after a gap of more than
    --gap-minutes.
    --emit sessions: SESSION, entity, start, end, minutes, events, failed, types
    --emit baskets:  <entity>|<start> -> distinct event types of the session"""
    ap = argparse.ArgumentParser(prog="session-reduce")
    ap.add_argument("--gap-minutes", type=int, default=90)
    ap.add_argument("--emit", choices=["sessions", "baskets"], default="sessions")
    args = ap.parse_args(argv)
    gap = timedelta(minutes=args.gap_minutes)

    def flush(entity, events):
        start, end = events[0][0], events[-1][0]
        types = ",".join(sorted({e[1] for e in events}))
        if args.emit == "baskets":
            print(f"{entity}|{fmt_ts(start)}\t{types}")
        else:
            failed = sum(1 for e in events if e[1] == "login_failed")
            minutes = int((end - start).total_seconds() // 60)
            print(f"SESSION\t{entity}\t{fmt_ts(start)}\t{fmt_ts(end)}\t{minutes}\t"
                  f"{len(events)}\t{failed}\t{types}")

    current, events = None, []
    for entity, ts, value in _sorted_events(sys.stdin):
        if entity != current or (events and ts - events[-1][0] > gap):
            if events:
                flush(current, events)
            current, events = entity, []
        events.append((ts, value.split(",")[0]))
    if events:
        flush(current, events)
