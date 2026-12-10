"""Joins: a reduce-side join that builds one risk-profile row per host
(Job 6a) and a broadcast join that collects the events around each alert
(Job 6b)."""
import argparse
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta

from .common import Counters, parse_clean_line, read_key_groups

ALERT_TYPES = ("BURST", "FAIL_THEN_SUCCESS", "ESCALATION")


def join_map(argv):
    """Tag each input record with its source, recognised from its layout:
      A  activity   host-E<TAB>129,40,7,41,11
      L  logins     host:host-E<TAB>41<TAB>38<TAB>79<TAB>0.519
      S  severity   host:host-E<TAB>129<TAB>251<TAB>1.946<TAB>1<TAB>3
      B  alerts     BURST|FAIL_THEN_SUCCESS|ESCALATION<TAB>host-D<TAB>...
    Output: <host><TAB><TAG>|<payload>"""
    for line in sys.stdin:
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 2:
            continue
        head = parts[0]
        if head in ALERT_TYPES:
            print(f"{parts[1]}\tB|{head}")
        elif head.startswith("host:") and len(parts) == 5:
            print(f"{head[5:]}\tL|{parts[1]},{parts[2]}")
        elif head.startswith("host:") and len(parts) == 6:
            print(f"{head[5:]}\tS|{parts[3]}")
        elif ":" not in head and len(parts) == 2 and parts[1].count(",") == 4:
            print(f"{head}\tA|{parts[1]}")


def join_reduce(argv):
    """One row per host. --how left (default) keeps every host with activity
    and fills missing sides with 0; --how inner also requires login data."""
    ap = argparse.ArgumentParser(prog="join-reduce")
    ap.add_argument("--how", choices=["left", "inner"], default="left")
    args = ap.parse_args(argv)
    counters = Counters("Join")
    for host, values in read_key_groups(sys.stdin):
        act = logins = sev = None
        alerts = Counter()
        for v in values:
            tag, _, payload = v.partition("|")
            if tag == "A":
                act = [int(x) for x in payload.split(",")]
            elif tag == "L":
                logins = [int(x) for x in payload.split(",")]
            elif tag == "S":
                sev = float(payload)
            elif tag == "B":
                alerts[payload] += 1
        if act is None:
            counters.inc("unmatched_no_activity")
            continue
        if logins is None:
            counters.inc("unmatched_no_logins")
            if args.how == "inner":
                continue
            logins = [0, 0]
        total, high, malware, _failed, priv = act
        failed, success = logins
        rate = failed / (failed + success) if failed + success else 0.0
        sev_s = f"{sev:.3f}" if sev is not None else ""
        print(f"{host}\t{total}\t{high}\t{malware}\t{priv}\t{failed}\t{success}\t{rate:.3f}\t"
              f"{sev_s}\t{alerts['BURST']}\t{alerts['FAIL_THEN_SUCCESS']}\t{alerts['ESCALATION']}")
    counters.flush()


def evidence_map(argv):
    """Broadcast join: every mapper loads the small --alerts file and keeps
    each flagged user's events from --minutes before to --minutes after the
    alert. Output: <alert id>|<timestamp> -> event_id,host,type,ip,severity"""
    ap = argparse.ArgumentParser(prog="evidence-map")
    ap.add_argument("--alerts", required=True)
    ap.add_argument("--minutes", type=int, default=60)
    args = ap.parse_args(argv)
    pad = timedelta(minutes=args.minutes)

    def ts(text):
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S")

    lookup = defaultdict(list)          # user -> [(alert_id, from, to)]
    with open(args.alerts) as f:
        for line in f:
            p = line.rstrip("\n").split("\t")
            if p[0] == "BURST":
                start, end = ts(p[2]), ts(p[3])
            elif p[0] == "FAIL_THEN_SUCCESS":
                start, end = ts(p[4]), ts(p[2])
            else:
                continue
            lookup[p[1]].append((f"{p[0]}:{p[1]}:{p[2]}", start - pad, end + pad))

    for line in sys.stdin:
        rec = parse_clean_line(line)
        if rec is None:
            continue
        for alert_id, lo, hi in lookup.get(rec["user"], ()):
            if lo <= rec["dt"] <= hi:
                print(f"{alert_id}|{rec['timestamp']}\t{rec['event_id']},{rec['host']},"
                      f"{rec['event_type']},{rec['source_ip']},{rec['severity']}")
