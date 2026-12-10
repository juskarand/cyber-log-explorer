"""Counting jobs: event counts (Job 1), logins (Job 2), host activity and
Top-K (Job 3), Top-K per user (Job 3b) and severity statistics (Job 7).

Every mapper reads clean records and writes key<TAB>value lines; `sum` adds
comma-separated vectors element by element and is used both as a combiner
and as a reducer.
"""
import argparse
import heapq
import sys
import zlib
from itertools import groupby

from .common import UNKNOWN, Counters, parse_clean_line, positive_int, read_key_groups

SCORE = {"low": 1, "medium": 2, "high": 3}


def _clean_records(counters):
    for line in sys.stdin:
        rec = parse_clean_line(line)
        if rec is None:
            counters.inc("skipped_non_clean")
            continue
        yield rec


def sum_reduce(argv):
    """key<TAB>v1,...,vn -> key<TAB>sum1,...,sumn. Element-wise addition is
    associative and commutative, so it is safe as a combiner. Malformed values
    are skipped and counted."""
    counters = Counters("SumReducer")
    for key, values in read_key_groups(sys.stdin):
        total = None
        for v in values:
            try:
                nums = [int(x) for x in v.split(",")]
            except ValueError:
                counters.inc("bad_value_skipped")
                continue
            if total is None:
                total = nums
            elif len(nums) != len(total):
                counters.inc("bad_value_skipped")
            else:
                total = [a + b for a, b in zip(total, nums)]
        if total is not None:
            print(f"{key}\t{','.join(map(str, total))}")
    counters.flush()


def events_map(argv):
    """Job 1: event_type|severity -> 1 (default) or host|event_type -> 1."""
    ap = argparse.ArgumentParser(prog="events-map")
    ap.add_argument("--key", choices=["event_severity", "host_event"], default="event_severity")
    args = ap.parse_args(argv)
    counters = Counters("Job1")
    for rec in _clean_records(counters):
        if args.key == "event_severity":
            print(f"{rec['event_type']}|{rec['severity']}\t1")
        else:
            print(f"{rec['host']}|{rec['event_type']}\t1")
    counters.flush()


def logins_map(argv):
    """Job 2: user:<u>, host:<h> and ip:<ip> -> "1,0" (failed) or "0,1"
    (success). Other event types never enter the shuffle."""
    counters = Counters("Job2")
    for rec in _clean_records(counters):
        if rec["event_type"] == "login_failed":
            value = "1,0"
        elif rec["event_type"] == "login_success":
            value = "0,1"
        else:
            continue
        for dim, label in (("user", "user"), ("host", "host"), ("source_ip", "ip")):
            print(f"{label}:{rec[dim]}\t{value}")
    counters.flush()


def logins_reduce(argv):
    """Job 2 reducer: key<TAB>failed<TAB>success<TAB>attempts<TAB>rate.
    The rate is computed once here, because rates cannot be combined."""
    for key, values in read_key_groups(sys.stdin):
        failed = success = 0
        for v in values:
            f, s = (int(x) for x in v.split(","))
            failed += f
            success += s
        attempts = failed + success
        rate = failed / attempts if attempts else 0.0
        print(f"{key}\t{failed}\t{success}\t{attempts}\t{rate:.3f}")


def stats_map(argv):
    """Job 7: <group>:<name> -> sum,count,min,max of the severity score
    (low = 1, medium = 2, high = 3) for each --group."""
    ap = argparse.ArgumentParser(prog="stats-map")
    ap.add_argument("--group", action="append", default=None,
                    choices=["host", "user", "event_type"])
    args = ap.parse_args(argv)
    groups = args.group or ["host"]
    counters = Counters("Job7")
    for rec in _clean_records(counters):
        s = SCORE[rec["severity"]]
        for g in groups:
            print(f"{g}:{rec[g]}\t{s},1,{s},{s}")
    counters.flush()


def stats_reduce(argv):
    """Merge (sum, count, min, max). Without --final the output has the input
    format, so it is safe as a combiner; with --final it is
    key<TAB>count<TAB>sum<TAB>mean<TAB>min<TAB>max."""
    ap = argparse.ArgumentParser(prog="stats-reduce")
    ap.add_argument("--final", action="store_true")
    args = ap.parse_args(argv)
    counters = Counters("Job7")

    def fmt(x):
        return str(int(x)) if float(x).is_integer() else f"{x:.3f}"

    for key, values in read_key_groups(sys.stdin):
        tot = cnt = 0
        lo = hi = None
        for v in values:
            try:
                s, c, mn, mx = (float(x) for x in v.split(","))
            except ValueError:
                counters.inc("bad_value_skipped")
                continue
            tot += s
            cnt += c
            lo = mn if lo is None else min(lo, mn)
            hi = mx if hi is None else max(hi, mx)
        if not cnt:
            continue
        if args.final:
            print(f"{key}\t{fmt(cnt)}\t{fmt(tot)}\t{tot / cnt:.3f}\t{fmt(lo)}\t{fmt(hi)}")
        else:
            print(f"{key}\t{fmt(tot)},{fmt(cnt)},{fmt(lo)},{fmt(hi)}")
    counters.flush()


def activity_map(argv):
    """Job 3 stage 1: host -> total,high_severity,malware,failed_logins,
    privilege_changes. --salt N splits each host key into N sub-keys for the
    skew experiment; `unsalt-map` + `sum` merge the partial sums."""
    ap = argparse.ArgumentParser(prog="activity-map")
    ap.add_argument("--salt", type=int, default=0)
    args = ap.parse_args(argv)
    counters = Counters("Job3")
    for rec in _clean_records(counters):
        et = rec["event_type"]
        vec = [1, int(rec["severity"] == "high"), int(et == "malware_alert"),
               int(et == "login_failed"), int(et == "privilege_change")]
        key = rec["host"]
        if args.salt > 1:
            # deterministic salt from the event id, so reruns give identical output
            key = f"{key}#{zlib.crc32(str(rec['event_id']).encode()) % args.salt}"
        print(f"{key}\t{','.join(map(str, vec))}")
    counters.flush()


def unsalt_map(argv):
    """Second stage of salted aggregation: strip '#n' so partial sums merge."""
    for line in sys.stdin:
        line = line.rstrip("\n")
        if line:
            key, _, value = line.partition("\t")
            print(f"{key.rsplit('#', 1)[0]}\t{value}")


class _Ranked:
    """Min-heap order: the 'smallest' item is the weakest one (lower count,
    or the same count with a later name alphabetically)."""
    __slots__ = ("count", "name")

    def __init__(self, count, name):
        self.count, self.name = count, name

    def __lt__(self, other):
        if self.count != other.count:
            return self.count < other.count
        return self.name > other.name


def _number(text):
    value = float(text)
    return int(value) if value.is_integer() else value


def topk_map(argv):
    """Top-K stage 2 mapper: keep a local Top-K of global totals in a bounded
    min-heap. --col picks which number after the key to rank by; --prefix
    picks the keys. Output: topk<TAB>count<TAB>name (all to one reducer)."""
    ap = argparse.ArgumentParser(prog="topk-map")
    ap.add_argument("--k", type=positive_int, default=3)
    ap.add_argument("--col", type=int, default=0)
    ap.add_argument("--prefix", default="")
    args = ap.parse_args(argv)
    heap = []
    for line in sys.stdin:
        line = line.rstrip("\n")
        if not line:
            continue
        key, _, rest = line.partition("\t")
        if not key.startswith(args.prefix):
            continue
        try:
            count = _number(rest.replace("\t", ",").split(",")[args.col])
        except (IndexError, ValueError):
            continue
        item = _Ranked(count, key[len(args.prefix):])
        if len(heap) < args.k:
            heapq.heappush(heap, item)
        elif heap[0] < item:
            heapq.heapreplace(heap, item)
    for item in heap:
        print(f"topk\t{item.count}\t{item.name}")


def topk_reduce(argv):
    """Top-K stage 2 reducer: merge candidates, ties alphabetical.
    Output: rank<TAB>name<TAB>count."""
    ap = argparse.ArgumentParser(prog="topk-reduce")
    ap.add_argument("--k", type=positive_int, default=3)
    args = ap.parse_args(argv)
    cands = []
    for line in sys.stdin:
        parts = line.rstrip("\n").split("\t")
        if len(parts) == 3:
            cands.append((_number(parts[1]), parts[2]))
    cands.sort(key=lambda c: (-c[0], c[1]))
    for rank, (count, name) in enumerate(cands[: args.k], start=1):
        print(f"{rank}\t{name}\t{count}")


def pair_map(argv):
    """Job 3b: <a>|<b> -> 1 for events of --event-type (default: user|host of
    failed logins). Reduce with `sum`."""
    ap = argparse.ArgumentParser(prog="pair-map")
    ap.add_argument("--a", default="user")
    ap.add_argument("--b", default="host")
    ap.add_argument("--event-type", default="login_failed")
    args = ap.parse_args(argv)
    for line in sys.stdin:
        rec = parse_clean_line(line)
        if rec is None or rec["event_type"] != args.event_type or rec[args.a] == UNKNOWN:
            continue
        print(f"{rec[args.a]}|{rec[args.b]}\t1")


def topk_group_map(argv):
    """Job 3b stage 2: re-key a|b<TAB>count as a<TAB>count<TAB>b."""
    for line in sys.stdin:
        parts = line.rstrip("\n").split("\t")
        if len(parts) == 2 and "|" in parts[0]:
            a, _, b = parts[0].partition("|")
            print(f"{a}\t{parts[1]}\t{b}")


def topk_group_reduce(argv):
    """Top-K per entity, ties alphabetical. Output: entity, rank, name, count."""
    ap = argparse.ArgumentParser(prog="topk-group-reduce")
    ap.add_argument("--k", type=positive_int, default=2)
    args = ap.parse_args(argv)
    rows = (line.rstrip("\n").split("\t") for line in sys.stdin)
    rows = (r for r in rows if len(r) == 3)
    for entity, group in groupby(rows, key=lambda r: r[0]):
        ranked = sorted(((int(r[1]), r[2]) for r in group), key=lambda x: (-x[0], x[1]))
        for rank, (count, name) in enumerate(ranked[: args.k], start=1):
            print(f"{entity}\t{rank}\t{name}\t{count}")


def identity_map(argv):
    """Pass lines through unchanged (like `cat` in Hadoop Streaming)."""
    for line in sys.stdin:
        if line.strip():
            sys.stdout.write(line if line.endswith("\n") else line + "\n")
