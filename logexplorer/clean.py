"""Job 0: parse, validate, normalise and de-duplicate the raw CSV.

Mapper output:  <event_id zero-padded>\t<clean record>
                ~reject\t<reason>\t<raw line>
The padded event_id makes text order match numeric order and sends all
copies of one event to the same reducer, which keeps one of them.

out_of_order_arrivals counts rows whose timestamp is earlier than a row seen
before them in the same map task. A map task only sees its own split, so the
count is a lower bound; with one map task it is exact.
"""
import sys

from .common import Counters, parse_raw_line, read_key_groups, record_to_tsv


def clean_map(argv):
    counters = Counters()
    latest_seen = None
    for line in sys.stdin:
        counters.inc("map_input_lines")
        record, reason, notes = parse_raw_line(line)
        for note in notes:
            counters.inc(note)
        if record is None:
            counters.inc(f"rejected_{reason}")
            if reason not in ("header", "blank_line"):
                raw = line.rstrip("\n").replace("\t", " ")
                print(f"~reject\t{reason}\t{raw}")
            continue
        if latest_seen is not None and record["timestamp"] < latest_seen:
            counters.inc("out_of_order_arrivals")
        latest_seen = max(latest_seen or record["timestamp"], record["timestamp"])
        counters.inc("valid_records")
        print(f"{record['event_id']:010d}\t{record_to_tsv(record)}")
    counters.flush()


def clean_reduce(argv):
    """Keep one record per event_id. Identical copies are dropped
    (duplicate_exact_removed); copies that differ keep the first in sort order
    and are counted as duplicate_conflict_removed so they can be reviewed.
    Rejected rows pass through as REJECT lines, which later jobs ignore."""
    counters = Counters()
    for key, values in read_key_groups(sys.stdin):
        if key == "~reject":
            for v in values:
                print(f"REJECT\t{v}")
            continue
        unique = sorted(set(values))
        print(values[0] if len(unique) == 1 else unique[0])
        counters.inc("clean_output_records")
        if len(values) > 1:
            if len(unique) == 1:
                counters.inc("duplicate_exact_removed", len(values) - 1)
            else:
                counters.inc("duplicate_conflict_removed", len(values) - 1)
    counters.flush()
