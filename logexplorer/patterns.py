"""Frequent itemsets and association rules (Job 5): baskets, Apriori with a
PCY first pass, SON, and rule metrics.

Itemsets are tuples of item names in sorted order, written as "a+b+c".
A rule only means the items appear in the same basket, not in any order.
"""
import argparse
import math
import sys
import zlib
from itertools import combinations

from .common import UNKNOWN, Counters, fmt_ts, parse_clean_line, read_key_groups, window_start


# ---------- helpers (also used by the driver and the tests) ----------

def to_text(itemset):
    return "+".join(itemset)


def from_text(text):
    return tuple(sorted(text.split("+")))


def apriori_gen(frequent_k):
    """Candidate (k+1)-itemsets from frequent k-itemsets.

    Join: combine two frequent k-itemsets that share their first k-1 items.
    Prune: drop a candidate if any of its k-subsets is not frequent (support
    never increases when an item is added)."""
    frequent_k = sorted(frequent_k)
    fset = set(frequent_k)
    out = set()
    for i, a in enumerate(frequent_k):
        for b in frequent_k[i + 1:]:
            if a[:-1] != b[:-1]:
                break                         # sorted, so no later b shares the prefix
            cand = a + (b[-1],)
            if all(sub in fset for sub in combinations(cand, len(cand) - 1)):
                out.add(cand)
    return sorted(out)


def pcy_bucket(pair, n_buckets):
    """Hash bucket for an item pair (PCY first pass)."""
    return zlib.crc32(to_text(pair).encode()) % n_buckets


def local_apriori(baskets, min_count, max_size=None):
    """In-memory Apriori over a list of baskets (sets): {itemset: count} for
    every frequent itemset. Stops when a level has no frequent itemsets."""
    counts = {}
    for b in baskets:
        for item in b:
            counts[(item,)] = counts.get((item,), 0) + 1
    result = {k: v for k, v in counts.items() if v >= min_count}
    level = sorted(result)
    size = 1
    while level and (max_size is None or size < max_size):
        cands = apriori_gen(level)
        cc = dict.fromkeys(cands, 0)
        for b in baskets:
            for c in cands:
                if b.issuperset(c):
                    cc[c] += 1
        level = sorted(c for c, v in cc.items() if v >= min_count)
        result.update({c: cc[c] for c in level})
        size += 1
    return result


def read_basket_line(line):
    """'<basket id>\\t<item>,<item>,...' -> (id, set of items) or None."""
    line = line.rstrip("\n")
    if not line or "\t" not in line:
        return None
    bid, _, items = line.partition("\t")
    items = {i for i in items.split(",") if i}
    return (bid, items) if items else None


# ---------- MapReduce tasks ----------

def basket_map(argv):
    """<user>|<window_start> -> event_type (one basket per user and window)."""
    ap = argparse.ArgumentParser(prog="basket-map")
    ap.add_argument("--window-minutes", type=int, default=360)
    args = ap.parse_args(argv)
    counters = Counters("Job5a")
    for line in sys.stdin:
        rec = parse_clean_line(line)
        if rec is None:
            counters.inc("skipped_non_clean")
            continue
        if rec["user"] == UNKNOWN:
            counters.inc("skipped_unknown_user")
            continue
        ws = fmt_ts(window_start(rec["dt"], args.window_minutes))
        print(f"{rec['user']}|{ws}\t{rec['event_type']}")
    counters.flush()


def basket_reduce(argv):
    """One basket per key: <basket id>\\t<item>,<item>,... (distinct, sorted)."""
    for basket_id, items in read_key_groups(sys.stdin):
        print(f"{basket_id}\t{','.join(sorted(set(items)))}")


def itemcount_map(argv):
    """Apriori pass 1: __BASKETS__ -> 1 and <item> -> 1 per item. With
    --pcy-buckets N, also #<bucket> -> 1 for every item pair; a pair can only
    be frequent if its bucket total is."""
    ap = argparse.ArgumentParser(prog="itemcount-map")
    ap.add_argument("--pcy-buckets", type=int, default=0)
    args = ap.parse_args(argv)
    for line in sys.stdin:
        parsed = read_basket_line(line)
        if parsed is None:
            continue
        items = sorted(parsed[1])
        print("__BASKETS__\t1")
        for item in items:
            print(f"{item}\t1")
        if args.pcy_buckets:
            for pair in combinations(items, 2):
                print(f"#{pcy_bucket(pair, args.pcy_buckets)}\t1")


def candidate_map(argv):
    """Apriori pass k / SON phase 2: count candidate itemsets. Every mapper
    loads the small --candidates file, so candidates are never shuffled."""
    ap = argparse.ArgumentParser(prog="candidate-map")
    ap.add_argument("--candidates", required=True)
    args = ap.parse_args(argv)
    with open(args.candidates) as f:
        candidates = [from_text(line.strip()) for line in f if line.strip()]
    for line in sys.stdin:
        parsed = read_basket_line(line)
        if parsed is None:
            continue
        for cand in candidates:
            if parsed[1].issuperset(cand):
                print(f"{to_text(cand)}\t1")


def son_map(argv):
    """SON phase 1: frequent itemsets within this split, with the support
    threshold scaled to the split. Any globally frequent itemset is frequent
    in at least one split, so the union of local results is complete."""
    ap = argparse.ArgumentParser(prog="son-map")
    ap.add_argument("--support", type=float, required=True)
    ap.add_argument("--max-size", type=int, default=0, help="0 = no limit")
    args = ap.parse_args(argv)
    baskets = [p[1] for p in map(read_basket_line, sys.stdin) if p is not None]
    if baskets:
        min_count = max(1, math.ceil(args.support * len(baskets) - 1e-9))
        for itemset in local_apriori(baskets, min_count, args.max_size or None):
            print(f"{to_text(itemset)}\t1")


def dedupe_reduce(argv):
    """SON phase 1 reducer: output each candidate itemset once."""
    for key, _values in read_key_groups(sys.stdin):
        print(key)


def rules_reduce(argv):
    """Itemset counts (plus one __BASKETS__ line) -> frequent itemsets and
    rules with support, confidence, lift, leverage and conviction.
      ITEMSET  items  count  support
      RULE     if  then  support  confidence  lift  leverage  conviction"""
    ap = argparse.ArgumentParser(prog="rules")
    ap.add_argument("--min-support", type=float, default=0.10)
    ap.add_argument("--min-confidence", type=float, default=0.0)
    ap.add_argument("--min-lift", type=float, default=None)
    args = ap.parse_args(argv)

    counts, n_baskets = {}, 0
    for line in sys.stdin:
        parts = line.rstrip("\n").split("\t")
        if len(parts) != 2:
            continue
        try:
            value = int(parts[1])
        except ValueError:
            continue
        if parts[0] == "__BASKETS__":
            n_baskets = value
        elif not parts[0].startswith("#"):          # skip PCY bucket counts
            counts[frozenset(parts[0].split("+"))] = value
    if n_baskets == 0:
        return

    frequent = {}
    for size in sorted({len(s) for s in counts}):
        for items, c in counts.items():
            if len(items) != size or c / n_baskets < args.min_support - 1e-12:
                continue
            if size > 1 and not all(frozenset(sub) in frequent
                                    for sub in combinations(items, size - 1)):
                continue
            frequent[items] = c

    def name(s):
        return "+".join(sorted(s))

    for items, c in sorted(frequent.items(), key=lambda kv: (len(kv[0]), -kv[1], name(kv[0]))):
        print(f"ITEMSET\t{name(items)}\t{c}\t{c / n_baskets:.3f}")

    rules = []
    for items, c in frequent.items():
        if len(items) < 2:
            continue
        for consequent in items:
            antecedent = items - {consequent}
            sup_xy = c / n_baskets
            sup_x = frequent[antecedent] / n_baskets
            sup_y = frequent[frozenset([consequent])] / n_baskets
            conf = sup_xy / sup_x
            lift = conf / sup_y
            leverage = sup_xy - sup_x * sup_y
            conviction = float("inf") if conf >= 1 else (1 - sup_y) / (1 - conf)
            if conf + 1e-12 < args.min_confidence:
                continue
            if args.min_lift is not None and not lift > args.min_lift:
                continue
            rules.append((name(antecedent), consequent, sup_xy, conf, lift, leverage, conviction))
    for a, b, sup, conf, lift, lev, conv in sorted(rules, key=lambda r: (-r[4], -r[3], r[0], r[1])):
        conv_s = "inf" if conv == float("inf") else f"{conv:.3f}"
        print(f"RULE\t{a}\t{b}\t{sup:.3f}\t{conf:.3f}\t{lift:.3f}\t{lev:.4f}\t{conv_s}")
