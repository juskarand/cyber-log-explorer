#!/usr/bin/env python3
"""Performance, shuffle and skew experiments (run after run_pipeline.py).

    python3 perf_experiments.py        # writes output/perf/

1. Combiner on vs off: records and bytes in the shuffle.
2. Reducer input for few keys (hosts) vs many keys (event ids).
3. A 100x copy with one hot host: plain grouping, salted two-stage
   aggregation, and a combiner.
4. Runtime as the input grows (x1 ... x100).
5. The same job with 1 ... 32 map tasks.
6. Hash partitioner vs a load-balanced custom partitioner.
7. PCY: candidate pairs left for different bucket counts.
"""
import json
from collections import Counter
import math
import os
import random
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
from logexplorer.common import parse_clean_line  # noqa: E402
from logexplorer.patterns import apriori_gen, pcy_bucket  # noqa: E402
from logexplorer.runner import balanced_partitioner, run_job, task  # noqa: E402

OUT = os.path.join(ROOT, "output", "perf")


def load_clean():
    path = os.path.join(ROOT, "output", "clean_events.tsv")
    if not os.path.exists(path):
        sys.exit("Run run_pipeline.py first (needs output/clean_events.tsv)")
    with open(path) as f:
        return f.readlines()


def make_scaled(clean, factor, hot_host=None, hot_share=0.0, seed=455):
    """Copy the clean data `factor` times with new ids; optionally move a share
    of events onto one hot host. Each copy is shifted one week later."""
    from datetime import timedelta
    rng = random.Random(seed)
    out, next_id = [], 0
    recs = [parse_clean_line(l) for l in clean]
    for copy in range(factor):
        for r in recs:
            host = hot_host if hot_host and rng.random() < hot_share else r["host"]
            ts = (r["dt"] + timedelta(days=7 * copy)).strftime("%Y-%m-%dT%H:%M:%S")
            out.append("\t".join([str(next_id), ts, host, r["user"], r["event_type"],
                                  r["source_ip"], r["severity"]]) + "\n")
            next_id += 1
    return out


def brief(m):
    keys = ["job", "map_tasks", "reduce_tasks", "combiner", "map_input_records",
            "map_output_records", "combine_output_records", "shuffle_records",
            "shuffle_bytes", "reducer_input_records", "skew_max_over_mean",
            "output_records", "map_seconds", "reduce_seconds", "reducer_seconds",
            "total_seconds"]
    return {k: m.get(k) for k in keys}


def main():
    os.makedirs(OUT, exist_ok=True)
    clean = load_clean()
    results = {}

    # 1. combiner on/off -------------------------------------------------
    comb = []
    for name, mapper, reducer in [
        ("job1_event_severity", task("events-map"), task("sum")),
        ("job2_failed_logins", task("logins-map"), task("logins-reduce")),
        ("job4a_windows", task("window-map"), task("sum")),
    ]:
        for use in (False, True):
            out, m = run_job(name, mapper, clean, reducer,
                             task("sum") if use else None, 4, 3)
            comb.append(dict(brief(m), output_hash=hash("".join(sorted(out)))))
    # the answer must not change when the combiner is switched on
    for i in range(0, len(comb), 2):
        comb[i]["same_output_with_combiner"] = comb[i]["output_hash"] == comb[i + 1]["output_hash"]
        comb[i + 1]["same_output_with_combiner"] = comb[i]["same_output_with_combiner"]
    for c in comb:
        c.pop("output_hash")
    results["combiner"] = comb

    # 2. reducer count vs key cardinality --------------------------------
    card = []
    host_counts_all = Counter(l.split("\t")[2] for l in clean)
    n_hosts = len(host_counts_all)
    hot_host = min(host_counts_all, key=lambda h: (-host_counts_all[h], h))
    for R in (1, 2, 3, 4, 6):
        _, m1 = run_job(f"group_by_host({n_hosts} keys)", task("activity-map"), clean,
                        task("sum"), None, 4, R)
        _, m2 = run_job(f"group_by_event_id({len(clean)} keys)", task("clean-map"),
                        [l.replace("\t", ",") for l in clean], task("clean-reduce"),
                        None, 4, R)
        card += [brief(m1), brief(m2)]
    results["key_cardinality"] = card

    # 3. hot key at scale --------------------------------------------------
    skewed = make_scaled(clean, 100, hot_host=hot_host, hot_share=0.7)
    hot = []
    plain_out, m = run_job("A_plain_group_by_host", task("activity-map"), skewed,
                           task("sum"), None, 8, 6)
    hot.append(brief(m))
    s1, m1 = run_job("B_salted_stage1", task("activity-map", "--salt", 6), skewed,
                     task("sum"), None, 8, 6)
    s2, m2 = run_job("B_salted_stage2_merge", task("unsalt-map"), s1,
                     task("sum"), None, 2, 6)
    hot += [brief(m1), brief(m2)]
    _, m3 = run_job("C_with_combiner", task("activity-map"), skewed,
                    task("sum"), task("sum"), 8, 6)
    hot.append(brief(m3))
    results["hot_key"] = {
        "rows": len(skewed),
        "hot_host": hot_host,
        "rows_on_hot_host": sum(1 for l in skewed if l.split("\t")[2] == hot_host),
        "salted_equals_plain": sorted(s2) == sorted(plain_out),
        "runs": hot,
    }

    # 4. runtime growth ----------------------------------------------------
    growth = []
    for factor in (1, 10, 50, 100):
        data = make_scaled(clean, factor)
        t0 = time.perf_counter()
        _, m = run_job(f"job1_x{factor}", task("events-map"), data,
                       task("sum"), task("sum"), 4, 3)
        growth.append({"factor": factor, "rows": len(data),
                       "seconds": round(time.perf_counter() - t0, 3),
                       "map_seconds": m["map_seconds"], "reduce_seconds": m["reduce_seconds"],
                       "shuffle_records": m["shuffle_records"]})
    results["growth"] = growth

    # 5. task sizing ----------------------------------------------------------
    data = make_scaled(clean, 10)
    sizing = []
    for splits in (1, 2, 4, 8, 16, 32):
        _, m = run_job(f"job1_splits{splits}", task("events-map"), data,
                       task("sum"), task("sum"), splits, 3)
        sizing.append({"map_tasks": splits, "rows": len(data), "map_seconds": m["map_seconds"],
                       "total_seconds": m["total_seconds"], "shuffle_records": m["shuffle_records"]})
    results["task_sizing"] = sizing

    # 6. custom partitioner -----------------------------------------------------
    host_counts = {}
    for l in clean:
        h = l.split("\t")[2]
        host_counts[h] = host_counts.get(h, 0) + 1
    part = []
    for R in (2, 3, 4):
        _, mh = run_job("hash_partitioner", task("activity-map"), clean,
                        task("sum"), None, 4, R)
        _, mb = run_job("balanced_partitioner", task("activity-map"), clean,
                        task("sum"), None, 4, R,
                        partitioner=balanced_partitioner(host_counts, R))
        part += [brief(mh), brief(mb)]
    results["custom_partitioner"] = part

    # 7. PCY bucket count ------------------------------------------------------
    sb_path = os.path.join(ROOT, "output", "jobs", "job4c_session_baskets.tsv")
    pcy = []
    if os.path.exists(sb_path):
        baskets = [set(l.rstrip("\n").split("\t")[1].split(",")) for l in open(sb_path)]
        n = len(baskets)
        for support in (0.15, 0.10):
            min_count = math.ceil(support * n - 1e-9)
            items = {}
            for b in baskets:
                for i in b:
                    items[i] = items.get(i, 0) + 1
            f1 = sorted((i,) for i, c in items.items() if c >= min_count)
            pairs = apriori_gen(f1)
            true_freq = sum(1 for p in pairs if sum(1 for b in baskets if b.issuperset(p)) >= min_count)
            for nb in (3, 5, 7, 13, 50):
                buckets = {}
                for b in baskets:
                    for p in pairs:
                        if b.issuperset(p):
                            k = pcy_bucket(p, nb)
                            buckets[k] = buckets.get(k, 0) + 1
                kept = sum(1 for p in pairs if buckets.get(pcy_bucket(p, nb), 0) >= min_count)
                pcy.append({"min_support": support, "buckets": nb, "candidate_pairs": len(pairs),
                            "after_pcy": kept, "truly_frequent": true_freq})
    results["pcy_buckets"] = pcy

    with open(os.path.join(OUT, "perf_results.json"), "w") as f:
        json.dump(results, f, indent=2)
    print_summary(results)


def print_summary(r):
    lines = ["# Performance experiments\n", "## 1. Combiner on/off\n",
             "| job | combiner | map out | shuffled records | shuffle bytes | same answer |",
             "|---|---|---|---|---|---|"]
    for c in r["combiner"]:
        lines.append(f"| {c['job']} | {c['combiner']} | {c['map_output_records']} | "
                     f"{c['shuffle_records']} | {c['shuffle_bytes']} | {c['same_output_with_combiner']} |")
    lines += ["\n## 2. Reducer input vs key cardinality (no combiner)\n",
              "| grouping | reducers | records per reducer | max/mean |", "|---|---|---|---|"]
    for c in r["key_cardinality"]:
        lines.append(f"| {c['job']} | {c['reduce_tasks']} | {c['reducer_input_records']} | "
                     f"{c['skew_max_over_mean']} |")
    h = r["hot_key"]
    lines += [f"\n## 3. Hot key at scale ({h['rows']} rows, {h['rows_on_hot_host']} on {h['hot_host']})\n",
              f"Salted result identical to plain result: {h['salted_equals_plain']}\n",
              "| run | records per reducer | max/mean | shuffled | reducer seconds | total s |",
              "|---|---|---|---|---|---|"]
    for m in h["runs"]:
        lines.append(f"| {m['job']} | {m['reducer_input_records']} | {m['skew_max_over_mean']} | "
                     f"{m['shuffle_records']} | {m['reducer_seconds']} | {m['total_seconds']} |")
    lines += ["\n## 4. Runtime growth (Job 1)\n", "| factor | rows | seconds | shuffled |",
              "|---|---|---|---|"]
    for g in r["growth"]:
        lines.append(f"| x{g['factor']} | {g['rows']} | {g['seconds']} | {g['shuffle_records']} |")
    lines += [f"\n## 5. Task sizing (Job 1, {r['task_sizing'][0]['rows']:,} rows)\n",
              "| map tasks | map seconds | total seconds | shuffled |", "|---|---|---|---|"]
    for t in r["task_sizing"]:
        lines.append(f"| {t['map_tasks']} | {t['map_seconds']} | {t['total_seconds']} | {t['shuffle_records']} |")
    lines += ["\n## 6. Hash vs load-balanced partitioner (group by host, no combiner)\n",
              "| partitioner | reducers | records per reducer | max/mean |", "|---|---|---|---|"]
    for c in r["custom_partitioner"]:
        lines.append(f"| {c['job']} | {c['reduce_tasks']} | {c['reducer_input_records']} | {c['skew_max_over_mean']} |")
    if r["pcy_buckets"]:
        lines += ["\n## 7. PCY bucket count (session baskets)\n",
                  "| min support | buckets | candidate pairs | after PCY | truly frequent |",
                  "|---|---|---|---|---|"]
        for p in r["pcy_buckets"]:
            lines.append(f"| {p['min_support']} | {p['buckets']} | {p['candidate_pairs']} | "
                         f"{p['after_pcy']} | {p['truly_frequent']} |")
    text = "\n".join(lines) + "\n"
    with open(os.path.join(OUT, "perf_summary.md"), "w") as f:
        f.write(text)
    print(text)


if __name__ == "__main__":
    main()
