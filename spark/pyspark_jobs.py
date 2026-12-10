#!/usr/bin/env python3

import argparse
import json
import os
import sys
import time
from datetime import datetime
from operator import add

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from logexplorer.common import RAW_FIELDS, fmt_ts, parse_raw_line, window_start  # noqa: E402

SCORE = {"low": 1, "medium": 2, "high": 3}


def to_dt(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default=os.path.join(ROOT, "data", "sample_logs.csv"))
    ap.add_argument("--partitions", type=int, default=4)
    ap.add_argument("--out", default=os.path.join(ROOT, "output", "spark_results.json"))
    a = ap.parse_args(argv)

    # Workers must use the same Python as the driver (e.g. the project .venv)
    os.environ.setdefault("PYSPARK_PYTHON", sys.executable)
    os.environ.setdefault("PYSPARK_DRIVER_PYTHON", sys.executable)
    from pyspark.sql import SparkSession
    spark = (SparkSession.builder.master(f"local[{a.partitions}]")
             .appName("CyberLogExplorer")
             # bind to localhost: avoids hostname-resolution errors on laptops
             .config("spark.driver.host", "127.0.0.1")
             .config("spark.driver.bindAddress", "127.0.0.1")
             .getOrCreate())
    sc = spark.sparkContext
    sc.setLogLevel("WARN")
    # ship our code to the workers: the logexplorer package (parsing) and this
    # file (to_dt, SCORE), which the lambdas below refer to
    import shutil
    import tempfile
    pkg_zip = shutil.make_archive(os.path.join(tempfile.mkdtemp(), "logexplorer"), "zip",
                                  ROOT, "logexplorer")
    sc.addPyFile(pkg_zip)
    sc.addPyFile(os.path.abspath(__file__))

    # ---- load + clean (transformations are lazy until an action runs) ----
    raw = sc.textFile(a.input, minPartitions=a.partitions)
    parsed = raw.map(parse_raw_line)
    rejected = (parsed.filter(lambda t: t[0] is None)
                .map(lambda t: (t[1], 1)).reduceByKey(add).collectAsMap())
    valid = parsed.filter(lambda t: t[0] is not None).map(lambda t: t[0])
    # de-duplicate by event_id: key by id, keep one record per id
    clean = (valid.map(lambda r: (r["event_id"], tuple(r[f] for f in RAW_FIELDS)))
             .reduceByKey(min)
             .map(lambda kv: dict(zip(RAW_FIELDS, kv[1])))
             .cache())                       # reused by every question below
    n_clean = clean.count()                  # first action materialises the cache
    debug = {"partitions": clean.getNumPartitions(),
             "lineage": clean.toDebugString().decode("utf-8", "replace").replace(ROOT, "."),
             "sample": clean.take(2)}        # take(), never collect() to inspect

    # ---- Job 1: event type x severity, reduceByKey vs groupByKey ----------
    pairs = clean.map(lambda r: (f"{r['event_type']}|{r['severity']}", 1))
    t0 = time.perf_counter()
    by_reduce = dict(pairs.reduceByKey(add).collect())    # combines before shuffle
    t_reduce = time.perf_counter() - t0
    t0 = time.perf_counter()
    by_group = dict(pairs.groupByKey().mapValues(sum).collect())  # ships every value
    t_group = time.perf_counter() - t0
    assert by_reduce == by_group

    # ---- Job 2: failed logins, filter early -------------------------------
    logins = clean.filter(lambda r: r["event_type"] in ("login_failed", "login_success"))
    per_user = (logins.map(lambda r: (r["user"], (int(r["event_type"] == "login_failed"),
                                                  int(r["event_type"] == "login_success"))))
                .reduceByKey(lambda x, y: (x[0] + y[0], x[1] + y[1]))
                .mapValues(lambda fs: {"failed": fs[0], "success": fs[1],
                                       "failure_rate": round(fs[0] / (fs[0] + fs[1]), 3)
                                       if fs[0] + fs[1] else 0.0})
                .collectAsMap())
    failed_by_host = dict(clean.filter(lambda r: r["event_type"] == "login_failed")
                          .map(lambda r: (r["host"], 1)).reduceByKey(add).collect())

    # ---- Job 3: exact Top-3 hosts (global totals first, then takeOrdered) --
    host_counts = clean.map(lambda r: (r["host"], 1)).reduceByKey(add)
    top3 = host_counts.takeOrdered(3, key=lambda kv: (-kv[1], kv[0]))

    # ---- Job 4a: 6-hour tumbling windows ----------------------------------
    windows = (clean.map(lambda r: (f"{fmt_ts(window_start(to_dt(r['timestamp']), 360))}"
                                    f"|{r['event_type']}", 1))
               .reduceByKey(add).collectAsMap())

    # ---- Job 7: count / sum / min / max / mean severity per host ----------
    stats = (clean.map(lambda r: (r["host"], SCORE[r["severity"]]))
             .aggregateByKey((0, 0, 99, -99),
                             lambda acc, s: (acc[0] + s, acc[1] + 1, min(acc[2], s), max(acc[3], s)),
                             lambda p, q: (p[0] + q[0], p[1] + q[1], min(p[2], q[2]), max(p[3], q[3])))
             .mapValues(lambda t: {"count": t[1], "sum": t[0], "mean": round(t[0] / t[1], 3),
                                   "min": t[2], "max": t[3]})
             .collectAsMap())

    # ---- skew: salt the host key, aggregate twice -------------------------
    salted = (clean.map(lambda r: ((r["host"], r["event_id"] % 6), 1)).reduceByKey(add)
              .map(lambda kv: (kv[0][0], kv[1])).reduceByKey(add).collectAsMap())
    assert salted == dict(host_counts.collect())

    clean.unpersist()
    result = {"clean_records": n_clean, "rejected": rejected,
              "event_severity": by_reduce, "failed_logins_user": per_user,
              "failed_by_host": failed_by_host, "top3_hosts": top3,
              "windows": dict(sorted(windows.items())), "severity_stats_host": stats,
              "reduceByKey_seconds": round(t_reduce, 3), "groupByKey_seconds": round(t_group, 3),
              "debug": debug}
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w") as f:
        json.dump(result, f, indent=2, default=str)
    print(json.dumps({k: v for k, v in result.items() if k != "debug"}, indent=2, default=str))
    spark.stop()
    return result


if __name__ == "__main__":
    main()
