#!/usr/bin/env python3
"""Cybersecurity Log Explorer: run the whole pipeline locally.

    python3 run_pipeline.py                      # data/sample_logs.csv -> output/
    python3 run_pipeline.py --input my.csv --out out_dir --reducers 4

Each job runs `python3 -m logexplorer <task>` processes through logexplorer/runner.py
(map -> combine -> partition -> sort -> reduce). This file is the driver: it
starts a job, reads the small result it needs, and starts the next one.
Per-job output goes to output/jobs/<job>.tsv; --part-files also writes
Hadoop-style output/hdfs/<job>/part-0000N + _SUCCESS.
"""
import argparse
import json
import math
import shutil
import tempfile
from os import path, makedirs
from collections import Counter, defaultdict

ROOT = path.dirname(path.abspath(__file__))
from logexplorer.patterns import apriori_gen, from_text, pcy_bucket, to_text
from logexplorer.common import positive_int
from logexplorer.runner import run_job, task
from logexplorer import streaming as stream_window_sim


def write(path, lines):
    with open(path, "w", encoding="utf-8") as f:
        f.writelines(lines)


def table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out) + "\n"


def kv(lines):
    out = {}
    for l in lines:
        k, _, v = l.rstrip("\n").partition("\t")
        out[k] = v
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", default=path.join(ROOT, "data", "sample_logs.csv"))
    ap.add_argument("--out", default=path.join(ROOT, "output"))
    ap.add_argument("--splits", type=positive_int, default=4, help="map tasks")
    ap.add_argument("--reducers", type=positive_int, default=3, help="reduce tasks")
    ap.add_argument("--top-k", type=positive_int, default=3)
    ap.add_argument("--window-minutes", type=positive_int, default=360, help="tumbling window size")
    ap.add_argument("--hop-window", type=positive_int, default=60, help="hopping window size")
    ap.add_argument("--hop-minutes", type=positive_int, default=30, help="hopping window step")
    ap.add_argument("--burst-window", type=positive_int, default=60, help="sliding window for alerts")
    ap.add_argument("--burst-threshold", type=positive_int, default=3)
    ap.add_argument("--min-fails", type=positive_int, default=2,
                    help="failed logins before a success that raise FAIL_THEN_SUCCESS")
    ap.add_argument("--session-gap", type=positive_int, default=90, help="session inactivity gap (min)")
    ap.add_argument("--basket-window", type=positive_int, default=360)
    ap.add_argument("--min-support", type=float, default=0.10)
    ap.add_argument("--min-confidence", type=float, default=0.60)
    ap.add_argument("--pcy-buckets", type=positive_int, default=13)
    ap.add_argument("--part-files", action="store_true",
                    help="also write output/hdfs/<job>/part-* and _SUCCESS")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args(argv)

    with open(a.input, encoding="utf-8", errors="replace") as f:
        raw = f.readlines()
    makedirs(a.out, exist_ok=True)
    jobs_dir = path.join(a.out, "jobs")
    hdfs_dir = path.join(a.out, "hdfs")
    for d in (jobs_dir, hdfs_dir):               # never mix results from older runs
        shutil.rmtree(d, ignore_errors=True)
    makedirs(jobs_dir)
    work = tempfile.mkdtemp(prefix="cle_")       # candidate lists for the Apriori passes
    R, M = a.reducers, a.splits
    metrics, results = [], {}

    def job(name, mapper, inp, reducer=None, combiner=None, reducers=R, **kw):
        out, m = run_job(name, mapper, inp, reducer, combiner, M, reducers,
                         out_dir=path.join(hdfs_dir, name) if a.part_files else None, **kw)
        metrics.append(m)
        write(path.join(jobs_dir, f"{name}.tsv"), out)
        return out

    SUM = task("sum")

    # ================= Job 0: clean + de-duplicate ==========================
    out0 = job("job0_clean", task("clean-map"), raw,
               task("clean-reduce"))
    clean = sorted((l for l in out0 if not l.startswith("REJECT\t")),
                   key=lambda l: int(l.split("\t", 1)[0]))
    rejects = [l for l in out0 if l.startswith("REJECT\t")]
    write(path.join(a.out, "clean_events.tsv"), clean)       # silver layer
    write(path.join(a.out, "rejected_rows.tsv"), rejects)
    quality = {"raw_lines": len(raw), "clean_records": len(clean),
               "rejected_rows": len(rejects), "counters": metrics[-1]["counters"]}

    # ================= Job 1: event summaries ===============================
    out1 = job("job1_event_severity", task("events-map"), clean, SUM, combiner=SUM)
    ev = defaultdict(dict)
    for k, v in kv(out1).items():
        et, sev = k.split("|")
        ev[et][sev] = int(v)
    results["event_severity"] = ev
    out1b = job("job1b_host_event", task("events-map", "--key", "host_event"),
                clean, SUM, combiner=SUM)
    he = defaultdict(dict)
    for k, v in kv(out1b).items():
        h, et = k.split("|")
        he[h][et] = int(v)
    results["host_event"] = dict(sorted(he.items()))

    # ================= Job 2: failed logins =================================
    out2 = job("job2_failed_logins", task("logins-map"), clean,
               task("logins-reduce"), combiner=SUM)
    fl = defaultdict(dict)
    for l in out2:
        k, f_, s_, n_, r_ = l.rstrip("\n").split("\t")
        dim, _, name = k.partition(":")
        fl[dim][name] = {"failed": int(f_), "success": int(s_),
                         "attempts": int(n_), "failure_rate": float(r_)}
    results["failed_logins"] = fl

    # ================= Job 7: count/sum/min/max/mean severity ===============
    stats_reducer_final = task("stats-reduce", "--final")
    out7 = job("job7_severity_stats",
               task("stats-map", "--group", "host", "--group", "user",
                      "--group", "event_type"),
               clean, stats_reducer_final, combiner=task("stats-reduce"))
    st = defaultdict(dict)
    for l in out7:
        k, n, s, mean, lo, hi = l.rstrip("\n").split("\t")
        g, _, name = k.partition(":")
        st[g][name] = {"count": int(n), "sum": int(float(s)), "mean": float(mean),
                       "min": int(float(lo)), "max": int(float(hi))}
    results["severity_stats"] = st

    # ================= Job 3: host activity + Top-K =========================
    out3 = job("job3_host_activity", task("activity-map"), clean, SUM, combiner=SUM)
    cols = ["total", "high_severity", "malware_alert", "login_failed", "privilege_change"]
    hosts = {}
    for k, v in kv(out3).items():
        hosts[k] = dict(zip(cols, map(int, v.split(","))))
    results["host_activity"] = hosts

    def topk(name, inp, col, prefix=""):
        out = job(name, task("topk-map", "--k", a.top_k, "--col", col, "--prefix", prefix),
                  inp, task("topk-reduce", "--k", a.top_k), reducers=1)
        return [l.rstrip("\n").split("\t") for l in out]

    results["topk"] = {
        "hosts_by_total_events": topk("job3_topk_hosts_total", out3, 0),
        "hosts_by_high_severity": topk("job3_topk_hosts_high", out3, 1),
        "hosts_by_malware": topk("job3_topk_hosts_malware", out3, 2),
        "users_by_failed_logins": topk("job3_topk_users_failed", out2, 0, "user:"),
        "ips_by_failed_logins": topk("job3_topk_ips_failed", out2, 0, "ip:"),
    }
    # per-entity Top-K: the 2 hosts where each user fails most
    pairs = job("job3b_user_host_failed", task("pair-map"), clean, SUM, combiner=SUM)
    out3b = job("job3b_topk_per_user", task("topk-group-map"), pairs,
                task("topk-group-reduce", "--k", 2))
    per_user = defaultdict(list)
    for l in sorted(out3b):
        u, rank, h, c = l.rstrip("\n").split("\t")
        per_user[u].append([int(rank), h, int(c)])
    results["topk_per_user"] = {u: sorted(v) for u, v in sorted(per_user.items())}

    # ================= Job 4a: tumbling + hopping windows ===================
    out4 = job("job4a_windows", task("window-map", "--window-minutes", a.window_minutes),
               clean, SUM, combiner=SUM)
    win = defaultdict(dict)
    for k, v in kv(out4).items():
        ws, et = k.split("|")
        win[ws][et] = int(v)
    results["windows"] = dict(sorted(win.items()))
    out4h = job("job4a_hopping_failed_by_host",
                task("window-map", "--window-minutes", a.hop_window,
                       "--hop-minutes", a.hop_minutes, "--event-type", "login_failed",
                       "--group", "host"), clean, SUM, combiner=SUM)
    hop = sorted(((k.split("|")[0], k.split("|")[1], int(v)) for k, v in kv(out4h).items()),
                 key=lambda r: (-r[2], r[0], r[1]))
    peak_by_host = {}
    for ws, h, c in hop:
        peak_by_host.setdefault(h, (ws, c))
    results["hopping"] = {"window_minutes": a.hop_window, "hop_minutes": a.hop_minutes,
                          "windows_emitted": sum(r[2] for r in hop),
                          "failed_logins": sum(ev.get("login_failed", {}).values()),
                          "top": hop[:5],
                          "peak_by_host": dict(sorted(peak_by_host.items()))}

    # ================= Job 4b: sliding-window alerts ========================
    alerts, seq_out = {}, {}
    for entity in ("user", "host"):
        out = job(f"job4b_sequences_{entity}", task("seq-map", "--entity", entity),
                  clean, task("alerts-reduce", "--window-minutes", a.burst_window,
                                "--threshold", a.burst_threshold, "--min-fails", a.min_fails),
                  partition_fields=1)
        seq_out[entity] = out
        rows = [l.rstrip("\n").split("\t") for l in out]
        trans = Counter()
        for r in rows:
            if r[0] == "TRANSITION":
                trans[r[2]] += int(r[3])
        alerts[entity] = {
            "BURST": sorted([r[1:] for r in rows if r[0] == "BURST"], key=lambda r: r[1]),
            "FAIL_THEN_SUCCESS": sorted([r[1:] for r in rows if r[0] == "FAIL_THEN_SUCCESS"],
                                        key=lambda r: r[1]),
            "ESCALATION": sorted([r[1:] for r in rows if r[0] == "ESCALATION"],
                                 key=lambda r: r[1]),
            "TRANSITIONS": dict(trans.most_common()),
        }
    results["alerts"] = alerts

    # ================= Job 4c: session windows ==============================
    out4c = job("job4c_sessions", task("seq-map", "--entity", "user"), clean,
                task("session-reduce", "--gap-minutes", a.session_gap),
                partition_fields=1)
    sess = [l.rstrip("\n").split("\t")[1:] for l in out4c if l.startswith("SESSION")]
    sizes = [int(s[4]) for s in sess]
    results["sessions"] = {
        "gap_minutes": a.session_gap, "count": len(sess),
        "mean_events": round(sum(sizes) / len(sizes), 2) if sizes else 0,
        "max_events": max(sizes, default=0),
        "single_event": sum(1 for s in sizes if s == 1),
        "most_failed": sorted(sess, key=lambda s: (-int(s[5]), s[1]))[:3],
    }
    session_baskets = job("job4c_session_baskets", task("seq-map", "--entity", "user"),
                          clean, task("session-reduce", "--gap-minutes", a.session_gap,
                                        "--emit", "baskets"), partition_fields=1)

    # ================= Job 5: frequent itemsets ============================
    window_baskets = job("job5a_window_baskets",
                         task("basket-map", "--window-minutes", a.basket_window),
                         clean, task("basket-reduce"))

    def apriori(label, baskets, min_support, pcy=a.pcy_buckets):
        """Level-wise Apriori: pass 1 counts items (and PCY buckets), then one
        job per itemset size until a level has no frequent itemsets."""
        out = job(f"job5_{label}_pass1",
                  task("itemcount-map", "--pcy-buckets", pcy), baskets, SUM, combiner=SUM)
        c1 = {k: int(v) for k, v in kv(out).items()}
        n = c1.pop("__BASKETS__", 0)
        buckets = {k: v for k, v in c1.items() if k.startswith("#")}
        min_count = math.ceil(min_support * n - 1e-9) if n else 1
        freq = {(i,): c for i, c in c1.items() if not i.startswith("#") and c >= min_count}
        level, k, passes, pcy_info = sorted(freq), 1, [], None
        while level:
            cands = apriori_gen(level)
            if k == 1 and pcy:
                before = len(cands)
                cands = [c for c in cands
                         if buckets.get(f"#{pcy_bucket(c, pcy)}", 0) >= min_count]
                pcy_info = {"buckets": pcy,
                            "frequent_buckets": sum(1 for v in buckets.values() if v >= min_count),
                            "pairs_from_apriori": before, "pairs_after_pcy": len(cands)}
            if not cands:
                break
            outpath = path.join(work, f"{label}_C{k + 1}.txt")
            write(outpath, [to_text(c) + "\n" for c in cands])
            outk = job(f"job5_{label}_pass{k + 1}",
                       task("candidate-map", "--candidates", outpath),
                       baskets, SUM, combiner=SUM)
            ck = {from_text(i): int(c) for i, c in kv(outk).items()}
            level = sorted(c for c, v in ck.items() if v >= min_count)
            freq.update({c: ck[c] for c in level})
            passes.append({"size": k + 1, "candidates": len(cands), "frequent": len(level)})
            k += 1
        counts = [f"{to_text(i)}\t{c}\n" for i, c in sorted(freq.items())] + [f"__BASKETS__\t{n}\n"]
        return {"baskets": n, "min_support": min_support, "min_count": min_count,
                "pcy": pcy_info, "passes": passes, "counts": counts}

    def rules(label, mined, min_conf=0.0, min_lift=None):
        """Turn itemset counts into frequent itemsets and filtered rules."""
        args = ["--min-support", mined["min_support"], "--min-confidence", min_conf]
        if min_lift is not None:
            args += ["--min-lift", min_lift]
        out = job(f"job5_{label}_rules", task("identity"), mined["counts"],
                  task("rules", *args), reducers=1)
        info = {k: v for k, v in mined.items() if k != "counts"}
        info.update({"min_confidence": min_conf, "min_lift": min_lift,
                     "itemsets": [l.rstrip("\n").split("\t")[1:] for l in out if l.startswith("ITEMSET")],
                     "rules": [l.rstrip("\n").split("\t")[1:] for l in out if l.startswith("RULE")]})
        return info

    cut = "2026-10-04T00:00:00"          # compare the first and second half of the week
    first = [l for l in session_baskets if l.split("\t")[0].split("|")[1] < cut]
    second = [l for l in session_baskets if l.split("\t")[0].split("|")[1] >= cut]
    s015 = apriori("session_s015", session_baskets, 0.15)
    s010 = apriori("session_s010", session_baskets, a.min_support)
    win = apriori("window_s010", window_baskets, a.min_support)
    p1 = apriori("period1", first, a.min_support)
    p2 = apriori("period2", second, a.min_support)
    mining = {
        "session_s015_c060": rules("session_s015_c060", s015, a.min_confidence),
        "session_s010_c060": rules("session_s010_c060", s010, a.min_confidence),
        "session_strong": rules("session_strong", s010, 0.70, 1.0),
        "session_all_rules": rules("session_all", s010, 0.0),
        "window_s010_all_rules": rules("window_all", win, 0.0),
        "period_oct1_3": rules("period1", p1, 0.0),
        "period_oct4_7": rules("period2", p2, 0.0),
    }

    # SON: local mining per split, then one global count of the union
    son1 = job("job5_son_phase1", task("son-map", "--support", a.min_support),
               session_baskets, task("dedupe-reduce"))
    son_path = path.join(work, "son_candidates.txt")
    write(son_path, sorted(son1))
    son2 = job("job5_son_phase2", task("candidate-map", "--candidates", son_path),
               session_baskets, SUM, combiner=SUM)
    son_freq = {k: int(v) for k, v in kv(son2).items() if int(v) >= s010["min_count"]}
    apriori_freq = {r[0]: int(r[1]) for r in mining["session_all_rules"]["itemsets"]}
    mining["son"] = {"local_candidates": len(son1), "frequent": len(son_freq),
                     "same_as_apriori": son_freq == apriori_freq}
    results["mining"] = mining
    shutil.rmtree(work, ignore_errors=True)

    # ================= Job 6: joins =========================================
    out6 = job("job6a_host_risk_join", task("join-map"),
               out3 + out2 + out7 + seq_out["host"],
               task("join-reduce", "--how", "left"))
    jcols = ["total", "high", "malware", "priv_changes", "failed", "success", "failure_rate",
             "mean_severity", "bursts", "fail_then_success", "escalations"]
    joined = {}
    for l in out6:
        p = l.rstrip("\n").split("\t")
        joined[p[0]] = dict(zip(jcols, p[1:]))
    results["host_risk"] = dict(sorted(joined.items()))
    alerts_path = path.join(jobs_dir, "job4b_sequences_user.tsv")
    out6b = job("job6b_alert_evidence", task("evidence-map", "--alerts", alerts_path,
                                               "--minutes", 60),
                clean, task("identity"), reducers=1, partition_fields=1)
    evid = defaultdict(list)
    for l in out6b:
        key, _, val = l.rstrip("\n").partition("\t")
        aid, _, ts = key.rpartition("|")
        evid[aid].append([ts] + val.split(","))
    results["evidence"] = dict(evid)

    # ================= streaming comparison (watermarks) ======================
    results["streaming"] = stream_window_sim.compare(raw, 60)

    # ---------------- save -------------------------------------------------
    with open(path.join(a.out, "metrics.json"), "w") as f:
        json.dump(metrics, f, indent=2)
    with open(path.join(a.out, "data_quality.json"), "w") as f:
        json.dump(quality, f, indent=2)
    with open(path.join(a.out, "results.json"), "w") as f:
        json.dump(results, f, indent=2)
    summary = build_summary(a, quality, results, metrics)
    write(path.join(a.out, "summary.md"), [summary])
    if not a.quiet:
        print(summary)
    return results, metrics, quality


def build_summary(a, quality, res, metrics):
    s = ["# Cybersecurity Log Explorer - results\n",
         f"Input: `{path.basename(a.input)}` | map tasks: {a.splits} | reduce tasks: {a.reducers}\n",
         "## Data quality (Job 0)\n",
         table(["Measure", "Value"],
               [["Raw lines (incl. header)", quality["raw_lines"]],
                ["Clean records", quality["clean_records"]],
                ["Rejected rows", quality["rejected_rows"]]] +
               [[k, v] for k, v in quality["counters"].items()])]
    ev = res["event_severity"]
    if ev:
        rows = []
        for et in sorted(ev, key=lambda e: -sum(ev[e].values())):
            d = ev[et]
            rows.append([et, d.get("low", 0), d.get("medium", 0), d.get("high", 0), sum(d.values())])
        rows.append(["TOTAL"] + [sum(ev[e].get(x, 0) for e in ev) for x in ("low", "medium", "high")]
                    + [sum(sum(d.values()) for d in ev.values())])
        s += ["## Event types by severity (Job 1)\n",
              table(["event_type", "low", "medium", "high", "total"], rows)]
    if res["host_event"]:
        types = sorted({t for d in res["host_event"].values() for t in d})
        s += ["## Events by host and type (Job 1b, composite key host|event_type)\n",
              table(["host"] + types, [[h] + [d.get(t, 0) for t in types]
                                       for h, d in res["host_event"].items()])]
    for dim in ("user", "host"):
        d = res["failed_logins"].get(dim, {})
        if d:
            rows = [[k, v["failed"], v["success"], v["attempts"], f"{v['failure_rate']:.1%}"]
                    for k, v in sorted(d.items(), key=lambda kv: (-kv[1]["failed"], kv[0]))]
            s += [f"## Failed logins by {dim} (Job 2)\n",
                  table([dim, "failed", "success", "attempts", "failure rate"], rows)]
    for g in ("host", "user", "event_type"):
        d = res["severity_stats"].get(g, {})
        if d:
            s += [f"## Severity score by {g} (Job 7: low=1, medium=2, high=3)\n",
                  table([g, "count", "sum", "mean", "min", "max"],
                        [[k, v["count"], v["sum"], v["mean"], v["min"], v["max"]]
                         for k, v in sorted(d.items(), key=lambda kv: -kv[1]["mean"])])]
    if res["host_activity"]:
        rows = [[h] + list(v.values()) for h, v in sorted(res["host_activity"].items())]
        s += ["## Host activity profile (Job 3)\n",
              table(["host", "total", "high sev.", "malware", "failed logins", "priv. changes"], rows)]
    s.append(f"## Top-{a.top_k} rankings (Job 3, two-stage Top-K)\n")
    for name, rows in res["topk"].items():
        s.append(f"**{name}**: " + ", ".join(f"{r[0]}. {r[1]} ({r[2]})" for r in rows) + "\n\n")
    if res["topk_per_user"]:
        s += ["## Top-2 hosts per user by failed logins (Job 3b, per-entity Top-K)\n",
              table(["user", "1st", "2nd"],
                    [[u] + [f"{h} ({c})" for _, h, c in v] + [""] * (2 - len(v))
                     for u, v in res["topk_per_user"].items()])]
    if res["windows"]:
        rows = [[ws, d.get("login_failed", 0), d.get("malware_alert", 0),
                 d.get("privilege_change", 0), sum(d.values())] for ws, d in res["windows"].items()]
        s += [f"## {a.window_minutes}-minute tumbling windows (Job 4a)\n",
              table(["window start", "failed logins", "malware", "priv. changes", "all events"], rows)]
    hp = res["hopping"]
    s += [f"## Hopping windows (Job 4a: {hp['window_minutes']} min every {hp['hop_minutes']} min, "
          f"failed logins by host)\n",
          f"Each failed login falls in {hp['window_minutes'] // hp['hop_minutes']} overlapping "
          f"windows: {hp['failed_logins']} failed logins -> {hp['windows_emitted']} window counts.\n\n",
          table(["host", "busiest window start", "failed logins in window"],
                [[h, w, c] for h, (w, c) in hp["peak_by_host"].items()])]
    for ent, al in res["alerts"].items():
        s.append(f"## Sliding-window alerts by {ent} (Job 4b: {a.burst_window} min, "
                 f"threshold {a.burst_threshold})\n")
        s.append(f"- BURST alerts: {len(al['BURST'])}\n- FAIL_THEN_SUCCESS: "
                 f"{len(al['FAIL_THEN_SUCCESS'])}\n- ESCALATION: {len(al['ESCALATION'])}\n\n")
        if al["BURST"]:
            s.append(table(["entity", "start", "end", "peak in window", "fails in burst"], al["BURST"]))
        if al["FAIL_THEN_SUCCESS"]:
            s.append(table(["entity", "success at", "fails before", "first fail", "host"],
                           al["FAIL_THEN_SUCCESS"]))
        if al["ESCALATION"]:
            s.append(table(["entity", "suspicious success", "privilege change", "host"], al["ESCALATION"]))
    se = res["sessions"]
    s += [f"## Session windows (Job 4c, gap {se['gap_minutes']} min)\n",
          f"{se['count']} user sessions; mean {se['mean_events']} events, max {se['max_events']}, "
          f"{se['single_event']} single-event sessions.\n\n",
          table(["user", "start", "end", "minutes", "events", "failed logins", "event types"],
                se["most_failed"])]
    for label, m in res["mining"].items():
        if label == "son":
            s.append(f"## SON (Job 5): {m['local_candidates']} local candidates, "
                     f"{m['frequent']} globally frequent, identical to Apriori: {m['same_as_apriori']}\n\n")
            continue
        s.append(f"## Frequent itemsets - {label} ({m['baskets']} baskets, min support "
                 f"{m['min_support']} = {m['min_count']} baskets, min confidence {m['min_confidence']}"
                 + (f", lift > {m['min_lift']}" if m["min_lift"] is not None else "") + ")\n")
        if m["pcy"]:
            p = m["pcy"]
            s.append(f"PCY: {p['frequent_buckets']}/{p['buckets']} frequent buckets; candidate pairs "
                     f"{p['pairs_from_apriori']} -> {p['pairs_after_pcy']}. Passes: "
                     + ", ".join(f"size {x['size']}: {x['candidates']} candidates -> {x['frequent']} frequent"
                                 for x in m["passes"]) + "\n\n")
        if m["itemsets"]:
            s.append(table(["itemset", "count", "support"], m["itemsets"]))
        if m["rules"]:
            s.append(f"{len(m['rules'])} rules; top 10 by lift:\n\n")
            s.append(table(["if", "then", "support", "confidence", "lift", "leverage", "conviction"],
                           m["rules"][:10]))
    if res["host_risk"]:
        s += ["## Host risk profile (Job 6a, reduce-side left join of Jobs 2, 3, 4b, 7)\n",
              table(["host"] + list(next(iter(res["host_risk"].values())).keys()),
                    [[h] + list(v.values()) for h, v in res["host_risk"].items()])]
    if res["evidence"]:
        s.append("## Alert evidence (Job 6b, broadcast join, +/- 60 min)\n")
        for aid, rows in res["evidence"].items():
            s.append(f"**{aid}**\n\n")
            s.append(table(["time", "event_id", "host", "event_type", "source_ip", "severity"], rows))
    st = res["streaming"]
    s += [f"## Streaming comparison (watermarks, {st['window_minutes']}-min windows of failed logins)\n",
          table(["allowed lateness (min)", "dedupe", "late events", "late ids", "duplicates dropped",
                 "windows differing from batch", "ids held in memory at end"],
                [[r["lateness_minutes"], r["dedupe"], r["late_events"], r["late_event_ids"],
                  r["duplicates_dropped"], r["windows_differing_from_batch"],
                  r["ids_remembered_at_end"]] for r in st["runs"]])]
    s.append("## Job metrics\n")
    rows = [[m["job"], m["map_input_records"], m["map_output_records"],
             m.get("combine_output_records") if m.get("combine_output_records") is not None else "-",
             m.get("shuffle_records", "-"), m.get("reducer_input_records", "-"),
             m.get("skew_max_over_mean", "-"), m["output_records"], m.get("task_attempts", "-"),
             m["total_seconds"]]
            for m in metrics]
    s.append(table(["job", "map in", "map out", "after combiner", "shuffled", "per reducer",
                    "skew", "out", "task attempts", "sec"], rows))
    return "\n".join(s)


if __name__ == "__main__":
    main()
