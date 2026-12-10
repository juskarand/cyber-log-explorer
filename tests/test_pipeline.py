"""Tests: normal input, edge cases and independent cross-checks.

Run from the project root:  python3 -m unittest -v tests/test_pipeline.py
"""
import contextlib
import io
from os import path, remove, listdir
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from datetime import datetime

ROOT = path.dirname(path.dirname(path.abspath(__file__)))

import explore
import generate_logs
import run_pipeline
from logexplorer.common import parse_raw_line, window_start
from logexplorer.patterns import apriori_gen, local_apriori
from logexplorer.runner import balanced_partitioner, run_job, task

DATA = path.join(ROOT, "data", "sample_logs.csv")
TDATA = path.join(ROOT, "tests", "data")
SAMPLE_TEXT, TRUTH = generate_logs.generate()      # what was injected into the sample


def run(input_path, **kw):
    out = tempfile.mkdtemp()
    argv = ["--input", input_path, "--out", out, "--quiet"]
    for k, v in kw.items():
        flag = f"--{k.replace('_', '-')}"
        argv += [flag] if v is True else [flag, str(v)]
    res, metrics, quality = run_pipeline.main(argv)
    return res, metrics, quality, out


def reference_records():
    """Independent re-implementation with plain csv (no MapReduce code):
    drop malformed rows and exact duplicates, blank user -> "unknown"."""
    import csv
    types = {"login_failed", "login_success", "file_access", "malware_alert", "privilege_change"}
    with open(DATA) as f:
        rows = list(csv.DictReader(f))
    seen, out = set(), []
    for r in rows:
        try:
            datetime.fromisoformat(r["timestamp"])
        except ValueError:
            continue
        if (not r["event_id"].isdigit() or r["event_type"] not in types
                or r["severity"] not in ("low", "medium", "high")):
            continue
        key = tuple(r.values())
        if key in seen:
            continue
        seen.add(key)
        r["user"] = r["user"] or "unknown"
        out.append(r)
    return out


class TestNormalInput(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res, cls.metrics, cls.quality, cls.out = run(DATA, part_files=True)
        cls.ref = reference_records()

    def test_sample_is_reproducible(self):
        """data/sample_logs.csv is exactly what generate_logs.py writes."""
        with open(DATA) as f:
            self.assertEqual(f.read(), SAMPLE_TEXT)

    def test_record_counts(self):
        q, c = self.quality, self.quality["counters"]
        self.assertEqual(q["raw_lines"], TRUTH["data_rows"] + 1)         # + header
        self.assertEqual(q["clean_records"], TRUTH["unique_events"])
        self.assertEqual(q["clean_records"], len(self.ref))
        self.assertEqual(q["rejected_rows"], len(TRUTH["rejected"]))
        for reason in TRUTH["rejected"]:
            self.assertEqual(c[f"DataQuality.rejected_{reason}"], 1, reason)
        self.assertEqual(c["DataQuality.duplicate_exact_removed"], 1)
        self.assertEqual(c["DataQuality.missing_user_filled"], 1)
        self.assertEqual(c["DataQuality.bad_ip_filled"], 1)

    def test_event_counts_match_reference(self):
        ref = Counter((r["event_type"], r["severity"]) for r in self.ref)
        got = {(et, sev): n for et, d in self.res["event_severity"].items() for sev, n in d.items()}
        self.assertEqual(got, dict(ref))

    def test_failed_logins_match_reference(self):
        ref = Counter(r["user"] for r in self.ref if r["event_type"] == "login_failed")
        got = {u: v["failed"] for u, v in self.res["failed_logins"]["user"].items() if v["failed"]}
        self.assertEqual(got, dict(ref))

    def test_host_totals_and_topk(self):
        ref = Counter(r["host"] for r in self.ref)
        got = {h: v["total"] for h, v in self.res["host_activity"].items()}
        self.assertEqual(got, dict(ref))
        expected = sorted(ref.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
        topk = [(r[1], int(r[2])) for r in self.res["topk"]["hosts_by_total_events"]]
        self.assertEqual(topk, expected)

    def test_windows_sum_to_total(self):
        total = sum(sum(d.values()) for d in self.res["windows"].values())
        self.assertEqual(total, TRUTH["unique_events"])

    def test_itemset_support_matches_reference(self):
        baskets = {}
        for r in self.ref:
            if r["user"] == "unknown":
                continue
            ws = window_start(datetime.fromisoformat(r["timestamp"]), 360)
            baskets.setdefault((r["user"], ws), set()).add(r["event_type"])
        n = len(baskets)
        pair = sum(1 for b in baskets.values() if {"login_failed", "login_success"} <= b)
        m = self.res["mining"]["window_s010_all_rules"]
        self.assertEqual(m["baskets"], n)
        got = {row[0]: int(row[1]) for row in m["itemsets"]}
        self.assertEqual(got["login_failed+login_success"], pair)

    def test_session_baskets_match_reference(self):
        """Session windows (gap 90 min) recomputed with plain Python."""
        by_user = {}
        for r in self.ref:
            if r["user"] != "unknown":
                by_user.setdefault(r["user"], []).append(
                    (datetime.fromisoformat(r["timestamp"]), r["event_type"]))
        sessions = []
        for evs in by_user.values():
            evs.sort()
            cur = [evs[0]]
            for prev, nxt in zip(evs, evs[1:]):
                if (nxt[0] - prev[0]).total_seconds() > 90 * 60:
                    sessions.append(cur)
                    cur = []
                cur.append(nxt)
            sessions.append(cur)
        self.assertEqual(self.res["sessions"]["count"], len(sessions))
        m = self.res["mining"]["session_s010_c060"]
        self.assertEqual(m["baskets"], len(sessions))
        n_pair = sum(1 for s in sessions
                     if {"login_failed", "login_success"} <= {e[1] for e in s})
        got = {row[0]: int(row[1]) for row in m["itemsets"]}
        self.assertEqual(got["login_failed+login_success"], n_pair)

    def test_apriori_finds_every_frequent_itemset(self):
        """Brute force: check every possible itemset of the 5 event types
        (2^5 - 1 = 31) on the session baskets, with no Apriori pruning and
        no size limit. Apriori must find exactly the same frequent itemsets."""
        from itertools import combinations
        with open(path.join(self.out, "jobs", "job4c_session_baskets.tsv")) as f:
            tx = [set(l.rstrip("\n").split("\t")[1].split(",")) for l in f]
        items = sorted(set().union(*tx))
        min_count = -(-len(tx) // 10)            # ceil(0.10 * n)
        brute = {}
        for k in range(1, len(items) + 1):
            for c in combinations(items, k):
                n = sum(1 for t in tx if t.issuperset(c))
                if n >= min_count:
                    brute["+".join(c)] = n
        ours = {r[0]: int(r[1]) for r in self.res["mining"]["session_all_rules"]["itemsets"]}
        self.assertEqual(ours, brute)
        self.assertTrue(any(name.count("+") == 3 for name in ours))   # a 4-itemset exists

    def test_son_equals_apriori(self):
        self.assertTrue(self.res["mining"]["son"]["same_as_apriori"])

    def test_support_thresholds(self):
        """Lowering support from 0.15 to 0.10 can only add itemsets (anti-monotone support),
        and the strong-rule filter keeps only confidence >= 0.70 and lift > 1."""
        hi = self.res["mining"]["session_s015_c060"]["itemsets"]
        lo = self.res["mining"]["session_s010_c060"]["itemsets"]
        self.assertTrue({r[0] for r in hi} <= {r[0] for r in lo})
        self.assertGreater(len(lo), len(hi))
        for r in self.res["mining"]["session_strong"]["rules"]:
            self.assertGreaterEqual(float(r[3]), 0.70)
            self.assertGreater(float(r[4]), 1.0)

    def test_joins_and_evidence(self):
        risk = self.res["host_risk"]
        self.assertEqual(sorted(risk), sorted(generate_logs.HOSTS))
        for host in risk:
            self.assertEqual(int(risk[host]["failed"]),
                             self.res["failed_logins"]["host"][host]["failed"])
        bf = TRUTH["brute_force"]
        evidence = next(v for k, v in self.res["evidence"].items()
                        if k.startswith(f"BURST:{bf['user']}"))
        self.assertTrue({str(i) for i in bf["event_ids"]} <= {row[1] for row in evidence})

    def test_injected_incidents_detected(self):
        """Every attack the generator injected is found by the jobs."""
        bf, spray = TRUTH["brute_force"], TRUTH["password_spray"]
        user = self.res["alerts"]["user"]
        self.assertIn(bf["user"], [r[0] for r in user["ESCALATION"]])
        self.assertEqual([r[3] for r in user["ESCALATION"] if r[0] == bf["user"]], [bf["admin_host"]])
        burst = [r for r in user["BURST"] if r[0] == bf["user"]]
        self.assertTrue(burst and int(burst[0][4]) == bf["failed_logins"])
        self.assertIn([bf["user"], str(bf["failed_logins"])],
                      [[r[0], r[2]] for r in user["FAIL_THEN_SUCCESS"]])
        host_bursts = self.res["alerts"]["host"]["BURST"]
        self.assertTrue(any(r[0] == spray["host"] and int(r[4]) >= len(spray["users"])
                            for r in host_bursts))
        self.assertEqual(self.res["topk"]["hosts_by_malware"][0][1], TRUTH["malware"]["host"])
        self.assertEqual(self.res["topk"]["users_by_failed_logins"][0][1], bf["user"])
        # the analyst view ranks them: escalation first, spray labelled with its IP
        alerts = explore.build_alerts(self.res, explore._failed_logins(self.out))
        self.assertEqual((alerts[0][0], alerts[0][2], alerts[0][3]), ("CRITICAL", "ESCALATION", bf["user"]))
        self.assertTrue(any(f"password spray from {spray['ip']}" in a[4] for a in alerts))
        self.assertEqual(explore.host_scores(self.res, alerts)[0][1], bf["host"])

    def test_streaming_vs_batch(self):
        runs = self.res["streaming"]["runs"]
        self.assertEqual(runs[0]["late_event_ids"], [TRUTH["duplicate_event_id"]])  # late copy
        self.assertEqual(runs[0]["windows_differing_from_batch"], 0)
        self.assertEqual(runs[3]["windows_differing_from_batch"], 1)  # no dedupe -> overcount

    def test_out_of_order_counter(self):
        self.assertEqual(self.quality["counters"]["DataQuality.out_of_order_arrivals"], 1)

    def test_hadoop_style_output(self):
        d = path.join(self.out, "hdfs", "job1_event_severity")
        files = sorted(listdir(d))
        self.assertIn("_SUCCESS", files)
        self.assertEqual([f for f in files if f.startswith("part-")],
                         ["part-00000", "part-00001", "part-00002"])

    def test_result_independent_of_task_counts(self):
        """Changing map/reduce task counts must not change any answer."""
        res2, _, _, _ = run(DATA, splits=1, reducers=1)
        self.assertEqual(res2["event_severity"], self.res["event_severity"])
        self.assertEqual(res2["failed_logins"], self.res["failed_logins"])
        self.assertEqual(res2["topk"], self.res["topk"])
        self.assertEqual(res2["alerts"], self.res["alerts"])
        # SON's local candidate count depends on how the data is split (by
        # design); its final answer does not
        m1 = {k: v for k, v in res2["mining"].items() if k != "son"}
        m2 = {k: v for k, v in self.res["mining"].items() if k != "son"}
        self.assertEqual(m1, m2)
        self.assertTrue(res2["mining"]["son"]["same_as_apriori"])
        self.assertEqual(res2["host_risk"], self.res["host_risk"])
        self.assertEqual(res2["severity_stats"], self.res["severity_stats"])


class TestEdgeCases(unittest.TestCase):
    def test_bad_rows(self):
        res, _, q, out = run(path.join(TDATA, "edge_cases.csv"))
        c = q["counters"]
        self.assertEqual(q["clean_records"], 7)
        for reason in ("bad_timestamp", "invalid_severity", "missing_host",
                       "unknown_event_type", "wrong_field_count", "bad_event_id"):
            self.assertEqual(c[f"DataQuality.rejected_{reason}"], 1, reason)
        self.assertEqual(c["DataQuality.missing_user_filled"], 1)
        self.assertEqual(c["DataQuality.bad_ip_filled"], 1)
        self.assertEqual(c["DataQuality.duplicate_exact_removed"], 1)
        self.assertEqual(c["DataQuality.duplicate_conflict_removed"], 1)
        self.assertEqual(q["rejected_rows"], 6)
        # " HIGH " and "Login_Failed" were normalised, not rejected
        self.assertEqual(res["event_severity"]["login_failed"]["high"], 1)
        # user "unknown" is excluded from per-user sequences
        with open(path.join(out, "jobs", "job4b_sequences_user.tsv")) as f:
            self.assertNotIn("unknown", f.read())

    def test_empty_file(self):
        res, metrics, q, _ = run(path.join(TDATA, "empty.csv"))
        self.assertEqual(q["clean_records"], 0)
        self.assertEqual(res["event_severity"], {})
        self.assertEqual(res["mining"]["session_s010_c060"]["itemsets"], [])
        self.assertEqual(res["host_risk"], {})
        self.assertTrue(all(m["output_records"] == 0 for m in metrics))

    def test_explore_cli(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            explore.main(["--input", path.join(TDATA, "edge_cases.csv"), "--out", tempfile.mkdtemp()])
        text = buf.getvalue()
        self.assertIn("7 events (6 rejected", text)
        self.assertIn("RISKIEST HOSTS", text)

    def test_header_only(self):
        res, _, q, _ = run(path.join(TDATA, "header_only.csv"))
        self.assertEqual(q["clean_records"], 0)
        self.assertEqual(q["counters"]["DataQuality.rejected_header"], 1)

    def test_parse_raw_line_cases(self):
        rec, reason, notes = parse_raw_line("1,2026-10-01T06:00:00,host-A,,login_failed,1.2.3.4,LOW")
        self.assertIsNone(reason)
        self.assertEqual((rec["user"], rec["severity"]), ("unknown", "low"))
        self.assertEqual(parse_raw_line("")[1], "blank_line")
        self.assertEqual(parse_raw_line('1,"unterminated')[1], "wrong_field_count")

    def test_window_boundaries(self):
        # start included, end excluded
        self.assertEqual(window_start(datetime(2026, 10, 1, 12, 0, 0), 360),
                         datetime(2026, 10, 1, 12, 0, 0))
        self.assertEqual(window_start(datetime(2026, 10, 1, 11, 59, 59), 360),
                         datetime(2026, 10, 1, 6, 0, 0))


class TestJobs(unittest.TestCase):
    def _seq(self, minutes_of_fails, success_at=None, **kw):
        from datetime import timedelta
        base = datetime(2026, 10, 1, 10, 0, 0)

        def ts(m):
            return (base + timedelta(minutes=m)).strftime("%Y-%m-%dT%H:%M:%S")
        lines = [f"u1|{ts(m)}\tlogin_failed,host-A,{i}\n" for i, m in enumerate(minutes_of_fails)]
        if success_at is not None:
            lines.append(f"u1|{ts(success_at)}\tlogin_success,host-A,99\n")
        args = []
        for k, v in kw.items():
            args += [f"--{k.replace('_', '-')}", v]
        out, _ = run_job("t", task("identity"), lines,
                         task("alerts-reduce", *args), None, 2, 1, partition_fields=1)
        return [l.split("\t")[0] for l in out]

    def test_burst_detected(self):
        self.assertIn("BURST", self._seq([0, 20, 40]))

    def test_burst_window_edge(self):
        # 0, 30, 59 fit in one 60-minute window; at 60 the first failure has
        # slid out (window is (t-60min, t]), so 0, 30, 60 is not a burst
        self.assertIn("BURST", self._seq([0, 30, 59]))
        self.assertNotIn("BURST", self._seq([0, 30, 60]))
        self.assertNotIn("BURST", self._seq([0, 31]))      # only 2 failures

    def test_fail_then_success(self):
        self.assertIn("FAIL_THEN_SUCCESS", self._seq([0, 10], success_at=20))
        self.assertNotIn("FAIL_THEN_SUCCESS", self._seq([0], success_at=20))

    def test_topk_ties_and_multiple_splits(self):
        lines = [f"{n}\t{c}\n" for n, c in
                 [("b", 5), ("a", 5), ("c", 9), ("d", 1), ("e", 5), ("f", 2)]]
        for splits in (1, 3, 6):
            out, _ = run_job("t", task("topk-map", "--k", 3), lines,
                             task("topk-reduce", "--k", 3), None, splits, 1)
            self.assertEqual([l.split("\t")[1] for l in out], ["c", "a", "b"])

    def test_topk_rejects_k_below_one(self):
        for k in ("0", "-1"):
            p = subprocess.run([sys.executable, "-m", "logexplorer", "topk-map",
                                "--k", k], input="a\t1\n", capture_output=True, text=True,
                               cwd=ROOT)
            self.assertEqual(p.returncode, 2)
            self.assertIn("at least 1", p.stderr)

    def test_combiner_does_not_change_answer(self):
        with open(path.join(ROOT, "tests", "data", "edge_cases.csv")) as f:
            raw = f.readlines()
        clean, _ = run_job("c", task("clean-map"), raw, task("clean-reduce"), None, 2, 2)
        clean = [l for l in clean if not l.startswith("REJECT")]
        a, _ = run_job("x", task("events-map"), clean, task("sum"), None, 3, 2)
        b, _ = run_job("x", task("events-map"), clean, task("sum"),
                       task("sum"), 3, 2)
        self.assertEqual(sorted(a), sorted(b))

    def test_sum_reducer_skips_bad_values(self):
        out, _ = run_job("t", task("identity"), ["k\t1,2\n", "k\tx,y\n", "k\t3,4\n"],
                         task("sum"), None, 1, 1)
        self.assertEqual(out, ["k\t4,6\n"])

    def test_runner_matches_unix_pipeline(self):
        """mr_local gives the same answer as: cat | mapper | sort | reducer."""
        cmd = (f"cat '{DATA}' | {sys.executable} -m logexplorer clean-map 2>/dev/null | LC_ALL=C sort "
               f"| {sys.executable} -m logexplorer clean-reduce 2>/dev/null "
               f"| grep -v '^REJECT' | {sys.executable} -m logexplorer events-map 2>/dev/null "
               f"| LC_ALL=C sort | {sys.executable} -m logexplorer sum 2>/dev/null")
        unix = subprocess.run(cmd, shell=True, cwd=ROOT, capture_output=True, text=True).stdout
        with open(DATA) as f:
            raw = f.readlines()
        clean, _ = run_job("c", task("clean-map"), raw, task("clean-reduce"), None, 4, 3)
        clean = [l for l in clean if not l.startswith("REJECT")]
        ours, _ = run_job("e", task("events-map"), clean, task("sum"),
                          task("sum"), 4, 3)
        self.assertEqual(sorted(unix.splitlines()), sorted(l.rstrip("\n") for l in ours))


def clean_line(eid, hhmm, event_type="login_failed", user="u1", host="host-A",
               severity="low", day="2026-10-01"):
    return f"{eid}\t{day}T{hhmm}:00\t{host}\t{user}\t{event_type}\t10.0.0.1\t{severity}\n"


class TestWorkedExamples(unittest.TestCase):
    """Small examples with known answers (from the course slides), run through our jobs."""

    def _windows(self, times, size, hop=0):
        lines = [clean_line(i, t) for i, t in enumerate(times)]
        args = ["--window-minutes", size] + (["--hop-minutes", hop] if hop else [])
        out, _ = run_job("w", task("window-map", *args), lines,
                         task("sum"), task("sum"), 2, 2)
        return {l.split("\t")[0][11:16]: int(l.split("\t")[1]) for l in out}

    def test_tumbling_window_example(self):
        got = self._windows(["10:01", "10:02", "10:04", "10:06", "10:08", "10:11"], 5)
        self.assertEqual(got, {"10:00": 3, "10:05": 2, "10:10": 1})

    def test_hopping_window_example(self):
        got = self._windows(["10:02", "10:07", "10:09", "10:12", "10:16"], 10, 5)
        self.assertEqual({k: got[k] for k in ("10:00", "10:05", "10:10")},
                         {"10:00": 3, "10:05": 3, "10:10": 2})

    def test_session_window_example(self):
        lines = [clean_line(i, t, "file_access") for i, t in
                 enumerate(["09:00", "09:04", "09:09", "09:25"])]
        out, _ = run_job("s", task("seq-map"), lines,
                         task("session-reduce", "--gap-minutes", 10), None, 2, 1,
                         partition_fields=1)
        self.assertEqual([l.split("\t")[5] for l in out], ["3", "1"])   # events per session

    def test_secondary_sort_example(self):
        rows = [("U1", "09:10", "login_success"), ("U2", "09:05", "file_access"),
                ("U1", "09:02", "file_access"), ("U1", "09:15", "login_failed"),
                ("U2", "09:01", "login_success")]
        lines = [clean_line(i, t, e, user=u) for i, (u, t, e) in enumerate(rows)]
        mapped, _ = run_job("m", task("seq-map"), lines, None, None, 3, 0)
        out, _ = run_job("r", task("identity"), mapped,
                         task("identity"), None, 1, 2, partition_fields=1)
        order = [l.split("\t")[0] for l in sorted(out)]
        self.assertEqual([k[-8:-3] for k in order if k.startswith("U1")], ["09:02", "09:10", "09:15"])

    def test_topk_example(self):
        pages = ["/a", "/b", "/a", "/c", "/b", "/a", "/d", "/b", "/c"]
        counts = Counter(pages)
        lines = [f"{p}\t{c}\n" for p, c in counts.items()]
        for k, expected in ((2, ["/a", "/b"]), (3, ["/a", "/b", "/c"])):
            out, _ = run_job("t", task("topk-map", "--k", k), lines,
                             task("topk-reduce", "--k", k), None, 2, 1)
            self.assertEqual([l.split("\t")[1] for l in out], expected)

    def test_join_inner_vs_left(self):
        lines = ["host-A\t10,1,1,2,0\n", "host:host-A\t2\t3\t5\t0.400\n",
                 "host-Z\t4,0,0,0,0\n",                      # activity but no logins
                 "host:host-Q\t1\t0\t1\t1.000\n"]           # logins but no activity
        for how, hosts in (("left", ["host-A", "host-Z"]), ("inner", ["host-A"])):
            out, m = run_job("j", task("join-map"), lines,
                             task("join-reduce", "--how", how), None, 2, 2)
            self.assertEqual(sorted(l.split("\t")[0] for l in out), hosts)
        self.assertEqual(m["counters"]["Join.unmatched_no_activity"], 1)

    def test_rule_metrics_small_example(self):
        """Five-basket example: support(bread)=0.8, support({bread,milk})=0.6,
        confidence(beer -> diapers)=1.0 (conviction = inf)."""
        tx = [["bread", "milk", "eggs"], ["bread", "diapers", "beer", "eggs"],
              ["milk", "diapers", "beer"], ["bread", "milk", "diapers", "beer"],
              ["bread", "milk", "diapers"]]
        freq = local_apriori([set(t) for t in tx], min_count=2)     # 40% of 5
        lines = [f"{'+'.join(k)}\t{v}\n" for k, v in freq.items()] + ["__BASKETS__\t5\n"]
        out = subprocess.run([sys.executable, "-m", "logexplorer", "rules",
                              "--min-support", "0.4"], input="".join(lines),
                             capture_output=True, text=True, cwd=ROOT).stdout.splitlines()
        items = {r.split("\t")[1]: float(r.split("\t")[3]) for r in out if r.startswith("ITEMSET")}
        self.assertAlmostEqual(items["bread"], 0.8)
        self.assertAlmostEqual(items["bread+milk"], 0.6)
        rule = next(r.split("\t") for r in out if r.startswith("RULE\tbeer\tdiapers"))
        self.assertAlmostEqual(float(rule[4]), 1.0)          # confidence
        self.assertAlmostEqual(float(rule[5]), 1.25)         # lift = 1 / 0.8
        self.assertEqual(rule[7], "inf")                      # conviction

    def test_apriori_prune(self):
        # {A,C} infrequent -> {A,B,C} is pruned before counting
        self.assertEqual(apriori_gen([("A", "B"), ("B", "C")]), [])
        self.assertEqual(apriori_gen([("A", "B"), ("A", "C"), ("B", "C")]), [("A", "B", "C")])

    def test_average_needs_sum_and_count(self):
        """Partition A: 10, 20; partition B: 90. Correct mean 40, not 52.5."""
        lines = ["k\t10,1,10,10\n", "k\t20,1,20,20\n", "k\t90,1,90,90\n"]
        out, _ = run_job("avg", task("identity"), lines,
                         task("stats-reduce", "--final"), task("stats-reduce"), 2, 1)
        self.assertEqual(out[0].split("\t")[3], "40.000")
        self.assertEqual(out[0].rstrip("\n").split("\t")[4:], ["10", "90"])   # min, max
        self.assertNotAlmostEqual((15 + 90) / 2, 40)     # averaging averages is wrong


class TestRunnerFeatures(unittest.TestCase):
    def test_failed_task_is_retried(self):
        marker = path.join(tempfile.mkdtemp(), "failed_once")
        flaky = [sys.executable, path.join(ROOT, "tests", "flaky_mapper.py"), marker]
        out, m = run_job("flaky", flaky, ["a\t1\n"], task("sum"), None, 1, 1)
        self.assertEqual(out, ["a\t1\n"])
        self.assertEqual(m["failed_attempts"], 1)
        remove(marker)
        with self.assertRaises(RuntimeError):
            run_job("flaky", flaky, ["a\t1\n"], None, None, 1, 0, max_attempts=1)

    def test_balanced_partitioner_beats_hash_for_few_keys(self):
        with open(DATA) as f:
            raw = f.readlines()
        clean, _ = run_job("c", task("clean-map"), raw, task("clean-reduce"), None, 2, 2)
        clean = [l for l in clean if not l.startswith("REJECT")]
        counts = Counter(l.split("\t")[2] for l in clean)
        _, mh = run_job("h", task("activity-map"), clean, task("sum"), None, 4, 3)
        _, mb = run_job("b", task("activity-map"), clean, task("sum"), None, 4, 3,
                        partitioner=balanced_partitioner(counts, 3))
        self.assertLess(mb["skew_max_over_mean"], mh["skew_max_over_mean"])




class TestOptionalLibraries(unittest.TestCase):
    """Cross-checks that run only when the library is installed."""

    def test_mlxtend_apriori_agrees(self):
        try:
            import pandas as pd
            from mlxtend.frequent_patterns import apriori
            from mlxtend.preprocessing import TransactionEncoder
        except ImportError:
            self.skipTest("mlxtend not installed")
        res, _, _, out = run(DATA)
        with open(path.join(out, "jobs", "job4c_session_baskets.tsv")) as f:
            tx = [l.rstrip("\n").split("\t")[1].split(",") for l in f]
        te = TransactionEncoder()
        df = pd.DataFrame(te.fit(tx).transform(tx), columns=te.columns_)
        freq = apriori(df, min_support=0.10, use_colnames=True)
        theirs = {"+".join(sorted(s)): round(v, 3) for s, v in zip(freq.itemsets, freq.support)}
        ours = {r[0]: float(r[2]) for r in res["mining"]["session_s010_c060"]["itemsets"]}
        self.assertEqual(theirs, ours)

    def test_pyspark_agrees(self):
        try:
            import pyspark
        except ImportError:
            self.skipTest("pyspark not installed")
        from spark import pyspark_jobs
        res, _, _, out = run(DATA)
        # keep the script's printed JSON out of the test log
        with contextlib.redirect_stdout(io.StringIO()):
            spark = pyspark_jobs.main(["--out", path.join(out, "spark.json")])
        self.assertEqual(spark["clean_records"], TRUTH["unique_events"])
        ours = {f"{et}|{sev}": n for et, d in res["event_severity"].items() for sev, n in d.items()}
        self.assertEqual(spark["event_severity"], ours)
        self.assertEqual([list(t) for t in spark["top3_hosts"]],
                         [[r[1], int(r[2])] for r in res["topk"]["hosts_by_total_events"]])


if __name__ == "__main__":
    unittest.main()
