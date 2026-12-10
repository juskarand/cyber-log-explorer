#!/usr/bin/env python3
"""Analyst view: run the whole pipeline on a log file and print what matters.

    python3 explore.py                          # the bundled sample
    python3 explore.py --input mylogs.csv       # your own CSV, same 7 columns
    python3 explore.py --input mylogs.csv --all --top 10

Prints data quality, alerts ranked by severity, the riskiest hosts and the
noisiest source IPs and users. Every table behind it is in <out>/summary.md
and <out>/jobs/.

Alert levels
  CRITICAL  ESCALATION: a login that followed a run of failures, then a
            privilege change by the same account within the window
  HIGH      BURST with >= 5 failed logins in the window, or a success after
            >= 5 failures; a host burst touching >= 3 accounts from one IP
            is labelled as a likely password spray
  MEDIUM    smaller BURSTs
  LOW       a success after 2-4 failures (usually a mistyped password;
            hidden unless --all)

Host risk score (shown with its parts, so it can be checked):
  alert points (CRITICAL 25, HIGH 10, MEDIUM 3, LOW 1, for each alert on
  the host) + 2 x malware alerts + 0.5 x high-severity events
"""
import argparse
import os
import sys
from collections import Counter
from datetime import datetime

import run_pipeline

ROOT = os.path.dirname(os.path.abspath(__file__))
LEVELS = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
POINTS = {"CRITICAL": 25, "HIGH": 10, "MEDIUM": 3, "LOW": 1}


def _t(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S")


def _n(count, word):
    return f"{count} {word}" + ("" if count == 1 else "s")


def _short(text):
    return text.replace("T", " ")[:16]


def _failed_logins(out_dir):
    """(time, host, user, ip) of every failed login, from the cleaned events."""
    rows = []
    with open(os.path.join(out_dir, "clean_events.tsv")) as f:
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) == 7 and p[4] == "login_failed":
                rows.append((_t(p[1]), p[2], p[3], p[5]))
    return rows


def build_alerts(res, failed):
    alerts = []                       # (level, time, kind, entity, detail, host)
    user = res["alerts"]["user"]
    host = res["alerts"]["host"]
    for entity, success, priv, on_host in user["ESCALATION"]:
        mins = int((_t(priv) - _t(success)).total_seconds() // 60)
        alerts.append(("CRITICAL", success, "ESCALATION", entity,
                       f"logged in after failures, privilege change on {on_host} {mins} min later",
                       on_host))
    for entity, start, end, peak, n in user["BURST"]:
        level = "HIGH" if int(peak) >= 5 else "MEDIUM"
        lo, hi = _t(start), _t(end)
        hosts = Counter(r[1] for r in failed if r[2] == entity and lo <= r[0] <= hi)
        on_host = hosts.most_common(1)[0][0] if hosts else None
        alerts.append((level, start, "BURST", entity,
                       f"{n} failed logins {_short(start)[11:]}-{_short(end)[11:]}"
                       f" (peak {peak} in window)" + (f" on {on_host}" if on_host else ""), on_host))
    for entity, start, end, peak, n in host["BURST"]:
        lo, hi = _t(start), _t(end)
        hits = [r for r in failed if r[1] == entity and lo <= r[0] <= hi]
        users = {r[2] for r in hits}
        ips = {r[3] for r in hits}
        detail = f"{n} failed logins, {_n(len(users), 'account')}, {_n(len(ips), 'source IP')}"
        level = "HIGH" if int(peak) >= 5 else "MEDIUM"
        if len(users) >= 3 and len(ips) == 1:
            level, detail = "HIGH", detail + f" -> likely password spray from {next(iter(ips))}"
        alerts.append((level, start, "BURST", f"host {entity}", detail, entity))
    for entity, success, fails, first, on_host in user["FAIL_THEN_SUCCESS"]:
        level = "HIGH" if int(fails) >= 5 else "LOW"
        alerts.append((level, success, "FAIL_THEN_SUCCESS", entity,
                       f"success on {on_host} after {fails} failures since {_short(first)[11:]}",
                       on_host))
    alerts.sort(key=lambda a: (LEVELS[a[0]], a[1]))
    return alerts


def host_scores(res, alerts):
    points = Counter()
    for level, *_rest, on_host in alerts:
        if on_host:
            points[on_host] += POINTS[level]
    rows = []
    for h, v in res["host_risk"].items():
        malware, high = int(v["malware"]), int(v["high"])
        score = points[h] + 2 * malware + 0.5 * high
        rows.append((score, h, points[h], malware, high, int(v["total"])))
    rows.sort(key=lambda r: (-r[0], r[1]))
    return rows


def table(header, rows):
    widths = [max(len(str(x)) for x in col) for col in zip(header, *rows)]
    line = "  ".join(f"{{:<{w}}}" for w in widths)
    return "\n".join(("  " + line.format(*map(str, r))).rstrip() for r in [header, *rows])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog=__doc__.split("\n", 1)[1])
    ap.add_argument("--input", default=os.path.join(ROOT, "data", "sample_logs.csv"))
    ap.add_argument("--out", default=os.path.join(ROOT, "output"))
    ap.add_argument("--top", type=int, default=5, help="rows per ranking (default 5)")
    ap.add_argument("--all", action="store_true", help="also show LOW alerts")
    a = ap.parse_args(argv)
    if not os.path.isfile(a.input):
        sys.exit(f"no such file: {a.input}")

    res, _metrics, q = run_pipeline.main(["--input", a.input, "--out", a.out, "--quiet"])
    c = q["counters"]
    dupes = c.get("DataQuality.duplicate_exact_removed", 0) + c.get("DataQuality.duplicate_conflict_removed", 0)
    print(f"\nCybersecurity Log Explorer - {os.path.relpath(a.input)}")
    blank = c.get("DataQuality.missing_user_filled", 0)
    print(f"{q['raw_lines'] - 1:,} rows -> {q['clean_records']:,} events "
          f"({q['rejected_rows']} rejected, {_n(dupes, 'duplicate')} removed, "
          f"{_n(blank, 'blank user')} kept as 'unknown')")
    if not q["clean_records"]:
        print("Nothing to analyse.")
        return 0

    failed = _failed_logins(a.out)
    alerts = build_alerts(res, failed)
    shown = [x for x in alerts if a.all or x[0] != "LOW"]
    hidden = len(alerts) - len(shown)
    print(f"\nALERTS ({len(alerts)} total" + (f", {hidden} LOW hidden - use --all" if hidden else "") + ")")
    if shown:
        print(table(["level", "time", "alert", "who", "detail"],
                    [(lv, _short(t), k, e, d) for lv, t, k, e, d, _h in shown]))
    else:
        print("  none")

    print("\nRISKIEST HOSTS  (score = alert points + 2 x malware + 0.5 x high-severity)")
    print(table(["host", "score", "alert pts", "malware", "high-sev", "events"],
                [(h, f"{s:g}", p, m, hi, n) for s, h, p, m, hi, n in host_scores(res, alerts)[: a.top]]))

    for label, dim in (("SOURCE IPS", "ip"), ("USERS", "user")):
        ranked = sorted(((v["failed"], k, v["attempts"]) for k, v in res["failed_logins"][dim].items()
                         if v["failed"] and k != "unknown"), key=lambda r: (-r[0], r[1]))[: a.top]
        print(f"\nTOP {label} BY FAILED LOGINS")
        print(table([dim, "failed", "attempts", "fail rate"],
                    [(k, f, n, f"{f / n:.0%}") for f, k, n in ranked]))

    print(f"\nFull report: {os.path.relpath(os.path.join(a.out, 'summary.md'))}  "
          f"(per-job tables in {os.path.relpath(os.path.join(a.out, 'jobs'))}/)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
