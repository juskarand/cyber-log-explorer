#!/usr/bin/env python3
"""Generate a realistic, reproducible security-event log for the pipeline.

    python3 generate_logs.py                            # data/sample_logs.csv
    python3 generate_logs.py --events 50000 --seed 7 --out big.csv

Output columns: event_id, timestamp, host, user, event_type, source_ip, severity

Background traffic: 8 users working mostly 08:00-18:00 on 8 hosts, with the
occasional mistyped password. On top of that, a few incidents with a known
answer are injected so the detections can be checked:

  brute_force     an outside IP fails many logins against one account, gets
                  in, and changes privileges minutes later
                  -> BURST, FAIL_THEN_SUCCESS and ESCALATION for that user
  password_spray  one outside IP tries one password against many accounts
                  -> BURST on the targeted host
  malware         repeated malware alerts on one workstation
  data quality    one duplicate event delivered hours late, one blank user,
                  one bad IP (kept as "unknown") and a few malformed rows

All IPs outside 10.0.0.0/8 come from the documentation ranges
(198.51.100.0/24, 203.0.113.0/24), so no real address appears in the data.
The same seed always gives the same file.
"""
import argparse
import csv
import io
import os
import random
from datetime import datetime, timedelta

HOSTS = {"web-01": 16, "web-02": 12, "mail-01": 10, "vpn-gw": 14,
         "db-01": 8, "dc-01": 6, "fs-01": 10, "ws-hr-07": 6}
USERS = ["alice", "bob", "carol", "dan", "eve", "frank", "grace", "svc_backup"]
EVENT_MIX = {"login_success": 38, "file_access": 38, "login_failed": 8,
             "malware_alert": 2, "privilege_change": 4}
SEVERITY_MIX = {                      # low, medium, high
    "login_success": (70, 25, 5),
    "file_access": (60, 30, 10),
    "login_failed": (35, 45, 20),
    "malware_alert": (10, 30, 60),
    "privilege_change": (15, 40, 45),
}
FIELDS = ["event_id", "timestamp", "host", "user", "event_type", "source_ip", "severity"]

BRUTE_FORCE = {"user": "frank", "ip": "203.0.113.45", "host": "vpn-gw", "admin_host": "dc-01"}
SPRAY = {"ip": "198.51.100.23", "host": "web-01"}
MALWARE = {"host": "ws-hr-07", "user": "grace"}


def _pick(rng, weights):
    return rng.choices(list(weights), weights=list(weights.values()))[0]


def _severity(rng, event_type):
    return rng.choices(["low", "medium", "high"], weights=SEVERITY_MIX[event_type])[0]


def _work_time(rng, start, days):
    """A random time, mostly on working hours (08:00-18:00)."""
    day = start + timedelta(days=rng.randrange(days))
    if rng.random() < 0.85:
        minute = rng.randrange(8 * 60, 18 * 60)
    else:
        minute = rng.randrange(24 * 60)
    return day + timedelta(minutes=minute, seconds=rng.randrange(60))


def generate(events=1000, seed=455, start=datetime(2026, 11, 2), days=7, dirty=True):
    """Return (csv_text, truth). `truth` describes what was injected."""
    rng = random.Random(seed)
    home_ip = {u: f"10.0.{i + 1}.{rng.randrange(10, 250)}" for i, u in enumerate(USERS)}
    rows = []                         # [time, host, user, event_type, ip, severity, tag]

    for _ in range(events):
        user = rng.choice(USERS)
        event_type = _pick(rng, EVENT_MIX)
        if event_type == "malware_alert":
            host = _pick(rng, {h: w for h, w in HOSTS.items() if h != "vpn-gw"})
        else:
            host = _pick(rng, HOSTS)
        ip = home_ip[user] if rng.random() < 0.8 else f"10.8.{rng.randrange(256)}.{rng.randrange(1, 255)}"
        rows.append([_work_time(rng, start, days), host, user, event_type, ip,
                     _severity(rng, event_type), None])

    # brute force -> success -> privilege change (day 3, 02:10, outside hours)
    t = start + timedelta(days=2, hours=2, minutes=10)
    bf = BRUTE_FORCE
    n_fails = 12
    for _ in range(n_fails):
        rows.append([t, bf["host"], bf["user"], "login_failed", bf["ip"],
                     rng.choice(["medium", "high"]), "brute_force"])
        t += timedelta(seconds=rng.randrange(40, 120))
    rows.append([t, bf["host"], bf["user"], "login_success", bf["ip"], "medium", "brute_force"])
    t += timedelta(minutes=12)
    rows.append([t, bf["admin_host"], bf["user"], "privilege_change", bf["ip"], "high", "brute_force"])
    t += timedelta(minutes=6)
    rows.append([t, "fs-01", bf["user"], "file_access", bf["ip"], "high", "brute_force"])

    # password spray: one attempt per account within a few minutes (day 5, 13:40)
    t = start + timedelta(days=4, hours=13, minutes=40)
    sprayed = [u for u in USERS if u != "svc_backup"]
    for u in sprayed:
        rows.append([t, SPRAY["host"], u, "login_failed", SPRAY["ip"], "medium", "spray"])
        t += timedelta(seconds=rng.randrange(20, 70))

    # malware on one workstation (day 6, 10:00 - 12:00)
    t = start + timedelta(days=5, hours=10)
    for _ in range(6):
        rows.append([t, MALWARE["host"], MALWARE["user"], "malware_alert",
                     home_ip[MALWARE["user"]], "high", "malware"])
        t += timedelta(minutes=rng.randrange(15, 35))

    rows.sort(key=lambda r: r[0])
    for i, r in enumerate(rows):
        r.insert(0, i)                # event_id in time order
    tagged = {}
    for r in rows:
        if r[7]:
            tagged.setdefault(r[7], []).append(r[0])

    def as_fields(r):
        return [str(r[0]), r[1].strftime("%Y-%m-%dT%H:%M:%S"), *r[2:7]]

    out = [as_fields(r) for r in rows]

    # data quality: a blank user, a bad IP, and a duplicate delivered late
    background = [i for i, r in enumerate(rows) if r[7] is None]
    blank_idx = rng.choice(background[50:150])
    out[blank_idx][3] = ""
    bad_ip_idx = rng.choice(background[200:300])
    out[bad_ip_idx][5] = "10.0.999.1"
    fails = [i for i in background[300:500] if rows[i][4] == "login_failed"]
    dup_idx = fails[0]
    late_pos = dup_idx + 40           # many events (hours) later in the file
    out.insert(late_pos, list(out[dup_idx]))

    rejected = []
    if dirty:
        last_id = len(rows)
        bad = [
            [str(last_id), "2026-11-31T25:00:00", "web-01", "bob", "login_success", "10.0.2.9", "low"],
            [str(last_id + 1), "2026-11-04T09:15:00", "web-02", "eve", "port_scan", "10.0.5.3", "low"],
            [str(last_id + 2), "2026-11-04T09:16:00", "web-02", "eve", "file_access", "10.0.5.3", "urgent"],
            ["not-an-id", "2026-11-04T09:17:00", "db-01", "dan", "file_access", "10.0.4.1", "low"],
        ]
        reasons = ["bad_timestamp", "unknown_event_type", "invalid_severity", "bad_event_id"]
        for k, (row, reason) in enumerate(zip(bad, reasons)):
            pos = 100 + 150 * k
            out.insert(pos, row)
            rejected.append(reason)

    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(FIELDS)
    w.writerows(out)

    truth = {
        "seed": seed,
        "data_rows": len(out),
        "unique_events": len(rows),
        "rejected": rejected,
        "duplicate_event_id": rows[dup_idx][0],
        "blank_user_event_id": rows[blank_idx][0],
        "bad_ip_event_id": rows[bad_ip_idx][0],
        "brute_force": dict(BRUTE_FORCE, failed_logins=n_fails, event_ids=tagged["brute_force"]),
        "password_spray": dict(SPRAY, users=sprayed, event_ids=tagged["spray"]),
        "malware": dict(MALWARE, alerts=len(tagged["malware"]), event_ids=tagged["malware"]),
    }
    return buf.getvalue(), truth


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--events", type=int, default=1000, help="background events (default 1000)")
    ap.add_argument("--seed", type=int, default=455)
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--clean", action="store_true", help="leave out the malformed rows")
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                  "data", "sample_logs.csv"))
    a = ap.parse_args(argv)
    text, truth = generate(a.events, a.seed, days=a.days, dirty=not a.clean)
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", newline="") as f:
        f.write(text)
    print(f"wrote {a.out}: {truth['data_rows']} rows, {truth['unique_events']} unique events, "
          f"{len(truth['rejected'])} malformed")


if __name__ == "__main__":
    main()
