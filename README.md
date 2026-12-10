# Cybersecurity Log Explorer

[![tests](https://github.com/juskarand/cyber-log-explorer/actions/workflows/tests.yml/badge.svg)](https://github.com/juskarand/cyber-log-explorer/actions/workflows/tests.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![no dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

A MapReduce pipeline in plain Python that turns raw security-event logs into
alerts an analyst can act on: brute-force logins, password sprays, logins
followed by privilege escalation, malware hot spots and the riskiest hosts.
Every step is a Hadoop Streaming-style mapper or reducer, so the same code
runs locally, in a Unix pipe, or on a Hadoop cluster.

![explore.py output on the sample data](figures/fig0_explore.png)

## Quick start

No packages to install: Python 3.9 or newer is enough.

```bash
git clone https://github.com/juskarand/cyber-log-explorer.git
cd cyber-log-explorer
python3 explore.py                        # analyse the bundled sample (about 20 s)
python3 explore.py --input mylogs.csv     # or your own log file
```

The input is a CSV with the columns
`event_id, timestamp, host, user, event_type, source_ip, severity`,
where `event_type` is one of `login_failed`, `login_success`, `file_access`,
`malware_alert` or `privilege_change`.

## What it finds in the sample

`data/sample_logs.csv` is synthetic: a week of normal activity for 8 users on
8 hosts, with three incidents injected by `generate_logs.py`. All three are
detected:

| Injected incident | What the pipeline reports |
|---|---|
| 12 failed VPN logins for `frank` from 203.0.113.45, then a success, then a privilege change on the domain controller 12 minutes later | **CRITICAL** escalation, plus a burst and a fail-then-success alert; `vpn-gw` ranks as the riskiest host |
| One IP tries one password against 7 accounts on `web-01` within minutes | **HIGH** burst on the host, labelled as a likely password spray from 198.51.100.23 |
| Repeated malware alerts on HR workstation `ws-hr-07` | top host by malware alerts |

The file also contains the kinds of mess real logs have, which the cleaning
job handles and counts: a duplicate event delivered hours late, a blank user,
an invalid IP and four malformed rows.

```bash
python3 generate_logs.py --events 50000 --seed 7 --out big.csv   # a bigger file
```

The same seed always produces the same file; the tests check this.

## How it works

![Pipeline](figures/fig1_pipeline.png)

Job 0 validates and de-duplicates the raw CSV. Every later job reads the
clean file and runs as **map → (combine) → partition → sort → reduce**:

| Job | Question | MapReduce technique |
|---|---|---|
| 1 Event counts | How many events of each type and severity? | composite keys, combiner |
| 2 Logins | Failed/successful logins per user, host and IP | combiner different from the reducer |
| 3 Top-K | Most active / most attacked hosts, users and IPs | two-stage exact Top-K, Top-K per group |
| 4a Windows | Activity over time | tumbling and hopping windows |
| 4b Alerts | Bursts of failures, fail-then-success, escalation | secondary sort + sliding window |
| 4c Sessions | What does a user session look like? | session windows |
| 5 Patterns | Which event types occur together? | Apriori with PCY, SON, support/confidence/lift |
| 6a Host risk | One risk profile per host | reduce-side join of four job outputs |
| 6b Evidence | The events around each alert | broadcast (map-side) join |
| 7 Severity stats | Mean/min/max severity per host, user and type | combiner-safe (sum, count, min, max) |

Each map or reduce step is a function in the `logexplorer` package, run as
its own process with `python3 -m logexplorer <task>` (`--list` shows all 30
tasks). That is exactly how Hadoop Streaming calls a mapper or reducer:

```bash
# one job by hand: event counts by type and severity
python3 -m logexplorer clean-map < data/sample_logs.csv | LC_ALL=C sort \
  | python3 -m logexplorer clean-reduce | grep -v '^REJECT' \
  | python3 -m logexplorer events-map | LC_ALL=C sort | python3 -m logexplorer sum
```

Data-quality counts go to stderr as `reporter:counter:...` lines, Hadoop
Streaming's counter format.

```
logexplorer/
  common.py      parsing, validation, Hadoop-style counters
  clean.py       Job 0
  aggregate.py   Jobs 1, 2, 3, 7: counts, logins, Top-K, statistics
  sequences.py   Job 4: windows, sliding-window alerts, sessions
  patterns.py    Job 5: baskets, Apriori, PCY, SON, association rules
  joins.py       Job 6: reduce-side and broadcast joins
  runner.py      local MapReduce runner: splits, combiner, partitioners, sort,
                 task retries, shuffle and skew metrics
  streaming.py   the same counts as a stream with watermarks and late data
run_pipeline.py  driver that chains every job and writes output/
explore.py       analyst view (the screenshot above)
```

### Performance experiments

`perf_experiments.py` measures what the MapReduce design choices cost on a
100× copy of the data: combiners cut shuffle volume, one hot host overloads a
single reducer and salting the key spreads it out, and a load-balanced custom
partitioner beats hash partitioning when there are few keys.

![Combiner](figures/fig4_combiner.png)
![Skew and salting](figures/fig5_skew_salting.png)

## Running everything

```bash
./run_all.sh                     # pipeline, experiments, tests and figures
python3 run_pipeline.py --help   # windows, thresholds, support, task counts...
python3 -m unittest -v tests/test_pipeline.py
bash run_unix_pipes.sh           # the main jobs as cat | mapper | sort | reducer
python3 spark/pyspark_jobs.py    # PySpark version of the core jobs (needs pyspark + Java 17)
```

Results go to `output/`: `summary.md` (every table), `results.json`,
`metrics.json` (records shuffled, records per reducer, timings),
`data_quality.json` and one TSV per job in `output/jobs/`.

## Tests

`tests/test_pipeline.py` has 44 tests, run by GitHub Actions on Linux and
macOS for Python 3.10 to 3.13 (3.9 is checked locally on macOS):

* every injected incident is detected and ranked as expected;
* counts match an independent plain-`csv` recount;
* edge cases: malformed rows, an empty file, a header-only file;
* window boundaries, Top-K ties, joins, task retries, combiner on/off, and
  the local runner giving the same answer as a Unix pipe;
* worked examples with known answers, and a brute-force check of every
  possible itemset against Apriori;
* optional cross-checks against PySpark and mlxtend (skipped when they are
  not installed; a separate CI job installs them).

## Limitations

* `run_hadoop.sh` shows the Hadoop Streaming commands but has not been run on
  a real cluster.
* The sample data is synthetic. Thresholds (3 failures in 60 minutes,
  90-minute sessions) are reasonable defaults, not tuned on labelled data.
* Timestamps are used as written; a UTC offset would be ignored.
* Timings come from one machine, where starting a process per task dominates.

## Credits

This started as a COMP 455 (Big Data) group project at the University of the
Fraser Valley, built with **Inder, Jovan and Reet**. My part of the original
project was data ingestion, cleaning and validation, and the edge-case tests.

This repository is my individual follow-up. I restructured the code into the
`logexplorer` package, wrote the synthetic log generator and the `explore.py`
analyst view, and added continuous integration. The original course dataset
is not included.
