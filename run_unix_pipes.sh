#!/usr/bin/env bash
# Run the main jobs with plain Unix pipes, without the local runner:
#     ./run_unix_pipes.sh [input.csv]
#     cat input | mapper | sort | reducer
# `sort` plays the role of Hadoop's shuffle-and-sort. Data-quality counters
# go to stderr (hidden here with 2>/dev/null).
set -euo pipefail
cd "$(dirname "$0")"
export LC_ALL=C
mkdir -p output/pipes
LX="python3 -m logexplorer"
IN=${1:-data/sample_logs.csv}

cat "$IN" | $LX clean-map 2>/dev/null | sort \
  | $LX clean-reduce 2>/dev/null > output/pipes/job0_clean.tsv
grep -v '^REJECT' output/pipes/job0_clean.tsv > output/pipes/clean.tsv

$LX events-map < output/pipes/clean.tsv 2>/dev/null | sort | $LX sum 2>/dev/null \
  > output/pipes/job1_event_severity.tsv
$LX logins-map < output/pipes/clean.tsv 2>/dev/null | sort | $LX logins-reduce \
  > output/pipes/job2_failed_logins.tsv
$LX activity-map < output/pipes/clean.tsv 2>/dev/null | sort | $LX sum 2>/dev/null \
  | $LX topk-map --k 3 | sort | $LX topk-reduce --k 3 > output/pipes/job3_topk_hosts.tsv
$LX window-map < output/pipes/clean.tsv 2>/dev/null | sort | $LX sum 2>/dev/null \
  > output/pipes/job4a_windows.tsv
$LX seq-map --entity user < output/pipes/clean.tsv 2>/dev/null | sort | $LX alerts-reduce \
  > output/pipes/job4b_sequences_user.tsv
# Job 4c: session windows -> one basket per session
$LX seq-map --entity user < output/pipes/clean.tsv 2>/dev/null | sort \
  | $LX session-reduce --gap-minutes 90 --emit baskets > output/pipes/session_baskets.tsv
# Job 5 (SON with one split): local candidates -> global counts -> rules
$LX son-map --support 0.10 < output/pipes/session_baskets.tsv | sort \
  | $LX dedupe-reduce > output/pipes/son_candidates.txt
{ $LX candidate-map --candidates output/pipes/son_candidates.txt < output/pipes/session_baskets.tsv \
    | sort | $LX sum 2>/dev/null
  printf '__BASKETS__\t%s\n' "$(wc -l < output/pipes/session_baskets.tsv | tr -d ' ')"
} | $LX rules --min-support 0.10 > output/pipes/job5_rules.tsv
# Job 7: average with a (sum, count, min, max) combiner
$LX stats-map --group host < output/pipes/clean.tsv 2>/dev/null | sort \
  | $LX stats-reduce --final 2>/dev/null > output/pipes/job7_severity_stats.tsv

echo "Wrote output/pipes/*.tsv"; cat output/pipes/job1_event_severity.tsv
