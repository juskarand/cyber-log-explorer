#!/usr/bin/env bash
# Hadoop Streaming commands for the main jobs, using the same tasks as the
# local runner. NOT TESTED: no Hadoop cluster was available, so these commands
# have never been run. Expect to adjust the streaming jar path, the Python
# version on the worker nodes and possibly the partitioner options.
# All published results come from run_pipeline.py.
#
# Usage:  STREAMING_JAR=/path/to/hadoop-streaming.jar ./run_hadoop.sh
set -euo pipefail

JAR=${STREAMING_JAR:-$HADOOP_HOME/share/hadoop/tools/lib/hadoop-streaming-*.jar}
IN=/user/$USER/cyberlogs/input
OUT=/user/$USER/cyberlogs/output
R=${REDUCERS:-3}
FILES=logexplorer   # the whole package; each task runs as python3 -m logexplorer <task>

hdfs dfs -mkdir -p "$IN"
hdfs dfs -put -f "${INPUT_CSV:-data/sample_logs.csv}" "$IN/"
hdfs dfs -rm -r -f "$OUT"

stream() {  # stream <job name> <reducers> <input> <mapper> <reducer> [extra -D / -combiner args...]
  local name=$1 reducers=$2 input=$3 mapper=$4 reducer=$5; shift 5
  hadoop jar $JAR -D mapreduce.job.name="cyberlogs-$name" -D mapreduce.job.reduces="$reducers" \
    "$@" -files "$FILES" -input "$input" -output "$OUT/$name" \
    -mapper "$mapper" -reducer "$reducer"
}

# Job 0 - clean + de-duplicate (rejected rows come out as REJECT lines)
stream job0_clean "$R" "$IN" "python3 -m logexplorer clean-map" "python3 -m logexplorer clean-reduce"
CLEAN=$OUT/job0_clean        # downstream mappers ignore REJECT lines

# Job 1 - event type x severity, with combiner
stream job1_event_severity "$R" "$CLEAN" "python3 -m logexplorer events-map" "python3 -m logexplorer sum" \
  -combiner "python3 -m logexplorer sum"

# Job 2 - failed logins by user/host/ip, combiner differs from reducer
stream job2_failed_logins "$R" "$CLEAN" "python3 -m logexplorer logins-map" "python3 -m logexplorer logins-reduce" \
  -combiner "python3 -m logexplorer sum"

# Job 3 - host activity, then exact Top-K with a single reducer
stream job3_host_activity "$R" "$CLEAN" "python3 -m logexplorer activity-map" "python3 -m logexplorer sum" \
  -combiner "python3 -m logexplorer sum"
stream job3_topk_hosts_total 1 "$OUT/job3_host_activity" "python3 -m logexplorer topk-map --k 3 --col 0" \
  "python3 -m logexplorer topk-reduce --k 3"
stream job3_topk_users_failed 1 "$OUT/job2_failed_logins" \
  "python3 -m logexplorer topk-map --k 3 --col 0 --prefix user:" "python3 -m logexplorer topk-reduce --k 3"

# Job 4a - 6-hour tumbling windows
stream job4a_windows "$R" "$CLEAN" "python3 -m logexplorer window-map --window-minutes 360" \
  "python3 -m logexplorer sum" -combiner "python3 -m logexplorer sum"

# Job 4b - secondary sort: key = user|timestamp, partition on user only
stream job4b_sequences_user "$R" "$CLEAN" "python3 -m logexplorer seq-map --entity user" \
  "python3 -m logexplorer alerts-reduce --window-minutes 60 --threshold 3 --min-fails 2" \
  -D stream.num.map.output.key.fields=1 \
  -D mapreduce.map.output.key.field.separator='|' \
  -D mapreduce.partition.keypartitioner.options=-k1,1 \
  -partitioner org.apache.hadoop.mapred.lib.KeyFieldBasedPartitioner

SECONDARY_SORT=(-D stream.num.map.output.key.fields=1
  -D mapreduce.map.output.key.field.separator='|'
  -D mapreduce.partition.keypartitioner.options=-k1,1
  -partitioner org.apache.hadoop.mapred.lib.KeyFieldBasedPartitioner)

# Job 4a (hopping) - 60-minute windows every 30 minutes, failed logins by host
stream job4a_hopping "$R" "$CLEAN" \
  "python3 -m logexplorer window-map --window-minutes 60 --hop-minutes 30 --event-type login_failed --group host" \
  "python3 -m logexplorer sum" -combiner "python3 -m logexplorer sum"

# Job 4c - session windows (90-minute gap) -> one basket per session
stream job4c_session_baskets "$R" "$CLEAN" "python3 -m logexplorer seq-map --entity user" \
  "python3 -m logexplorer session-reduce --gap-minutes 90 --emit baskets" "${SECONDARY_SORT[@]}"
BASKETS=$OUT/job4c_session_baskets

# Job 5 - SON as two MapReduce jobs
stream job5_son_phase1 1 "$BASKETS" "python3 -m logexplorer son-map --support 0.10" "python3 -m logexplorer dedupe-reduce"
hdfs dfs -cat "$OUT/job5_son_phase1/part-*" > candidates.txt
FILES="$FILES,candidates.txt"   # broadcast the candidate list to every mapper
stream job5_son_phase2 "$R" "$BASKETS" "python3 -m logexplorer candidate-map --candidates candidates.txt" \
  "python3 -m logexplorer sum" -combiner "python3 -m logexplorer sum"
N=$(hdfs dfs -cat "$BASKETS/part-*" | wc -l)
{ hdfs dfs -cat "$OUT/job5_son_phase2/part-*"; printf '__BASKETS__\t%s\n' "$N"; } \
  | python3 -m logexplorer rules --min-support 0.10 --min-confidence 0.60 > rules.tsv
# (run_pipeline.py also runs level-wise Apriori + PCY: itemcount-map for
#  pass 1, then candidate-map once per level with that level's candidates.)

# Job 7 - count / sum / min / max / average severity, combiner-safe
stream job7_severity_stats "$R" "$CLEAN" "python3 -m logexplorer stats-map --group host --group user" \
  "python3 -m logexplorer stats-reduce --final" -combiner "python3 -m logexplorer stats-reduce"

# Job 6a - reduce-side join of four outputs by host
stream job6a_host_risk_join "$R" \
  "$OUT/job3_host_activity,$OUT/job2_failed_logins,$OUT/job7_severity_stats" \
  "python3 -m logexplorer join-map" "python3 -m logexplorer join-reduce --how left"

# Job 6b - broadcast join: alert list shipped to every mapper
hdfs dfs -cat "$OUT/job4b_sequences_user/part-*" > alerts.tsv
FILES="$FILES,alerts.tsv"
stream job6b_alert_evidence 1 "$CLEAN" "python3 -m logexplorer evidence-map --alerts alerts.tsv --minutes 60" \
  "cat" "${SECONDARY_SORT[@]}"

hdfs dfs -cat "$OUT/job1_event_severity/part-*"
