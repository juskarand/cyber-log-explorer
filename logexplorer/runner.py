"""Local MapReduce runner that follows Hadoop Streaming conventions.

Runs the same mapper/combiner/reducer tasks on one machine, each as its own
process that reads stdin and writes stdout, exactly as Hadoop Streaming would:
  input -> M map tasks -> combiner -> partition into R -> sort -> R reduce tasks
and records records/bytes shuffled, records per reducer and timings.

It is a simplified model of Hadoop, not a replacement: partitions use CRC32 of
the key (Python's hash() changes between runs), each partition is sorted on
the whole line, and the combiner runs once per map task and partition.
A failed task is retried; `partitioner` accepts a custom function; `out_dir`
writes part-0000N files and a _SUCCESS marker.
"""
import os
import subprocess
import sys
import time
import zlib
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
_ENV = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))


def task(name, *args):
    """Command list for one task: python3 -m logexplorer <name> [args]."""
    return [PY, "-m", "logexplorer", name, *map(str, args)]


def _run(cmd, lines, max_attempts=2, attempts=None):
    """Run one task: feed lines on stdin, return (stdout lines, counters).
    A failed attempt is retried, as Hadoop re-executes failed tasks."""
    for attempt in range(1, max_attempts + 1):
        proc = subprocess.run(cmd, input="".join(lines), capture_output=True,
                              text=True, env=_ENV)
        if attempts is not None:
            attempts["task_attempts"] += 1
        if proc.returncode == 0:
            break
        if attempts is not None:
            attempts["failed_attempts"] += 1
        if attempt == max_attempts:
            raise RuntimeError(f"task failed {max_attempts} times: {' '.join(cmd)}\n{proc.stderr}")
    counters = Counter()
    for err in proc.stderr.splitlines():
        if err.startswith("reporter:counter:"):
            group_name, _, amount = err[len("reporter:counter:"):].rpartition(",")
            counters[group_name.replace(",", ".")] += int(amount)
        elif err.strip():
            print(err, file=sys.stderr)
    out = [l + "\n" for l in proc.stdout.splitlines() if l != ""]
    return out, counters


def hash_partitioner(key, num_reducers):
    """Default: hash of the key, like Hadoop's HashPartitioner."""
    return zlib.crc32(key.encode("utf-8")) % num_reducers


def balanced_partitioner(key_counts, num_reducers):
    """Custom partitioner: give each known key to the reducer with
    the least load so far, biggest keys first (greedy bin packing). Key counts
    come from a cheap earlier pass or a sample. Unknown keys fall back to
    hashing. On a real cluster this would be a Java Partitioner class, since
    Hadoop Streaming cannot load a Python partitioner."""
    loads = [0] * num_reducers
    table = {}
    for key, n in sorted(key_counts.items(), key=lambda kv: (-kv[1], kv[0])):
        r = loads.index(min(loads))
        table[key] = r
        loads[r] += n

    def partition(key, n):
        return table[key] if key in table else hash_partitioner(key, n)
    return partition


def _partition(line, num_reducers, partition_fields, partitioner):
    key = line.split("\t", 1)[0]
    if partition_fields:
        key = "|".join(key.split("|")[:partition_fields])
    return partitioner(key, num_reducers)


def split_input(lines, num_splits):
    """Contiguous splits, like HDFS blocks of a file."""
    if not lines:
        return [[]]
    num_splits = max(1, min(num_splits, len(lines)))
    size = -(-len(lines) // num_splits)
    return [lines[i:i + size] for i in range(0, len(lines), size)]


def run_job(name, mapper, input_lines, reducer=None, combiner=None,
            num_splits=4, num_reducers=2, partition_fields=None,
            partitioner=None, out_dir=None, max_attempts=2):
    """Run one MapReduce job. Returns (output_lines, metrics dict)."""
    t_start = time.perf_counter()
    counters = Counter()
    attempts = Counter()
    partitioner = partitioner or hash_partitioner
    splits = split_input(input_lines, num_splits)
    m = {"job": name, "map_tasks": len(splits),
         "reduce_tasks": num_reducers if reducer else 0,
         "combiner": combiner is not None,
         "map_input_records": len(input_lines),
         "map_input_bytes": sum(len(l.encode()) for l in input_lines),
         "map_output_records": 0, "combine_output_records": None}

    map_only_out = []
    partitions = [[] for _ in range(max(num_reducers, 1))]
    t0 = time.perf_counter()
    for split in splits:
        out, c = _run(mapper, split, max_attempts, attempts)
        counters.update(c)
        m["map_output_records"] += len(out)
        if reducer is None:
            map_only_out.extend(out)
            continue
        buckets = [[] for _ in range(num_reducers)]
        for line in out:
            buckets[_partition(line, num_reducers, partition_fields, partitioner)].append(line)
        for p, bucket in enumerate(buckets):
            if combiner is not None and bucket:
                bucket.sort()
                bucket, c = _run(combiner, bucket, max_attempts, attempts)
                counters.update(c)
                m["combine_output_records"] = (m["combine_output_records"] or 0) + len(bucket)
            partitions[p].extend(bucket)
    m["map_seconds"] = round(time.perf_counter() - t0, 4)

    if reducer is None:
        m["output_records"] = len(map_only_out)
        m["total_seconds"] = round(time.perf_counter() - t_start, 4)
        m["counters"] = dict(sorted(counters.items()))
        m.update(attempts)
        _write_parts(out_dir, [map_only_out])
        return map_only_out, m

    # shuffle + sort, then reduce each partition
    m["shuffle_records"] = sum(len(p) for p in partitions)
    m["shuffle_bytes"] = sum(len(l.encode()) for p in partitions for l in p)
    m["reducer_input_records"] = [len(p) for p in partitions]
    loads = m["reducer_input_records"]
    mean = sum(loads) / len(loads) if loads else 0
    m["skew_max_over_mean"] = round(max(loads) / mean, 3) if mean else None
    t0 = time.perf_counter()
    output, red_secs, parts_out = [], [], []
    for part in partitions:
        part.sort()                       # Hadoop: sorted by key before reduce
        t1 = time.perf_counter()
        out, c = _run(reducer, part, max_attempts, attempts)
        red_secs.append(round(time.perf_counter() - t1, 4))
        counters.update(c)
        output.extend(out)
        parts_out.append(out)
    m["reduce_seconds"] = round(time.perf_counter() - t0, 4)
    m["reducer_seconds"] = red_secs
    m["output_records"] = len(output)
    m["total_seconds"] = round(time.perf_counter() - t_start, 4)
    m["counters"] = dict(sorted(counters.items()))
    m.update(attempts)
    _write_parts(out_dir, parts_out)
    return output, m


def _write_parts(out_dir, parts):
    """Hadoop-style output directory: part-00000, part-00001, ... + _SUCCESS.
    Like Hadoop, an existing output directory is replaced, not appended to."""
    if not out_dir:
        return
    if os.path.isdir(out_dir):
        for f in os.listdir(out_dir):
            os.remove(os.path.join(out_dir, f))
    os.makedirs(out_dir, exist_ok=True)
    for i, lines in enumerate(parts):
        with open(os.path.join(out_dir, f"part-{i:05d}"), "w") as f:
            f.writelines(lines)
    open(os.path.join(out_dir, "_SUCCESS"), "w").close()
