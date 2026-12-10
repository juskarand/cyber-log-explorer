"""Run one map/reduce task:  python3 -m logexplorer <task> [options] < in > out

This is the command Hadoop Streaming, a Unix pipe or the local runner calls.
`python3 -m logexplorer --list` prints every task.
"""
import importlib
import sys

# task name -> (module, function). Modules are imported only when used,
# so each task process starts quickly.
TASKS = {
    # Job 0: clean and validate
    "clean-map": ("clean", "clean_map"),
    "clean-reduce": ("clean", "clean_reduce"),
    # Jobs 1-3, 7: counting, Top-K, statistics
    "events-map": ("aggregate", "events_map"),
    "logins-map": ("aggregate", "logins_map"),
    "logins-reduce": ("aggregate", "logins_reduce"),
    "stats-map": ("aggregate", "stats_map"),
    "stats-reduce": ("aggregate", "stats_reduce"),
    "activity-map": ("aggregate", "activity_map"),
    "unsalt-map": ("aggregate", "unsalt_map"),
    "sum": ("aggregate", "sum_reduce"),
    "topk-map": ("aggregate", "topk_map"),
    "topk-reduce": ("aggregate", "topk_reduce"),
    "pair-map": ("aggregate", "pair_map"),
    "topk-group-map": ("aggregate", "topk_group_map"),
    "topk-group-reduce": ("aggregate", "topk_group_reduce"),
    "identity": ("aggregate", "identity_map"),
    # Job 4: time windows, alerts, sessions
    "window-map": ("sequences", "window_map"),
    "seq-map": ("sequences", "seq_map"),
    "alerts-reduce": ("sequences", "alerts_reduce"),
    "session-reduce": ("sequences", "session_reduce"),
    # Job 5: itemsets and rules
    "basket-map": ("patterns", "basket_map"),
    "basket-reduce": ("patterns", "basket_reduce"),
    "itemcount-map": ("patterns", "itemcount_map"),
    "candidate-map": ("patterns", "candidate_map"),
    "son-map": ("patterns", "son_map"),
    "dedupe-reduce": ("patterns", "dedupe_reduce"),
    "rules": ("patterns", "rules_reduce"),
    # Job 6: joins
    "join-map": ("joins", "join_map"),
    "join-reduce": ("joins", "join_reduce"),
    "evidence-map": ("joins", "evidence_map"),
}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] in ("-h", "--help", "--list"):
        print(__doc__.strip() + "\n\nTasks:\n  " + "\n  ".join(TASKS))
        return 0
    name, args = argv[0], argv[1:]
    if name not in TASKS:
        print(f"unknown task: {name} (try --list)", file=sys.stderr)
        return 2
    module, func = TASKS[name]
    getattr(importlib.import_module(f"logexplorer.{module}"), func)(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
