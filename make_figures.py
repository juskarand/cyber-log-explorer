#!/usr/bin/env python3
"""Build the README figures from output/results.json and output/perf/.

    python3 make_figures.py      # after run_pipeline.py and perf_experiments.py

Needs matplotlib, and Graphviz `dot` for the pipeline diagram.
"""
import json
import os
import subprocess

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import matplotlib.ticker  # noqa: E402,F401

ROOT = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(ROOT, "output")
FIG = os.path.join(ROOT, "figures")
os.makedirs(FIG, exist_ok=True)

TEXT, TEXT2, GRID = "#191919", "#666666", "#e6e6e6"
S1, S2 = "#257de0", "#f47230"                       # categorical slots 1-2

plt.rcParams.update({
    "font.family": ["Inter", "DejaVu Sans"], "font.size": 10,
    "text.color": TEXT, "axes.labelcolor": TEXT2, "xtick.color": TEXT2, "ytick.color": TEXT2,
    "axes.edgecolor": GRID, "axes.spines.top": False, "axes.spines.right": False,
    "axes.titleweight": "semibold", "axes.titlesize": 11, "axes.titlelocation": "left",
    "figure.dpi": 150, "savefig.bbox": "tight", "savefig.facecolor": "white",
})


def grid(ax, axis="x"):
    ax.grid(axis=axis, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def save(fig, name):
    fig.savefig(os.path.join(FIG, name))
    plt.close(fig)


res = json.load(open(os.path.join(OUT, "results.json")))
perf = json.load(open(os.path.join(OUT, "perf", "perf_results.json")))
quality = json.load(open(os.path.join(OUT, "data_quality.json")))

# 2. failed logins by user and by host ----------------------------------------
fig, axes = plt.subplots(1, 2, figsize=(8.5, 3.0))
for ax, dim, title in ((axes[0], "user", "Failed logins by user"),
                       (axes[1], "host", "Failed logins by host")):
    d = res["failed_logins"][dim]
    items = sorted(((k, v) for k, v in d.items() if v["attempts"]),
                   key=lambda kv: kv[1]["failed"])
    names = [k for k, _ in items]
    vals = [v["failed"] for _, v in items]
    ax.barh(names, vals, color=S1, height=0.6)
    for i, (k, v) in enumerate(items):
        ax.text(v["failed"] + 1, i, f"{v['failed']}  ({v['failure_rate']:.0%} of logins)",
                va="center", fontsize=8.5, color=TEXT)
    ax.set_xlim(0, max(vals) * 1.6)
    grid(ax)
    ax.set_title(title)
    ax.set_xlabel("failed logins")
fig.suptitle("Job 2 - failed logins (label: count and failure rate)", x=0.01, ha="left",
             fontsize=9, color=TEXT2, y=1.02)
fig.tight_layout()
save(fig, "fig2_failed_logins.png")

# 3. 6-hour tumbling windows ---------------------------------------------------
w = res["windows"]
xs = list(w)
labels = [x[5:10] + " " + x[11:13] + "h" for x in xs]
fails = [w[x].get("login_failed", 0) for x in xs]
mal = [w[x].get("malware_alert", 0) for x in xs]
fig, ax = plt.subplots(figsize=(9, 3.3))
ax.plot(range(len(xs)), fails, color=S1, linewidth=2, marker="o", markersize=4, label="failed logins")
ax.plot(range(len(xs)), mal, color=S2, linewidth=2, marker="o", markersize=4, label="malware alerts")
pk = max(range(len(fails)), key=lambda i: fails[i])
ax.annotate(f"peak: {fails[pk]} failed logins\n{labels[pk]}", (pk, fails[pk]),
            xytext=(pk + 1.5, fails[pk] + 1.2), fontsize=8.5, color=TEXT,
            arrowprops=dict(arrowstyle="-", color=TEXT2, lw=0.8))
ax.set_xticks(range(0, len(xs), 4))
ax.set_xticklabels([labels[i] for i in range(0, len(xs), 4)])
ax.set_xlim(-0.5, len(xs) - 0.5)
ax.set_ylim(0, max(fails) + 5)
grid(ax, "y")
ax.set_ylabel("events per 6-hour window")
ax.yaxis.set_major_locator(matplotlib.ticker.MaxNLocator(integer=True))
ax.set_title("Failed logins and malware alerts per 6-hour window (Job 4a)")
ax.legend(frameon=False, loc="upper left", ncol=2)
save(fig, "fig3_time_windows.png")

# 4. combiner effect on shuffle ----------------------------------------------
comb = perf["combiner"]
jobs = []
for c in comb:
    if c["job"] not in jobs:
        jobs.append(c["job"])
off = [next(c["shuffle_records"] for c in comb if c["job"] == j and not c["combiner"]) for j in jobs]
on = [next(c["shuffle_records"] for c in comb if c["job"] == j and c["combiner"]) for j in jobs]
fig, ax = plt.subplots(figsize=(7.5, 3.0))
y = range(len(jobs))
ax.barh([i + 0.18 for i in y], off, height=0.34, color=S1, label="no combiner")
ax.barh([i - 0.18 for i in y], on, height=0.34, color=S2, label="with combiner")
for i in y:
    ax.text(off[i] + 15, i + 0.18, str(off[i]), va="center", fontsize=8.5)
    ax.text(on[i] + 15, i - 0.18, f"{on[i]}  (-{1 - on[i] / off[i]:.0%})", va="center", fontsize=8.5)
ax.set_yticks(list(y))
ax.set_yticklabels([j.replace("_", " ") for j in jobs])
ax.invert_yaxis()
ax.set_xlim(0, max(off) * 1.25)
grid(ax)
ax.set_xlabel("records sent through the shuffle")
ax.set_title("Combiner effect on shuffle volume (4 map tasks, 3 reducers)")
ax.legend(frameon=False, loc="lower right")
save(fig, "fig4_combiner.png")

# 5. hot-key skew: plain vs salted -------------------------------------------
runs = {r["job"]: r for r in perf["hot_key"]["runs"]}
plain = runs["A_plain_group_by_host"]["reducer_input_records"]
salted = runs["B_salted_stage1"]["reducer_input_records"]
fig, axes = plt.subplots(1, 2, figsize=(8.5, 3.0), sharey=True)
for ax, vals, title, m in ((axes[0], plain, "A. group by host", runs["A_plain_group_by_host"]),
                           (axes[1], salted, "B. salted keys (host#0..5)", runs["B_salted_stage1"])):
    ax.bar([f"R{i}" for i in range(len(vals))], vals, color=S1, width=0.6)
    mean = sum(vals) / len(vals)
    ax.axhline(mean, color=TEXT2, linewidth=1, linestyle="--")
    ax.text(-0.45, mean, "mean", va="bottom", ha="left", fontsize=8, color=TEXT2)
    ax.set_title(f"{title}\nmax/mean = {m['skew_max_over_mean']}")
    grid(ax, "y")
axes[0].set_ylabel("records into each reducer")
fig.suptitle(f"Hot-key experiment: {perf['hot_key']['rows']:,} rows, "
             f"{perf['hot_key']['rows_on_hot_host']:,} on {perf['hot_key']['hot_host']}, 6 reducers",
             x=0.01, ha="left", fontsize=9, color=TEXT2, y=1.04)
fig.tight_layout()
save(fig, "fig5_skew_salting.png")

# 6. pipeline diagram (graphviz) -------------------------------------------------
dot = r'''
digraph G {
  rankdir=TB; nodesep=0.3; ranksep=0.35; compound=true; newrank=true;
  node [shape=box, style="rounded,filled", fontname="Inter", fontsize=13,
        fillcolor="#f4f7fb", color="#9dc8f7", margin="0.12,0.06"];
  edge [color="#666666", arrowsize=0.7];
  raw [label="BRONZE\nraw CSV, RAW_ROWS rows", fillcolor="#ffffff", color="#999999"];
  j0 [label="Job 0 - Clean\nvalidate,\nde-dup by event_id"];
  clean [label="SILVER\nclean TSV, CLEAN_ROWS events", fillcolor="#ffffff", color="#999999"];
  rej [label="rejected rows\n+ counters", fillcolor="#fff4ee", color="#f47230"];
  stream [label="Streaming replay\nwatermarks, late data", fillcolor="#f2fbf8", color="#00b894"];
  perf [label="Performance experiments\ncombiner, skew, salting,\npartitioner, task count", fillcolor="#f2fbf8", color="#00b894"];
  { rank=same; raw; j0; clean; }
  raw -> j0; j0 -> clean;
  subgraph cluster_jobs {
    label="Analysis jobs (all read the clean file)"; fontname="Inter"; fontsize=13;
    style="rounded"; color="#bbbbbb"; fontcolor="#444444";
    j1 [label="Job 1 / 1b\nevent counts"];
    j2 [label="Job 2\nlogins"];
    j7 [label="Job 7\nseverity stats"];
    j3 [label="Job 3 / 3b\nTop-K"];
    j4a [label="Job 4a\ntumbling and\nhopping windows"];
    j4b [label="Job 4b\nsliding-window alerts\n(secondary sort)"];
    j4c [label="Job 4c\nsessions -> baskets"];
    j5 [label="Job 5\nApriori + PCY, SON\n-> rules"];
    j6a [label="Job 6a\nreduce-side join\n(host risk)"];
    j6b [label="Job 6b\nbroadcast join\n(alert evidence)"];
    { rank=same; j1; j2; j3; j7; }
    { rank=same; j4a; j4c; j4b; }
    { rank=same; j5; j6a; j6b; }
    j1 -> j4a [style=invis]; j3 -> j4c [style=invis]; j7 -> j4b [style=invis]; j4a -> j5 [style=invis];
    j2 -> j3; j4c -> j5; j2 -> j6a; j7 -> j6a; j3 -> j6a; j4b -> j6a; j4b -> j6b;
  }
  gold [label="GOLD\nsummary.md, results.json, metrics.json, jobs/<job>.tsv",
        fillcolor="#ffffff", color="#999999"];
  { rank=same; stream; rej; perf; }
  rej -> j2 [style=invis];
  j0 -> rej [style=dashed]; raw -> stream [style=dotted];
  clean -> j3 [lhead=cluster_jobs]; clean -> perf [style=dotted];
  j6a -> gold [ltail=cluster_jobs];
}
'''
dot = dot.replace("RAW_ROWS", f"{quality['raw_lines'] - 1:,}").replace(
    "CLEAN_ROWS", f"{quality['clean_records']:,}")
subprocess.run(["dot", "-Tpng", "-Gdpi=170", "-o", os.path.join(FIG, "fig1_pipeline.png")],
               input=dot, text=True, check=True)
print("figures written to", os.path.relpath(FIG))

# 0. explore.py output as a terminal screenshot (README header) ------------------
explore_txt = os.path.join(OUT, "explore.txt")
if os.path.exists(explore_txt):
    lines = open(explore_txt).read().strip("\n").splitlines()
    lines = ["$ python3 explore.py --input data/sample_logs.csv", *lines]
    width = max(len(l) for l in lines)
    fig = plt.figure(figsize=(0.068 * width + 0.6, 0.19 * len(lines) + 0.5))
    fig.patch.set_facecolor("#16181d")
    level_colors = {"CRITICAL": "#ff6b6b", "HIGH": "#ffa94d", "MEDIUM": "#ffd43b", "LOW": "#8f96a3"}
    for i, line in enumerate(lines):
        y = 1 - (i + 0.8) / (len(lines) + 0.6)
        first = line.split()[0] if line.split() else ""
        if i == 0:
            color = "#69db7c"
        elif first in level_colors:
            color = level_colors[first]
        elif line.isupper() or line.split("  (")[0].isupper():
            color = "#74c0fc"
        else:
            color = "#e9ecef"
        fig.text(0.015, y, line, family="DejaVu Sans Mono", fontsize=8.6, color=color, va="center")
    fig.savefig(os.path.join(FIG, "fig0_explore.png"), facecolor=fig.get_facecolor())
    plt.close(fig)
