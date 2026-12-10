#!/usr/bin/env bash
# Regenerate every output: pipeline (via explore.py), performance experiments,
# tests and figures. The test log records when and where it was produced; paths inside
# it are relative to the project folder. Exits non-zero if any step fails.
set -uo pipefail
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
HERE="$(pwd)/"
status=0

mkdir -p output
$PY explore.py > output/explore.txt || { echo "pipeline FAILED"; exit 1; }
echo "pipeline: output/summary.md  (analyst view: output/explore.txt)"
$PY perf_experiments.py > /dev/null || { echo "experiments FAILED"; exit 1; }
echo "experiments: output/perf/perf_summary.md"

version() { $PY -c "import $1; print($1.__version__)" 2>/dev/null || echo "not installed"; }
{
  echo "# Test run $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "# Platform: $(uname -srm); $($PY --version 2>&1)"
  echo "# Optional libraries: pyspark $(version pyspark), mlxtend $(version mlxtend)"
  echo
} > output/test_results.txt
$PY -m unittest -v tests/test_pipeline.py 2>&1 | sed "s#${HERE}##g" >> output/test_results.txt
test_status=${PIPESTATUS[0]}
echo "tests: $(tail -1 output/test_results.txt)  (output/test_results.txt)"
if [ "$test_status" -ne 0 ]; then
  echo "tests FAILED"
  status=1
fi

if $PY -c "import matplotlib" 2>/dev/null && command -v dot > /dev/null; then
  $PY make_figures.py 2>&1 | grep -v findfont
  if [ "${PIPESTATUS[0]}" -ne 0 ]; then
    echo "figures FAILED"
    status=1
  fi
else
  echo "figures skipped: needs matplotlib and Graphviz (dot)"
fi
exit $status
