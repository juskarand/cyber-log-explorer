#!/usr/bin/env python3
"""Test helper: fails the first time it runs (no marker file), then works.
Used to check that the runner re-executes a failed task."""
import os
import sys

marker = sys.argv[1]
if not os.path.exists(marker):
    open(marker, "w").close()
    sys.exit("simulated task failure")
for line in sys.stdin:
    sys.stdout.write(line)
