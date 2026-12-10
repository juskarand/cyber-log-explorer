"""Cybersecurity Log Explorer: MapReduce analysis of security event logs.

Each map or reduce step is a small function that reads stdin and writes
stdout, so the same code runs under the local runner, a Unix pipe, or
Hadoop Streaming:  python3 -m logexplorer <task> [options]
"""
__version__ = "1.0.0"
