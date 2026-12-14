"""CLI for data-pii-profiler."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

from . import __version__
from .core import profile_records


def build_parser():
    p = argparse.ArgumentParser(
        prog="data-pii-profiler", description="Flag likely PII columns in tabular data."
    )
    p.add_argument("data", type=Path, help="JSONL or CSV file (or - for stdin JSONL)")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--fail-on-pii", action="store_true")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _load(path):
    text = sys.stdin.read() if str(path) == "-" else Path(path).read_text(encoding="utf-8")
    if str(path).endswith(".csv"):
        return list(csv.DictReader(text.splitlines()))
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        report = profile_records(_load(args.data))
        if args.format == "json":
            print(json.dumps(report, indent=2))
        else:
            for col in report["columns"]:
                mark = "PII" if col["is_pii"] else "ok "
                print(f"{mark} {col['column']}: {col['likely_pii']} confidence={col['confidence']}")
            print(f"pii_columns={report['pii_columns']}")
        return 1 if args.fail_on_pii and report["pii_columns"] else 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
