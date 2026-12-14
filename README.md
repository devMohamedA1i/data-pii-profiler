# data-pii-profiler

Scans tabular datasets to flag likely PII columns using header heuristics, value regexes with Luhn checks, and entropy scoring. A Python package for data pipelines, data quality, and analytics that runs locally, with a test suite designed to pass completely offline.

## Problem

PII hiding in plain sight ends up in warehouse tables and logs. This profiler combines header names, value patterns (email, Luhn-valid cards, phones, IPs, IBANs), and high-entropy detection to rank columns by likelihood.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Profile a JSONL dataset:

```bash
data-pii-profiler data.jsonl --fail-on-pii
```

3. Or a CSV as JSON:

```bash
data-pii-profiler data.csv --format json
```

## Architecture

Header hints (`email`, `ssn`, `iban`, …) score 0.6 confidence; a pattern matching at least half the sampled values scores by hit rate; long high-entropy strings flag as possible secrets. Payment-card matches must pass Luhn to count.

## Usage

```python
from data_pii_profiler import profile_records

report = profile_records(records)
print(report["pii_columns"])
```

CLI flags: positional `data` (`-` reads JSONL stdin), `--format {text,json}`, and `--fail-on-pii`.

## License

Apache-2.0. See [LICENSE](LICENSE).
