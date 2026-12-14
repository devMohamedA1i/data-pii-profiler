import json

from data_pii_profiler import profile_records
from data_pii_profiler.cli import main

RECORDS = [
    {
        "id": 1,
        "email": "ada@example.com",
        "card": "4111 1111 1111 1111",
        "plan": "pro",
        "token": "x9K2mQ7pL4wR8tY3nB6vC1sD5fG0hJ",
    },
    {
        "id": 2,
        "email": "bo@example.com",
        "card": "5500 0055 5555 5559",
        "plan": "free",
        "token": "z3X8kP5mN9qW2tR7yB4vC6sD1fG8hJ",
    },
]


def test_profiler_flags_columns():
    report = profile_records(RECORDS)
    assert {"email", "card"} <= set(report["pii_columns"])
    by_name = {c["column"]: c for c in report["columns"]}
    assert "payment-card" in by_name["card"]["likely_pii"]
    assert by_name["plan"]["is_pii"] is False


def test_cli(tmp_path, capsys):
    data = tmp_path / "d.jsonl"
    data.write_text("\n".join(json.dumps(r) for r in RECORDS))
    assert main([str(data), "--format", "json", "--fail-on-pii"]) == 1
    assert '"pii_columns"' in capsys.readouterr().out
