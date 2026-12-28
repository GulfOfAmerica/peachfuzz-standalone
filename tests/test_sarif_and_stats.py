from __future__ import annotations

import json
from pathlib import Path

from peachfuzz_ai.cli import main
from peachfuzz_ai.models import FuzzFinding, FuzzRunResult, Severity
from peachfuzz_ai.sarif import (
    SARIF_SCHEMA,
    SARIF_VERSION,
    collect_corpus_stats,
    findings_to_sarif,
    run_result_to_sarif,
    write_sarif,
)


def test_findings_to_sarif_valid_schema_and_deduplicated_rules() -> None:
    findings = [
        FuzzFinding(
            target_name="json_loose",
            exception_type="ValueError",
            message="bad json depth",
            payload_sha256="a" * 64,
            payload_preview="{[[[",
            iteration=3,
            severity=Severity.HIGH,
        ),
        FuzzFinding(
            target_name="json_loose",
            exception_type="ValueError",
            message="another value error",
            payload_sha256="b" * 64,
            payload_preview="{bad}",
            iteration=7,
            severity=Severity.LOW,
        ),
        FuzzFinding(
            target_name="json_loose",
            exception_type="KeyError",
            message="missing key",
            payload_sha256="c" * 64,
            payload_preview="{}",
            iteration=9,
            severity=Severity.MEDIUM,
        ),
    ]
    doc = findings_to_sarif(findings, target_name="json_loose")
    assert doc["$schema"] == SARIF_SCHEMA
    assert doc["version"] == SARIF_VERSION
    assert len(doc["runs"]) == 1

    run = doc["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert len(rules) == 2
    assert {r["id"] for r in rules} == {
        "peachfuzz/json_loose/ValueError",
        "peachfuzz/json_loose/KeyError",
    }

    results = run["results"]
    assert len(results) == 3
    assert [r["level"] for r in results] == ["error", "note", "warning"]
    assert results[0]["partialFingerprints"]["payloadSha256"] == "a" * 64
    assert results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "targets/json_loose"


def test_run_result_to_sarif_and_write_sarif(tmp_path: Path) -> None:
    res = FuzzRunResult(target_name="json_loose", iterations=25, crashes=[], corpus_inputs=2)
    doc = run_result_to_sarif(res)
    assert doc["runs"][0]["results"] == []
    assert doc["runs"][0]["properties"]["iterations"] == 25
    assert doc["runs"][0]["properties"]["ok"] is True

    out_path = write_sarif(doc, tmp_path / "nested" / "report.sarif")
    assert out_path.exists()
    loaded = json.loads(out_path.read_text(encoding="utf-8"))
    assert loaded["version"] == "2.1.0"


def test_cli_run_and_peachtrace_sarif_export(tmp_path: Path, capsys) -> None:
    sarif_run = tmp_path / "run.sarif"
    rc1 = main([
        "run",
        "--target", "json",
        "--runs", "10",
        "--report-dir", str(tmp_path / "rep1"),
        "--sarif", str(sarif_run),
    ])
    assert rc1 == 0
    capsys.readouterr()
    assert sarif_run.exists()
    doc1 = json.loads(sarif_run.read_text(encoding="utf-8"))
    assert doc1["version"] == "2.1.0"
    assert doc1["runs"][0]["properties"]["target_name"] == "json"

    sarif_trace = tmp_path / "trace.sarif"
    rc2 = main([
        "peachtrace",
        "--target", "json",
        "--runs", "10",
        "--report-dir", str(tmp_path / "rep2"),
        "--sarif", str(sarif_trace),
    ])
    assert rc2 == 0
    capsys.readouterr()
    assert sarif_trace.exists()
    doc2 = json.loads(sarif_trace.read_text(encoding="utf-8"))
    assert doc2["version"] == "2.1.0"


def test_corpus_stats_function_and_cli(tmp_path: Path, capsys) -> None:
    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir()
    (corpus_dir / "a.json").write_bytes(b'{"a":1}')
    (corpus_dir / "b.json").write_bytes(b'{"a":1}')
    (corpus_dir / "c.bin").write_bytes(b"0123456789")

    stats = collect_corpus_stats([corpus_dir, tmp_path / "missing"])
    assert stats["file_count"] == 3
    assert stats["unique_payloads"] == 2
    assert stats["duplicate_payloads"] == 1
    assert stats["total_bytes"] == 24
    assert stats["min_bytes"] == 7
    assert stats["max_bytes"] == 10
    assert stats["extensions"] == {".bin": 1, ".json": 2}
    assert len(stats["missing_paths"]) == 1

    rc_json = main(["corpus-stats", "--json", str(corpus_dir)])
    assert rc_json == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["file_count"] == 3

    rc_text = main(["corpus-stats", str(corpus_dir)])
    assert rc_text == 0
    text = capsys.readouterr().out
    assert "files: 3 (unique=2, duplicates=1)" in text
