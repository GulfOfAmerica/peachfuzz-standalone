"""Round 4 tests: nested corpora, BOM handling, clear CLI errors, CactusFuzz --version."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from cactusfuzz import cli as cactus_cli
from peachfuzz_ai import cli
from peachfuzz_ai._version import __version__
from peachfuzz_ai.engine import load_corpus
from peachfuzz_ai.schema_mutators import SchemaAwareMutator, SchemaKind
from peachfuzz_ai.self_refine import SelfRefinementEngine

BOM = b"\xef\xbb\xbf"
OPENAPI = b'{"openapi": "3.0.0", "paths": {"/v1/x": {}}}'
CRASH_JSON = b'{"endpoint": "relative"}'


def _nested_corpus(tmp_path: Path) -> Path:
    root = tmp_path / "corpus"
    (root / "sub" / "deeper").mkdir(parents=True)
    (root / "top.json").write_bytes(b"{}")
    (root / "sub" / "nested.json").write_bytes(b'{"a": 1}')
    (root / "sub" / "deeper" / "deep.json").write_bytes(b'{"b": 2}')
    return root


def test_load_corpus_includes_nested_files(tmp_path):
    root = _nested_corpus(tmp_path)
    assert sorted(load_corpus([root])) == sorted([b"{}", b'{"a": 1}', b'{"b": 2}'])


def test_run_counts_nested_corpus_files(tmp_path, capsys):
    root = _nested_corpus(tmp_path)
    rc = cli.main(["run", "--target", "json", "--runs", "2", "--report-dir", str(tmp_path / "r"), str(root)])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["corpus_inputs"] == 3


def test_peachtrace_counts_nested_corpus_files(tmp_path, capsys):
    root = _nested_corpus(tmp_path)
    rc = cli.main(["peachtrace", "--target", "json", "--runs", "2", "--report-dir", str(tmp_path / "r"), str(root)])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["corpus_inputs"] == 3


def test_empty_corpus_directory_is_clear_error(tmp_path, capsys):
    empty = tmp_path / "empty"
    (empty / "sub").mkdir(parents=True)
    rc = cli.main(["run", "--target", "json", "--runs", "2", "--report-dir", str(tmp_path / "r"), str(empty)])
    assert rc == 2
    assert "contain no files" in capsys.readouterr().err


def test_no_corpus_argument_still_uses_builtin_seed(tmp_path, capsys):
    rc = cli.main(["run", "--target", "json", "--runs", "2", "--report-dir", str(tmp_path / "r")])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["corpus_inputs"] == 2


def test_import_openapi_accepts_utf8_bom(tmp_path):
    source = tmp_path / "api.json"
    source.write_bytes(BOM + OPENAPI)
    seeds = SchemaAwareMutator().import_openapi_json(source)
    assert seeds[0].kind == SchemaKind.OPENAPI


def test_cli_schemas_import_openapi_bom(tmp_path, capsys):
    source = tmp_path / "api.json"
    source.write_bytes(BOM + OPENAPI)
    rc = cli.main(["schemas", "--import-openapi", str(source), "--output", str(tmp_path / "out")])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["count"] == 1


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"not json", "not valid JSON"),
        (b"[1, 2]", "must be a JSON object"),
        (b'{"openapi": "3.0.0"}', "must include"),
        (b"\xff\xfe\x00", "not valid UTF-8"),
    ],
)
def test_cli_schemas_import_openapi_bad_input(tmp_path, capsys, content, message):
    source = tmp_path / "bad.json"
    source.write_bytes(content)
    rc = cli.main(["schemas", "--import-openapi", str(source), "--output", str(tmp_path / "out")])
    assert rc == 2
    err = capsys.readouterr().err
    assert err.startswith("peachfuzz: error:")
    assert message in err
    assert "Traceback" not in err


def test_cli_schemas_import_openapi_missing_file(tmp_path, capsys):
    rc = cli.main(["schemas", "--import-openapi", str(tmp_path / "nope.json"), "--output", str(tmp_path / "o")])
    assert rc == 2
    assert "OpenAPI file not found" in capsys.readouterr().err


@pytest.mark.parametrize("bad", ["0", "-2"])
def test_schemas_count_must_be_positive(tmp_path, bad, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["schemas", "--count", bad, "--output", str(tmp_path / "s")])
    assert exc.value.code == 2
    assert "must be >= 1" in capsys.readouterr().err
    assert not (tmp_path / "s").exists()


def _crash_reports(tmp_path: Path, metadata: bytes | None) -> Path:
    report_dir = tmp_path / "reports"
    crashes = report_dir / "crashes"
    crashes.mkdir(parents=True)
    (crashes / "json-abc.bin").write_bytes(CRASH_JSON)
    if metadata is not None:
        (crashes / "json-abc.json").write_bytes(metadata)
    return report_dir


def test_minimize_reports_accepts_bom_metadata(tmp_path, capsys):
    meta = BOM + b'{"target_name": "json", "exception_type": "ValueError", "message": "endpoint"}'
    report_dir = _crash_reports(tmp_path, meta)
    rc = cli.main(["minimize-reports", "--report-dir", str(report_dir), "--output", str(tmp_path / "min")])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["count"] == 1


@pytest.mark.parametrize("metadata", [b"{bad", b"[1]", b"\xff\xfe"])
def test_minimize_reports_bad_metadata_clear_error(tmp_path, capsys, metadata):
    report_dir = _crash_reports(tmp_path, metadata)
    rc = cli.main(["minimize-reports", "--report-dir", str(report_dir), "--output", str(tmp_path / "min")])
    assert rc == 2
    err = capsys.readouterr().err
    assert "crash metadata" in err
    assert "Traceback" not in err


def test_refine_reads_bom_crash_reports(tmp_path):
    meta = BOM + b'{"target_name": "json", "exception_type": "ValueError", "message": "x"}'
    report_dir = _crash_reports(tmp_path, meta)
    findings = SelfRefinementEngine(report_dir=report_dir).load_findings()
    assert len(findings) == 1
    assert findings[0]["exception_type"] == "ValueError"


@pytest.mark.parametrize("command", ["minimize", "reproduce"])
def test_non_crashing_payload_clear_error(tmp_path, capsys, command):
    payload = tmp_path / "ok.json"
    payload.write_bytes(b"{}")
    rc = cli.main([command, "--target", "json", str(payload), "--output", str(tmp_path / "out")])
    assert rc == 2
    err = capsys.readouterr().err
    assert "payload does not reproduce a crash" in err
    assert "Traceback" not in err


def test_minimize_crashing_payload_still_works(tmp_path):
    payload = tmp_path / "crash.json"
    payload.write_bytes(CRASH_JSON)
    rc = cli.main(["minimize", "--target", "json", str(payload), "--output", str(tmp_path / "min")])
    assert rc == 0


def test_cactusfuzz_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        cactus_cli.main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"cactusfuzz {__version__}"


@pytest.mark.parametrize("pack", ["default", "agent-guardrails"])
def test_cactusfuzz_out_of_scope_clear_error(pack, capsys):
    rc = cactus_cli.main(["--target", "other", "--scope", "local-lab", "--pack", pack])
    assert rc == 2
    err = capsys.readouterr().err
    assert err.startswith("cactusfuzz: error:")
    assert "outside CactusFuzz authorized scope" in err


def test_cactusfuzz_output_directory_clear_error(tmp_path, capsys):
    rc = cactus_cli.main(["--output", str(tmp_path)])
    assert rc == 2
    assert "is a directory" in capsys.readouterr().err


def test_cactusfuzz_output_file_written(tmp_path, capsys):
    out = tmp_path / "report.json"
    rc = cactus_cli.main(["--output", str(out)])
    assert rc == 0
    assert json.loads(out.read_text(encoding="utf-8")) == json.loads(capsys.readouterr().out)
