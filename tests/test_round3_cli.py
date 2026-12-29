"""Round 3 tests: version reporting, CLI input validation, SARIF overwrite protection."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

import cactusfuzz
import peachfuzz_ai
from peachfuzz_ai import cli
from peachfuzz_ai._version import __version__
from peachfuzz_ai.sarif import findings_to_sarif


def test_versions_match_release_v070():
    assert __version__ == "0.7.0"
    assert peachfuzz_ai.__version__ == "0.7.0"
    assert cactusfuzz.__version__ == "0.7.0"


def test_pyproject_version_matches():
    text = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    assert f'version = "{__version__}"' in text


def test_cli_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == "peachfuzz 0.7.0"


def test_sarif_tool_version_matches_package():
    doc = findings_to_sarif([])
    driver = doc["runs"][0]["tool"]["driver"]
    assert driver["version"] == __version__


@pytest.mark.parametrize("command", ["run", "peachtrace"])
@pytest.mark.parametrize("bad", ["0", "-3"])
def test_runs_must_be_positive(command, bad, tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main([command, "--target", "json", "--runs", bad, "--report-dir", str(tmp_path)])
    assert exc.value.code == 2
    assert "must be >= 1" in capsys.readouterr().err


def test_runs_non_integer_rejected(tmp_path):
    with pytest.raises(SystemExit) as exc:
        cli.main(["run", "--target", "json", "--runs", "many", "--report-dir", str(tmp_path)])
    assert exc.value.code == 2


def test_missing_corpus_path_is_clear_error(tmp_path, capsys):
    missing = tmp_path / "nope"
    rc = cli.main(["run", "--target", "json", "--runs", "3", "--report-dir", str(tmp_path / "r"), str(missing)])
    assert rc == 2
    assert "corpus path(s) not found" in capsys.readouterr().err
    assert not (tmp_path / "r").exists()


def test_existing_corpus_path_still_runs(tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "a.json").write_bytes(b"{}")
    rc = cli.main(["run", "--target", "json", "--runs", "3", "--report-dir", str(tmp_path / "r"), str(corpus)])
    assert rc == 0


def test_sarif_overwrite_protection(tmp_path, capsys):
    out = tmp_path / "findings.sarif"
    base = ["run", "--target", "json", "--runs", "3", "--report-dir", str(tmp_path / "r"), "--sarif", str(out)]
    assert cli.main(base) == 0
    out.write_text("keep me", encoding="utf-8")
    assert cli.main(base) == 2
    assert out.read_text(encoding="utf-8") == "keep me"
    assert "--force" in capsys.readouterr().err
    assert cli.main(base + ["--force"]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_peachtrace_sarif_overwrite_protection(tmp_path):
    out = tmp_path / "t.sarif"
    out.write_text("keep me", encoding="utf-8")
    rc = cli.main(["peachtrace", "--target", "json", "--runs", "3", "--report-dir", str(tmp_path / "r"),
                   "--sarif", str(out)])
    assert rc == 2
    assert out.read_text(encoding="utf-8") == "keep me"


def test_sarif_directory_rejected(tmp_path, capsys):
    rc = cli.main(["run", "--target", "json", "--runs", "3", "--report-dir", str(tmp_path / "r"),
                   "--sarif", str(tmp_path)])
    assert rc == 2
    assert "is a directory" in capsys.readouterr().err


def test_minimize_missing_payload_clear_error(tmp_path, capsys):
    rc = cli.main(["minimize", "--target", "bytes", str(tmp_path / "missing.bin")])
    assert rc == 2
    assert "payload file not found" in capsys.readouterr().err


def test_reproduce_directory_payload_clear_error(tmp_path, capsys):
    rc = cli.main(["reproduce", "--target", "bytes", str(tmp_path), "--output", str(tmp_path / "reg")])
    assert rc == 2
    assert "payload path is a directory" in capsys.readouterr().err


def test_positive_int_helper():
    assert cli.positive_int("7") == 7
    import argparse

    with pytest.raises(argparse.ArgumentTypeError):
        cli.positive_int("0")
