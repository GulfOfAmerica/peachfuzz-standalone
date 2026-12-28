"""SARIF 2.1.0 export and corpus statistics utilities for PeachFuzz AI."""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ._version import __version__
from .models import FuzzFinding, FuzzRunResult, Severity

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "PeachFuzz AI"
TOOL_INFO_URI = "https://github.com/GulfOfAmerica/peachfuzz-standalone"

_SEVERITY_TO_LEVEL: dict[Severity, str] = {
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


def _rule_id(finding: FuzzFinding) -> str:
    safe_target = finding.target_name.replace(" ", "_")
    safe_exc = finding.exception_type.replace(" ", "_")
    return f"peachfuzz/{safe_target}/{safe_exc}"


def findings_to_sarif(
    findings: Sequence[FuzzFinding],
    *,
    target_name: str = "",
    tool_version: str = __version__,
) -> dict[str, Any]:
    """Convert PeachFuzz findings into a valid SARIF 2.1.0 document."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in findings:
        rid = _rule_id(finding)
        level = _SEVERITY_TO_LEVEL.get(finding.severity, "warning")
        if rid not in rules_by_id:
            rules_by_id[rid] = {
                "id": rid,
                "name": finding.exception_type,
                "shortDescription": {
                    "text": f"Uncaught {finding.exception_type} in target '{finding.target_name}'",
                },
                "defaultConfiguration": {"level": level},
                "properties": {
                    "tags": ["security", "fuzzing", finding.target_name],
                },
            }

        artifact_uri = f"targets/{finding.target_name}"
        results.append(
            {
                "ruleId": rid,
                "level": level,
                "message": {
                    "text": (
                        f"{finding.exception_type} in target '{finding.target_name}' "
                        f"(iteration {finding.iteration}): {finding.message}"
                    ),
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                        }
                    }
                ],
                "partialFingerprints": {
                    "payloadSha256": finding.payload_sha256,
                },
                "properties": {
                    "target_name": finding.target_name,
                    "exception_type": finding.exception_type,
                    "iteration": finding.iteration,
                    "severity": finding.severity.value,
                    "payload_preview": finding.payload_preview,
                    "timestamp": finding.timestamp,
                },
            }
        )

    run_entry: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "version": tool_version,
                "informationUri": TOOL_INFO_URI,
                "rules": list(rules_by_id.values()),
            }
        },
        "results": results,
    }
    if target_name:
        run_entry["properties"] = {"target_name": target_name}

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [run_entry],
    }


def run_result_to_sarif(
    result: FuzzRunResult,
    *,
    tool_version: str = __version__,
) -> dict[str, Any]:
    """Convert a FuzzRunResult into a SARIF 2.1.0 document."""
    doc = findings_to_sarif(
        result.crashes,
        target_name=result.target_name,
        tool_version=tool_version,
    )
    doc["runs"][0].setdefault("properties", {}).update(
        {
            "iterations": result.iterations,
            "corpus_inputs": result.corpus_inputs,
            "ok": result.ok,
        }
    )
    return doc


def write_sarif(sarif_doc: dict[str, Any], output_path: str | Path) -> Path:
    """Write a SARIF 2.1.0 document to disk and return its Path."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(sarif_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return out


def collect_corpus_stats(paths: Sequence[str | Path]) -> dict[str, Any]:
    """Compute size, deduplication, and extension statistics for corpus paths."""
    files: list[Path] = []
    missing: list[str] = []
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            missing.append(str(p))
            continue
        if p.is_file():
            files.append(p)
        elif p.is_dir():
            files.extend(sorted(child for child in p.rglob("*") if child.is_file()))

    sizes: list[int] = []
    digests: set[str] = set()
    ext_counts: Counter[str] = Counter()
    for f in files:
        data = f.read_bytes()
        sizes.append(len(data))
        digests.add(hashlib.sha256(data).hexdigest())
        ext = f.suffix.lower() or "<none>"
        ext_counts[ext] += 1

    total_bytes = sum(sizes)
    count = len(sizes)
    unique = len(digests)
    return {
        "file_count": count,
        "unique_payloads": unique,
        "duplicate_payloads": count - unique,
        "total_bytes": total_bytes,
        "min_bytes": min(sizes) if sizes else 0,
        "max_bytes": max(sizes) if sizes else 0,
        "mean_bytes": round(total_bytes / count, 2) if count else 0.0,
        "extensions": dict(sorted(ext_counts.items())),
        "missing_paths": missing,
    }
