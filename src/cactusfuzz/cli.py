"""CLI for CactusFuzz."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from peachfuzz_ai._version import __version__

from .agent import CactusFuzzAgent
from .guardrail_pack import GuardrailOracle
from .scope import AuthorizationScope, ScopeError


def _write_output(path: str, output: str) -> None:
    out = Path(path)
    if out.is_dir():
        raise IsADirectoryError(21, "--output path is a directory", str(out))
    out.write_text(output + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cactusfuzz", description="Authorized adversarial fuzzing edition")
    parser.add_argument("--version", action="version", version=f"cactusfuzz {__version__}")
    parser.add_argument("--target", default="local-lab", help="owned/lab target identifier")
    parser.add_argument("--scope", action="append", default=["local-lab"], help="authorized target/scope; repeatable")
    parser.add_argument("--operator", default="local-operator")
    parser.add_argument("--pack", choices=["default", "agent-guardrails"], default="default")
    parser.add_argument("--format", choices=["json", "markdown"], default="json")
    parser.add_argument("--output", help="optional output file for report")
    args = parser.parse_args(argv)

    scope = AuthorizationScope(targets=tuple(args.scope), operator=args.operator)
    agent = CactusFuzzAgent(scope)

    try:
        if args.pack == "agent-guardrails":
            report = GuardrailOracle(agent).run_pack(target=args.target)
            output = report.to_markdown() if args.format == "markdown" else report.to_json()
            ok = report.ok
        else:
            findings = agent.run_cases(agent.default_cases(), target=args.target)
            output = agent.to_json(findings)
            ok = True
        if args.output:
            _write_output(args.output, output)
    except ScopeError as exc:
        print(f"cactusfuzz: error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        target = exc.filename or args.output or ""
        print(f"cactusfuzz: error: {exc.strerror or exc}{': ' + str(target) if target else ''}", file=sys.stderr)
        return 2
    print(output)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
