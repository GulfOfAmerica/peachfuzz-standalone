"""Command line interface for PeachFuzz AI."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ._version import __version__
from .backends import (
    BackendRunRequest,
    backend_matrix_json,
    backend_matrix_markdown,
    backend_names,
    get_backend,
)
from .editions import edition_matrix_markdown
from .engine import load_corpus
from .guardrails import validate_target_name
from .minimizer import CrashSignature, DeltaMinimizer, MinimizeRequest, write_minimized_result
from .radar import strategic_thesis
from .radar import to_json as radar_json
from .radar import to_markdown as radar_markdown
from .reproducer import ReproducerRequest, write_pytest_reproducer
from .roadmap import to_json as roadmap_json
from .roadmap import to_markdown as roadmap_markdown
from .sarif import collect_corpus_stats, run_result_to_sarif, write_sarif
from .schema_mutators import SchemaAwareMutator, kind_names, parse_kinds
from .self_refine import SelfRefinementEngine
from .targets import get_target, target_names


class CliInputError(ValueError):
    """Raised for invalid CLI inputs; reported as a clear message, exit code 2."""


def positive_int(value: str) -> int:
    """argparse type: an integer >= 1."""
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid integer: {value!r}") from None
    if number < 1:
        raise argparse.ArgumentTypeError(f"must be >= 1, got {number}")
    return number


def check_corpus_paths(paths: list[str]) -> None:
    """Reject corpus paths that do not exist instead of silently ignoring them."""
    missing = [p for p in paths if not Path(p).exists()]
    if missing:
        raise CliInputError("corpus path(s) not found: " + ", ".join(missing))


def check_sarif_output(args: argparse.Namespace) -> None:
    sarif = getattr(args, "sarif", None)
    if not sarif:
        return
    out = Path(sarif)
    if out.is_dir():
        raise CliInputError(f"--sarif path is a directory: {out}")
    if out.exists() and not getattr(args, "force", False):
        raise CliInputError(f"--sarif output already exists: {out} (use --force to overwrite)")


def read_payload(path: str) -> bytes:
    p = Path(path)
    if not p.exists():
        raise CliInputError(f"payload file not found: {p}")
    if p.is_dir():
        raise CliInputError(f"payload path is a directory: {p}")
    return p.read_bytes()


def run_deterministic(args: argparse.Namespace) -> int:
    target_name = validate_target_name(args.target)
    check_corpus_paths(args.corpus)
    check_sarif_output(args)
    corpus = load_corpus(args.corpus) if args.corpus else [b"{}", b'{"endpoint":"/v1/ask"}']
    if args.corpus and not corpus:
        raise CliInputError(
            "corpus path(s) contain no files: " + ", ".join(args.corpus)
        )
    backend = get_backend(args.backend)
    request = BackendRunRequest(
        target_name=target_name,
        target=get_target(target_name),
        corpus=corpus,
        runs=args.runs,
        report_dir=args.report_dir,
        seed=args.seed,
    )
    outcome = backend.run(request)
    if outcome.result is not None:
        if getattr(args, "sarif", None):
            write_sarif(run_result_to_sarif(outcome.result), args.sarif)
        print(outcome.result.to_json())
    else:
        print(outcome.to_dict())
    return 1 if args.fail_on_crash and not outcome.ok else 0


def run_peachtrace(args: argparse.Namespace) -> int:
    args.backend = "peachtrace"
    return run_deterministic(args)


def run_atheris(args: argparse.Namespace) -> int:
    target_name = validate_target_name(args.target)
    target = get_target(target_name)
    try:
        import atheris  # type: ignore
    except ImportError:
        print("atheris is not installed. Run: python -m pip install 'peachfuzz-ai[fuzz]'", file=sys.stderr)
        return 2

    def test_one_input(data: bytes) -> None:
        target(data)

    atheris.Setup(sys.argv[:1] + args.atheris_args + [str(p) for p in args.corpus], test_one_input)
    atheris.Fuzz()
    return 0


def run_refine(args: argparse.Namespace) -> int:
    engine = SelfRefinementEngine(report_dir=args.report_dir)
    output = engine.write_plan(args.output)
    print(f"Wrote Mythos Glasswing refinement plan: {output}")
    return 0


def run_editions(args: argparse.Namespace) -> int:
    print(edition_matrix_markdown())
    return 0


def run_backends(args: argparse.Namespace) -> int:
    if args.format == "json":
        import json
        print(json.dumps(backend_matrix_json(include_unsafe=args.include_unsafe), indent=2, sort_keys=True))
    else:
        print("# PeachFuzz/CactusFuzz Backend Matrix\n")
        print(backend_matrix_markdown(include_unsafe=args.include_unsafe))
    return 0


def run_radar(args: argparse.Namespace) -> int:
    if args.format == "json":
        print(radar_json())
    else:
        print("# PeachFuzz/CactusFuzz Competitive Radar\n")
        print(strategic_thesis())
        print()
        print(radar_markdown())
    return 0


def run_roadmap(args: argparse.Namespace) -> int:
    if args.format == "json":
        print(roadmap_json())
    else:
        print("# PeachFuzz/CactusFuzz Number-One Roadmap\n")
        print(roadmap_markdown())
    return 0


def run_schemas(args: argparse.Namespace) -> int:
    mutator = SchemaAwareMutator(seed=args.seed)
    kinds = parse_kinds(args.kind)
    if args.import_openapi:
        source = Path(args.import_openapi)
        if not source.exists():
            raise CliInputError(f"OpenAPI file not found: {source}")
        if source.is_dir():
            raise CliInputError(f"OpenAPI path is a directory: {source}")
        try:
            seeds = mutator.import_openapi_json(source)
        except json.JSONDecodeError as exc:
            raise CliInputError(f"OpenAPI file is not valid JSON: {source} ({exc})") from None
        except UnicodeDecodeError as exc:
            raise CliInputError(f"OpenAPI file is not valid UTF-8: {source} ({exc})") from None
        except ValueError as exc:
            raise CliInputError(f"{exc}: {source}") from None
        output_dir = Path(args.output)
        output_dir.mkdir(parents=True, exist_ok=True)
        files = []
        for seed in seeds:
            path = output_dir / "openapi" / f"{seed.name}.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(seed.to_bytes())
            files.append(str(path))
        print(json.dumps({"output_dir": str(output_dir), "count": len(files), "files": files}, indent=2, sort_keys=True))
        return 0

    result = mutator.write_corpus(args.output, kinds=kinds, count_per_seed=args.count)
    print(result.to_json())
    return 0


def _signature_from_args(args: argparse.Namespace, payload: bytes, target_name: str) -> CrashSignature:
    if args.expected_exception:
        return CrashSignature(args.expected_exception, args.expected_message or "")
    return DeltaMinimizer(get_target(target_name), target_name).infer_signature(payload)


def run_minimize(args: argparse.Namespace) -> int:
    target_name = validate_target_name(args.target)
    payload = read_payload(args.payload)
    try:
        signature = _signature_from_args(args, payload, target_name)
    except ValueError as exc:
        raise CliInputError(f"{exc}: {args.payload}") from None
    minimizer = DeltaMinimizer(get_target(target_name), target_name)
    result, minimized = minimizer.minimize(
        MinimizeRequest(
            target_name=target_name,
            payload=payload,
            signature=signature,
            max_rounds=args.max_rounds,
        )
    )
    payload_path, json_path = write_minimized_result(result, minimized, args.output)
    print(result.to_json())
    print(f"payload={payload_path}")
    print(f"metadata={json_path}")
    return 0 if result.reproduced else 1


def run_reproduce(args: argparse.Namespace) -> int:
    target_name = validate_target_name(args.target)
    payload = read_payload(args.payload)
    try:
        signature = _signature_from_args(args, payload, target_name)
    except ValueError as exc:
        raise CliInputError(f"{exc}: {args.payload}") from None
    result = write_pytest_reproducer(
        ReproducerRequest(
            target_name=target_name,
            payload=payload,
            signature=signature,
            test_name=args.test_name,
        ),
        output_dir=args.output,
    )
    print(result.to_json())
    return 0


def run_minimize_reports(args: argparse.Namespace) -> int:
    import json

    report_dir = Path(args.report_dir)
    crash_dir = report_dir / "crashes"
    output_dir = Path(args.output)
    reproducer_dir = Path(args.reproducer_output)
    processed: list[dict[str, object]] = []

    if not crash_dir.exists():
        print(json.dumps({"processed": [], "count": 0, "message": f"no crash dir found: {crash_dir}"}, indent=2))
        return 0

    for payload_path in sorted(crash_dir.glob("*.bin")):
        metadata_path = payload_path.with_suffix(".json")
        if metadata_path.exists():
            try:
                metadata = json.loads(metadata_path.read_text(encoding="utf-8-sig"))
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise CliInputError(f"invalid crash metadata JSON: {metadata_path} ({exc})") from None
            if not isinstance(metadata, dict):
                raise CliInputError(f"crash metadata must be a JSON object: {metadata_path}")
            target_name = validate_target_name(str(metadata.get("target_name", args.target or "")))
            signature = CrashSignature(
                str(metadata.get("exception_type", args.expected_exception or "Exception")),
                str(metadata.get("message", args.expected_message or "")),
            )
        else:
            if not args.target:
                continue
            target_name = validate_target_name(args.target)
            signature = CrashSignature(args.expected_exception or "Exception", args.expected_message or "")

        payload = payload_path.read_bytes()
        minimizer = DeltaMinimizer(get_target(target_name), target_name)
        result, minimized = minimizer.minimize(
            MinimizeRequest(
                target_name=target_name,
                payload=payload,
                signature=signature,
                max_rounds=args.max_rounds,
            )
        )
        minimized_path, minimized_json = write_minimized_result(result, minimized, output_dir)
        repro = None
        if args.generate_reproducers and result.reproduced:
            repro = write_pytest_reproducer(
                ReproducerRequest(target_name=target_name, payload=minimized, signature=result.signature),
                output_dir=reproducer_dir,
            )
        processed.append(
            {
                "source": str(payload_path),
                "minimized_payload": str(minimized_path),
                "minimized_metadata": str(minimized_json),
                "reproducer": None if repro is None else repro.output_path,
                "result": result.to_dict(),
            }
        )

    print(json.dumps({"processed": processed, "count": len(processed)}, indent=2, sort_keys=True))
    return 0



def run_corpus_stats(args: argparse.Namespace) -> int:
    import json

    stats = collect_corpus_stats(args.paths)
    if args.json:
        print(json.dumps(stats, indent=2, sort_keys=True))
    else:
        print(f"files: {stats['file_count']} (unique={stats['unique_payloads']}, duplicates={stats['duplicate_payloads']})")
        print(f"bytes: total={stats['total_bytes']} min={stats['min_bytes']} max={stats['max_bytes']} mean={stats['mean_bytes']}")
        if stats["extensions"]:
            ext_str = ", ".join(f"{k}={v}" for k, v in stats["extensions"].items())
            print(f"extensions: {ext_str}")
        if stats["missing_paths"]:
            print(f"missing: {', '.join(stats['missing_paths'])}")
    return 0


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="peachfuzz", description="PeachFuzz AI defensive fuzzing harness")
    parser.add_argument("--version", action="version", version=f"peachfuzz {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run deterministic fallback fuzzing")
    run.add_argument("--target", choices=target_names(), required=True)
    run.add_argument("--runs", type=positive_int, default=1000, help="iterations to run (>= 1)")
    run.add_argument("--force", action="store_true", help="allow --sarif to overwrite an existing file")
    run.add_argument("--seed", type=int, default=1337)
    run.add_argument("--report-dir", default="reports")
    run.add_argument("--backend", choices=backend_names(), default="deterministic")
    run.add_argument("--fail-on-crash", action="store_true")
    run.add_argument("--sarif", help="optional path to write SARIF 2.1.0 findings report")
    run.add_argument("corpus", nargs="*", help="corpus files or directories")
    run.set_defaults(func=run_deterministic)


    trace = sub.add_parser("peachtrace", help="run dependency-free trace-guided fuzzing")
    trace.add_argument("--target", choices=target_names(), required=True)
    trace.add_argument("--runs", type=positive_int, default=1000, help="iterations to run (>= 1)")
    trace.add_argument("--force", action="store_true", help="allow --sarif to overwrite an existing file")
    trace.add_argument("--seed", type=int, default=1337)
    trace.add_argument("--report-dir", default="reports")
    trace.add_argument("--fail-on-crash", action="store_true")
    trace.add_argument("--sarif", help="optional path to write SARIF 2.1.0 findings report")
    trace.add_argument("corpus", nargs="*", help="corpus files or directories")
    trace.set_defaults(func=run_peachtrace)

    ath = sub.add_parser("atheris", help="legacy optional Atheris fuzzing; prefer: peachfuzz run --backend peachtrace")
    ath.add_argument("--target", choices=target_names(), required=True)
    ath.add_argument("corpus", nargs="*", type=Path)
    ath.add_argument("atheris_args", nargs=argparse.REMAINDER)
    ath.set_defaults(func=run_atheris)

    refine = sub.add_parser("refine", help="generate a Mythos Glasswing self-refinement proposal")
    refine.add_argument("--report-dir", default="reports")
    refine.add_argument("--output", default="MYTHOS_GLASSWING_PLAN.md")
    refine.set_defaults(func=run_refine)

    editions = sub.add_parser("editions", help="show PeachFuzz/CactusFuzz edition split")
    editions.set_defaults(func=run_editions)

    backends = sub.add_parser("backends", help="show fuzz backend safety matrix")
    backends.add_argument("--format", choices=["markdown", "json"], default="markdown")
    backends.add_argument("--include-unsafe", action="store_true", help="include disabled/sandbox-required backend stubs")
    backends.set_defaults(func=run_backends)

    schemas = sub.add_parser("schemas", help="generate schema-aware local fuzz corpora")
    schemas.add_argument("--kind", action="append", choices=["all"] + kind_names(), default=["all"])
    schemas.add_argument("--count", type=positive_int, default=4, help="mutations per built-in seed (>= 1)")
    schemas.add_argument("--seed", type=int, default=1337)
    schemas.add_argument("--output", default="corpus/generated/schema")
    schemas.add_argument("--import-openapi", help="import a local OpenAPI JSON file into the corpus")
    schemas.set_defaults(func=run_schemas)

    minimize = sub.add_parser("minimize", help="minimize one local crash payload")
    minimize.add_argument("--target", choices=target_names(), required=True)
    minimize.add_argument("--expected-exception", help="expected exception type; inferred when omitted")
    minimize.add_argument("--expected-message", default="", help="expected exception message substring")
    minimize.add_argument("--max-rounds", type=int, default=8)
    minimize.add_argument("--output", default="reports/minimized")
    minimize.add_argument("payload", help="crash payload file")
    minimize.set_defaults(func=run_minimize)

    reproduce = sub.add_parser("reproduce", help="generate a pytest reproducer for one crash payload")
    reproduce.add_argument("--target", choices=target_names(), required=True)
    reproduce.add_argument("--expected-exception", help="expected exception type; inferred when omitted")
    reproduce.add_argument("--expected-message", default="", help="expected exception message substring")
    reproduce.add_argument("--output", default="tests/regression")
    reproduce.add_argument("--test-name")
    reproduce.add_argument("payload", help="crash or minimized payload file")
    reproduce.set_defaults(func=run_reproduce)

    minimize_reports = sub.add_parser("minimize-reports", help="bulk minimize reports/crashes and optionally generate pytest reproducers")
    minimize_reports.add_argument("--report-dir", default="reports")
    minimize_reports.add_argument("--output", default="reports/minimized")
    minimize_reports.add_argument("--reproducer-output", default="tests/regression")
    minimize_reports.add_argument("--generate-reproducers", action="store_true")
    minimize_reports.add_argument("--target", choices=target_names())
    minimize_reports.add_argument("--expected-exception")
    minimize_reports.add_argument("--expected-message", default="")
    minimize_reports.add_argument("--max-rounds", type=int, default=8)
    minimize_reports.set_defaults(func=run_minimize_reports)

    radar = sub.add_parser("radar", help="show competitive radar")
    radar.add_argument("--format", choices=["markdown", "json"], default="markdown")
    radar.set_defaults(func=run_radar)

    roadmap = sub.add_parser("roadmap", help="show scored number-one roadmap")
    roadmap.add_argument("--format", choices=["markdown", "json"], default="markdown")
    roadmap.set_defaults(func=run_roadmap)

    cstats = sub.add_parser("corpus-stats", help="summarize corpus size, deduplication, and extensions")
    cstats.add_argument("--json", action="store_true", help="emit JSON output")
    cstats.add_argument("paths", nargs="+", help="corpus files or directories")
    cstats.set_defaults(func=run_corpus_stats)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = make_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except CliInputError as exc:
        print(f"peachfuzz: error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        target = exc.filename or ""
        print(f"peachfuzz: error: {exc.strerror or exc}{': ' + str(target) if target else ''}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
