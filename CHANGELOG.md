# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.7.0] - 2026-12-28

### Added
- `cactusfuzz --version`, reporting `cactusfuzz 0.7.0`.
- `tests/test_round4.py` covering nested corpus loading, empty corpus directories, BOM-prefixed OpenAPI imports and crash metadata, invalid OpenAPI/metadata input, `schemas --count` validation, non-crashing payloads passed to `minimize`/`reproduce`, and CactusFuzz version and error reporting.

### Fixed
- `run` and `peachtrace` now load corpus directories recursively, matching `corpus-stats`. Previously files in subdirectories (for example `corpus/generated/schema/<kind>/`) were silently skipped.
- `schemas --import-openapi` accepts OpenAPI JSON files that start with a UTF-8 byte-order mark.
- `minimize-reports` accepts crash metadata JSON that starts with a UTF-8 byte-order mark.
- `refine` no longer silently skips crash or summary JSON files that start with a UTF-8 byte-order mark.
- `schemas --import-openapi` reports invalid JSON, non-UTF-8 content, a non-object document, a missing `openapi`/`paths` key, or a missing file with a one-line error (exit 2) instead of a traceback.
- `minimize-reports` reports malformed crash metadata, or metadata that is not a JSON object, with a one-line error (exit 2) instead of a traceback.
- `minimize` and `reproduce` report a payload that does not crash the target with a one-line error (exit 2) instead of a `ValueError` traceback.
- `cactusfuzz` reports an out-of-scope target, or an `--output` path that is a directory or cannot be written, with a one-line error (exit 2) instead of a traceback.

### Behavior changes
- Corpus directories passed to `run` or `peachtrace` are read recursively, so nested files are now fuzzed.
- `run` and `peachtrace` exit 2 when the given corpus paths exist but contain no files (previously they silently fell back to the built-in `{}` seed).
- `schemas --count` must be at least 1 (previously 0 or negative values were accepted and wrote only the built-in seeds).
- `cactusfuzz` exits 2 (previously 1, with a traceback) when the target is outside the authorized scope.

## [0.6.0] - 2026-12-28

### Added
- `peachfuzz --version`, reporting `peachfuzz 0.6.0`.
- `--force` on `run` and `peachtrace` to allow `--sarif` to overwrite an existing file.
- `tests/test_round3_cli.py` covering version reporting, `--runs` validation, missing corpus paths, SARIF overwrite protection, and missing payload files.

### Changed
- Version strings aligned with release v0.6.0: `pyproject.toml`, `peachfuzz_ai.__version__`, `cactusfuzz.__version__`, and the SARIF `tool.driver.version` (previously 0.5.0). They now come from `peachfuzz_ai/_version.py`.
- `run` and `peachtrace` reject `--runs` values below 1 (previously 0 or negative silently produced a 0-iteration "ok" result).
- `run` and `peachtrace` fail with a clear error (exit 2) when a corpus path does not exist, instead of silently falling back to the built-in seed.
- `minimize` and `reproduce` report a missing payload file or a directory given as the payload with a clear error (exit 2) instead of a traceback.

### Behavior changes
- `run --sarif PATH` and `peachtrace --sarif PATH` no longer overwrite an existing file unless `--force` is passed.
- Non-existent corpus paths are now an error.

## [0.5.0]
- Standalone release, including SARIF 2.1.0 `--sarif` export and the `corpus-stats` subcommand.
