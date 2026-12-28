# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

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
