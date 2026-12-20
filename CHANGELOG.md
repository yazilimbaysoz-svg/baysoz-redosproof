# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-20

### Added
- Initial release of `baysoz-redosproof` by Baysöz Labs (`baysozlabs@proton.me`).
- Static regex ambiguity analyzer covering nested quantifiers, nullable quantifiers, overlapping alternations, ambiguous adjacent quantifiers, greedy wildcard tails, and risky unanchored wildcards.
- Input loaders for inline patterns, JSON/YAML manifests, and line-delimited pattern lists.
- Deterministic text, JSON, and SARIF 2.1.0 outputs.
- CLI gating via `--fail-on` and rule listing via `--list-rules`.
- Pytest suite, Ruff config, Semgrep-compatible workflow, and enterprise documentation.
