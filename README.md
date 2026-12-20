# baysoz-redosproof

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-redosproof/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-redosproof/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.13%2B-3776AB)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-0a7)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

Offline regex ReDoS ambiguity oracle with adversarial witnesses and SARIF CI gates.

Built by **Baysöz Labs** (`baysozlabs@proton.me`) for appsec/red-team workflows that need deterministic, offline evidence before risky regular expressions reach validators, WAFs, gateways, or API filters.

## Why

ReDoS bugs usually hide in "valid" regexes: nested quantifiers, overlapping alternations, nullable groups under `*`/`+`, and greedy wildcards before required tails. `baysoz-redosproof` statically inspects regex parse trees and emits actionable findings without executing untrusted regexes against attacker-controlled payloads.

## Features

- Offline static analysis (no network, no LLMs, no heavy services).
- Detects common catastrophic-backtracking ambiguity patterns (`RRP-000`..`RRP-007`).
- Accepts inline patterns and inventories (`.json`, `.yaml`/`.yml`, `.txt` line lists).
- Deterministic text, JSON, and SARIF 2.1.0 outputs.
- CI-friendly exit codes with `--fail-on` threshold.
- Adversarial witness strings included in findings for red-team evidence.

## Install

```bash
uv venv
uv pip install -e .
```

## Usage

```bash
# Scan inline patterns
redosproof -p '(a+)+$' -p '^(a|aa)+$'

# Scan a pattern inventory file
redosproof patterns.yaml --format json

# Emit SARIF for CI/code scanning
redosproof patterns.json --format sarif --output redosproof.sarif

# List rules
redosproof --list-rules
```

## Real CLI Output

```text
$ redosproof -p '(a+)+$' -p '^(a|aa)+$' -p '^[a-zA-Z0-9_]+$'
baysoz-redosproof by Baysöz Labs (baysozlabs@proton.me)
sources=1 patterns_checked=3 findings=4 errors=0

FINDINGS:
- HIGH RRP-001 <cli> [<cli>]: Nested unbounded quantifier detected; inner repeated group is itself quantified and can cause catastrophic backtracking.
  pattern: (a+)+$
  witness: aaaaaaaaaaaa!
  fix: Rewrite the group to be atomic/possessive in effect, or flatten nested quantifiers into a single bounded/linear pattern.
- HIGH RRP-003 <cli> [<cli>]: Unbounded quantified alternation has overlapping alternatives, enabling exponential backtracking.
  pattern: ^(a|aa)+$
  witness: aaaaaaaaaaaa!
  fix: Make alternatives mutually exclusive, factor common prefixes, or use a single character class.
- HIGH RRP-004 <cli> [<cli>]: Adjacent quantified token and following token overlap; backtracking engine may explore many partitions.
  pattern: (a+)+$
  witness: aaaaaaaaaaaa!
  fix: Tighten the quantifier/class boundary or make the separator explicit and non-overlapping.
- HIGH RRP-004 <cli> [<cli>]: Adjacent quantified token and following token overlap; backtracking engine may explore many partitions.
  pattern: ^(a|aa)+$
  witness: aaaaaaaaaaaa!
  fix: Tighten the quantifier/class boundary or make the separator explicit and non-overlapping.

Verdict: FAIL
```

```text
$ redosproof --version
redosproof 0.1.0 — Baysöz Labs <baysozlabs@proton.me>
```

## Input Formats

### JSON
```json
[
  {"name": "username", "pattern": "^[a-zA-Z0-9_]+$", "flags": ""},
  {"name": "bad", "pattern": "(a+)+$"}
]
```

### YAML
```yaml
patterns:
  - name: email_like
    pattern: '^([a-zA-Z0-9_\.])+@example\.com$'
  - name: safe_fixed
    pattern: '^[a-f0-9]{32}$'
```

### Text
```text
# one regex per line
^(a|aa)+$
^[a-z]+$
```

## Architecture

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

```text
pattern inputs -> loader normalization -> sre_parse static rule engine -> findings + witnesses -> text/json/SARIF
```

## Quality Gates

```bash
uv venv
uv pip install -e .
uv pip install pytest ruff semgrep
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
uv run semgrep --config p/default --error .
```

## Security

See [SECURITY.md](SECURITY.md). Report vulnerabilities privately to **Baysöz Labs** at `baysozlabs@proton.me`.

## License

MIT © 2026 Baysöz Labs <baysozlabs@proton.me>
