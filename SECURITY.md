# Security Policy

## Project

`baysoz-redosproof` is an offline static-analysis CLI/library maintained by **Baysöz Labs** (`baysozlabs@proton.me`).

## Supported Versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Reporting a Vulnerability

Report security issues privately to **Baysöz Labs** at `baysozlabs@proton.me`.

Please include:
- affected version (`redosproof --version`)
- reproduction input (pattern or file)
- expected vs actual behavior
- impact assessment

Do not open public issues for unpatched vulnerabilities.

## Security Model

- The tool performs static parse-tree analysis only; it never executes untrusted regexes against attacker-controlled input strings.
- Inputs are parsed as data (JSON/YAML/text). No shell evaluation is performed.
- File reads are local and explicit; no network access is required.
- SARIF/JSON/text outputs are deterministic for the same input.

## Hardening Notes

- Pattern size is capped to limit parser abuse.
- Invalid inputs produce explicit errors and non-zero exit codes.
- CI enforces `pytest`, `ruff` (including Bandit rules), and `semgrep --config p/default --error`.
