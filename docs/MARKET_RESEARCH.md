# Market Research

## Problem
Regular expression denial-of-service (ReDoS) remains a practical application-security and platform-reliability risk. Real incidents continue to come from "looks safe" validation patterns: nested quantifiers, ambiguous alternations, greedy wildcards before required tails, and unanchored catch-all validators. AppSec and red teams need a fast way to audit regexes in code/config/policy manifests before they ship or before they are used in WAFs, gateways, filters, and validators.

## Existing Landscape (2026 scan)
Live GitHub scans on 2026-12-20 show demand but weak coverage for offline, CI-native red-team regex auditing:

- `s0md3v/Corsy` (~1547 stars) and related CORS scanners show strong demand for narrow web-misconfiguration scanners, but they are runtime/network oriented and do not address regex risk.
- `kursattuncel/threat-model-stride-cli` (0 stars) and `perimprobe/perimprobe` (1 star) indicate early-stage CLI appetite in adjacent appsec niches, but no mature "regex bomb" CI gate.
- `GenoJ83/regex-lexicon-cli` (1 star) includes catastrophic-backtracking detection concepts but is positioned as a general regex encyclopedia/benchmark tool, not a deterministic AppSec SARIF gate.
- `tylerscomic-lab/regex-safety-audit-mcp` (0 stars) signals interest in ReDoS checks, but targets MCP runtime integration rather than offline CI/red-team evidence pipelines.
- Direct GitHub searches for `redos scanner python cli sarif`, `redos static analyzer cli`, and `redos sarif cli` returned no strong established CLI matching this exact workflow.

## Ecosystem Pain Points
- **False confidence:** teams lint syntax but not ambiguity/backtracking structure.
- **Runtime-only testing:** fuzzing engines with payloads is slow, unsafe for untrusted patterns, and hard to gate deterministically in CI.
- **Missing CI evidence:** many detectors do not emit SARIF 2.1.0 for code-scanning pipelines.
- **Poor red-team explainability:** findings often lack a concrete witness/pump shape that explains why the pattern is risky.
- **Policy/config blind spots:** risky regexes live in JSON/YAML allowlists, routing rules, WAF configs, and validators, not only source code.

## Product Decision
Build `baysoz-redosproof`: an offline, deterministic regex ambiguity oracle for appsec-red-team workflows.

### Why this fits Baysöz Labs
It extends the existing Baysöz Labs offline conformance/oracle pattern (deterministic rules, adversarial witnesses, SARIF CI gates) into a high-impact AppSec gap not already covered by existing repos in `/home/runner/work/_temp/existing-repos.json`.

### Differentiators
- Offline static parse-tree analysis (no execution of untrusted regex against adversarial input).
- Deterministic rule IDs and witness generation for red-team reports.
- CI-native outputs: text, JSON, SARIF 2.1.0.
- Accepts real-world pattern inventories: inline patterns, JSON/YAML manifests, line lists.
- Zero heavy services and no local LLM dependency.

## Target Users
- AppSec engineers reviewing input validators and WAF/routing regexes.
- Red teams proving exploitability risk with deterministic witnesses.
- Platform/security CI owners enforcing safe-regex gates.
- OSS maintainers auditing contributed regexes before merge.
