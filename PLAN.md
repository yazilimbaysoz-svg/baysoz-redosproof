# Plan

## Goal
Deliver `baysoz-redosproof`, an offline regex ReDoS ambiguity oracle for appsec/red-team workflows, with deterministic CLI output, SARIF 2.1.0 CI gates, and zero-defect quality checks.

## Scope
- Parse regex patterns from inline args, JSON/YAML manifests, or line lists.
- Analyze Python `sre_parse` structure for ambiguity patterns that commonly cause catastrophic backtracking.
- Emit deterministic text/JSON/SARIF reports with rule IDs, witnesses, and remediation.
- Provide CI workflow, tests, and enterprise docs.

## Non-Goals
- No remote scanning or network crawling.
- No LLMs.
- No execution of untrusted regex against adversarial payloads.
- No full formal ReDoS proof for every engine; this is a conservative static oracle for common high-risk ambiguity classes.

## Milestones
1. Scaffold package, CLI, and models.
2. Implement parser/loader and rule engine.
3. Implement text/JSON/SARIF renderers and exit-code gating.
4. Add tests for rules, loaders, CLI, and SARIF shape.
5. Run quality gates and iterate to zero findings.
6. Live adversarial CLI verification (Grand Jury).
7. Publish to GitHub and emit factory result JSON.
