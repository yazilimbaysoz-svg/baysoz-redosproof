# Architecture

## Overview
`baysoz-redosproof` is a small offline Python 3.13+ CLI/library that statically analyzes regex structure and reports ReDoS-prone ambiguity patterns.

```text
Inputs (--pattern / files)
        |
        v
  loader.py  ----> normalized (pattern, context, flags, source)
        |
        v
 analyzer.py ----> sre_parse tree walk + rule checks + witnesses
        |
        v
  model.py   ----> Findings / AnalysisResult / Report
        |
        v
  report.py  ----> text | json | sarif
        |
        v
   cli.py    ----> exit code (0 clean, 1 findings by threshold, 2 errors)
```

## Modules

- `model.py`: dataclasses for locations, findings, results, and report summaries.
- `loader.py`: reads `.json`, `.yaml/.yml`, `.txt`/line lists; auto-detects format; normalizes records.
- `analyzer.py`: parses patterns with `sre_parse` and applies static rules.
- `rules.py`: rule metadata used by renderers/SARIF.
- `report.py`: deterministic text/JSON/SARIF 2.1.0 output.
- `cli.py`: argument parsing, orchestration, fail-on gating, file output.

## Rule Engine
The analyzer never executes candidate regexes against adversarial strings. It inspects parse nodes for:

- `RRP-001` Nested unbounded quantifiers.
- `RRP-002` Nullable expressions under unbounded quantifiers.
- `RRP-003` Overlapping alternation inside unbounded quantifiers.
- `RRP-004` Ambiguous adjacent quantifier/token overlap.
- `RRP-005` Equivalent alternation branches.
- `RRP-006` Greedy wildcard followed by required tail token.
- `RRP-007` Unanchored greedy wildcard validator smell.

Each finding includes a bounded witness string that demonstrates the ambiguous pump shape.

## Trust Boundaries
- Input files are untrusted data; loader handles parse errors explicitly.
- Regex parsing uses Python stdlib `sre_parse`/`re` with size limits and exception handling.
- No network, shell, or code execution.
- Output paths are explicit user-provided local paths.

## Determinism
- Findings are de-duplicated and sorted by rule/severity/pattern.
- SARIF rule ordering is stable by first appearance.
- JSON output uses fixed field names and stable summary counters.
