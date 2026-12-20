"""Rule metadata for baysoz-redosproof."""

from __future__ import annotations

RULES: dict[str, dict[str, str]] = {
    "RRP-000": {
        "name": "EmptyPattern",
        "severity": "low",
        "description": "Pattern is empty and matches unexpectedly.",
        "help": "Provide an explicit, anchored pattern.",
    },
    "RRP-001": {
        "name": "NestedUnboundedQuantifier",
        "severity": "high",
        "description": "Nested unbounded quantifiers can cause catastrophic backtracking (ReDoS).",
        "help": "Flatten nested quantifiers or refactor the inner group into a deterministic form.",
    },
    "RRP-002": {
        "name": "NullableQuantifiedGroup",
        "severity": "medium",
        "description": (
            "A nullable token is repeated with an unbounded quantifier, creating ambiguity."
        ),
        "help": "Ensure the repeated unit consumes at least one character or bound the repetition.",
    },
    "RRP-003": {
        "name": "OverlappingAlternationInQuantifier",
        "severity": "high",
        "description": (
            "Alternatives inside an unbounded quantifier overlap and can backtrack badly."
        ),
        "help": "Make alternatives mutually exclusive or factor a common prefix.",
    },
    "RRP-004": {
        "name": "AmbiguousAdjacentQuantifier",
        "severity": "high",
        "description": "An unbounded quantifier is followed by a token it can also consume.",
        "help": "Use a non-overlapping delimiter/class boundary or anchor the tail token.",
    },
    "RRP-005": {
        "name": "EquivalentAlternatives",
        "severity": "medium",
        "description": "An alternation contains equivalent branches, adding avoidable ambiguity.",
        "help": "Deduplicate or constrain equivalent alternatives.",
    },
    "RRP-006": {
        "name": "GreedyWildcardBeforeTail",
        "severity": "medium",
        "description": "Greedy wildcard before a required tail can backtrack heavily on mismatch.",
        "help": "Avoid greedy .* before required tokens; use a specific non-overlapping class.",
    },
    "RRP-007": {
        "name": "UnanchoredGreedyWildcard",
        "severity": "low",
        "description": "Unanchored greedy wildcards over-match and are risky in validators.",
        "help": "Anchor the pattern or replace wildcard with an explicit allowlist.",
    },
}


def rule_meta(rule_id: str) -> dict[str, str]:
    return RULES.get(
        rule_id,
        {
            "name": rule_id,
            "severity": "medium",
            "description": "Regex risk pattern detected.",
            "help": "Review the pattern.",
        },
    )
