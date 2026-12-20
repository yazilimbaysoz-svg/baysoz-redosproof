from __future__ import annotations

from baysoz_redosproof.analyzer import analyze_pattern


def rule_ids(pattern: str) -> set[str]:
    r = analyze_pattern(pattern, source="t")
    return {f.rule_id for f in r.findings}


def test_nested_quantifier_detected():
    ids = rule_ids(r"(a+)+$")
    assert "RRP-001" in ids


def test_overlapping_alternation_detected():
    ids = rule_ids(r"^(a|aa)+$")
    assert "RRP-003" in ids


def test_ambiguous_adjacent_quantifier_detected():
    ids = rule_ids(r"(a+)+$")
    assert "RRP-004" in ids


def test_greedy_wildcard_before_tail_detected():
    ids = rule_ids(r".*foo")
    assert "RRP-006" in ids


def test_unanchored_wildcard_detected():
    ids = rule_ids(r".*")
    assert "RRP-007" in ids


def test_safe_patterns_clean():
    safe = [
        r"^[a-zA-Z0-9_]{1,32}$",
        r"^[a-f0-9]{32}$",
        r"^https://example\.com/[a-z0-9\-]+$",
    ]
    for p in safe:
        r = analyze_pattern(p, source="safe")
        assert not any(f.severity in {"high", "critical"} for f in r.findings), p


def test_invalid_regex_reports_error():
    r = analyze_pattern(r"(unclosed", source="bad")
    assert r.patterns_checked == 0
    assert r.errors
    assert "invalid regex" in r.errors[0]


def test_witness_present_for_nested_quantifier():
    r = analyze_pattern(r"(a+)+$", source="t")
    f = [x for x in r.findings if x.rule_id == "RRP-001"][0]
    assert f.witness
    assert len(f.witness) >= 5


def test_nullable_quantified_group_detected():
    # (a?)* can match empty repeatedly
    ids = rule_ids(r"(a?)*$")
    assert "RRP-002" in ids
