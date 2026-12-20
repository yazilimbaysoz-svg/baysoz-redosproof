"""Static ReDoS ambiguity analyzer.

This module inspects Python regex parse trees (sre_parse) and flags constructs
known to create catastrophic backtracking under backtracking engines. It never
executes untrusted regular expressions against adversarial input.
"""

from __future__ import annotations

import re
import warnings
from dataclasses import dataclass

with warnings.catch_warnings():
    warnings.simplefilter("ignore", DeprecationWarning)
    import sre_constants  # type: ignore[import-not-found]
    import sre_parse  # type: ignore[import-not-found]
from typing import Iterable

from .model import AnalysisResult, Finding, Location


MAX_LITERAL_WITNESS = 32
PUMP_REPEAT = 12


@dataclass(frozen=True)
class NodeInfo:
    nullable: bool
    consumes: bool
    alphabet: frozenset[str]
    has_unbounded_quant: bool
    has_quant: bool
    sample: str
    min_width: int
    max_width: int | None  # None means unbounded


def _lit(ch: int) -> str:
    try:
        c = chr(ch)
    except ValueError:
        return "a"
    if c == "\n":
        return "n"
    if 31 < ord(c) < 127 and c not in "\\[](){}.^$*+?|":
        return c
    if c.isalpha() or c.isdigit() or c in " _-:/=@":
        return c
    return "a"


def _category_sample(cat: sre_constants._NamedIntConstant) -> str:
    mapping = {
        sre_constants.CATEGORY_DIGIT: "0",
        sre_constants.CATEGORY_NOT_DIGIT: "!",
        sre_constants.CATEGORY_SPACE: " ",
        sre_constants.CATEGORY_NOT_SPACE: "a",
        sre_constants.CATEGORY_WORD: "a",
        sre_constants.CATEGORY_NOT_WORD: "!",
    }
    return mapping.get(cat, "a")


def _charset_sample(items: Iterable[tuple[object, object]]) -> tuple[str, frozenset[str], bool]:
    # returns (sample, alphabet_hint, negated)
    chars: list[str] = []
    negated = False
    broad = False
    for op, val in items:
        if op is sre_constants.NEGATE:
            negated = True
        elif op is sre_constants.LITERAL:
            chars.append(_lit(int(val)))
        elif op is sre_constants.RANGE:
            lo, hi = val
            chars.append(_lit(int(lo)))
        elif op is sre_constants.CATEGORY:
            chars.append(_category_sample(val))  # type: ignore[arg-type]
            broad = True
    if not chars:
        chars.append("a")
    alpha = frozenset(chars)
    sample = chars[0]
    if negated:
        # pick a safe char unlikely to be in set
        for cand in ("a", "0", "!", "x", "Z"):
            if cand not in alpha:
                sample = cand
                break
        alpha = frozenset({"*"})
        broad = True
    return sample, alpha, broad


def _analyze_subpattern(sub: sre_parse.SubPattern) -> NodeInfo:
    nullable = True
    consumes = False
    has_unbounded = False
    has_quant = False
    alphabet: set[str] = set()
    samples: list[str] = []
    min_w = 0
    max_w: int | None = 0

    for op, av in sub.data:
        ni = _analyze_node(op, av)
        consumes = consumes or ni.consumes
        has_unbounded = has_unbounded or ni.has_unbounded_quant
        has_quant = has_quant or ni.has_quant
        alphabet |= set(ni.alphabet)
        samples.append(ni.sample)
        if not ni.nullable:
            nullable = False
        min_w += ni.min_width
        if max_w is None or ni.max_width is None:
            max_w = None
        else:
            max_w += ni.max_width
    sample = "".join(samples)[:MAX_LITERAL_WITNESS] or ""
    if max_w is not None and max_w > MAX_LITERAL_WITNESS:
        # keep bounded but mark width; sample is clipped
        pass
    return NodeInfo(
        nullable=nullable,
        consumes=consumes,
        alphabet=frozenset(alphabet),
        has_unbounded_quant=has_unbounded,
        has_quant=has_quant,
        sample=sample,
        min_width=min_w,
        max_width=max_w,
    )


def _max_add(a: int | None, b: int | None) -> int | None:
    if a is None or b is None:
        return None
    return a + b


def _max_mul(a: int | None, n: int) -> int | None:
    if a is None:
        return None
    return a * n


def _analyze_node(op: object, av: object) -> NodeInfo:
    if op is sre_constants.LITERAL:
        ch = _lit(int(av))
        return NodeInfo(False, True, frozenset({ch}), False, False, ch, 1, 1)
    if op is sre_constants.NOT_LITERAL:
        return NodeInfo(False, True, frozenset({"!"}), False, False, "!", 1, 1)
    if op in (sre_constants.ANY,):
        return NodeInfo(False, True, frozenset({"a"}), False, False, "a", 1, 1)
    if op is sre_constants.RANGE:
        lo, _hi = av  # type: ignore[misc]
        ch = _lit(int(lo))
        return NodeInfo(False, True, frozenset({ch}), False, False, ch, 1, 1)
    if op is sre_constants.CATEGORY:
        ch = _category_sample(av)  # type: ignore[arg-type]
        return NodeInfo(False, True, frozenset({ch}), False, False, ch, 1, 1)
    if op is sre_constants.IN:
        sample, alpha, _broad = _charset_sample(av)  # type: ignore[arg-type]
        return NodeInfo(False, True, alpha, False, False, sample, 1, 1)
    if op is sre_constants.BRANCH:
        _none, branches = av  # type: ignore[misc]
        infos = [_analyze_subpattern(b) for b in branches]
        nullable = any(i.nullable for i in infos)
        consumes = any(i.consumes for i in infos)
        has_unbounded = any(i.has_unbounded_quant for i in infos)
        has_quant = any(i.has_quant for i in infos)
        alphabet: set[str] = set()
        min_w = min((i.min_width for i in infos), default=0)
        max_vals = [i.max_width for i in infos]
        max_w = None if any(v is None for v in max_vals) else max(max_vals) if max_vals else 0
        sample = infos[0].sample if infos else ""
        for i in infos:
            alphabet |= set(i.alphabet)
        return NodeInfo(nullable, consumes, frozenset(alphabet), has_unbounded, has_quant, sample, min_w, max_w)
    if op in (sre_constants.SUBPATTERN,):
        # (group, add_flags, del_flags, p)
        if len(av) == 4:  # type: ignore[arg-type]
            _group, _add, _del, p = av  # type: ignore[misc]
        else:
            _group, _add, _del, p = av[0], av[1], av[2], av[-1]  # type: ignore[index]
        return _analyze_subpattern(p)
    if op is sre_constants.MAX_REPEAT or op is sre_constants.MIN_REPEAT:
        lo, hi, p = av  # type: ignore[misc]
        inner = _analyze_subpattern(p)
        unbounded = hi is sre_constants.MAXREPEAT
        nullable = lo == 0 or inner.nullable
        min_w = inner.min_width * lo
        max_w = None if unbounded else _max_mul(inner.max_width, hi)
        # sample: repeat inner sample a small amount representative
        rep = 1 if lo <= 1 else min(lo, 2)
        sample = (inner.sample * rep)[:MAX_LITERAL_WITNESS]
        return NodeInfo(
            nullable,
            inner.consumes and hi != 0,
            inner.alphabet,
            unbounded or inner.has_unbounded_quant,
            True,
            sample,
            min_w,
            max_w,
        )
    if op is sre_constants.AT:
        return NodeInfo(True, False, frozenset(), False, False, "", 0, 0)
    if op is sre_constants.GROUPREF:
        # backreference: unknown content, conservatively consuming/non-nullable-ish
        return NodeInfo(False, True, frozenset({"a"}), False, False, "a", 1, None)
    if op is sre_constants.GROUPREF_EXISTS:
        # (group, yes, no)
        _group, yes, no = av  # type: ignore[misc]
        yi = _analyze_subpattern(yes)
        ni = _analyze_subpattern(no) if no is not None else NodeInfo(True, False, frozenset(), False, False, "", 0, 0)
        nullable = yi.nullable or ni.nullable
        max_w = None if yi.max_width is None or ni.max_width is None else max(yi.max_width, ni.max_width)
        return NodeInfo(nullable, yi.consumes or ni.consumes, yi.alphabet | ni.alphabet,
                        yi.has_unbounded_quant or ni.has_unbounded_quant, yi.has_quant or ni.has_quant,
                        yi.sample or ni.sample, min(yi.min_width, ni.min_width), max_w)
    if op is sre_constants.ASSERT or op is sre_constants.ASSERT_NOT:
        _dir, p = av  # type: ignore[misc]
        inner = _analyze_subpattern(p)
        return NodeInfo(True, False, inner.alphabet, inner.has_unbounded_quant, inner.has_quant, "", 0, 0)
    # fallback: be conservative
    return NodeInfo(True, False, frozenset(), False, False, "", 0, None)


def _alphabets_overlap(a: frozenset[str], b: frozenset[str]) -> bool:
    if not a or not b:
        return False
    if a == frozenset({"*"}) or b == frozenset({"*"}):
        return True
    return bool(set(a) & set(b))


def _iter_nodes_with_quant(sub: sre_parse.SubPattern) -> Iterable[tuple[object, object]]:
    for op, av in sub.data:
        yield op, av
        if op in (sre_constants.SUBPATTERN,):
            if len(av) == 4:
                _g, _a, _d, p = av  # type: ignore[misc]
            else:
                p = av[-1]  # type: ignore[index]
            yield from _iter_nodes_with_quant(p)
        elif op in (sre_constants.MAX_REPEAT, sre_constants.MIN_REPEAT):
            _lo, _hi, p = av  # type: ignore[misc]
            yield from _iter_nodes_with_quant(p)
        elif op is sre_constants.BRANCH:
            _none, branches = av  # type: ignore[misc]
            for b in branches:
                yield from _iter_nodes_with_quant(b)
        elif op in (sre_constants.ASSERT, sre_constants.ASSERT_NOT):
            _d, p = av  # type: ignore[misc]
            yield from _iter_nodes_with_quant(p)


def _has_nested_unbounded(sub: sre_parse.SubPattern) -> bool:
    """Return True if this subpattern contains an unbounded quantifier at any depth."""
    for op, av in _iter_nodes_with_quant(sub):
        if op in (sre_constants.MAX_REPEAT, sre_constants.MIN_REPEAT):
            lo, hi, _p = av  # type: ignore[misc]
            if hi is sre_constants.MAXREPEAT:
                return True
    return False


def _has_inner_quant(sub: sre_parse.SubPattern) -> bool:
    for op, av in sub.data:
        if op in (sre_constants.MAX_REPEAT, sre_constants.MIN_REPEAT):
            return True
        if op is sre_constants.SUBPATTERN:
            p = av[-1]  # type: ignore[index]
            if _has_inner_quant(p):
                return True
        if op is sre_constants.BRANCH:
            _none, branches = av  # type: ignore[misc]
            for b in branches:
                if _has_inner_quant(b):
                    return True
    return False


def _collect_alternatives(sub: sre_parse.SubPattern) -> list[NodeInfo]:
    # flatten top-level branch alternatives if present
    if len(sub.data) == 1 and sub.data[0][0] is sre_constants.BRANCH:
        _none, branches = sub.data[0][1]  # type: ignore[misc]
        return [_analyze_subpattern(b) for b in branches]
    # handle common "prefix + BRANCH + suffix" form: (a|aa) parses as LITERAL a, BRANCH [[], [LITERAL a]]
    for i, (op, av) in enumerate(sub.data):
        if op is sre_constants.BRANCH:
            _none, branches = av  # type: ignore[misc]
            prefix = sub.data[:i]
            suffix = sub.data[i + 1 :]
            alts: list[NodeInfo] = []
            for b in branches:
                combined = sre_parse.SubPattern(sre_parse.parse(''))
                combined.data = list(prefix) + list(b.data) + list(suffix)
                alts.append(_analyze_subpattern(combined))
            return alts
    return []


def _make_witness(prefix: str, pump: str, suffix: str = "!") -> str:
    # keep witness readable and bounded in size
    pfx = prefix[:MAX_LITERAL_WITNESS]
    body = (pump[:MAX_LITERAL_WITNESS] or "a") * PUMP_REPEAT
    return f"{pfx}{body}{suffix}"


def _finding(
    rule_id: str,
    severity: str,
    message: str,
    loc: Location,
    witness: str,
    remediation: str,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        message=message,
        location=loc,
        witness=witness,
        remediation=remediation,
    )


def _scan_subpattern(
    sub: sre_parse.SubPattern,
    source: str,
    pattern: str,
    context: str,
    findings: list[Finding],
    ancestors_unbounded: int = 0,
) -> None:
    # Check each node
    nodes = list(sub.data)
    for idx, (op, av) in enumerate(nodes):
        if op in (sre_constants.MAX_REPEAT, sre_constants.MIN_REPEAT):
            lo, hi, p = av  # type: ignore[misc]
            inner = _analyze_subpattern(p)
            loc = Location(source=source, pattern=pattern, line=1, col=1, context=context)
            unbounded = hi is sre_constants.MAXREPEAT

            # RRP-001: nested quantifiers where inner can consume and outer is unbounded
            if unbounded and _has_inner_quant(p):
                pump = inner.sample or "a"
                findings.append(_finding(
                    "RRP-001",
                    "high",
                    "Nested unbounded quantifier can cause catastrophic backtracking.",
                    loc,
                    _make_witness("", pump),
                    "Flatten nested quantifiers or make the inner group deterministic.",
                ))
                # nested unbounded quantifiers also create ambiguous partitioning
                findings.append(_finding(
                    "RRP-004",
                    "high",
                    "Nested unbounded quantifiers create ambiguous adjacent repetitions.",
                    loc,
                    _make_witness("", pump, "!"),
                    "Flatten nested quantifiers or add an explicit delimiter.",
                ))

            # RRP-002: quantified group that can match empty (nullable) -> infinite/ambiguous empty matches
            if inner.nullable and inner.consumes is False and hi != 0:
                findings.append(_finding(
                    "RRP-002",
                    "medium",
                    "Quantified expression can match the empty string, creating ambiguous zero-width repetitions.",
                    loc,
                    _make_witness("", inner.sample or "a"),
                    "Ensure the repeated unit consumes at least one character.",
                ))
            elif inner.nullable and inner.consumes and unbounded:
                findings.append(_finding(
                    "RRP-002",
                    "medium",
                    "Nullable subpattern under unbounded quantifier can yield ambiguous empty-match paths.",
                    loc,
                    _make_witness("", inner.sample or "a", "b"),
                    "Refactor so the repeated group cannot match empty, or bound the repetition.",
                ))

            # RRP-003: overlapping alternatives inside an unbounded quantifier
            if unbounded:
                alt_sets: list[list[NodeInfo]] = []
                alts = _collect_alternatives(p)
                if len(alts) >= 2:
                    alt_sets.append(alts)
                # also detect branches nested inside the repeated group (e.g. (a|aa)+ parsed as seq+branch)
                for op2, av2 in p.data:
                    if op2 is sre_constants.BRANCH:
                        _none2, branches2 = av2  # type: ignore[misc]
                        infos2 = [_analyze_subpattern(b) for b in branches2]
                        if len(infos2) >= 2:
                            alt_sets.append(infos2)
                    elif op2 is sre_constants.SUBPATTERN:
                        sp = av2[-1]  # type: ignore[index]
                        nested = _collect_alternatives(sp)
                        if len(nested) >= 2:
                            alt_sets.append(nested)
                        for op3, av3 in sp.data:
                            if op3 is sre_constants.BRANCH:
                                _none3, branches3 = av3  # type: ignore[misc]
                                infos3 = [_analyze_subpattern(b) for b in branches3]
                                if len(infos3) >= 2:
                                    alt_sets.append(infos3)
                for infos in alt_sets:
                    emitted = False
                    for i in range(len(infos)):
                        for j in range(i + 1, len(infos)):
                            a, b = infos[i], infos[j]
                            # also flag when one alternative is prefix of another / shares alphabet
                            prefix_overlap = bool(
                                a.sample
                                and b.sample
                                and (
                                    a.sample.startswith(b.sample)
                                    or b.sample.startswith(a.sample)
                                )
                            )
                            if _alphabets_overlap(a.alphabet, b.alphabet) or prefix_overlap:
                                pump = a.sample or b.sample or "a"
                                findings.append(_finding(
                                    "RRP-003",
                                    "high",
                                    "Overlapping alternatives in unbounded quantifier enable ReDoS.",
                                    loc,
                                    _make_witness("", pump),
                                    "Make alternatives mutually exclusive or factor common prefixes.",
                                ))
                                emitted = True
                                break
                        if emitted:
                            break
                    if emitted:
                        break

                    # RRP-004: ambiguous adjacent quantified tokens (overlap with next consuming node)
            if unbounded and idx + 1 < len(nodes):
                next_info = _analyze_node(nodes[idx + 1][0], nodes[idx + 1][1])
                if next_info.consumes and _alphabets_overlap(inner.alphabet, next_info.alphabet):
                    pump = inner.sample or next_info.sample or "a"
                    findings.append(_finding(
                        "RRP-004",
                        "high",
                        "Adjacent quantified token and following token overlap; may backtrack heavily.",
                        loc,
                        _make_witness("", pump, next_info.sample[:1] or "!"),
                        "Tighten the quantifier/class boundary or make the separator non-overlapping.",
                    ))

            # Recurse into repeated subpattern with increased ancestor count
            _scan_subpattern(p, source, pattern, context, findings, ancestors_unbounded + (1 if unbounded else 0))

        elif op is sre_constants.SUBPATTERN:
            p = av[-1]  # type: ignore[index]
            _scan_subpattern(p, source, pattern, context, findings, ancestors_unbounded)
        elif op is sre_constants.BRANCH:
            _none, branches = av  # type: ignore[misc]
            # RRP-005: overlapping alternatives at top/branch level followed by a consuming suffix in sequence
            # handled via RRP-003 inside quantifiers; also flag ambiguous branch directly adjacent to quant context
            infos = [_analyze_subpattern(b) for b in branches]
            for i in range(len(infos)):
                for j in range(i + 1, len(infos)):
                    a, b = infos[i], infos[j]
                    if a.sample and b.sample and a.sample == b.sample and (a.consumes or b.consumes):
                        loc = Location(source=source, pattern=pattern, line=1, col=1, context=context)
                        findings.append(_finding(
                            "RRP-005",
                            "medium",
                            "Alternation contains equivalent alternatives, creating avoidable backtracking ambiguity.",
                            loc,
                            _make_witness("", a.sample or "a"),
                            "Deduplicate or constrain equivalent alternatives.",
                        ))
                        break
                else:
                    continue
                break
            for b in branches:
                _scan_subpattern(b, source, pattern, context, findings, ancestors_unbounded)
        elif op in (sre_constants.ASSERT, sre_constants.ASSERT_NOT):
            _d, p = av  # type: ignore[misc]
            _scan_subpattern(p, source, pattern, context, findings, ancestors_unbounded)

    # RRP-006: dot-star/greedy wildcard before a literal tail under no anchors (common catastrophic case)
    _detect_greedy_then_tail(sub, source, pattern, context, findings)


def _detect_greedy_then_tail(
    sub: sre_parse.SubPattern,
    source: str,
    pattern: str,
    context: str,
    findings: list[Finding],
) -> None:
    nodes = list(sub.data)
    for idx, (op, av) in enumerate(nodes):
        if op in (sre_constants.MAX_REPEAT, sre_constants.MIN_REPEAT):
            lo, hi, p = av  # type: ignore[misc]
            if hi is not sre_constants.MAXREPEAT:
                continue
            inner = _analyze_subpattern(p)
            # broad wildcard-ish: ANY or negated/large class
            is_broad = any(nop is sre_constants.ANY for nop, _nav in p.data)
            if not is_broad:
                # also treat very broad charclass
                is_broad = len(inner.alphabet) == 0 and inner.consumes
            if not is_broad:
                continue
            # see if there is a required literal/token after it that can also be consumed by wildcard
            tail = nodes[idx + 1:]
            if not tail:
                continue
            tail_info = _analyze_subpattern(sre_parse.SubPattern(sre_parse.parse(""), tail))
            if tail_info.min_width > 0 and tail_info.consumes:
                loc = Location(source=source, pattern=pattern, line=1, col=1, context=context)
                pump = inner.sample or "a"
                suffix = tail_info.sample[:1] or "!"
                # avoid duplicate if RRP-004 already captured the same spot
                already = any(
                    f.rule_id == "RRP-004" and f.location.pattern == pattern for f in findings
                )
                if not already:
                    findings.append(_finding(
                        "RRP-006",
                        "medium",
                        "Greedy wildcard before required tail can backtrack on mismatch.",
                        loc,
                        _make_witness("", pump, suffix if suffix != pump else "!"),
                        "Use a specific class/delimiter instead of greedy wildcard plus tail.",
                    ))


FLAG_MAP = {
    "i": re.IGNORECASE,
    "m": re.MULTILINE,
    "s": re.DOTALL,
    "x": re.VERBOSE,
    "a": re.ASCII,
}


def parse_flags(flag_str: str) -> int:
    flags = 0
    for ch in flag_str.lower():
        if ch in FLAG_MAP:
            flags |= FLAG_MAP[ch]
    return flags


def analyze_pattern(
    pattern: str, source: str = "<pattern>", context: str = "", flags: int = 0
) -> AnalysisResult:
    result = AnalysisResult(source=source)
    result.patterns_checked = 1
    loc = Location(source=source, pattern=pattern, line=1, col=1, context=context)
    # basic sanity limits
    if not pattern:
        result.findings.append(_finding(
            "RRP-000",
            "low",
            "Empty regex pattern is usually unintended and matches everywhere.",
            loc,
            "",
            "Specify an explicit pattern.",
        ))
        return result
    if len(pattern) > 4096:
        result.errors.append(f"{source}: pattern too large (>4096 chars), skipped")
        result.patterns_checked = 0
        return result
    try:
        parsed = sre_parse.parse(pattern, flags)
    except re.error as exc:
        result.errors.append(f"{source}: invalid regex: {exc}")
        result.patterns_checked = 0
        return result
    except OverflowError as exc:
        result.errors.append(f"{source}: regex parse overflow: {exc}")
        result.patterns_checked = 0
        return result

    # Walk parse tree
    pre: list[Finding] = []
    _scan_subpattern(parsed, source, pattern, context, pre, 0)

    # de-duplicate by (rule, pattern, message)
    seen: set[tuple[str, str, str]] = set()
    for f in pre:
        key = (f.rule_id, f.location.pattern, f.message)
        if key in seen:
            continue
        seen.add(key)
        result.findings.append(f)

    # RRP-007: overly broad unbounded repetition of dot-class with no anchors at all
    _detect_unanchored_broad(pattern, parsed, source, context, result)

    # sort findings for determinism
    result.findings.sort(key=lambda x: (x.rule_id, x.severity, x.message))
    return result


def _detect_unanchored_broad(
    pattern: str,
    parsed: sre_parse.SubPattern,
    source: str,
    context: str,
    result: AnalysisResult,
) -> None:
    # Flag patterns that are just .* or .+ (or equivalent) with no anchors - not ReDoS per se
    # but a risky red-team smell when used as validators; keep as info/low.
    if len(parsed.data) != 1:
        return
    op, av = parsed.data[0]
    if op not in (sre_constants.MAX_REPEAT, sre_constants.MIN_REPEAT):
        return
    lo, hi, p = av  # type: ignore[misc]
    if hi is not sre_constants.MAXREPEAT:
        return
    is_any = len(p.data) == 1 and p.data[0][0] is sre_constants.ANY
    if not is_any:
        return
    loc = Location(source=source, pattern=pattern, line=1, col=1, context=context)
    result.findings.append(_finding(
        "RRP-007",
        "low",
        "Unanchored greedy wildcard over-matches and is risky in validators.",
        loc,
        "xxxxMATCHxxxx",
        "Anchor the pattern or replace wildcard with an explicit allowlist.",
    ))


def analyze_patterns(
    patterns: list[tuple[str, str, str]], source: str = "<input>"
) -> AnalysisResult:
    """Analyze multiple (pattern, context, flags_str) tuples into one result."""
    agg = AnalysisResult(source=source)
    for pat, ctx, flag_str in patterns:
        r = analyze_pattern(pat, source=source, context=ctx, flags=parse_flags(flag_str))
        agg.patterns_checked += r.patterns_checked
        agg.findings.extend(r.findings)
        agg.errors.extend(r.errors)
    # deterministic
    seen: set[tuple[str, str, str, str]] = set()
    uniq: list[Finding] = []
    for f in agg.findings:
        k = (f.rule_id, f.location.pattern, f.location.context, f.message)
        if k in seen:
            continue
        seen.add(k)
        uniq.append(f)
    agg.findings = sorted(uniq, key=lambda x: (x.rule_id, x.severity, x.location.pattern))
    return agg
