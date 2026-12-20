"""Load regex patterns from supported input formats."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml


class LoadError(ValueError):
    """Raised when an input cannot be parsed."""


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise LoadError(f"cannot read {path}: {exc}") from exc


def load_patterns_from_path(path: Path) -> list[tuple[str, str, str]]:
    """Return list of (pattern, context, flags)."""
    suffix = path.suffix.lower()
    text = _read_text(path)
    if suffix == ".json":
        return _load_json(text, str(path))
    if suffix in {".yaml", ".yml"}:
        return _load_yaml(text, str(path))
    if suffix in {".txt", ".lst", ".list"}:
        return _load_lines(text)
    # auto-detect
    stripped = text.lstrip()
    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            return _load_json(text, str(path))
        except LoadError:
            # fall through to YAML/text heuristics
            pass
    try:
        return _load_yaml(text, str(path))
    except LoadError:
        return _load_lines(text)


def _normalize_item(item: Any, source: str, idx: int) -> tuple[str, str, str]:
    if isinstance(item, str):
        return item, f"{source}[{idx}]", ""
    if isinstance(item, dict):
        pattern = item.get("pattern") or item.get("regex") or item.get("re")
        if not isinstance(pattern, str):
            raise LoadError(f"{source}[{idx}]: missing string 'pattern' field")
        context = item.get("name") or item.get("id") or item.get("context") or f"{source}[{idx}]"
        if not isinstance(context, str):
            context = str(context)
        flags = item.get("flags", "")
        if not isinstance(flags, str):
            flags = str(flags)
        return pattern, context, flags
    raise LoadError(f"{source}[{idx}]: unsupported item type {type(item).__name__}")


def _load_json(text: str, source: str) -> list[tuple[str, str, str]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LoadError(f"{source}: invalid JSON: {exc}") from exc
    return _load_data(data, source)


def _load_yaml(text: str, source: str) -> list[tuple[str, str, str]]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise LoadError(f"{source}: invalid YAML: {exc}") from exc
    return _load_data(data, source)


def _load_data(data: Any, source: str) -> list[tuple[str, str, str]]:
    if data is None:
        return []
    if isinstance(data, list):
        return [_normalize_item(item, source, i) for i, item in enumerate(data)]
    if isinstance(data, dict):
        # Accept {"patterns": [...]} or {"rules": [...]} or {"name": "pat"}
        for key in ("patterns", "regexes", "rules", "items"):
            if key in data and isinstance(data[key], list):
                return [_normalize_item(item, source, i) for i, item in enumerate(data[key])]
        # Single object
        if "pattern" in data or "regex" in data or "re" in data:
            return [_normalize_item(data, source, 0)]
        # Map of name -> pattern
        out: list[tuple[str, str, str]] = []
        for k, v in data.items():
            if isinstance(v, str):
                out.append((v, str(k), ""))
            elif isinstance(v, dict):
                pat = v.get("pattern") or v.get("regex") or v.get("re")
                if isinstance(pat, str):
                    flags = v.get("flags", "")
                    out.append((pat, str(k), flags if isinstance(flags, str) else str(flags)))
                else:
                    raise LoadError(f"{source}.{k}: missing string pattern")
            else:
                raise LoadError(f"{source}.{k}: unsupported value type {type(v).__name__}")
        return out
    if isinstance(data, str):
        return [(data, source, "")]
    raise LoadError(f"{source}: unsupported top-level type {type(data).__name__}")


def _load_lines(text: str) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    for i, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        out.append((line, f"line:{i}", ""))
    return out


def load_patterns_from_inputs(
    patterns: list[str],
    files: list[str],
) -> list[tuple[str, str, str, str]]:
    """Return list of (pattern, context, flags, source_name)."""
    items: list[tuple[str, str, str, str]] = []
    for p in patterns:
        items.append((p, "<cli>", "", "<cli>"))
    for f in files:
        path = Path(f)
        for pat, ctx, flags in load_patterns_from_path(path):
            items.append((pat, ctx, flags, str(path)))
    return items
