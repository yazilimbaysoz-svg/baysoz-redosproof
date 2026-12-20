from __future__ import annotations

from pathlib import Path

from baysoz_redosproof.loader import load_patterns_from_path


def test_load_json_list(tmp_path: Path):
    p = tmp_path / "p.json"
    p.write_text('[{"name":"n","pattern":"^[a-z]+$","flags":"i"}]', encoding="utf-8")
    items = load_patterns_from_path(p)
    assert items == [("^[a-z]+$", "n", "i")]


def test_load_yaml_map(tmp_path: Path):
    p = tmp_path / "p.yaml"
    p.write_text("user: '^[a-z]+$'\n", encoding="utf-8")
    items = load_patterns_from_path(p)
    assert items == [("^[a-z]+$", "user", "")]


def test_load_yaml_patterns_key(tmp_path: Path):
    p = tmp_path / "p.yml"
    p.write_text("patterns:\n  - pattern: '(a+)+'\n    name: bad\n", encoding="utf-8")
    items = load_patterns_from_path(p)
    assert items[0][0] == "(a+)+"
    assert items[0][1] == "bad"


def test_load_text_lines(tmp_path: Path):
    p = tmp_path / "p.txt"
    p.write_text("# comment\n\n^(a|aa)+$\n^[a-z]+$\n", encoding="utf-8")
    items = load_patterns_from_path(p)
    assert len(items) == 2
    assert items[0][0] == "^(a|aa)+$"
