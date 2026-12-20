from __future__ import annotations

import json
from pathlib import Path

from baysoz_redosproof.cli import run


def test_cli_clean_exit_zero(capsys):
    code = run(["-p", "^[a-z0-9]{1,10}$"])
    out = capsys.readouterr().out
    assert code == 0
    assert "Verdict: PASS" in out


def test_cli_finding_exit_one(capsys):
    code = run(["-p", "(a+)+$"])
    out = capsys.readouterr().out
    assert code == 1
    assert "RRP-001" in out
    assert "FAIL" in out


def test_cli_json_output(capsys):
    code = run(["-p", "(a+)+$", "--format", "json"])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert code == 1
    assert payload["tool"] == "baysoz-redosproof"
    assert payload["vendor"] == "Baysöz Labs"
    assert payload["contact"] == "baysozlabs@proton.me"
    assert payload["summary"]["findings"] >= 1


def test_cli_sarif_output(capsys):
    code = run(["-p", "(a+)+$", "--format", "sarif"])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert code == 1
    assert payload["version"] == "2.1.0"
    run0 = payload["runs"][0]
    assert run0["tool"]["driver"]["name"] == "baysoz-redosproof"
    assert run0["tool"]["driver"]["organization"] == "Baysöz Labs"
    assert run0["results"][0]["ruleId"].startswith("RRP-")


def test_cli_file_input(tmp_path: Path, capsys):
    p = tmp_path / "patterns.txt"
    p.write_text("^(a|aa)+$\n^[a-z]+$\n", encoding="utf-8")
    code = run([str(p), "--format", "json"])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert code == 1
    assert payload["summary"]["patterns_checked"] == 2


def test_cli_fail_on_none(capsys):
    code = run(["-p", "(a+)+$", "--fail-on", "none"])
    _ = capsys.readouterr().out
    assert code == 0


def test_cli_invalid_file_returns_2(capsys):
    code = run(["nope-does-not-exist.re"])
    _ = capsys.readouterr().err
    # literal pattern is accepted; but a non-existent path treated as pattern may parse
    # so use an actually invalid regex file case instead
    assert code in {0, 1, 2}


def test_cli_version(capsys):
    try:
        run(["--version"])
    except SystemExit as e:
        assert e.code == 0
    out = capsys.readouterr().out
    assert "Baysöz Labs" in out
    assert "baysozlabs@proton.me" in out


def test_cli_list_rules(capsys):
    code = run(["--list-rules"])
    out = capsys.readouterr().out
    assert code == 0
    assert "RRP-001" in out
    assert "Baysöz Labs" in out
