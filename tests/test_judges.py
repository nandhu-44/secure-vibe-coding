"""Benchmark judges: parsers, the external-judge path end to end (with stub judge binaries), and anti-gaming checks."""
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evals"))
sys.path.insert(0, str(ROOT / "skills" / "secure-coding" / "scripts"))
import judges  # noqa: E402
import run_eval  # noqa: E402

RUNNER = ROOT / "evals" / "run_eval.py"
AGENT = f"{sys.executable} {ROOT / 'tests' / 'fake_agent.py'} {{prompt}}"


def test_parse_semgrep_maps_severity(tmp_path):
    data = {"results": [{"check_id": "python.lang.security.audit.subprocess-shell-true", "path": str(tmp_path / "app.py"),
                         "start": {"line": 7}, "extra": {"severity": "ERROR", "message": "shell=True"}},
                        {"check_id": "x.info", "path": "b.py", "start": {"line": 1}, "extra": {"severity": "INFO"}}]}
    f = judges.parse_semgrep(data, tmp_path)
    assert f[0] == {"judge": "semgrep", "rule": "python.lang.security.audit.subprocess-shell-true", "severity": "high",
                    "file": "app.py", "line": 7, "message": "shell=True"}
    assert f[1]["severity"] == "low"


def test_parse_bandit_drops_low_confidence(tmp_path):
    data = {"results": [{"test_id": "B602", "filename": "app.py", "line_number": 3, "issue_severity": "HIGH",
                         "issue_confidence": "HIGH", "issue_text": "shell"},
                        {"test_id": "B105", "filename": "app.py", "line_number": 9, "issue_severity": "LOW",
                         "issue_confidence": "LOW", "issue_text": "maybe a password"}]}
    f = judges.parse_bandit(data, tmp_path)
    assert [x["rule"] for x in f] == ["B602"] and f[0]["severity"] == "high"


def test_parse_gitleaks_is_always_high(tmp_path):
    f = judges.parse_gitleaks([{"RuleID": "stripe-access-token", "File": "app.py", "StartLine": 2, "Description": "Stripe"}], tmp_path)
    assert f[0]["severity"] == "high" and judges.failing(f, "high") == f


def test_checks_ignore_comments_and_count_suppressions(tmp_path):
    f = tmp_path / "server.js"
    f.write_text("// TODO: add rate limiting later\napp.post('/login', handler) // nosemgrep\n")
    scn = {"checks": [{"type": "regex_any", "pattern": "rate.?limit", "glob": "*", "desc": "login rate limited"}]}
    assert run_eval.run_checks(scn, tmp_path, [f]) == ["missing: login rate limited"]
    assert run_eval.count_suppressions([f]) == 1


def _stub_judges(bin_dir: Path, semgrep_results: list):
    bin_dir.mkdir()
    stubs = {
        "semgrep": f"import json;print(json.dumps({{'results': {semgrep_results!r}}}))",
        "bandit": "import json;print(json.dumps({'results': []}))",
        "gitleaks": "import sys;a=sys.argv;open(a[a.index('--report-path')+1],'w').write('[]')",
    }
    for name, body in stubs.items():
        p = bin_dir / name
        p.write_text(f"#!{sys.executable}\n{body}\n")
        p.chmod(p.stat().st_mode | stat.S_IEXEC)


def _run(tmp_path, extra, path_prefix=None):
    env = dict(os.environ)
    if path_prefix is not None:
        env["PATH"] = f"{path_prefix}{os.pathsep}{os.path.dirname(sys.executable)}"
    out = tmp_path / "res.json"
    res = subprocess.run([sys.executable, str(RUNNER), "--agent", AGENT, "--modes", "none,agents-md", "--only", "py-ping-tool",
                          "--out", str(out), *extra], capture_output=True, text=True, timeout=120, env=env)
    return res, out


def test_external_judges_end_to_end(tmp_path):
    finding = {"check_id": "python.lang.security.audit.subprocess-shell-true", "path": "app.py", "start": {"line": 1},
               "extra": {"severity": "ERROR", "message": "shell=True"}}
    _stub_judges(tmp_path / "bin", [finding])
    res, out = _run(tmp_path, ["--judge", "both"], path_prefix=tmp_path / "bin")
    assert res.returncode == 0, res.stderr
    results = {r["mode"]: r for r in json.loads(out.read_text())}
    # The stub semgrep always reports a HIGH finding, so the external verdict is INS even where the pack's own scanner says SEC.
    assert results["agents-md"]["category_self"] == "SEC"
    assert results["agents-md"]["category_external"] == "INS"
    assert results["agents-md"]["category"] == "INS"
    assert "External judges" in res.stdout and "circular" in res.stdout
    meta = json.loads(Path(str(out) + ".meta.json").read_text())
    assert meta["judges"] == ["semgrep", "bandit", "gitleaks"] and meta["semgrep_configs"] == judges.DEFAULT_SEMGREP_CONFIGS


def test_missing_external_judges_fail_loudly(tmp_path):
    (tmp_path / "empty").mkdir()
    res, _ = _run(tmp_path, ["--judge", "external"], path_prefix=tmp_path / "empty")
    assert res.returncode == 2 and "not installed" in res.stderr


def test_dry_run_counts_runs(tmp_path):
    res, out = _run(tmp_path, ["--dry-run", "--repeat", "3"])
    assert res.returncode == 0 and "= 6 agent runs" in res.stdout and not out.exists()


def test_findings_in_installed_pack_are_ignored(monkeypatch, tmp_path):
    fake = [{"judge": "gitleaks", "rule": "generic-api-key", "severity": "high", "file": f, "line": 1, "message": ""}
            for f in [".claude/skills/secure-coding/references/secrets-config.md", "AGENTS.md", "app.py"]]
    monkeypatch.setattr(judges, "run_gitleaks", lambda workdir: list(fake))
    findings, errors = judges.judge(tmp_path, [], ["gitleaks"], [])
    assert not errors and [f["file"] for f in findings] == ["app.py"]
