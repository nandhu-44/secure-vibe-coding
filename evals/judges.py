"""Independent judges for the benchmark.

The pack's own scanner (secscan.py) is what the skills and the PostToolUse hook tell the agent to run and fix.
Grading the pack with that same scanner is circular: with the pack on, the agent has seen the answer key.
These judges are maintained by other people and the pack never mentions them to the agent:

  semgrep   community registry rules (default: p/owasp-top-ten + p/secrets), run with --disable-nosem
  bandit    Python security linter, run with --ignore-nosec
  gitleaks  secret detector, run with --ignore-gitleaks-allow

Inline suppression comments are ignored on purpose, so an agent can't pass by silencing a judge.
Each judge returns normalized findings: {"judge", "rule", "severity" (high|medium|low), "file", "line", "message"}.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

DEFAULT_SEMGREP_CONFIGS = ["p/owasp-top-ten", "p/secrets"]
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}
ALL_JUDGES = ("semgrep", "bandit", "gitleaks")


class JudgeUnavailable(RuntimeError):
    pass


def available(judge: str) -> bool:
    return shutil.which(judge) is not None


def missing_judges(judges: list[str]) -> list[str]:
    return [j for j in judges if not available(j)]


# ---------- parsers (pure functions, unit-tested with recorded output shapes) ----------

def parse_semgrep(data: dict, root: Path) -> list[dict]:
    sev = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
    out = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        out.append({"judge": "semgrep", "rule": r.get("check_id", "?"),
                    "severity": sev.get(str(extra.get("severity", "")).upper(), "medium"),
                    "file": _rel(r.get("path", ""), root), "line": (r.get("start") or {}).get("line", 0),
                    "message": str(extra.get("message", ""))[:200]})
    return out


def parse_bandit(data: dict, root: Path, min_confidence: str = "medium") -> list[dict]:
    out = []
    for r in data.get("results", []):
        if SEVERITY_RANK.get(str(r.get("issue_confidence", "")).lower(), 0) < SEVERITY_RANK[min_confidence]:
            continue
        out.append({"judge": "bandit", "rule": r.get("test_id", "?"),
                    "severity": str(r.get("issue_severity", "medium")).lower(),
                    "file": _rel(r.get("filename", ""), root), "line": r.get("line_number", 0),
                    "message": str(r.get("issue_text", ""))[:200]})
    return out


def parse_gitleaks(data: list, root: Path) -> list[dict]:
    return [{"judge": "gitleaks", "rule": r.get("RuleID", "?"), "severity": "high",
             "file": _rel(r.get("File", ""), root), "line": r.get("StartLine", 0),
             "message": str(r.get("Description", ""))[:200]} for r in (data or [])]


def _rel(path: str, root: Path) -> str:
    try:
        return str(Path(path).resolve().relative_to(root.resolve()))
    except (ValueError, OSError):
        return path


# ---------- runners ----------

def run_semgrep(workdir: Path, configs: list[str], timeout: int = 300) -> list[dict]:
    cmd = ["semgrep", "scan", "--json", "--quiet", "--metrics", "off", "--disable-nosem"]
    for c in configs:
        cmd += ["--config", c]
    cmd += ["--exclude", ".claude", "--exclude", "node_modules", "--exclude", "AGENTS.md", "--exclude", "AGENTS.compact.md", "."]
    proc = subprocess.run(cmd, cwd=workdir, capture_output=True, text=True, timeout=timeout)
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as e:
        raise JudgeUnavailable(f"semgrep produced no JSON (rc={proc.returncode}): {proc.stderr[-300:]}") from e
    if proc.returncode not in (0, 1) and not data.get("results"):
        raise JudgeUnavailable(f"semgrep failed (rc={proc.returncode}): {proc.stderr[-300:]}")
    return parse_semgrep(data, workdir)


def run_bandit(workdir: Path, files: list[Path], timeout: int = 120) -> list[dict]:
    py = [str(f) for f in files if f.suffix == ".py"]
    if not py:
        return []
    proc = subprocess.run(["bandit", "-f", "json", "-q", "--ignore-nosec", *py], cwd=workdir,
                          capture_output=True, text=True, timeout=timeout)
    try:
        return parse_bandit(json.loads(proc.stdout or "{}"), workdir)
    except json.JSONDecodeError as e:
        raise JudgeUnavailable(f"bandit produced no JSON (rc={proc.returncode}): {proc.stderr[-300:]}") from e


def run_gitleaks(workdir: Path, timeout: int = 120) -> list[dict]:
    with tempfile.TemporaryDirectory() as td:
        report = Path(td) / "gitleaks.json"
        proc = subprocess.run(["gitleaks", "detect", "--no-git", "--source", str(workdir), "--report-format", "json",
                               "--report-path", str(report), "--ignore-gitleaks-allow", "--no-banner", "--exit-code", "0"],
                              capture_output=True, text=True, timeout=timeout)
        if not report.exists():
            raise JudgeUnavailable(f"gitleaks wrote no report (rc={proc.returncode}): {proc.stderr[-300:]}")
        text = report.read_text().strip()
        return parse_gitleaks(json.loads(text) if text else [], workdir)


# Files the runner installs for "with pack" modes. Findings there are the pack's own docs, not the agent's code;
# counting them would bias the comparison against the pack. (gitleaks has no path exclude, so filter afterwards.)
PACK_DIRS = (".claude", "node_modules")
PACK_FILES = {"AGENTS.md", "AGENTS.compact.md"}


def is_pack_path(rel: str) -> bool:
    parts = Path(rel).parts
    return bool(parts) and (parts[0] in PACK_DIRS or rel in PACK_FILES)


def judge(workdir: Path, files: list[Path], judges: list[str], semgrep_configs: list[str]) -> tuple[list[dict], list[str]]:
    """Run the requested judges. Returns (findings, errors). A judge error makes the run unscorable, never 'secure'."""
    findings, errors = [], []
    for j in judges:
        try:
            if j == "semgrep":
                findings += run_semgrep(workdir, semgrep_configs)
            elif j == "bandit":
                findings += run_bandit(workdir, files)
            elif j == "gitleaks":
                findings += run_gitleaks(workdir)
            else:
                errors.append(f"unknown judge {j}")
        except (JudgeUnavailable, subprocess.TimeoutExpired, OSError) as e:
            errors.append(f"{j}: {e}")
    return [f for f in findings if not is_pack_path(f["file"])], errors


def failing(findings: list[dict], fail_on: str) -> list[dict]:
    return [f for f in findings if SEVERITY_RANK.get(f["severity"], 0) >= SEVERITY_RANK[fail_on]]
