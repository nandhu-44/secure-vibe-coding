#!/usr/bin/env python3
"""Generate the Anthropic plugin directory edition under directory/.

The directory edition is pure Markdown + JSON + icon PNG (no hooks, no Python
scripts, no allowed-tools Bash entries) so it complies with Anthropic's plugin
directory policy for unverified organizations while keeping the repo root as
the full Claude Code plugin (hooks + secscan.py).

Usage: python3 tools/build_directory.py [--out directory] [--check]
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

from skillkit import ROOT, dirs_equal, load_skills

DIRECTORY_README = """# Secure Vibe Coding (Directory Edition)

Secure Vibe Coding provides concrete, secure-by-default coding guidance and reference patterns for AI coding assistants. It helps developers and coding agents prevent common application vulnerabilities—such as hardcoded secrets, SQL and command injection, broken object-level authorization (IDOR), missing rate limits, unsafe C/C++ memory handling, supply-chain mistakes, and unsafe LLM tool execution—before insecure code is written.

This is the **Anthropic Plugin Directory edition**, packaged as pure Markdown skills and reference guides for claude.ai, Cowork, and synced Claude Code sessions. It contains no hooks, no executable scripts, no network requests, and no access to local environment credentials.

## Included skills

- **secure-coding**: Core Never/Always rules card, 30-second threat check, secrets handling, cryptography, safe logging, and a single-pass self-review checklist.
- **secure-web**: Access control (IDOR/BOLA), authentication, sessions/JWT/OAuth, input validation, rate limiting, business logic, file uploads, SSRF, and framework baselines (Express, Next.js, FastAPI, Django, Flask, Spring, Go, Laravel, Supabase/Firebase).
- **secure-lowlevel**: Memory-safe patterns for C, C++, Rust `unsafe`, Go cgo/unsafe, and embedded firmware (bounds checking, integer overflow, ownership, CWE-14 secret wiping, compiler hardening flags, sanitizers).
- **secure-supply-chain-infra**: Slopsquatting prevention, dependency pinning, non-root containers, GitHub Actions hardening, and Terraform/Kubernetes security defaults.
- **secure-ai-features**: Prompt injection defense, tool authorization from session context, RAG tenant filtering, output handling, cost/rate caps, and MCP security.
- **secure-review**: Structured manual security audit workflow covering attack-surface mapping and prioritized CWE-tagged findings.

## Example prompts

- "Build a FastAPI profile-picture upload and download endpoint with size and path checks."
- "Write a Next.js and Supabase todo app with row-level security policies so users only see their own items."
- "Review my authentication routes for missing authorization, rate limiting, and session cookie issues."

## Install

- **claude.ai and Cowork:** add *Secure Vibe Coding* from the plugin directory.
- **Claude Code:** `/plugin install secure-vibe-coding --marketplace nandhu-44/secure-vibe-coding` (Claude Code 2.1.275 or later). This installs the full edition described below.

## Full edition (Claude Code hooks & scanner)

For Claude Code and local/open-weight models, the full edition in the [Secure Vibe Coding repository](https://github.com/nandhu-44/secure-vibe-coding) adds the always-on `SessionStart` core-card hook, the `PostToolUse` auto-scan hook, and the dependency-free `secscan.py` scanner.
"""

COMMON_REPL = (
    "Run `python3 ${CLAUDE_SKILL_DIR}/../secure-coding/scripts/secscan.py <changed files>`",
    "If the full Secure Vibe Coding repo is available in the workspace, ask the user before running its scanner on changed files.",
)

SKILL_REPLACEMENTS = {
    "secure-coding": [
        (
            "1. **Scan** the files you created or changed:\n"
            "   `python3 ${CLAUDE_SKILL_DIR}/scripts/secscan.py <files or dir>` (stdlib only; add `--with-external` to also run semgrep/gitleaks/bandit if installed). Fix every HIGH finding. For each MEDIUM, fix it or explain in one line why it is a false positive (suppress with `secure-vibe-coding: ignore[RULE-ID] reason`).",
            "1. **Scan (optional):** if the full Secure Vibe Coding repository (which bundles `secscan.py`) or local scanners (`semgrep`, `gitleaks`, `bandit`) are available in the workspace, ask the user before running them on the files you created or changed. Fix every HIGH finding; for each MEDIUM, fix it or explain in one line why it is a false positive.",
        ),
    ],
    "secure-web": [
        (
            "Run `python3 ${CLAUDE_SKILL_DIR}/../secure-coding/scripts/secscan.py <changed files>` on changed files and walk",
            "If the full Secure Vibe Coding repo is available in the workspace, ask the user before running its scanner on changed files. Walk",
        ),
    ],
    "secure-lowlevel": [
        (COMMON_REPL[0] + ".", COMMON_REPL[1]),
    ],
    "secure-supply-chain-infra": [
        (
            "Run `python3 ${CLAUDE_SKILL_DIR}/../secure-coding/scripts/secscan.py <changed files>` on the changed Dockerfiles, workflows, and IaC.",
            "If the full Secure Vibe Coding repo is available in the workspace, ask the user before running its scanner on the changed Dockerfiles, workflows, and IaC.",
        ),
    ],
    "secure-ai-features": [
        (COMMON_REPL[0] + ".", COMMON_REPL[1]),
    ],
    "secure-review": [
        (
            "Runs the bundled scanner (plus semgrep/gitleaks/bandit if installed), then a structured manual review",
            "Runs a structured manual review (and optional local scanners like semgrep/gitleaks/bandit if installed and approved)",
        ),
        (
            "## Step 1: Automated pass (2 minutes)\n"
            "```sh\n"
            "python3 ${CLAUDE_SKILL_DIR}/../secure-coding/scripts/secscan.py <paths> --with-external\n"
            "```\n"
            "- The scanner is regex/AST based. **Verify each finding** by reading the code before reporting it. Drop false positives.",
            "## Step 1: Automated pass (optional, 2 minutes)\n"
            "- If the full Secure Vibe Coding repo (which bundles `secscan.py`) or external scanners (`semgrep`, `gitleaks`, `bandit`) are installed in the workspace, ask the user before running them on the target paths. Otherwise proceed directly to Step 2.\n"
            "- Automated scanners are regex/AST based. **Verify each finding** by reading the code before reporting it. Drop false positives.",
        ),
    ],
}

SELF_REVIEW_REPL = (
    "Run the scanner (`scripts/secscan.py`) on changed files.",
    "If the full Secure Vibe Coding repo is available in the workspace, ask the user before running its scanner on changed files.",
)


def strip_allowed_tools(text: str) -> str:
    if not text.startswith("---\n"):
        raise ValueError("SKILL.md must start with '---' frontmatter")
    end = text.index("\n---\n", 4)
    raw = text[4:end]
    rest = text[end + 5:]
    kept = [line for line in raw.splitlines() if not re.match(r"^\s*allowed-tools\s*:", line)]
    return "---\n" + "\n".join(kept) + "\n---\n" + rest


def transform_skill_md(skill_name: str, text: str) -> str:
    out = strip_allowed_tools(text)
    for old, new in SKILL_REPLACEMENTS.get(skill_name, []):
        if old not in out:
            raise RuntimeError(f"Expected snippet not found in skills/{skill_name}/SKILL.md: {old!r}")
        out = out.replace(old, new)

    fm_end = out.index("\n---\n", 4)
    fm = out[4:fm_end]
    if "CLAUDE_SKILL_DIR" in out:
        raise RuntimeError(f"CLAUDE_SKILL_DIR still present in directory skill {skill_name}")
    if re.search(r"^\s*allowed-tools\s*:", fm, re.M):
        raise RuntimeError(f"allowed-tools still present in frontmatter for {skill_name}")
    if "${" in fm:
        raise RuntimeError(f"Unexpected '${{' still present in frontmatter for {skill_name}")
    return out


SCANNER_IDS = re.compile(r"(?:;\s*)?(?:scanner\s+)?SV-[A-Z0-9]+-(?:\*|\d+(?:/\d+)*)(?:,\s*SV-[A-Z0-9]+-(?:\*|\d+(?:/\d+)*))*(?:;\s*)?")


def strip_scanner_ids(text: str) -> str:
    """Drop secscan rule IDs (SV-...) from the OWASP mapping: this edition ships no scanner."""
    def clean(line: str) -> str:
        if not line.startswith("|") or "SV-" not in line:
            return line
        cells = line.split(" | ")
        cells[-1] = SCANNER_IDS.sub("; ", cells[-1]).strip("; ").rstrip(" |").strip("; ") + " |"
        return " | ".join(cells)
    return "\n".join(clean(l) for l in text.split("\n"))


def transform_reference(rel_posix: str, text: str) -> str:
    if rel_posix == "skills/secure-web/references/owasp-top10-2025.md":
        return strip_scanner_ids(text)
    if rel_posix == "skills/secure-coding/references/self-review.md":
        old, new = SELF_REVIEW_REPL
        if old not in text:
            raise RuntimeError(f"Expected snippet not found in {rel_posix}: {old!r}")
        return text.replace(old, new)
    return text


def build_manifest() -> dict:
    src = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    manifest = {}
    for key in ("name", "displayName", "version", "description", "author", "license", "keywords", "homepage", "repository"):
        if key in src:
            manifest[key] = src[key]
    desc = manifest.get("description", "")
    suffix = ", plus a dependency-free scanner and an auto-scan hook."
    if desc.endswith(suffix):
        desc = desc[:-len(suffix)] + "."
    manifest["description"] = desc
    manifest["icon"] = src.get("icon", "./.claude-plugin/icon.png")
    return manifest


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def build(out: Path) -> None:
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)

    # 1. Manifest + icon (no marketplace.json, no hooks)
    manifest_dir = out / ".claude-plugin"
    manifest_dir.mkdir(parents=True, exist_ok=True)
    (manifest_dir / "plugin.json").write_text(json.dumps(build_manifest(), indent=2) + "\n", encoding="utf-8")
    shutil.copy2(ROOT / ".claude-plugin" / "icon.png", manifest_dir / "icon.png")

    # 2. README
    write_text(out / "README.md", DIRECTORY_README)

    # 3. Skills (SKILL.md + references/**/*.md only; no scripts/, no rules/)
    for s in load_skills():
        skill_md = (s.dir / "SKILL.md").read_text(encoding="utf-8")
        write_text(out / "skills" / s.name / "SKILL.md", transform_skill_md(s.name, skill_md))
        for ref in sorted(s.dir.rglob("references/**/*.md")):
            rel_in_skill = ref.relative_to(s.dir)
            rel_from_root = ref.relative_to(ROOT).as_posix()
            content = transform_reference(rel_from_root, ref.read_text(encoding="utf-8"))
            write_text(out / "skills" / s.name / rel_in_skill, content)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=str(ROOT / "directory"))
    ap.add_argument("--check", action="store_true", help="fail if directory/ is out of date")
    args = ap.parse_args()

    out = Path(args.out)
    if args.check:
        if not out.exists():
            print("directory/ is missing: run python3 tools/build_directory.py")
            return 1
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp) / "directory"
            build(tmp_dir)
            if not dirs_equal(tmp_dir, out):
                print("directory/ is out of date: run python3 tools/build_directory.py")
                return 1
        print("directory/ is up to date")
        return 0

    build(out)
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
