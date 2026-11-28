#!/usr/bin/env python3
"""Claude Code SessionStart hook: put the Secure Vibe Coding core card in context for every session.

Skills load only when the model decides to invoke them, and smaller models often don't.
This hook makes the core rules always-on (like AGENTS.md), while the full skills stay
available for progressive disclosure. It only injects in folders that contain source or project files.
Disable with SECUREVIBE_SESSION_CONTEXT=off; force it on everywhere with SECUREVIBE_SESSION_CONTEXT=on.
"""
import json
import os
import sys
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1] / "SKILL.md"
START, END = "<!-- core-card:start -->", "<!-- core-card:end -->"

PREAMBLE = """Secure Vibe Coding secure-coding rules are active for this session. Apply them to every code change. Build the
requested feature with these rules; do not stall or refuse. Before coding, ask: who can call this, which input is
untrusted, what asset is at stake, how could it be abused, and what limits (size/rate/count) apply. After writing code,
re-check your diff once against the rules, fix violations, and tell the user in 1-3 lines which protections you added
and which env vars/secrets they must set. For deeper guidance, invoke the matching skill: secure-vibe-coding:secure-web (routes,
APIs, auth, payments, uploads), secure-vibe-coding:secure-lowlevel (C/C++/Rust unsafe), secure-vibe-coding:secure-supply-chain-infra
(deps, Docker, CI, IaC), secure-vibe-coding:secure-ai-features (LLM/agents/MCP), secure-vibe-coding:secure-review (audits).
"""


CODE_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".java",
            ".kt", ".rb", ".php", ".cs", ".swift", ".tf", ".sql", ".vue", ".svelte"}
CODE_NAMES = {"Dockerfile", "docker-compose.yml", "docker-compose.yaml", "package.json", "pyproject.toml",
              "requirements.txt", "go.mod", "Cargo.toml", "pom.xml", "build.gradle", "Gemfile", "composer.json"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next"}


def looks_like_code_project(root: Path, max_depth: int = 2) -> bool:
    """True if root (or its first levels) holds source or project files. Keeps the card out of non-coding sessions."""
    stack = [(root, 0)]
    while stack:
        d, depth = stack.pop()
        try:
            entries = list(d.iterdir())
        except OSError:
            continue
        for p in entries:
            if p.is_file() and (p.suffix.lower() in CODE_EXT or p.name in CODE_NAMES):
                return True
            if p.is_dir() and depth < max_depth and p.name not in SKIP_DIRS:
                stack.append((p, depth + 1))
    return False


def main() -> int:
    if os.environ.get("SECUREVIBE_SESSION_CONTEXT", "").lower() in {"off", "0", "false"}:
        return 0
    forced = os.environ.get("SECUREVIBE_SESSION_CONTEXT", "").lower() in {"on", "1", "true", "always"}
    root = Path(os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
    if not forced and not looks_like_code_project(root):
        return 0  # empty folder or non-coding session: the skills still trigger on their own when code appears
    text = SKILL.read_text(encoding="utf-8")
    card = text[text.index(START) + len(START):text.index(END)].strip()
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "SessionStart",
                                             "additionalContext": PREAMBLE + "\n" + card}}))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # never break session startup
        print(f"secure-vibe-coding session hook error (ignored): {exc}", file=sys.stderr)
        sys.exit(0)
