"""Tests for the Anthropic plugin directory edition under directory/."""
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIR_ROOT = ROOT / "directory"
sys.path.insert(0, str(ROOT / "tools"))
from skillkit import SKILL_ORDER, parse_frontmatter, relative_links  # noqa: E402

ALLOWED_EXTS = {".md", ".txt", ".json", ".yml", ".yaml", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico"}
IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico"}
FORBIDDEN_NAMES = {"agents.md", "claude.md", "dockerfile", "hooks.json", "marketplace.json"}
ALLOWED_TOOLS_PLAIN = {"Read", "Grep", "Glob", "LS"}
MAX_NON_IMAGE_BYTES = 256 * 1024
MAX_FILES = 512


def _has_key_recursive(obj, target: str) -> bool:
    if isinstance(obj, dict):
        if target in obj:
            return True
        return any(_has_key_recursive(v, target) for v in obj.values())
    if isinstance(obj, list):
        return any(_has_key_recursive(v, target) for v in obj)
    return False


def test_directory_up_to_date():
    res = subprocess.run([sys.executable, str(ROOT / "tools" / "build_directory.py"), "--check"],
                         capture_output=True, text=True)
    assert res.returncode == 0, res.stdout + res.stderr


def test_directory_allowed_file_types_and_names():
    files = sorted(p for p in DIR_ROOT.rglob("*") if p.is_file())
    assert files, "directory/ is empty"
    assert len(files) <= MAX_FILES, f"too many files in directory/: {len(files)}"

    for p in files:
        rel = p.relative_to(DIR_ROOT)
        assert p.suffix.lower() in ALLOWED_EXTS, f"disallowed file type: {rel}"
        assert p.name.lower() not in FORBIDDEN_NAMES, f"forbidden file name: {rel}"
        assert "hooks" not in rel.parts and "scripts" not in rel.parts, f"forbidden directory in {rel}"
        if p.suffix.lower() not in IMAGE_EXTS:
            assert p.stat().st_size < MAX_NON_IMAGE_BYTES, f"file exceeds 256 KiB: {rel}"


def test_directory_no_hooks_key():
    for p in sorted(DIR_ROOT.rglob("*.json")):
        data = json.loads(p.read_text(encoding="utf-8"))
        assert not _has_key_recursive(data, "hooks"), f"hooks key found in {p.relative_to(DIR_ROOT)}"


def test_directory_manifest_valid():
    root_manifest = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    dir_manifest = json.loads((DIR_ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))

    for key in ("name", "displayName", "version", "author", "license", "homepage", "repository"):
        assert dir_manifest.get(key) == root_manifest.get(key), f"mismatch on manifest field {key}"

    assert dir_manifest["name"] == "secure-vibe-coding"
    icon = dir_manifest.get("icon", "")
    assert icon.startswith("./"), f"icon path must start with ./: {icon!r}"
    icon_path = (DIR_ROOT / icon).resolve()
    assert icon_path.is_file() and icon_path.is_relative_to(DIR_ROOT.resolve()), f"missing icon: {icon}"
    desc = dir_manifest.get("description", "").lower()
    assert "scanner" not in desc and "hook" not in desc, f"directory description promises removed tools: {desc}"


def test_directory_skills_policy_and_links():
    for skill_name in SKILL_ORDER:
        skill_dir = DIR_ROOT / "skills" / skill_name
        skill_md = skill_dir / "SKILL.md"
        assert skill_md.is_file(), f"missing skill: {skill_md}"
        text = skill_md.read_text(encoding="utf-8")
        raw_fm, fields, _ = parse_frontmatter(text)

        assert "${" not in raw_fm, f"variable expansion in frontmatter: {skill_name}"
        allowed = fields.get("allowed-tools")
        if allowed is not None:
            tokens = [t.strip() for t in re.split(r"[,\s]+", str(allowed)) if t.strip()]
            assert set(tokens) <= ALLOWED_TOOLS_PLAIN, f"disallowed allowed-tools in {skill_name}: {allowed}"

        for md in [skill_md, *sorted(skill_dir.rglob("references/**/*.md"))]:
            md_text = md.read_text(encoding="utf-8")
            rel = md.relative_to(DIR_ROOT)
            assert "CLAUDE_SKILL_DIR" not in md_text, f"CLAUDE_SKILL_DIR found in {rel}"
            assert "secscan.py" not in md_text or "ask the user before running" in md_text, f"unconditional secscan.py in {rel}"
            for link in relative_links(md_text):
                target = (md.parent / link.split("#", 1)[0]).resolve()
                assert target.exists() and target.is_relative_to(DIR_ROOT.resolve()), f"{rel}: broken/escaping link -> {link}"


def test_directory_readme_meets_policy():
    readme = (DIR_ROOT / "README.md").read_text(encoding="utf-8")
    outside_code = re.sub(r"```.*?```", "", readme, flags=re.S)
    words = re.findall(r"[A-Za-z0-9'-]+", outside_code)
    assert len(words) >= 40, f"README too short outside code blocks: {len(words)} words"
    assert not re.search(r"\b(npx|uvx|bunx|pipx run)\b", readme), "unpinned package launcher in directory/README.md"
    assert not re.search(r"`[^`]*\.png[^`]*`", readme, re.I), "backticked image path in directory/README.md"


def test_directory_does_not_cite_scanner_rule_ids():
    hits = [str(p) for p in DIR_ROOT.rglob("*.md") if re.search(r"\bSV-[A-Z0-9]+-", p.read_text(encoding="utf-8"))]
    assert not hits, f"scanner rule IDs in a scanner-less edition: {hits}"
