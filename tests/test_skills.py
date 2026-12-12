"""Skill frontmatter, structure, and install-script surface."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SKILLS = sorted((ROOT / "skills").glob("xanalyzer-*"))
EXPECTED = {
    "xanalyzer-analyze",
    "xanalyzer-triage",
    "xanalyzer-unpack-vmp",
    "xanalyzer-unpack-themida",
    "xanalyzer-devirt-tvm",
    "xanalyzer-native-decompile",
    "xanalyzer-emulation",
    "xanalyzer-apk",
    "xanalyzer-yara",
}


def _frontmatter(path: Path) -> dict[str, str]:
    text = path.read_text(encoding="utf-8")
    assert text.startswith("---\n"), f"{path} has no frontmatter"
    body, _, _rest = text[4:].partition("\n---\n")
    fields: dict[str, str] = {}
    for line in body.splitlines():
        if ":" in line:
            key, _, value = line.partition(":")
            fields[key.strip()] = value.strip()
    return fields


def test_all_skills_present():
    assert {path.name for path in SKILLS} == EXPECTED


@pytest.mark.parametrize("skill", SKILLS, ids=lambda path: path.name)
def test_frontmatter_and_structure(skill: Path):
    fields = _frontmatter(skill / "SKILL.md")
    assert fields.get("name") == skill.name
    description = fields.get("description", "")
    assert len(description) >= 20, "description must say when to use the skill"
    assert "使用" in description or "when" in description.lower()

    text = (skill / "SKILL.md").read_text(encoding="utf-8")
    headings = re.findall(r"^## (.+)$", text, re.M)
    assert len(headings) >= 3, headings
    assert "门禁" in headings
    assert "NOT_RUN" in text
    assert "xa " in text


def test_readme_lists_every_skill():
    text = (ROOT / "skills" / "README.md").read_text(encoding="utf-8")
    for name in EXPECTED:
        assert f"`{name}`" in text


def test_install_scripts_expose_check_and_dry_run():
    skills_ps1 = (ROOT / "scripts" / "install_skills.ps1").read_text(encoding="utf-8")
    assert "[switch]$Check" in skills_ps1
    assert "[switch]$Force" in skills_ps1
    assert "xanalyzer-*" in skills_ps1

    mcp_ps1 = (ROOT / "scripts" / "install_mcp.ps1").read_text(encoding="utf-8")
    assert "[switch]$DryRun" in mcp_ps1
    assert "mcpServers.xanalyzer" in mcp_ps1
    assert "xanalyzer.mcp_server" in mcp_ps1
    assert ".bak-" in mcp_ps1
