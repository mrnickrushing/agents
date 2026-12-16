"""Field notes (agents/field_notes.py): every agent has them, its prompt carries
them, and its Claude Code mirror matches."""

import subprocess
import sys
from pathlib import Path

from agents.cli import AGENTS
from agents.field_notes import FIELD_NOTES, MARK_END, MARK_START, field_notes_for

ROOT = Path(__file__).resolve().parent.parent


def test_every_registered_agent_has_field_notes():
    missing = sorted(set(AGENTS) - set(FIELD_NOTES))
    assert not missing, f"no field notes for: {missing}"


def test_notes_are_well_formed():
    for name, entry in FIELD_NOTES.items():
        assert entry.get("scope") and entry.get("notes"), name
        for line in entry["scope"] + entry["notes"]:
            assert line.strip() and line.endswith((".", ")")), (name, line)


def test_prompt_carries_notes_once():
    for name, cls in AGENTS.items():
        agent = cls()
        notes = field_notes_for(name)
        assert notes in agent.system_prompt, name
        assert agent.system_prompt.count("FIELD NOTES") == 1, name
        again = cls()
        assert again.system_prompt == agent.system_prompt, name


def test_mirrors_are_in_sync():
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "sync_field_notes.py"), "--check"],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    for path in (ROOT / ".claude" / "agents").glob("*.md"):
        text = path.read_text(encoding="utf-8")
        assert text.count(MARK_START) <= 1 and text.count(MARK_END) <= 1, path.name


def test_public_repo_notes_carry_no_private_detail():
    text = " ".join(" ".join(e["scope"] + e["notes"]) for e in FIELD_NOTES.values())
    for banned in ("@", "rushingtech", "sk-", "PH4AKDQ4Q7", "ghp_"):
        assert banned not in text, banned
