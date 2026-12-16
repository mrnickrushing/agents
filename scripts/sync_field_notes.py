#!/usr/bin/env python3
"""Write each agent's field notes (agents/field_notes.py) into its Claude Code
mirror in .claude/agents, between the field-notes markers.

  python scripts/sync_field_notes.py          # rewrite the mirrors
  python scripts/sync_field_notes.py --check  # exit 1 if any mirror is stale
"""

# ruff: noqa: E402  (imports follow the sys.path setup)
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from agents.field_notes import (
    FIELD_NOTES,
    MARK_END,
    MARK_START,
    mirror_block,
)  # noqa: E402
from tests.test_repo_hygiene import MIRRORS  # noqa: E402

BLOCK = re.compile(re.escape(MARK_START) + r".*?" + re.escape(MARK_END), re.DOTALL)


def updated(text: str, block: str) -> str:
    if BLOCK.search(text):
        return BLOCK.sub(lambda _: block, text)
    return text.rstrip("\n") + "\n\n" + block + "\n"


def main() -> int:
    check = "--check" in sys.argv
    stale = []
    for agent, mirror in sorted(MIRRORS.items()):
        if agent not in FIELD_NOTES:
            continue
        path = os.path.join(ROOT, ".claude", "agents", mirror + ".md")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        new = updated(text, mirror_block(agent))
        if new != text:
            stale.append(mirror)
            if not check:
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(new)
    if check and stale:
        print("stale mirrors: " + ", ".join(stale))
        return 1
    print(("up to date" if check else "updated " + str(len(stale)) + " mirrors"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
