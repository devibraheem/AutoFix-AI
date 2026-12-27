"""Regenerate docs/hci-rubric.md from backend/app/hci/rubric.py (the single source of truth)."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.hci.rubric import rubric_markdown  # noqa: E402

(ROOT / "docs" / "hci-rubric.md").write_text(rubric_markdown(), encoding="utf-8", newline="\n")
print("wrote docs/hci-rubric.md")
