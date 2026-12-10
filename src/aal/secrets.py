"""Load the Anthropic API key from a private file when it isn't already in the environment.

Why a file: a key typed at a shell prompt lands in shell history, and a key pasted into a chat
or an IDE tool lands in a transcript. Copying it to the clipboard and writing it straight into
a mode-600 file keeps it out of both. The key is read into this process's environment only. It
is never printed, logged or written anywhere else.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

DEFAULT_PATH = Path("~/.config/aal/anthropic_key").expanduser()


def load_api_key(path: Path | None = None) -> str:
    """Return where the key came from: 'env', 'file', 'none' or 'refused'. Never the key."""
    if os.environ.get("ANTHROPIC_API_KEY"):
        return "env"
    path = path or Path(os.environ.get("AAL_KEY_FILE", DEFAULT_PATH)).expanduser()
    if not path.is_file():
        return "none"
    mode = path.stat().st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):  # readable by group or others
        return "refused"
    key = path.read_text().strip()
    if not key.startswith("sk-ant-"):
        return "refused"
    os.environ["ANTHROPIC_API_KEY"] = key
    return "file"
