"""Configuration from environment variables (and .env if present)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


@dataclass(frozen=True)
class Settings:
    output_dir: Path = Path("output")
    workspace_root: Path = Path("workspaces")
    audit_log_path: Path = Path("output/audit.log.jsonl")
    state_dir: Path = Path("output/.sessions")
    max_input_bytes: int = 5_000_000


def load_settings() -> Settings:
    load_dotenv()
    output_dir = Path(os.getenv("OUTPUT_DIR", "output"))
    return Settings(
        output_dir=output_dir,
        workspace_root=Path(os.getenv("WORKSPACE_ROOT", "workspaces")),
        audit_log_path=Path(os.getenv("AUDIT_LOG_PATH", str(output_dir / "audit.log.jsonl"))),
        state_dir=Path(os.getenv("SESSION_STATE_DIR", str(output_dir / ".sessions"))),
        max_input_bytes=int(os.getenv("MAX_INPUT_BYTES", "5000000")),
    )
