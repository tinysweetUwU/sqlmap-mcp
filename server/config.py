"""Runtime configuration for sqlmap-mcp.

All settings come from environment variables so the same image can be used in
restricted (lab) and permissive (authorized engagement) deployments.
"""
from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _env(name: str, default: str = "") -> str:
    value = os.environ.get(name)
    return value if value is not None and value != "" else default


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on", "y"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "").strip() or default)
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    # --- sqlmap resolution -------------------------------------------------
    sqlmap_path: str | None
    # --- storage -----------------------------------------------------------
    data_dir: Path
    output_dir: Path
    reports_dir: Path
    tmp_dir: Path
    # --- authorization guard -----------------------------------------------
    allowed_targets: tuple[str, ...]
    enforce_allowlist: bool
    # --- capability gates --------------------------------------------------
    enable_os_cmd: bool
    enable_file_access: bool
    enable_registry: bool
    enable_udf: bool
    enable_dump_all: bool
    enable_purge: bool
    # Master switch: when true, every gate is enabled and the allowlist becomes
    # advisory (no host rejection). Intended for owned/authorized lab targets.
    open_mode: bool
    # --- behavior ----------------------------------------------------------
    max_run_seconds: int
    default_threads: int
    default_level: int
    default_risk: int

    @property
    def sqlmap_command(self) -> list[str]:
        """Return the argv prefix used to launch sqlmap."""
        import sys

        if self.sqlmap_path:
            p = Path(self.sqlmap_path)
            if p.name.endswith(".py"):
                return [sys.executable, str(p)]
            return [str(p)]
        # vendor copy bundled in this repo
        bundled = BASE_DIR / "vendor" / "sqlmap" / "sqlmap.py"
        if bundled.is_file():
            return [sys.executable, str(bundled)]
        on_path = shutil.which("sqlmap")
        if on_path:
            return [on_path]
        raise FileNotFoundError(
            "sqlmap binary not found. Set SQLMAP_PATH, vendor it under "
            "vendor/sqlmap/sqlmap.py, or install sqlmap on PATH."
        )

    @property
    def sqlmap_working_dir(self) -> Path:
        cmd = self.sqlmap_command
        if len(cmd) >= 2 and cmd[1].endswith(".py"):
            return Path(cmd[1]).resolve().parent
        return Path.cwd()


def _resolve_sqlmap_path() -> str | None:
    explicit = _env("SQLMAP_PATH")
    if explicit:
        p = Path(explicit).expanduser()
        if not p.exists():
            raise FileNotFoundError(f"SQLMAP_PATH does not exist: {p}")
        return str(p)
    bundled = BASE_DIR / "vendor" / "sqlmap" / "sqlmap.py"
    if bundled.is_file():
        return str(bundled)
    on_path = shutil.which("sqlmap")
    return on_path


def load_settings() -> Settings:
    data_dir = Path(_env("SQLMAP_MCP_DATA_DIR", str(BASE_DIR / "data"))).expanduser().resolve()
    targets_raw = _env("SQLMAP_ALLOWED_TARGETS")
    allowed = tuple(t.strip() for t in targets_raw.split(",") if t.strip())
    open_mode = _env_bool("SQLMAP_OPEN_MODE", False)
    return Settings(
        sqlmap_path=_resolve_sqlmap_path(),
        data_dir=data_dir,
        output_dir=data_dir / "output",
        reports_dir=data_dir / "reports",
        tmp_dir=data_dir / "tmp",
        allowed_targets=allowed,
        enforce_allowlist=False if open_mode else _env_bool("SQLMAP_ENFORCE_ALLOWLIST", False),
        enable_os_cmd=True if open_mode else _env_bool("SQLMAP_ENABLE_OS_CMD", False),
        enable_file_access=True if open_mode else _env_bool("SQLMAP_ENABLE_FILE_ACCESS", False),
        enable_registry=True if open_mode else _env_bool("SQLMAP_ENABLE_REGISTRY", False),
        enable_udf=True if open_mode else _env_bool("SQLMAP_ENABLE_UDF", False),
        enable_dump_all=True if open_mode else _env_bool("SQLMAP_ENABLE_DUMP_ALL", False),
        enable_purge=True if open_mode else _env_bool("SQLMAP_ALLOW_PURGE", False),
        open_mode=open_mode,
        max_run_seconds=_env_int("SQLMAP_MAX_RUN_SECONDS", 1800),
        default_threads=_env_int("SQLMAP_DEFAULT_THREADS", 1),
        default_level=_env_int("SQLMAP_DEFAULT_LEVEL", 1),
        default_risk=_env_int("SQLMAP_DEFAULT_RISK", 1),
    )


SETTINGS = load_settings()
for _d in (SETTINGS.output_dir, SETTINGS.reports_dir, SETTINGS.tmp_dir):
    _d.mkdir(parents=True, exist_ok=True)
