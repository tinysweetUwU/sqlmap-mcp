"""Shared execution context: stored target, guard chaining and the common
execution envelope used by every MCP tool.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any

from fastmcp.exceptions import ToolError

from . import guards, parser
from .config import Settings
from .runner import RunResult, SQLMapRunner, TargetSpec

_lock = threading.Lock()
_state: dict[str, TargetSpec | None] = {"target": None}


# ---------------------------------------------------------------------------
# Stored target (convenience so callers do not repeat the full HTTP spec)
# ---------------------------------------------------------------------------
def target_from_dict(data: dict[str, Any] | None) -> TargetSpec | None:
    if not data:
        return None
    valid = {f for f in TargetSpec.__dataclass_fields__}
    kwargs = {k: v for k, v in data.items() if k in valid and v not in (None, "", [], {})}
    if not kwargs:
        return None
    return TargetSpec(**kwargs)


def set_target(data: dict[str, Any]) -> TargetSpec:
    spec = target_from_dict(data)
    if spec is None:
        raise ToolError("Target spec is empty: provide at least url/direct/request_file/logfile/bulkfile/dork/openapi.")
    with _lock:
        _state["target"] = spec
    return spec


def get_target() -> TargetSpec | None:
    with _lock:
        return _state["target"]


def clear_target() -> None:
    with _lock:
        _state["target"] = None


# ---------------------------------------------------------------------------
# Scan flag builder (detection + techniques + non-SQL checks)
# ---------------------------------------------------------------------------
def build_scan_flags(
    *,
    level: int | None = None,
    risk: int | None = None,
    technique: str | None = None,
    dbms: str | None = None,
    force_os: str | None = None,
    threads: int | None = None,
    test_parameters: list[str] | None = None,
    skip_parameters: list[str] | None = None,
    param_exclude: str | None = None,
    tamper: list[str] | None = None,
    prefix: str | None = None,
    suffix: str | None = None,
    smart: bool = False,
    crawl: int | None = None,
    crawl_exclude: str | None = None,
    forms: bool = False,
    time_sec: int | None = None,
    union_cols: str | None = None,
    union_char: str | None = None,
    dns_domain: str | None = None,
    second_url: str | None = None,
    dbms_cred: str | None = None,
    non_sql: list[str] | None = None,
    extra: list[str] | None = None,
) -> list[str]:
    flags: list[str] = []
    if level is not None:
        flags += ["--level", str(level)]
    if risk is not None:
        flags += ["--risk", str(risk)]
    if technique:
        flags += ["--technique", technique]
    if dbms:
        flags += ["--dbms", dbms]
    if force_os:
        flags += ["--os", force_os]
    if dbms_cred:
        flags += ["--dbms-cred", dbms_cred]
    if threads:
        flags += ["--threads", str(threads)]
    for p in test_parameters or []:
        flags += ["-p", p]
    for p in skip_parameters or []:
        flags += ["--skip", p]
    if param_exclude:
        flags += ["--param-exclude", param_exclude]
    for t in tamper or []:
        flags += ["--tamper", t]
    if prefix:
        flags += ["--prefix", prefix]
    if suffix:
        flags += ["--suffix", suffix]
    if smart:
        flags.append("--smart")
    if crawl is not None:
        flags += ["--crawl", str(crawl)]
    if crawl_exclude:
        flags += ["--crawl-exclude", crawl_exclude]
    if forms:
        flags.append("--forms")
    if time_sec is not None:
        flags += ["--time-sec", str(time_sec)]
    if union_cols:
        flags += ["--union-cols", union_cols]
    if union_char:
        flags += ["--union-char", union_char]
    if dns_domain:
        flags += ["--dns-domain", dns_domain]
    if second_url:
        flags += ["--second-url", second_url]
    known_nonsql = {"graphql", "hql", "jwt", "ldap", "nosql", "odata", "sparql", "ssti", "xpath", "xslt", "xxe"}
    for name in non_sql or []:
        name = name.strip().lstrip("-")
        if name not in known_nonsql:
            raise ToolError(f"Unknown non-SQL check '{name}'. Known: {sorted(known_nonsql)}")
        flags.append(f"--{name}")
    flags += list(extra or [])
    return flags


@dataclass
class ExecutionContext:
    settings: Settings
    runner: SQLMapRunner = field(init=False)

    def __post_init__(self) -> None:
        self.runner = SQLMapRunner(self.settings)

    def resolve_target(self, target: dict[str, Any] | None) -> TargetSpec:
        spec = target_from_dict(target) or get_target()
        if spec is None:
            raise ToolError(
                "No target provided and no stored target. Call sqlmap_set_target first, "
                "or pass a target dict (url/data/method/headers/...)."
            )
        return spec

    def execute(
        self,
        *,
        action: str,
        target: dict[str, Any] | None = None,
        flags: list[str] | None = None,
        timeout: int | None = None,
        emit_report: bool = True,
    ) -> dict[str, Any]:
        spec = self.resolve_target(target)
        guard = guards.check_target(self.settings, spec.__dict__)
        if not guard.allowed:
            raise ToolError(
                f"Target rejected by allowlist guard: {'; '.join(guard.reasons)}. "
                "Set SQLMAP_ALLOWED_TARGETS for this host or disable enforcement with "
                "SQLMAP_ENFORCE_ALLOWLIST=false (only with written authorization)."
            )
        result: RunResult
        try:
            result = self.runner.run(
                spec,
                flags or [],
                run_label=action,
                timeout=timeout,
                emit_report=emit_report,
                warnings=guard.warnings,
            )
            envelope = parser.analyze(result, target_desc=spec.__dict__)
        except ToolError:
            raise
        except Exception as exc:
            # A broken subprocess/report must return a tool result, not kill
            # the stdio session.
            return {
                "ok": False,
                "action": action,
                "target": spec.__dict__,
                "error": f"{type(exc).__name__}: {exc}",
                "warnings": guard.warnings,
            }
        envelope["action"] = action
        envelope["authorization"] = {
            "enforced_allowlist": self.settings.enforce_allowlist,
            "allowed_targets": list(self.settings.allowed_targets),
            "host": guard.host,
        }
        return envelope
