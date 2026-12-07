"""Authorization and capability guards for sqlmap-mcp.

sqlmap is a dual-use penetration-testing tool. Every MCP operation runs through
two layers before launching sqlmap:

1. Target authorization - an allowlist (``SQLMAP_ALLOWED_TARGETS``) that either
   enforces (``SQLMAP_ENFORCE_ALLOWLIST=true``) or warns (default) on hosts
   outside the list.
2. Capability gates - destructive/impactive features (OS commands, file system
   access, registry writes, UDFs, full dumps) are disabled by default and only
   enabled through explicit environment variables.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from fastmcp.exceptions import ToolError

from . import catalog
from .config import Settings

LEGAL_NOTICE = (
    "Authorized-use reminder: sqlmap must only be run against systems you own "
    "or have explicit, written permission to test. Unauthorized attacking of "
    "third-party systems is illegal in most jurisdictions."
)

# Flags the MCP server injects itself; user-provided occurrences are stripped
# so a caller cannot override batching/output management.
MANAGED_FLAGS = {
    "--batch",
    "--disable-coloring",
    "--output-dir",
    "--report-json",
    "--answers",
}


@dataclass
class GuardResult:
    allowed: bool
    host: str
    warnings: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


def extract_host(target: dict | str | None) -> str:
    """Best-effort host extraction from a target spec.

    Accepts a URL string, a target dict (with url/direct/request_file/logfile/
    bulkfile/openapi keys), or None. File-based specs return '' (no host to
    check) and are subject to a generic warning instead of host matching.
    """
    if target is None:
        return ""
    if isinstance(target, str):
        candidate = target
    else:
        candidate = (
            target.get("url")
            or target.get("direct")
            or target.get("openapi")
            or target.get("proxy")
            or ""
        )
    if not candidate:
        return ""
    # direct DB connection strings look like mysql://user:pass@host:3306/db
    parsed = urlparse(candidate if "://" in candidate else "http://" + candidate)
    host = (parsed.hostname or "").lower()
    return host


def check_target(settings: Settings, target: dict | str | None) -> GuardResult:
    host = extract_host(target)
    warnings: list[str] = [LEGAL_NOTICE]
    reasons: list[str] = []

    if not settings.allowed_targets:
        warnings.append(
            "SQLMAP_ALLOWED_TARGETS is empty: no host allowlist configured. "
            "Confirm written authorization for the target before relying on results."
        )
        return GuardResult(allowed=True, host=host, warnings=warnings, reasons=reasons)

    if not host:
        warnings.append(
            "File-based target (request/log/bulk spec) cannot be matched against "
            "the allowlist; verify the hosts referenced inside it."
        )
        return GuardResult(allowed=not settings.enforce_allowlist, host=host,
                            warnings=warnings, reasons=reasons)

    matched = any(pattern in host for pattern in settings.allowed_targets)
    if matched:
        return GuardResult(allowed=True, host=host, warnings=warnings, reasons=reasons)

    reasons.append(
        f"host '{host}' does not match SQLMAP_ALLOWED_TARGETS={settings.allowed_targets!r}"
    )
    if settings.enforce_allowlist:
        return GuardResult(allowed=False, host=host, warnings=warnings, reasons=reasons)
    warnings.append(
        f"Target host '{host}' is outside SQLMAP_ALLOWED_TARGETS; "
        "enforcement is off, but this run should only proceed with explicit authorization."
    )
    return GuardResult(allowed=True, host=host, warnings=warnings, reasons=reasons)


def require_gate(settings: Settings, gate: str, action: str) -> None:
    labels = catalog.GATE_LABELS.get(gate)
    if not labels:
        return
    if getattr(settings, "open_mode", False):
        return
    env_var, label = labels
    enabled = getattr(settings, {
        "os": "enable_os_cmd",
        "file": "enable_file_access",
        "registry": "enable_registry",
        "udf": "enable_udf",
        "dump_all": "enable_dump_all",
    }[gate])
    if enabled:
        return
    raise ToolError(
        f"Blocked: {action} requires {label}, which is disabled by default. "
        f"Set {env_var}=true (and confirm written authorization for the target) "
        "before enabling this capability."
    )


def _base_flag(token: str) -> tuple[str, str | None]:
    token = token.strip()
    if "=" in token:
        base, value = token.split("=", 1)
        return base, value
    return token, None


def validate_raw_flags(settings: Settings, flags: list[str]) -> tuple[list[str], list[str]]:
    """Validate a caller-provided flag list for ``sqlmap_run_raw``.

    Returns (clean_flags, warnings). Raises ToolError on blocked flags or on a
    gated flag whose switch is off. Unknown long flags produce a warning;
    managed flags are dropped (the server owns them).
    """
    clean: list[str] = []
    warnings: list[str] = []
    for raw in flags:
        token = raw.strip()
        if not token:
            continue
        base, value = _base_flag(token)
        if base in MANAGED_FLAGS:
            warnings.append(f"dropped managed flag {base} (controlled by the MCP server)")
            continue
        if base in catalog.FLAG_BLOCKED:
            kind = catalog.FLAG_BLOCKED[base]
            if kind == "interactive":
                # TTY / OOB shells and TUIs cannot run over a stdio agent and
                # would hang the session; they are unavailable in every mode.
                raise ToolError(
                    f"Flag {base} is interactive and cannot run over the MCP stdio "
                    "transport; run sqlmap directly in a terminal instead."
                )
            if not getattr(settings, "open_mode", False):
                raise ToolError(
                    f"Flag {base} ({kind}) is blocked. Set SQLMAP_OPEN_MODE=true "
                    "(authorized targets only) to enable it."
                )
            warnings.append(f"open-mode: passing blocked flag {base} ({kind})")
            clean.append(token)
            continue
        if base in catalog.FLAG_GATE:
            require_gate(settings, catalog.FLAG_GATE[base], f"flag {base}")
        if base not in catalog.KNOWN_FLAGS:
            warnings.append(
                f"flag {base!r} is not in the bundled sqlmap catalog (unknown/newer flag); passed through unchanged"
            )
        # value-bearing short flags such as -u URL appear as separate argv items;
        # we keep the token as-is and let the runner join paired items itself.
        clean.append(token)
    return clean, warnings


def slugify(text: str) -> str:
    text = re.sub(r"[^A-Za-z0-9_.-]+", "-", text.strip()).strip("-")
    return text[:80] or "target"
