"""sqlmap-mcp: Model Context Protocol server exposing the full sqlmap feature set.

Tool groups:
  * state     - store/reuse a target specification between calls
  * recon      - version, tamper list, connectivity check
  * scan       - detection scan (SQL + non-SQL injection checks)
  * enumerate  - banner, fingerprint, users/passwords/privileges, dbs/tables/columns,
                 schema, counts, dumps, search, brute-force names, custom SQL
  * gated      - OS commands, file system, Windows registry, UDFs (disabled by default)
  * session    - runs listing, flush, cleanup, config save, raw escape hatch
"""
from __future__ import annotations

import asyncio
import logging
import os
import platform
import re
import sys
from functools import wraps
from importlib import metadata
from pathlib import Path

# Keep FastMCP startup quiet and offline: banner rendering and the update
# check run on the event loop and can add noise or a network stall on stdio.
os.environ.setdefault("FASTMCP_SHOW_CLI_BANNER", "false")
os.environ.setdefault("FASTMCP_CHECK_FOR_UPDATES", "off")

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError

from . import catalog, guards, parser, workflow
from .config import SETTINGS
from .runner import SQLMapRunner, TargetSpec

mcp = FastMCP(
    "sqlmap-mcp",
    instructions=(
        "MCP wrapper for sqlmap (https://github.com/sqlmapproject/sqlmap). "
        "Use sqlmap_set_target once, then call scan/enumeration tools; every call "
        "reuses the per-target sqlmap session. Destructive capabilities (OS commands, "
        "file/registry writes, UDFs, full dumps) are off unless explicitly enabled by "
        "environment variables (SQLMAP_OPEN_MODE=true unlocks all of them for "
        "authorized targets). Only test systems you are authorized to test."
    ),
)
ctx = workflow.ExecutionContext(SETTINGS)
runner = ctx.runner


def mcp_tool(fn):
    """Register a sync tool while executing it off the MCP event loop.

    FastMCP invokes synchronous tool functions inline on the asyncio loop; a
    blocking sqlmap subprocess would then freeze every stdio response and the
    client reports a timeout/hang. The wrapper runs the original function in a
    worker thread; ``functools.wraps`` preserves the signature/JSON schema that
    clients use to build arguments.
    """

    @mcp.tool()
    @wraps(fn)
    async def _tool(**kwargs):
        return await asyncio.to_thread(fn, **kwargs)

    return _tool


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _masked_spec(spec: TargetSpec | None) -> dict:
    if spec is None:
        return {"stored": False}
    data = spec.__dict__.copy()
    for key in ("auth_cred", "proxy_cred"):
        if data.get(key):
            data[key] = "***"
    data["stored"] = True
    data["target_key"] = spec.key()
    return data


def _run_basic(flags: list[str], *, action: str, emit_report: bool = True,
               timeout: int | None = None) -> dict:
    return ctx.execute(action=action, flags=flags, emit_report=emit_report, timeout=timeout)


# ---------------------------------------------------------------------------
# 1. target state
# ---------------------------------------------------------------------------
@mcp_tool
def sqlmap_set_target(
    url: str | None = None,
    data: str | None = None,
    method: str | None = None,
    headers: list[str] | None = None,
    cookies: str | None = None,
    user_agent: str | None = None,
    referer: str | None = None,
    host: str | None = None,
    auth_type: str | None = None,
    auth_cred: str | None = None,
    proxy: str | None = None,
    proxy_cred: str | None = None,
    request_file: str | None = None,
    logfile: str | None = None,
    bulkfile: str | None = None,
    dork: str | None = None,
    openapi: str | None = None,
    openapi_base: str | None = None,
    openapi_tags: list[str] | None = None,
    safe_url: str | None = None,
    csrf_token: str | None = None,
    csrf_url: str | None = None,
    delay: float | None = None,
    timeout: float | None = None,
    retries: int | None = None,
    force_ssl: bool = False,
    random_agent: bool = False,
    mobile: bool = False,
    ignore_proxy: bool = False,
    ignore_redirects: bool = False,
    crawl: int | None = None,
    crawl_exclude: str | None = None,
    forms: bool = False,
    scope: str | None = None,
) -> dict:
    """Store the target specification reused by subsequent scan/enumeration tools.

    Provide any one target source: ``url``, ``request_file`` (-r), ``logfile`` (-l),
    ``bulkfile`` (-m), ``dork`` (-g), ``direct`` connection string, or ``openapi``
    spec. HTTP tuning (headers, cookies, auth, proxy, CSRF, crawl) applies to scans.
    """
    spec = workflow.set_target({
        "url": url, "data": data, "method": method, "headers": headers,
        "cookies": cookies, "user_agent": user_agent, "referer": referer, "host": host,
        "auth_type": auth_type, "auth_cred": auth_cred, "proxy": proxy,
        "proxy_cred": proxy_cred, "request_file": request_file, "logfile": logfile,
        "bulkfile": bulkfile, "dork": dork, "openapi": openapi,
        "openapi_base": openapi_base, "openapi_tags": openapi_tags,
        "safe_url": safe_url, "csrf_token": csrf_token, "csrf_url": csrf_url,
        "delay": delay, "timeout": timeout, "retries": retries, "force_ssl": force_ssl,
        "random_agent": random_agent, "mobile": mobile, "ignore_proxy": ignore_proxy,
        "ignore_redirects": ignore_redirects, "crawl": crawl,
        "crawl_exclude": crawl_exclude, "forms": forms, "scope": scope,
    })
    guard = guards.check_target(SETTINGS, spec.__dict__)
    return {
        "stored_target": _masked_spec(spec),
        "authorization": {
            "host": guard.host,
            "allowed": guard.allowed,
            "warnings": guard.warnings,
            "reasons": guard.reasons,
        },
    }


@mcp_tool
def sqlmap_get_target() -> dict:
    """Return the currently stored target specification (credentials masked)."""
    return _masked_spec(workflow.get_target())


@mcp_tool
def sqlmap_clear_target() -> dict:
    """Remove the stored target specification."""
    workflow.clear_target()
    return {"cleared": True}


# ---------------------------------------------------------------------------
# 2. recon / environment
# ---------------------------------------------------------------------------
@mcp_tool
def sqlmap_info() -> dict:
    """Server configuration, guard status and resolved sqlmap location."""
    return {
        "server": "sqlmap-mcp 1.0.0",
        "sqlmap_command": runner.settings.sqlmap_command,
        "sqlmap_working_dir": str(runner.settings.sqlmap_working_dir),
        "output_dir": str(SETTINGS.output_dir),
        "reports_dir": str(SETTINGS.reports_dir),
        "guards": {
            "open_mode": SETTINGS.open_mode,
            "enforce_allowlist": SETTINGS.enforce_allowlist,
            "allowed_targets": list(SETTINGS.allowed_targets),
            "enable_os_cmd": SETTINGS.enable_os_cmd,
            "enable_file_access": SETTINGS.enable_file_access,
            "enable_registry": SETTINGS.enable_registry,
            "enable_udf": SETTINGS.enable_udf,
            "enable_dump_all": SETTINGS.enable_dump_all,
            "enable_purge": SETTINGS.enable_purge,
        },
        "defaults": {
            "level": SETTINGS.default_level,
            "risk": SETTINGS.default_risk,
            "threads": SETTINGS.default_threads,
            "max_run_seconds": SETTINGS.max_run_seconds,
        },
        "legal_notice": guards.LEGAL_NOTICE,
    }


@mcp_tool
def sqlmap_version() -> dict:
    """Print the underlying sqlmap version string."""
    try:
        result = runner.run(None, ["--version"], run_label="version", emit_report=False)
        return {"stdout": result.stdout.strip(), "returncode": result.returncode}
    except Exception as exc:  # never tear down the MCP session on a launch failure
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


@mcp_tool
def sqlmap_list_tampers() -> dict:
    """List every available sqlmap tamper script with its description."""
    try:
        result = runner.run(None, ["--list-tampers"], run_label="tampers", emit_report=False)
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "tampers": []}
    scripts = []
    for line in result.stdout.splitlines():
        line = line.strip()
        m = re.match(r"^\*\s+([\w.-]+\.py)\s*-\s*(.+)$", line)
        if m:
            scripts.append({"script": m.group(1), "description": m.group(2).strip()})
    return {"count": len(scripts), "tampers": scripts}


@mcp_tool
def sqlmap_check_internet() -> dict:
    """Verify outbound Internet connectivity before assessing a remote target."""
    return _run_basic(["--check-internet"], action="check-internet")


# ---------------------------------------------------------------------------
# 3. scan
# ---------------------------------------------------------------------------
@mcp_tool
def sqlmap_scan(
    target: dict | None = None,
    level: int | None = None,
    risk: int | None = None,
    technique: str | None = None,
    dbms: str | None = None,
    force_os: str | None = None,
    dbms_cred: str | None = None,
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
    non_sql: list[str] | None = None,
    extra_flags: list[str] | None = None,
    timeout: int | None = None,
) -> dict:
    """Run a detection scan (sqlmap detection + fingerprint phase).

    ``level`` 1-5 (default 1) and ``risk`` 1-3 (default 1) control payload depth.
    ``technique`` defaults to BEUSTQ (B boolean, E error, U union, S stacked,
    T time, Q query). ``non_sql`` may include: graphql, hql, jwt, ldap, nosql,
    odata, sparql, ssti, xpath, xslt, xxe. Returns vulnerable parameters, DBMS
    fingerprint and web technologies, plus the structured report path.
    """
    flags = workflow.build_scan_flags(
        level=level if level is not None else SETTINGS.default_level,
        risk=risk if risk is not None else SETTINGS.default_risk,
        technique=technique, dbms=dbms, force_os=force_os, dbms_cred=dbms_cred,
        threads=threads, test_parameters=test_parameters,
        skip_parameters=skip_parameters, param_exclude=param_exclude, tamper=tamper,
        prefix=prefix, suffix=suffix, smart=smart, crawl=crawl,
        crawl_exclude=crawl_exclude, forms=forms, time_sec=time_sec,
        union_cols=union_cols, union_char=union_char, dns_domain=dns_domain,
        second_url=second_url, non_sql=non_sql, extra=extra_flags,
    )
    return ctx.execute(action="scan", target=target, flags=flags, timeout=timeout)


# ---------------------------------------------------------------------------
# 4. enumeration
# ---------------------------------------------------------------------------
@mcp_tool
def sqlmap_banner(target: dict | None = None, fingerprint: bool = True) -> dict:
    """Retrieve the DBMS banner; optionally run the extensive fingerprint (-f)."""
    flags = ["--banner"] + (["--fingerprint"] if fingerprint else [])
    return ctx.execute(action="banner", target=target, flags=flags)


@mcp_tool
def sqlmap_fingerprint(target: dict | None = None) -> dict:
    """Extensive back-end DBMS version fingerprint."""
    return ctx.execute(action="fingerprint", target=target, flags=["--fingerprint"])


@mcp_tool
def sqlmap_current_user(target: dict | None = None) -> dict:
    """Retrieve the DBMS current user name."""
    return ctx.execute(action="current-user", target=target, flags=["--current-user"])


@mcp_tool
def sqlmap_current_db(target: dict | None = None) -> dict:
    """Retrieve the current database name."""
    return ctx.execute(action="current-db", target=target, flags=["--current-db"])


@mcp_tool
def sqlmap_hostname(target: dict | None = None) -> dict:
    """Retrieve the database server hostname."""
    return ctx.execute(action="hostname", target=target, flags=["--hostname"])


@mcp_tool
def sqlmap_is_dba(target: dict | None = None) -> dict:
    """Report whether the current database user has DBA privileges."""
    return ctx.execute(action="is-dba", target=target, flags=["--is-dba"])


@mcp_tool
def sqlmap_users(target: dict | None = None, with_privileges: bool = False) -> dict:
    """Enumerate database users; optionally their privileges (--privileges)."""
    flags = ["--users"] + (["--privileges"] if with_privileges else [])
    return ctx.execute(action="users", target=target, flags=flags)


@mcp_tool
def sqlmap_passwords(target: dict | None = None) -> dict:
    """Enumerate DBMS users' password hashes."""
    return ctx.execute(action="passwords", target=target, flags=["--passwords"])


@mcp_tool
def sqlmap_privileges(target: dict | None = None, user: str | None = None) -> dict:
    """Enumerate privileges of all users, or of one user (-U)."""
    flags = ["--privileges"]
    if user:
        flags += ["-U", user]
    return ctx.execute(action="privileges", target=target, flags=flags)


@mcp_tool
def sqlmap_roles(target: dict | None = None, user: str | None = None) -> dict:
    """Enumerate roles of all users, or of one user (-U)."""
    flags = ["--roles"]
    if user:
        flags += ["-U", user]
    return ctx.execute(action="roles", target=target, flags=flags)


@mcp_tool
def sqlmap_links(target: dict | None = None) -> dict:
    """Enumerate database server links (dblinks, e.g. Oracle/MSSQL linked servers)."""
    return ctx.execute(action="links", target=target, flags=["--links"])


@mcp_tool
def sqlmap_dbs(target: dict | None = None, exclude_system_databases: bool = False) -> dict:
    """Enumerate accessible databases (--dbs)."""
    flags = ["--dbs"] + (["--exclude-sysdbs"] if exclude_system_databases else [])
    return ctx.execute(action="dbs", target=target, flags=flags)


@mcp_tool
def sqlmap_tables(
    target: dict | None = None,
    database: str | None = None,
    exclude_system_databases: bool = False,
    brute_common_names: bool = False,
) -> dict:
    """Enumerate tables; scope with ``database`` (-D), optionally brute-force common names."""
    flags = ["--tables"]
    if database:
        flags += ["-D", database]
    if exclude_system_databases:
        flags.append("--exclude-sysdbs")
    if brute_common_names:
        flags.append("--common-tables")
    return ctx.execute(action="tables", target=target, flags=flags)


@mcp_tool
def sqlmap_columns(
    target: dict | None = None,
    database: str | None = None,
    table: str | None = None,
    brute_common_names: bool = False,
) -> dict:
    """Enumerate columns of a table (-D db -T table); optionally brute-force common names."""
    flags = ["--columns"]
    if database:
        flags += ["-D", database]
    if table:
        flags += ["-T", table]
    if brute_common_names:
        flags.append("--common-columns")
    return ctx.execute(action="columns", target=target, flags=flags)


@mcp_tool
def sqlmap_schema(target: dict | None = None, database: str | None = None,
                  exclude_system_databases: bool = False) -> dict:
    """Enumerate the full database schema."""
    flags = ["--schema"]
    if database:
        flags += ["-D", database]
    if exclude_system_databases:
        flags.append("--exclude-sysdbs")
    return ctx.execute(action="schema", target=target, flags=flags)


@mcp_tool
def sqlmap_count(target: dict | None = None, database: str | None = None,
                 table: str | None = None) -> dict:
    """Retrieve row counts for table(s)."""
    flags = ["--count"]
    if database:
        flags += ["-D", database]
    if table:
        flags += ["-T", table]
    return ctx.execute(action="count", target=target, flags=flags)


@mcp_tool
def sqlmap_dump_table(
    target: dict | None = None,
    database: str | None = None,
    table: str | None = None,
    columns: list[str] | None = None,
    where: str | None = None,
    start: int | None = None,
    stop: int | None = None,
    dump_format: str = "jsonl",
    dump_file: str | None = None,
) -> dict:
    """Dump rows of one table (--dump). Use start/stop or ``where`` to limit the volume.

    dump_format: csv (sqlmap default), jsonl, html, sqlite. Rows are also returned
    in the structured report when available; raw files land under the target output dir.
    """
    if dump_format not in {"csv", "jsonl", "html", "sqlite"}:
        raise ToolError("dump_format must be one of: csv, jsonl, html, sqlite")
    flags = ["--dump", f"--dump-format={dump_format}"]
    if database:
        flags += ["-D", database]
    if table:
        flags += ["-T", table]
    for column in columns or []:
        flags += ["-C", column]
    if where:
        flags += ["--where", where]
    if start is not None:
        flags += ["--start", str(start)]
    if stop is not None:
        flags += ["--stop", str(stop)]
    if dump_file:
        flags += ["--dump-file", dump_file]
    return ctx.execute(action="dump-table", target=target, flags=flags)


@mcp_tool
def sqlmap_dump_all(target: dict | None = None, exclude_system_databases: bool = True) -> dict:
    """Dump every user table (--dump-all). Gated behind SQLMAP_ENABLE_DUMP_ALL."""
    guards.require_gate(SETTINGS, "dump_all", "full database dump (--dump-all)")
    flags = ["--dump-all"]
    if exclude_system_databases:
        flags.append("--exclude-sysdbs")
    return ctx.execute(action="dump-all", target=target, flags=flags)


@mcp_tool
def sqlmap_search(
    target: dict | None = None,
    what: str = "tables",
    keyword: str = "",
    database: str | None = None,
) -> dict:
    """Search databases/tables/columns by name (--search).

    ``what``: 'tables' (-T keyword), 'columns' (-C keyword) or 'databases' (-D keyword).
    """
    if not keyword:
        raise ToolError("keyword is required")
    flags = ["--search"]
    if what == "tables":
        flags += ["-T", keyword]
        if database:
            flags += ["-D", database]
    elif what == "columns":
        flags += ["-C", keyword]
        if database:
            flags += ["-D", database]
    elif what == "databases":
        flags += ["-D", keyword]
    else:
        raise ToolError("what must be one of: tables, columns, databases")
    return ctx.execute(action="search", target=target, flags=flags)


@mcp_tool
def sqlmap_common_tables(target: dict | None = None, database: str | None = None) -> dict:
    """Brute-force common table names (--common-tables)."""
    flags = ["--common-tables"]
    if database:
        flags += ["-D", database]
    return ctx.execute(action="common-tables", target=target, flags=flags)


@mcp_tool
def sqlmap_common_columns(target: dict | None = None, database: str | None = None,
                          table: str | None = None) -> dict:
    """Brute-force common column names (--common-columns)."""
    flags = ["--common-columns"]
    if database:
        flags += ["-D", database]
    if table:
        flags += ["-T", table]
    return ctx.execute(action="common-columns", target=target, flags=flags)


@mcp_tool
def sqlmap_common_files(target: dict | None = None) -> dict:
    """Probe for common files under the web root (--common-files)."""
    return ctx.execute(action="common-files", target=target, flags=["--common-files"])


@mcp_tool
def sqlmap_sql_query(target: dict | None = None, query: str = "") -> dict:
    """Execute one arbitrary SQL statement through the injection (--sql-query)."""
    if not query.strip():
        raise ToolError("query must be a non-empty SQL statement")
    return ctx.execute(action="sql-query", target=target, flags=["--sql-query", query])


@mcp_tool
def sqlmap_sql_file(target: dict | None = None, path: str = "") -> dict:
    """Execute SQL statements read from a local file (--sql-file)."""
    if not path:
        raise ToolError("path to the SQL file is required")
    return ctx.execute(action="sql-file", target=target, flags=["--sql-file", path])


@mcp_tool
def sqlmap_statements(target: dict | None = None) -> dict:
    """Retrieve SQL statements currently running on the back-end DBMS."""
    return ctx.execute(action="statements", target=target, flags=["--statements"])


@mcp_tool
def sqlmap_procs(target: dict | None = None) -> dict:
    """Retrieve stored procedures and functions with their source."""
    return ctx.execute(action="procs", target=target, flags=["--procs"])


@mcp_tool
def sqlmap_audit(target: dict | None = None) -> dict:
    """Audit the DBMS security configuration and capabilities (--audit)."""
    return ctx.execute(action="audit", target=target, flags=["--audit"])


# ---------------------------------------------------------------------------
# 5. gated capabilities (disabled by default)
# ---------------------------------------------------------------------------
@mcp_tool
def sqlmap_os_cmd(target: dict | None = None, command: str = "") -> dict:
    """Execute a single operating-system command on the DBMS host (--os-cmd).

    Gated: requires SQLMAP_ENABLE_OS_CMD=true. Only run against authorized targets.
    """
    guards.require_gate(SETTINGS, "os", "operating-system command execution (--os-cmd)")
    if not command.strip():
        raise ToolError("command must be non-empty")
    return ctx.execute(action="os-cmd", target=target, flags=["--os-cmd", command])


@mcp_tool
def sqlmap_file_read(target: dict | None = None, remote_path: str = "") -> dict:
    """Read a file from the back-end DBMS host file system (--file-read). Gated: SQLMAP_ENABLE_FILE_ACCESS."""
    guards.require_gate(SETTINGS, "file", "back-end file read (--file-read)")
    return ctx.execute(action="file-read", target=target, flags=["--file-read", remote_path])


@mcp_tool
def sqlmap_file_write(target: dict | None = None, local_path: str = "", remote_path: str = "") -> dict:
    """Write a local file onto the back-end file system (--file-write/--file-dest). Gated: SQLMAP_ENABLE_FILE_ACCESS."""
    guards.require_gate(SETTINGS, "file", "back-end file write (--file-write)")
    if not Path(local_path).exists():
        raise ToolError(f"local file does not exist: {local_path}")
    return ctx.execute(
        action="file-write", target=target,
        flags=["--file-write", local_path, "--file-dest", remote_path],
    )


@mcp_tool
def sqlmap_reg_read(target: dict | None = None, key: str = "", value: str = "") -> dict:
    """Read a Windows registry value on a Windows target (--reg-read). Gated: SQLMAP_ENABLE_REGISTRY."""
    guards.require_gate(SETTINGS, "registry", "Windows registry read (--reg-read)")
    flags = ["--reg-read", "--reg-key", key, "--reg-value", value]
    return ctx.execute(action="reg-read", target=target, flags=flags)


@mcp_tool
def sqlmap_reg_add(target: dict | None = None, key: str = "", value: str = "",
                   data: str = "", reg_type: str = "REG_SZ") -> dict:
    """Write a Windows registry value (--reg-add). Gated: SQLMAP_ENABLE_REGISTRY."""
    guards.require_gate(SETTINGS, "registry", "Windows registry write (--reg-add)")
    flags = ["--reg-add", "--reg-key", key, "--reg-value", value,
             "--reg-data", data, "--reg-type", reg_type]
    return ctx.execute(action="reg-add", target=target, flags=flags)


@mcp_tool
def sqlmap_reg_del(target: dict | None = None, key: str = "", value: str = "") -> dict:
    """Delete a Windows registry value (--reg-del). Gated: SQLMAP_ENABLE_REGISTRY."""
    guards.require_gate(SETTINGS, "registry", "Windows registry delete (--reg-del)")
    flags = ["--reg-del", "--reg-key", key, "--reg-value", value]
    return ctx.execute(action="reg-del", target=target, flags=flags)


@mcp_tool
def sqlmap_udf_inject(target: dict | None = None, shared_lib: str = "") -> dict:
    """Inject a custom user-defined function library (--udf-inject). Gated: SQLMAP_ENABLE_UDF."""
    guards.require_gate(SETTINGS, "udf", "custom UDF injection (--udf-inject)")
    return ctx.execute(action="udf-inject", target=target,
                       flags=["--udf-inject", "--shared-lib", shared_lib])


# ---------------------------------------------------------------------------
# 6. session management and raw escape hatch
# ---------------------------------------------------------------------------
@mcp_tool
def sqlmap_list_runs() -> dict:
    """List per-target output directories, session databases and report files."""
    runs = parser.list_runs(SETTINGS.output_dir, SETTINGS.reports_dir)
    reports = sorted(SETTINGS.reports_dir.glob("*.json"),
                      key=lambda p: p.stat().st_mtime, reverse=True)
    return {
        "runs": runs,
        "recent_reports": [str(p) for p in reports[:20]],
    }


@mcp_tool
def sqlmap_flush_session(target: dict | None = None) -> dict:
    """Delete cached session data for the target (--flush-session) before a fresh scan."""
    return ctx.execute(action="flush-session", target=target, flags=["--flush-session"])


@mcp_tool
def sqlmap_cleanup(target: dict | None = None) -> dict:
    """Remove sqlmap-created UDFs/tables left on the DBMS (--cleanup)."""
    return ctx.execute(action="cleanup", target=target, flags=["--cleanup"])


@mcp_tool
def sqlmap_purge() -> dict:
    """Purge all local sqlmap data stored under this server's data directory.

    Gated: requires SQLMAP_ALLOW_PURGE=true. Does not touch anything on targets.
    """
    if not SETTINGS.enable_purge:
        raise ToolError("Blocked: set SQLMAP_ALLOW_PURGE=true to allow local data purging.")
    result = runner.run(None, ["--purge"], run_label="purge", emit_report=False)
    return {"stdout_tail": "\n".join(result.stdout.splitlines()[-30:]),
            "returncode": result.returncode}


@mcp_tool
def sqlmap_save_config(path: str, target: dict | None = None) -> dict:
    """Save the effective options to a sqlmap INI configuration file (--save)."""
    return ctx.execute(action="save-config", target=target, flags=["--save", path])


@mcp_tool
def sqlmap_run_raw(flags: list[str], target: dict | None = None,
                   description: str | None = None, timeout: int | None = None) -> dict:
    """Advanced escape hatch: pass arbitrary validated sqlmap flags.

    Interactive UI flags (--shell/--tui/--wizard/--os-shell/--os-pwn/--gui),
    destructive maintenance flags and gated flags (OS, file, registry, UDF,
    dump-all) are blocked unless their environment switch is on. Unknown flags
    pass through with a warning. Target flags (url/data/headers/proxy/...) still
    come from ``target`` or the stored target; use dedicated tools for those.
    """
    clean, warnings = guards.validate_raw_flags(SETTINGS, flags)
    envelope = ctx.execute(action="raw", target=target, flags=clean, timeout=timeout)
    envelope["raw_warnings"] = warnings
    envelope["description"] = description
    return envelope


# ---------------------------------------------------------------------------
# resources
# ---------------------------------------------------------------------------
@mcp.resource("sqlmap://catalog")
def catalog_resource() -> str:
    """JSON overview of every option group and flag in the bundled sqlmap catalog."""
    import json
    return json.dumps({
        "groups": {name: {"title": meta["title"], "option_count": len(meta["options"])}
                   for name, meta in catalog.GROUPS.items()},
    }, indent=2)


@mcp.resource("sqlmap://options/{group}")
def option_resource(group: str) -> str:
    """Markdown table of one option group (target, request, injection, detection, ...)."""
    if group not in catalog.GROUPS:
        available = ", ".join(catalog.GROUPS)
        return f"Unknown group '{group}'. Available: {available}"
    meta = catalog.GROUPS[group]
    lines = [f"## {meta['title']}", "", "| Flag | Short | Kind | Gate/Blocked | Description |",
             "|---|---|---|---|---|"]
    for opt in meta["options"]:
        gate = opt.get("gate") or opt.get("blocked") or ""
        lines.append(
            f"| `{opt['flag']}` | {opt.get('short', '')} | {opt['kind']} | {gate} | {opt['description']} |"
        )
    return "\n".join(lines)


@mcp.resource("sqlmap://tampers")
async def tamper_resource() -> str:
    """Dynamic list of available tamper scripts (runs --list-tampers once per process)."""

    def _build() -> str:
        result = runner.run(None, ["--list-tampers"], run_label="resource-tampers", emit_report=False)
        lines = ["# Available tamper scripts", ""]
        for line in result.stdout.splitlines():
            m = re.match(r"^\*\s+([\w.-]+\.py)\s*-\s*(.+)$", line.strip())
            if m:
                lines.append(f"- **{m.group(1)}** — {m.group(2).strip()}")
        return "\n".join(lines)

    return await asyncio.to_thread(_build)


@mcp.resource("sqlmap://runs")
def runs_resource() -> str:
    """JSON summary of all recorded scan sessions and report files."""
    import json
    return json.dumps(parser.list_runs(SETTINGS.output_dir, SETTINGS.reports_dir),
                      indent=2, default=str)


# ---------------------------------------------------------------------------
# prompts (guided workflows for agents)
# ---------------------------------------------------------------------------
@mcp.prompt()
def authorized_workflow() -> str:
    """Guided authorization-first penetration-testing workflow with sqlmap."""
    return (
        "You are driving sqlmap through its MCP server. Follow this order and "
        "respect the guardrails.\n\n"
        "0. Authorization: before any scan, confirm in writing that the operator "
        "owns the target or has explicit test permission. Check `sqlmap_info` for "
        "the allowlist and enabled gates; only use gated tools when their switch "
        "is on and the target scope covers the action.\n\n"
        "1. Target: call `sqlmap_set_target` with the URL/raw request and all "
        "required headers, cookies, auth and proxy settings. Prefer `-r` raw "
        "request files for authenticated, token-protected endpoints.\n\n"
        "2. Light scan: `sqlmap_scan` with level=1, risk=1, technique=BEUSTQ. "
        "Review `vulnerable_parameters` and `dbms_fingerprint`. If nothing shows, "
        "retry with level=2, then level=3 (risk=2 only on authorized targets); "
        "add `forms=true` and a small `crawl` depth when entry points may be "
        "hidden in forms/linked pages. Add `tamper` scripts if a WAF blocks "
        "requests; consult the `sqlmap://tampers` resource.\n\n"
        "3. Fingerprint & basics: `sqlmap_banner`, `sqlmap_fingerprint`, "
        "`sqlmap_current_user`, `sqlmap_current_db`, `sqlmap_is_dba`.\n\n"
        "4. Enumerate structure: `sqlmap_dbs` → `sqlmap_tables(database=...)` → "
        "`sqlmap_columns(database=..., table=...)`. Use `sqlmap_search` and the "
        "common-name brute force tools when the schema is large or hidden.\n\n"
        "5. Extract data surgically: `sqlmap_dump_table` with `columns`, `where`, "
        "`start`/`stop` limits. Never call `sqlmap_dump_all` unless explicitly "
        "in scope and `SQLMAP_ENABLE_DUMP_ALL=true`. Run `sqlmap_sql_query` for "
        "specific selects rather than broad dumps.\n\n"
        "6. Post-test: `sqlmap_cleanup` to remove injected artifacts; summarize "
        "vulnerable parameters, techniques, DBMS version, and evidence payloads. "
        "Store report paths from each envelope for the final report.\n\n"
        "Safety: OS commands, file reads/writes, registry operations and UDF "
        "injection are off by default and require both an env switch and written "
        "authorization for that exact action. Interactive sqlmap interfaces "
        "(`--shell`, `--os-shell`, `--tui`, `--wizard`) are unavailable; use the "
        "non-interactive MCP tools instead."
    )


@mcp.prompt()
def scan_target(url: str, objective: str = "") -> str:
    """Prepare a structured scan plan for one URL or raw request."""
    return (
        f"Plan a sqlmap MCP scan for target: {url}\n"
        f"Objective: {objective or 'detect exploitable SQL injection points and fingerprint the back-end DBMS.'}\n\n"
        "Required steps:\n"
        "1. `sqlmap_set_target` with this URL; supply cookies/headers/auth when "
        "the endpoint requires a session.\n"
        "2. `sqlmap_scan(level=1, risk=1)`; inspect vulnerable parameters and "
        "techniques (B/E/U/S/T/Q).\n"
        "3. On positive findings: `sqlmap_banner(fingerprint=true)`, "
        "`sqlmap_current_user`, `sqlmap_current_db`, `sqlmap_is_dba`.\n"
        "4. Report: vulnerable parameter + place, injection title/vector/payload, "
        "DBMS and version, web technologies, and the report_json path from the "
        "envelope. Do not dump data unless the objective explicitly requests it."
    )


@mcp.prompt()
def enumerate_database(database: str) -> str:
    """Guided schema enumeration plan for one database."""
    return (
        f"Enumerate database `{database}` through the sqlmap MCP server after a "
        "vulnerable parameter has been confirmed.\n\n"
        "Sequence:\n"
        "1. `sqlmap_tables(database=\"%s\")`; add `exclude_system_databases=true` "
        "unless system tables are in scope.\n"
        "2. For each table of interest: `sqlmap_columns(database=\"%s\", table=...)`.\n"
        "3. `sqlmap_count(database=..., table=...)` to size tables before extraction.\n"
        "4. `sqlmap_dump_table(database=..., table=..., columns=..., start=1, stop=50)` "
        "for a bounded sample; use `where` filters to select relevant rows.\n"
        "5. `sqlmap_common_tables(database=...)` / `sqlmap_common_columns(...)` if "
        "the main listing misses tables, and `sqlmap_search(what=\"columns\", keyword=...)` "
        "for sensitive-name lookups (e.g. password, token, email).\n"
        "6. Record every report_json path and dump_files entry for the deliverable.\n\n"
        "Do not use `sqlmap_dump_all`; extract only the rows the engagement scope allows."
        % (database, database)
    )


def _configure_logging() -> Path:
    """Mirror server logs to data/server.log so Windows clients that hide
    stderr still leave a diagnosable trace."""
    log_path = SETTINGS.data_dir / "server.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    if not any(getattr(h, "_sqlmap_file_handler", False) for h in root.handlers):
        handler = logging.FileHandler(log_path, encoding="utf-8")
        handler._sqlmap_file_handler = True  # type: ignore[attr-defined]
        handler.setFormatter(formatter)
        root.addHandler(handler)
    return log_path


def self_check() -> int:
    """Offline diagnostics: dependency versions, sqlmap resolution, --version."""
    print("== sqlmap-mcp self check ==")
    print("python:", sys.version.replace("\n", " "))
    print("platform:", platform.platform())
    for pkg in ("fastmcp", "mcp", "anyio", "pydantic"):
        try:
            print(f"{pkg}: {metadata.version(pkg)}")
        except metadata.PackageNotFoundError:
            print(f"{pkg}: MISSING - run: pip install -r requirements.txt")
    print("sqlmap_command:", SETTINGS.sqlmap_command)
    print("sqlmap_working_dir:", SETTINGS.sqlmap_working_dir)
    print("data_dir:", SETTINGS.data_dir)
    print("allowlist_enforced:", SETTINGS.enforce_allowlist,
          "allowed_targets:", list(SETTINGS.allowed_targets))
    try:
        result = runner.run(None, ["--version"], run_label="self-check", emit_report=False)
        print("sqlmap rc:", result.returncode)
        head = result.stdout.strip().splitlines()
        print("sqlmap version:", head[0] if head else "(no output)")
        if result.returncode != 0:
            print("sqlmap output tail:\n" + "\n".join(result.stdout.splitlines()[-25:]))
            return 1
    except Exception as exc:
        print("sqlmap launch FAILED:", type(exc).__name__, exc)
        return 1
    print("OK: server environment healthy.")
    return 0


def run() -> None:
    if "--self-check" in sys.argv:
        raise SystemExit(self_check())
    log_path = _configure_logging()
    logging.getLogger("sqlmap-mcp").info("starting stdio server; log=%s", log_path)
    try:
        # banner disabled: console art on stderr can disrupt Windows stdio clients
        mcp.run(show_banner=False)
    except BaseException:
        logging.getLogger("sqlmap-mcp").exception("server process crashed")
        raise


if __name__ == "__main__":
    run()
