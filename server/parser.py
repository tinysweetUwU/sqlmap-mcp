"""Parsing layer: normalize sqlmap's structured JSON report and, as a fallback,
extract key facts from the console output captured on stdout.

Primary source: ``--report-json`` (sqlmap's canonical API-shaped data store).
Fallback: regex against console lines, covering findings that the JSON report
does not carry (non-SQL injection checks, WAF messages, connection errors).
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .runner import RunResult

# CONTENT_TYPE names emitted by sqlmap's report JSON -> result bucket names
TYPE_BUCKET = {
    "TECHNIQUES": "vulnerable_parameters",
    "DBMS_FINGERPRINT": "dbms_fingerprint",
    "BANNER": "banner",
    "CURRENT_USER": "current_user",
    "CURRENT_DB": "current_db",
    "HOSTNAME": "hostname",
    "IS_DBA": "is_dba",
    "USERS": "users",
    "PASSWORDS": "passwords",
    "PRIVILEGES": "privileges",
    "ROLES": "roles",
    "DBS": "dbs",
    "TABLES": "tables",
    "COLUMNS": "columns",
    "SCHEMA": "schema",
    "COUNT": "counts",
    "DUMP_TABLE": "dump_tables",
    "SEARCH": "search",
    "SQL_QUERY": "sql_queries",
    "COMMON_TABLES": "common_tables",
    "COMMON_COLUMNS": "common_columns",
    "FILE_READ": "files_read",
    "FILE_WRITE": "files_written",
    "OS_CMD": "os_commands",
    "REG_READ": "registry_reads",
    "STATEMENTS": "statements",
    "PROCEDURES": "procedures",
    "LINKS": "db_links",
    "AUDIT": "audit",
    "TARGET": "target_info",
}

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_LOG_PREFIX_RE = re.compile(r"^\s*\[[\d: /.\-]+\]\s*\[(?:INFO|WARNING|ERROR|CRITICAL|DEBUG|PAYLOAD)\]\s*")
_BANG_PREFIX_RE = re.compile(r"^\s*\[\!\]\s*")
_INJ_RE = re.compile(
    r"(?im)^\[?[^\n\]]*\]?\s*"
    r"(?P<place>GET|POST|PUT|HEAD|Cookie|JSON|SOAP|XML|User-Agent|Referer|Host|HTTP\s*header|Headers?)"
    r"\s+parameter\s+'(?P<param>[^']+)'"
    r"(?:\s+'(?P<title>[^']+)')?\s+"
    r"(?:injection is available|is vulnerable)"
)
_DBMS_RE = re.compile(r"(?im)^back-end DBMS:\s*(?P<value>.+)$")
_FP_RE = re.compile(r"(?im)^back-end DBMS fingerprint:\s*(?P<value>.+)$")
_TECH_RE = re.compile(r"(?im)^web application technology:\s*(?P<value>.+)$")
_HOSTNAME_RE = re.compile(r"(?im)^hostname:\s*(?P<value>.+)$")
_CURUSER_RE = re.compile(r"(?im)^current user:\s*(?P<value>.+)$")
_CURDB_RE = re.compile(r"(?im)^current database:\s*(?P<value>.+)$")
_DBA_RE = re.compile(r"(?im)^current user (?:is|appears to be (?:the )?DBA|has DBA privileges).*$", re.I)
_ERROR_RE = re.compile(r"(?im)^\s*(?:\[[\d: /.\-]+\]\s*)?\[(ERROR|CRITICAL)\]\s*(?P<value>.+)$")
_BANG_RE = re.compile(r"(?im)^\s*(?:\[[\d: /.\-]+\]\s*)?\[\!\]\s*(?P<value>.+)$")


def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text or "")


def _clean_vector(value: Any) -> Any:
    if isinstance(value, list):
        parts = [str(v) for v in value if isinstance(v, str)]
        return " ".join(parts) if parts else value
    return value


def _clean_injection(inj: dict[str, Any]) -> dict[str, Any]:
    techniques: list[dict[str, Any]] = []
    raw_data = inj.get("data")
    if isinstance(raw_data, dict):
        for name, detail in raw_data.items():
            if not isinstance(detail, dict):
                techniques.append({"technique": name, "value": detail})
                continue
            techniques.append({
                "technique": name,
                "title": detail.get("title"),
                "vector": _clean_vector(detail.get("vector")),
                "payload": detail.get("payload"),
                "comment": detail.get("comment"),
            })
    elif isinstance(raw_data, list):
        for detail in raw_data:
            if not isinstance(detail, dict):
                continue
            techniques.append({
                "technique": detail.get("technique"),
                "title": detail.get("title"),
                "vector": _clean_vector(detail.get("vector")),
                "payload": detail.get("payload"),
                "comment": detail.get("comment"),
            })
    return {
        "place": inj.get("place"),
        "parameter": inj.get("parameter"),
        "ptype": inj.get("ptype"),
        "dbms": inj.get("dbms"),
        "dbms_version": inj.get("dbms_version"),
        "notes": inj.get("notes"),
        "techniques": techniques,
    }


def _normalize_dump_table(value: Any) -> dict[str, Any]:
    """Map a raw DUMP_TABLE record onto the API-style shape {db,table,count,columns}."""
    if not isinstance(value, dict):
        return {"raw": value}
    # sqlmap's own sanitized report already uses this exact shape.
    if isinstance(value.get("columns"), dict) and "__infos__" not in value:
        return {
            "db": value.get("db"),
            "table": value.get("table"),
            "count": value.get("count"),
            "columns": value["columns"],
        }
    infos = value.get("__infos__") or {}
    columns: dict[str, list[Any]] = {}
    for name, cell in value.items():
        if name == "__infos__":
            continue
        values = cell.get("values") if isinstance(cell, dict) else cell
        if isinstance(values, (list, tuple)):
            columns[name] = [None if item == " " else item for item in values]
        else:
            columns[name] = values
    return {
        "db": infos.get("db"),
        "table": infos.get("table"),
        "count": infos.get("count"),
        "columns": columns,
    }


def normalize_report(data: dict[str, Any]) -> dict[str, Any]:
    """Flatten one report-JSON object (single target) into result buckets."""
    findings: dict[str, Any] = {bucket: None for bucket in set(TYPE_BUCKET.values())}
    raw: dict[str, Any] = {}
    errors: list[str] = list(data.get("error") or [])

    entries = data.get("data") or []
    for entry in entries:
        type_name = entry.get("type_name")
        value = entry.get("value")
        raw[type_name] = value
        bucket = TYPE_BUCKET.get(type_name)
        if bucket is None:
            continue
        if type_name == "TECHNIQUES":
            items = value if isinstance(value, list) else [value]
            findings[bucket] = [_clean_injection(i) for i in items if isinstance(i, dict)]
        elif type_name == "DUMP_TABLE":
            if not isinstance(findings.get(bucket), list):
                findings[bucket] = []
            findings[bucket].append(_normalize_dump_table(value))
        elif findings[bucket] is None:
            findings[bucket] = value
        elif isinstance(findings[bucket], list) and isinstance(value, list):
            findings[bucket].extend(value)
        else:
            findings[bucket] = value

    findings["raw"] = raw
    findings["report_errors"] = errors
    return findings


def load_report(path: Path | None) -> dict[str, Any] | None:
    if not path or not Path(path).exists():
        return None
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if "targets" in data:
        merged: dict[str, Any] = {"raw": {}, "report_errors": []}
        for target in data["targets"]:
            part = normalize_report(target)
            for key, value in part.items():
                if key == "raw":
                    merged["raw"].update(value)
                elif key == "report_errors":
                    merged["report_errors"].extend(value)
                elif isinstance(merged.get(key), list) and isinstance(value, list):
                    merged[key].extend(value)
                else:
                    merged[key] = value
        return merged
    return normalize_report(data)


def _normalize_fact_lines(text: str) -> str:
    """Strip sqlmap log prefixes so fact regexes can anchor at line start."""
    out = []
    for line in text.splitlines():
        line = _LOG_PREFIX_RE.sub("", line)
        out.append(line)
    return "\n".join(out)


def parse_console(stdout: str) -> dict[str, Any]:
    raw = strip_ansi(stdout)
    text = _normalize_fact_lines(raw)
    vulns: list[dict[str, Any]] = []
    for match in _INJ_RE.finditer(text):
        vulns.append({
            "place": match.group("place"),
            "parameter": match.group("param"),
            "title": match.group("title"),
            "source": "console",
        })
    dbms = [m.group("value").strip() for m in _DBMS_RE.finditer(text)]
    fingerprint = [m.group("value").strip() for m in _FP_RE.finditer(text)]
    techs = [m.group("value").strip() for m in _TECH_RE.finditer(text)]
    errors = [m.group("value").strip() for m in _ERROR_RE.finditer(raw)]
    for match in _BANG_RE.finditer(raw):
        line = match.group("value").strip()
        if "legal disclaimer" in line.lower():
            continue
        errors.append(line)
    errors = errors[:20]
    return {
        "vulnerable_parameters_console": vulns,
        "dbms_console": dbms,
        "dbms_fingerprint_console": fingerprint,
        "web_technologies": techs,
        "hostname_console": next((m.group("value").strip() for m in _HOSTNAME_RE.finditer(text)), None),
        "current_user_console": next((m.group("value").strip() for m in _CURUSER_RE.finditer(text)), None),
        "current_db_console": next((m.group("value").strip() for m in _CURDB_RE.finditer(text)), None),
        "is_dba_console": bool(_DBA_RE.search(text)),
        "console_errors": errors,
    }


def _discover_dump_files(output_dir: Path) -> list[str]:
    exts = {".csv", ".jsonl", ".html", ".sqlite", ".db", ".sql"}
    found: list[str] = []
    if not output_dir.exists():
        return found
    for path in sorted(output_dir.rglob("*")):
        if path.is_file() and path.suffix.lower() in exts:
            name = path.name.lower()
            if "dump" in name or path.suffix.lower() in {".csv", ".jsonl", ".html"}:
                found.append(str(path.relative_to(output_dir)))
    return found[:200]


def analyze(result: RunResult, target_desc: dict[str, Any] | None = None) -> dict[str, Any]:
    report = load_report(result.report_path)
    console = parse_console(result.stdout)

    findings: dict[str, Any] = report or {bucket: None for bucket in set(TYPE_BUCKET.values())}
    findings.setdefault("raw", {})
    findings.setdefault("report_errors", [])
    # Fold console facts into buckets when the report has nothing yet
    if not findings.get("dbms_fingerprint") and console["dbms_fingerprint_console"]:
        findings["dbms_fingerprint"] = console["dbms_fingerprint_console"]
    if not findings.get("banner") and console["dbms_console"]:
        findings["banner"] = "; ".join(console["dbms_console"])
    if not findings.get("hostname") and console["hostname_console"]:
        findings["hostname"] = console["hostname_console"]
    if not findings.get("current_user") and console["current_user_console"]:
        findings["current_user"] = console["current_user_console"]
    if not findings.get("current_db") and console["current_db_console"]:
        findings["current_db"] = console["current_db_console"]
    if not findings.get("is_dba") and console["is_dba_console"]:
        findings["is_dba"] = True
    if not findings.get("vulnerable_parameters") and console["vulnerable_parameters_console"]:
        findings["vulnerable_parameters"] = console["vulnerable_parameters_console"]
    findings["web_technologies"] = console["web_technologies"]

    lines = strip_ansi(result.stdout).splitlines()
    # Drop the ASCII banner/legal boilerplate from the excerpt, keep the tail.
    excerpt = "\n".join(lines[-90:])

    return {
        "ok": result.returncode == 0 and not result.timed_out,
        "returncode": result.returncode,
        "timed_out": result.timed_out,
        "elapsed_seconds": result.elapsed,
        "warnings": result.warnings,
        "target": target_desc or {},
        "command": result.safe_argv,
        "findings": findings,
        "console_errors": console["console_errors"],
        "dump_files": _discover_dump_files(result.output_dir),
        "report_json": str(result.report_path) if result.report_path else None,
        "output_dir": str(result.output_dir),
        "console_excerpt": excerpt,
    }


def list_runs(output_root: Path, reports_dir: Path | None = None) -> list[dict[str, Any]]:
    """Summarize per-target output directories and report files."""
    runs: list[dict[str, Any]] = []
    if not output_root.exists():
        return runs
    for directory in sorted(output_root.iterdir()):
        if not directory.is_dir():
            continue
        session = directory / "session.sqlite"
        logs = sorted(directory.rglob("log"), key=lambda p: p.stat().st_mtime, reverse=True)
        reports: list[str] = []
        if reports_dir and reports_dir.exists():
            reports = [str(p) for p in sorted(
                reports_dir.glob(f"{directory.name}-*.json"),
                key=lambda p: p.stat().st_mtime, reverse=True)[:10]]
        runs.append({
            "target_key": directory.name,
            "path": str(directory),
            "has_session": session.exists(),
            "report_files": reports,
            "latest_log": str(logs[0]) if logs else None,
            "latest_modified": logs[0].stat().st_mtime if logs else None,
        })
    return runs
