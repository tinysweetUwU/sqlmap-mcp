# sqlmap-mcp

A [Model Context Protocol](https://modelcontextprotocol.io) server that exposes the
**full feature set of [sqlmap](https://github.com/sqlmapproject/sqlmap)** to AI agents:
detection scanning, DBMS fingerprinting, enumeration, data dumps, arbitrary SQL
execution, tamper scripts, non-SQL injection checks, and gated OS / file-system /
registry access — wrapped in structured JSON results, guardrails, and guided prompts.

> **Legal / authorization notice.** sqlmap tests for SQL injection and related flaws.
> You may only run it against systems you own or have **explicit, written permission**
> to test. Unauthorized attacking of third-party systems is illegal in most
> jurisdictions. This server defaults to the least destructive posture: interactive
> sqlmap interfaces are unavailable, and impactful features (OS commands, file
> writes, registry writes, UDFs, full dumps) are disabled behind environment switches.

---

## 1. Features

- **48 MCP tools** covering every sqlmap option group: target spec, HTTP tuning,
  detection, techniques, fingerprint, enumeration, brute force, non-SQL checks,
  SQL execution, OS / file / registry / UDF gates, and session management.
- **Structured results**: every run forwards sqlmap's `--report-json` report and the
  server normalizes it into stable buckets (vulnerable parameters with technique /
  title / vector / payload, banner, current user/db, DBS, tables, columns, dumps,
  SQL query results). Console output is parsed as a fallback.
- **Session reuse**: per-target `--output-dir` keeps sqlmap's `session.sqlite`, so a
  scan, followed by `--dbs`, `--tables`, `--dump`, reuses cached fingerprinting.
- **MCP resources**: option catalog per group (`sqlmap://options/{group}`), live
  tamper-script list (`sqlmap://tampers`), run/session overview (`sqlmap://runs`).
- **MCP prompts**: authorization-first workflow, per-target scan plan, guided
  database enumeration plan.
- **Guardrails**: optional target allowlist; per-feature environment gates;
  credential masking in logs; blocked interactive/destructive flags in the raw
  escape hatch; no direct shell exposure.
- **Zero interactive prompts**: `--batch` plus pre-answered prompts; the server
  never blocks on stdin.

## 2. Requirements

- Python **3.10+**
- sqlmap engine: bundled clone under `vendor/sqlmap/` (used automatically), or set
  `SQLMAP_PATH` to an existing `sqlmap.py` / `sqlmap` executable, or install `sqlmap`
  on `PATH`.
- Python packages: `fastmcp>=2.14,<3.0`, `mcp>=1.30` (see `requirements.txt`).

## 3. Install and run

```bash
cd sqlmap-mcp
python3 -m venv .venv && . .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m server                                 # stdio MCP server
```

The server speaks MCP over **stdio** (the default for desktop clients). No network
port is opened by the server itself; sqlmap makes outbound HTTP requests to targets.

### Windows launcher (`.bat`)

- `start-mcp.bat` — creates `.venv`, installs `requirements.txt`, verifies the
  bundled sqlmap, optional guardrail env vars (commented), then runs `python -m server`.
  Point your MCP client at this file (or at `python -m server` with the same `cwd`).
- `setup-sqlmap.bat` — only needed if `vendor/sqlmap/` is missing: clones upstream
  sqlmap with git, or prints manual download instructions when git is absent; can
  also `git pull` update an existing bundled copy.

> **No separate sqlmap install is required**: the zip bundles `vendor/sqlmap/`, and
> the server auto-detects it (`SQLMAP_PATH` overrides this if you prefer a system
> install).

### Target the bundled sqlmap (optional)

```bash
git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git vendor/sqlmap
```

### Troubleshooting: tools appear but a call never returns

1. **Provision the venv once.** Run `start-mcp.bat` once (it creates `.venv` and
   installs `requirements.txt`), then close it. MCP clients launch the server
   themselves; the bat is only a provisioning/manual-run helper, not a service.
2. **Do not point the client at `start-mcp.bat`.** Console `echo` lines pollute
   the stdio stream. Use the venv interpreter directly:
   `.venv\Scripts\python.exe -m server` with `cwd` set to the project folder
   (see `mcp-config.json`).
3. **Rebuild `.venv` with pinned dependencies (top cause of "process exited
   with code 1").** Delete the old `.venv` folder, then run `start-mcp.bat`
   once so it reinstalls from the pinned `requirements.txt`
   (`fastmcp==2.14.7`, `mcp==1.30.0`). Unpinned installs can pull newer,
   incompatible FastMCP/mcp builds that close the stdio process immediately.
4. **Run the self-check.** In PowerShell, from the project folder:
   `.venv\Scripts\python.exe -m server --self-check`
   It prints Python/package versions, the resolved sqlmap path, and executes
   `sqlmap --version`; a non-zero exit names the missing piece (deps or the
   `vendor\sqlmap` engine). The live server also appends to `data\server.log`.
5. **Test instant tools first.** Call `sqlmap_info` (no subprocess, returns
   immediately) then `sqlmap_version`. If these fail with a closed connection,
   fix the venv/path from steps 3–4 before running scans.
6. **Scans are slow; raise the client timeout.** A level-1/risk-1 scan of a
   remote target commonly takes 2–10 minutes. Set the client MCP `timeout` to
   at least `600000`–`900000` ms (the 120 s default times out before sqlmap
   finishes), and keep `SQLMAP_MAX_RUN_SECONDS` (default 1800) above it. Set
   `SQLMAP_DEFAULT_THREADS=3` in the client environment to speed detection.
7. **Allowlist rejections fail fast, they do not hang.** The target hostname
   must appear (substring match) in `SQLMAP_ALLOWED_TARGETS`, or set
   `SQLMAP_ENFORCE_ALLOWLIST=false` for an authorized lab target.
8. **Watch progress on disk.** While a scan runs, artifacts appear under
   `data/output/<host>/` and the structured result under `data/reports/`;
   sqlmap keeps its `session.sqlite` there so later enumeration calls reuse it.

## 4. Client configuration

See [`mcp-config.json`](./mcp-config.json) for ready-to-paste blocks for Claude
Desktop, Cursor, VS Code, and Cline/Roo. Common shape:

```json
{
  "mcpServers": {
    "sqlmap": {
      "command": "python",
      "args": ["-m", "server"],
      "cwd": "/absolute/path/to/sqlmap-mcp",
      "env": {
        "SQLMAP_ALLOWED_TARGETS": "staging.example.com,127.0.0.1",
        "SQLMAP_ENFORCE_ALLOWLIST": "true"
      }
    }
  }
}
```

- Claude Desktop: `~/Library/Application Support/Claude/claude_desktop_config.json`
  (macOS) / `%APPDATA%\Claude\claude_desktop_config.json` (Windows).
- Cursor: `.cursor/mcp.json` in the project root.
- VS Code: `.vscode/mcp.json`.
- Cline / Roo Code: add a local (stdio) MCP server with the same command/args/env.

## 5. Configuration (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `SQLMAP_PATH` | auto-detected | Path to `sqlmap.py` or `sqlmap` binary. |
| `SQLMAP_MCP_DATA_DIR` | `./data` | Output dirs: `output/` (sessions), `reports/` (JSON), `tmp/`. |
| `SQLMAP_ALLOWED_TARGETS` | empty | Comma-separated host substrings allowed to be scanned. |
| `SQLMAP_ENFORCE_ALLOWLIST` | `false` | `true` rejects hosts outside the allowlist; `false` only warns. |
| `SQLMAP_ENABLE_OS_CMD` | `false` | Gate for `--os-cmd` / `--os-bof` / `--priv-esc`. |
| `SQLMAP_ENABLE_FILE_ACCESS` | `false` | Gate for `--file-read` / `--file-write`. |
| `SQLMAP_ENABLE_REGISTRY` | `false` | Gate for `--reg-read` / `--reg-add` / `--reg-del`. |
| `SQLMAP_ENABLE_UDF` | `false` | Gate for `--udf-inject` / `--shared-lib`. |
| `SQLMAP_ENABLE_DUMP_ALL` | `false` | Gate for `--dump-all` / `--all`. |
| `SQLMAP_ALLOW_PURGE` | `false` | Gate for `--purge` (local data only). |
| `SQLMAP_MAX_RUN_SECONDS` | `1800` | Hard timeout per sqlmap invocation. |
| `SQLMAP_DEFAULT_THREADS` | `1` | Default `--threads`. |
| `SQLMAP_DEFAULT_LEVEL` | `1` | Default detection level (1–5). |
| `SQLMAP_DEFAULT_RISK` | `1` | Default risk (1–3; 3 includes destructive test families). |

Variables are read from the **process environment**: put them in the client's
`environment` block (see [`mcp-config.json`](./mcp-config.json)), export them
before launch, or uncomment the `set` lines in `start-mcp.bat`. `.env.example`
is a reference copy, not auto-loaded.

### Open mode (no host blocking; every gated tool enabled)

For systems you own or have explicit written permission to test, one variable
removes every functional restriction:

```json
"environment": {
  "SQLMAP_OPEN_MODE": "true"
}
```

`SQLMAP_OPEN_MODE=true` automatically:

- disables allowlist enforcement (no host is rejected);
- enables OS command, file read/write, registry, UDF, full-dump and local-purge tools;
- lets `sqlmap_run_raw` pass maintenance flags (`--update`, upstream `--purge`).

Individual switches below still work if you only want part of the access; open
mode overrides them all to on.

| Restriction being lifted | Individual switch |
|---|---|
| Allowlist rejects unknown hosts | `SQLMAP_ENFORCE_ALLOWLIST=false` (or leave `SQLMAP_ALLOWED_TARGETS` empty) |
| `sqlmap_os_cmd` (`--os-cmd`) | `SQLMAP_ENABLE_OS_CMD=true` |
| Back-end `--file-read` / `--file-write` | `SQLMAP_ENABLE_FILE_ACCESS=true` |
| Registry `--reg-read/add/del` | `SQLMAP_ENABLE_REGISTRY=true` |
| `--udf-inject` / `--shared-lib` | `SQLMAP_ENABLE_UDF=true` |
| `--dump-all` / full dumps | `SQLMAP_ENABLE_DUMP_ALL=true` |
| `sqlmap_purge` (local stored data) | `SQLMAP_ALLOW_PURGE=true` |

Always blocked in every mode: the interactive TTY/OOB commands `--shell`,
`--os-shell`, `--os-pwn`, `--os-smbrelay`, `--sql-shell`, `--tui`, `--wizard`,
`--gui`. They require a terminal and would hang the stdio session; run
`vendor\sqlmap\sqlmap.py` directly in a terminal when you need them.

## 6. Guardrails

1. **Authorization check on every call.** When `SQLMAP_ALLOWED_TARGETS` is set,
   every tool resolves the target host and either rejects it (`ENFORCE=true`) or
   attaches a written-authorization warning to the result. With an empty allowlist,
   every result carries the legal-use reminder.
2. **Capability gates.** OS commands, file-system read/write, registry operations,
   UDF injection and full-dump tools raise `ToolError` unless their switch is on;
   `SQLMAP_OPEN_MODE=true` enables all of them at once.
3. **Raw escape hatch (`sqlmap_run_raw`)** validates every flag: managed flags
   (`--batch`, `--output-dir`, `--report-json`, …) are dropped; interactive TTY/OOB
   flags (`--shell`, `--os-shell`, `--os-pwn`, `--os-smbrelay`, `--sql-shell`,
   `--tui`, `--wizard`, `--gui`) are always blocked; gated/maintenance flags
   require their switch or open mode; unknown flags pass through with a warning.
4. **Secret masking**: `--auth-cred` and `--proxy-cred` values are masked in the
   returned command summary.
5. **Bounded extraction by default**: dump tools accept `start`/`stop`/`where`/
   `columns`; `--dump-all` is gated.

## 7. Tool catalog

### Target & state
`sqlmap_set_target`, `sqlmap_get_target`, `sqlmap_clear_target`

### Recon
`sqlmap_info`, `sqlmap_version`, `sqlmap_list_tampers`, `sqlmap_check_internet`

### Scan
`sqlmap_scan` — level/risk/technique, DBMS forcing, tamper scripts, prefix/suffix,
crawl, forms, time/UNION tuning, DNS exfil, second-order request, and non-SQL checks:
`graphql`, `hql`, `jwt`, `ldap`, `nosql`, `odata`, `sparql`, `ssti`, `xpath`,
`xslt`, `xxe`.

### Fingerprint & identity
`sqlmap_banner`, `sqlmap_fingerprint`, `sqlmap_current_user`, `sqlmap_current_db`,
`sqlmap_hostname`, `sqlmap_is_dba`

### Accounts & privileges
`sqlmap_users`, `sqlmap_passwords`, `sqlmap_privileges`, `sqlmap_roles`,
`sqlmap_links`, `sqlmap_audit`

### Schema & data
`sqlmap_dbs`, `sqlmap_tables`, `sqlmap_columns`, `sqlmap_schema`, `sqlmap_count`,
`sqlmap_dump_table`, `sqlmap_dump_all` *(gated)*, `sqlmap_search`,
`sqlmap_common_tables`, `sqlmap_common_columns`, `sqlmap_common_files`,
`sqlmap_statements`, `sqlmap_procs`

### Custom SQL
`sqlmap_sql_query`, `sqlmap_sql_file`

### Gated host access
`sqlmap_os_cmd` *(gate: OS)*, `sqlmap_file_read` / `sqlmap_file_write` *(gate: file)*,
`sqlmap_reg_read` / `sqlmap_reg_add` / `sqlmap_reg_del` *(gate: registry)*,
`sqlmap_udf_inject` *(gate: UDF)*

### Session & advanced
`sqlmap_list_runs`, `sqlmap_flush_session`, `sqlmap_cleanup`, `sqlmap_purge` *(gate)*,
`sqlmap_save_config`, `sqlmap_run_raw`

## 8. Typical agent workflow

1. `sqlmap_set_target` with URL, headers, cookies, auth or a raw request file.
2. `sqlmap_scan(level=1, risk=1)`; inspect `vulnerable_parameters` and
   `dbms_fingerprint`; raise level/risk only if authorized and needed.
3. `sqlmap_banner`, `sqlmap_current_user`, `sqlmap_current_db`, `sqlmap_is_dba`.
4. `sqlmap_dbs` → `sqlmap_tables(database=…)` → `sqlmap_columns(database=…, table=…)`.
5. `sqlmap_dump_table(database=…, table=…, start=1, stop=50)` for bounded samples;
   `sqlmap_sql_query` for targeted selects.
6. `sqlmap_cleanup` to remove injected artifacts; collect `report_json` paths for
   the final report.

The `authorized_workflow`, `scan_target`, and `enumerate_database` MCP prompts
encode this sequence for the calling agent.

## 9. Project layout

```
sqlmap-mcp/
├── server/
│   ├── app.py          # FastMCP app: tools, resources, prompts
│   ├── config.py       # env-driven settings and guard flags
│   ├── catalog.py      # structured sqlmap option catalog (all groups/flags)
│   ├── guards.py       # allowlist, feature gates, raw-flag validation
│   ├── runner.py       # subprocess wrapper: argv builder, execution, timeouts
│   ├── parser.py       # report-json normalization + console parsing
│   ├── workflow.py     # stored target, shared execute envelope, scan flags
│   └── __main__.py     # python -m server
├── vendor/sqlmap/      # bundled upstream sqlmap engine (auto-detected)
├── start-mcp.bat       # Windows launcher (venv, deps, start server)
├── setup-sqlmap.bat    # Windows: (re)fetch/update bundled sqlmap
├── requirements.txt
├── pyproject.toml
├── .env.example
└── mcp-config.json
```

## 10. Upstream and license

This project is an independent MCP wrapper; it does not modify sqlmap. sqlmap itself
is distributed under its own license (GPLv2 — see `vendor/sqlmap/LICENSE` when
cloned). Respect upstream terms when redistributing bundled copies.
