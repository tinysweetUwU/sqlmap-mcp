"""Subprocess wrapper around the sqlmap engine.

The runner builds an argv list from a :class:`TargetSpec` plus explicit sqlmap
flags, executes sqlmap with batch mode and structured JSON reporting forced on,
and returns a :class:`RunResult` for the parser layer. Sessions are kept under a
per-target output directory so repeated enumeration calls reuse sqlmap's cached
knowledge (``session.sqlite``).
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from . import guards
from .config import Settings


@dataclass
class TargetSpec:
    """Everything needed to point sqlmap at one target."""

    url: str | None = None
    direct: str | None = None                     # -d connection string
    request_file: str | None = None              # -r raw HTTP request
    logfile: str | None = None                    # -l Burp/HAR log
    bulkfile: str | None = None                   # -m bulk URL list
    dork: str | None = None                       # -g search dork
    openapi: str | None = None
    openapi_base: str | None = None
    openapi_tags: list[str] | None = None

    # HTTP request tuning
    method: str | None = None
    data: str | None = None
    headers: list[str] | None = None
    cookies: str | None = None
    user_agent: str | None = None
    referer: str | None = None
    host: str | None = None
    auth_type: str | None = None
    auth_cred: str | None = None
    proxy: str | None = None
    proxy_cred: str | None = None
    delay: float | None = None
    timeout: float | None = None
    retries: int | None = None
    safe_url: str | None = None
    safe_freq: int | None = None
    csrf_token: str | None = None
    csrf_url: str | None = None
    force_ssl: bool = False
    random_agent: bool = False
    mobile: bool = False
    ignore_proxy: bool = False
    ignore_redirects: bool = False
    # crawl / forms
    crawl: int | None = None
    crawl_exclude: str | None = None
    forms: bool = False
    scope: str | None = None

    def is_empty(self) -> bool:
        return not any([
            self.url, self.direct, self.request_file, self.logfile,
            self.bulkfile, self.dork, self.openapi,
        ])

    def key(self) -> str:
        """Stable short identifier for output-directory segregation."""
        host = guards.extract_host(self.__dict__)
        if host:
            return guards.slugify(host)
        for label, value in (
            ("direct", self.direct), ("req", self.request_file),
            ("log", self.logfile), ("bulk", self.bulkfile),
            ("dork", self.dork), ("openapi", self.openapi),
        ):
            if value:
                return f"{label}-" + guards.slugify(Path(value).name if Path(str(value)).exists() else str(value))
        return "unspecified-target"

    def to_argv(self) -> list[str]:
        argv: list[str] = []
        if self.url:
            argv += ["-u", self.url]
        if self.direct:
            argv += ["-d", self.direct]
        if self.request_file:
            argv += ["-r", self.request_file]
        if self.logfile:
            argv += ["-l", self.logfile]
        if self.bulkfile:
            argv += ["-m", self.bulkfile]
        if self.dork:
            argv += ["-g", self.dork]
        if self.openapi:
            argv += ["--openapi", self.openapi]
        if self.openapi_base:
            argv += ["--openapi-base", self.openapi_base]
        if self.openapi_tags:
            argv += ["--openapi-tags", ",".join(self.openapi_tags)]

        if self.method:
            argv += ["--method", self.method]
        if self.data:
            argv += ["--data", self.data]
        for header in self.headers or []:
            argv += ["-H", header]
        if self.cookies:
            argv += ["--cookie", self.cookies]
        if self.user_agent:
            argv += ["-A", self.user_agent]
        if self.referer:
            argv += ["--referer", self.referer]
        if self.host:
            argv += ["--host", self.host]
        if self.auth_type:
            argv += ["--auth-type", self.auth_type]
        if self.auth_cred:
            argv += ["--auth-cred", self.auth_cred]
        if self.proxy:
            argv += ["--proxy", self.proxy]
        if self.proxy_cred:
            argv += ["--proxy-cred", self.proxy_cred]
        if self.delay is not None:
            argv += ["--delay", str(self.delay)]
        if self.timeout is not None:
            argv += ["--timeout", str(self.timeout)]
        if self.retries is not None:
            argv += ["--retries", str(self.retries)]
        if self.safe_url:
            argv += ["--safe-url", self.safe_url]
        if self.safe_freq is not None:
            argv += ["--safe-freq", str(self.safe_freq)]
        if self.csrf_token:
            argv += ["--csrf-token", self.csrf_token]
        if self.csrf_url:
            argv += ["--csrf-url", self.csrf_url]
        for flag, enabled in (
            ("--force-ssl", self.force_ssl),
            ("--random-agent", self.random_agent),
            ("--mobile", self.mobile),
            ("--ignore-proxy", self.ignore_proxy),
            ("--ignore-redirects", self.ignore_redirects),
            ("--forms", self.forms),
        ):
            if enabled:
                argv.append(flag)
        if self.crawl is not None:
            argv += ["--crawl", str(self.crawl)]
        if self.crawl_exclude:
            argv += ["--crawl-exclude", self.crawl_exclude]
        if self.scope:
            argv += ["--scope", self.scope]
        return argv


@dataclass
class RunResult:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    elapsed: float
    report_path: Path | None
    output_dir: Path
    timed_out: bool = False
    warnings: list[str] = field(default_factory=list)

    @property
    def safe_argv(self) -> list[str]:
        """Mask credential values for logging/returned summaries."""
        masked: list[str] = []
        secret_next = False
        secret_flags = {"--auth-cred", "--proxy-cred"}
        for token in self.argv:
            if secret_next:
                masked.append("***")
                secret_next = False
                continue
            if token in secret_flags:
                masked.append(token)
                secret_next = True
                continue
            if token.startswith("--auth-cred=") or token.startswith("--proxy-cred="):
                masked.append(token.split("=", 1)[0] + "=***")
                continue
            masked.append(token)
        return masked


class SQLMapRunner:
    def __init__(self, settings: Settings):
        self.settings = settings

    # ------------------------------------------------------------------ argv
    def build_common_args(self, output_dir: Path, report_path: Path | None) -> list[str]:
        args = [
            "--batch",
            "--disable-coloring",
            "--answers", "quit=N,follow=N,keep=N,continue=Y,unstable=Y",
            "--output-dir", str(output_dir),
        ]
        if report_path is not None:
            args += ["--report-json", str(report_path)]
        if self.settings.default_threads and self.settings.default_threads > 1:
            args += ["--threads", str(self.settings.default_threads)]
        return args

    def build_argv(
        self,
        target: TargetSpec | None,
        flags: list[str],
        output_dir: Path,
        report_path: Path | None,
    ) -> list[str]:
        argv = list(self.settings.sqlmap_command)
        if target is not None:
            argv += target.to_argv()
        argv += flags
        argv += self.build_common_args(output_dir, report_path)
        return argv

    # ------------------------------------------------------------------ exec
    def run(
        self,
        target: TargetSpec | None,
        flags: list[str],
        *,
        run_label: str = "run",
        timeout: int | None = None,
        emit_report: bool = True,
        warnings: list[str] | None = None,
    ) -> RunResult:
        key = target.key() if target is not None else "unspecified-target"
        output_dir = self.settings.output_dir / key
        output_dir.mkdir(parents=True, exist_ok=True)

        stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
        report_path: Path | None = None
        if emit_report:
            report_path = self.settings.reports_dir / f"{key}-{run_label}-{stamp}.json"

        argv = self.build_argv(target, flags, output_dir, report_path)
        deadline = timeout or self.settings.max_run_seconds

        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        env["NO_COLOR"] = "1"
        # sqlmap's HTTP client does not honor no_proxy for loopback targets;
        # strip proxy variables when the target itself is local so scans of
        # localhost lab targets do not travel through an upstream proxy.
        host = (target.key() if target is not None else "")
        local_target = any(token in host for token in ("127.0.0.1", "localhost", "0.0.0.0", "::1"))
        if local_target:
            for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY",
                        "all_proxy", "ALL_PROXY"):
                env.pop(key, None)
        no_proxy = env.get("no_proxy") or env.get("NO_PROXY") or ""
        additions = [h for h in ("127.0.0.1", "localhost", "::1") if h not in no_proxy]
        if additions:
            env["no_proxy"] = ",".join([no_proxy, *additions]).strip(",")
            env["NO_PROXY"] = env["no_proxy"]

        started = time.monotonic()
        timed_out = False
        creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        try:
            proc = subprocess.Popen(
                argv,
                cwd=self.settings.sqlmap_working_dir,
                # sqlmap must never read stdin: under an MCP stdio transport that
                # stream carries JSON-RPC frames and must stay untouched.
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                start_new_session=True,
                creationflags=creationflags,
            )
            try:
                stdout, _ = proc.communicate(timeout=deadline)
                returncode = proc.returncode
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    if os.name == "posix":
                        os.killpg(proc.pid, 15)
                    else:
                        proc.kill()
                    stdout, _ = proc.communicate(timeout=15)
                except Exception:
                    try:
                        if os.name == "posix":
                            os.killpg(proc.pid, 9)
                        else:
                            proc.kill()
                    except Exception:
                        pass
                    try:
                        stdout, _ = proc.communicate(timeout=10)
                    except Exception:
                        stdout, _ = "", ""
                returncode = -9
        except FileNotFoundError as ex:
            raise RuntimeError(f"sqlmap executable could not be launched: {ex}") from ex

        elapsed = time.monotonic() - started
        stderr = ""
        return RunResult(
            argv=argv,
            returncode=returncode,
            stdout=stdout or "",
            stderr=stderr,
            elapsed=round(elapsed, 2),
            report_path=report_path if report_path and report_path.exists() else None,
            output_dir=output_dir,
            timed_out=timed_out,
            warnings=list(warnings or []),
        )
