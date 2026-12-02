"""Run the real VulnHunter agent from the GUI and read its results.

A live scan runs ``python -m agent --mode=scan <repo-url>`` (the project's headless
runtime, which drives the /vulnhunt skill through Claude Code) in a background thread,
streams its output into the scan log, and reads the findings from the report's
summary table when it finishes. Parsing the report costs nothing; the scan itself
makes many model calls and costs real tokens.

Safety defaults baked into the command: no publishing, no GitHub issues, no clean-scan
notice, no audit files. The API key is passed through environment variables only, so it
never appears on a command line.
"""
from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
import threading
from pathlib import Path
from typing import Callable, Optional

from PyQt5.QtCore import QThread, pyqtSignal

from gui.data.mock_data import Finding, ScanRecord

ROOT = Path(__file__).resolve().parents[1]
AGENT_DIR = ROOT / "vulnhunter-agent"
SKILL_FILE = Path.home() / ".claude" / "skills" / "vulnhunt" / "SKILL.md"

# Environment variables the agent reads for credentials and model choice. They are cleared
# before the scan so a key for one provider is never sent to another.
_CREDENTIAL_VARS = (
    "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "DEEPSEEK_API_KEY",
    "VULNHUNT_ANTHROPIC_MODEL", "VULNHUNT_ANTHROPIC_AUTH_MODE", "VULNHUNT_ANTHROPIC_API_KEY",
    "VULNHUNT_ANTHROPIC_BASE_URL",
)

_REPO_URL_RE = re.compile(r"^https://[A-Za-z0-9.-]+/[^/\s]+/[^/\s]+?(?:\.git)?/?$")
_RESULTS_RE = re.compile(r"^Results:\s+(\S.*?)\s*$")


# --------------------------------------------------------------------------- inputs
def is_repo_url(text: str) -> bool:
    """True for an https git URL such as https://github.com/org/repo (local paths are not supported)."""
    return bool(_REPO_URL_RE.match((text or "").strip()))


def build_env(provider: str, api_key: str, model_id: str, base_url: str = "",
              base_env: Optional[dict] = None) -> dict:
    """Environment for the agent process. The key goes here, never on the command line."""
    env = dict(os.environ if base_env is None else base_env)
    for name in _CREDENTIAL_VARS:
        env.pop(name, None)
    env["VULNHUNT_ANTHROPIC_MODEL"] = model_id
    if provider == "deepseek":
        env["VULNHUNT_ANTHROPIC_AUTH_MODE"] = "deepseek"
        env["DEEPSEEK_API_KEY"] = api_key
        if base_url:
            env["VULNHUNT_ANTHROPIC_BASE_URL"] = base_url
    elif provider == "claude":
        env["VULNHUNT_ANTHROPIC_AUTH_MODE"] = "api_key"
        env["ANTHROPIC_API_KEY"] = api_key
    else:
        raise ValueError(f"Live scans support Claude and DeepSeek, not '{provider}'.")
    if os.name == "nt":
        # Native Windows has no Claude Code sandbox, so failIfUnavailable=true makes
        # the CLI refuse to start. Let it fall back to unsandboxed execution on Windows only.
        env["VULNHUNT_SANDBOX_FAIL_IF_UNAVAILABLE"] = "false"
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def build_command(repo_url: str, model_id: str, clone_dir: str, python: Optional[str] = None) -> list:
    """The agent command. Read-only scan only: nothing is published or posted to GitHub."""
    return [
        python or sys.executable, "-m", "agent", "--mode=scan", repo_url,
        "--model", model_id,
        "--clone-dir", str(clone_dir), "--re-clone",
        "--no-publish", "--no-issues", "--no-notify-clean-scan", "--no-audit",
    ]


def preflight(python: Optional[str] = None) -> Optional[str]:
    """Return a message describing what is missing, or None when a live scan can start."""
    python = python or sys.executable
    if getattr(sys, "frozen", False):
        return ("Live scans need a Python install with the agent set up, so they are not available "
                "in the packaged app yet. Run the GUI from source instead.")
    if not AGENT_DIR.is_dir():
        return f"The agent folder was not found at {AGENT_DIR}."
    try:
        check = subprocess.run([python, "-c", "import agent.__main__"], cwd=AGENT_DIR,
                               capture_output=True, text=True, timeout=90)
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"Could not run Python to check the agent: {e}"
    if check.returncode != 0:
        last = (check.stderr.strip().splitlines() or ["import failed"])[-1]
        return ("The agent is not set up. Run:  python -m pip install -e vulnhunter-agent\n"
                f"({last})")
    if not SKILL_FILE.is_file():
        return ("The /vulnhunt skill is not installed. Run install.cmd (Windows) or install.sh from "
                f"the repo root, then try again. Expected: {SKILL_FILE}")
    return None


# --------------------------------------------------------------------------- results
_ROW_RE = re.compile(
    r"^\|\s*\[?(VULN-[A-Za-z0-9-]+)\]?(?:\([^)]*\))?\s*\|"   # id, optionally a markdown link
    r"\s*(.+?)\s*\|"                                          # title
    r"\s*(CWE-[^|]*?)\s*\|"                                   # CWE(s)
    r"\s*(High\+|High|Medium|Low|Informational)\s*\|"         # severity
    r"\s*(.+?)\s*\|"                                          # exploit test
    r"\s*(\w+)\s*\|",                                         # status
    re.IGNORECASE | re.MULTILINE,
)
_SEVERITIES = {s.lower(): s for s in ("High+", "High", "Medium", "Low", "Informational")}
_STATUS_MAP = {"confirmed": "Open", "fixed": "Fixed", "verified": "Verified"}
_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]*\)")


def _clean(text: str) -> str:
    return _LINK_RE.sub(r"\1", text).replace("`", "").replace("**", "").strip()


def _location_for(content: str, vuln_id: str) -> str:
    section = re.search(rf"##\s*\[?{re.escape(vuln_id)}\]?[:\s](.+?)(?=\n##\s|\Z)", content, re.DOTALL)
    if not section:
        return ""
    loc = re.search(r"\*\*Location\*\*\s*\|\s*`?([^`|\n]+)`?", section.group(0))
    return loc.group(1).strip() if loc else ""


def parse_results_dir(results_dir) -> list:
    """Read confirmed findings from <results_dir>/README.md's summary table."""
    readme = Path(results_dir) / "README.md"
    if not readme.is_file():
        raise FileNotFoundError(f"No README.md in {results_dir}")
    content = readme.read_text(encoding="utf-8", errors="replace")
    findings, seen = [], set()
    for m in _ROW_RE.finditer(content):
        vuln_id, title, cwe, severity, _test, status = m.groups()
        status_key = status.lower()
        if status_key not in _STATUS_MAP or vuln_id in seen:
            continue  # not a confirmed finding, or a repeated row
        seen.add(vuln_id)
        findings.append(Finding(
            id=vuln_id.upper(), severity=_SEVERITIES[severity.lower()], title=_clean(title),
            location=_location_for(content, vuln_id), status=_STATUS_MAP[status_key],
            cwe=_clean(cwe.split("/")[0].split(",")[0]),
        ))
    return findings


def clone_dir_for_results(results_dir):
    """Checkout folder for a results folder: <clone>/<repo>/<results> -> <clone>."""
    parts = Path(results_dir).parts
    if len(parts) < 3:
        return ""
    return str(Path(results_dir).parent.parent)


def import_results_dir(results_dir, repo, model, date, duration="n/a",
                       tokens="n/a", clone_dir=""):
    """A finished scan's results folder as a ScanRecord, without re-running the scan."""
    return ScanRecord(
        repo=repo, model=model, mode="Live", date=date,
        findings=parse_results_dir(results_dir), output=[],
        tokens=tokens, duration=duration,
        results_dir=str(results_dir), clone_dir=str(clone_dir or clone_dir_for_results(results_dir)),
    )


# --------------------------------------------------------------------------- process control
def terminate_tree(proc: subprocess.Popen, grace: float = 5.0) -> None:
    """Stop the agent AND everything it started (the Claude CLI), so nothing keeps spending tokens."""
    if proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                       capture_output=True, creationflags=0x08000000)
        return
    try:
        pgid = os.getpgid(proc.pid)
        os.killpg(pgid, signal.SIGTERM)
        try:
            proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass


class AgentScan(QThread):
    """Runs one agent scan off the UI thread.

    Signals: ``line(str)`` for each output line; ``done(ok, message, findings, lines)`` once.
    """
    line = pyqtSignal(str)
    done = pyqtSignal(bool, str, object, object)

    def __init__(self, command: list, env: dict, cwd=None,
                 prerun: Optional[Callable[[], Optional[str]]] = None):
        super().__init__()
        self.command = command
        self.env = env
        self.cwd = cwd
        self.prerun = prerun
        self._proc: Optional[subprocess.Popen] = None
        self._cancelled = False
        self._lock = threading.Lock()
        self.results_dir = ""

    def cancel(self) -> None:
        with self._lock:
            self._cancelled = True
            proc = self._proc
        if proc is not None:
            terminate_tree(proc)

    def run(self) -> None:
        lines: list = []
        try:
            if self.prerun is not None:
                problem = self.prerun()
                if problem:
                    self.done.emit(False, problem, [], lines)
                    return
            popen_kwargs: dict = {}
            if os.name == "nt":
                popen_kwargs["creationflags"] = 0x08000000 | 0x00000200  # no console, own process group
            else:
                popen_kwargs["start_new_session"] = True  # lets cancel() stop the whole tree
            with self._lock:
                if self._cancelled:
                    self.done.emit(False, "Scan stopped.", [], lines)
                    return
                self._proc = subprocess.Popen(
                    self.command, cwd=self.cwd, env=self.env, stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                    encoding="utf-8", errors="replace", bufsize=1, **popen_kwargs)
            results_dir = None
            for raw in self._proc.stdout:
                text = raw.rstrip("\r\n")
                lines.append(text)
                self.line.emit(text)
                m = _RESULTS_RE.match(text)
                if m:
                    results_dir = m.group(1)
            code = self._proc.wait()
        except OSError as e:
            self.done.emit(False, f"Could not start the agent: {e}", [], lines)
            return
        except Exception as e:  # never leave the UI waiting on a crashed worker
            self.done.emit(False, f"Scan error: {e}", [], lines)
            return

        if self._cancelled:
            self.done.emit(False, "Scan stopped.", [], lines)
        elif code != 0:
            self.done.emit(False, f"The agent exited with code {code}. See the log above.", [], lines)
        elif not results_dir or not Path(results_dir).is_dir():
            self.done.emit(False, "The scan finished but no results folder was reported.", [], lines)
        else:
            try:
                self.results_dir = results_dir
                findings = parse_results_dir(results_dir)
            except Exception as e:
                self.done.emit(False, f"Could not read the results in {results_dir}: {e}", [], lines)
                return
            self.done.emit(True, f"Results saved to: {results_dir}", findings, lines)