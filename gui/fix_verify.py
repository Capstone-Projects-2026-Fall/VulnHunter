"""Run the real Fix and Verify steps from the FindingPanel.

Fix runs the ``/vulnhunter-fix`` Claude Code skill as a background QThread
on the cloned repo under ``~/.vulnhunter_gui/scans/<timestamp>``, with the
scan results folder as its input.  It streams the skill's log, and a
phase-boundary pause in that log is surfaced to the GUI as a dialog: the
operator can approve (``Approve`` is written to the fix process stdin) or
stop the run.  The resume-by-stdin path is implemented but has not been
verified against a live Claude Code run -- in print mode the CLI may not
read an approval from stdin -- so a fix that is still paused after an
approval must be stopped, and the finding is never marked fixed on a pause.

Verify runs ``python -m agent --mode=verify <issue-url>`` (the agent CLI
has no ``--mode=fix``).  It only runs for a finding that has a real GitHub
issue URL; live scans use ``--no-issues``, so their findings have
``issue=0`` and cannot be verified this way.  Verify is read-only by
default: ``--no-post --no-reopen`` so it posts no comment and reopens no
issue unless the user asks for that later.

Both commands take their API key from the environment only, never from
the command line (see :func:`gui.agent_scan.build_env`), and neither
publishes anything.  The tests for this module are token-free: they drive
the threads with a fake script, the same way test_agent_scan.py does.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import threading
from datetime import datetime
from pathlib import Path

from PyQt5.QtCore import QThread, pyqtSignal

from gui import agent_scan

ROOT = Path(__file__).resolve().parents[1]
FIX_SKILL_DIR = ROOT / "vulnhunter-fix"
FIX_SKILL_FILE = FIX_SKILL_DIR / "SKILL.md"
VERIFY_SKILL_DIR = ROOT / "vulnhunt-fix-verify"
VERIFY_SKILL_FILE = VERIFY_SKILL_DIR / "SKILL.md"
AGENT_DIR = agent_scan.AGENT_DIR

FIX_SKILL = "/vulnhunter-fix"

ISSUE_URL_RE = re.compile(r"^https://github\.com/[^/\s]+/[^/\s]+/issues/\d+$")

# Substrings that mark a phase-boundary pause in the /vulnhunter-fix log.
# The skill pauses at every phase boundary (Parse -> Plan -> Implement ->
# Verify -> Sweep -> Deliver) for an operator Approve/Pause decision.
PHASE_MARKERS = (
    "phase boundary",
    "awaiting approval",
    "approve/pause",
    "operator approval",
    "phase complete",
    "phase completed",
)


def is_issue_url(url: str) -> bool:
    """True for a GitHub issue URL such as .../owner/repo/issues/123."""
    return bool(ISSUE_URL_RE.match((url or "").strip()))


def is_phase_boundary(line: str) -> bool:
    """True when a fix log line marks a phase-boundary pause."""
    lowered = (line or "").lower()
    return any(marker in lowered for marker in PHASE_MARKERS)


def checkout_dir(clone_dir) -> Path:
    """The repo checkout inside a scan clone folder.

    The agent clones into the scan folder (``~/.vulnhunter_gui/scans/
    <timestamp>``); the checkout is that folder itself when it holds a
    ``.git`` directory, ``<folder>/repo`` when that does, a single
    subfolder when there is only one, and otherwise the folder itself.
    """
    base = Path(clone_dir)
    for candidate in (base, base / "repo"):
        if (candidate / ".git").is_dir():
            return candidate
    subdirs = [p for p in base.iterdir() if p.is_dir()] if base.is_dir() else []
    if len(subdirs) == 1:
        return subdirs[0]
    return base


def default_scratch_dir(results_dir) -> Path:
    """Where a verify run puts its scratch files."""
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    if results_dir:
        return Path(results_dir) / "verify-scratch"
    return Path.home() / ".vulnhunter_gui" / "scans" / stamp / "verify-scratch"

def resolve_claude_command():
    """Return the argv prefix that actually starts Claude Code, or None.

    On Windows an npm install leaves only a ``claude.cmd`` wrapper, and
    ``subprocess.Popen`` with ``shell=False`` cannot start a ``.cmd``
    file, even though ``shutil.which`` finds it through PATHEXT. A
    ``.cmd`` or ``.bat`` path must therefore be run through ``cmd /c``.
    A real ``claude.exe`` is returned on its own.
    """
    path = shutil.which("claude")
    if path is None:
        return None
    if sys.platform == "win32" and path.lower().endswith((".cmd", ".bat")):
        return ["cmd", "/c", path]
    return [path]


def build_fix_command(results_dir, model_id, provider="claude", claude=None):
    """Command that runs the /vulnhunter-fix skill on a results folder.

    In-place mode: the skill is run from inside the cloned repo (the
    thread's working directory) with the scan results folder as its only
    argument, so it sources its findings from disk instead of from
    GitHub issues -- live scans use ``--no-issues``, so there are no
    issues to harvest.  The agent CLI has no ``--mode=fix``, so there is
    no ``python -m agent`` form of this command.  No API key appears in
    the command; it is passed through the environment only.

    ``claude`` is None by default, which resolves the real command
    with :func:`resolve_claude_command` (``cmd /c <claude.cmd>`` on
    Windows for an npm install, a plain path otherwise).  Pass an
    explicit name or argv prefix only for tests or a custom install.
    """
    if provider != "claude":
        raise ValueError(
            "Fix runs the /vulnhunter-fix Claude Code skill, so it needs "
            f"the Claude model, not '{provider}'."
        )
    if not model_id:
        raise ValueError("Fix needs a model id (Claude Opus).")
    results = str(results_dir or "").strip()
    if not results:
        raise ValueError("Fix needs the scan results folder (results_dir).")
    if claude is None:
        prefix = resolve_claude_command()
        if prefix is None:
            raise ValueError(
                "Fix needs the Claude Code CLI ('claude') on PATH."
            )
    elif isinstance(claude, (list, tuple)):
        prefix = list(claude)
    else:
        if not str(claude).strip():
            raise ValueError("Fix needs the Claude Code CLI name ('claude').")
        prefix = [str(claude)]
    return prefix + ["-p", "--model", model_id, FIX_SKILL, results]


def build_verify_command(issue_url, model_id, scratch_dir, python=None):
    """Command that verifies one finding against its GitHub issue.

    ``python -m agent --mode=verify <issue-url>`` with the same model
    the scan used.  ``--no-post --no-reopen`` keep it read-only: it posts
    no comment and reopens no issue.  No API key or GitHub token appears
    in the command; keys are passed through the environment only.
    """
    url = (issue_url or "").strip()
    if not is_issue_url(url):
        raise ValueError(
            "Verify needs a GitHub issue URL such as "
            "https://github.com/<owner>/<repo>/issues/123, "
            f"got {url!r}."
        )
    if not model_id:
        raise ValueError("Verify needs a model id.")
    if not scratch_dir:
        raise ValueError("Verify needs a scratch folder.")
    exe = python or sys.executable
    return [
        exe,
        "-m",
        "agent",
        "--mode=verify",
        url,
        "--model",
        model_id,
        "--scratch-dir",
        str(scratch_dir),
        "--no-post",
        "--no-reopen",
    ]


def preflight_fix(python=None):
    """Check the machine can run a fix, or return why it cannot."""
    if getattr(sys, "frozen", False):
        return (
            "Fix cannot run from the packaged app yet: the Claude Code "
            "CLI is not bundled with it."
        )
    if not FIX_SKILL_FILE.is_file():
        return f"The /vulnhunter-fix skill file was not found at {FIX_SKILL_FILE}."
    if resolve_claude_command() is None:
        return (
            "The Claude Code CLI ('claude') was not found on PATH. Install "
            "Claude Code, sign in, and make sure 'gh auth status' "
            "succeeds, then try Accept fix again."
        )
    if shutil.which("gh") is None:
        return (
            "The GitHub CLI ('gh') was not found on PATH. /vulnhunter-fix "
            "needs 'gh' to read issues and open pull requests."
        )
    return None


def preflight_verify(python=None):
    """Check the machine can run a verify, or return why it cannot."""
    if not VERIFY_SKILL_FILE.is_file():
        return (
            "The /vulnhunt-fix-verify skill file was not found at "
            f"{VERIFY_SKILL_FILE}."
        )
    return agent_scan.preflight(python)

class _CommandThread(QThread):
    """Run one fix/verify command in the background, streaming its log.

    Same shape as :class:`gui.agent_scan.AgentScanThread`: ``line``
    carries each output line, ``done`` carries ``(ok, message, [],
    lines)``.  A non-zero exit is a failure with the log attached; the
    caller must never mark a finding fixed or verified on a failure.
    """

    line = pyqtSignal(str)
    done = pyqtSignal(bool, str, object, object)

    def __init__(self, command, env, cwd, prerun=None):
        super().__init__()
        self.command = list(command)
        self.env = dict(env or {})
        self.cwd = str(cwd)
        self._prerun = prerun
        self._cancelled = False
        self._proc = None
        self._stdin_lock = threading.Lock()
        self.lines = []

    def cancel(self):
        """Stop the process and its children, like AgentScanThread."""
        self._cancelled = True
        proc = self._proc
        if proc is not None:
            agent_scan.terminate_tree(proc)

    def approve(self):
        """Write ``Approve`` to the process stdin; True if it was sent.

        Used when the operator approves a phase-boundary pause.  This
        is implemented, but whether Claude Code in ``-p`` (print) mode
        actually reads an approval from stdin has not been verified
        against a live run -- see the module docstring.  If the run
        does not continue after an approval, stop it instead.
        """
        proc = self._proc
        if proc is None or proc.stdin is None:
            return False
        with self._stdin_lock:
            try:
                proc.stdin.write("Approve\n")
                proc.stdin.flush()
            except (BrokenPipeError, OSError, ValueError):
                return False
        return True

    def run(self):
        if self._prerun is not None:
            problem = self._prerun()
            if problem:
                self.done.emit(False, problem, [], [])
                return
        popen_kwargs = {}
        if sys.platform == "win32":
            popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            popen_kwargs["start_new_session"] = True
        try:
            self._proc = subprocess.Popen(
                self.command,
                cwd=self.cwd,
                env=self.env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                **popen_kwargs,
            )
        except OSError as exc:
            self.done.emit(
                False, f"Could not start {self.command[0]}: {exc}", [], []
            )
            return
        lines = []
        try:
            for raw in self._proc.stdout:
                line = raw.rstrip("\n")
                lines.append(line)
                self.lines = list(lines)
                self.line.emit(line)
                self._on_line(line)
        except Exception as exc:  # noqa: BLE001 - surface any stream error
            self.done.emit(False, f"Error reading the output: {exc}", [], lines)
            return
        code = self._proc.wait()
        if self._cancelled:
            self.done.emit(False, "Stopped.", [], lines)
        elif code != 0:
            self.done.emit(
                False, f"Exited with code {code}. See the log.", [], lines
            )
        else:
            self.done.emit(True, "Finished (exit 0).", [], lines)

    def _on_line(self, line):
        """Hook for subclasses; called in the worker thread per line."""


class FixThread(_CommandThread):
    """Background thread for one /vulnhunter-fix run.

    ``phase_paused`` fires for every log line that marks a phase-boundary
    pause, so the GUI can ask the operator to approve or stop the run.
    Success is exit code 0 only; a pause on its own is never success.
    """

    phase_paused = pyqtSignal(str)

    def _on_line(self, line):
        if is_phase_boundary(line):
            self.phase_paused.emit(line)


class VerifyThread(_CommandThread):
    """Background thread for one ``python -m agent --mode=verify`` run.

    Success is exit code 0 only: the agent returns a non-zero exit code
    when any verification fails, so the GUI must only set "Verified" on
    ``done`` with ``ok=True``.
    """
