"""The Fix session window: an interactive /vulnhunter-fix run without a terminal.

Accept fix on a live finding opens this window. It starts gui/fix_worker.py (Claude Agent SDK) in the
scanned repo and shows what the skill does in a log. The skill's questions appear as cards with its
options, tools that are not auto-allowed ask Allow / Deny, and when the skill stops for a plain reply
the reply box opens. The window never holds the API key: it is only in the worker's environment.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

from PyQt5.QtCore import QProcess, QProcessEnvironment, Qt, QThread, QTimer, QUrl, pyqtSignal
from PyQt5.QtGui import QDesktopServices
from PyQt5.QtWidgets import (
    QButtonGroup, QCheckBox, QDialog, QFrame, QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPlainTextEdit,
    QPushButton, QRadioButton, QScrollArea, QVBoxLayout, QWidget,
)

from gui.live_scan import QUIET_STDERR, find_program
from gui.scan_runner import build_fix_prompt, fix_env

WORKER = Path(__file__).resolve().parent / "fix_worker.py"
FIX_SKILL_DIR = Path("~/.claude/skills/vulnhunter-fix").expanduser()
PR_URL_RE = re.compile(r"https://github\.com/[\w.-]+/[\w.-]+/pull/\d+")
VULN_ID_RE = re.compile(r"VULN-[A-Z0-9]+(?:-[A-Z0-9]+)*")
SCOPE_HINT = "Every finding you check is fixed together in one pull request."
OTHER = "Other…"
STOP_GRACE_MS = 3000


def _bundled_cli():
    """The native Claude CLI bundled with claude-agent-sdk, or None."""
    try:
        import claude_agent_sdk
    except ImportError:
        return None
    bundled = Path(claude_agent_sdk.__file__).resolve().parent / "_bundled"
    for name in ("claude.exe", "claude"):
        candidate = bundled / name
        if candidate.is_file():
            return str(candidate)
    return None


def resolve_sdk_cli(path=None):
    """Path to a native Claude CLI the Agent SDK can run, or "".

    The SDK refuses .bat/.cmd files on Windows (BatBadBut), so an npm
    claude.CMD must never be passed as cli_path: with "" the worker sends
    cli_path=None and the SDK discovers its bundled native exe itself.
    Prefers the SDK bundled exe, then claude.exe on PATH, then the native
    install folders. A plain `claude` binary (Linux/macOS) is kept as is.
    """
    bundled = _bundled_cli()
    if bundled:
        return bundled
    for name in ("claude.exe", "claude"):
        found = find_program(name, path)
        if found and not found.lower().endswith((".cmd", ".bat")):
            return found
    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA", "")
        if local:
            candidate = Path(local) / "Programs" / "Claude" / "claude.exe"
            if candidate.is_file():
                return str(candidate)
    candidate = Path("~/.claude/local/claude.exe").expanduser()
    if candidate.is_file():
        return str(candidate)
    return ""


def fix_prerequisites():
    """What is missing for a fix session, or "" when it can start."""
    if not FIX_SKILL_DIR.is_dir():
        return "The vulnhunter-fix skill is not installed. Run ./install.sh from the VulnHunter repo."
    if find_program("gh") is None:
        return "The GitHub CLI (gh) was not found. Install it and run gh auth login."
    return ""


def fix_results(repo, since=0.0):
    """[{"id", "branch", "status"}] the fix skill wrote since `since` (<repo>/.vulnhunter-fix/state/*_result.json)."""
    results = []
    for path in sorted((Path(repo) / ".vulnhunter-fix" / "state").glob("*_result.json")):
        try:
            if path.stat().st_mtime < since:
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
            vuln_id = str(data.get("vuln_id", ""))
        except (OSError, ValueError, AttributeError):
            continue
        if vuln_id.startswith("VULN-"):
            results.append({"id": vuln_id, "branch": str(data.get("branch", "")), "status": str(data.get("status", ""))})
    return results


def findings_in_session(repo, since):
    """VULN ids the fix skill wrote a result for since `since`."""
    return [r["id"] for r in fix_results(repo, since)]


def vuln_ids(answers):
    """VULN ids named in a question card's answers (option labels or typed text), in order, without repeats."""
    ids = []
    for value in answers.values():
        for text in value if isinstance(value, list) else [value]:
            for vuln_id in VULN_ID_RE.findall(str(text)):
                if vuln_id not in ids:
                    ids.append(vuln_id)
    return ids


def pr_number(url):
    match = re.search(r"/pull/(\d+)", url or "")
    return int(match.group(1)) if match else 0


def _run(args, cwd, timeout=60):
    """(exit code, output) of a command; the error text when it fails."""
    try:
        done = subprocess.run(args, cwd=str(cwd), capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as e:
        return 1, str(e)
    return done.returncode, (done.stdout if done.returncode == 0 else (done.stderr or done.stdout)).strip()


def current_branch(repo):
    code, out = _run(["git", "rev-parse", "--abbrev-ref", "HEAD"], repo, timeout=15)
    return out if code == 0 else ""


def pr_info(repo, ref):
    """{"number", "url", "branch", "state"} of a pull request (number or URL) via gh, or an error message."""
    gh = find_program("gh")
    if gh is None:
        return "The GitHub CLI (gh) was not found. Install it and run gh auth login."
    code, out = _run([gh, "pr", "view", str(ref), "--json", "number,url,headRefName,state"], repo)
    if code != 0:
        return f"Could not read pull request {ref}: {out}"
    try:
        data = json.loads(out)
        return {"number": int(data["number"]), "url": str(data["url"]), "branch": str(data["headRefName"]),
                "state": str(data.get("state", ""))}
    except (ValueError, KeyError, TypeError):
        return f"Unexpected answer from gh for pull request {ref}."


def clean_fix_files(repo):
    """Delete <repo>/.vulnhunter-fix (the fix sessions' evidence, results and worktrees). Pull requests are not
    affected. Its worktrees are removed through git first, so the repo's worktree list stays clean."""
    repo = Path(repo)
    folder = repo / ".vulnhunter-fix"
    if not folder.is_dir():
        return ""
    code, out = _run(["git", "worktree", "list", "--porcelain"], repo, timeout=15)
    inside = folder.resolve()
    for block in out.split("\n\n") if code == 0 else []:
        fields = dict(line.split(" ", 1) for line in block.splitlines() if " " in line)
        path = Path(fields.get("worktree", "")).resolve()
        if inside in path.parents:
            _run(["git", "worktree", "remove", "--force", str(path)], repo, timeout=30)
    try:
        shutil.rmtree(folder)
    except OSError as e:
        return f"Could not delete {folder}: {e}"
    _run(["git", "worktree", "prune"], repo, timeout=15)
    return ""


class PrStateChecker(QThread):
    """Reads pull requests' states from GitHub (gh) off the UI thread. done({PR URL: "OPEN", "MERGED", "CLOSED"});
    a PR that cannot be read is left out."""
    done = pyqtSignal(object)

    def __init__(self, repo, urls, parent=None):
        super().__init__(parent)
        self.repo, self.urls = str(repo), list(urls)

    def run(self):
        states = {}
        for url in self.urls:
            info = pr_info(self.repo, url)
            if isinstance(info, dict) and info.get("state"):
                states[url] = info["state"].upper()
        self.done.emit(states)


def checkout_pull_request(repo, number, branch):
    """Check out a fix session's pull request in the scanned folder, so Verify sees the fixed code.

    Refuses when tracked files have uncommitted changes. The fix skill keeps the PR branch checked out
    in its own worktree under .vulnhunter-fix/worktrees/; that worktree is removed first (its work is
    already in the pull request). A worktree anywhere else is left alone. Returns an error or "".
    """
    repo = Path(repo)
    gh = find_program("gh")
    if gh is None:
        return "The GitHub CLI (gh) was not found. Install it and run gh auth login."
    code, out = _run(["git", "status", "--porcelain", "--untracked-files=no"], repo, timeout=15)
    if code != 0:
        return f"git status failed: {out}"
    if out:
        return "The scanned folder has uncommitted changes. Commit or stash them, then try again."
    if branch:
        code, out = _run(["git", "worktree", "list", "--porcelain"], repo, timeout=15)
        skill_worktrees = (repo / ".vulnhunter-fix" / "worktrees").resolve()
        for block in out.split("\n\n") if code == 0 else []:
            fields = dict(line.split(" ", 1) for line in block.splitlines() if " " in line)
            path = Path(fields.get("worktree", "")).resolve()
            if fields.get("branch") != f"refs/heads/{branch}" or path == repo.resolve():
                continue
            if skill_worktrees not in path.parents:
                return f"Branch {branch} is checked out in another worktree ({path}). Free it there, then try again."
            code, err = _run(["git", "worktree", "remove", "--force", str(path)], repo, timeout=30)
            if code != 0:
                return f"Could not remove the fix session's worktree: {err}"
    code, out = _run([gh, "pr", "checkout", str(number)], repo, timeout=120)
    return "" if code == 0 else f"gh pr checkout {number} failed: {out}"


def answer_value(option_labels, other_text, multi):
    """The answer for one question: a label, a list of labels (multi-select) or the typed text."""
    other_text = other_text.strip()
    if multi:
        return option_labels + ([other_text] if other_text else [])
    return other_text or (option_labels[0] if option_labels else "")


class QuestionCard(QFrame):
    """The skill's AskUserQuestion: 1-4 questions with 2-4 options each, plus a typed answer."""
    submitted = pyqtSignal(dict)  # {question text: answer}

    def __init__(self, questions):
        super().__init__()
        self.setObjectName("card")
        self._rows = []  # (question text, multi, [(label, button)], other line edit)
        box = QVBoxLayout(self)
        box.setContentsMargins(16, 14, 16, 14)
        box.setSpacing(8)
        for q in questions:
            title = QLabel(f"{q.get('header', '')}: {q.get('question', '')}" if q.get("header")
                           else q.get("question", ""))
            title.setWordWrap(True)
            title.setStyleSheet("font-weight: 600;")
            box.addWidget(title)
            multi = bool(q.get("multiSelect"))
            if multi and any(VULN_ID_RE.search(f"{o.get('label', '')} {o.get('description', '')}")
                             for o in q.get("options", [])):
                hint = QLabel(SCOPE_HINT)
                hint.setObjectName("muted")
                hint.setWordWrap(True)
                box.addWidget(hint)
            group = None if multi else QButtonGroup(self)
            buttons = []
            for option in q.get("options", []):
                label = option.get("label", "")
                button = QCheckBox(label) if multi else QRadioButton(label)
                button.setToolTip(option.get("description", ""))
                if group is not None:
                    group.addButton(button)
                box.addWidget(button)
                if option.get("description"):
                    detail = QLabel(option["description"])
                    detail.setObjectName("muted")
                    detail.setWordWrap(True)
                    detail.setContentsMargins(26, 0, 0, 4)
                    box.addWidget(detail)
                buttons.append((label, button))
            other = QLineEdit()
            other.setPlaceholderText(f"{OTHER} type your own answer")
            box.addWidget(other)
            self._rows.append((q.get("question", ""), multi, buttons, other))
        self.submit_btn = QPushButton("Send answer")
        self.submit_btn.setObjectName("primary")
        self.submit_btn.clicked.connect(self._submit)
        box.addWidget(self.submit_btn, 0, Qt.AlignRight)

    def answers(self):
        return {question: answer_value([label for label, b in buttons if b.isChecked()], other.text(), multi)
                for question, multi, buttons, other in self._rows}

    def _submit(self):
        answers = self.answers()
        if any(value in ("", []) for value in answers.values()):
            QMessageBox.information(self, "Answer needed", "Pick an option or type an answer for every question.")
            return
        self.submit_btn.setEnabled(False)
        self.submitted.emit(answers)


class PermissionCard(QFrame):
    """A tool the session does not auto-allow: show what it wants to do, then Allow or Deny."""
    decided = pyqtSignal(bool)

    def __init__(self, tool, details):
        super().__init__()
        self.setObjectName("card")
        box = QVBoxLayout(self)
        box.setContentsMargins(16, 14, 16, 14)
        title = QLabel(f"The fix session wants to use {tool}. Allow it?")
        title.setStyleSheet("font-weight: 600;")
        box.addWidget(title)
        view = QPlainTextEdit(details)
        view.setReadOnly(True)
        view.setMaximumHeight(160)
        view.setLineWrapMode(QPlainTextEdit.WidgetWidth)  # long tool input wraps, never widens the card
        view.setStyleSheet("font-family: Consolas, 'Courier New', monospace;")
        box.addWidget(view)
        row = QHBoxLayout()
        row.addStretch()
        self.deny_btn = QPushButton("Deny")
        self.allow_btn = QPushButton("Allow")
        self.allow_btn.setObjectName("primary")
        for btn, allow in ((self.deny_btn, False), (self.allow_btn, True)):
            btn.clicked.connect(lambda _=False, a=allow: self._decide(a))
            row.addWidget(btn)
        box.addLayout(row)

    def _decide(self, allow):
        self.allow_btn.setEnabled(False)
        self.deny_btn.setEnabled(False)
        self.decided.emit(allow)


class FixSession(QDialog):
    """One /vulnhunter-fix session for one finding.

    Signals: line(text), selected([VULN ids picked on a question card]),
    ended(PR URL or "", [VULN ids the session wrote results for]).
    """
    line = pyqtSignal(str)
    selected = pyqtSignal(list)
    ended = pyqtSignal(str, list)

    def __init__(self, parent, repo, results_dir, finding_id, provider, connection, worker=WORKER):
        super().__init__(parent)
        self.setWindowTitle(f"Fix {finding_id}")
        self.setWindowModality(Qt.NonModal)
        self.resize(980, 760)
        # Long log lines wrap inside the window instead of stretching it:
        # cap the width so no single line can ever widen the window.
        self.setMaximumWidth(1200)
        self.repo, self.results_dir, self.finding_id = str(repo), str(results_dir), finding_id
        self.provider, self.connection, self.worker = provider, dict(connection), str(worker)
        self.process = None
        self.pr_url = ""
        self._buffer = b""
        self._card = None
        self._finished = False
        self._stopping = False
        self._started = 0.0

        heading = QLabel(f"Fixing {finding_id} with /vulnhunter-fix")
        heading.setStyleSheet("font-size: 22px; font-weight: 600;")
        where = QLabel(f"{self.repo}   (in-place: writes tests, changes code, opens a pull request)")
        where.setObjectName("muted")
        where.setWordWrap(True)
        self.status = QLabel("Starting...")
        self.status.setObjectName("muted")
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setLineWrapMode(QPlainTextEdit.WidgetWidth)  # long lines wrap, never widen the window
        self.log.setStyleSheet("font-family: Consolas, 'Courier New', monospace; font-size: 14px;")

        self.card_host = QWidget()
        self.card_box = QVBoxLayout(self.card_host)
        self.card_box.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setWidget(self.card_host)
        scroll.setMaximumHeight(340)
        self.card_scroll = scroll
        scroll.hide()

        self.reply = QLineEdit()
        self.reply.setPlaceholderText("Reply to the fix session (it is waiting for you)")
        self.reply.returnPressed.connect(self._send_reply)
        self.send_btn = QPushButton("Send")
        self.send_btn.setObjectName("primary")
        self.send_btn.clicked.connect(self._send_reply)
        self.end_btn = QPushButton("End session")
        self.end_btn.setToolTip("Tell the fix session you are done.")
        self.end_btn.clicked.connect(self._end_session)
        reply_row = QHBoxLayout()
        reply_row.addWidget(self.reply, 1)
        reply_row.addWidget(self.send_btn)
        reply_row.addWidget(self.end_btn)
        self._set_waiting(False)

        self.pr_btn = QPushButton("Open pull request ↗")
        self.pr_btn.setObjectName("link")
        self.pr_btn.setCursor(Qt.PointingHandCursor)
        self.pr_btn.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(self.pr_url)))
        self.pr_btn.hide()
        self.stop_btn = QPushButton("Stop")
        self.stop_btn.clicked.connect(self.stop)
        bottom = QHBoxLayout()
        bottom.addWidget(self.status, 1)
        bottom.addWidget(self.pr_btn)
        bottom.addWidget(self.stop_btn)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(10)
        layout.addWidget(heading)
        layout.addWidget(where)
        layout.addWidget(self.log, 1)
        layout.addWidget(scroll)
        layout.addLayout(reply_row)
        layout.addLayout(bottom)

    # ---- start / stop
    def start(self):
        """Start the worker. Returns an error message, or "" when it started."""
        try:
            env = fix_env(self.provider, self.connection.get("api_key", ""), self.connection.get("model_id", ""),
                          self.connection.get("base_url", ""), self.results_dir)
        except ValueError as e:
            return str(e)
        claude = resolve_sdk_cli(env.get("PATH"))
        model = self.connection.get("model_id", "") if self.provider == "claude" else "opus"
        config = {"repo": self.repo, "prompt": build_fix_prompt(self.results_dir, self.finding_id),
                  "model": model or "opus", "cli": claude or ""}
        process = QProcess(self)
        process.setWorkingDirectory(self.repo)
        qenv = QProcessEnvironment()
        for name, value in env.items():
            qenv.insert(name, value)
        process.setProcessEnvironment(qenv)
        process.readyReadStandardOutput.connect(self._read_stdout)
        process.readyReadStandardError.connect(self._read_stderr)
        process.finished.connect(self._on_exit)
        self.process = process
        self._started = time.time() - 1  # file times can be a little behind the clock
        process.start(sys.executable, [self.worker, json.dumps(config)])
        if not process.waitForStarted(5000):
            return "Could not start the fix session."
        self._log(f"Fix session for {self.finding_id} ({self.provider}). Every command it runs is shown here.")
        self.status.setText("Working...")
        return ""

    def is_running(self):
        return self.process is not None and self.process.state() != QProcess.NotRunning

    def stop(self):
        if not self.is_running():
            self.close()
            return
        if QMessageBox.question(self, "Stop fix session", "Stop the fix session? Work in progress may be left "
                                "half done in the repo's .vulnhunter-fix folder.",
                                QMessageBox.Yes | QMessageBox.No, QMessageBox.No) != QMessageBox.Yes:
            return
        self._stopping = True
        process = self.process
        process.terminate()
        QTimer.singleShot(STOP_GRACE_MS, lambda: process.state() != QProcess.NotRunning and process.kill())

    def closeEvent(self, event):
        if self.is_running():
            self.stop()
            if not self._stopping:
                event.ignore()
                return
        super().closeEvent(event)

    # ---- worker output
    def _read_stdout(self):
        self._buffer += bytes(self.process.readAllStandardOutput())
        *complete, self._buffer = self._buffer.split(b"\n")
        for raw in complete:
            self._handle(raw.decode("utf-8", errors="replace").strip())

    def _read_stderr(self):
        text = bytes(self.process.readAllStandardError()).decode("utf-8", errors="replace")
        for text_line in text.splitlines():
            if text_line.strip() and not any(quiet in text_line for quiet in QUIET_STDERR):
                self._log(text_line.rstrip())

    def _handle(self, text):
        if not text:
            return
        try:
            event = json.loads(text)
        except ValueError:
            self._log(text)
            return
        kind = event.get("type")
        if kind == "line":
            self._log(event.get("text", ""))
        elif kind == "ask":
            self._show_card(QuestionCard(event.get("questions", [])), "The fix session has a question.")
            self._card.submitted.connect(lambda answers, i=event.get("id"): self._answer(i, answers))
        elif kind == "permission":
            self._show_card(PermissionCard(event.get("tool", "?"), event.get("input", "")),
                            "The fix session is asking for permission.")
            self._card.decided.connect(lambda allow, i=event.get("id"): self._permit(i, allow))
        elif kind == "waiting":
            self._set_waiting(True)
            self.status.setText("Waiting for your reply. Type below, or End session if it is done.")
        elif kind == "done":
            self._finish(bool(event.get("ok")), event.get("message", ""))

    def _log(self, text):
        self.log.appendPlainText(text)
        self.line.emit(text)
        match = PR_URL_RE.search(text)
        if match:
            self.pr_url = match.group(0)
            self.pr_btn.show()

    # ---- answers back to the worker
    def _send(self, **message):
        if self.is_running():
            self.process.write((json.dumps(message) + "\n").encode("utf-8"))

    def _show_card(self, card, status):
        self._clear_card()
        self._card = card
        self.card_box.addWidget(card)
        self.card_scroll.show()
        self.status.setText(status)
        self.raise_()
        self.activateWindow()

    def _clear_card(self):
        if self._card is not None:
            self._card.setParent(None)
            self._card.deleteLater()
            self._card = None
        self.card_scroll.hide()

    def _answer(self, request_id, answers):
        self._log("Answer: " + "; ".join(f"{q} -> {a}" for q, a in answers.items()))
        picked = vuln_ids(answers)
        if picked:
            self._log(f"Picked for this session (one pull request): {', '.join(picked)}")
            self.selected.emit(picked)
        self._send(type="answer", id=request_id, answers=answers)
        self._clear_card()
        self.status.setText("Working...")

    def _permit(self, request_id, allow):
        self._log("Allowed." if allow else "Denied.")
        self._send(type="permission", id=request_id, allow=allow,
                   message="" if allow else "The user denied this action.")
        self._clear_card()
        self.status.setText("Working...")

    def _set_waiting(self, waiting):
        for widget in (self.reply, self.send_btn, self.end_btn):
            widget.setEnabled(waiting)
        if waiting:
            self.reply.setFocus()

    def _send_reply(self):
        text = self.reply.text().strip()
        if not text or not self.reply.isEnabled():
            return
        self.reply.clear()
        self._set_waiting(False)
        self._send(type="reply", text=text)
        self.status.setText("Working...")

    def _end_session(self):
        self._set_waiting(False)
        self._send(type="end")
        self.status.setText("Ending the session...")

    # ---- end
    def _on_exit(self, code, _status):
        self._read_stdout()
        if self._buffer.strip():
            self._handle(self._buffer.decode("utf-8", errors="replace").strip())
            self._buffer = b""
        self._read_stderr()
        if not self._finished:
            self._finish(False, "Stopped." if self._stopping else f"The fix session exited (code {code}).")

    def _finish(self, ok, message):
        if self._finished:
            return
        self._finished = True
        self._clear_card()
        self._set_waiting(False)
        self.stop_btn.setText("Close")
        note = message or ("Session ended." if ok else "The fix session failed.")
        if self.pr_url:
            note += "  Check out the pull request in the repo (gh pr checkout), then click Verify."
        self.status.setText(note)
        self._log(note)
        self.ended.emit(self.pr_url, findings_in_session(self.repo, self._started) if self._started else [])
