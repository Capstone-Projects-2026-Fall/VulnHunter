"""Live scans for the Scan page: connect Claude or DeepSeek to the real VulnHunter agent.

``main_gui.py`` calls ``start_live_scan(page, selected_model)`` when Demo is unchecked (and
again when the button reads "Stop"). Everything else lives here, so ``main_gui.py`` needs only
a few lines of change.

The page is expected to have the attributes ScanPage already has: ``repo``, ``model_box``,
``demo``, ``scan_btn``, ``output``, ``finished`` (signal), ``_fill_table`` and
``_set_inputs_editable``. Optional, and set by the main window: ``settings_provider``, a callable
that takes a provider key ('claude' / 'deepseek') and returns the API Connector page's settings.
"""
from __future__ import annotations

import time
from datetime import datetime
from pathlib import Path

from PyQt5.QtWidgets import QMessageBox

from gui import agent_scan
from gui.data.mock_data import MODEL_IDS, ScanRecord

LIVE_PROVIDERS = ("claude", "deepseek")

# Stages shown in the inline scan status on the Scan page, in order. A live scan
# never reports a total, so the bar is indeterminate and the stage is the progress.
LIVE_STAGE_NAMES = ("Cloning", "Reading files", "Analyzing", "Saving results")


def format_elapsed(seconds) -> str:
    """Seconds as mm:ss, for the scan timer."""
    seconds = max(0, int(seconds))
    return f"{seconds // 60}:{seconds % 60:02d}"


def stage_for_line(line: str, current: int = 0) -> int:
    """Stage (0 to 3) a live-scan log line belongs to. Unknown lines keep the
    current stage, and the stage never moves backwards."""
    text = line or ""
    if text.startswith("Results:") or "Results saved to" in text \
            or text.startswith("[done]") or text.startswith("[+]"):
        return max(current, 3)
    if "Starting Claude SDK" in text or text.startswith("[phase"):
        return max(current, 2)
    if "Read(" in text or "Clone complete" in text:
        return max(current, 1)
    if "Cloning" in text or "agent.clone" in text or text.startswith("[scan]"):
        return max(current, 0)
    return current


def provider_for_label(label: str) -> str:
    """'Claude Opus' -> 'claude', 'DeepSeek' -> 'deepseek'. Raises ValueError otherwise."""
    text = (label or "").lower().strip()
    for key in ("claude", "deepseek"):
        if text.startswith(key):
            return key
    raise ValueError(f"Unsupported model '{label}'. Live scans support Claude and DeepSeek.")


def live_scan_active(page) -> bool:
    agent = getattr(page, "_agent", None)
    return agent is not None and agent.isRunning()


def _confirm(page, repo: str, model: str) -> bool:
    answer = QMessageBox.question(
        page, "Run a live scan?",
        f"This runs the full VulnHunter agent on:\n{repo}\n\nModel: {model}\n\n"
        "A real scan makes many model calls and can use a large number of tokens, which costs "
        "real money on your account. It can take a long time. Only scan code you are "
        "authorized to analyze.\n\nPress Stop at any time to cancel.",
        QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
    return answer == QMessageBox.Yes


def _problem(page, selected_model: str):
    """(message, None) when a live scan cannot start, else (None, (provider, repo, settings))."""
    try:
        provider = provider_for_label(selected_model)
    except ValueError as e:
        return f"Error: {e}", None
    if provider not in LIVE_PROVIDERS:
        return f"Live scans support Claude and DeepSeek, not {selected_model}.", None
    repo = page.repo.text().strip()
    if not agent_scan.is_repo_url(repo):
        return ("Live scans need a repository URL such as https://github.com/org/repo "
                "(local paths are not supported yet). Or tick Demo mode."), None
    get_settings = getattr(page, "settings_provider", None)
    settings = get_settings(provider) if get_settings else {}
    if not settings.get("api_key"):
        return (f"No API key for {selected_model}. Open the API Connector page, enter a key "
                "and press Connect, or tick Demo mode."), None
    if provider == "deepseek":
        base_url = (settings.get("base_url") or "").strip()
        if base_url.rstrip("/").endswith("/v1"):
            return (
                f"DeepSeek base URL must not end in /v1 (the CLI appends /v1/messages itself), got {base_url}. Remove /v1 from the base URL, for example https://api.deepseek.com/anthropic.",
                None,
            )
    return None, (provider, repo, settings)


def start_live_scan(page, selected_model: str) -> None:
    """Start a live scan, or stop the one that is running."""
    if live_scan_active(page):
        page.output.appendPlainText("\nStopping the scan...")
        page.scan_btn.setEnabled(False)
        page._agent.cancel()
        return

    page.output.clear()
    message, details = _problem(page, selected_model)
    if message:
        page.output.appendPlainText(message)
        return
    provider, repo, settings = details
    model_id = MODEL_IDS.get(selected_model, "")
    if not model_id:
        page.output.appendPlainText(f"No model ID is configured for {selected_model}.")
        return
    confirm = getattr(page, "confirm_live_scan", None) or (lambda r, m: _confirm(page, r, m))
    if not confirm(repo, model_id):
        page.output.appendPlainText("Live scan cancelled. Nothing was run and nothing was spent.")
        return
    record_recent = getattr(page, "record_recent_repo", None)
    if callable(record_recent):
        record_recent(repo)

    clone_dir = Path.home() / ".vulnhunter_gui" / "scans" / datetime.now().strftime("%Y%m%d-%H%M%S")
    clone_dir.mkdir(parents=True, exist_ok=True)
    base_url = settings.get("base_url", "") if provider == "deepseek" else ""
    env = agent_scan.build_env(provider, settings["api_key"], model_id, base_url)
    command = getattr(page, "command_factory", agent_scan.build_command)(repo, model_id, str(clone_dir))
    preflight = getattr(page, "preflight", agent_scan.preflight)

    page._fill_table([])
    page._live_started = time.monotonic()
    page._live_repo, page._live_model = repo, selected_model
    page._live_clone_dir = str(clone_dir)
    page._live_results_dir = ""
    page.output.appendPlainText(f"[scan] target: {repo}\n[scan] model: {model_id}\n")
    page._set_inputs_editable(False)
    page.scan_btn.setText("Stop")
    page.scan_btn.setEnabled(True)
    if hasattr(page, "_live_status_start"):
        page._live_status_start()
    page._agent = agent_scan.AgentScan(command, env, cwd=str(agent_scan.AGENT_DIR), prerun=preflight)
    page._agent.line.connect(page.output.appendPlainText)
    if hasattr(page, "_on_live_line"):
        page._agent.line.connect(page._on_live_line)
    page._agent.done.connect(lambda ok, msg, findings, lines: _finish(page, ok, msg, findings, lines))
    page._agent.start()


def _finish(page, ok: bool, message: str, findings, lines) -> None:
    agent = getattr(page, "_agent", None)
    if agent is not None:
        page._live_results_dir = getattr(agent, "results_dir", "") or page._live_results_dir
    if not page._live_results_dir:
        for line in lines or []:
            if (line or "").startswith("Results:"):
                page._live_results_dir = line[len("Results:"):].strip()
                break
    page._agent = None
    page._set_inputs_editable(True)
    page.scan_btn.setText("Scan")
    page.scan_btn.setEnabled(True)
    if hasattr(page, "_live_status_finish"):
        page._live_status_finish(ok, message)
    page.output.appendPlainText("\n" + message)
    if not ok:
        return
    page._fill_table(list(findings))
    elapsed = int(time.monotonic() - page._live_started)
    now = datetime.now()
    page.finished.emit(ScanRecord(
        repo=page._live_repo, model=page._live_model, mode="Live",
        date=f"{now:%b} {now.day}, {now.year}",
        findings=list(findings), output=list(lines) + ["", message],
        tokens="n/a", duration=f"{elapsed // 60}m {elapsed % 60:02d}s",
        results_dir=getattr(page, "_live_results_dir", "") or "",
        clone_dir=getattr(page, "_live_clone_dir", "") or "",
    ))