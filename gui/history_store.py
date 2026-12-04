"""Persist live scan history and recent repos between GUI sessions.

Live scans used to live in memory only: restarting the GUI lost them and the
history page went back to the four seed rows. Live records are now saved to a
small JSON file next to the scan clones, ``~/.vulnhunter_gui/history.json``.
Seed rows are never written there. The log lines (``output``) are not saved,
only the findings, so the file stays small. A corrupt file loads as empty.
"""
from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from gui.data.mock_data import Finding, ScanRecord

RECENT_REPOS_KEY = "scan/recent_repos"
MAX_RECENT_REPOS = 5


def default_history_path() -> Path:
    return Path.home() / ".vulnhunter_gui" / "history.json"


def record_to_dict(record: ScanRecord) -> dict:
    """A ScanRecord as JSON data, without its log lines."""
    data = asdict(record)
    data.pop("output", None)
    return data


def record_from_dict(data: dict):
    """A ScanRecord from JSON data, or None when the entry is not usable."""
    if not isinstance(data, dict):
        return None
    if not isinstance(data.get("repo"), str) or not data.get("repo"):
        return None
    if not isinstance(data.get("findings", []), list):
        return None
    try:
        findings = [Finding(**item) for item in data.get("findings", [])]
        return ScanRecord(
            repo=str(data.get("repo", "")),
            model=str(data.get("model", "")),
            mode=str(data.get("mode", "Live")),
            date=str(data.get("date", "")),
            findings=findings,
            output=list(data.get("output", [])),
            tokens=str(data.get("tokens", "n/a")),
            duration=str(data.get("duration", "n/a")),
            results_dir=str(data.get("results_dir", "")),
            clone_dir=str(data.get("clone_dir", "")),
            run_id=str(data.get("run_id", "")),
            cost_usd=None if data.get("cost_usd") is None else float(data["cost_usd"]),
        )
    except (TypeError, ValueError, AttributeError):
        return None


def load_live_history(path=None) -> list:
    """Live records, newest first. Missing or corrupt files load as empty."""
    path = Path(path) if path is not None else default_history_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    entries = data.get("records") if isinstance(data, dict) else data
    if not isinstance(entries, list):
        return []
    records = [record for record in
               (record_from_dict(entry) for entry in entries)
               if record is not None]
    for record in records:
        for finding in record.findings:
            if finding.status == "Fixing":  # its fix session ended with the app
                finding.status = "Open"
    return records


def save_live_history(records, path=None) -> bool:
    """Write live records, newest first. Returns False when the file cannot be written."""
    path = Path(path) if path is not None else default_history_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps({"version": 1, "records": [record_to_dict(r) for r in records]}, indent=2),
            encoding="utf-8",
        )
    except OSError:
        return False
    return True


def load_recent_repos(settings) -> list:
    """Recent repo URLs from settings, newest first, at most five."""
    try:
        data = json.loads(settings.value(RECENT_REPOS_KEY, "[]", type=str) or "[]")
    except (TypeError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    seen, repos = set(), []
    for repo in data:
        if isinstance(repo, str) and repo.strip() and repo not in seen:
            seen.add(repo)
            repos.append(repo)
    return repos[:MAX_RECENT_REPOS]


def save_recent_repo(settings, repo: str) -> list:
    """Put `repo` first in the recent list, newest first, at most five. Returns the list."""
    repo = (repo or "").strip()
    if not repo:
        return load_recent_repos(settings)
    repos = [item for item in load_recent_repos(settings) if item != repo]
    repos.insert(0, repo)
    repos = repos[:MAX_RECENT_REPOS]
    settings.setValue(RECENT_REPOS_KEY, json.dumps(repos))
    settings.sync()
    return repos


def import_results_dir_to_history(results_dir, repo, model, date, duration="n/a",
                                  tokens="n/a", clone_dir="", history_path=None):
    """Re-import one finished scan from its results folder, without re-running it.

    Returns (record, added): `added` is False when that exact scan is already saved.
    """
    from gui.agent_scan import clone_dir_for_results, import_results_dir

    if not clone_dir:
        clone_dir = clone_dir_for_results(results_dir)
    record = import_results_dir(results_dir, repo, model, date, duration, tokens, clone_dir)
    path = Path(history_path) if history_path is not None else default_history_path()
    records = load_live_history(path)
    for saved in records:
        if (saved.repo == record.repo and saved.date == record.date
                and saved.results_dir == record.results_dir):
            return record, False
    records.insert(0, record)
    save_live_history(records, path)
    return record, True
