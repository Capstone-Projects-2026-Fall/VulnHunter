"""Token-free tests for live history persistence and recent repos.

Live scans used to live in memory only, so restarting the GUI lost them.
These tests check that live records are saved to a JSON file, loaded on the
next launch, and deleted from the file when the scan is deleted, while demo
replays and seed rows are never saved. No live scan, network, or API key is used.
"""
import json
import os
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt5")

from PyQt5.QtCore import QSettings
from PyQt5.QtWidgets import QApplication

from gui import main_gui as gui
from gui.agent_scan import import_results_dir
from gui.data.mock_data import Finding, ScanRecord, SEED_HISTORY
from gui.history_store import (
    default_history_path, import_results_dir_to_history, load_live_history,
    load_recent_repos, record_from_dict, record_to_dict, save_live_history,
    save_recent_repo,
)
from gui.main_gui import MainWindow, ScanPage
from gui.data.mock_data import SAMPLE_FINDINGS, SAMPLE_OUTPUT

README = """# Results

### Summary

| ID | Title | CWE | Severity | Exploit Test | Status |
|----|-------|-----|----------|--------------|--------|
| [VULN-001](VULN-001.md) | SQL injection in `login()` | CWE-89 | High | PASS | Confirmed |
| VULN-002 | Weak hash | CWE-328 | Low | FAIL | Disproved |

## VULN-001: SQL injection

| **Location** | `app/db.py:42` |
| **Root Cause** | string formatting |
"""


def live_record(repo="https://github.com/org/repo"):
    return ScanRecord(
        repo=repo, model="DeepSeek", mode="Live", date="Dec 1, 2026",
        findings=[Finding("VULN-001", "High", "SQL injection in login()",
                          "app/db.py:42", "Open", "CWE-89")],
        output=["[scan] target: " + repo, "[done] 1 finding"],
        tokens="n/a", duration="2m 31s",
        results_dir="/tmp/results/repo_VULNHUNT_RESULTS_test", clone_dir="/tmp/clone",
    )


@pytest.fixture(autouse=True)
def isolated_settings(tmp_path, monkeypatch):
    """MainWindow without settings would use the real registry key; use a temp file instead."""
    real = QSettings
    monkeypatch.setattr(gui, "QSettings", lambda *_args: real(str(tmp_path / "app.ini"), real.IniFormat))


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    yield app


def test_default_history_path_is_beside_the_scan_clones(tmp_path, monkeypatch):
    # Path.home() reads USERPROFILE on Windows, not HOME, so point it at the
    # temp home directly instead of relying on an environment variable.
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "home"))
    assert default_history_path() == tmp_path / "home" / ".vulnhunter_gui" / "history.json"


def test_save_and_load_live_history_round_trip(tmp_path):
    path = tmp_path / "history.json"
    assert save_live_history([live_record()], path) is True
    loaded = load_live_history(path)
    assert len(loaded) == 1
    assert loaded[0].repo == "https://github.com/org/repo"
    assert loaded[0].mode == "Live" and loaded[0].duration == "2m 31s"
    assert loaded[0].results_dir == "/tmp/results/repo_VULNHUNT_RESULTS_test"
    assert loaded[0].clone_dir == "/tmp/clone"
    assert [f.id for f in loaded[0].findings] == ["VULN-001"]
    assert loaded[0].output == []  # log lines are not saved


def test_record_to_dict_excludes_output():
    data = record_to_dict(live_record())
    assert "output" not in data
    assert data["results_dir"] == "/tmp/results/repo_VULNHUNT_RESULTS_test"
    assert record_from_dict(data).findings[0].title == "SQL injection in login()"


def test_load_missing_and_corrupt_history_returns_empty(tmp_path):
    assert load_live_history(tmp_path / "missing.json") == []
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert load_live_history(bad) == []
    bad.write_text(json.dumps({"records": [{"repo": 1}]}))
    assert load_live_history(bad) == []


def test_import_results_dir_builds_a_live_record(tmp_path):
    results = tmp_path / "repo_VULNHUNT_RESULTS_test"
    results.mkdir()
    (results / "README.md").write_text(README)
    record = import_results_dir(results, "https://github.com/org/repo", "DeepSeek",
                                "Dec 1, 2026", "2m 31s", clone_dir=str(tmp_path / "clone"))
    assert record.mode == "Live" and record.date == "Dec 1, 2026"
    assert record.duration == "2m 31s" and record.results_dir == str(results)
    assert [f.id for f in record.findings] == ["VULN-001"]


def test_import_results_dir_to_history_is_not_duplicated(tmp_path):
    results = tmp_path / "repo_VULNHUNT_RESULTS_test"
    results.mkdir()
    (results / "README.md").write_text(README)
    path = tmp_path / "history.json"
    record, added = import_results_dir_to_history(
        results, "https://github.com/org/repo", "DeepSeek", "Dec 1, 2026",
        history_path=path)
    assert added is True and len(load_live_history(path)) == 1
    _, added_again = import_results_dir_to_history(
        results, "https://github.com/org/repo", "DeepSeek", "Dec 1, 2026",
        history_path=path)
    assert added_again is False and len(load_live_history(path)) == 1


def test_import_results_dir_to_history_derives_clone_dir(tmp_path):
    results = (tmp_path / "20261201-181328" / "NodeGoat"
               / "NodeGoat_VULNHUNT_RESULTS_model4_2026-12-01-231332")
    results.mkdir(parents=True)
    (results / "README.md").write_text(README)
    record, added = import_results_dir_to_history(
        results, "https://github.com/OWASP/NodeGoat", "DeepSeek", "Dec 1, 2026",
        history_path=tmp_path / "history.json")
    assert added is True
    assert record.clone_dir == str(tmp_path / "20261201-181328")


def test_clone_dir_for_results_needs_a_nested_path(tmp_path):
    from gui.agent_scan import clone_dir_for_results
    nested = tmp_path / "a" / "b" / "c"
    assert clone_dir_for_results(str(nested)) == str(tmp_path / "a")
    assert clone_dir_for_results("/results") == ""
    assert clone_dir_for_results("results") == ""


def test_live_history_persists_across_mainwindow_restart(qapp, tmp_path):
    path = tmp_path / "history.json"
    window = MainWindow(history_path=path)
    assert len(window.history) == len(SEED_HISTORY)
    window.add_record(live_record())
    assert len(window.history) == len(SEED_HISTORY) + 1
    assert load_live_history(path)[0].repo == "https://github.com/org/repo"

    again = MainWindow(history_path=path)
    assert len(again.history) == len(SEED_HISTORY) + 1
    assert again.history[0].repo == "https://github.com/org/repo"
    assert again.history[0].mode == "Live"
    assert [r.repo for r in again.history[1:]] == [r.repo for r in SEED_HISTORY]


def test_demo_scan_is_not_persisted(qapp, tmp_path):
    path = tmp_path / "history.json"
    window = MainWindow(history_path=path)
    demo = live_record()
    demo.mode = "Demo"
    window.add_record(demo)
    assert window._live_history == []
    assert not path.exists()


def test_deleting_a_live_scan_removes_it_from_the_file(qapp, tmp_path):
    path = tmp_path / "history.json"
    window = MainWindow(history_path=path)
    window.add_record(live_record())
    window.add_record(live_record("https://github.com/org/other"))
    assert len(load_live_history(path)) == 2
    window.delete_scan(0)
    assert len(window.history) == len(SEED_HISTORY) + 1
    assert [r.repo for r in load_live_history(path)] == ["https://github.com/org/repo"]

    again = MainWindow(history_path=path)
    assert len(again.history) == len(SEED_HISTORY) + 1


def test_deleting_a_seed_scan_does_not_touch_the_live_file(qapp, tmp_path):
    path = tmp_path / "history.json"
    window = MainWindow(history_path=path)
    window.add_record(live_record())
    window.delete_scan(len(window.history) - 1)  # a seed row
    assert len(load_live_history(path)) == 1


def test_recent_repos_add_duplicate_to_top_and_cap_at_five(tmp_path):
    settings = QSettings(str(tmp_path / "app.ini"), QSettings.IniFormat)
    assert load_recent_repos(settings) == []
    for repo in ["https://github.com/org/a", "https://github.com/org/b",
                 "https://github.com/org/c", "https://github.com/org/d",
                 "https://github.com/org/e", "https://github.com/org/f"]:
        save_recent_repo(settings, repo)
    assert load_recent_repos(settings) == [
        "https://github.com/org/f", "https://github.com/org/e",
        "https://github.com/org/d", "https://github.com/org/c",
        "https://github.com/org/b"]
    save_recent_repo(settings, "https://github.com/org/d")
    assert load_recent_repos(settings)[0] == "https://github.com/org/d"
    assert len(load_recent_repos(settings)) == 5
    assert save_recent_repo(settings, "  ") == load_recent_repos(settings)


def test_recent_repos_persist_and_show_in_the_repo_field(qapp, tmp_path):
    settings = QSettings(str(tmp_path / "app.ini"), QSettings.IniFormat)
    window = MainWindow(settings=settings, history_path=tmp_path / "history.json")
    window.scan_page.record_recent_repo("https://github.com/org/repo")
    window.scan_page.record_recent_repo("https://github.com/OWASP/NodeGoat")
    model = window.scan_page._recent_completer.model()
    assert model.stringList() == [
        "https://github.com/OWASP/NodeGoat", "https://github.com/org/repo"]

    again = MainWindow(settings=settings, history_path=tmp_path / "history.json")
    assert again.scan_page._recent_completer.model().stringList() == [
        "https://github.com/OWASP/NodeGoat", "https://github.com/org/repo"]


def test_scan_page_without_a_window_has_no_recent_repos(qapp):
    page = ScanPage(SAMPLE_FINDINGS, SAMPLE_OUTPUT)
    assert page._recent_completer.model().stringList() == []
    page.refresh_recent_repos(["https://github.com/org/repo"])
    assert page._recent_completer.model().stringList() == ["https://github.com/org/repo"]


def test_a_finished_live_scan_adds_its_repo_to_recent_repos(qapp, tmp_path):
    """add_record is where a finished scan lands, so it is where the repo is
    remembered. Before this fix nothing ever called record_recent_repo."""
    settings = QSettings(str(tmp_path / "app.ini"), QSettings.IniFormat)
    window = MainWindow(settings=settings, history_path=tmp_path / "history.json")
    assert window.scan_page._recent_completer.model().stringList() == []
    window.add_record(ScanRecord(repo="https://github.com/org/repo", model="DeepSeek",
                                 mode="Live", date="Dec 2, 2026", findings=[], output=[]))
    assert window.scan_page._recent_completer.model().stringList() == [
        "https://github.com/org/repo"]
    # A demo replay must not add its sample repo.
    window.add_record(ScanRecord(repo="sample-org/sample-backend", model="DeepSeek",
                                 mode="Demo", date="Dec 2, 2026", findings=[], output=[]))
    assert window.scan_page._recent_completer.model().stringList() == [
        "https://github.com/org/repo"]
