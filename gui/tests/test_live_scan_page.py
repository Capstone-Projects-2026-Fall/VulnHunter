"""Tests for running a live scan from the scan page, against the fake `claude` (never a real provider)."""

import sys
import time
from pathlib import Path

import pytest
from PyQt5.QtCore import QCoreApplication, QSettings
from PyQt5.QtWidgets import QApplication

from gui import main_gui as gui
from gui.data.mock_data import SAMPLE_FINDINGS, SAMPLE_OUTPUT
from gui.main_gui import MainWindow, ScanPage

KEY = "sk-ant-test-0123456789abcdef"
FAKE = Path(__file__).with_name("fake_claude.py")


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    yield app


@pytest.fixture
def skills(tmp_path):
    folder = tmp_path / "skills" / "vulnhunt"
    (folder / "phases").mkdir(parents=True)
    (folder / "SKILL.md").write_text("# skill", encoding="utf-8")
    return folder


@pytest.fixture
def repo(tmp_path):
    folder = tmp_path / "my-app"
    folder.mkdir()
    return folder


def wait_until(condition, seconds=60):
    deadline = time.time() + seconds
    while time.time() < deadline and not condition():
        QCoreApplication.processEvents()
        time.sleep(0.02)
    QCoreApplication.processEvents()
    return condition()


def live_page(repo, skills, monkeypatch, mode="ok", key=KEY, confirm=True):
    monkeypatch.setenv("FAKE_CLAUDE_MODE", mode)
    page = ScanPage(SAMPLE_FINDINGS, SAMPLE_OUTPUT)
    page.demo.setChecked(False)
    page.repo.setText(str(repo))
    page.credentials_source = lambda provider: {"api_key": key, "base_url": ""}
    page.live_options = {"claude": [sys.executable, str(FAKE)], "skills_dir": skills, "timeout": 60}
    asked = []
    page.confirm_live = lambda model, name: asked.append((model, name)) or confirm
    page.asked = asked
    page.records, page.states, page.key_requests = [], [], []
    page.finished.connect(page.records.append)
    page.live_state_changed.connect(page.states.append)
    page.api_key_needed.connect(lambda: page.key_requests.append(True))
    return page


def test_without_a_key_the_scan_does_not_start_and_the_api_settings_are_requested(qapp, repo, skills, monkeypatch):
    page = live_page(repo, skills, monkeypatch, key="")
    page.start_scan()
    assert not page.live_running() and page.asked == []
    assert not page.error_banner.isHidden() and "API key" in page.error_banner.label.text()
    assert page.key_requests == [True] and page.states == []


def test_a_bad_repository_or_missing_tools_are_explained_before_any_cost(qapp, repo, skills, monkeypatch, tmp_path):
    page = live_page(repo, skills, monkeypatch)
    page.repo.setText("")
    page.start_scan()
    assert "repository to scan" in page.error_banner.label.text() and not page.live_running()
    page.repo.setText("--upload-pack=evil")
    page.start_scan()
    assert not page.live_running() and not page.error_banner.isHidden()
    page.repo.setText(str(repo))
    page.live_options = {"claude": [sys.executable, str(FAKE)], "skills_dir": tmp_path / "nowhere"}
    page.start_scan()
    assert "skill is not installed" in page.error_banner.label.text() and page.asked == []


def test_declining_the_cost_question_spends_nothing(qapp, repo, skills, monkeypatch):
    page = live_page(repo, skills, monkeypatch, confirm=False)
    page.start_scan()
    assert page.asked == [("Claude Opus", "my-app")]
    assert not page.live_running() and page.states == [] and page.table.rowCount() == 0


def test_a_live_scan_fills_the_page_and_joins_the_history(qapp, repo, skills, monkeypatch):
    page = live_page(repo, skills, monkeypatch)
    page.start_scan()
    assert page.live_running() and not page.live_bar.isHidden() and page.states == [True]
    assert not page.scan_btn.isEnabled() and page.live_bar.spinner.is_spinning() is not None
    assert wait_until(lambda: not page.live_running())
    assert page.states == [True, False] and page.live_bar.isHidden() and page.scan_btn.isEnabled()
    assert len(page.records) == 1
    record = page.records[0]
    assert record.mode == "Live" and record.repo == "example-org/live-app" and record.model == "Claude Opus"  # the name comes from the report
    assert page.table.rowCount() == len(record.findings) == 2
    assert not page.banner.isHidden() and "live scan" in page.banner.label.text()
    assert page.error_banner.isHidden() and "Started agent" in page.output.toPlainText()
    assert page.live_bar.stats.text().startswith("Step ")


def test_the_bar_shows_the_step_time_and_tokens(qapp):
    bar = gui.LiveScanBar()
    bar.start()
    bar.set_progress(1, 84_000)
    text = bar.stats.text()
    assert "Step 2 of 4: Hunt" in text and "Time 0:00" in text and "Tokens used 84k" in text
    bar.set_progress(9, 1_500_000)  # a step past the end is held at the last one
    assert "Step 4 of 4" in bar.stats.text() and "1.50M" in bar.stats.text()
    assert bar.clock(3725) == "1:02:05" and bar.clock(65) == "1:05"
    bar.stop()
    assert bar.isHidden() and not bar.is_running()


def test_a_failed_scan_shows_the_reason_and_adds_nothing(qapp, repo, skills, monkeypatch):
    page = live_page(repo, skills, monkeypatch, mode="rate_limit")
    page.start_scan()
    assert wait_until(lambda: not page.live_running())
    assert page.records == [] and page.table.rowCount() == 0 and page.scan_btn.isEnabled()
    assert "rate limiting this key" in page.error_banner.label.text()
    assert KEY not in page.output.toPlainText() and KEY not in page.error_banner.label.text()


def test_a_scan_can_be_cancelled_and_the_page_is_ready_again(qapp, repo, skills, monkeypatch):
    page = live_page(repo, skills, monkeypatch, mode="slow")
    page.start_scan()
    assert wait_until(lambda: "Started agent" in page.output.toPlainText())
    page.live_bar.cancel_btn.click()
    assert not page.live_bar.cancel_btn.isEnabled()  # one click is enough
    assert wait_until(lambda: not page.live_running())
    assert page.records == [] and "cancelled" in page.error_banner.label.text()
    assert page.scan_btn.isEnabled() and page.live_bar.isHidden()


def test_other_scans_cannot_replace_a_running_one(qapp, repo, skills, monkeypatch):
    page = live_page(repo, skills, monkeypatch, mode="slow")
    page.start_scan()
    assert wait_until(lambda: "Started agent" in page.output.toPlainText())
    page.reset()
    page.show_record(gui.SEED_HISTORY[0])
    assert page.live_running() and page.repo.text() == str(repo)
    page.start_scan()  # a second scan cannot start
    assert page.states == [True]
    page.shutdown()
    assert wait_until(lambda: not page.live_running())


def test_the_window_gives_the_scan_page_the_saved_key_and_opens_settings_when_it_is_missing(qapp, tmp_path):
    window = MainWindow(settings=QSettings(str(tmp_path / "w.ini"), QSettings.IniFormat))
    provider = "claude"
    assert window.scan_page.credentials_source(provider)["api_key"] == ""
    window.connector_page.api_key.setText(KEY)
    assert window.scan_page.credentials_source(provider)["api_key"] == KEY
    window.scan_page.demo.setChecked(False)
    window.scan_page.repo.setText(str(tmp_path))
    window.connector_page.api_key.clear()
    window.scan_page.start_scan()
    assert window.api_popover is not None and window.api_popover.isVisible()
    window.api_popover.close()


def test_closing_the_window_stops_a_running_scan(qapp, repo, skills, monkeypatch, tmp_path):
    monkeypatch.setenv("FAKE_CLAUDE_MODE", "slow")
    window = MainWindow(settings=QSettings(str(tmp_path / "c.ini"), QSettings.IniFormat))
    page = window.scan_page
    page.demo.setChecked(False)
    page.repo.setText(str(repo))
    page.credentials_source = lambda provider: {"api_key": KEY, "base_url": ""}
    page.live_options = {"claude": [sys.executable, str(FAKE)], "skills_dir": skills, "timeout": 60}
    page.confirm_live = lambda model, name: True
    page.start_scan()
    assert wait_until(lambda: "Started agent" in page.output.toPlainText())
    worker = page._worker
    window.close()
    assert not worker.isRunning()
    wait_until(lambda: not page.live_running(), 10)


def test_a_live_scan_comes_back_after_a_restart_with_what_it_measured(qapp, repo, skills, monkeypatch, tmp_path):
    from dataclasses import replace
    ini = str(tmp_path / "live.ini")
    first = MainWindow(settings=QSettings(ini, QSettings.IniFormat))
    page = first.scan_page
    monkeypatch.setenv("FAKE_CLAUDE_MODE", "ok")
    page.demo.setChecked(False)
    page.repo.setText(str(repo))
    page.credentials_source = lambda provider: {"api_key": KEY, "base_url": ""}
    page.live_options = {"claude": [sys.executable, str(FAKE)], "skills_dir": skills, "timeout": 60}
    page.confirm_live = lambda model, name: True
    page.start_scan()
    assert wait_until(lambda: not page.live_running())
    live = first.history[0]
    assert live.mode == "Live" and live.source

    again = MainWindow(settings=QSettings(ini, QSettings.IniFormat))
    restored = again.history[0]
    assert restored.mode == "Live" and restored.source == live.source
    assert (restored.repo, restored.model, restored.tokens, restored.duration, restored.cost_usd) == \
        (live.repo, live.model, live.tokens, live.duration, live.cost_usd)
    assert [f.id for f in restored.findings] == [f.id for f in live.findings]

    again.delete_scan(0)  # deleting it removes it for good
    assert all(r.source != live.source for r in MainWindow(settings=QSettings(ini, QSettings.IniFormat)).history)


def test_a_stuck_scan_shows_a_warning_you_can_dismiss_or_act_on(qapp, repo, skills, monkeypatch):
    page = live_page(repo, skills, monkeypatch, mode="loop_slow")
    bar = page.live_bar
    assert bar.token_limit() == 1_000_000  # the default warning limit
    page.start_scan()
    assert page._worker.token_limit == 1_000_000
    assert wait_until(lambda: not bar.alert.isHidden())
    assert wait_until(lambda: bar.alerts_shown >= 2)  # the loop, then the 1M limit
    text = bar.alert_label.text()
    assert "Read call" in text and "past your 1M warning limit" in text  # both are listed, neither hides the other
    assert "Warning:" in page.output.toPlainText()
    bar.keep_btn.click()
    assert bar.alert.isHidden() and page.live_running()  # Keep going leaves the scan running
    bar.limit_box.setCurrentIndex([v for _n, v in bar.LIMITS].index(5_000_000))
    assert page._worker.token_limit == 5_000_000  # the limit can change mid-scan
    bar.show_alert("test")
    bar.stop_btn.click()  # Stop scan cancels
    assert wait_until(lambda: not page.live_running())
    assert page.records == [] and "cancelled" in page.error_banner.label.text()
    bar.limit_box.setCurrentIndex(0)  # changing the limit after the scan does nothing harmful
