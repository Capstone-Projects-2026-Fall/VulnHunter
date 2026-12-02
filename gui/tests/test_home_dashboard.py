"""Tests for the home dashboard: every number and row comes from the scans, findings and activity in the app."""

from dataclasses import replace

import pytest
from PyQt5.QtCore import QSettings
from PyQt5.QtWidgets import QApplication

from gui import main_gui as gui
from gui.data import activity as ac
from gui.data.mock_data import Finding, ScanRecord
from gui.main_gui import MainWindow


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    yield app


def f(fid, severity, status):
    return Finding(fid, severity, f"title {fid}", "a.py:1", status, "CWE-78")


def scan(repo, findings, date="Nov 30, 2026", model="Claude Opus", mode="Live"):
    return ScanRecord(repo, model, mode, date, findings, [])


def test_an_empty_app_says_so_instead_of_showing_zeros_without_context(qapp):
    home = gui.HomePage()
    home.set_data([], [])
    assert [home.counts[g].text() for g in ("Open", "In progress", "Disputed", "Done")] == ["0", "0", "0", "0"]
    assert home.summary.text().startswith("No scans yet")
    assert home.attention_rows.count() == 0 and home.attention_empty.text() == "No open findings."


def test_counts_and_the_open_list_use_only_the_latest_scan_of_each_repo(qapp):
    old = scan("org/api", [f("V-9", "High+", "Open")], date="Nov 1, 2026")
    history = [scan("org/api", [f("V-1", "Low", "Open"), f("V-2", "High", "Open"), f("V-3", "Medium", "Verified")]),
               scan("org/web", [f("V-4", "High+", "Open"), f("V-5", "Low", "Disputed"), f("V-6", "High", "PR open")]),
               old]
    home = gui.HomePage()
    home.set_data(history, [])
    assert [home.counts[g].text() for g in ("Open", "In progress", "Disputed", "Done")] == ["3", "1", "1", "1"]
    assert home.summary.text() == "3 open findings across 2 repositories"
    titles = [home.attention_rows.itemAt(i).widget().title.text() for i in range(home.attention_rows.count())]
    assert titles == ["V-4  title V-4", "V-2  title V-2", "V-1  title V-1"]  # worst first; V-9 is from an old scan
    assert home.attention_empty.isHidden()


def test_long_lists_are_cut_with_a_count_of_the_rest(qapp):
    findings = [f(f"V-{i}", "Low", "Open") for i in range(9)]
    home = gui.HomePage()
    home.set_data([scan("org/api", findings)], [])
    assert home.attention_rows.count() == home.ATTENTION_ROWS
    assert home.attention_empty.text() == "3 more open findings." and not home.attention_empty.isHidden()


def test_last_scan_and_recent_activity_come_from_the_history(qapp):
    home = gui.HomePage()
    events = [ac.make_event("verified", "org/api", "V-1", f"V-1 verified {i}") for i in range(8)]
    home.set_data([scan("org/api", [f("V-1", "Low", "Open")], model="DeepSeek", mode="Imported")], events)
    assert home.last_rows.itemAt(0).widget().title.text() == "org/api"
    assert home.last_rows.itemAt(1).widget().text() == "DeepSeek  |  Imported  |  Nov 30, 2026"
    assert home.activity_rows.count() == home.ACTIVITY_ROWS
    assert home.activity_rows.itemAt(0).widget().text().endswith("V-1 verified 0")


def test_clicks_open_the_right_finding_scan_and_filtered_list(qapp, tmp_path):
    window = MainWindow(settings=QSettings(str(tmp_path / "h.ini"), QSettings.IniFormat))
    home = window.home_page
    first = home.attention_rows.itemAt(0).widget()
    first.click()
    assert window.stack.currentIndex() == window.SCAN and window.scan_page.panel is not None
    assert first.title.text().startswith(window.scan_page.panel.finding.id)

    window.show_home()
    home.last_rows.itemAt(0).widget().click()
    assert window.stack.currentIndex() == window.SCAN and window.scan_page.breadcrumb.current.text() == window.history[0].repo

    window.findings_page.set_view("Board")
    window.show_home()
    home.count_cards["Open"].clicked.emit()
    page = window.findings_page
    assert window.stack.currentIndex() == window.FINDINGS and page.view.currentIndex() == 0  # the list, not the board
    assert page._shown and all(gui.status_group(e[2].status) == "Open" for e in page._shown)
    assert page.chips["Open"].isChecked()


def test_the_dashboard_follows_new_decisions_when_you_come_back(qapp, tmp_path):
    window = MainWindow(settings=QSettings(str(tmp_path / "d.ini"), QSettings.IniFormat))
    home = window.home_page
    before = int(home.counts["Open"].text())
    home.attention_rows.itemAt(0).widget().click()
    window.scan_page.panel.accept_btn.click()
    window.show_home()
    assert int(home.counts["Open"].text()) == before - 1
    assert "fix accepted" in home.activity_rows.itemAt(0).widget().text()
