"""Tests for the Jira-style shell and the For you home page.

Every card and row comes from the scans, findings and activity in the app. Nothing is counted on the home page."""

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


def f(fid, severity, status, reason=""):
    return Finding(fid, severity, f"title {fid}", "a.py:1", status, "CWE-78", reason=reason)


def scan(repo, findings, date="Nov 30, 2026", model="Claude Opus", mode="Live"):
    return ScanRecord(repo, model, mode, date, findings, [])


def titles(home):
    return [row.title.text() for row in home.rows_shown()]


HISTORY = [scan("org/api", [f("V-1", "Low", "Open"), f("V-2", "High", "Open"), f("V-3", "Medium", "Verified")]),
           scan("org/web", [f("V-4", "High+", "Open"), f("V-5", "Low", "Disputed", "False positive"),
                            f("V-6", "High", "PR open")], date="Nov 29, 2026"),
           scan("org/api", [f("V-9", "High+", "Open")], date="Nov 1, 2026")]


def test_an_empty_app_explains_itself(qapp):
    home = gui.HomePage()
    home.set_data([], [])
    assert home.rows_shown() == [] and home.empty.text().startswith("Nothing needs review")
    assert home.repo_cards.itemAt(0).widget().text().startswith("No repositories yet")


def test_repository_cards_are_the_latest_scan_of_each_repo(qapp):
    home = gui.HomePage()
    home.set_data(HISTORY, [])
    cards = [home.repo_cards.itemAt(i).widget() for i in range(home.repo_cards.count() - 1)]
    assert [c.repo for c in cards] == ["org/api", "org/web"]
    assert "Last scan Nov 30, 2026" in cards[0].findChild(gui.QLabel, "homeMuted").text()


def test_needs_review_lists_open_findings_worst_first_from_latest_scans_only(qapp):
    home = gui.HomePage()
    home.set_data(HISTORY, [])
    assert home.TABS[home.tabs.currentIndex()] == "Needs review"
    assert titles(home) == ["V-4  title V-4", "V-2  title V-2", "V-1  title V-1"]  # V-9 is from an older scan


def test_worked_on_follows_the_activity_newest_first_once_per_finding(qapp):
    home = gui.HomePage()
    events = [ac.make_event("verified", "org/api", "V-3", "V-3 verified"),
              ac.make_event("disputed", "org/web", "V-5", "V-5 disputed"),
              ac.make_event("fix_accepted", "org/api", "V-3", "V-3 fix accepted"),
              ac.make_event("scan", "org/api", "", "Scan finished")]
    home.set_data(HISTORY, events)
    home.show_tab("Worked on")
    assert titles(home) == ["V-3  title V-3", "V-5  title V-5"]
    assert home.rows_shown()[0].detail.text().startswith("Verified  |  ")


def test_disputed_and_scans_tabs(qapp):
    home = gui.HomePage()
    home.set_data(HISTORY, [])
    home.show_tab("Disputed")
    assert titles(home) == ["V-5  title V-5"] and home.rows_shown()[0].detail.text() == "False positive"
    home.show_tab("Scans")
    assert titles(home) == ["org/api", "org/web", "org/api"]
    assert home.rows_shown()[1].detail.text() == "Claude Opus  |  Live  |  Nov 29, 2026  |  3 findings"


def test_long_lists_say_how_many_more(qapp):
    home = gui.HomePage()
    home.set_data([scan("org/api", [f(f"V-{i}", "Low", "Open") for i in range(home.ROWS + 4)])], [])
    assert len(home.rows_shown()) == home.ROWS and home.empty.text() == "4 more. Open Findings to see them all."


def test_sidebar_navigates_and_highlights_where_you_are(qapp, tmp_path):
    window = MainWindow(settings=QSettings(str(tmp_path / "s.ini"), QSettings.IniFormat))
    assert window.nav["For you"].isChecked()
    window.nav["Board"].click()
    assert window.stack.currentIndex() == window.FINDINGS and window.findings_page.view.currentIndex() == 1
    assert window.nav["Board"].isChecked() and not window.nav["For you"].isChecked()
    window.nav["Findings"].click()
    assert window.findings_page.view.currentIndex() == 0 and window.nav["Findings"].isChecked()
    window.nav["Scan runs"].click()
    assert window.stack.currentIndex() == window.RUNS and window.nav["Scan runs"].isChecked()
    window.nav["Reports"].click()
    assert window.stack.currentIndex() == window.REPORTS and window.nav["Reports"].isChecked()
    repo = window.history[0].repo
    assert window.repos_box.isHidden()
    window.repos_toggle.click()  # the drop-down
    assert not window.repos_box.isHidden() and window.repos_toggle.text().endswith("▾")
    window.repo_nav[repo].click()
    assert window.findings_page.repo_filter.currentText() == repo and window.repo_nav[repo].isChecked()
    assert not any(button.isChecked() for button in window.nav.values())
    window.home_button.click()
    assert window.stack.currentIndex() == window.HOME and window.nav["For you"].isChecked()


def test_the_top_bar_has_no_search_or_new_scan(qapp, tmp_path):
    window = MainWindow(settings=QSettings(str(tmp_path / "q.ini"), QSettings.IniFormat))
    assert not hasattr(window, "search") and not hasattr(window, "new_scan_button")
    assert window.findings_page.search.placeholderText() == "Search findings"  # search lives on Findings


def test_home_rows_open_the_finding_and_follow_decisions(qapp, tmp_path):
    window = MainWindow(settings=QSettings(str(tmp_path / "h.ini"), QSettings.IniFormat))
    home = window.home_page
    before = len(home.rows_shown())
    first = home.rows_shown()[0]
    first.click()
    assert window.stack.currentIndex() == window.SCAN
    assert first.title.text().startswith(window.scan_page.panel.finding.id)
    window.scan_page.panel.accept_btn.click()
    window.show_home()
    assert len(home.rows_shown()) == before - 1  # no longer needs review
    home.show_tab("Worked on")
    assert home.rows_shown()[0].detail.text().startswith("Fix accepted")


def test_new_repositories_appear_in_the_sidebar(qapp, tmp_path):
    window = MainWindow(settings=QSettings(str(tmp_path / "n.ini"), QSettings.IniFormat))
    window.add_record(scan("org/brand-new", [f("V-1", "Low", "Open")]))
    window.show_home()
    assert "org/brand-new" in window.repo_nav


def test_the_theme_switches_everything_and_is_remembered(qapp, tmp_path):
    ini = str(tmp_path / "t.ini")
    window = MainWindow(settings=QSettings(ini, QSettings.IniFormat))
    assert gui.THEME["name"] == "dark" and "#0A1424" in window.styleSheet()
    window.theme_button.click()
    try:
        assert gui.THEME["name"] == "light"
        assert "#0A1424" not in window.styleSheet() and "#FFFFFF" in window.styleSheet()
        assert gui.QColor("#38BDF8").name().upper() == "#0C66E4"  # painted colors follow too
        badge = window.home_page.rows_shown()[0].findChildren(gui.QLabel)[0]
        assert "#FFECEB" in badge.styleSheet().upper()  # a widget's own style follows (High: light red)
        assert "#C9372C" in gui.STATUS_LEGENDS[-1].text()
        again = MainWindow(settings=QSettings(ini, QSettings.IniFormat))
        assert gui.THEME["name"] == "light" and again.theme_button.toolTip() == "Switch to the dark theme"
        again.theme_button.click()
        assert gui.THEME["name"] == "dark" and "#0A1424" in again.styleSheet()
        badge = again.home_page.rows_shown()[0].findChildren(gui.QLabel)[0]
        assert "#5E1F24" in badge.styleSheet().upper()  # and back again
    finally:
        gui.THEME["name"] = "dark"


def test_accepted_and_verified_findings_keep_their_status_after_a_restart(qapp, tmp_path):
    ini = str(tmp_path / "keep.ini")
    window = MainWindow(settings=QSettings(ini, QSettings.IniFormat))
    window.home_page.rows_shown()[0].click()
    panel = window.scan_page.panel
    finding_id, repo = panel.finding.id, window.scan_page._scan_repo
    panel.accept_btn.click()
    panel.verify_btn.click()
    again = MainWindow(settings=QSettings(ini, QSettings.IniFormat))
    latest = again.history[gui.latest_scan_indexes(again.history)[repo]]
    assert next(f for f in latest.findings if f.id == finding_id).status == "Verified"
    assert finding_id not in [row.title.text().split()[0] for row in again.home_page.rows_shown()]


def test_the_logo_sits_in_the_centre_of_the_top_bar(qapp, tmp_path):
    window = MainWindow(settings=QSettings(str(tmp_path / "c.ini"), QSettings.IniFormat))
    for width in (1300, 1917):
        window.resize(width, 900)
        window.show()
        qapp.processEvents()
        logo = window.home_button
        centre = logo.mapTo(window, logo.rect().center()).x()
        assert abs(centre - window.width() / 2) <= 4, (width, centre)
    window.close()


def test_a_new_user_starts_empty_and_can_try_sample_data(qapp, tmp_path, monkeypatch):
    monkeypatch.setattr(gui, "SAMPLES_BY_DEFAULT", False)  # a real first launch
    ini = str(tmp_path / "new.ini")
    window = MainWindow(settings=QSettings(ini, QSettings.IniFormat))
    assert window.history == [] and window.repo_nav == {} and window.sample_tag.isHidden()
    window.findings_page.refresh(window.history)
    assert window.findings_page.empty.text().startswith("No findings yet")
    window.home_page.try_samples_btn.click()
    assert len(window.history) == len(gui.SEED_HISTORY) and not window.sample_tag.isHidden()
    assert window.repo_nav and window.home_page.rows_shown()
    again = MainWindow(settings=QSettings(ini, QSettings.IniFormat))  # the choice is remembered
    assert len(again.history) == len(gui.SEED_HISTORY)
    again.open_help_menu()
    assert again.help_actions["Sample data"].isChecked()
    again.help_menu.close()
    again.help_actions["Sample data"].trigger()  # and can be undone from the ? menu
    assert again.history == [] and again.sample_tag.isHidden() and again.repo_nav == {}


def test_removing_sample_data_keeps_your_own_scans(qapp, tmp_path, monkeypatch):
    monkeypatch.setattr(gui, "SAMPLES_BY_DEFAULT", False)
    window = MainWindow(settings=QSettings(str(tmp_path / "mine.ini"), QSettings.IniFormat))
    window.set_samples(True)
    mine = scan("org/mine", [f("V-1", "Low", "Open")])
    window.add_record(mine)
    window.set_samples(False)
    assert window.history == [mine]


def test_the_help_menu_has_getting_started_shortcuts_samples_and_about(qapp, tmp_path):
    window = MainWindow(settings=QSettings(str(tmp_path / "h.ini"), QSettings.IniFormat))
    assert window.help_button.objectName() == window.theme_button.objectName() == "roundButton"
    texts = [a.text() for a in window.help_menu.actions() if not a.isSeparator()]
    assert texts == ["Getting started", "Keyboard shortcuts", "Show sample data", "About VulnHunter"]
    window.help_button.click()
    assert window.help_menu.isVisible()
    window.help_menu.close()
    # The boxes themselves are not opened here: Qt's message boxes crash under the offscreen test display
    # (they open fine on a real one). Their content is checked instead.
    keys = dict(window.SHORTCUTS)
    assert "Ctrl + 0" in keys and "Ctrl + Left / Ctrl + Right" in keys


def test_new_scan_is_on_the_home_page_and_in_the_sidebar_and_cards_have_no_letter_box(qapp, tmp_path):
    window = MainWindow(settings=QSettings(str(tmp_path / "n2.ini"), QSettings.IniFormat))
    for button in (window.home_page.new_scan_btn, window.side_new_scan):
        window.show_home()
        button.click()
        assert window.stack.currentIndex() == window.SCAN
    card = window.home_page.repo_cards.itemAt(0).widget()
    assert card.objectName() == "repoCard"
    assert card.findChildren(gui.QLabel)[0] is card.name  # the name comes first: no initial in a box


def test_a_renamed_scan_run_and_finding_keep_their_names_after_a_restart(qapp, tmp_path):
    ini = str(tmp_path / "r.ini")
    window = MainWindow(settings=QSettings(ini, QSettings.IniFormat))
    runs = window.history_page
    window.show_history()
    repo = window.history[0].repo
    item = runs.start_rename(0)
    assert item.text() == repo
    item.setText("Friday release check")
    qapp.processEvents()
    assert window.history[0].name == "Friday release check" and window.history[0].repo == repo

    window.show_findings()
    page = window.findings_page
    original = page._shown[0][2].title
    finding_id, finding_repo = page._shown[0][2].id, page._shown[0][1]
    page.table.item(0, 2).setText("Shell injection in the downloader")
    qapp.processEvents()
    assert any(page.table.item(r, 2).text() == "Shell injection in the downloader" for r in range(page.table.rowCount()))

    again = MainWindow(settings=QSettings(ini, QSettings.IniFormat))
    assert again.history[0].name == "Friday release check"
    again.show_history()
    assert "Friday release check" in [again.history_page.table.item(r, 0).text()
                                      for r in range(again.history_page.table.rowCount())]
    found = [f for r in again.history if r.repo == finding_repo for f in r.findings if f.id == finding_id]
    assert found and all(f.title == "Shell injection in the downloader" for f in found)

    again.rename_finding(finding_repo, finding_id, "")  # an empty title restores the scan's own
    assert all(f.title == original for f in found)
    again.rename_scan(0, "")
    assert again.history[0].name == ""


def test_a_finding_can_be_renamed_from_its_open_details(qapp, tmp_path):
    window = MainWindow(settings=QSettings(str(tmp_path / "p.ini"), QSettings.IniFormat))
    window.home_page.rows_shown()[1].click()
    page = window.scan_page
    finding_id = page.panel.finding.id
    page.panel.rename_btn.click()
    row = page._rows.index(page._expanded)
    page.table.item(row, 2).setText("My own title")
    qapp.processEvents()
    qapp.processEvents()
    shown = [page.table.item(r, 2).text() for r in range(page.table.rowCount()) if page.table.item(r, 2)]
    assert "My own title" in shown
    window.show_home()
    assert f"{finding_id}  My own title" in [r.title.text() for r in window.home_page.rows_shown()]
