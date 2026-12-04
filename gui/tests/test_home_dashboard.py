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
    assert "Board" not in window.nav  # the board is the List | Board switch on Findings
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


def test_new_scan_is_in_the_sidebar_once_and_cards_have_no_letter_box(qapp, tmp_path):
    window = MainWindow(settings=QSettings(str(tmp_path / "n2.ini"), QSettings.IniFormat))
    assert not hasattr(window.home_page, "new_scan_btn")
    window.side_new_scan.click()
    assert window.stack.currentIndex() == window.SCAN
    window.show_home()
    card = window.home_page.repo_cards.itemAt(0).widget()
    assert card.objectName() == "repoCard"
    assert card.findChildren(gui.QLabel)[0] is card.name  # the name comes first: no initial in a box


def click_cell(table, row, column):
    from PyQt5.QtCore import Qt
    from PyQt5.QtTest import QTest
    QTest.mouseClick(table.viewport(), Qt.LeftButton, pos=table.visualItemRect(table.item(row, column)).center())
    QApplication.processEvents()


def runs_window(qapp, ini):
    window = MainWindow(settings=QSettings(ini, QSettings.IniFormat))
    window.resize(1500, 900)
    window.show()
    window.show_history()
    qapp.processEvents()
    return window


def test_clicking_a_scan_name_twice_renames_it_and_clicking_away_saves(qapp, tmp_path):
    ini = str(tmp_path / "r.ini")
    window = runs_window(qapp, ini)
    runs = window.history_page
    repo = window.history[0].repo
    click_cell(runs.table, 0, 0)  # first click only picks the row
    assert runs.editor() is None and window.stack.currentIndex() == window.RUNS
    click_cell(runs.table, 0, 0)  # a second, slow click: type a new name
    assert runs.editor() is None  # it waits in case this is a double click
    assert wait_for(lambda: runs.editor() is not None)
    editor = runs.editor()
    assert editor is not None and editor.text() == repo
    editor.setText("Friday release check")
    from PyQt5.QtCore import Qt
    from PyQt5.QtTest import QTest
    QTest.mouseClick(runs.title, Qt.LeftButton)  # click away, on something that cannot take focus
    qapp.processEvents()
    qapp.processEvents()
    assert window.history[0].name == "Friday release check" and window.history[0].repo == repo
    assert runs.table.item(0, 0).text() == "Friday release check"

    again = runs_window(qapp, ini)
    assert again.history[0].name == "Friday release check"
    again.rename_scan(0, "")  # an empty name goes back to the repository name
    qapp.processEvents()
    assert again.history[0].name == ""


def double_click(table, row, column):
    """A real double click: press and release, then the double click and its release."""
    from PyQt5.QtCore import Qt
    from PyQt5.QtTest import QTest
    spot = table.visualItemRect(table.item(row, column)).center()
    QTest.mouseClick(table.viewport(), Qt.LeftButton, pos=spot)
    QTest.mouseDClick(table.viewport(), Qt.LeftButton, pos=spot)
    QTest.mouseRelease(table.viewport(), Qt.LeftButton, pos=spot)
    QApplication.processEvents()


def wait_for(condition, seconds=3):
    import time
    end = time.time() + seconds
    while time.time() < end and not condition():
        QApplication.processEvents()
        time.sleep(0.02)
    return condition()


@pytest.mark.parametrize("column", [0, 1])
def test_a_double_click_opens_the_scan_and_never_starts_a_rename(qapp, tmp_path, column):
    window = runs_window(qapp, str(tmp_path / f"d{column}.ini"))
    runs = window.history_page
    double_click(runs.table, 0, column)
    assert window.stack.currentIndex() == window.SCAN
    assert not wait_for(lambda: runs.editor() is not None, 1)


def test_one_click_only_selects_and_a_second_click_on_another_column_does_nothing(qapp, tmp_path):
    window = runs_window(qapp, str(tmp_path / "s.ini"))
    runs = window.history_page
    click_cell(runs.table, 0, 1)
    click_cell(runs.table, 0, 1)
    assert window.stack.currentIndex() == window.RUNS and not wait_for(lambda: runs.editor() is not None, 1)
    assert not hasattr(window.findings_page, "rename_record")


def test_the_right_click_menu_opens_or_renames_a_scan(qapp, tmp_path):
    from PyQt5.QtCore import QPoint
    window = runs_window(qapp, str(tmp_path / "m.ini"))
    runs = window.history_page
    menu = runs.row_menu(1)
    assert [a.text() for a in menu.actions()] == ["Open", "Rename"]
    menu.actions()[1].trigger()
    assert runs.editor() is not None and runs.editor().text() == window.history[1].repo
    runs.finish_rename()
    qapp.processEvents()
    runs.table.customContextMenuRequested.emit(QPoint(20, 10))  # a real right click shows it
    assert runs.table.currentRow() == 0
    for widget in qapp.topLevelWidgets():
        if isinstance(widget, gui.QMenu) and widget.isVisible():
            widget.close()
    runs.row_menu(0).actions()[0].trigger()
    assert window.stack.currentIndex() == window.SCAN



def test_real_findings_cannot_be_marked_fixed_or_verified_by_the_mock_buttons(qapp):
    finding = Finding("V-1", "High", "t", "a.py:1", "Open", "CWE-78", imported=True)
    panel = gui.FindingPanel(finding)
    assert not panel.accept_btn.isEnabled() and not panel.verify_btn.isEnabled() and panel.dispute_btn.isEnabled()
    assert "not connected" in panel.action_note.text() and "not connected" in panel.accept_btn.toolTip()
    sample = gui.FindingPanel(Finding("V-2", "High", "t", "a.py:1", "Open", "CWE-78"))
    assert sample.accept_btn.isEnabled()


def test_an_old_mocked_status_is_not_restored_onto_a_real_finding(qapp, tmp_path):
    settings = QSettings(str(tmp_path / "m.ini"), QSettings.IniFormat)
    gui.save_status(settings, "org/a", Finding("V-1", "High", "t", "a.py:1", "Verified", "CWE-78"))
    real = Finding("V-1", "High", "t", "a.py:1", "Open", "CWE-78", imported=True)
    sample = Finding("V-1", "High", "t", "a.py:1", "Open", "CWE-78")
    gui.apply_disputes(settings, "org/a", [real, sample])
    assert real.status == "Open" and sample.status == "Verified"


def test_the_dispute_form_scrolls_into_view(qapp, tmp_path):
    window = MainWindow(settings=QSettings(str(tmp_path / "d.ini"), QSettings.IniFormat))
    window.resize(*gui.MIN_WINDOW_SIZE)
    window.show()
    window.home_page.rows_shown()[0].click()
    for _ in range(5):
        qapp.processEvents()
    page = window.scan_page
    page.panel.dispute_btn.click()
    for _ in range(5):
        qapp.processEvents()
    button = page.panel.decision_save
    bottom = button.mapTo(page.table.viewport(), button.rect().bottomLeft()).y()
    assert 0 < bottom <= page.table.viewport().height(), (bottom, page.table.viewport().height())


def test_demo_is_unticked_for_a_new_scan_once_a_key_is_connected(qapp, tmp_path):
    window = MainWindow(settings=QSettings(str(tmp_path / "c.ini"), QSettings.IniFormat))
    window.new_scan()
    assert window.scan_page.demo.isChecked()  # no key: demo
    window.connector_page.connected.emit("claude", "Claude (Anthropic)")
    assert not window.scan_page.demo.isChecked()
    window.new_scan()
    assert not window.scan_page.demo.isChecked()
    window.connector_page.disconnected.emit()
    window.new_scan()
    assert window.scan_page.demo.isChecked()


def test_the_key_check_model_is_tucked_under_advanced_for_claude(qapp, tmp_path):
    window = MainWindow(settings=QSettings(str(tmp_path / "a.ini"), QSettings.IniFormat))
    page = window.connector_page
    assert page.model_id.isHidden()
    page.advanced_toggle.setChecked(True)
    assert not page.model_id.isHidden() and page.model_label.text() == "Key check model"
