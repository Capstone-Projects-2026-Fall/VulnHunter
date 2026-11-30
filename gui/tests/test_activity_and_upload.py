"""Tests for the activity history in the window, and for choosing a folder or a zip to scan or import."""

import zipfile

import pytest
from PyQt5.QtCore import QSettings
from PyQt5.QtWidgets import QApplication, QMessageBox

from gui import main_gui as gui
from gui.data import activity as ac
from gui.data import archives
from gui.data.mock_data import SAMPLE_FINDINGS, SAMPLE_OUTPUT
from gui.main_gui import MainWindow, ScanPage


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    yield app


@pytest.fixture(autouse=True)
def uploads_in_temp(tmp_path, monkeypatch):
    monkeypatch.setattr(archives, "UPLOAD_DIR", tmp_path / "uploads")


def new_window(tmp_path, name="a.ini"):
    return MainWindow(settings=QSettings(str(tmp_path / name), QSettings.IniFormat))


def run_demo_scan(window):
    page = window.scan_page
    page.demo.setChecked(True)
    page.start_scan()
    page.timer.stop()
    for _ in range(len(page._run_output) + 1):
        page._next_line()


def results_folder(root):
    root.mkdir(parents=True, exist_ok=True)
    (root / "README.md").write_text(
        "# VulnHunter Security Audit Report\n\n"
        "**Run ID**: demo-app_VULNHUNT_RESULTS_2026-11-02-101500\n**Repository**: https://github.com/example-org/demo-app\n"
        "**Audit Date**: 2026-11-02\n**Branch**: main [abc1234]\n**Model**: claude-opus-5-5\n"
        "**Findings Summary**: 0 High+, 1 High, 0 Medium, 0 Low, 0 Informational\n\n"
        "| ID | Title | CWE | Severity | Status |\n|---|---|---|---|---|\n| VULN-001 | A | CWE-78 | High | Confirmed |\n\n"
        "### [VULN-001] A\n| Field | Value |\n|---|---|\n| **Severity** | High |\n| **CWE** | CWE-78 |\n"
        "| **Location** | a.py:1 |\n| **Status** | Confirmed |\n", encoding="utf-8")
    return root


def zip_of(folder, target):
    with zipfile.ZipFile(target, "w") as zf:
        for path in folder.rglob("*"):
            zf.write(path, f"{folder.name}/{path.relative_to(folder).as_posix()}")
    return target


# ---------------------------------------------------------------- activity

def test_scans_and_decisions_are_logged_shown_on_reports_and_in_the_finding(qapp, tmp_path):
    window = new_window(tmp_path)
    assert window.activity == [] and "no activity" in window.reports_page.activity_summary.text()
    run_demo_scan(window)
    assert [e.kind for e in window.activity] == ["scan"]
    page = window.scan_page
    page._on_row_clicked(0, 0)
    panel = page.panel
    finding_id = panel.finding.id
    assert panel.history_label.isHidden()  # nothing has happened to it yet

    panel.accept_btn.click()
    panel._open_form()  # opening the form is not a decision
    assert [e.kind for e in window.activity] == ["fix_accepted", "scan"]
    panel.verify_btn.click()
    assert window.activity[0].kind == "verified" and window.activity[0].finding_id == finding_id
    assert not panel.history_label.isHidden()
    assert panel.history_label.text().splitlines()[0].endswith(f"{finding_id} verified")
    assert len(panel.history_label.text().splitlines()) == 2

    other = page._rows[1]
    page.select_finding(other.id)
    page.panel._open_form()
    page.panel.decision_reason.setCurrentIndex(1)
    page.panel.decision_save.click()
    assert window.activity[0].kind == "disputed" and window.activity[0].text.startswith(f"{other.id} disputed: ")

    reports = window.reports_page
    summary = reports.activity_summary.text()
    assert summary.startswith("Last 7 days:") and "1 scan" in summary and "1 verified" in summary and "1 dispute" in summary
    assert reports.activity_rows.count() == 4 and reports.activity_empty.isHidden()


def test_activity_survives_a_restart_and_deleting_a_scan_is_logged(qapp, tmp_path):
    window = new_window(tmp_path)
    run_demo_scan(window)
    window.delete_scan(0)
    assert [e.kind for e in window.activity] == ["deleted", "scan"]
    again = new_window(tmp_path)
    assert [e.kind for e in again.activity] == ["deleted", "scan"]
    assert again.reports_page.activity_rows.count() == 2


# ---------------------------------------------------------------- choosing a folder or a zip to scan

def test_browsing_for_a_folder_fills_the_repository_box_and_switches_to_a_real_scan(qapp, tmp_path, monkeypatch):
    page = ScanPage(SAMPLE_FINDINGS, SAMPLE_OUTPUT)
    assert page.demo.isChecked() and page.browse_btn.menu() is not None
    monkeypatch.setattr(gui.QFileDialog, "getExistingDirectory", lambda *a, **k: "")
    assert page.browse_folder() is None and page.repo.text() == "" and page.demo.isChecked()  # cancelled
    monkeypatch.setattr(gui.QFileDialog, "getExistingDirectory", lambda *a, **k: str(tmp_path))
    assert page.browse_folder() == str(tmp_path)
    assert page.repo.text() == str(tmp_path) and not page.demo.isChecked()


def test_browsing_for_a_zip_unpacks_it_safely_and_uses_the_folder(qapp, tmp_path, monkeypatch):
    project = tmp_path / "proj"
    (project / "src").mkdir(parents=True)
    (project / "src" / "app.py").write_text("print(1)\n", encoding="utf-8")
    zipped = zip_of(project, tmp_path / "proj.zip")
    page = ScanPage(SAMPLE_FINDINGS, SAMPLE_OUTPUT)
    monkeypatch.setattr(gui.QFileDialog, "getOpenFileName", lambda *a, **k: (str(zipped), ""))
    folder = page.browse_zip()
    assert folder and (tmp_path / "uploads") in __import__("pathlib").Path(folder).parents
    assert (__import__("pathlib").Path(folder) / "src" / "app.py").is_file()
    assert page.repo.text() == folder and not page.demo.isChecked() and page.error_banner.isHidden()


def test_a_bad_zip_shows_why_and_changes_nothing(qapp, tmp_path, monkeypatch):
    bad = tmp_path / "notzip.zip"
    bad.write_text("not a zip")
    page = ScanPage(SAMPLE_FINDINGS, SAMPLE_OUTPUT)
    monkeypatch.setattr(gui.QFileDialog, "getOpenFileName", lambda *a, **k: (str(bad), ""))
    assert page.browse_zip() is None
    assert "not a zip file" in page.error_banner.label.text() and page.repo.text() == "" and page.demo.isChecked()
    monkeypatch.setattr(gui.QFileDialog, "getOpenFileName", lambda *a, **k: ("", ""))
    assert page.browse_zip() is None


# ---------------------------------------------------------------- importing a zip or a README.md

def test_import_accepts_a_zip_of_a_results_folder(qapp, tmp_path):
    zipped = zip_of(results_folder(tmp_path / "demo-app_RESULTS"), tmp_path / "results.zip")
    window = new_window(tmp_path)
    record = window.import_results(str(zipped))
    assert record is not None and record.mode == "Imported" and record.repo == "example-org/demo-app"
    assert window.activity[0].kind == "imported"
    assert "Imported results: example-org/demo-app, 1 finding" == window.activity[0].text


def test_import_accepts_the_readme_itself_and_refuses_other_files(qapp, tmp_path, monkeypatch):
    folder = results_folder(tmp_path / "res")
    window = new_window(tmp_path)
    assert window.import_results(str(folder / "README.md")) is not None
    shown = []
    monkeypatch.setattr(QMessageBox, "warning", lambda parent, title, text: shown.append(text))
    other = tmp_path / "notes.txt"
    other.write_text("x")
    count = len(window.history)
    assert window.import_results(str(other)) is None and len(window.history) == count
    assert "results folder, a .zip of one, or its README.md" in shown[0]
    bad = tmp_path / "bad.zip"
    bad.write_text("not a zip")
    assert window.import_results(str(bad)) is None and "not a zip file" in shown[1]


def test_the_import_zip_button_asks_for_a_zip(qapp, tmp_path, monkeypatch):
    zipped = zip_of(results_folder(tmp_path / "r2"), tmp_path / "r2.zip")
    monkeypatch.setattr(gui.QFileDialog, "getOpenFileName", lambda *a, **k: (str(zipped), ""))
    window = new_window(tmp_path)
    window.show_findings()
    window.findings_page.import_zip_btn.click()
    assert window.history[0].mode == "Imported"
