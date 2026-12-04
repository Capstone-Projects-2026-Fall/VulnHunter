"""Tests for reading a VulnHunt results folder and importing it into the GUI.

The folders here are built in a temp directory from invented reports in the same format as a real
scan. A check against a real results folder runs only when ``VULNHUNTER_TEST_RESULTS_DIR`` points at one.
No scan, network, or Claude account is involved.
"""

import os
from pathlib import Path

import pytest
from PyQt5.QtCore import QSettings
from PyQt5.QtWidgets import QApplication, QMessageBox

from gui import main_gui as gui
from gui.data import results_parser as rp
from gui.data.mock_data import SEED_HISTORY, repo_name
from gui.main_gui import MainWindow


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    yield app


@pytest.fixture(autouse=True)
def isolated_settings(tmp_path, monkeypatch):
    real = QSettings
    monkeypatch.setattr(gui, "QSettings", lambda *_args: real(str(tmp_path / "app.ini"), real.IniFormat))


HEADER = """# VulnHunter Security Audit Report

**Run ID**: demo-app_VULNHUNT_RESULTS_2026-11-02-101500
**Repository**: https://github.com/example-org/demo-app
**Audit Date**: 2026-11-02
**Branch**: main [abc1234]
**Model**: claude-opus-5-5
**Findings Summary**: {summary}

## Summary

| ID | Title | CWE | Severity | Status |
|---|---|---|---|---|
{rows}

## Findings

"""


def block(fid, title, severity="High", cwe="CWE-78: OS command injection", location="app/run.py:10",
          poc="[PoC](poc/{fid}_note.md)", extra=None, status="Confirmed"):
    rows = {
        "Title": title, "CWE": cwe, "Severity": severity, "Location": location,
        "Entry Point": "`python run.py <arg>`", "Data Flow": "`arg` → `cmd` → `os.system`",
        "Impact": "Arbitrary commands run as the operator.", "PoC": poc.format(fid=fid),
        "Fix": "Use `subprocess.run([...])` with no shell.", "Root Cause": "RC-1: shell string from input",
        "Status": status,
    }
    rows.update(extra or {})
    rows = {k: v for k, v in rows.items() if v is not None}
    table = "\n".join(f"| **{k}** | {v} |" for k, v in rows.items())
    return f"### [{fid}] {title}\n| Field | Value |\n|---|---|\n{table}\n\n"


def make_report(folder, findings, summary="0 High+, 2 High, 0 Medium, 0 Low, 0 Informational", summary_rows=None):
    folder.mkdir(parents=True, exist_ok=True)
    rows = summary_rows if summary_rows is not None else "\n".join(
        f"| {fid} | {title} | CWE-78 | High | Confirmed |" for fid, title in findings)
    body = HEADER.format(summary=summary, rows=rows)
    (folder / "README.md").write_text(body + "".join(block(fid, title) for fid, title in findings), encoding="utf-8")
    (folder / "poc").mkdir(exist_ok=True)
    for fid, _title in findings:
        (folder / "poc" / f"{fid}_note.md").write_text("# PoC\n", encoding="utf-8")
    return folder


@pytest.fixture
def report(tmp_path):
    return make_report(tmp_path / "demo-app_VULNHUNT_RESULTS", [("VULN-001", "Command injection in run.py"),
                                                                 ("VULN-002", "Second injection in run.py")])


# ---------------------------------------------------------------- parser

def test_header_and_findings_are_read(report):
    parsed = rp.parse_results_folder(report)
    assert parsed.repo == "https://github.com/example-org/demo-app"
    assert (parsed.audit_date, parsed.branch, parsed.model) == ("2026-11-02", "main [abc1234]", "claude-opus-5-5")
    assert parsed.summary == {"High+": 0, "High": 2, "Medium": 0, "Low": 0, "Informational": 0}
    assert parsed.warnings == []
    first, second = parsed.findings
    assert (first.id, first.severity, first.cwe, first.location, first.status) == (
        "VULN-001", "High", "CWE-78", "app/run.py:10", "Open")
    assert first.title == "Command injection in run.py" and second.id == "VULN-002"
    assert first.imported and first.report_status == "Confirmed"


def test_markdown_is_turned_into_plain_text(report):
    finding = rp.parse_results_folder(report).findings[0]
    assert finding.entry_point == "python run.py <arg>"
    assert finding.data_flow == "arg → cmd → os.system"
    assert finding.fix == "Use subprocess.run([...]) with no shell."
    assert "`" not in finding.fix and "**" not in finding.impact
    assert finding.root_cause == "RC-1: shell string from input"


def test_a_poc_link_is_kept_only_when_the_file_is_inside_the_folder(tmp_path):
    folder = make_report(tmp_path / "r", [("VULN-001", "A")])
    (tmp_path / "secret.md").write_text("outside", encoding="utf-8")
    base = folder / "README.md"
    text = base.read_text(encoding="utf-8")
    assert rp.parse_results_folder(folder).findings[0].poc_path == str((folder / "poc" / "VULN-001_note.md").resolve())
    for hostile in ("../secret.md", "..\\secret.md", "/etc/passwd", "C:\\Windows\\win.ini",
                    "https://example.com/poc.md", "poc/missing.md", "poc"):
        base.write_text(text.replace("(poc/VULN-001_note.md)", f"({hostile})"), encoding="utf-8")
        assert rp.parse_results_folder(folder).findings[0].poc_path == "", hostile


def test_the_variable_prefix_in_a_poc_path_is_understood(tmp_path):
    folder = make_report(tmp_path / "r", [("VULN-001", "A")])
    readme = folder / "README.md"
    readme.write_text(readme.read_text(encoding="utf-8").replace(
        "[PoC](poc/VULN-001_note.md)", "`${VULNHUNT_DIR}/poc/VULN-001_note.md`"), encoding="utf-8")
    assert rp.parse_results_folder(folder).findings[0].poc_path.endswith("VULN-001_note.md")


def test_location_keeps_the_path_and_line_and_the_notes(tmp_path):
    folder = tmp_path / "r"
    folder.mkdir()
    text = HEADER.format(summary="0 High+, 0 High, 1 Medium, 0 Low, 0 Informational",
                         rows="| VULN-003 | T | CWE-22 | Medium | Confirmed |")
    text += block("VULN-003", "T", severity="Medium", location="src/server.py:42 (`handler()`, built at :40)")
    (folder / "README.md").write_text(text, encoding="utf-8")
    finding = rp.parse_results_folder(folder).findings[0]
    assert finding.location == "src/server.py:42"
    assert finding.location_detail == "src/server.py:42 (handler(), built at :40)"
    assert finding.severity == "Medium"


def test_escaped_pipes_and_odd_severity_casing(tmp_path):
    folder = tmp_path / "r"
    folder.mkdir()
    text = HEADER.format(summary="0 High+, 0 High, 0 Medium, 1 Low, 0 Informational",
                         rows="| VULN-004 | T | CWE-1 | low | Confirmed |")
    text += block("VULN-004", "T", severity="low", extra={"Data Flow": "a \\| b → sink"})
    (folder / "README.md").write_text(text, encoding="utf-8")
    finding = rp.parse_results_folder(folder).findings[0]
    assert finding.severity == "Low" and finding.data_flow == "a | b → sink"


def test_a_missing_field_is_filled_from_the_summary_table(tmp_path):
    folder = tmp_path / "r"
    folder.mkdir()
    text = HEADER.format(summary="0 High+, 0 High, 0 Medium, 1 Low, 0 Informational",
                         rows="| VULN-005 | Title from table | CWE-400 | Low | Confirmed |")
    text += block("VULN-005", "Title from table", extra={"Severity": None, "CWE": None})
    (folder / "README.md").write_text(text, encoding="utf-8")
    parsed = rp.parse_results_folder(folder)
    assert parsed.findings[0].severity == "Low" and parsed.findings[0].cwe == "CWE-400"
    assert parsed.warnings == []


def test_report_statuses_map_to_app_statuses(tmp_path):
    folder = tmp_path / "r"
    folder.mkdir()
    ids = [("VULN-001", "Confirmed"), ("VULN-002", "Fixed"), ("VULN-003", "Verified"), ("VULN-004", "weird")]
    text = HEADER.format(summary="0 High+, 4 High, 0 Medium, 0 Low, 0 Informational",
                         rows="\n".join(f"| {i} | T | CWE-1 | High | {s} |" for i, s in ids))
    text += "".join(block(i, "T", status=s) for i, s in ids)
    (folder / "README.md").write_text(text, encoding="utf-8")
    assert [f.status for f in rp.parse_results_folder(folder).findings] == ["Open", "Merged", "Verified", "Open"]


def test_problems_in_the_report_become_warnings_not_crashes(tmp_path):
    folder = tmp_path / "r"
    folder.mkdir()
    rows = "\n".join(["| VULN-001 | A | CWE-1 | High | Confirmed |", "| VULN-006 | Only in table | CWE-1 | Low | Confirmed |"])
    text = HEADER.format(summary="0 High+, 1 High, 0 Medium, 0 Low, 0 Informational", rows=rows)
    text += block("VULN-001", "A") + block("VULN-001", "A again")
    (folder / "README.md").write_text(text, encoding="utf-8")
    parsed = rp.parse_results_folder(folder)
    assert [f.id for f in parsed.findings] == ["VULN-001", "VULN-006"]
    joined = " ".join(parsed.warnings)
    assert "VULN-001: listed twice" in joined and "VULN-006: no section" in joined
    assert "header says 1 findings but 2" in joined


def test_a_report_with_no_findings_is_fine(tmp_path):
    folder = make_report(tmp_path / "clean", [], summary="0 High+, 0 High, 0 Medium, 0 Low, 0 Informational", summary_rows="")
    parsed = rp.parse_results_folder(folder)
    assert parsed.findings == [] and parsed.warnings == []
    assert "no findings" in rp.record_from_results(parsed).output[-1]


def test_things_that_are_not_a_report_give_a_clear_error(tmp_path):
    with pytest.raises(rp.ResultsError, match="not a folder"):
        rp.parse_results_folder(tmp_path / "missing")
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(rp.ResultsError, match="No VulnHunt report"):
        rp.parse_results_folder(empty)
    other = tmp_path / "other"
    other.mkdir()
    (other / "README.md").write_text("# Some other project", encoding="utf-8")
    with pytest.raises(rp.ResultsError, match="not a VulnHunt scan report"):
        rp.parse_results_folder(other)


def test_a_huge_readme_is_refused(tmp_path, monkeypatch):
    folder = make_report(tmp_path / "big", [("VULN-001", "A")])
    monkeypatch.setattr(rp, "MAX_README_BYTES", 100)
    with pytest.raises(rp.ResultsError, match="too large"):
        rp.parse_results_folder(folder)


def test_a_parent_folder_with_one_report_is_accepted_and_with_two_is_not(tmp_path):
    parent = tmp_path / "downloads"
    make_report(parent / "scan_a", [("VULN-001", "A")])
    (parent / "notes").mkdir()
    (parent / "notes" / "README.md").write_text("# not a report\n", encoding="utf-8")
    assert rp.parse_results_folder(parent).folder == parent / "scan_a"
    make_report(parent / "scan_b", [("VULN-002", "B")])
    with pytest.raises(rp.ResultsError, match="several scan results"):
        rp.parse_results_folder(parent)


def test_binary_junk_in_the_readme_does_not_crash(tmp_path):
    folder = tmp_path / "r"
    folder.mkdir()
    (folder / "README.md").write_bytes(b"# VulnHunter Security Audit Report\n\xff\xfe\x00\x01 ### [VULN-1] \x80\n")
    parsed = rp.parse_results_folder(folder)
    assert parsed.findings == []


def test_the_record_for_the_scan_history(report):
    record = rp.record_from_results(rp.parse_results_folder(report))
    assert (record.repo, record.model, record.mode, record.date) == (
        "example-org/demo-app", "Claude Opus", "Imported", "Nov 2, 2026")
    assert (record.tokens, record.duration) == ("n/a", "n/a")
    assert record.source == str(report.resolve()) or record.source == str(report)
    assert record.output[0].startswith("Imported from") and len(record.findings) == 2
    assert rp.record_from_results(rp.ParsedResults(folder=report, model="some-new-model")).model == "some-new-model"


@pytest.mark.skipif(not os.environ.get("VULNHUNTER_TEST_RESULTS_DIR"), reason="no real results folder given")
def test_a_real_results_folder_reads_cleanly():
    parsed = rp.parse_results_folder(os.environ["VULNHUNTER_TEST_RESULTS_DIR"])
    assert parsed.findings and parsed.warnings == []
    assert sum(parsed.summary.values()) == len(parsed.findings)
    for finding in parsed.findings:
        assert finding.id and finding.severity in gui.SEVERITY_ORDER and finding.location and finding.cwe
        assert finding.fix and finding.data_flow and finding.impact


# ---------------------------------------------------------------- the GUI

def test_importing_a_folder_adds_and_opens_the_scan(qapp, report):
    window = MainWindow()
    before = len(window.history)
    record = window.import_results(str(report))

    assert record is not None and len(window.history) == before + 1 and window.history[0] is record
    assert window.stack.currentIndex() == window.SCAN
    page = window.scan_page
    assert page.table.rowCount() == 2 and page.breadcrumb.current.text() == "example-org/demo-app"
    assert not page.banner.isHidden() and "imported results" in page.banner.label.text()
    assert page.chart_note.text() == "Open findings after each scan"
    assert page.repo_chart.points == [("Nov 2", 2)]  # the imported scan is the repo's first point, with 2 open
    assert window.history_page.table.item(0, 2).text() == "Imported"
    window.findings_page.refresh(window.history)
    assert window.findings_page.repo_filter.findText("example-org/demo-app") >= 0


def test_an_imported_finding_shows_what_the_report_says(qapp, report, monkeypatch):
    opened = []
    monkeypatch.setattr(gui.QDesktopServices, "openUrl", lambda url: opened.append(url.toLocalFile()))
    window = MainWindow()
    window.import_results(str(report))
    page = window.scan_page
    page._on_row_clicked(0, 0)
    panel = page.panel
    finding = panel.finding

    assert panel.wrong_text.text() == "RC-1: shell string from input"
    assert panel.attacker_text.text() == "Arbitrary commands run as the operator."
    assert panel.entry_text.text() == "python run.py <arg>" and "os.system" in panel.flow_text.text()
    assert panel.fix_text.text() == finding.fix and panel.fix_heading.text() == "Proposed fix"
    assert panel.code_view.isHidden()  # a report has no source, and sample code would be invented
    assert not panel.poc_btn.isHidden()
    panel.poc_btn.click()
    assert [Path(p) for p in opened] == [Path(finding.poc_path)]


def test_a_sample_finding_still_shows_sample_text(qapp):
    panel = gui.FindingPanel(gui.SAMPLE_FINDINGS[0])
    assert panel.fix_heading.text() == "Proposed fix (sample)" and panel.poc_btn.isHidden()


def test_importing_the_same_folder_again_refreshes_instead_of_duplicating(qapp, report):
    window = MainWindow()
    window.import_results(str(report))
    count = len(window.history)
    window.import_results(str(report))
    assert len(window.history) == count


def test_a_bad_folder_shows_the_reason_and_changes_nothing(qapp, tmp_path, monkeypatch):
    shown = []
    monkeypatch.setattr(QMessageBox, "warning", lambda parent, title, text: shown.append((title, text)))
    window = MainWindow()
    before = len(window.history)
    empty = tmp_path / "empty"
    empty.mkdir()
    assert window.import_results(str(empty)) is None
    assert len(window.history) == before and shown and shown[0][0] == "Import results"
    assert "No VulnHunt report" in shown[0][1]


def test_cancelling_the_folder_dialog_does_nothing(qapp, monkeypatch):
    monkeypatch.setattr(gui.QFileDialog, "getOpenFileName", lambda *a, **k: ("", ""))
    window = MainWindow()
    before = len(window.history)
    assert window.import_results() is None and len(window.history) == before


def test_the_import_button_asks_for_a_folder(qapp, report, monkeypatch):
    monkeypatch.setattr(gui.QFileDialog, "getOpenFileName", lambda *a, **k: (str(report / "README.md"), ""))
    window = MainWindow()
    window.show_findings()
    window.nav_import.click()
    assert window.history[0].mode == "Imported"


def test_imports_come_back_after_a_restart_until_deleted(qapp, report, tmp_path, monkeypatch):
    ini = str(tmp_path / "persist.ini")
    first = MainWindow(settings=QSettings(ini, QSettings.IniFormat))
    first.import_results(str(report))

    second = MainWindow(settings=QSettings(ini, QSettings.IniFormat))
    assert second.history[0].mode == "Imported" and second.history[0].repo == "example-org/demo-app"
    assert len(second.history) == len(SEED_HISTORY) + 1

    second.delete_scan(0)
    third = MainWindow(settings=QSettings(ini, QSettings.IniFormat))
    assert all(r.mode != "Imported" for r in third.history)


def test_an_import_whose_folder_disappeared_is_skipped_quietly(qapp, report, tmp_path):
    import shutil
    ini = str(tmp_path / "gone.ini")
    MainWindow(settings=QSettings(ini, QSettings.IniFormat)).import_results(str(report))
    shutil.rmtree(report)
    window = MainWindow(settings=QSettings(ini, QSettings.IniFormat))
    assert len(window.history) == len(SEED_HISTORY)


def test_a_dispute_on_an_imported_finding_is_remembered(qapp, report, tmp_path):
    ini = str(tmp_path / "dispute.ini")
    first = MainWindow(settings=QSettings(ini, QSettings.IniFormat))
    first.import_results(str(report))
    first.scan_page._on_row_clicked(0, 0)
    panel = first.scan_page.panel
    panel.dispute_btn.click()
    panel.decision_reason.setCurrentIndex(1)
    panel.decision_save.click()
    disputed_id = panel.finding.id

    second = MainWindow(settings=QSettings(ini, QSettings.IniFormat))
    found = next(f for f in second.history[0].findings if f.id == disputed_id)
    assert found.status == "Disputed" and found.reason == gui.DISPUTE_REASONS[0]


def test_imported_findings_appear_on_the_board_with_their_repo(qapp, report):
    window = MainWindow()
    window.import_results(str(report))
    window.show_findings()
    board = window.findings_page
    board.repo_filter.setCurrentText("example-org/demo-app")
    assert board.table.rowCount() == 2
    assert {board.table.item(r, 3).toolTip() for r in range(2)} == {"example-org/demo-app"}
    row = next(r for r, (_i, _repo, f) in enumerate(board._shown) if f.id == "VULN-002")
    board._choose(row, 0)
    assert window.scan_page._expanded.id == "VULN-002" and window.scan_page._expanded.imported


def test_a_bare_root_cause_tag_falls_back_to_the_title(qapp):
    from gui.data.mock_data import Finding
    tagged = Finding("VULN-9", "High", "Shell injection in run.py", "run.py:1", "Open", imported=True, root_cause="RC-1")
    plain = Finding("VULN-8", "High", "Shell injection in run.py", "run.py:1", "Open", imported=True)
    full = Finding("VULN-7", "High", "T", "run.py:1", "Open", imported=True, root_cause="RC-1: shell string from input")
    assert gui.FindingPanel(tagged).wrong_text.text() == "Shell injection in run.py (RC-1)"
    assert gui.FindingPanel(plain).wrong_text.text() == "Shell injection in run.py"
    assert gui.FindingPanel(full).wrong_text.text() == "RC-1: shell string from input"
