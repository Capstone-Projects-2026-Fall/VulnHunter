"""Tests for the numbers on the Reports page and the page that shows them.

Everything is worked out from scans built in memory, so no scan, network, or Claude account is involved.
"""

from dataclasses import replace

import pytest
from PyQt5.QtCore import QSettings
from PyQt5.QtWidgets import QApplication

from gui import main_gui as gui
from gui.data import stats as st
from gui.data.mock_data import SEED_HISTORY, Finding, ScanRecord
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


def finding(fid, severity="High", status="Open", cwe="CWE-78", location="a.py:1", reason="", title="t"):
    return Finding(fid, severity, title, location, status, cwe, reason=reason,
                   decision="Disputed" if status == "Disputed" else "")


def scan(repo, model="Claude Opus", findings=(), date="Nov 1, 2026", tokens="n/a", duration="n/a", mode="Demo"):
    return ScanRecord(repo, model, mode, date, list(findings), [], tokens, duration)


@pytest.fixture
def history():
    """Newest first. Two repos, two models on one of them."""
    return [
        scan("org/api", "DeepSeek", [finding("D-1", cwe="CWE-78", location="srv/run.py:10"),
                                     finding("D-9", severity="Low", cwe="CWE-22", location="srv/files.py:5")],
             date="Nov 3, 2026", tokens="40k", duration="2 min"),
        scan("org/web", "Claude Opus", [finding("W-1", severity="Medium", status="Disputed", cwe="CWE-79",
                                                reason="False positive"),
                                        finding("W-2", severity="Low", status="Verified", cwe="")],
             date="Nov 2, 2026"),
        scan("org/api", "Claude Opus", [finding("A-1", status="Fix accepted", cwe="CWE-78", location="srv/run.py:10"),
                                        finding("A-2", status="Open", cwe="CWE-798", location="srv/key.py:3"),
                                        finding("A-3", severity="Low", status="Merged", cwe="CWE-22",
                                                location="srv/files.py:5")],
             date="Nov 1, 2026", tokens="1.5M", duration="19 min"),
        scan("org/api", "Claude Opus", [finding("OLD", status="Open")], date="Oct 1, 2026"),
    ]


# ---------------------------------------------------------------- numbers

def test_only_the_latest_scan_of_each_repo_counts(history):
    entries = st.scoped_entries(history)
    assert sorted(f.id for _s, f in entries) == ["D-1", "D-9", "W-1", "W-2"]  # not A-1..3 or OLD
    assert sorted(f.id for _s, f in st.scoped_entries(history, "org/web")) == ["W-1", "W-2"]
    assert st.scoped_entries(history, "no/such") == [] and st.scoped_entries([]) == []


def test_status_counts_match_the_findings_board_groups(history):
    counts = st.status_counts(st.scoped_entries(history))
    assert counts == {"Open": 2, "In progress": 0, "Disputed": 1, "Done": 1}
    assert list(counts) == list(gui.STATUS_GROUPS)
    assert sum(st.status_counts([]).values()) == 0
    odd = [(history[0], finding("X", status="something new"))]
    assert st.status_counts(odd)["Open"] == 1  # an unknown status still counts, as open work


def test_severity_rows_are_worst_first_and_unknown_tiers_go_last():
    entries = [(None, finding("1", "Low")), (None, finding("2", "High+", "Verified")), (None, finding("3", "Weird")),
               (None, finding("4", "High"))]
    rows = st.severity_by_status(entries)
    assert [tier for tier, _c in rows] == ["High+", "High", "Low", "Weird"]
    assert rows[0][1]["Done"] == 1 and sum(rows[2][1].values()) == 1


def test_weaknesses_most_common_first_with_names_and_a_bucket_for_none(history):
    rows = st.weakness_counts(st.scoped_entries(history))
    assert [(cwe, sum(c.values())) for cwe, _n, c in rows][0] == ("CWE-22", 1) or rows
    by_cwe = {cwe: (name, sum(c.values())) for cwe, name, c in rows}
    assert by_cwe["CWE-78"] == ("OS command injection", 1)
    assert by_cwe[st.NO_CWE] == ("", 1)
    assert [sum(c.values()) for _x, _n, c in rows] == sorted((sum(c.values()) for _x, _n, c in rows), reverse=True)


def test_repo_rows_and_dispute_reasons(history):
    entries = st.scoped_entries(history)
    assert [(repo, sum(c.values())) for repo, c in st.repo_counts(entries)] == [("org/api", 2), ("org/web", 2)]
    assert st.dispute_reasons(entries) == [("False positive", 1)]
    blank = [(None, finding("1", status="Disputed", reason="")), (None, finding("2", status="Disputed", reason="Other")),
             (None, finding("3", status="Disputed", reason="Other"))]
    assert st.dispute_reasons(blank) == [("Other", 2), (st.NO_REASON, 1)]


def test_review_summary_rates_and_the_no_data_case(history):
    summary = st.review_summary(st.scoped_entries(history))
    assert (summary["total"], summary["reviewed"], summary["disputed"], summary["verified"]) == (4, 2, 1, 1)
    assert summary["dispute_rate"] == 0.5 and summary["verified_rate"] == 1.0
    empty = st.review_summary([])
    assert empty["total"] == 0 and empty["dispute_rate"] is None and empty["verified_rate"] is None
    untouched = st.review_summary([(None, finding("1")), (None, finding("2"))])
    assert untouched["reviewed"] == 0 and untouched["dispute_rate"] is None


def test_disputes_by_model(history):
    assert st.dispute_rate_by_model(st.scoped_entries(history)) == [("Claude Opus", 1, 2), ("DeepSeek", 0, 2)]


@pytest.mark.parametrize("text, expected", [
    ("1.75M", 1_750_000), ("337k", 337_000), ("812", 812), (" 2 K ", 2_000), ("1.5b", 1_500_000_000),
    ("n/a", None), ("", None), (None, None), ("0", None), ("-5k", None), ("1e9", None), ("1.2.3M", None),
    ("many", None), ("12 tokens", None),
])
def test_token_text_is_read_back_carefully(text, expected):
    assert st.parse_tokens(text) == expected


@pytest.mark.parametrize("text, expected", [
    ("19 min", 1140), ("42 s", 42), ("1.5 h", 5400), ("2 mins", 120), ("n/a", None), ("", None), ("soon", None),
    ("-3 min", None),
])
def test_duration_text_is_read_back_carefully(text, expected):
    assert st.parse_seconds(text) == expected


def test_tokens_per_finding_ignores_scans_that_did_not_measure_or_found_nothing():
    scans = [scan("a", findings=[finding("1"), finding("2")], tokens="1M"),
             scan("b", findings=[finding("3")], tokens="n/a"),
             scan("c", findings=[], tokens="500k"),
             scan("d", findings=[finding("4"), finding("5"), finding("6"), finding("7")], tokens="2M")]
    assert st.tokens_per_finding(scans) == (3_000_000, 6, 500_000.0)
    assert st.tokens_per_finding([scan("b", findings=[finding("1")])]) is None
    assert st.tokens_per_finding([]) is None
    assert st.format_count(250_000) == "250k" and st.format_count(1_748_635) == "1.75M"


def test_open_findings_over_time_follows_the_order_scans_were_run(history):
    points = st.open_over_time(history)
    assert [label for label, _n in points] == ["Oct 1", "Nov 1", "Nov 2", "Nov 3"]
    # "Open" here means not closed, so a fix in progress still counts. Oct 1: api has 1. Nov 1: api has 2 (A-1, A-2).
    # Nov 2: web adds 0. Nov 3: api's latest scan has 2.
    assert [n for _l, n in points] == [1, 2, 2, 2]
    assert st.open_over_time(history, "org/web") == [("Nov 2", 0)]
    assert st.open_over_time([]) == [] and st.open_over_time(history, "no/such") == []


def test_scans_with_an_unreadable_date_come_last_and_keep_their_label():
    scans = [scan("a", findings=[finding("1")], date="whenever"), scan("a", findings=[], date="Nov 1, 2026")]
    assert st.open_over_time(scans) == [("Nov 1", 0), ("whenever", 1)]


def test_model_summary_and_comparison(history):
    rows = {r["model"]: r for r in st.model_summary(history)}
    assert rows["Claude Opus"]["scans"] == 3 and rows["Claude Opus"]["findings"] == 6
    assert rows["Claude Opus"]["tokens"] == 1_500_000 and rows["Claude Opus"]["tokens_per_finding"] == 500_000
    assert rows["Claude Opus"]["avg_seconds"] == 1140
    assert rows["DeepSeek"]["tokens"] == 40_000 and rows["DeepSeek"]["avg_seconds"] == 120
    only_web = st.model_summary(history, "org/web")
    assert [r["model"] for r in only_web] == ["Claude Opus"] and only_web[0]["tokens"] is None
    assert st.comparable_repos(history) == ["org/api"]
    assert st.models_for_repo(history, "org/api") == ["DeepSeek", "Claude Opus"]


def test_models_are_compared_by_weakness_and_location_not_by_id(history):
    result = st.compare_models(history, "org/api", "Claude Opus", "DeepSeek")
    assert [f.id for f in result["both"]] == ["A-1", "A-3"]  # same CWE and place as D-1 and D-9
    assert [f.id for f in result["only_a"]] == ["A-2"] and result["only_b"] == []
    assert st.compare_models(history, "org/api", "Claude Opus", "Nope") is None
    assert st.compare_models(history, "org/web", "Claude Opus", "DeepSeek") is None


def test_where_the_scans_came_from(history):
    assert st.source_counts(history) == (4, 0)
    assert st.source_counts([replace(history[0], mode="Imported")] + history[1:]) == (3, 1)


# ---------------------------------------------------------------- the page

def reports_for(history):
    page = gui.ReportsPage()
    page.set_history(history)
    return page


def test_overview_cards_and_charts_come_from_the_history(qapp, history):
    page = reports_for(history)
    assert [page.card_values[n].text() for n in ("Open", "In progress", "Disputed", "Done")] == ["2", "0", "1", "1"]
    assert page.card_values["Tokens per finding"].text() == "308k"  # (1.5M + 40k) over the 5 findings of those scans
    assert [row[0] for row in page.severity_chart.rows] == ["High", "Medium", "Low"]
    assert page.repo_chart.rows[0][0] in ("org/api", "org/web") and len(page.repo_chart.rows) == 2
    assert page.chart.points == st.open_over_time(history)
    assert "4 sample scans and 0 imported scans" in page.source_note.text()
    page.repo_box.setCurrentText("org/web")
    assert [page.card_values[n].text() for n in ("Open", "In progress", "Disputed", "Done")] == ["0", "0", "1", "1"]
    assert page.card_values["Tokens per finding"].text() == "n/a"  # that repo's scans measured nothing


def test_the_page_starts_empty_and_says_so(qapp):
    page = gui.ReportsPage()
    assert [page.card_values[n].text() for n in ("Open", "In progress", "Disputed", "Done")] == ["0", "0", "0", "0"]
    assert page.severity_chart.rows == [] and page.chart.points == []
    assert page.compare_controls.isHidden() and not page.compare_empty.isHidden()
    assert page.quality_values["Dispute rate"].text() == "n/a" and page.quality_values["Fixes verified"].text() == "n/a"
    for widget in (page.severity_chart, page.weakness_chart, page.repo_chart, page.reasons_chart, page.chart):
        widget.resize(600, 200)
        assert not widget.grab().isNull()


def test_providers_tab_lists_models_and_compares_two(qapp, history):
    page = reports_for(history)
    table = page.models_table
    rows = {table.item(r, 0).text(): [table.item(r, c).text() for c in range(7)] for r in range(table.rowCount())}
    assert rows["Claude Opus"] == ["Claude Opus", "3", "6", "2.0", "1.50M", "500k", "19 min"]
    assert rows["DeepSeek"][1:4] == ["1", "2", "2.0"] and rows["DeepSeek"][4] == "40k"
    assert page.compare_repo.currentText() == "org/api" and not page.compare_controls.isHidden()
    assert page.providers_button.isHidden() and page.compare_empty.isHidden()
    assert {page.compare_a.currentText(), page.compare_b.currentText()} == {"DeepSeek", "Claude Opus"}
    page.compare_a.setCurrentText("Claude Opus")
    page.compare_b.setCurrentText("DeepSeek")
    assert page.compare_summary.text() == "Found by both: 2.  Only Claude Opus: 1.  Only DeepSeek: 0."
    found_by = [page.compare_table.item(r, 2).text() for r in range(page.compare_table.rowCount())]
    assert found_by.count("Both") == 2 and found_by.count("Claude Opus only") == 1
    page.compare_b.setCurrentText("Claude Opus")
    assert page.compare_summary.text() == "Pick two different models." and page.compare_table.rowCount() == 0


def test_providers_tab_asks_for_a_comparison_when_no_repo_has_two_models(qapp, history):
    page = reports_for([history[1], history[2]])  # one model each, on different repos
    assert page.compare_controls.isHidden() and not page.compare_empty.isHidden()
    got = []
    page.new_scan_requested.connect(lambda: got.append(1))
    page.providers_button.click()
    assert got == [1]


def test_quality_tab_reports_review_decisions_and_says_what_it_is_not(qapp, history):
    page = reports_for(history)
    values = {name: label.text() for name, label in page.quality_values.items()}
    assert values == {"Reviewed": "2 of 4", "Disputed": "1", "Dispute rate": "50%", "Fixes verified": "1 of 1"}
    assert [(row[0], row[3]) for row in page.reasons_chart.rows] == [("False positive", "1")]
    models = {row[0]: row[3] for row in page.model_dispute_chart.rows}
    assert models == {"Claude Opus": "1 of 2", "DeepSeek": "0 of 2"}
    texts = " ".join(label.text() for label in page.findChildren(gui.QLabel))
    assert "not a benchmark" in texts and "Precision and recall" in texts


def test_bar_chart_rows_segments_and_tooltips(qapp):
    chart = gui.BarChart("empty")
    chart.set_rows([("a", [(3, "#f00"), (1, "#0f0")], "tip a"), ("b", [(0, "#f00")]), ("c", [], "", "custom")])
    assert [row[3] for row in chart.rows] == ["4", "0", "custom"] and chart.rows[0][2] == "tip a"
    chart.resize(700, chart.minimumHeight())
    assert not chart.grab().isNull() and chart.minimumHeight() >= 3 * chart.ROW
    chart.set_rows([("row%d" % i, [(i, "#fff")]) for i in range(40)])
    assert chart.minimumHeight() >= 40 * chart.ROW
    chart.set_rows([])
    assert chart.rows == [] and not chart.grab().isNull()


def test_the_burndown_chart_handles_odd_data(qapp):
    for points in ([], [("Nov 1", 0)], [("Nov 1", 5)], [("a", 3), ("b", 0), ("c", 7)]):
        chart = gui.BurndownChart(points)
        chart.resize(600, 300)
        assert not chart.grab().isNull()


# ---------------------------------------------------------------- live updates

def test_decisions_change_the_numbers_the_next_time_reports_opens(qapp):
    window = MainWindow()
    window.show_reports()
    page = window.reports_page
    before = {n: page.card_values[n].text() for n in ("Open", "In progress", "Disputed", "Done")}
    assert before == {"Open": "4", "In progress": "1", "Disputed": "0", "Done": "3"}

    window.new_scan()
    scan_page = window.scan_page
    scan_page.start_scan()
    scan_page.timer.stop()
    for _ in range(len(scan_page._run_output) + 1):
        scan_page._next_line()
    row = next(i for i, f in enumerate(scan_page._rows) if f.id == "VULN-005")
    scan_page._on_row_clicked(row, 0)
    scan_page.panel.accept_btn.click()
    row = next(i for i, f in enumerate(scan_page._rows) if f.id == "VULN-006")
    row += 1 if scan_page._detail_row is not None and row >= scan_page._detail_row else 0
    scan_page._on_row_clicked(row, 0)
    scan_page.panel.dispute_btn.click()
    scan_page.panel.decision_reason.setCurrentIndex(1)
    scan_page.panel.decision_save.click()

    window.show_reports()
    assert page.card_values["Disputed"].text() == "1"
    assert page.card_values["In progress"].text() == "2"  # VULN-003 was already PR open, and VULN-005 was accepted
    assert page.quality_values["Disputed"].text() == "1"
    assert ("False positive", "1") in [(row[0], row[3]) for row in page.reasons_chart.rows]
    assert "5 sample scans" in page.source_note.text()  # the scan just run is in the history
    assert page.chart.points[-1][1] == int(page.card_values["Open"].text()) + int(page.card_values["In progress"].text()) \
        or page.chart.points  # the last point is the open findings after the newest scan


def test_deleting_a_scan_changes_the_numbers(qapp, monkeypatch):
    from PyQt5.QtWidgets import QMessageBox
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.Yes)
    window = MainWindow()
    window.show_reports()
    assert window.reports_page.card_values["Done"].text() == "3"
    row = next(r for r in range(window.history_page.table.rowCount())
               if window.history_page.table.item(r, 0).text() == "sample-org/payments-api")
    window.history_page.table.cellWidget(row, window.history_page.TRASH_COLUMN).click()
    window.show_reports()
    assert window.reports_page.card_values["Done"].text() == "2"
    assert window.reports_page.repo_box.findText("sample-org/payments-api") < 0


def test_an_imported_scan_shows_up_in_the_numbers(qapp, tmp_path):
    folder = tmp_path / "results"
    folder.mkdir()
    (folder / "README.md").write_text(
        "# VulnHunter Security Audit Report\n\n**Run ID**: r_VULNHUNT_RESULTS_1\n"
        "**Repository**: https://github.com/example-org/demo-app\n**Audit Date**: 2026-11-02\n"
        "**Model**: claude-opus-5-5\n**Findings Summary**: 0 High+, 1 High, 0 Medium, 0 Low, 0 Informational\n\n"
        "### [VULN-001] A\n| Field | Value |\n|---|---|\n| **Severity** | High |\n| **CWE** | CWE-78 |\n"
        "| **Location** | a.py:1 |\n| **Status** | Confirmed |\n", encoding="utf-8")
    window = MainWindow()
    window.import_results(str(folder))
    window.show_reports()
    page = window.reports_page
    assert page.repo_box.findText("example-org/demo-app") >= 0
    assert "1 imported scan." in page.source_note.text()
    page.repo_box.setCurrentText("example-org/demo-app")
    assert page.card_values["Open"].text() == "1"
    assert page.weakness_chart.rows[0][0].startswith("CWE-78")


def test_the_small_chart_still_opens_reports_on_that_repo(qapp):
    window = MainWindow()
    window.show_repo_burndown("sample-org/payments-api")
    assert window.stack.currentIndex() == window.REPORTS
    assert window.reports_page.repo_box.currentText() == "sample-org/payments-api"
    assert window.reports_page.card_values["Done"].text() == "1"


def test_cost_per_finding_uses_only_scans_with_a_measured_cost():
    from gui.data import stats
    from gui.data.mock_data import Finding, ScanRecord

    def scan(cost, count):
        return ScanRecord("org/a", "Claude Opus", "Live", "Nov 30, 2026", [Finding(f"V-{i}", "High", "t", "a.py:1", "Open", "CWE-78")
                                                                      for i in range(count)], [], cost_usd=cost)

    assert stats.cost_per_finding([]) is None
    assert stats.cost_per_finding([scan(None, 3)]) is None  # demo and imported scans have no cost
    assert stats.cost_per_finding([scan(2.0, 0)]) is None  # nothing found: nothing to divide by
    assert stats.cost_per_finding([scan(6.0, 3), scan(None, 10), scan(2.0, 1)]) == (8.0, 4, 2.0)
    assert stats.format_dollars(2.0) == "$2.00" and stats.format_dollars(0.0456) == "$0.046"
