"""Tests for reading agent logs and showing them on Reports > Agents.

The logs here are invented and built in a temp directory in the same shape as real Claude Code session
logs. A check against a real logs folder runs only when ``VULNHUNTER_TEST_LOGS_DIR`` points at one.
No scan, network, or Claude account is involved.
"""

import json
import os
from datetime import datetime, timedelta, timezone

import pytest
from PyQt5.QtCore import QSettings
from PyQt5.QtWidgets import QApplication, QMessageBox

from gui import main_gui as gui
from gui.data import agent_logs as al
from gui.main_gui import MainWindow

RUN = "demo-app_VULNHUNT_RESULTS_2026-11-02-101500"
START = datetime(2026, 11, 2, 10, 15, 0, tzinfo=timezone.utc)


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


def stamp(seconds):
    return (START + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def assistant(seconds, output=100, tools=(), model="claude-opus-5-5", handback=None, creation=1000, read=5000):
    blocks = [{"type": "tool_use", "name": name, "input": args} for name, args in tools]
    if handback is not None:
        blocks.append({"type": "tool_use", "name": "SubagentHandback", "input": {"message": handback}})
    return {"type": "assistant", "timestamp": stamp(seconds), "message": {
        "model": model, "content": blocks,
        "usage": {"input_tokens": 10, "output_tokens": output, "cache_creation_input_tokens": creation,
                  "cache_read_input_tokens": read}}}


def tool_error(seconds):
    return {"type": "user", "timestamp": stamp(seconds),
            "message": {"content": [{"type": "tool_result", "is_error": True, "content": "nope"}]}}


def write_lines(path, entries, junk=()):
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(e) for e in entries] + list(junk)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def make_logs(root, agents, orchestrator_extra=(), junk=(), with_files=True):
    """agents: list of (id, description, start_s, seconds, output_tokens, handback, repeat_calls)."""
    logs = root / "logs"
    entries = [{"type": "user", "timestamp": stamp(0),
                "message": {"content": f"Your scan directory is /x/{RUN}"}}]
    for agent_id, description, *_rest in agents:
        entries.append({"type": "user", "timestamp": stamp(1), "message": {"content": []},
                        "toolUseResult": {"agentId": agent_id, "description": description, "status": "async_launched"}})
    entries.append(assistant(2, output=500, tools=[("Agent", {}), ("Bash", {"cmd": "ls"})]))
    entries += list(orchestrator_extra)
    entries.append(assistant(600, output=200))
    write_lines(logs / al.ORCHESTRATOR_FILE, entries, junk)
    if with_files:
        for agent_id, _description, start, seconds, output, handback, repeat in agents:
            tools = [("Read", {"path": "same.py"})] * repeat + [("Bash", {"cmd": "x"})]
            write_lines(logs / "subagents" / f"agent-{agent_id}.jsonl", [
                {"type": "user", "timestamp": stamp(start), "message": {"content": "task"}},
                assistant(start + seconds / 2, output=output // 2, tools=tools),
                tool_error(start + seconds / 2 + 1),
                assistant(start + seconds, output=output - output // 2, handback=("done: ok" if handback else None)),
            ])
    return root


AGENTS = [
    ("a1", "Phase 1 recon", 10, 60, 2000, True, 1),
    ("a2", "INJ trace SG-1", 80, 40, 1000, True, 1),
    ("a3", "NAV trace SG-1", 80, 45, 1100, True, 1),
    ("a4", "Phase 2b verify", 130, 90, 1200, True, 1),
    ("a5", "Phase 3 reproduce/test/fix", 230, 200, 9000, True, 1),
]


@pytest.fixture
def logs(tmp_path):
    return make_logs(tmp_path / "scan", AGENTS)


# ---------------------------------------------------------------- parser

def test_agents_are_named_from_the_orchestrator_and_timed_from_their_own_logs(logs):
    run = al.parse_agent_logs(logs)
    assert run.run_id == RUN and run.warnings == []
    assert [a.name for a in run.agents] == [a[1] for a in AGENTS]
    recon = run.agents[0]
    assert (recon.phase, recon.seconds, recon.model) == ("Recon", 60.0, "claude-opus-5-5")
    assert recon.has_handback and recon.handback == "done: ok"
    assert recon.tool_counts == {"Read": 1, "Bash": 1} and recon.tool_errors == 1  # the handback is not a tool
    assert run.orchestrator.tool_counts == {"Agent": 1, "Bash": 1}
    assert run.started == START and run.wall_seconds == 600.0


def test_tokens_are_summed_as_logged(logs):
    run = al.parse_agent_logs(logs)
    recon = run.agents[0]
    assert recon.output_tokens == 2000 and recon.input_tokens == 20  # two assistant messages
    assert recon.cache_creation_tokens == 2000 and recon.cache_read_tokens == 10000
    assert recon.work_tokens == 20 + 2000 + 2000  # cache reads are not work
    assert run.work_tokens == sum(a.work_tokens for a in run.everyone)
    assert run.output_tokens == 500 + 200 + sum(a[4] for a in AGENTS)


def test_phases_come_from_the_description():
    phases = {"Phase 1 recon": "Recon", "INJ trace SG-2": "Hunt", "Sink-driven audit": "Hunt",
              "Phase 2b verify": "Verify", "Phase 3 reproduce/test/fix": "Fix", "Phase 3d sweep": "Sweep",
              "Something else": "Other", "": "Other"}
    assert {d: al._phase(d) for d in phases} == phases


def test_heavy_agents_are_flagged_only_when_there_are_enough_to_compare(logs):
    run = al.parse_agent_logs(logs)
    assert [a.name for a in run.agents if run.flags(a) == ["Heavy"]] == ["Phase 3 reproduce/test/fix"]
    assert "times the median" in run.flag_reason(run.agents[-1], "Heavy")
    run.agents = run.agents[:3]  # too few to call anything heavy
    assert all(run.flags(a) == [] for a in run.agents)


def test_an_agent_without_a_handback_and_a_repeating_agent_are_flagged(tmp_path):
    agents = [("a1", "Phase 1 recon", 10, 60, 1000, False, 1), ("a2", "INJ trace SG-1", 20, 30, 1000, True, 4)]
    run = al.parse_agent_logs(make_logs(tmp_path / "s", agents))
    quiet, looping = run.agents
    assert run.flags(quiet) == ["No handback"] and "without handing" in run.flag_reason(quiet, "No handback")
    assert looping.max_repeat == 4 and run.flags(looping) == ["Repeats"]
    assert "4 times" in run.flag_reason(looping, "Repeats")


def test_damaged_lines_are_counted_and_skipped(tmp_path):
    root = make_logs(tmp_path / "s", AGENTS, junk=["{not json", "[1, 2]", "", '"text"'])
    run = al.parse_agent_logs(root)
    assert len(run.agents) == 5
    assert any("3 damaged lines" in w for w in run.warnings)


def test_a_missing_subagent_log_is_a_warning(tmp_path):
    run = al.parse_agent_logs(make_logs(tmp_path / "s", AGENTS))
    (tmp_path / "s" / "logs" / "subagents" / "agent-a3.jsonl").unlink()
    run = al.parse_agent_logs(tmp_path / "s")
    assert len(run.agents) == 4 and any("no log file" in w for w in run.warnings)
    empty = al.parse_agent_logs(make_logs(tmp_path / "t", AGENTS, with_files=False))
    assert empty.agents == [] and any("No subagent logs" in w for w in empty.warnings)


def test_the_logs_folder_can_be_given_directly_or_by_its_parent(logs):
    assert al.parse_agent_logs(logs).folder == logs / "logs"
    assert al.parse_agent_logs(logs / "logs").folder == logs / "logs"


def test_things_that_are_not_agent_logs_give_a_clear_error(tmp_path):
    with pytest.raises(al.LogsError, match="not a folder"):
        al.parse_agent_logs(tmp_path / "missing")
    (tmp_path / "empty").mkdir()
    with pytest.raises(al.LogsError, match="No agent logs found"):
        al.parse_agent_logs(tmp_path / "empty")


def test_a_huge_log_is_refused(logs, monkeypatch):
    monkeypatch.setattr(al, "MAX_LOG_BYTES", 50)
    with pytest.raises(al.LogsError, match="too large"):
        al.parse_agent_logs(logs)


def test_entries_without_timestamps_or_usage_do_not_crash(tmp_path):
    root = tmp_path / "s"
    write_lines(root / al.ORCHESTRATOR_FILE, [{"type": "assistant", "message": {"content": "text"}}, {"type": "x"}])
    write_lines(root / "subagents" / "agent-zz.jsonl", [{"type": "assistant", "message": None}])
    run = al.parse_agent_logs(root)
    assert run.started is None and run.wall_seconds == 0.0 and run.work_tokens == 0
    assert run.agents[0].name == "Agent zz" and run.agents[0].seconds == 0.0


def test_formatting_helpers():
    assert [al.format_tokens(n) for n in (0, 999, 1000, 337225, 1_748_635, 21_716_935)] == [
        "0", "999", "1k", "337k", "1.75M", "21.72M"]
    assert [al.format_duration(s) for s in (0, 31, 89, 90, 1782)] == ["0 s", "31 s", "89 s", "2 min", "30 min"]


@pytest.mark.skipif(not os.environ.get("VULNHUNTER_TEST_LOGS_DIR"), reason="no real logs folder given")
def test_real_logs_read_cleanly():
    run = al.parse_agent_logs(os.environ["VULNHUNTER_TEST_LOGS_DIR"])
    assert run.run_id and run.agents and run.warnings == []
    assert all(a.has_handback and a.started and a.ended for a in run.agents)
    assert all(not a.name.startswith("Agent ") for a in run.agents)  # every agent was named by the orchestrator
    assert run.work_tokens > 0 and run.wall_seconds > 0


# ---------------------------------------------------------------- the Reports > Agents tab

def agents_tab(qapp, run):
    reports = gui.ReportsPage()
    reports.set_agent_runs([run] if run else [])
    return reports


def test_the_agents_tab_starts_with_an_invitation(qapp):
    reports = gui.ReportsPage()
    assert reports.tabs.tabText(3) == "Agents" and reports.agents_stack.currentIndex() == 0
    got = []
    reports.logs_requested.connect(lambda: got.append(1))
    reports.logs_button.click()
    assert got == [1]


def test_the_agents_tab_shows_cards_table_and_flags(qapp, logs):
    run = al.parse_agent_logs(logs)
    reports = agents_tab(qapp, run)
    assert reports.agents_stack.currentIndex() == 1 and reports.run_box.currentText() == RUN
    assert reports.agent_values["Agents"][0].text() == "5"
    assert reports.agent_values["Wall time"][0].text() == "10 min"
    assert reports.agent_values["Work tokens"][0].text() == al.format_tokens(run.work_tokens)
    assert reports.agent_values["To look at"][0].text() == "1"
    table = reports.agent_table
    assert table.rowCount() == 6 and table.item(0, 0).text() == "Orchestrator"  # orchestrator first
    assert [table.horizontalHeaderItem(c).text() for c in range(table.columnCount())] == list(reports.AGENT_COLUMNS)
    last = table.rowCount() - 1
    assert table.item(last, 0).text() == "Phase 3 reproduce/test/fix" and table.item(last, 9).text() == "Heavy"
    assert table.item(0, 9).text() == "" and table.item(1, 2).text() == "+0:10"  # started 10 s in
    assert table.item(1, 3).text() == "60 s" and table.item(1, 8).text() == "claude-opus-5-5"


def test_picking_an_agent_shows_what_it_did(qapp, logs):
    reports = agents_tab(qapp, al.parse_agent_logs(logs))
    reports.timeline.agent_clicked.emit(5)
    text = reports.agent_detail.text()
    assert "Phase 3 reproduce/test/fix" in text and "Bash 1, Read 1" in text
    assert "Heavy:" in text and "Handed back: done: ok" in text
    assert reports.timeline.selected == 5 and reports.agent_table.currentRow() == 5
    reports._pick_agent(99)  # out of range is ignored
    assert reports.timeline.selected == 5


def test_the_timeline_paints_and_finds_rows(qapp, logs, tmp_path):
    run = al.parse_agent_logs(logs)
    reports = agents_tab(qapp, run)
    timeline = reports.timeline
    timeline.resize(900, timeline.minimumHeight())
    assert not timeline.grab().isNull()
    assert timeline._row_at(timeline.TOP + 1) == 0 and timeline._row_at(timeline.TOP + timeline.ROW * 2 + 3) == 2
    assert timeline._row_at(2) is None and timeline._row_at(10_000) is None
    one = al.parse_agent_logs(make_logs(tmp_path / "one", AGENTS[:1]))
    timeline.set_run(one)
    assert not timeline.grab().isNull()
    timeline.set_run(None)
    assert not timeline.grab().isNull()


def test_a_run_with_no_timestamps_still_draws(qapp, tmp_path):
    root = tmp_path / "s"
    write_lines(root / al.ORCHESTRATOR_FILE, [{"type": "assistant", "message": {"content": []}}])
    write_lines(root / "subagents" / "agent-q.jsonl", [{"type": "x"}])
    reports = agents_tab(qapp, al.parse_agent_logs(root))
    reports.timeline.resize(600, 200)
    assert not reports.timeline.grab().isNull() and reports.agent_table.rowCount() == 2


def test_several_runs_can_be_switched_between(qapp, logs, tmp_path):
    first = al.parse_agent_logs(logs)
    second = al.parse_agent_logs(make_logs(tmp_path / "other", AGENTS[:2]))
    second.run_id = "other_VULNHUNT_RESULTS_x"
    reports = gui.ReportsPage()
    reports.set_agent_runs([first, second])
    assert reports.agent_table.rowCount() == 6
    reports.run_box.setCurrentIndex(1)
    assert reports.agent_table.rowCount() == 3 and reports.agent_values["Agents"][0].text() == "2"
    reports.tabs.setCurrentIndex(0)
    reports.show_agent_run(RUN)
    assert reports.tabs.currentIndex() == 3 and reports.run_box.currentIndex() == 0
    reports.set_agent_runs([])
    assert reports.agents_stack.currentIndex() == 0


# ---------------------------------------------------------------- wiring

def results_folder(root):
    """A minimal real-format report whose run id matches the logs."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "README.md").write_text(
        "# VulnHunter Security Audit Report\n\n"
        f"**Run ID**: {RUN}\n**Repository**: https://github.com/example-org/demo-app\n"
        "**Audit Date**: 2026-11-02\n**Branch**: main [abc1234]\n**Model**: claude-opus-5-5\n"
        "**Findings Summary**: 0 High+, 1 High, 0 Medium, 0 Low, 0 Informational\n\n"
        "| ID | Title | CWE | Severity | Status |\n|---|---|---|---|---|\n| VULN-001 | A | CWE-78 | High | Confirmed |\n\n"
        "### [VULN-001] A\n| Field | Value |\n|---|---|\n| **Severity** | High |\n| **CWE** | CWE-78 |\n"
        "| **Location** | a.py:1 |\n| **Status** | Confirmed |\n", encoding="utf-8")
    return root


def test_logs_link_to_the_scan_with_the_same_run_id(qapp, logs, tmp_path):
    window = MainWindow(QSettings(str(tmp_path / "w.ini"), QSettings.IniFormat))
    window.import_results(str(results_folder(tmp_path / "results")))
    record = window.history[0]
    assert (record.tokens, record.duration, record.logs) == ("n/a", "n/a", "")

    run = window.import_logs(str(logs))
    assert run is not None and window.stack.currentIndex() == window.REPORTS
    assert window.reports_page.tabs.currentIndex() == 3
    assert record.tokens == al.format_tokens(run.work_tokens) and record.duration == "10 min"
    assert record.logs == str(run.folder) and not any("No imported scan" in w for w in run.warnings)
    window.open_record(0)
    assert not window.scan_page.agents_link.isHidden()


def test_logs_imported_first_link_when_the_results_arrive(qapp, logs, tmp_path):
    window = MainWindow(QSettings(str(tmp_path / "w.ini"), QSettings.IniFormat))
    run = window.import_logs(str(logs))
    assert any("No imported scan has this run id" in w for w in run.warnings)
    window.import_results(str(results_folder(tmp_path / "results")))
    assert window.history[0].duration == "10 min" and window.history[0].logs


def test_the_agent_activity_link_opens_that_runs_tab(qapp, logs, tmp_path):
    window = MainWindow(QSettings(str(tmp_path / "w.ini"), QSettings.IniFormat))
    window.import_results(str(results_folder(tmp_path / "results")))
    window.import_logs(str(logs))
    window.reports_page.tabs.setCurrentIndex(0)
    window.open_record(0)
    window.scan_page.agents_link.click()
    assert window.stack.currentIndex() == window.REPORTS and window.reports_page.tabs.currentIndex() == 3
    assert window.reports_page.current_run.run_id == RUN
    window.new_scan()
    assert window.scan_page.agents_link.isHidden()  # only scans with logs offer it


def test_logs_come_back_after_a_restart(qapp, logs, tmp_path):
    ini = str(tmp_path / "again.ini")
    first = MainWindow(settings=QSettings(ini, QSettings.IniFormat))
    first.import_results(str(results_folder(tmp_path / "results")))
    first.import_logs(str(logs))
    second = MainWindow(settings=QSettings(ini, QSettings.IniFormat))
    assert second.reports_page.current_run.run_id == RUN
    assert second.history[0].duration == "10 min" and second.history[0].logs


def test_bad_or_cancelled_log_folders_change_nothing(qapp, tmp_path, monkeypatch):
    shown = []
    monkeypatch.setattr(QMessageBox, "warning", lambda parent, title, text: shown.append((title, text)))
    window = MainWindow(QSettings(str(tmp_path / "w.ini"), QSettings.IniFormat))
    (tmp_path / "empty").mkdir()
    assert window.import_logs(str(tmp_path / "empty")) is None
    assert shown and shown[0][0] == "Open agent logs" and "No agent logs found" in shown[0][1]
    assert window.agent_runs == [] and window.reports_page.agents_stack.currentIndex() == 0
    monkeypatch.setattr(gui.QFileDialog, "getExistingDirectory", lambda *a, **k: "")
    assert window.import_logs() is None


def test_a_missing_logs_folder_is_skipped_at_start_up(qapp, logs, tmp_path):
    import shutil
    ini = str(tmp_path / "gone.ini")
    MainWindow(settings=QSettings(ini, QSettings.IniFormat)).import_logs(str(logs))
    shutil.rmtree(logs)
    assert MainWindow(settings=QSettings(ini, QSettings.IniFormat)).agent_runs == []


def test_the_agents_tab_sums_up_the_run_and_hides_the_sample_tag(qapp, logs, tmp_path):
    window = MainWindow(settings=QSettings(str(tmp_path / "s.ini"), QSettings.IniFormat))
    assert not window.sample_tag.isHidden()  # sample scans are loaded in tests
    run = window.import_logs(str(logs))
    page = window.reports_page
    summary = page.agent_summary.text()
    errors = sum(a.tool_errors for a in run.everyone)
    assert summary == page.run_summary(run) and f"{errors} tool error" in summary
    assert ("to look at" in summary) == any(run.flags(a) for a in run.agents)
    assert window.sample_tag.isHidden()  # this screen is a real log
    page.tabs.setCurrentIndex(0)
    assert not window.sample_tag.isHidden()
