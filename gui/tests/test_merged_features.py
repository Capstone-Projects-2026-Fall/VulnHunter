"""What this branch adds on top of the team's live scan: warnings, cost, GitHub links and saved details."""
import pytest
from PyQt5.QtWidgets import QApplication

from gui import history_store, live_scan
from gui.results_parser import parse_report, to_record


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


def event(i, tool_input, tokens=0):
    return {"type": "assistant", "message": {
        "id": f"m{i}", "usage": {"input_tokens": tokens, "output_tokens": 0},
        "content": [{"type": "tool_use", "name": "Read", "input": tool_input}]}}


def test_a_repeated_call_and_a_large_scan_raise_one_alert_each(qapp):
    scan = live_scan.LiveScan()
    alerts = []
    scan.alert.connect(alerts.append)
    for i in range(5):
        scan._watch(event(i, {"file_path": "a.py"}))
    scan._watch(event(9, {"file_path": "b.py"}, tokens=live_scan.TOKEN_WARNING))
    scan._watch(event(10, {"file_path": "c.py"}, tokens=5))
    assert len(alerts) == 2 and "same Read call 3 times" in alerts[0] and "warning limit" in alerts[1]


def test_the_reported_cost_is_kept(qapp):
    scan = live_scan.LiveScan()
    scan._handle_line('{"type": "result", "subtype": "success", "total_cost_usd": 0.25, "usage": {}}')
    assert scan.cost_usd == 0.25


def test_a_live_finding_links_to_github_and_survives_saving(tmp_path):
    results = tmp_path / "app_VULNHUNT_RESULTS_x"
    results.mkdir()
    (results / "README.md").write_text("""**Repository**: https://github.com/org/app
**Branch**: main [abc1234]

| ID | Title | Severity | CWE |
|---|---|---|---|
| VULN-001 | t | High | CWE-78 |

### [VULN-001]

| Field | Value |
|---|---|
| Location | src/run.py:12 |
""", encoding="utf-8")
    record = to_record(parse_report(results), "DeepSeek", [])
    record.cost_usd = 0.5
    assert record.findings[0].github_url == "https://github.com/org/app/blob/abc1234/src/run.py#L12"
    history_store.save_live_history([record], tmp_path / "h.json")
    saved, = history_store.load_live_history(tmp_path / "h.json")
    assert (saved.cost_usd, saved.run_id, saved.findings[0].github_url) == (
        0.5, results.name, record.findings[0].github_url)
