"""Tests for checking an API key and for the background scan thread.

The key check talks to a small server on this computer, never to a real provider. The scan thread runs the fake
`claude` from fake_claude.py.
"""

import http.server
import json
import re
import sys
import threading
from pathlib import Path

import pytest
from PyQt5.QtCore import QCoreApplication, Qt
from PyQt5.QtWidgets import QApplication

from gui.api_conn_page import ConnectWorker
from gui.data import key_check as kc
from gui.data import live_scan as ls
from gui.scan_worker import ScanWorker

KEY = "sk-ant-test-0123456789abcdef"
FAKE = Path(__file__).with_name("fake_claude.py")


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    yield app


class Provider:
    """A tiny local stand-in for a provider's messages endpoint."""

    def __init__(self, status=200, body=None, redirect=None):
        self.status, self.redirect = status, redirect
        self.body = body if body is not None else {"id": "m1", "model": "claude-test-model", "content": []}
        self.seen = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("content-length", 0))
                outer.seen.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                                   "body": json.loads(self.rfile.read(length) or b"{}")})
                if outer.redirect:
                    self.send_response(302)
                    self.send_header("location", outer.redirect)
                    self.end_headers()
                    return
                payload = json.dumps(outer.body).encode()
                self.send_response(outer.status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def provider():
    made = []

    def make(**kwargs):
        made.append(Provider(**kwargs))
        return made[-1]

    yield make
    for item in made:
        item.close()


# ---------------------------------------------------------------- key check

def test_a_good_key_reports_the_model_and_sends_the_expected_request(provider):
    server = provider()
    ok, message = kc.ping("claude", {"api_key": KEY, "model_id": "claude-x", "base_url": server.url})
    assert (ok, message) == (True, "Model: claude-test-model")
    sent = server.seen[0]
    assert sent["path"] == "/v1/messages"
    assert sent["headers"]["x-api-key"] == KEY and sent["headers"]["anthropic-version"] == "2023-06-01"
    assert "authorization" not in sent["headers"]  # a Claude key goes in x-api-key only
    assert sent["body"] == {"model": "claude-x", "max_tokens": 8, "messages": [{"role": "user", "content": "ping"}]}


def test_deepseek_also_gets_a_bearer_header_and_a_base_url_ending_in_v1_is_fixed(provider):
    server = provider()
    ok, _message = kc.ping("deepseek", {"api_key": "ds-key-1234", "base_url": server.url + "/v1/"})
    assert ok and server.seen[0]["path"] == "/v1/messages"
    assert server.seen[0]["headers"]["authorization"] == "Bearer ds-key-1234"


@pytest.mark.parametrize("status, body, expected", [
    (401, {"error": {"message": f"invalid x-api-key {KEY}"}}, "The key was rejected \\(error 401\\)"),
    (403, {}, "rejected \\(error 403\\)"),
    (404, {"error": {"message": "model: nope"}}, "Not found \\(error 404\\).*model: nope"),
    (429, {}, "rate limiting this key \\(error 429\\)"),
    (500, {"error": "boom"}, "returned error 500"),
])
def test_failures_are_explained_and_never_contain_the_key(provider, status, body, expected):
    server = provider(status=status, body=body)
    ok, message = kc.ping("claude", {"api_key": KEY, "model_id": "m", "base_url": server.url})
    assert not ok and KEY not in message
    assert re.search(expected, message), message


def test_a_redirect_is_never_followed_with_the_key(provider):
    other = provider()
    server = provider(redirect=other.url + "/v1/messages")
    ok, message = kc.ping("claude", {"api_key": KEY, "model_id": "m", "base_url": server.url})
    assert not ok and other.seen == [] and "redirected" in message


def test_an_answer_that_is_not_json_and_an_unreachable_host_are_handled():
    class Plain(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("content-length", 0)))  # read the request before answering
            body = b"<html>not json</html>"
            self.send_response(200)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Plain)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    ok, message = kc.ping("claude", {"api_key": KEY, "model_id": "m",
                                     "base_url": f"http://127.0.0.1:{server.server_port}"})
    server.shutdown()
    server.server_close()
    assert not ok and "not in the expected form" in message
    ok, message = kc.ping("claude", {"api_key": KEY, "model_id": "m", "base_url": "http://127.0.0.1:1"}, timeout=3)
    assert not ok and "Could not reach 127.0.0.1" in message and KEY not in message


@pytest.mark.parametrize("base_url", ["http://api.example.com", "ftp://x.example", "https://", "javascript:alert(1)",
                                      "api.example.com"])
def test_the_key_is_never_sent_in_the_clear_or_to_a_nonsense_address(base_url):
    ok, message = kc.ping("claude", {"api_key": KEY, "model_id": "m", "base_url": base_url})
    assert not ok and KEY not in message
    assert "https://" in message or "not a valid address" in message


def test_missing_key_or_model_is_asked_for():
    assert kc.ping("claude", {"api_key": "  "}) == (False, "Enter an API key first.")
    assert kc.ping("gemini", {"api_key": KEY, "model_id": ""}) == (False, "Enter a model ID.")
    assert kc.endpoint("claude") == "https://api.anthropic.com/v1/messages"
    assert kc.endpoint("deepseek") == "https://api.deepseek.com/anthropic/v1/messages"


def test_the_connect_button_uses_it_and_needs_no_extra_package(qapp, provider):
    server = provider()
    worker = ConnectWorker("claude", {"api_key": KEY, "model_id": "m", "base_url": server.url, "auth_mode": ""})
    got = []
    worker.done.connect(lambda ok, message: got.append((ok, message)))
    worker.start()
    worker.wait(20000)
    QCoreApplication.processEvents()
    assert got == [(True, "Model: claude-test-model")]
    bad = ConnectWorker("claude", {"api_key": "", "model_id": "m", "base_url": "", "auth_mode": ""})
    bad.done.connect(lambda ok, message: got.append((ok, message)))
    bad.run()  # no thread needed to check the message
    assert got[-1] == (False, "Enter an API key first.")


# ---------------------------------------------------------------- scan thread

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


def worker_for(repo, skills, monkeypatch, mode="ok", key=KEY):
    monkeypatch.setenv("FAKE_CLAUDE_MODE", mode)
    worker = ScanWorker(str(repo), "Claude Opus", {"provider": "claude", "api_key": key, "base_url": ""},
                        claude=[sys.executable, str(FAKE)], skills_dir=skills, timeout=60)
    events = {"lines": [], "progress": [], "done": [], "failed": [], "cancelled": []}
    worker.line.connect(events["lines"].append)
    worker.progress.connect(lambda step, tokens: events["progress"].append((step, tokens)))
    worker.done.connect(events["done"].append)
    worker.failed.connect(events["failed"].append)
    worker.cancelled.connect(lambda: events["cancelled"].append(True))
    return worker, events


def test_the_scan_thread_reports_lines_progress_and_the_record(qapp, repo, skills, monkeypatch):
    worker, events = worker_for(repo, skills, monkeypatch)
    worker.start()
    assert worker.wait(60000)
    QCoreApplication.processEvents()
    assert len(events["done"]) == 1 and events["failed"] == [] and events["cancelled"] == []
    assert [f.id for f in events["done"][0].findings] == ["VULN-001", "VULN-002"]
    assert any("Started agent" in line for line in events["lines"])
    steps = [step for step, _tokens in events["progress"]]
    assert steps == sorted(steps) and steps[-1] == 3 and events["progress"][-1][1] > 0


def test_the_scan_thread_reports_a_failure_instead_of_crashing(qapp, repo, skills, monkeypatch):
    worker, events = worker_for(repo, skills, monkeypatch, mode="rate_limit")
    worker.start()
    assert worker.wait(60000)
    QCoreApplication.processEvents()
    assert events["done"] == [] and "rate limiting this key" in events["failed"][0]


def test_the_scan_thread_hides_the_key_in_an_unexpected_error(qapp, repo, skills, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError(f"something broke with {KEY} inside")

    monkeypatch.setattr(ls, "run_live_scan", boom)
    worker, events = worker_for(repo, skills, monkeypatch)
    worker.start()
    assert worker.wait(20000)
    QCoreApplication.processEvents()
    assert events["failed"] and KEY not in events["failed"][0] and "[key hidden]" in events["failed"][0]


def test_the_scan_thread_can_be_cancelled(qapp, repo, skills, monkeypatch):
    worker, events = worker_for(repo, skills, monkeypatch, mode="slow")
    worker.line.connect(lambda line: worker.cancel() if line.startswith("Started agent") else None, Qt.DirectConnection)
    worker.start()
    assert worker.wait(30000)
    QCoreApplication.processEvents()
    assert events["cancelled"] == [True] and events["done"] == [] and events["failed"] == []


def test_the_scan_thread_warns_about_a_loop_and_about_the_token_limit(qapp, repo, skills, monkeypatch):
    worker, events = worker_for(repo, skills, monkeypatch, mode="loop")
    warnings, budget = [], []
    worker.loop_warning.connect(warnings.append)
    worker.budget_reached.connect(budget.append)
    worker.set_token_limit(500_000)
    worker.start()
    assert worker.wait(60000)
    QCoreApplication.processEvents()
    assert len(warnings) == 1 and "Read call" in warnings[0]
    assert len(budget) == 1 and budget[0] >= 500_000  # once, even though usage kept growing
    assert len(events["done"]) == 1  # a warning never stops the scan by itself


def test_no_limit_means_no_token_warning(qapp, repo, skills, monkeypatch):
    worker, _events = worker_for(repo, skills, monkeypatch, mode="loop")
    budget = []
    worker.budget_reached.connect(budget.append)
    worker.start()
    assert worker.wait(60000)
    QCoreApplication.processEvents()
    assert budget == []


# ---------------------------------------------------------------- Gemini

def gemini_server(status=200, body=None):
    """A stand-in for Google's model endpoint on this computer. It records what it was sent."""
    seen = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen["path"] = self.path
            seen["key_header"] = self.headers.get("x-goog-api-key")
            data = json.dumps(body if body is not None else
                              {"name": "models/gemini-2.5-flash", "displayName": "Gemini 2.5 Flash"}).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}/v1beta/models/", seen


def test_a_gemini_key_is_checked_without_generating_anything_and_never_in_the_address():
    server, url, seen = gemini_server()
    try:
        ok, message = kc.ping("gemini", {"api_key": KEY, "model_id": "gemini-2.5-flash", "base_url": url})
    finally:
        server.shutdown()
    assert ok and message == "Model: Gemini 2.5 Flash"
    assert seen["path"] == "/v1beta/models/gemini-2.5-flash"  # a read of the model's details, not a generate call
    assert seen["key_header"] == KEY and KEY not in seen["path"]


@pytest.mark.parametrize("status, expected", [(400, "rejected"), (403, "rejected"), (404, "no model called"),
                                              (429, "rate limiting")])
def test_gemini_failures_are_explained_and_never_show_the_key(status, expected):
    server, url, _seen = gemini_server(status, {"error": {"message": f"bad {KEY}"}})
    try:
        ok, message = kc.ping("gemini", {"api_key": KEY, "model_id": "gemini-3.5-flash", "base_url": url})
    finally:
        server.shutdown()
    assert not ok and expected in message and KEY not in message


def test_gemini_model_ids_are_checked_before_anything_is_sent():
    assert kc.ping("gemini", {"api_key": KEY, "model_id": "../../etc"})[0] is False
    assert kc.ping("gemini", {"api_key": KEY, "model_id": ""}) == (False, "Enter a model ID.")
    ok, message = kc.ping("gemini", {"api_key": KEY, "model_id": "gemini-2.5-flash", "base_url": "http://example.com/"})
    assert not ok and "https" in message


def test_the_connect_button_checks_gemini_the_same_way(qapp):
    server, url, seen = gemini_server()
    try:
        worker = ConnectWorker("gemini", {"api_key": KEY, "model_id": "models/gemini-2.5-flash", "base_url": url,
                                          "auth_mode": ""})
        results = []
        worker.done.connect(lambda ok, message: results.append((ok, message)))
        worker.start()
        assert worker.wait(20000)
        QCoreApplication.processEvents()
    finally:
        server.shutdown()
    assert results == [(True, "Model: Gemini 2.5 Flash")] and seen["key_header"] == KEY
