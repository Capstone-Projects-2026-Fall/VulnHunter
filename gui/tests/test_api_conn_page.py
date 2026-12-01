"""Token-free tests for the API Connector page.

A tiny local server pretends to be an Anthropic-compatible endpoint (``POST /v1/messages``),
so the real ``anthropic`` SDK, the worker threads and the GUI all run end to end with no
network access and no cost.

Run: ``QT_QPA_PLATFORM=offscreen python -m pytest gui/tests/test_api_conn_page.py -q``
"""
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["NO_PROXY"] = "127.0.0.1,localhost"
os.environ["no_proxy"] = "127.0.0.1,localhost"

pytest.importorskip("anthropic")
pytest.importorskip("PyQt5")

from PyQt5.QtTest import QTest  # noqa: E402
from PyQt5.QtWidgets import QApplication  # noqa: E402

from gui.api_conn_page import ApiConnectorPage  # noqa: E402


# --------------------------------------------------------------------------- fake server
class FakeLLM:
    """Records requests and replies like Anthropic's /v1/messages."""

    def __init__(self):
        self.requests = []
        self.status = 200
        self.delay = 0.0
        self.reply_text = "FAKE-REPLY: no vulnerabilities found."
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):  # keep test output quiet
                pass

            def _key(self):
                # The SDK may send the key as x-api-key or as a Bearer token.
                return self.headers.get("x-api-key") or (
                    self.headers.get("authorization") or "").replace("Bearer ", "") or None

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))) or b"{}")
                outer.requests.append(
                    {"path": self.path, "key": self._key(), "body": body}
                )
                time.sleep(outer.delay)
                if outer.status != 200:
                    payload = {"type": "error",
                               "error": {"type": "authentication_error", "message": "invalid x-api-key"}}
                else:
                    payload = {
                        "id": "msg_fake", "type": "message", "role": "assistant",
                        "model": body.get("model", "fake-model"),
                        "content": [{"type": "text", "text": outer.reply_text}],
                        "stop_reason": "end_turn", "stop_sequence": None,
                        "usage": {"input_tokens": 1, "output_tokens": 1},
                    }
                data = json.dumps(payload).encode()
                self.send_response(outer.status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def fake_llm():
    srv = FakeLLM()
    yield srv
    srv.close()


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


def wait_until(cond, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        QTest.qWait(20)
    return False


# --------------------------------------------------------------------------- API Connector page
def _fill(page, provider, key, url):
    idx = page.provider_box.findData(provider)
    page.provider_box.setCurrentIndex(idx)
    page.api_key.setText(key)
    page.base_url.setText(url)


def test_connect_succeeds_against_fake_server(app, fake_llm):
    page = ApiConnectorPage()
    _fill(page, "claude", "k-1", fake_llm.url)
    page.connect_clicked()
    assert wait_until(lambda: page.connected_provider == "claude")
    assert "Connected" in page.status.text()


def test_connect_failure_shows_error(app, fake_llm):
    fake_llm.status = 401
    page = ApiConnectorPage()
    _fill(page, "claude", "bad", fake_llm.url)
    page.connect_clicked()
    assert wait_until(lambda: "Could not connect" in page.status.text())
    assert page.connected_provider is None


def test_switching_provider_while_connecting_marks_the_verified_one(app, fake_llm):
    """Regression for bug 4: the provider that was verified is the one marked connected."""
    fake_llm.delay = 0.6
    page = ApiConnectorPage()
    _fill(page, "claude", "k-1", fake_llm.url)
    page.connect_clicked()                       # verifying 'claude'...
    page.provider_box.setCurrentIndex(page.provider_box.findData("deepseek"))  # ...user switches
    assert wait_until(lambda: page.connected_provider is not None)
    assert page.connected_provider == "claude"


def test_disconnect_is_blocked_while_a_check_is_running(app, fake_llm):
    """Disconnect during a Reconnect must not be undone when the check finishes."""
    page = ApiConnectorPage()
    _fill(page, "claude", "k-1", fake_llm.url)
    page.connect_clicked()
    assert wait_until(lambda: page.connected_provider == "claude")
    fake_llm.delay = 0.6
    page.connect_clicked()                       # Reconnect in flight
    assert not page.disconnect_btn.isEnabled()
    assert not page.connect_btn.isEnabled()
    assert wait_until(lambda: page.connect_btn.isEnabled())
    assert page.connected_provider == "claude"
    assert page.api_key.text() == "k-1"


def test_switching_provider_mid_check_keeps_connecting_message(app, fake_llm):
    fake_llm.delay = 0.6
    page = ApiConnectorPage()
    _fill(page, "claude", "k-1", fake_llm.url)
    page.connect_clicked()
    page.provider_box.setCurrentIndex(page.provider_box.findData("deepseek"))
    assert "Connecting" in page.status.text()
    assert not page.connect_btn.isEnabled()
    assert wait_until(lambda: page.connect_btn.isEnabled())


def test_failed_connect_reenables_buttons_and_emits_signal(app, fake_llm):
    fake_llm.status = 401
    page = ApiConnectorPage()
    seen = []
    page.connect_failed.connect(seen.append)
    _fill(page, "claude", "bad", fake_llm.url)
    page.connect_clicked()
    assert wait_until(lambda: bool(seen))
    assert page.connect_btn.isEnabled()
    assert "Could not connect" in page.status.text()