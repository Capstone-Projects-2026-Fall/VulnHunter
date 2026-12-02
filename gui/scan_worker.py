"""Runs a live scan on a background thread, so the window stays responsive for the whole scan."""

from PyQt5.QtCore import QThread, pyqtSignal

from gui.data import live_scan


class ScanWorker(QThread):
    line = pyqtSignal(str)  # a readable line for the scan log
    progress = pyqtSignal(int, int)  # step shown on the scanning display (0 to 3), work tokens used so far
    done = pyqtSignal(object)  # the finished ScanRecord
    failed = pyqtSignal(str)  # why the scan could not finish
    cancelled = pyqtSignal()
    loop_warning = pyqtSignal(str)  # an agent repeated the same call: it may be stuck
    budget_reached = pyqtSignal(int)  # work tokens passed the limit the person set

    def __init__(self, spec, model_label, credentials, claude=None, skills_dir=None,
                 timeout=live_scan.DEFAULT_TIMEOUT, token_limit=0, parent=None):
        super().__init__(parent)
        self.spec = spec
        self.model_label = model_label
        self.credentials = dict(credentials)
        self.claude = claude
        self.skills_dir = skills_dir
        self.timeout = timeout
        self.session = live_scan.Session()
        self.token_limit = token_limit  # 0: no limit
        self._budget_warned = False

    def set_token_limit(self, limit):
        """Change the limit while the scan runs (0 turns it off). A new limit can warn again."""
        self.token_limit = limit
        self._budget_warned = False

    def cancel(self):
        """Stop the scan. Safe to call from the interface thread while it runs."""
        self.session.cancel()

    def run(self):
        secrets = (self.credentials.get("api_key", ""),)
        try:
            record = live_scan.run_live_scan(
                self.spec, self.model_label, self.credentials, self.session, self._on_line,
                claude=self.claude, skills_dir=self.skills_dir, timeout=self.timeout)
        except live_scan.LiveScanCancelled:
            self.cancelled.emit()
        except live_scan.LiveScanError as error:
            self.failed.emit(live_scan.hidden(str(error), secrets))
        except Exception as error:  # a bug should end the scan with a message, not kill the app
            self.failed.emit(live_scan.hidden(f"Unexpected error: {error}", secrets))
        else:
            self.done.emit(record)

    def _on_line(self, line, state):
        if line is not None:  # None: an event with nothing to log, passed on for its token count
            self.line.emit(line)
        if state is not None:
            self.progress.emit(state.phase, state.work_tokens)
            for alert in state.take_alerts():
                self.loop_warning.emit(alert)
            limit = self.token_limit
            if limit and not self._budget_warned and state.work_tokens >= limit:
                self._budget_warned = True
                self.budget_reached.emit(state.work_tokens)
