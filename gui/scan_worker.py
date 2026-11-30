"""Runs a live scan on a background thread, so the window stays responsive for the whole scan."""

from PyQt5.QtCore import QThread, pyqtSignal

from gui.data import live_scan


class ScanWorker(QThread):
    line = pyqtSignal(str)  # a readable line for the scan log
    progress = pyqtSignal(int, int)  # step shown on the scanning display (0 to 3), work tokens used so far
    done = pyqtSignal(object)  # the finished ScanRecord
    failed = pyqtSignal(str)  # why the scan could not finish
    cancelled = pyqtSignal()

    def __init__(self, spec, model_label, credentials, claude=None, skills_dir=None,
                 timeout=live_scan.DEFAULT_TIMEOUT, parent=None):
        super().__init__(parent)
        self.spec = spec
        self.model_label = model_label
        self.credentials = dict(credentials)
        self.claude = claude
        self.skills_dir = skills_dir
        self.timeout = timeout
        self.session = live_scan.Session()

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
        self.line.emit(line)
        if state is not None:
            self.progress.emit(state.phase, state.work_tokens)
