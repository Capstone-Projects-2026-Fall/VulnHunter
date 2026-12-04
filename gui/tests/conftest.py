"""Make the repo root importable so tests can use ``gui.*``.

Run the tests from anywhere: ``python -m pytest gui/tests -q``.
"""
import os
import sys
from pathlib import Path

# Run on Qt's virtual screen unless told otherwise, so window sizes and title bars are the same on
# every machine. To watch on the real screen: QT_QPA_PLATFORM=cocoa (macOS) or windows (Windows).
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


import gc

import pytest


@pytest.fixture(autouse=True)
def _sample_scans_on(monkeypatch):
    """Most tests were written against the built-in sample scans, which a real first launch does not show."""
    from gui import main_gui
    monkeypatch.setattr(main_gui, "SAMPLES_BY_DEFAULT", True)


@pytest.fixture(autouse=True)
def _close_windows_after_each_test():
    """Close the windows a test made and stop them watching the app's events. Each main window watches every event
    in the app, so windows left listening by earlier tests make every later test slower and slower. They are not
    deleted here: a timer a test started may still touch them."""
    yield
    from PyQt5.QtWidgets import QApplication, QMainWindow
    app = QApplication.instance()
    if app is None:
        return
    for widget in app.topLevelWidgets():
        if isinstance(widget, QMainWindow):
            app.removeEventFilter(widget)
        if widget.isVisible():
            widget.close()


@pytest.fixture(autouse=True)
def _no_real_history_and_no_cost_question(monkeypatch, tmp_path):
    """Never read or write the real scan history, and answer the "spends real tokens" question with yes:
    a message box cannot open on the offscreen screen."""
    from gui import main_gui
    monkeypatch.setattr(main_gui, "default_history_path", lambda: tmp_path / "history.json")
    monkeypatch.setattr(main_gui.ScanPage, "_ask_confirm_live", lambda self, model, repo: True)


@pytest.fixture(autouse=True)
def _temp_qsettings(tmp_path):
    """Every QSettings in a test uses an INI file under this test's tmp_path.

    Without this, a bare QSettings() writes the real settings store (the registry on Windows,
    a plist on macOS, ~/.config on Linux), so saved state such as disputes leaks into later runs.
    """
    from PyQt5.QtCore import QSettings
    QSettings.setDefaultFormat(QSettings.IniFormat)
    for scope in (QSettings.UserScope, QSettings.SystemScope):
        QSettings.setPath(QSettings.IniFormat, scope, str(tmp_path / "qsettings"))
    yield


@pytest.fixture(scope="session", autouse=True)
def _tidy_qt_at_exit():
    """Delete leftover widgets in order before Python shuts down; otherwise Qt can crash on exit."""
    yield
    from PyQt5.QtWidgets import QApplication
    app = QApplication.instance()
    if app is None:
        return
    for widget in app.topLevelWidgets():
        widget.close()
        widget.deleteLater()
    app.processEvents()
    gc.collect()
    app.processEvents()
