"""Make the repo root importable so tests can use ``gui.*`` and ``llm_connector.*``.

Run the tests from anywhere: ``python -m pytest gui/tests -q``.
"""
import sys
from pathlib import Path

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
