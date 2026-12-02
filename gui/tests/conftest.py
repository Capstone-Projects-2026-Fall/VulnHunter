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
