import sys

if sys.version_info < (3, 11):  # the agent config this GUI loads needs tomllib
    sys.exit(f"VulnHunter GUI needs Python 3.11 or newer (this is {sys.version.split()[0]}). "
             "Install a newer Python, then run it again.")

import json
from collections import Counter
import math
import os
import random
import re
import time
from urllib.parse import quote
from dataclasses import replace
from datetime import datetime
from pathlib import Path

# main_gui.py is in VulnHunter/gui/, so the repo root is one level up
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from PyQt5.QtCore import QEvent, QPoint, QPointF, QRectF, QSettings, Qt, QStringListModel, QTimer, QUrl, pyqtSignal
from PyQt5.QtGui import (
    QBrush, QColor, QConicalGradient, QDesktopServices, QFont, QFontMetrics, QIcon, QKeySequence, QPainter, QPainterPath, QPen, QPixmap,
    QTextCursor, QTextFormat,
)
from PyQt5.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QComboBox, QCompleter, QDialog, QFileDialog, QGridLayout,
    QFrame, QHBoxLayout, QHeaderView, QInputDialog, QLabel, QLineEdit, QMainWindow,
    QMenu, QMessageBox, QPlainTextEdit, QProgressBar, QToolTip, QPushButton, QScrollArea, QStackedWidget, QStyle, QStyledItemDelegate,
    QShortcut, QStyleOptionViewItem, QTabBar, QTableWidget, QTableWidgetItem, QTextEdit, QVBoxLayout, QWidget,
    QSizePolicy,
)

from gui.data import activity, archives, stats
from gui.data.agent_logs import LogsError, format_duration, format_tokens, parse_agent_logs
from gui.data.results_parser import ResultsError, parse_results_folder, record_from_results
from gui.data.mock_data import (
    ALL_REPOS, HUNT_PHASE, DISPUTE_REASONS,
    MODEL_IDS, REPO_URL, SAMPLE_FINDINGS, SAMPLE_OUTPUT, SCAN_PHASES, SCAN_PHRASES, SEED_HISTORY,
    SEVERITY_ORDER, ScanRecord, code_url, phase_of_line,
    cwe_name, cwe_url, is_open, latest_scan_indexes, result_level, sample_fix,
    repo_name, sample_issue, sample_snippet, severity_summary, split_location, status_group,
    STATUS_GROUPS, finding_sort_key, severity_rank,
)

SAMPLES_KEY = "samples/shown"
SAMPLES_BY_DEFAULT = False  # a new user starts with an empty workspace; the tests turn this on


# ---------------------------------------------------------------- themes
# The app is drawn in dark colors. Light mode maps each one to a light partner (Jira-like white, grey and blue),
# for the window's style, every widget's own style, and every color the charts paint.
THEME_KEY = "ui/theme"
THEME = {"name": "dark"}
LIGHT_COLORS = {
    # dark (graphite): light (paper)
    "#141415": "#FAFAFA", "#19191B": "#FFFFFF", "#0F0F10": "#F2F2F2", "#111112": "#F6F6F6",
    "#17171A": "#F6F6F7", "#222224": "#F1F1F1", "#2C2C30": "#E4E6E6", "#26262A": "#E7E9E9",
    "#242427": "#EEF0F0", "#2A2A2D": "#DFE2E2", "#28282A": "#E6E6E6", "#333336": "#D6D6D6",
    "#47474C": "#9A9A9A", "#EDEDED": "#171717", "#C4C4C8": "#3A3A3A", "#A8A8AD": "#4D4D4D",
    "#85858B": "#6F6F6F", "#66666B": "#8A8A8A", "#505055": "#ABABAB", "#6CB6FF": "#0B6B66",
    "#96CBFF": "#095752", "#8CC5FF": "#0B6B66", "#0B1220": "#FFFFFF", "#4F1D20": "#F9D2CF",
    "#FF5C61": "#8C1D18", "#3E2022": "#FDE7E6", "#FF8F92": "#A3231C", "#3D2A1A": "#FDEBDD",
    "#F2A65A": "#9A4A00", "#38301F": "#FBF0CF", "#E9BD62": "#7A5600", "#F87171": "#C9372C",
    "#F5C451": "#946F00", "#A78BFA": "#6E5DC6", "#4ADE80": "#22A06B", "#FB923C": "#C25100",
    "#F472B6": "#AE4787", "#86EFAC": "#216E4E", "#164A38": "#DCFFF1", "#2A1010": "#FFECEB",
    "#6B2A2A": "#FD9891", "#2A2410": "#FFF7D6", "#6B5A1F": "#E2B203", "#0F2A1C": "#DCFFF1",
    "#1F5A38": "#4BCE97", "#3B2A12": "#FFF7D6", "#1B1405": "#1B1405",
}
_HEX = re.compile(r"#[0-9A-Fa-f]{6}\b")


def theme_color(value):
    """The color to use in the current theme for a color the app was designed with."""
    if THEME["name"] != "light" or not isinstance(value, str):
        return value
    return LIGHT_COLORS.get(value.upper(), value)


def themed(css):
    """A stylesheet with its colors switched to the current theme."""
    if THEME["name"] != "light" or not css:
        return css
    css = _HEX.sub(lambda m: LIGHT_COLORS.get(m.group(0).upper(), m.group(0)), css)
    return css.replace("rgba(108, 182, 255,", "rgba(11, 107, 102,")


class QColor(QColor):  # noqa: F811  every color painted by the app follows the theme
    def __init__(self, *args):
        if len(args) == 1 and isinstance(args[0], str):
            args = (theme_color(args[0]),)
        super().__init__(*args)


def theme_widget(widget):
    """Switch one widget's own stylesheet to the current theme, keeping the original to switch back."""
    css = widget.styleSheet()
    if THEME["name"] == "light":
        if not css or widget.property("themedCss") == css:
            return
        widget.setProperty("darkCss", css)
        new = themed(css)
        widget.setProperty("themedCss", new)
        if new != css:
            widget.setStyleSheet(new)
    elif css and widget.property("themedCss") == css and widget.property("darkCss") is not None:
        widget.setProperty("themedCss", None)
        widget.setStyleSheet(widget.property("darkCss"))

from gui.api_conn_page import ApiConnectorPage
from gui.fix_session import (
    FixSession, PrStateChecker, checkout_pull_request, clean_fix_files, current_branch, fix_prerequisites,
    fix_results, pr_info, pr_number,
)
from gui.history_store import (
    default_history_path, load_live_history, load_recent_repos, save_live_history,
    save_recent_repo,
)
from gui.live_scan import LIVE_STAGE_NAMES, LiveScan, format_elapsed, prior_results, provider_for_label, stage_for_line
from gui.results_parser import code_snippet, finding_issue, to_record
from gui.scan_runner import is_repo_url, scan_metadata

STYLE = """
QWidget {
    color: #EDEDED; font-size: 17px;
    font-family: "Segoe UI Variable Text", "Segoe UI", "SF Pro Text", "Inter", "Helvetica Neue", Arial, sans-serif;
}
QMainWindow, QWidget#root { background: #141415; }
QDialog, QMessageBox { background: #19191B; }
QToolTip { background: #222224; color: #EDEDED; border: 1px solid #333336; padding: 4px 8px; }
QFrame#header { background: #0F0F10; border: 0; border-bottom: 1px solid #28282A; }
QFrame#sidebar { background: #0F0F10; border: 0; border-right: 1px solid #28282A; }
QPushButton#navItem {
    background: transparent; border: 0; border-radius: 8px; text-align: left; padding: 8px 12px;
    color: #C4C4C8; font-size: 17px;
}
QPushButton#navItem:hover { background: #222224; }
QPushButton#navItem:checked { background: #26262A; color: #EDEDED; font-weight: 600; }
QPushButton#navRepo {
    background: transparent; border: 0; border-radius: 8px; text-align: left; padding: 6px 12px 6px 20px;
    color: #C4C4C8; font-size: 16px;
}
QPushButton#navRepo:hover { background: #222224; }
QPushButton#navRepo:checked { background: #26262A; color: #EDEDED; font-weight: 600; }
QLabel#navSection { color: #A8A8AD; font-size: 14px; font-weight: 600; padding: 14px 12px 4px 12px; }
QFrame#card { background: #19191B; border: 1px solid #28282A; border-radius: 12px; }
QFrame#card QLabel { background: transparent; }
QFrame#card[hover="true"] { border: 1px solid #47474C; }
QFrame#popupCard { background: #19191B; border: 1px solid #47474C; border-radius: 8px; }
QFrame#popupCard QLabel { background: transparent; }
QLabel#severityHeading { font-size: 15px; font-weight: 600; color: #A8A8AD; }
QLabel#severityHeadline { font-size: 16px; font-weight: 600; }
QLabel#severityDetail { font-size: 16px; }
QLabel#statsTitle { font-size: 30px; font-weight: 600; }
QLabel#cardValue { font-size: 30px; font-weight: 600; }
QPushButton#home {
    background: transparent; border: 0; color: #EDEDED; font-size: 28px;
    font-weight: 600; padding: 0 8px; text-align: center; min-height: 48px;
}
QPushButton#backNavigation, QPushButton#forwardNavigation {
    background: transparent; border: 0; color: #EDEDED;
    font-size: 20px; padding: 0; min-width: 32px; max-width: 32px;
}
QPushButton#backNavigation:hover, QPushButton#forwardNavigation:hover {
    color: #6CB6FF;
}
QPushButton#backNavigation:disabled, QPushButton#forwardNavigation:disabled {
    color: #66666B; background: transparent;
}
QLabel#title { font-size: 30px; font-weight: 600; }
QLabel#muted { color: #A8A8AD; }
QLabel#statusPill {
    font-size: 15px; font-weight: 600; padding: 5px 12px; border-radius: 8px;
    border: 1px solid #333336; background: #242427; color: #A8A8AD;
}
QLabel#statusPill[state="off"] { color: #F5C451; border-color: #6B5A1F; background: #2A2410; }
QLabel#statusPill[state="ok"] { color: #4ADE80; border-color: #1F5A38; background: #0F2A1C; }
QLabel#statusPill[state="error"] { color: #F87171; border-color: #6B2A2A; background: #2A1010; }
QLabel#statusPill[hover="true"] { border-color: #EDEDED; }
QLabel#sampleTag {
    font-size: 14px; color: #A8A8AD; border: 1px solid #333336; border-radius: 8px;
    padding: 3px 10px; background: transparent;
}
QPushButton#iconButton {
    background: transparent; border: 0; color: #A8A8AD; font-size: 24px; padding: 0;
    min-width: 36px; max-width: 36px;
}
QPushButton#iconButton:hover { color: #6CB6FF; background: transparent; }
QPushButton#roundButton {
    background: transparent; border: 1px solid #47474C; border-radius: 18px; color: #A8A8AD; font-size: 18px;
    padding: 0; min-width: 36px; max-width: 36px; min-height: 36px; max-height: 36px;
}
QPushButton#roundButton:hover { border-color: #6CB6FF; color: #6CB6FF; background: #222224; }
QPushButton#roundButton:pressed, QPushButton#roundButton[open="true"] {
    background: #26262A; border-color: #6CB6FF; color: #8CC5FF;
}
QMenu { background: #222224; border: 1px solid #333336; border-radius: 6px; padding: 4px 0; }
QMenu::item { padding: 8px 24px 8px 16px; color: #EDEDED; }
QMenu::item:selected { background: #26262A; color: #EDEDED; }
QMenu::separator { height: 1px; background: #333336; margin: 4px 0; }
QMenu::indicator { width: 14px; height: 14px; margin-left: 6px; }
QPushButton#trash { background: transparent; border: 0; border-radius: 8px; padding: 4px; }
QPushButton#trash:hover { background: rgba(248, 113, 113, 0.18); }
QPushButton#chip {
    background: transparent; border: 1px solid transparent; border-radius: 8px; padding: 5px 14px; color: #A8A8AD;
}
QPushButton#chip:hover { background: #222224; }
QPushButton#chip:checked { background: #26262A; color: #EDEDED; font-weight: 600; }
QLabel#popupTitle { font-size: 24px; font-weight: 600; }
QLabel#phrase { font-size: 20px; font-weight: 500; }
QPushButton#link {
    background: transparent; border: 0; padding: 0; color: #6CB6FF; text-decoration: underline;
}
QPushButton#link:hover { color: #96CBFF; background: transparent; }
QCheckBox { background: transparent; spacing: 8px; }
QTabBar::tab {
    background: transparent; color: #A8A8AD; padding: 8px 12px; margin-right: 8px; border: 0;
    border-bottom: 2px solid transparent;
}
QTabBar::tab:selected { color: #EDEDED; border-bottom: 2px solid #6CB6FF; }
QTabBar::tab:hover { color: #EDEDED; }
QLineEdit, QComboBox {
    background: #19191B; border: 1px solid #333336; border-radius: 8px; padding: 6px 10px; min-height: 24px;
}
QLineEdit:focus, QComboBox:focus { border: 1px solid #6CB6FF; }
QComboBox QAbstractItemView {
    background: #19191B; color: #EDEDED; selection-background-color: #26262A;
    selection-color: #EDEDED; border: 1px solid #333336; outline: 0;
}
QPushButton {
    background: #222224; border: 1px solid #333336; border-radius: 8px; padding: 6px 16px; min-height: 24px;
}
QPushButton:hover { background: #2C2C30; }
QPushButton:disabled { color: #85858B; background: #222224; border-color: #28282A; }
QPushButton#primary { background: #6CB6FF; color: #0B1220; border: 0; font-weight: 600; }
QPushButton#primary:hover { background: #96CBFF; }
QPushButton#primary:disabled { background: #2A2A2D; color: #85858B; }
QTableWidget {
    background: #19191B; border: 1px solid #28282A; border-radius: 6px;
    gridline-color: transparent; selection-background-color: #26262A;
    selection-color: #EDEDED; outline: 0;
}
QTableWidget::item { padding: 10px 10px; border-bottom: 1px solid #28282A; }
QTableWidget::item:selected { background: #26262A; color: #EDEDED; }
QHeaderView { background: #19191B; border: 0; }
QHeaderView::section {
    background: transparent; color: #A8A8AD; border: 0; border-bottom: 1px solid #28282A;
    padding: 10px 10px; font-weight: 600; font-size: 15px;
}
QHeaderView::up-arrow, QHeaderView::down-arrow { image: none; width: 0; height: 0; }
QTableCornerButton::section { background: transparent; border: 0; }
QPlainTextEdit {
    background: #111112; border: 1px solid #28282A; border-radius: 8px; color: #EDEDED;
    padding: 8px 10px; font-size: 15px;
    font-family: "Cascadia Mono", "Cascadia Code", Consolas, monospace;
}
QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
QScrollBar::handle:vertical { background: #333336; border-radius: 4px; min-height: 28px; }
QScrollBar:horizontal { background: transparent; height: 10px; margin: 2px; }
QScrollBar::handle:horizontal { background: #333336; border-radius: 4px; min-width: 28px; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
"""


MIN_WINDOW_SIZE = (1300, 700)
HOME_BUTTON_PX = 28  # the VulnHunter logo button in the header; keeps its size when zooming

# Severity colours: (row background, text). Shared by the findings list, the tracker and the result card.
SEVERITY_COLORS = {
    "High+": ("#4F1D20", "#FF5C61"),  # dark red: a deeper red than High, in the rows and the counts
    "High": ("#3E2022", "#FF8F92"),  # red
    "Medium": ("#3D2A1A", "#F2A65A"),  # orange
    "Low": ("#38301F", "#E9BD62"),  # yellow
    "Informational": ("#242427", "#C4C4C8"),  # blue-grey
}
# Closed findings (Verified, Merged, Disputed) are muted so open work stands out; their severity stays visible.
CLOSED_ROW = ("#17171A", "#85858B")  # background, text
CLOSED_DONE_STATUS = "#4ADE80"  # Verified / Merged in the status cell
PREFERRED_WINDOW_SIZE = (1360, 920)


def default_window_size(screen_width, screen_height):
    """Preferred size, shrunk to fit the available screen but never below the minimum."""
    width = min(PREFERRED_WINDOW_SIZE[0], int(screen_width * 0.95))
    height = min(PREFERRED_WINDOW_SIZE[1], int(screen_height * 0.92))
    return max(width, MIN_WINDOW_SIZE[0]), max(height, MIN_WINDOW_SIZE[1])


def scaled_stylesheet(stylesheet, scale):
    return re.sub(
        r"(?<![\w.-])(\d+(?:\.\d+)?)px\b",
        lambda match: f"{round(float(match.group(1)) * scale)}px",
        stylesheet,
    )


def zoom_stylesheet(scale):
    stylesheet = scaled_stylesheet(STYLE, scale)
    return (
        f"{stylesheet}\n"
        f"QPushButton#home {{ font-size: {HOME_BUTTON_PX}px; }}\n"
        f"QTableWidget {{ font-size: {round(16 * scale)}px; }}\n"
        f"QHeaderView::section {{ font-size: {round(15 * scale)}px; }}"
    )


def trash_icon():
    """A small trash can, drawn so no icon font is needed."""
    pixmap = QPixmap(20, 20)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing)
    pen = QPen(QColor("#A8A8AD"), 1.5)
    pen.setCapStyle(Qt.RoundCap)
    pen.setJoinStyle(Qt.RoundJoin)
    painter.setPen(pen)
    painter.drawLine(4, 6, 16, 6)
    lid = QPainterPath()
    lid.moveTo(8, 6)
    lid.lineTo(8, 3.8)
    lid.lineTo(12, 3.8)
    lid.lineTo(12, 6)
    painter.drawPath(lid)
    body = QPainterPath()
    body.moveTo(5.5, 7.5)
    body.lineTo(6.6, 16.5)
    body.lineTo(13.4, 16.5)
    body.lineTo(14.5, 7.5)
    painter.drawPath(body)
    painter.drawLine(QPointF(8.8, 9.5), QPointF(9, 14.5))
    painter.drawLine(QPointF(11.2, 9.5), QPointF(11, 14.5))
    painter.end()
    return QIcon(pixmap)


class SortHeader(QHeaderView):
    """A table header that always shows a small arrow on the columns that can be sorted.

    A faint pair of arrows means "click to sort"; one brighter arrow shows the column and direction in use."""
    ARROW_SPACE = 22

    def __init__(self, parent=None, sortable=None):
        super().__init__(Qt.Horizontal, parent)
        self.sortable = sortable  # None means every column
        self.setSortIndicatorShown(False)
        self.setToolTip("Click a column title to sort. Right-click to clear.")

    def is_sortable(self, section):
        return self.sortable is None or section in self.sortable

    def sectionSizeFromContents(self, logicalIndex):
        size = super().sectionSizeFromContents(logicalIndex)
        if self.is_sortable(logicalIndex):
            size.setWidth(size.width() + self.ARROW_SPACE)
        return size

    def active_order(self, section):
        """Qt.AscendingOrder, Qt.DescendingOrder, or None if this column is not the one in use."""
        if self.isSortIndicatorShown() and self.sortIndicatorSection() == section:
            return self.sortIndicatorOrder()
        return None

    def paintSection(self, painter, rect, logicalIndex):
        painter.save()
        super().paintSection(painter, rect, logicalIndex)
        painter.restore()
        if not self.is_sortable(logicalIndex):
            return
        order = self.active_order(logicalIndex)
        painter.save()
        painter.setRenderHint(QPainter.Antialiasing, True)
        painter.setPen(Qt.NoPen)
        # One small arrow: faint when the column is not sorted, bright and pointing the sort direction when it is.
        cx, cy = rect.right() - 14, rect.center().y()
        arrow = QPainterPath()
        if order == Qt.AscendingOrder:
            arrow.moveTo(cx - 4.5, cy + 2.5)
            arrow.lineTo(cx + 4.5, cy + 2.5)
            arrow.lineTo(cx, cy - 3)
        else:
            arrow.moveTo(cx - 4.5, cy - 2.5)
            arrow.lineTo(cx + 4.5, cy - 2.5)
            arrow.lineTo(cx, cy + 3)
        arrow.closeSubpath()
        painter.setBrush(QColor("#8CC5FF") if order is not None else QColor("#505055"))
        painter.drawPath(arrow)
        painter.restore()


def fit_columns(table, columns, stretch_min=260):
    """Give fixed-width columns their preferred width, shrinking them toward their minimum when the table is narrow,
    so the stretching column (the finding's title) always keeps at least `stretch_min` pixels.

    columns: {column: (preferred width, minimum width)}."""
    available = table.viewport().width()
    preferred = sum(p for p, _m in columns.values())
    minimum = sum(m for _p, m in columns.values())
    room = available - stretch_min
    if room >= preferred or preferred == minimum:
        share = 1.0
    else:
        share = max(0.0, (room - minimum) / (preferred - minimum))
    for column, (p, m) in columns.items():
        table.setColumnWidth(column, int(m + (p - m) * share))


def make_table(headers, sortable=()):
    """A table. `sortable` lists the columns that get a sort arrow in the header (none by default)."""
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeader(SortHeader(table, set(sortable)))
    table.setHorizontalHeaderLabels(headers)
    table.verticalHeader().setVisible(False)
    table.setWordWrap(True)
    table.setShowGrid(False)
    table.horizontalHeader().setHighlightSections(False)
    table.setSelectionBehavior(QAbstractItemView.SelectRows)
    table.setSelectionMode(QAbstractItemView.SingleSelection)
    table.setEditTriggers(QAbstractItemView.NoEditTriggers)
    # Scroll by pixels: the default scrolls a whole row per step, so a small adjustment would jump far.
    table.setVerticalScrollMode(QAbstractItemView.ScrollPerPixel)
    table.horizontalHeader().setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
    return table


class Breadcrumb(QWidget):
    """A visible way back: '<- Scan History / github.com/testrepo'."""
    back_clicked = pyqtSignal()

    def __init__(self, back_text, current=""):
        super().__init__()
        self.back_btn = QPushButton(f"← {back_text}")
        self.back_btn.setObjectName("link")
        self.back_btn.setCursor(Qt.PointingHandCursor)
        self.back_btn.setToolTip(f"Back to {back_text}")
        self.back_btn.clicked.connect(self.back_clicked)
        self.separator = QLabel("/")
        self.separator.setObjectName("muted")
        self.current = QLabel()
        self.current.setObjectName("muted")
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(8)
        row.addWidget(self.back_btn)
        row.addWidget(self.separator)
        row.addWidget(self.current)
        row.addStretch()
        self.set_current(current)

    def set_back_text(self, back_text):
        self.back_btn.setText(f"← {back_text}")
        self.back_btn.setToolTip(f"Back to {back_text}")

    def set_current(self, text):
        self.current.setText(text)
        self.separator.setVisible(bool(text))
        self.current.setVisible(bool(text))


class ClickableCard(QFrame):
    """A card that behaves like a button: pointing hand, an outline on hover, and a clicked signal."""
    clicked = pyqtSignal()

    def __init__(self):
        super().__init__()
        self.setObjectName("card")
        self.setCursor(Qt.PointingHandCursor)
        self.setProperty("hover", False)

    def _repolish(self):
        self.style().unpolish(self)
        self.style().polish(self)

    def enterEvent(self, event):
        self.setProperty("hover", True)
        self._repolish()
        super().enterEvent(event)

    def leaveEvent(self, event):
        self.setProperty("hover", False)
        self._repolish()
        super().leaveEvent(event)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.LeftButton and self.rect().contains(event.pos()):
            self.clicked.emit()
        super().mouseReleaseEvent(event)


BADGE_ROLE = Qt.UserRole + 7  # on the severity cell: (badge background, badge text)
CLOSED_GROUPS = ("Done", "Disputed")  # nothing left to do: muted, and listed after open work


def is_closed(finding):
    return status_group(finding.status) in CLOSED_GROUPS


def style_finding_item(item, finding, column):
    """Neutral rows: severity shows as a badge in column 1, and closed findings are muted."""
    closed = is_closed(finding)
    if column == 1:
        colours = ("#242427", "#A8A8AD") if closed else SEVERITY_COLORS.get(finding.severity, ("#242427", "#C4C4C8"))
        item.setData(BADGE_ROLE, colours)
    if closed:
        item.setForeground(QColor("#85858B"))
    else:
        item.setData(Qt.ForegroundRole, None)


class SeverityRowDelegate(QStyledItemDelegate):
    """Draws the severity as a coloured badge. A selected row gets a light outline."""

    def initStyleOption(self, option, index):
        super().initStyleOption(option, index)
        title = index.model().headerData(index.column(), Qt.Horizontal)
        if title in ("Location", "ID"):
            option.font.setFamilies(["Cascadia Mono", "Consolas", "monospace"])
            option.font.setPixelSize(max(12, option.fontMetrics.height() * 2 // 3))
        if title in ("Location", "Repository"):  # long paths may break after slashes, dots and underscores
            option.text = breakable(option.text)

    def paint(self, painter, option, index):
        selected = bool(option.state & QStyle.State_Selected)
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        opt.state &= ~QStyle.State_Selected
        badge = index.data(BADGE_ROLE)
        if badge:
            opt.text = ""  # drawn as the badge instead
        style = opt.widget.style() if opt.widget else QApplication.style()
        style.drawControl(QStyle.CE_ItemViewItem, opt, painter, opt.widget)
        if badge:
            text = str(index.data(Qt.DisplayRole))
            painter.save()
            painter.setRenderHint(QPainter.Antialiasing)
            font = QFont(opt.font)
            font.setBold(True)
            painter.setFont(font)
            metrics = QFontMetrics(font)
            rect = QRectF(option.rect.left() + 8, option.rect.center().y() - (metrics.height() + 6) / 2,
                          metrics.horizontalAdvance(text) + 16, metrics.height() + 6)
            painter.setPen(Qt.NoPen)
            painter.setBrush(QColor(badge[0]))
            painter.drawRoundedRect(rect, 3, 3)
            painter.setPen(QColor(badge[1]))
            painter.drawText(rect, Qt.AlignCenter, text)
            painter.restore()
        if selected:
            painter.save()
            painter.setPen(QPen(QColor("#EDEDED"), 2))
            r = option.rect
            painter.drawLine(r.left(), r.top() + 1, r.right(), r.top() + 1)
            painter.drawLine(r.left(), r.bottom() - 1, r.right(), r.bottom() - 1)
            if index.column() == 0:
                painter.drawLine(r.left() + 1, r.top(), r.left() + 1, r.bottom())
            if index.column() == index.model().columnCount() - 1:
                painter.drawLine(r.right() - 1, r.top(), r.right() - 1, r.bottom())
            painter.restore()


class SeverityTracker(QFrame):
    """Side panel with one count per severity tier; the top two tiers are the headline rows."""
    HEADLINE_TIERS = 2

    def __init__(self):
        super().__init__()
        self.setObjectName("card")
        box = QVBoxLayout(self)
        heading = QLabel("Severity")
        heading.setObjectName("severityHeading")
        box.addWidget(heading)
        self.counts = {}
        for i, name in enumerate(SEVERITY_ORDER):
            headline = i < self.HEADLINE_TIERS
            label = QLabel(name)
            count = QLabel("0")
            label.setObjectName("severityHeadline" if headline else "severityDetail")
            count.setObjectName("severityHeadline" if headline else "severityDetail")
            colours = SEVERITY_COLORS.get(name)
            if colours:
                count.setStyleSheet(f"color: {colours[1]};")
            row = QHBoxLayout()
            row.addWidget(label)
            row.addStretch()
            row.addWidget(count)
            box.addLayout(row)
            self.counts[name] = count
        self.resolved = QLabel()
        self.resolved.setObjectName("severityDetail")
        self.resolved.setStyleSheet(f"color: {CLOSED_ROW[1]};")
        self.resolved.setToolTip("Verified, merged or disputed findings, not counted above.")
        self.resolved.hide()
        box.addWidget(self.resolved)
        box.addStretch()

    def update_counts(self, findings):
        """Counts the open findings per tier; closed ones (verified, merged, disputed) are summed below."""
        for name, label in self.counts.items():
            label.setText(str(sum(f.severity == name and is_open(f) for f in findings)))
        closed = sum(not is_open(f) for f in findings)
        self.resolved.setText(f"{closed} resolved")
        self.resolved.setVisible(bool(closed))

HOME_QSS = """
#homePage {
    background: #141415;
    font-family: "Segoe UI Variable Display", "Segoe UI", "Inter", sans-serif;
}
#homePage QLabel { background: transparent; }

#homeSection { font-size: 20px; font-weight: 600; color: #EDEDED; }
#homeWelcome { font-size: 40px; font-weight: 600; color: #EDEDED; }
#homeMuted     { font-size: 16px; color: #A8A8AD; }
#repoName      { font-size: 18px; font-weight: 600; color: #EDEDED; }
QFrame#homeCard { background: #19191B; border: 1px solid #28282A; border-radius: 6px; }
QFrame#homeCard[hover="true"] { border: 1px solid #47474C; background: #222224; }
QFrame#repoCard { background: #19191B; border: 1px solid #333336; border-radius: 8px; }
QFrame#repoCard[hover="true"] { border: 1px solid #6CB6FF; }
QPushButton#homeRow {
    background: transparent; border: 0; border-bottom: 1px solid #28282A; border-radius: 0;
    text-align: left; padding: 0;
}
QPushButton#homeRow:hover { background: #222224; }
QPushButton#homeLink {
    background: transparent; border: 0; padding: 0; color: #6CB6FF; font-size: 16px; font-weight: 600;
}
QPushButton#homeLink:hover { color: #96CBFF; }
QTabBar#forYouTabs { background: #19191B; border-radius: 4px; }
QTabBar#forYouTabs::tab {
    background: transparent; color: #A8A8AD; padding: 7px 16px; margin: 3px; border: 0; border-radius: 3px;
}
QTabBar#forYouTabs::tab:selected { background: #26262A; color: #EDEDED; }
QTabBar#forYouTabs::tab:hover { color: #EDEDED; }
"""


class GettingStartedBanner(QFrame):
    """The first steps, as a dismissible card on the home page (not a popup)."""
    closed = pyqtSignal()
    STEPS = ["Click the status pill to add your API key",
             "Start a New Scan, or open Findings",
             "Review findings, then Accept fix, Dispute or Verify"]

    def __init__(self):
        super().__init__()
        self.setObjectName("card")
        title = QLabel("Getting started")
        title.setStyleSheet("font-weight: 600;")
        self.close_btn = QPushButton("✕")
        self.close_btn.setObjectName("iconButton")
        self.close_btn.setToolTip("Dismiss")
        self.close_btn.clicked.connect(self._close)
        header = QHBoxLayout()
        header.addWidget(title)
        header.addStretch()
        header.addWidget(self.close_btn)

        steps = QHBoxLayout()
        steps.setSpacing(24)
        for number, text in enumerate(self.STEPS, 1):
            badge = QLabel(str(number))
            badge.setFixedSize(24, 24)
            badge.setAlignment(Qt.AlignCenter)
            badge.setStyleSheet("background: #6CB6FF; color: #0B1220; border-radius: 12px; font-weight: 600;")
            label = QLabel(text)
            label.setWordWrap(True)
            step = QHBoxLayout()
            step.setSpacing(10)
            step.addWidget(badge)
            step.addWidget(label, 1)
            steps.addLayout(step, 1)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 12, 12, 14)
        layout.setSpacing(8)
        layout.addLayout(header)
        layout.addLayout(steps)

    def _close(self):
        self.hide()
        self.closed.emit()


class HomeRow(QPushButton):
    """One clickable line on the home page: a severity badge, a title and a muted detail on the right."""

    def __init__(self, title, detail="", severity=None):
        super().__init__()
        self.setObjectName("homeRow")
        self.setCursor(Qt.PointingHandCursor)
        row = QHBoxLayout(self)
        row.setContentsMargins(8, 10, 8, 10)
        row.setSpacing(12)
        if severity:
            colours = SEVERITY_COLORS.get(severity, ("#242427", "#C4C4C8"))
            badge = QLabel(severity)
            badge.setStyleSheet(f"background: {colours[0]}; color: {colours[1]}; border-radius: 3px; "
                                "padding: 2px 8px; font-size: 14px; font-weight: 600;")
            badge.setAttribute(Qt.WA_TransparentForMouseEvents)
            row.addWidget(badge, 0, Qt.AlignVCenter)  # stays one line tall when the title wraps
        self.title = QLabel(title)
        self.title.setWordWrap(True)
        self.title.setAttribute(Qt.WA_TransparentForMouseEvents)
        row.addWidget(self.title, 1)
        if detail:
            note = QLabel(detail)
            note.setObjectName("homeMuted")
            note.setAttribute(Qt.WA_TransparentForMouseEvents)
            row.addWidget(note)
        self.setMinimumHeight(48)

    def sizeHint(self):
        return self.layout().sizeHint()

    def minimumSizeHint(self):
        return self.layout().minimumSize()


def home_card(title):
    card = QFrame()
    card.setObjectName("homeCard")
    box = QVBoxLayout(card)
    box.setContentsMargins(20, 16, 20, 16)
    box.setSpacing(8)
    heading = QLabel(title)
    heading.setObjectName("homeCardTitle")
    box.addWidget(heading)
    return card, box


def clear_layout(layout):
    while layout.count():
        item = layout.takeAt(0)
        widget = item.widget()
        if widget is not None:
            widget.setParent(None)
            widget.deleteLater()


class RepoCard(ClickableCard):
    """A repository: an outlined box with its name and when it was last scanned."""

    def __init__(self, repo, subtitle):
        super().__init__()
        self.setObjectName("repoCard")
        self.repo = repo
        self.setToolTip(f"Show the findings of {repo}")
        self.setMinimumWidth(240)
        self.setMaximumWidth(340)
        self.name = QLabel(breakable(repo.split("/")[-1]))
        self.name.setObjectName("repoName")
        self.name.setWordWrap(True)
        owner = QLabel(breakable(subtitle))
        owner.setObjectName("homeMuted")
        owner.setWordWrap(True)
        box = QVBoxLayout(self)
        box.setContentsMargins(20, 18, 20, 18)
        box.setSpacing(6)
        box.addWidget(self.name)
        box.addWidget(owner)


class HomeRow(QPushButton):
    """One clickable line on the home page: a severity badge, a title and a muted detail on the right."""

    def __init__(self, title, detail="", severity=None):
        super().__init__()
        self.setObjectName("homeRow")
        self.setCursor(Qt.PointingHandCursor)
        row = QHBoxLayout(self)
        row.setContentsMargins(8, 10, 8, 10)
        row.setSpacing(12)
        if severity:
            colours = SEVERITY_COLORS.get(severity, ("#242427", "#C4C4C8"))
            badge = QLabel(severity)
            badge.setStyleSheet(f"background: {colours[0]}; color: {colours[1]}; border-radius: 3px; "
                                "padding: 2px 8px; font-size: 14px; font-weight: 600;")
            badge.setAttribute(Qt.WA_TransparentForMouseEvents)
            row.addWidget(badge, 0, Qt.AlignVCenter)  # stays one line tall when the title wraps
        self.title = QLabel(title)
        self.title.setWordWrap(True)
        self.title.setAttribute(Qt.WA_TransparentForMouseEvents)
        row.addWidget(self.title, 1)
        self.detail = QLabel(detail)
        self.detail.setObjectName("homeMuted")
        self.detail.setAttribute(Qt.WA_TransparentForMouseEvents)
        row.addWidget(self.detail)
        self.setMinimumHeight(48)

    def sizeHint(self):
        return self.layout().sizeHint()

    def minimumSizeHint(self):
        return self.layout().minimumSize()


def clear_layout(layout):
    while layout.count():
        item = layout.takeAt(0)
        widget = item.widget()
        if widget is not None:
            widget.setParent(None)
            widget.deleteLater()


class HomePage(QWidget):
    """'For you', like Jira's home: a welcome, your repositories, and what you touched most recently.

    No numbers on open and nothing listed twice. Everything comes from the app's scans and activity, through set_data()."""
    new_scan_requested = pyqtSignal()
    import_requested = pyqtSignal()
    repo_requested = pyqtSignal(str)  # show Findings for one repository
    finding_requested = pyqtSignal(int, str)  # index of the scan in the history, finding id
    record_requested = pyqtSignal(int)  # index of the scan in the history
    samples_requested = pyqtSignal()  # load the invented sample scans to look around
    getting_started_closed = pyqtSignal()
    REPO_CARDS = 4
    ROWS = 8

    def __init__(self):
        super().__init__()
        self.setObjectName("homePage")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setStyleSheet(HOME_QSS)
        self._history = []
        self._events = []

        self.welcome = QLabel("Welcome back, dev")
        self.welcome.setObjectName("homeWelcome")
        self.welcome.setAlignment(Qt.AlignCenter)
        self.getting_started = GettingStartedBanner()
        self.getting_started.closed.connect(self.getting_started_closed)

        repos_title = QLabel("Your repositories")
        repos_title.setObjectName("homeSection")
        self.repo_cards = QHBoxLayout()
        self.repo_cards.setSpacing(16)

        recent_title = QLabel("Recent")
        recent_title.setObjectName("homeSection")
        self.rows = QVBoxLayout()
        self.rows.setSpacing(0)
        self.empty = QLabel("Nothing yet. Your latest scans and the findings you work on show up here.")
        self.empty.setObjectName("homeMuted")
        self.empty.setAlignment(Qt.AlignCenter)
        self.empty.setWordWrap(True)
        self.empty.setMinimumHeight(120)

        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(40, 40, 40, 32)
        layout.setSpacing(16)
        layout.addWidget(self.welcome)
        layout.addSpacing(16)
        layout.addWidget(self.getting_started)
        layout.addWidget(repos_title)
        layout.addLayout(self.repo_cards)
        layout.addSpacing(16)
        layout.addWidget(recent_title)
        layout.addLayout(self.rows)
        layout.addWidget(self.empty)
        layout.addStretch(1)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scrolled(content))
        self.set_data([], [])

    def set_getting_started_visible(self, visible):
        self.getting_started.setVisible(visible)

    def set_data(self, history, events):
        """Redraw from the scan history (newest first) and the activity history (newest first)."""
        self._history = list(history)
        self._events = list(events)
        clear_layout(self.repo_cards)
        latest = latest_scan_indexes(self._history)
        for repo, index in list(latest.items())[:self.REPO_CARDS]:
            scan = self._history[index]
            owner = repo.rpartition("/")[0]
            card = RepoCard(repo, f"{owner + '  |  ' if owner else ''}Last scan {scan.date}")
            card.clicked.connect(lambda r=repo: self.repo_requested.emit(r))
            self.repo_cards.addWidget(card, 1)
        if not latest:
            none = QLabel("No repositories yet. Start a scan, import results, or look around with sample data.")
            none.setObjectName("homeMuted")
            self.repo_cards.addWidget(none)
            self.try_samples_btn = QPushButton("Try sample data")
            self.try_samples_btn.setCursor(Qt.PointingHandCursor)
            self.try_samples_btn.setToolTip("Load invented sample scans. Remove them any time from the ? menu.")
            self.try_samples_btn.clicked.connect(self.samples_requested.emit)
            self.repo_cards.addWidget(self.try_samples_btn)
        self.repo_cards.addStretch(1)
        self._fill_rows()

    def rows_shown(self):
        return [self.rows.itemAt(i).widget() for i in range(self.rows.count())]

    def _recent(self):
        """[(when, row), ...] newest first: findings you acted on and the latest scan of each repository, once each."""
        latest = {}
        for index in latest_scan_indexes(self._history).values():
            scan = self._history[index]
            for finding in scan.findings:
                latest[(scan.repo, finding.id)] = (index, scan, finding)
        items, seen = [], set()
        for event in self._events:
            key = (event.repo, event.finding_id)
            if not event.finding_id or key not in latest or key in seen:
                continue
            seen.add(key)
            index, scan, finding = latest[key]
            row = HomeRow(f"{finding.id}  {finding.title}",
                          f"{finding.status}  |  {scan.repo}  |  {activity.when_label(event)}", finding.severity)
            row.setToolTip("Open this finding")
            row.clicked.connect(lambda _c=False, i=index, f=finding.id: self.finding_requested.emit(i, f))
            items.append((activity.parse_when(event.when) or datetime.min, row))
        listed = set()
        for index, scan in enumerate(self._history):  # newest first; older runs of the same thing are in Scan history
            if (scan.name or scan.repo) in listed:
                continue
            listed.add(scan.name or scan.repo)
            n = len(scan.findings)
            row = HomeRow(scan.name or scan.repo, f"Scan  |  {n} {'finding' if n == 1 else 'findings'}  |  {scan.date}")
            row.setToolTip("Open this scan")
            row.clicked.connect(lambda _c=False, i=index: self.record_requested.emit(i))
            items.append((stats.parse_date(scan.date) or datetime.min, row))
        return sorted(items, key=lambda item: item[0], reverse=True)

    def _fill_rows(self):
        clear_layout(self.rows)
        items = self._recent()
        for _when, row in items[:self.ROWS]:
            self.rows.addWidget(row)
        for _when, row in items[self.ROWS:]:
            row.deleteLater()
        self.empty.setVisible(not items)


def chart_font(px, bold=False):
    font = QFont("Segoe UI")
    font.setPixelSize(px)
    font.setBold(bold)
    return font


class BurndownChart(QWidget):
    """Open findings over time, drawn with QPainter (no chart library needed)."""
    LINE, GRID, TEXT = "#6CB6FF", "#333336", "#EDEDED"

    def __init__(self, points=(), compact=False):
        super().__init__()
        self.compact = compact
        self.points = list(points)  # [(label, open_count), ...]
        self.setMinimumHeight(110 if compact else 300)

    def set_points(self, points):
        self.points = list(points)
        self.update()

    def set_compact(self, compact):
        """The small chart sits in a side column; the large one shows a value above every point."""
        self.compact = compact
        self.setMinimumHeight(110 if compact else 300)
        self.update()

    def paintEvent(self, _event):
        if not self.points:
            if not self.compact:
                p = QPainter(self)
                p.setFont(chart_font(16))
                p.setPen(QColor("#85858B"))
                p.drawText(self.rect(), Qt.AlignCenter, "No scans yet")
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        compact = self.compact
        axis_font = chart_font(12 if compact else 15)
        value_font = chart_font(12 if compact else 15, bold=True)
        p.setFont(axis_font)
        metrics = QFontMetrics(axis_font)
        highest = max(max(v for _, v in self.points), 1)
        step = max(1, -(-highest // (3 if compact else 5)))
        peak = step * -(-highest // step)  # axis top: next multiple of the step, so it gets a gridline

        # Room around the plot: the y labels on the left, the dates below, the point values above.
        left = metrics.horizontalAdvance(str(peak)) + (10 if compact else 16)
        right = 8 if compact else 20
        top = 10 if compact else 36
        bottom = metrics.height() + (8 if compact else 14)
        plot = QRectF(left, top, max(self.width() - left - right, 1), max(self.height() - top - bottom, 1))
        # The first and last points sit inside the plot, so their values never touch the axis labels.
        inset = 12 if compact else 36
        span = max(plot.width() - 2 * inset, 1)

        def point(i, value):
            n = len(self.points)
            x = plot.left() + inset + (span * i / (n - 1) if n > 1 else span / 2)
            return QPointF(x, plot.bottom() - plot.height() * value / peak)

        for tick in range(0, peak + 1, step):
            y = plot.bottom() - plot.height() * tick / peak
            p.setPen(QPen(QColor(self.GRID), 1))
            p.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))
            p.setPen(QColor("#A8A8AD"))
            p.drawText(QRectF(0, y - 10, left - 8, 20), Qt.AlignRight | Qt.AlignVCenter, str(tick))

        last = len(self.points) - 1
        every = max(1, -(-len(self.points) // max(int(span // (44 if compact else 90)), 2)))
        p.setPen(QPen(QColor(self.LINE), 2 if compact else 3))
        for i in range(last):
            p.drawLine(point(i, self.points[i][1]), point(i + 1, self.points[i + 1][1]))
        radius = 3 if compact else 5
        for i, (label, value) in enumerate(self.points):
            pos = point(i, value)
            p.setPen(QPen(QColor(self.LINE), 1))
            p.setBrush(QColor(self.LINE))
            p.drawEllipse(pos, radius, radius)
            if i % every == 0 or i == last:
                p.setFont(axis_font)
                p.setPen(QColor("#A8A8AD"))
                p.drawText(QRectF(pos.x() - 50, plot.bottom() + 6, 100, metrics.height()), Qt.AlignHCenter | Qt.AlignTop, label)
                if not compact:
                    p.setFont(value_font)
                    p.setPen(QColor(self.TEXT))
                    p.drawText(QRectF(pos.x() - 30, pos.y() - radius - 26, 60, 22), Qt.AlignHCenter | Qt.AlignBottom, str(value))


PHASE_COLORS = {
    "Orchestrator": "#47474C", "Recon": "#6CB6FF", "Hunt": "#4ADE80", "Verify": "#F5C451",
    "Fix": "#FB923C", "Sweep": "#A78BFA", "Other": "#85858B",
}
FLAG_COLOR = "#F5C451"


class AgentTimeline(QWidget):
    """One row per agent on a shared time axis: when it started, how long it ran, and whether it needs a look."""
    agent_clicked = pyqtSignal(int)  # index into run.everyone (0 is the orchestrator)
    ROW, LEFT, RIGHT, TOP, BOTTOM = 36, 290, 24, 62, 14
    TEXT, GRID, SELECT = "#EDEDED", "#333336", "#242427"

    def __init__(self):
        super().__init__()
        self.run = None
        self.selected = None
        self.setMouseTracking(True)
        self.setMinimumHeight(self.TOP + self.BOTTOM + 60)

    def set_run(self, run):
        self.run = run
        self.selected = None
        rows = len(run.everyone) if run else 0
        self.setMinimumHeight(self.TOP + self.BOTTOM + self.ROW * max(rows, 2))
        self.update()

    def select(self, index):
        self.selected = index
        self.update()

    def _span(self):
        return max(self.run.wall_seconds, 1.0)

    def _x(self, moment):
        plot = max(self.width() - self.LEFT - self.RIGHT, 1)
        return self.LEFT + plot * (moment - self.run.started).total_seconds() / self._span()

    def _row_at(self, y):
        row = int((y - self.TOP) // self.ROW)
        return row if self.run and 0 <= row < len(self.run.everyone) else None

    def paintEvent(self, _event):
        if not self.run or not self.run.started:
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setFont(chart_font(16))
        metrics = QFontMetrics(p.font())
        rows = self.run.everyone
        # legend
        x = self.LEFT
        for phase in dict.fromkeys(a.phase for a in rows):
            p.setBrush(QColor(PHASE_COLORS.get(phase, PHASE_COLORS["Other"])))
            p.setPen(Qt.NoPen)
            p.drawRoundedRect(QRectF(x, 8, 12, 12), 3, 3)
            p.setPen(QColor(self.TEXT))
            p.drawText(QRectF(x + 18, 4, 110, 20), Qt.AlignLeft | Qt.AlignVCenter, phase)
            x += 26 + metrics.horizontalAdvance(phase) + 14
        # axis
        total_min = self._span() / 60
        step = next((s for s in (1, 2, 5, 10, 15, 30, 60) if total_min / s <= 8), 120)
        plot_bottom = self.TOP + self.ROW * len(rows)
        minute = 0
        while minute * 60 <= self._span():
            x = self.LEFT + (self.width() - self.LEFT - self.RIGHT) * minute * 60 / self._span()
            p.setPen(QPen(QColor(self.GRID), 1))
            p.drawLine(QPointF(x, self.TOP - 6), QPointF(x, plot_bottom))
            p.setPen(QColor(self.TEXT))
            p.drawText(QRectF(x - 30, self.TOP - 26, 60, 18), Qt.AlignCenter, f"{minute} min")
            minute += step
        # rows
        for index, agent in enumerate(rows):
            top = self.TOP + index * self.ROW
            if index == self.selected:
                p.fillRect(QRectF(0, top, self.width(), self.ROW), QColor(self.SELECT))
            p.setPen(QColor(self.TEXT))
            label = metrics.elidedText(agent.name, Qt.ElideRight, self.LEFT - 16)
            p.drawText(QRectF(8, top, self.LEFT - 12, self.ROW), Qt.AlignLeft | Qt.AlignVCenter, label)
            if not agent.started or not agent.ended:
                continue
            left, right = self._x(agent.started), self._x(agent.ended)
            bar = QRectF(left, top + 5, max(right - left, 4), self.ROW - 10)
            p.setPen(Qt.NoPen)
            p.setBrush(QColor(PHASE_COLORS.get(agent.phase, PHASE_COLORS["Other"])))
            p.drawRoundedRect(bar, 4, 4)
            if agent is not self.run.orchestrator and self.run.flags(agent):
                p.setBrush(QColor(FLAG_COLOR))
                p.drawEllipse(QPointF(bar.right() + 12, top + self.ROW / 2), 7, 7)
                p.setPen(QColor("#1B1405"))
                p.drawText(QRectF(bar.right() + 5, top, 14, self.ROW), Qt.AlignCenter, "!")

    def event(self, event):
        if event.type() == QEvent.ToolTip and self.run:
            row = self._row_at(event.pos().y())
            if row is None:
                QToolTip.hideText()
            else:
                agent = self.run.everyone[row]
                lines = [f"{agent.name}: {format_duration(agent.seconds)}, {format_tokens(agent.work_tokens)} work tokens"]
                if row:
                    lines += [f"{flag}: {self.run.flag_reason(agent, flag)}" for flag in self.run.flags(agent)]
                QToolTip.showText(event.globalPos(), "\n".join(lines), self)
            return True
        return super().event(event)

    def mousePressEvent(self, event):
        row = self._row_at(event.y())
        if row is not None and event.button() == Qt.LeftButton:
            self.agent_clicked.emit(row)
        super().mousePressEvent(event)


STATUS_COLORS = {"Open": "#F87171", "In progress": "#F5C451", "Disputed": "#A78BFA", "Done": "#4ADE80"}


STATUS_LEGENDS = []  # every legend, so a theme change can redraw its colours


def legend_html():
    return "   ".join(f'<span style="color:{theme_color(colour)}">■</span> {name}' for name, colour in STATUS_COLORS.items())


def status_legend():
    """A one-line colour key for the four status groups."""
    label = QLabel(legend_html())
    label.setTextFormat(Qt.RichText)
    label.setObjectName("muted")
    STATUS_LEGENDS.append(label)
    return label


class BarChart(QWidget):
    """Horizontal bars, one row per label, each bar made of coloured segments (drawn with QPainter)."""
    ROW, LABEL, RIGHT = 36, 260, 80
    TEXT, MUTED = "#EDEDED", "#85858B"

    def __init__(self, empty_text="Nothing to show yet"):
        super().__init__()
        self.rows = []
        self.empty_text = empty_text
        self.setMinimumHeight(70)

    def set_rows(self, rows):
        """rows: [(label, [(value, colour), ...], tooltip, value text)]; the last two are optional."""
        self.rows = []
        for row in rows:
            segments = [(v, c) for v, c in row[1]]
            tooltip = row[2] if len(row) > 2 else ""
            text = row[3] if len(row) > 3 and row[3] is not None else str(sum(v for v, _c in segments))
            self.rows.append((row[0], segments, tooltip, text))
        self.setMinimumHeight(max(self.ROW * len(self.rows) + 6, 70))
        self.updateGeometry()
        self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setFont(chart_font(16))
        if not self.rows:
            p.setPen(QColor(self.MUTED))
            p.drawText(self.rect(), Qt.AlignCenter, self.empty_text)
            return
        metrics = QFontMetrics(p.font())
        peak = max((sum(v for v, _c in segments) for _l, segments, _t, _x in self.rows), default=0) or 1
        # The label column grows to fit the longest label (up to 65% of the chart), so names are not cut short.
        longest = max(metrics.horizontalAdvance(row[0]) for row in self.rows) + 16
        column = max(self.LABEL, min(longest, int(self.width() * 0.65)))
        plot = max(self.width() - column - self.RIGHT, 1)
        for index, (label, segments, _tip, text) in enumerate(self.rows):
            top = index * self.ROW
            p.setPen(QColor(self.TEXT))
            p.drawText(QRectF(0, top, column - 12, self.ROW), Qt.AlignLeft | Qt.AlignVCenter,
                       metrics.elidedText(label, Qt.ElideRight, column - 12))
            total = sum(v for v, _c in segments)
            width = max(plot * total / peak, 6) if total else 0
            bar = QRectF(column, top + 7, width, self.ROW - 14)
            if total:
                clip = QPainterPath()
                clip.addRoundedRect(bar, 4, 4)
                p.save()
                p.setClipPath(clip)
                x = bar.left()
                for value, colour in segments:
                    if value > 0:
                        w = width * value / total
                        p.fillRect(QRectF(x, bar.top(), w, bar.height()), QColor(colour))
                        x += w
                p.restore()
            p.setPen(QColor(self.TEXT))
            p.drawText(QRectF(column + width + 8, top, self.RIGHT + 40, self.ROW), Qt.AlignLeft | Qt.AlignVCenter, text)

    def event(self, event):
        if event.type() == QEvent.ToolTip:
            row = int(event.pos().y() // self.ROW)
            if 0 <= row < len(self.rows) and self.rows[row][2]:
                QToolTip.showText(event.globalPos(), self.rows[row][2], self)
            else:
                QToolTip.hideText()
            return True
        return super().event(event)


def scrolled(content):
    """Wrap a page in a scroll area that keeps the app's background."""
    content.setObjectName("scrolledContent")
    scroll = QScrollArea()
    scroll.setWidgetResizable(True)
    scroll.setFrameShape(QFrame.NoFrame)
    scroll.setWidget(content)
    scroll.setStyleSheet("QScrollArea, QScrollArea > QWidget > QWidget#scrolledContent { background: transparent; }")
    return scroll


class ReportsPage(QWidget):
    """Reports: Overview, Providers, Quality and Agents. Every number is worked out from the scans in the app."""
    new_scan_requested = pyqtSignal()
    logs_requested = pyqtSignal()
    TABS = ("Overview", "Providers", "Quality", "Agents")
    TOKENS_CARD = "Tokens per finding"
    COST_CARD = "Cost per finding"

    def __init__(self):
        super().__init__()
        title = QLabel("Reports")
        title.setObjectName("statsTitle")
        self.tabs = QTabBar()
        self.tabs.setDrawBase(False)
        self.tabs.setExpanding(False)
        for name in self.TABS:
            self.tabs.addTab(name)
        self._history = []
        self.repo_box = QComboBox()
        self.repo_box.addItem(ALL_REPOS)
        self.repo_box.setToolTip("Show the reports for all repos or for one.")
        self.repo_box.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.repo_box.setMinimumContentsLength(24)
        self.repo_box.currentIndexChanged.connect(self._update)
        tab_row = QHBoxLayout()
        tab_row.addWidget(self.tabs)
        tab_row.addStretch()
        tab_row.addWidget(self.repo_box)
        self.pages = QStackedWidget()
        self.pages.addWidget(self._build_overview())
        self.pages.addWidget(self._build_providers())
        self.pages.addWidget(self._build_quality())
        self.pages.addWidget(self._build_agents())
        self.tabs.currentChanged.connect(self._tab_changed)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(10)
        layout.addWidget(title)
        layout.addLayout(tab_row)
        layout.addWidget(self.pages, 1)
        self._update()
        self._arrange_cards()

    def _tab_changed(self, index):
        self.pages.setCurrentIndex(index)
        self.repo_box.setVisible(self.TABS[index] != "Agents")  # agent logs belong to one run, not to a repo

    def set_history(self, history):
        """Use these scans (the app's history, newest first) and redraw every tab."""
        self._history = list(history)
        current = self.repo_box.currentText()
        self.repo_box.blockSignals(True)
        self.repo_box.clear()
        self.repo_box.addItem(ALL_REPOS)
        self.repo_box.addItems(list(latest_scan_indexes(self._history)))
        self.repo_box.setCurrentIndex(max(self.repo_box.findText(current), 0))
        self.repo_box.blockSignals(False)
        self._update()

    @staticmethod
    def _card(title, subtitle):
        card = QFrame()
        card.setObjectName("card")
        box = QVBoxLayout(card)
        box.setContentsMargins(16, 14, 16, 14)
        box.setSpacing(4)
        heading = QLabel(title)
        heading.setStyleSheet("font-weight: 600;")
        note = QLabel(subtitle)
        note.setObjectName("muted")
        note.setWordWrap(True)  # long captions wrap instead of widening the page
        box.addWidget(heading)
        box.addWidget(note)
        return card, box

    def _kpi_card(self, name, tooltip=""):
        card = QFrame()
        card.setObjectName("card")
        box = QVBoxLayout(card)
        value = QLabel("0")
        value.setObjectName("cardValue")
        caption = QLabel(name)
        caption.setWordWrap(True)
        box.addWidget(value)
        box.addWidget(caption)
        if tooltip:
            card.setToolTip(tooltip)
        return card, value

    def _build_overview(self):
        self.strip = QGridLayout()
        self.strip.setSpacing(12)
        self._kpi_cards = []
        self._kpi_columns = 0
        self.card_values = {}
        for name, tip in (
                ("Open", "Findings nobody has acted on yet."),
                ("In progress", "A fix is proposed, a pull request is open, or the fix was accepted."),
                ("Disputed", "Findings a reviewer disputed, with a reason."),
                ("Done", "Fixes that were verified or merged."),
                (self.TOKENS_CARD, "Tokens used by scans that measured them, divided by the findings those scans "
                                   "reported."),
                (self.COST_CARD, "The cost Claude Code reported for live scans, divided by the findings those scans "
                                 "reported. Demo and imported scans have no cost, so they are left out.")):
            card, value = self._kpi_card(name, tip)
            self.card_values[name] = value
            self._kpi_cards.append(card)

        self.severity_chart = BarChart("No findings yet")
        sev_card, sev_box = self._card("Findings by severity", "The latest scan of each repo, split by status")
        sev_box.addWidget(status_legend())
        sev_box.addWidget(self.severity_chart)
        sev_box.addStretch()
        self.weakness_chart = BarChart("No findings yet")
        weak_card, weak_box = self._card("Weakness types", "The most common first")
        weak_box.addWidget(status_legend())
        weak_box.addWidget(self.weakness_chart)
        weak_box.addStretch()
        self.chart = BurndownChart()  # open findings after each scan
        time_card, time_box = self._card("Open findings over time", "After each scan you ran, in the order you ran them")
        time_box.addWidget(self.chart, 1)
        self.repo_chart = BarChart("No scans yet")
        repo_card, repo_box = self._card("Findings by repository", "The latest scan of each repo, split by status")
        repo_box.addWidget(status_legend())
        repo_box.addWidget(self.repo_chart)
        repo_box.addStretch()
        self.source_note = QLabel()
        self.source_note.setObjectName("muted")
        self.source_note.setWordWrap(True)
        activity_card, activity_box = self._card("Recent activity", "Scans, imports and decisions made in this app")
        self.activity_summary = QLabel()
        self.activity_summary.setWordWrap(True)
        self.activity_summary.setStyleSheet("font-weight: 600;")
        self.activity_rows = QVBoxLayout()
        self.activity_rows.setSpacing(4)
        self.activity_empty = QLabel("Nothing has happened yet. Run a scan or open a finding.")
        self.activity_empty.setObjectName("muted")
        activity_box.addWidget(self.activity_summary)
        activity_box.addLayout(self.activity_rows)
        activity_box.addWidget(self.activity_empty)
        self.activity_card = activity_card

        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(0, 8, 0, 0)
        layout.setSpacing(12)
        layout.addLayout(self.strip)
        top = QHBoxLayout()
        top.setSpacing(12)
        top.addWidget(sev_card, 1)
        top.addWidget(weak_card, 1)
        bottom = QHBoxLayout()
        bottom.setSpacing(12)
        bottom.addWidget(time_card, 1)
        bottom.addWidget(repo_card, 1)
        layout.addLayout(top)
        layout.addLayout(bottom)
        layout.addWidget(self.activity_card)
        layout.addWidget(self.source_note)
        layout.addStretch()
        return scrolled(content)

    ACTIVITY_NAMES = (("scan", "scan", "scans"), ("imported", "import", "imports"),
                      ("fix_accepted", "fix accepted", "fixes accepted"), ("verified", "verified", "verified"),
                      ("disputed", "dispute", "disputes"), ("deleted", "scan deleted", "scans deleted"))

    def set_activity(self, events, limit=8):
        """Show the newest events, and how many of each kind happened in the last 7 days."""
        counts = activity.last_days(events, 7)
        parts = [f"{counts[kind]} {one if counts[kind] == 1 else many}"
                 for kind, one, many in self.ACTIVITY_NAMES if counts[kind]]
        self.activity_summary.setText("Last 7 days: " + ", ".join(parts) if parts else "Last 7 days: no activity")
        while self.activity_rows.count():
            item = self.activity_rows.takeAt(0)
            if item.widget() is not None:
                item.widget().deleteLater()
        for event in activity.recent(events, limit):
            row = QLabel(f"{activity.when_label(event)}   {event.text}")
            row.setWordWrap(True)
            self.activity_rows.addWidget(row)
        self.activity_empty.setVisible(not events)

    AGENT_COLUMNS = ("Agent", "Phase", "Started", "Duration", "Output tokens", "Work tokens", "Tools", "Errors",
                     "Model", "Flags")

    def _build_agents(self):
        self.agent_runs = []
        self.agents_stack = QStackedWidget()
        empty, self.logs_button = self._empty_state(
            "No agent logs loaded",
            "Open the logs folder of a scan to see when each agent ran, how many tokens it used, and which ones "
            "deserve a look.", "Open Agent Logs")
        self.logs_button.clicked.connect(self.logs_requested)

        self.run_box = QComboBox()
        self.run_box.setSizeAdjustPolicy(QComboBox.AdjustToContents)  # run ids are long: show them in full
        self.run_box.currentIndexChanged.connect(self._show_agent_run)
        self.more_logs_btn = QPushButton("Open Agent Logs")
        self.more_logs_btn.clicked.connect(self.logs_requested)
        toolbar = QHBoxLayout()
        toolbar.addWidget(self.run_box)
        toolbar.addStretch()
        toolbar.addWidget(self.more_logs_btn)

        self.agent_values = {}
        cards = QHBoxLayout()
        cards.setSpacing(12)
        for name in ("Agents", "Wall time", "Work tokens", "Cache reads", "To look at"):
            card = QFrame()
            card.setObjectName("card")
            box = QVBoxLayout(card)
            value = QLabel("0")
            value.setObjectName("cardValue")
            caption = QLabel(name)
            caption.setWordWrap(True)
            box.addWidget(value)
            box.addWidget(caption)
            self.agent_values[name] = (value, card)
            cards.addWidget(card)
        self.agent_values["Work tokens"][1].setToolTip(
            "Input, output and cache-creation tokens, as logged. No price is applied, so no cost is shown.")
        self.agent_values["Cache reads"][1].setToolTip("Tokens served from the cache. Counted separately.")
        self.agent_values["Wall time"][1].setToolTip(
            "First to last entry in the logs. It includes any time spent waiting for a person to answer.")

        self.agent_warning = QLabel()
        self.agent_warning.setObjectName("muted")
        self.agent_warning.setWordWrap(True)
        self.agent_summary = QLabel()
        self.agent_summary.setWordWrap(True)
        self.agent_summary.setStyleSheet("font-weight: 600;")
        self.timeline = AgentTimeline()
        timeline_card = QFrame()
        timeline_card.setObjectName("card")
        timeline_box = QVBoxLayout(timeline_card)
        timeline_box.setContentsMargins(12, 10, 12, 10)
        timeline_box.addWidget(self.timeline)
        self.agent_table = make_table(list(self.AGENT_COLUMNS))
        # Every column is as wide as its content; the agent name takes the rest and wraps, so nothing runs off screen.
        header = self.agent_table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeToContents)
        header.setSectionResizeMode(0, QHeaderView.Stretch)
        self.agent_table.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.agent_table.cellClicked.connect(lambda row, _col: self._pick_agent(row))
        self.timeline.agent_clicked.connect(self._pick_agent)
        self.agent_detail = QLabel()
        self.agent_detail.setObjectName("muted")
        self.agent_detail.setWordWrap(True)
        self.agent_detail.setTextInteractionFlags(Qt.TextSelectableByMouse)

        content = QWidget()
        box = QVBoxLayout(content)
        box.setContentsMargins(0, 8, 0, 0)
        box.setSpacing(12)
        box.addLayout(toolbar)
        box.addLayout(cards)
        box.addWidget(self.agent_warning)
        box.addWidget(self.agent_summary)
        box.addWidget(timeline_card)
        box.addWidget(self.agent_table)
        box.addWidget(self.agent_detail)
        box.addStretch()
        content.setObjectName("agentsContent")
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setWidget(content)
        scroll.setStyleSheet("QScrollArea, QScrollArea > QWidget > QWidget { background: transparent; }")
        self.agents_stack.addWidget(empty)
        self.agents_stack.addWidget(scroll)
        return self.agents_stack

    def set_agent_runs(self, runs):
        """Show these runs (AgentRun objects); the combo box picks which one."""
        current = self.run_box.currentData()
        self.agent_runs = list(runs)
        self.run_box.blockSignals(True)
        self.run_box.clear()
        for run in self.agent_runs:
            self.run_box.addItem(run.run_id or run.folder.name, run.folder)
        index = max(self.run_box.findData(current), 0) if self.agent_runs else -1
        self.run_box.setCurrentIndex(index)
        self.run_box.blockSignals(False)
        self.agents_stack.setCurrentIndex(1 if self.agent_runs else 0)
        self._show_agent_run()

    def show_agent_run(self, run_id):
        """Pick the run with this id (used from a scan's Agent activity link) and open the Agents tab."""
        for index, run in enumerate(self.agent_runs):
            if run.run_id == run_id:
                self.run_box.setCurrentIndex(index)
        self.tabs.setCurrentIndex(self.TABS.index("Agents"))

    @property
    def current_run(self):
        index = self.run_box.currentIndex()
        return self.agent_runs[index] if 0 <= index < len(self.agent_runs) else None

    def _show_agent_run(self, *_args):
        run = self.current_run
        self.timeline.set_run(run)
        self.agent_table.setRowCount(0)
        if run is None:
            return
        flagged = sum(bool(run.flags(a)) for a in run.agents)
        values = {"Agents": str(len(run.agents)), "Wall time": format_duration(run.wall_seconds),
                  "Work tokens": format_tokens(run.work_tokens), "Cache reads": format_tokens(run.cache_read_tokens),
                  "To look at": str(flagged)}
        for name, text in values.items():
            self.agent_values[name][0].setText(text)
        self.agent_summary.setText(self.run_summary(run))
        self.agent_warning.setText(" ".join(run.warnings))
        self.agent_warning.setVisible(bool(run.warnings))
        rows = run.everyone
        self.agent_table.setRowCount(len(rows))
        for row, agent in enumerate(rows):
            offset = (agent.started - run.started).total_seconds() if agent.started else 0
            flags = ", ".join(run.flags(agent)) if row else ""
            cells = [agent.name, agent.phase, f"+{int(offset // 60)}:{int(offset % 60):02d}",
                     format_duration(agent.seconds), f"{agent.output_tokens:,}", f"{agent.work_tokens:,}",
                     str(agent.tool_calls), str(agent.tool_errors), agent.model or "n/a", flags]
            for col, text in enumerate(cells):
                item = QTableWidgetItem(text)
                if col == len(cells) - 1 and flags:
                    item.setForeground(QColor(FLAG_COLOR))
                self.agent_table.setItem(row, col, item)
        self.agent_table.resizeRowsToContents()
        height = self.agent_table.horizontalHeader().height() + sum(
            self.agent_table.rowHeight(r) for r in range(len(rows))) + 6
        self.agent_table.setFixedHeight(height)
        self.agent_detail.setText("Click an agent for what it did.")

    @staticmethod
    def run_summary(run):
        """The run in one line: which agents deserve a look and why, and how many tool calls failed."""
        flagged = [f"{a.name}: {', '.join(run.flags(a))}" for a in run.agents if run.flags(a)]
        errors = sum(a.tool_errors for a in run.everyone)
        look = (f"{len(flagged)} {'agent' if len(flagged) == 1 else 'agents'} to look at ({'; '.join(flagged)})"
                if flagged else "No agent is flagged")
        return f"{look}. {errors} tool {'error' if errors == 1 else 'errors'} in this run."

    def _pick_agent(self, row):
        run = self.current_run
        if run is None or not 0 <= row < len(run.everyone):
            return
        agent = run.everyone[row]
        self.agent_table.selectRow(row)
        self.timeline.select(row)
        tools = ", ".join(f"{name} {count}" for name, count in sorted(agent.tool_counts.items())) or "none"
        parts = [f"{agent.name}: tools used: {tools}."]
        if row:
            parts += [f"{flag}: {run.flag_reason(agent, flag)}" for flag in run.flags(agent)]
        if agent.handback:
            parts.append(f"Handed back: {agent.handback}")
        self.agent_detail.setText("\n".join(parts))
        self.agent_detail.updateGeometry()

    def _arrange_cards(self):
        """All six cards in a row when there is room, fewer per row when the window is narrow or zoomed."""
        columns = 6 if self.width() >= 1300 else 3 if self.width() >= 700 else 2
        if columns == self._kpi_columns:
            return
        self._kpi_columns = columns
        for card in self._kpi_cards:
            self.strip.removeWidget(card)
        for i, card in enumerate(self._kpi_cards):
            self.strip.addWidget(card, i // columns, i % columns)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._arrange_cards()

    def _empty_state(self, title, text, button_text=None):
        page = QWidget()
        card = QFrame()
        card.setObjectName("card")
        box = QVBoxLayout(card)
        box.setContentsMargins(32, 36, 32, 36)
        box.setSpacing(10)
        heading = QLabel(title)
        heading.setObjectName("title")
        heading.setAlignment(Qt.AlignCenter)
        body = QLabel(text)
        body.setObjectName("muted")
        body.setAlignment(Qt.AlignCenter)
        body.setWordWrap(True)
        box.addWidget(heading)
        box.addWidget(body)
        button = None
        if button_text:
            button = QPushButton(button_text)
            button.setObjectName("primary")
            box.addWidget(button, 0, Qt.AlignHCenter)
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 8, 0, 0)
        layout.addWidget(card)
        layout.addStretch()
        return page, button

    @staticmethod
    def _fit_table(table):
        """Make a table as tall as its rows, so the page scrolls and the table does not."""
        table.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        table.resizeRowsToContents()
        table.setFixedHeight(table.horizontalHeader().height() + sum(table.rowHeight(r) for r in range(
            table.rowCount())) + 6)

    def _build_providers(self):
        self.models_table = make_table(["Model", "Scans", "Findings", "Per scan", "Tokens", "Tokens per finding",
                                        "Avg duration"])
        self.models_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        for column, width in ((1, 90), (2, 110), (3, 110), (4, 110), (5, 190), (6, 150)):
            self.models_table.setColumnWidth(column, width)
        models_card, models_box = self._card(
            "Models", "How each model's scans compare. Tokens and time show n/a unless a scan measured them, "
                      "and cost needs prices, so none is shown.")
        models_box.addWidget(self.models_table)

        self.compare_repo = QComboBox()
        self.compare_a = QComboBox()
        self.compare_b = QComboBox()
        for box in (self.compare_repo, self.compare_a, self.compare_b):
            box.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
            box.setMinimumContentsLength(14)
        self.compare_repo.currentIndexChanged.connect(self._fill_compare_models)
        self.compare_a.currentIndexChanged.connect(self._show_comparison)
        self.compare_b.currentIndexChanged.connect(self._show_comparison)
        pickers = QHBoxLayout()
        pickers.setSpacing(10)
        pickers.addWidget(self.compare_repo, 2)
        pickers.addWidget(self.compare_a, 1)
        pickers.addWidget(QLabel("vs"))
        pickers.addWidget(self.compare_b, 1)
        self.compare_summary = QLabel()
        self.compare_summary.setWordWrap(True)
        self.compare_table = make_table(["Finding", "Location", "Found by"])
        self.compare_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.compare_table.setColumnWidth(1, 300)
        self.compare_table.setColumnWidth(2, 160)
        self.compare_empty = QLabel("No repository has been scanned by two models yet. Run the same repository with "
                                    "two models, then compare what each one found.")
        self.compare_empty.setObjectName("muted")
        self.compare_empty.setWordWrap(True)
        self.providers_button = QPushButton("Start a comparison")
        self.providers_button.setObjectName("primary")
        self.providers_button.clicked.connect(self.new_scan_requested)
        self.compare_controls = QWidget()
        controls = QVBoxLayout(self.compare_controls)
        controls.setContentsMargins(0, 0, 0, 0)
        controls.addLayout(pickers)
        controls.addWidget(self.compare_summary)
        controls.addWidget(self.compare_table)
        compare_card, compare_box = self._card(
            "Compare two models on one repository",
            "Findings match on weakness and location, because two models can number the same finding differently.")
        compare_box.addWidget(self.compare_controls)
        compare_box.addWidget(self.compare_empty)
        compare_box.addWidget(self.providers_button, 0, Qt.AlignLeft)

        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(0, 8, 0, 0)
        layout.setSpacing(12)
        layout.addWidget(models_card)
        layout.addWidget(compare_card)
        layout.addStretch()
        return scrolled(content)

    def _build_quality(self):
        self.quality_values = {}
        cards = QHBoxLayout()
        cards.setSpacing(12)
        for name, tip in (
                ("Reviewed", "Findings someone has acted on: a fix in progress, a dispute, or a finished fix."),
                ("Disputed", "Findings a reviewer disputed."),
                ("Dispute rate", "Disputed findings as a share of reviewed findings."),
                ("Fixes verified", "Verified fixes as a share of findings that have a fix.")):
            card, value = self._kpi_card(name, tip)
            self.quality_values[name] = value
            cards.addWidget(card)
        self.reasons_chart = BarChart("No findings have been disputed yet")
        reasons_card, reasons_box = self._card("Disputes by reason", "Why reviewers disputed findings")
        reasons_box.addWidget(self.reasons_chart)
        self.model_dispute_chart = BarChart("No scans yet")
        model_card, model_box = self._card("Disputes by model",
                                           "Disputed findings out of the findings in each model's latest scans")
        model_box.addWidget(self.model_dispute_chart)
        note_card, note_box = self._card(
            "What this measures",
            "These numbers come from the decisions made in the app. They are not a benchmark. Precision and recall "
            "need a set of known vulnerabilities to compare a scan against, and there isn't one yet.")
        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(0, 8, 0, 0)
        layout.setSpacing(12)
        layout.addLayout(cards)
        row = QHBoxLayout()
        row.setSpacing(12)
        row.addWidget(reasons_card, 1)
        row.addWidget(model_card, 1)
        layout.addLayout(row)
        layout.addWidget(note_card)
        layout.addStretch()
        return scrolled(content)

    # ---- filling the tabs from the scan history
    def _update(self, *_args):
        repo = self.repo_box.currentText() or ALL_REPOS
        entries = stats.scoped_entries(self._history, repo)
        self._update_overview(repo, entries)
        self._update_providers(repo)
        self._update_quality(entries)

    @staticmethod
    def _segments(counts):
        return [(counts[group], STATUS_COLORS[group]) for group in STATUS_GROUPS]

    @staticmethod
    def _split_text(counts):
        return ", ".join(f"{n} {group.lower()}" for group, n in counts.items() if n) or "none"

    def _update_overview(self, repo, entries):
        for group, number in stats.status_counts(entries).items():
            self.card_values[group].setText(str(number))
        per = stats.tokens_per_finding(stats.scoped_scans(self._history, repo))
        self.card_values[self.TOKENS_CARD].setText(stats.format_count(per[2]) if per else "n/a")
        cost = stats.cost_per_finding(stats.scoped_scans(self._history, repo))
        self.card_values[self.COST_CARD].setText(stats.format_dollars(cost[2]) if cost else "n/a")
        self.severity_chart.set_rows([(tier, self._segments(counts), f"{tier}: {self._split_text(counts)}")
                                      for tier, counts in stats.severity_by_status(entries)])
        self.weakness_chart.set_rows([
            (f"{cwe} {name}".strip(), self._segments(counts), f"{cwe}: {self._split_text(counts)}")
            for cwe, name, counts in stats.weakness_counts(entries)])
        self.repo_chart.set_rows([(name, self._segments(counts), f"{name}: {self._split_text(counts)}")
                                  for name, counts in stats.repo_counts(entries)])
        self.chart.set_points(stats.open_over_time(self._history, repo))
        sample, imported = stats.source_counts(self._history)
        self.source_note.setText(
            f"Counts use the latest scan of each repo. Your history has {sample} sample "
            f"{'scan' if sample == 1 else 'scans'} and {imported} imported {'scan' if imported == 1 else 'scans'}. "
            "Sample scans are invented data.")

    def _update_providers(self, repo):
        rows = stats.model_summary(self._history, repo)
        table = self.models_table
        table.setRowCount(len(rows))
        for row, info in enumerate(rows):
            cells = [info["model"], str(info["scans"]), str(info["findings"]), f"{info['per_scan']:.1f}",
                     stats.format_count(info["tokens"]) if info["tokens"] else "n/a",
                     stats.format_count(info["tokens_per_finding"]) if info["tokens_per_finding"] else "n/a",
                     format_duration(info["avg_seconds"]) if info["avg_seconds"] else "n/a"]
            for col, text in enumerate(cells):
                table.setItem(row, col, QTableWidgetItem(text))
        self._fit_table(table)
        repos = stats.comparable_repos(self._history)
        current = self.compare_repo.currentText()
        self.compare_repo.blockSignals(True)
        self.compare_repo.clear()
        self.compare_repo.addItems(repos)
        self.compare_repo.setCurrentIndex(max(self.compare_repo.findText(current), 0) if repos else -1)
        self.compare_repo.blockSignals(False)
        self.compare_controls.setVisible(bool(repos))
        self.compare_empty.setVisible(not repos)
        self.providers_button.setVisible(not repos)
        self._fill_compare_models()

    def _fill_compare_models(self, *_args):
        models = stats.models_for_repo(self._history, self.compare_repo.currentText())
        for box, pick in ((self.compare_a, 0), (self.compare_b, 1)):
            current = box.currentText()
            box.blockSignals(True)
            box.clear()
            box.addItems(models)
            index = box.findText(current)
            box.setCurrentIndex(index if index >= 0 else min(pick, len(models) - 1))
            box.blockSignals(False)
        self._show_comparison()

    def _show_comparison(self, *_args):
        repo, a, b = self.compare_repo.currentText(), self.compare_a.currentText(), self.compare_b.currentText()
        table = self.compare_table
        table.setRowCount(0)
        if not repo or a == b:
            self.compare_summary.setText("Pick two different models." if repo else "")
            self._fit_table(table)
            return
        result = stats.compare_models(self._history, repo, a, b)
        if result is None:
            self.compare_summary.setText("")
            return
        self.compare_summary.setText(
            f"Found by both: {len(result['both'])}.  Only {a}: {len(result['only_a'])}.  "
            f"Only {b}: {len(result['only_b'])}.")
        rows = ([(f, "Both") for f in result["both"]] + [(f, f"{a} only") for f in result["only_a"]]
                + [(f, f"{b} only") for f in result["only_b"]])
        table.setRowCount(len(rows))
        for row, (finding, found_by) in enumerate(rows):
            for col, text in enumerate([finding.title, finding.location, found_by]):
                table.setItem(row, col, QTableWidgetItem(text))
        self._fit_table(table)

    def _update_quality(self, entries):
        summary = stats.review_summary(entries)
        values = {
            "Reviewed": f"{summary['reviewed']} of {summary['total']}",
            "Disputed": str(summary["disputed"]),
            "Dispute rate": f"{summary['dispute_rate']:.0%}" if summary["dispute_rate"] is not None else "n/a",
            "Fixes verified": (f"{summary['verified']} of {summary['fixes']}" if summary["fixes"] else "n/a"),
        }
        for name, text in values.items():
            self.quality_values[name].setText(text)
        self.reasons_chart.set_rows([(reason, [(n, STATUS_COLORS["Disputed"])]) for reason, n in
                                     stats.dispute_reasons(entries)])
        self.model_dispute_chart.set_rows([
            (model, [(disputed, STATUS_COLORS["Disputed"]), (found - disputed, "#47474C")],
             f"{model}: {disputed} disputed out of {found} findings", f"{disputed} of {found}")
            for model, disputed, found in stats.dispute_rate_by_model(entries)])


ALL_MODELS = "All models"


class HistoryPage(QWidget):
    """Scan history: every scan, newest first. A page of its own, reached from the sidebar."""
    record_selected = pyqtSignal(int)
    scan_renamed = pyqtSignal(int, str)  # index in the history, the new name ("" to go back to the repository name)
    scan_delete_requested = pyqtSignal(int)  # index in the history, after the user confirmed
    HEADERS = ["Name", "Model", "Mode", "Date", "Findings", "Tokens", "Duration", ""]
    TRASH_COLUMN = 7

    COLUMN_FIT = {1: (180, 130), 2: (140, 100), 3: (170, 130), 4: (145, 100), 5: (130, 90), 6: (145, 100),
                  7: (56, 56)}

    def __init__(self):
        super().__init__()
        self.title = QLabel("Scan history")
        self.title.setObjectName("statsTitle")
        self._filling = False  # True while rows are being built, so that is not taken for typing a new name

        self.repo_filter = QComboBox()
        self.repo_filter.addItem(ALL_REPOS)
        self.repo_filter.setToolTip("Show scans for one repository.")
        self.model_filter = QComboBox()
        self.model_filter.addItem(ALL_MODELS)
        self.model_filter.setToolTip("Show scans run with one model.")
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search scans")
        self.repo_filter.currentIndexChanged.connect(self._render)
        self.model_filter.currentIndexChanged.connect(self._render)
        self.search.textChanged.connect(self._render)
        toolbar = QHBoxLayout()  # the page title, with search and filters beside it
        toolbar.setSpacing(8)
        toolbar.addWidget(self.title)
        toolbar.addSpacing(16)
        toolbar.addWidget(self.search, 1)
        toolbar.addWidget(self.repo_filter)
        toolbar.addWidget(self.model_filter)

        self.summary = QLabel()
        self.summary.setObjectName("muted")

        self.table = make_table(self.HEADERS, sortable=range(self.TRASH_COLUMN))
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.table.setColumnWidth(1, 180)
        self.table.setColumnWidth(2, 140)
        self.table.setColumnWidth(3, 170)
        self.table.setColumnWidth(4, 145)
        self.table.setColumnWidth(5, 130)
        self.table.setColumnWidth(6, 145)
        self.table.setColumnWidth(self.TRASH_COLUMN, 56)
        self.table.itemChanged.connect(self._name_typed)
        # Mouse behaviour of Windows Explorer: click selects, double click opens, a second slow click on a selected
        # name edits it, right click offers Open and Rename. Enter opens and F2 renames.
        self._picked = None  # the scan whose row is selected
        self._button = Qt.LeftButton
        self._rename_timer = QTimer(self)  # waits to see whether a second click is really a double click
        self._rename_timer.setSingleShot(True)
        self._rename_timer.timeout.connect(self._begin_pending_rename)
        self._pending = None
        self._records = []
        self._sort_column = None
        self._sort_order = Qt.AscendingOrder
        header = self.table.horizontalHeader()
        header.setSectionsClickable(True)
        header.setSortIndicatorShown(False)
        header.sectionClicked.connect(self._toggle_sort)
        header.setContextMenuPolicy(Qt.CustomContextMenu)
        header.customContextMenuRequested.connect(self._clear_sort)
        self.table.cellPressed.connect(lambda *_a: setattr(self, "_button", QApplication.mouseButtons()))
        self.table.cellClicked.connect(self._select_record)
        self.table.cellDoubleClicked.connect(self._open_row)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._row_menu)
        for key, action in ((Qt.Key_Return, self._open_current), (Qt.Key_Enter, self._open_current),
                            (Qt.Key_F2, self._rename_current)):
            QShortcut(QKeySequence(key), self.table, action, context=Qt.WidgetShortcut)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(12)
        layout.addLayout(toolbar)
        layout.addWidget(self.summary)
        layout.addWidget(self.table, 1)

    def refresh(self, records):
        self._records = list(records)
        self._sync_filters()
        self._render()

    def _sync_filters(self):
        """Refill the repo and model filters from the records, keeping the current choice."""
        for box, first, values in (
                (self.repo_filter, ALL_REPOS, [r.repo for r in self._records]),
                (self.model_filter, ALL_MODELS, [r.model for r in self._records])):
            current = box.currentText()
            box.blockSignals(True)
            box.clear()
            box.addItem(first)
            box.addItems(list(dict.fromkeys(values)))
            index = box.findText(current)
            box.setCurrentIndex(index if index >= 0 else 0)
            box.blockSignals(False)

    def _visible_records(self):
        """[(index in self._records, record), ...] that pass the filters."""
        repo = self.repo_filter.currentText()
        model = self.model_filter.currentText()
        text = self.search.text().strip().casefold()
        visible = []
        for index, rec in enumerate(self._records):
            if repo != ALL_REPOS and rec.repo != repo:
                continue
            if model != ALL_MODELS and rec.model != model:
                continue
            if text and text not in " ".join((rec.name, rec.repo, rec.model, rec.mode, rec.date)).casefold():
                continue
            visible.append((index, rec))
        return visible

    def _render(self, *_args):
        indexed_records = self._visible_records()
        findings = [f for _index, rec in indexed_records for f in rec.findings]
        scans, verified = len(indexed_records), sum(f.status == "Verified" for f in findings)
        self.summary.setText(f"{scans} {'scan' if scans == 1 else 'scans'} · "
                             f"{len(findings)} {'finding' if len(findings) == 1 else 'findings'} · {verified} verified")

        if self._sort_column is not None:
            indexed_records.sort(
                key=lambda entry: self._sort_key(entry[1], self._sort_column),
                reverse=self._sort_order == Qt.DescendingOrder,
            )

        self._filling = True
        self._rename_timer.stop()
        self._picked = self._pending = None
        self.table.setRowCount(0)  # drops the old buttons before new rows are built
        self.table.setRowCount(len(indexed_records))
        for row, (record_index, rec) in enumerate(indexed_records):
            values = [rec.name or rec.repo, rec.model, rec.mode, rec.date, str(len(rec.findings)),
                      rec.tokens, rec.duration]
            for col, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                if col == 0:
                    item.setData(Qt.UserRole, record_index)
                    item.setToolTip(rec.repo)
                self.table.setItem(row, col, item)
            trash = QPushButton()
            trash.setObjectName("trash")
            trash.setIcon(trash_icon())
            trash.setCursor(Qt.PointingHandCursor)
            trash.setToolTip("Delete this scan")
            trash.clicked.connect(lambda _checked=False, i=record_index: self._ask_delete(i))
            self.table.setCellWidget(row, self.TRASH_COLUMN, trash)
        self.table.resizeRowsToContents()
        if self._sort_column is not None:
            self.table.horizontalHeader().setSortIndicator(
                self._sort_column, self._sort_order)
        self._filling = False

    def start_rename(self, record_index):
        """Type a new name straight into the row, as in a file explorer. Enter saves, Esc cancels."""
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 0)
            if item.data(Qt.UserRole) == record_index:
                self.table.selectRow(row)
                self.table.editItem(item)
                return item
        return None

    def editor(self):
        """The text box while a name is being typed, or None."""
        focused = QApplication.focusWidget()
        return focused if isinstance(focused, QLineEdit) and focused.parent() is self.table.viewport() else None

    def finish_rename(self):
        """Clicking away saves what was typed."""
        if self.editor() is not None:
            self.table.setFocus()

    def _name_typed(self, item):
        if self._filling or item.column() != 0:
            return
        index = item.data(Qt.UserRole)
        if index is not None and 0 <= index < len(self._records):
            self.scan_renamed.emit(index, item.text().strip())

    def _toggle_sort(self, column):
        if column >= self.TRASH_COLUMN:
            return
        if self._sort_column != column:
            order = Qt.AscendingOrder
        elif self._sort_order == Qt.AscendingOrder:
            order = Qt.DescendingOrder
        else:
            order = Qt.AscendingOrder
        self.sort_by_column(column, order)

    def _clear_sort(self, _position=None):
        self._sort_column = None
        self.table.horizontalHeader().setSortIndicatorShown(False)
        self._render()

    def sort_by_column(self, column, order=Qt.AscendingOrder):
        self._sort_column = column
        self._sort_order = order
        self.table.horizontalHeader().setSortIndicatorShown(True)
        self._render()

    def confirm_delete(self, label):
        answer = QMessageBox.question(
            self, "Delete scan", f'Are you sure you want to delete "{label}"?',
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        return answer == QMessageBox.Yes

    def _ask_delete(self, record_index):
        if not 0 <= record_index < len(self._records):
            return
        record = self._records[record_index]
        if self.confirm_delete(f"{record.repo} ({record.date}, {record.model})"):
            self.scan_delete_requested.emit(record_index)

    def _record_index(self, row):
        item = self.table.item(row, 0)
        return None if item is None else item.data(Qt.UserRole)

    def _select_record(self, row, column):
        """A single left click. It only selects; on the name of the already selected row it starts a rename,
        after waiting long enough to be sure this was not the first half of a double click."""
        self._rename_timer.stop()
        index = self._record_index(row)
        if column >= self.TRASH_COLUMN or index is None or self._button == Qt.RightButton:
            return
        again = self._picked == index
        self._picked = index
        self.table.selectRow(row)
        if again and column == 0:
            self._pending = index
            self._rename_timer.start(QApplication.doubleClickInterval())

    def _begin_pending_rename(self):
        if self._pending is not None and self._pending == self._picked:
            self.rename_record(self._pending)
        self._pending = None

    def rename_record(self, record_index):
        """Turn the scan's name into a text box. Enter or clicking away saves, Esc cancels."""
        for row in range(self.table.rowCount()):
            if self._record_index(row) == record_index:
                self.table.selectRow(row)
                self.table.editItem(self.table.item(row, 0))
                return

    def _open_row(self, row, column=0):
        """A double click, or Open from the menu."""
        self._rename_timer.stop()
        self._pending = None
        index = self._record_index(row)
        if column >= self.TRASH_COLUMN or index is None:
            return
        self._picked = None
        self.record_selected.emit(index)

    def _open_current(self):
        if self.editor() is None and self.table.currentRow() >= 0:
            self._open_row(self.table.currentRow())

    def _rename_current(self):
        index = self._record_index(self.table.currentRow())
        if index is not None:
            self.rename_record(index)

    def row_menu(self, row):
        """The right-click menu of a scan."""
        index = self._record_index(row)
        menu = QMenu(self)
        menu.addAction("Open", lambda: self._open_row(row))
        menu.addAction("Rename", lambda: self.rename_record(index))
        return menu

    def _row_menu(self, position):
        row = self.table.rowAt(position.y())
        if row < 0:
            return
        self._rename_timer.stop()
        self.table.selectRow(row)
        self._picked = self._record_index(row)
        self.row_menu(row).popup(self.table.viewport().mapToGlobal(position))

    def hideEvent(self, event):
        self._rename_timer.stop()
        self._picked = self._pending = None
        super().hideEvent(event)

    def showEvent(self, event):
        super().showEvent(event)
        self.table.resizeRowsToContents()  # column widths are final now, so wrapped rows get the right height

    def resizeEvent(self, event):
        super().resizeEvent(event)
        fit_columns(self.table, self.COLUMN_FIT)
        self.table.resizeRowsToContents()

    @staticmethod
    def _sort_key(record, column):
        values = [record.name or record.repo, record.model, record.mode, record.date,
                  len(record.findings), record.tokens, record.duration]
        value = values[column]
        if column == 3:
            try:
                return (0, datetime.strptime(value, "%b %d, %Y"))
            except ValueError:
                return (1, value.casefold())
        if column == 4:
            return (0, value)
        if column in (5, 6):
            number = re.match(r"^\s*(\d+(?:\.\d+)?)\s*(mins|min|hrs|hr|h|secs|sec|s|[kmb])?\b",
                              value, re.IGNORECASE)
            if number:
                amount = float(number.group(1))
                unit = (number.group(2) or "").lower()
                multiplier = {"k": 1_000, "m": 1_000_000, "b": 1_000_000_000,
                              "h": 60, "hr": 60, "hrs": 60,
                              "min": 1, "mins": 1, "s": 1 / 60,
                              "sec": 1 / 60, "secs": 1 / 60}.get(unit, 1)
                return (0, amount * multiplier)
            return (1, value.casefold())
        return (0, value.casefold())


def breakable(text):
    """Text that may wrap after slashes and dots, so a long path never runs past the edge of a card."""
    for mark in ("/", "\\", ".", "_", "-"):
        text = text.replace(mark, mark + "\u200b")
    return text


class BoardView(QWidget):
    """The findings as a board: one column per status group, one card per finding. Click a card to open it."""
    card_clicked = pyqtSignal(int, str)  # index of the scan in the history, finding id
    COLUMN_WIDTH = 250

    def __init__(self):
        super().__init__()
        self.columns = {}  # group: (heading label, cards layout)
        self.cards = []
        self._wrapped = []  # the wrapping labels on the cards: each is given the height its text needs
        row = QHBoxLayout()
        row.setSpacing(12)
        for group in STATUS_GROUPS:
            column = QFrame()
            column.setObjectName("boardColumn")
            column.setStyleSheet("QFrame#boardColumn { background: #111112; border: 1px solid #28282A; border-radius: 12px; }"
                                 "QFrame#boardColumn QLabel { background: transparent; }")
            column.setMinimumWidth(self.COLUMN_WIDTH)
            column.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)  # equal widths
            heading = QLabel()
            heading.setStyleSheet(f"color: {STATUS_COLORS[group]}; font-weight: 700; font-size: 15px;")
            cards = QVBoxLayout()
            cards.setSpacing(8)
            box = QVBoxLayout(column)
            box.setContentsMargins(10, 10, 10, 10)
            box.setSpacing(10)
            box.addWidget(heading)
            box.addLayout(cards)
            box.addStretch()
            row.addWidget(column, 1)
            self.columns[group] = (heading, cards)
        content = QWidget()
        content.setLayout(row)
        self.scroll = scrolled(content)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(self.scroll)

    def _card(self, index, repo, finding):
        card = ClickableCard()
        colours = SEVERITY_COLORS.get(finding.severity, ("#242427", "#C4C4C8"))
        badge = QLabel(finding.severity)
        badge.setStyleSheet(f"background: {colours[0]}; color: {colours[1]}; border-radius: 3px; padding: 2px 6px;"
                            "font-weight: 600; font-size: 14px;")
        ident = QLabel(finding.id)
        ident.setStyleSheet("color: #A8A8AD; font-weight: 600; font-size: 14px;")
        title = QLabel(breakable(finding.title))
        title.setWordWrap(True)
        self._wrapped.append(title)
        title.setStyleSheet("font-size: 17px; font-weight: 600;")
        where = QLabel(breakable(f"{repo}  |  {finding.location}"))
        where.setWordWrap(True)
        self._wrapped.append(where)
        where.setStyleSheet("color: #A8A8AD; font-size: 14px;")
        top = QHBoxLayout()
        top.addWidget(ident)
        top.addStretch()
        top.addWidget(badge)
        box = QVBoxLayout(card)
        box.setContentsMargins(12, 10, 12, 10)
        box.setSpacing(6)
        box.addLayout(top)
        box.addWidget(title)
        box.addWidget(where)
        card.setToolTip(f"{finding.id}: {finding.title}\n{repo}  |  {finding.location}\nStatus: {finding.status}")
        card.clicked.connect(lambda i=index, f=finding.id: self.card_clicked.emit(i, f))
        return card

    def set_entries(self, entries):
        """entries: (history index, repo, finding), already in the order to show."""
        for card in self.cards:
            card.setParent(None)
            card.deleteLater()
        self.cards = []
        self._wrapped = []
        counts = dict.fromkeys(STATUS_GROUPS, 0)
        for index, repo, finding in entries:
            group = status_group(finding.status)
            counts[group] += 1
            card = self._card(index, repo, finding)
            self.columns[group][1].addWidget(card)
            self.cards.append(card)
        for group, (heading, _cards) in self.columns.items():
            heading.setText(f"{group.upper()}  {counts[group]}")
        QTimer.singleShot(0, self.fit_text)

    def fit_text(self):
        """Give every wrapping label on a card the height its text needs at the card's width, so no line is cut off."""
        self.layout().activate()
        for label in self._wrapped:
            try:
                label.setMinimumHeight(label.heightForWidth(max(label.width(), 1)))
            except RuntimeError:  # the card was replaced meanwhile
                pass

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.fit_text()

    def showEvent(self, event):
        super().showEvent(event)
        self.fit_text()


class FindingsPage(QWidget):
    """Findings: every finding across repositories (the latest scan of each), as a list or a board."""
    finding_selected = pyqtSignal(int, str)  # index of the scan in the history, finding id
    ALL_SEVERITIES = "All severities"
    COLUMNS = ("ID", "Severity", "Finding", "Repository", "Location", "Status")
    SORT_FIELDS = ("id", "severity", "title", "repo", "location", "status")

    COLUMN_FIT = {0: (120, 100), 1: (120, 104), 3: (190, 150), 4: (360, 170), 5: (130, 104)}

    def __init__(self):
        super().__init__()
        self._entries = []  # (history index, repo, finding)
        self._shown = []
        self._status = None  # a status group, or None for all
        self._sort_field = None
        self._sort_order = Qt.AscendingOrder

        title = QLabel("Findings")
        title.setObjectName("statsTitle")
        self.title = title
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(10)
        layout.addWidget(self._build_board(), 1)

    def _build_board(self):
        page = QWidget()
        self.repo_filter = QComboBox()
        self.repo_filter.addItem(ALL_REPOS)
        self.severity_filter = QComboBox()
        self.severity_filter.addItem(self.ALL_SEVERITIES)
        self.severity_filter.addItems(SEVERITY_ORDER)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search findings")
        for box in (self.repo_filter, self.severity_filter):
            box.currentIndexChanged.connect(self._render)
        self.search.textChanged.connect(self._render)
        toolbar = QHBoxLayout()  # the page title, with search and filters beside it
        toolbar.setSpacing(8)
        toolbar.addWidget(self.title)
        toolbar.addSpacing(16)
        toolbar.addWidget(self.search, 1)
        toolbar.addWidget(self.repo_filter)
        toolbar.addWidget(self.severity_filter)

        # Status chips: they filter the list and show how many findings are in each state.
        self.chips = {}
        chips = QHBoxLayout()
        chips.setSpacing(8)
        for name in ("All",) + tuple(STATUS_GROUPS):
            chip = QPushButton(name)
            chip.setObjectName("chip")
            chip.setCheckable(True)
            chip.setCursor(Qt.PointingHandCursor)
            chip.setToolTip("Show all findings" if name == "All" else f"Show only {name.lower()} findings")
            chip.clicked.connect(lambda _checked=False, n=name: self.set_status_filter(None if n == "All" else n))
            self.chips[name] = chip
            chips.addWidget(chip)
        chips.addStretch()
        self.chips["All"].setChecked(True)
        # List or Board: the same findings, as a table or as columns of cards.
        self.view_buttons = {}
        for name in ("List", "Board"):
            button = QPushButton(name)
            button.setObjectName("chip")
            button.setCheckable(True)
            button.setCursor(Qt.PointingHandCursor)
            button.setToolTip("Every finding in a table" if name == "List" else "One column per status, one card per finding")
            button.clicked.connect(lambda _checked=False, n=name: self.set_view(n))
            self.view_buttons[name] = button
            chips.addWidget(button)
        self.view_buttons["List"].setChecked(True)
        self._chips_layout = chips

        self.table = make_table(list(self.COLUMNS), sortable=range(len(self.COLUMNS)))
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.table.setColumnWidth(0, 130)
        self.table.setColumnWidth(1, 130)
        self.table.setColumnWidth(3, 250)
        self.table.setColumnWidth(4, 290)
        self.table.setColumnWidth(5, 140)
        self.table.setItemDelegate(SeverityRowDelegate(self.table))
        header = self.table.horizontalHeader()
        header.setSectionsClickable(True)
        header.sectionClicked.connect(self._toggle_sort)
        header.setContextMenuPolicy(Qt.CustomContextMenu)
        header.customContextMenuRequested.connect(self._clear_sort)
        self.table.cellClicked.connect(self._choose)
        self.board = BoardView()
        self.board.card_clicked.connect(self.finding_selected)
        self.view = QStackedWidget()
        self.view.addWidget(self.table)
        self.view.addWidget(self.board)
        self.empty = QLabel("No findings match these filters.")
        self.empty.setObjectName("muted")
        self.empty.setAlignment(Qt.AlignCenter)
        note = QLabel("Click a finding to open it in its scan. Click a column title to sort.")
        note.setObjectName("muted")

        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 8, 0, 0)
        layout.setSpacing(12)
        layout.addLayout(toolbar)
        layout.addLayout(chips)
        layout.addWidget(self.view, 1)
        layout.addWidget(self.empty)
        layout.addWidget(note)
        return page

    def set_view(self, name):
        """Show the findings as a List (table) or a Board (cards in status columns)."""
        board = name == "Board"
        for label, button in self.view_buttons.items():
            button.setChecked(label == name)
        for chip in self.chips.values():  # the board's columns already show the status
            chip.setVisible(not board)
        self.view.setCurrentIndex(1 if board else 0)
        self._render()

    def refresh(self, history):
        """Rebuild from the scan history (newest first): the latest scan of each repo counts."""
        self._entries = [(index, history[index].repo, finding)
                         for index in latest_scan_indexes(history).values()
                         for finding in history[index].findings]
        current = self.repo_filter.currentText()
        self.repo_filter.blockSignals(True)
        self.repo_filter.clear()
        self.repo_filter.addItem(ALL_REPOS)
        self.repo_filter.addItems(list(latest_scan_indexes(history)))  # every repo, even with no findings
        index = self.repo_filter.findText(current)
        self.repo_filter.setCurrentIndex(index if index >= 0 else 0)
        self.repo_filter.blockSignals(False)
        self._render()

    def set_status_filter(self, group):
        """Show one status group (Open, In progress, Disputed, Done), or all findings with None."""
        self._status = group
        for name, chip in self.chips.items():
            chip.setChecked(name == (group or "All"))
        self._render()

    def _toggle_sort(self, column):
        field = self.SORT_FIELDS[column]
        if self._sort_field == field:
            self._sort_order = Qt.DescendingOrder if self._sort_order == Qt.AscendingOrder else Qt.AscendingOrder
        else:
            self._sort_field, self._sort_order = field, Qt.AscendingOrder
        self.table.horizontalHeader().setSortIndicatorShown(True)
        self.table.horizontalHeader().setSortIndicator(column, self._sort_order)
        self._render()

    def _clear_sort(self, _position=None):
        self._sort_field = None
        self.table.horizontalHeader().setSortIndicatorShown(False)
        self._render()

    def _render(self, *_args):
        repo = self.repo_filter.currentText()
        severity = self.severity_filter.currentText()
        text = self.search.text().strip().casefold()
        matching = []
        for entry in self._entries:
            _index, repo_name_, f = entry
            if repo != ALL_REPOS and repo_name_ != repo:
                continue
            if severity != self.ALL_SEVERITIES and f.severity != severity:
                continue
            if text and text not in " ".join((f.id, f.title, f.location, f.cwe, repo_name_)).casefold():
                continue
            matching.append(entry)
        # the chip counts ignore the status filter itself
        self.chips["All"].setText(f"All {len(matching)}")
        for group in STATUS_GROUPS:
            self.chips[group].setText(f"{group} {sum(status_group(e[2].status) == group for e in matching)}")
        board = self.view.currentIndex() == 1
        shown = [e for e in matching if board or self._status is None or status_group(e[2].status) == self._status]
        field = self._sort_field or "severity"
        if self._sort_field is None:  # open work first, worst first; closed findings after
            shown.sort(key=lambda e: (is_closed(e[2]), finding_sort_key(e[2], field, e[1])))
        else:
            shown.sort(key=lambda e: finding_sort_key(e[2], field, e[1]),
                       reverse=self._sort_order == Qt.DescendingOrder)
        self._shown = shown
        self.board.set_entries(shown if board else [])
        self.empty.setText("No findings match these filters." if self._entries else
                           "No findings yet. Start a scan or import results to see them here.")

        self.table.setRowCount(len(shown))
        for row, (_index, repo_name_, f) in enumerate(shown):
            for col, value in enumerate([f.id, f.severity, f.title, repo_name_.rpartition("/")[2], f.location,
                                         f.status]):
                item = QTableWidgetItem(value)
                if col == 3:
                    item.setToolTip(repo_name_)
                style_finding_item(item, f, col)
                self.table.setItem(row, col, item)
        self.table.resizeRowsToContents()
        self.empty.setVisible(not shown)

    def _choose(self, row, _column):
        if 0 <= row < len(self._shown):
            index, _repo, finding = self._shown[row]
            self.finding_selected.emit(index, finding.id)

    def showEvent(self, event):
        super().showEvent(event)
        QTimer.singleShot(0, self._fit)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._fit()
        QTimer.singleShot(0, self._fit)  # again once the table has its new width, or paths wrap for no reason

    def _fit(self):
        fit_columns(self.table, self.COLUMN_FIT)
        self.table.resizeRowsToContents()


def sample_copies():
    """Fresh copies of the invented sample scans, so decisions never change the originals."""
    return [replace(r, findings=[replace(f) for f in r.findings]) for r in SEED_HISTORY]


def apply_decision(finding, decision, reason, note):
    """Record a reviewer's Accept/Dispute decision on a finding. Mocked: nothing leaves the app."""
    finding.decision = decision
    finding.reason = reason
    finding.note = note.strip()
    finding.status = decision


REMINDER_KEY = "gettingStarted/hidden"


def reminder_hidden(settings):
    """True once the user ticked 'Don't show this again' on the Getting started reminder."""
    return settings.value(REMINDER_KEY, False, type=bool)


def set_reminder_hidden(settings, hidden):
    settings.setValue(REMINDER_KEY, bool(hidden))
    settings.sync()


IMPORTS_KEY = "imports/folders"
IMPORT_DIR_KEY = "imports/lastDir"
LOGS_KEY = "imports/logs"


def load_import_folders(settings):
    """Results folders imported in earlier sessions, newest first."""
    try:
        data = json.loads(settings.value(IMPORTS_KEY, "[]", type=str) or "[]")
    except (TypeError, ValueError):
        return []
    return [p for p in data if isinstance(p, str)] if isinstance(data, list) else []


def load_log_folders(settings):
    try:
        data = json.loads(settings.value(LOGS_KEY, "[]", type=str) or "[]")
    except (TypeError, ValueError):
        return []
    return [p for p in data if isinstance(p, str)] if isinstance(data, list) else []


def save_log_folders(settings, folders):
    settings.setValue(LOGS_KEY, json.dumps(list(dict.fromkeys(folders))))
    settings.sync()


def save_import_folders(settings, folders):
    settings.setValue(IMPORTS_KEY, json.dumps(list(dict.fromkeys(folders))))
    settings.sync()


DISPUTES_KEY = "findings/disputes"
def load_disputes(settings):
    """{'repo|finding id': {'reason': ..., 'note': ...}} saved from earlier sessions."""
    try:
        data = json.loads(settings.value(DISPUTES_KEY, "{}", type=str) or "{}")
    except (TypeError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    # keys saved with a full github.com URL still match the short name
    return {f"{repo_name(key.rpartition('|')[0])}|{key.rpartition('|')[2]}": value for key, value in data.items()}


def save_dispute(settings, repo, finding):
    disputes = load_disputes(settings)
    disputes[f"{repo_name(repo)}|{finding.id}"] = {"reason": finding.reason, "note": finding.note}
    settings.setValue(DISPUTES_KEY, json.dumps(disputes))
    settings.sync()


STATUSES_KEY = "findings/statuses"
SAVED_STATUSES = ("Fix accepted", "Verified")  # decisions kept between sessions, besides disputes


def load_statuses(settings):
    """{'repo|finding id': status} for findings accepted or verified in earlier sessions."""
    try:
        data = json.loads(settings.value(STATUSES_KEY, "{}", type=str) or "{}")
    except (TypeError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {k: v for k, v in data.items() if isinstance(k, str) and v in SAVED_STATUSES}


def save_status(settings, repo, finding):
    statuses = load_statuses(settings)
    statuses[f"{repo_name(repo)}|{finding.id}"] = finding.status
    settings.setValue(STATUSES_KEY, json.dumps(statuses))
    settings.sync()


NAMES_KEY = "names/custom"  # names a person typed for scans


def load_names(settings):
    """{scan key: name}: the names a person typed for scans."""
    try:
        data = json.loads(settings.value(NAMES_KEY, "{}", type=str) or "{}")
        scans = data.get("scans") or {}
    except (TypeError, ValueError, AttributeError):
        return {}
    return {k: v for k, v in scans.items() if isinstance(v, str)} if isinstance(scans, dict) else {}


def save_name(settings, key, name):
    names = load_names(settings)
    if name:
        names[key] = name
    else:
        names.pop(key, None)
    settings.setValue(NAMES_KEY, json.dumps({"scans": names}))
    settings.sync()


def scan_key(record):
    """What identifies a scan between launches: its results folder, or else what it was and when."""
    return record.source or "|".join((record.repo, record.date, record.model, record.mode))


def apply_scan_name(settings, record):
    record.name = load_names(settings).get(scan_key(record), "")
    return record


def apply_disputes(settings, repo, findings):
    """Bring back the decisions made in earlier sessions (same repo and id): disputes, accepted fixes, verifications."""
    disputes = load_disputes(settings)
    statuses = load_statuses(settings)
    for finding in findings:
        key = f"{repo_name(repo)}|{finding.id}"
        saved = disputes.get(key)
        if isinstance(saved, dict):
            apply_decision(finding, "Disputed", str(saved.get("reason", "")), str(saved.get("note", "")))
        elif key in statuses and not finding.imported:  # a real finding was never really fixed or verified here
            finding.status = statuses[key]


class StatusPill(QLabel):
    """API status in the header: pulsing yellow until connected, green once it is, red if rejected.
    Clicking it opens the API settings."""
    clicked = pyqtSignal()
    TOOLTIPS = {
        "off": "Click to enter your API key",
        "ok": "Click to configure API key",
        "error": "Click to configure API key",
    }
    STATES = {
        # state: (label, dot colour, dimmed dot colour while pulsing)
        "off": ("API not connected", "#F5C451", "#6B5A1F"),
        "ok": ("Connected", "#4ADE80", None),
        "error": ("Key rejected", "#F87171", None),
    }

    def __init__(self):
        super().__init__()
        self.setObjectName("statusPill")
        self.setTextFormat(Qt.RichText)
        self.setCursor(Qt.PointingHandCursor)
        self.setProperty("hover", False)
        self._bright = True
        self._timer = QTimer(self)
        self._timer.setInterval(700)
        self._timer.timeout.connect(self._pulse)
        self._state = "off"
        self.set_state("off")

    def state(self):
        return self._state

    def label_text(self):
        return self.STATES[self._state][0]

    def is_pulsing(self):
        return self._timer.isActive()

    def set_state(self, state, detail=""):
        """Show a state. `detail` (for example 'Connected to DeepSeek') leads the hover tooltip."""
        self._state = state
        self.setToolTip(f"{detail}. {self.TOOLTIPS[state]}" if detail else self.TOOLTIPS[state])
        self.setProperty("state", state)
        self._repolish()
        self._bright = True
        self._render()
        if self.STATES[state][2]:
            self._timer.start()
        else:
            self._timer.stop()

    def _repolish(self):
        self.style().unpolish(self)
        self.style().polish(self)

    def enterEvent(self, event):
        self.setProperty("hover", True)
        self._repolish()
        super().enterEvent(event)

    def leaveEvent(self, event):
        self.setProperty("hover", False)
        self._repolish()
        super().leaveEvent(event)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.LeftButton and self.rect().contains(event.pos()):
            self.clicked.emit()
        super().mouseReleaseEvent(event)

    def _pulse(self):
        self._bright = not self._bright
        self._render()

    def _render(self):
        label, bright, dim = self.STATES[self._state]
        colour = bright if self._bright or not dim else dim
        self.setText(f'<span style="color:{colour}">●</span>&nbsp;&nbsp;{label}')


class RadarSpinner(QWidget):
    """A green sonar scope: a sweeping arm with a fading trail, and blips that light up as it passes."""
    SWEEP_STEP = 3.0  # degrees per frame at 25ms, so one turn takes 3 seconds
    GREEN, BLIP, RING, TICK, FACE = "#4ADE80", "#86EFAC", "#1F5A45", "#2E7D5B", "#08181A"
    # (x, y as fractions of the radius, blip radius at the 76px base radius)
    BLIPS = ((0.576, -0.508, 5), (0.370, 0.318, 4), (-0.518, -0.091, 5))

    def __init__(self, size=96):
        super().__init__()
        self.setFixedSize(size, size)
        self._angle = 40.0  # degrees, counter-clockwise from 3 o'clock
        self._timer = QTimer(self)
        self._timer.setInterval(25)
        self._timer.timeout.connect(self._tick)

    def is_spinning(self):
        return self._timer.isActive()

    def showEvent(self, event):
        self._timer.start()
        super().showEvent(event)

    def hideEvent(self, event):
        self._timer.stop()
        super().hideEvent(event)

    def _tick(self):
        self._angle = (self._angle - self.SWEEP_STEP) % 360.0  # clockwise
        self.update()

    @staticmethod
    def blip_alpha(behind_degrees):
        """Opacity of a blip that the sweep passed `behind_degrees` ago: full, fading to dim."""
        fraction = (behind_degrees % 360) / 360
        if fraction >= 0.55:
            return int(255 * 0.12)
        return int(255 * (1 - (fraction / 0.55) * 0.88))

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        radius = min(self.width(), self.height()) / 2 - 3
        u = radius / 76.0  # everything below is drawn for a 76px radius
        centre = QPointF(self.width() / 2, self.height() / 2)
        disc = QPainterPath()
        disc.addEllipse(centre, radius, radius)
        p.fillPath(disc, QColor(self.FACE))

        p.setBrush(Qt.NoBrush)
        p.setPen(QPen(QColor(self.RING), max(1.5, 1.5 * u)))
        for fraction in (0.737, 0.474, 0.21):
            p.drawEllipse(centre, radius * fraction, radius * fraction)
        p.setPen(QPen(QColor(self.RING), max(2.0, 2.5 * u)))
        p.drawEllipse(centre, radius, radius)

        # Tick marks around the rim: the four compass points and the diagonals.
        p.setPen(QPen(QColor(self.TICK), max(1.5, 2 * u), Qt.SolidLine, Qt.RoundCap))
        for degrees in range(0, 360, 45):
            direction = math.radians(degrees)
            length = (8 if degrees % 90 == 0 else 5) * u
            outer = radius - 4 * u
            p.drawLine(
                QPointF(centre.x() + outer * math.cos(direction), centre.y() - outer * math.sin(direction)),
                QPointF(centre.x() + (outer - length) * math.cos(direction),
                        centre.y() - (outer - length) * math.sin(direction)))

        # The fading trail behind the sweep arm.
        p.save()
        p.setClipPath(disc)
        trail = QConicalGradient(centre, self._angle)
        trail.setColorAt(0.0, QColor(74, 222, 128, 95))
        trail.setColorAt(0.22, QColor(74, 222, 128, 0))
        trail.setColorAt(1.0, QColor(74, 222, 128, 0))
        p.setPen(Qt.NoPen)
        p.setBrush(QBrush(trail))
        p.drawEllipse(centre, radius, radius)
        p.restore()

        # Blips light up as the arm passes over them, then fade until the next pass.
        for dx, dy, size in self.BLIPS:
            blip_angle = math.degrees(math.atan2(-dy, dx)) % 360
            behind = (blip_angle - self._angle) % 360
            colour = QColor(self.BLIP)
            colour.setAlpha(self.blip_alpha(behind))
            p.setPen(Qt.NoPen)
            p.setBrush(colour)
            p.drawEllipse(QPointF(centre.x() + dx * radius, centre.y() + dy * radius), size * u, size * u)

        angle = math.radians(self._angle)
        tip = QPointF(centre.x() + radius * math.cos(angle), centre.y() - radius * math.sin(angle))
        p.setPen(QPen(QColor(self.GREEN), max(2.0, 3 * u), Qt.SolidLine, Qt.RoundCap))
        p.drawLine(centre, tip)
        p.setPen(Qt.NoPen)
        p.setBrush(QColor(self.GREEN))
        p.drawEllipse(centre, 4 * u, 4 * u)


class DimOverlay(QWidget):
    """Darkens the window behind a popup and swallows clicks (it reports them through `clicked`)."""
    clicked = pyqtSignal()

    def __init__(self, window):
        super().__init__(window)
        self._window = window
        window.installEventFilter(self)
        self.setGeometry(window.rect())
        self.show()
        self.raise_()

    def eventFilter(self, obj, event):
        if obj is self._window and event.type() == QEvent.Resize:
            self.setGeometry(self._window.rect())
            self.raise_()
        return False

    def mousePressEvent(self, event):
        self.clicked.emit()

    def paintEvent(self, _event):
        QPainter(self).fillRect(self.rect(), QColor(0, 0, 0, 150))

    def dismiss(self):
        self._window.removeEventFilter(self)
        self.hide()
        self.deleteLater()


class FloatingCard(QDialog):
    """A frameless rounded card over the main window: at the bottom centre by default, or the middle."""
    MARGIN = 28
    CENTERED = False
    CARD_WIDTH = 520
    CARD_MIN_HEIGHT = 410  # the scanning screen and the result card are the same size

    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowFlags(Qt.Dialog | Qt.FramelessWindowHint)
        self.setAttribute(Qt.WA_TranslucentBackground, True)
        self.setStyleSheet("QDialog { background: transparent; }")
        self.setFixedWidth(self.CARD_WIDTH)
        self.card = QFrame(self)
        self.card.setObjectName("popupCard")
        self.card.setMinimumHeight(self.CARD_MIN_HEIGHT)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(self.card)

    def showEvent(self, event):
        super().showEvent(event)
        self.adjustSize()
        self.place()

    def place(self):
        parent = self.parentWidget()
        anchor = parent.window() if parent is not None else None
        if anchor is None:
            return
        origin = anchor.mapToGlobal(QPoint(0, 0))
        x = origin.x() + (anchor.width() - self.width()) // 2
        if self.CENTERED:
            y = origin.y() + (anchor.height() - self.height()) // 2
        else:
            y = origin.y() + anchor.height() - self.height() - self.MARGIN
        self.move(x, y)


class PhraseRotator:
    """Hands out the next loading phrase for a scan phase, cycling through that phase's list.

    The hunt phase is shuffled; the others keep their order so a scan starts with 'Detecting...'
    and ends with 'Sorting by severity...'.
    """

    def __init__(self, rng=None):
        self._rng = rng or random.Random()
        self._queues = {}

    def next(self, phase):
        queue = self._queues.get(phase)
        if not queue:
            queue = list(SCAN_PHRASES[phase])
            if phase == HUNT_PHASE:
                self._rng.shuffle(queue)
            self._queues[phase] = queue
        return queue.pop(0)


class ApiPopover(FloatingCard):
    """The API settings, as a small popover under the status pill (Esc or a click outside closes it)."""
    CARD_WIDTH = 400
    CARD_MIN_HEIGHT = 0

    def __init__(self, parent, connector_page, pill):
        super().__init__(parent)
        self.pill = pill
        self.connector_page = connector_page
        self.setWindowModality(Qt.NonModal)
        connector_page.set_compact(True)
        layout = QVBoxLayout(self.card)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.addWidget(connector_page)

    def place(self):
        corner = self.pill.mapToGlobal(QPoint(self.pill.width(), self.pill.height()))
        self.move(corner.x() - self.width(), corner.y() + 8)


class ScanProgressDialog(FloatingCard):
    """The scanning screen: a large radar sweep and the current phrase, centred, with a Cancel button."""
    CENTERED = True
    cancelled = pyqtSignal()

    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowModality(Qt.WindowModal)
        self._quiet = False
        self.phase_index = 0

        self.spinner = RadarSpinner(size=170)
        self.phrase_label = QLabel()
        self.phrase_label.setObjectName("phrase")
        self.phrase_label.setAlignment(Qt.AlignCenter)
        self.phrase_label.setWordWrap(True)
        self.phrase_label.setMinimumHeight(60)
        self.note = QLabel("Sample data replay")
        self.note.setObjectName("muted")
        self.note.setAlignment(Qt.AlignCenter)
        self.detail = QLabel()  # latest activity of a live scan
        self.detail.setObjectName("muted")
        self.detail.setAlignment(Qt.AlignCenter)
        self.detail.setWordWrap(True)
        self.detail.hide()
        self.confirm_cancel = None  # fn() -> bool, asked before a live scan is stopped
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.clicked.connect(self.reject)

        layout = QVBoxLayout(self.card)
        layout.setContentsMargins(32, 32, 32, 28)
        layout.setSpacing(10)
        layout.addWidget(self.spinner, 0, Qt.AlignHCenter)
        layout.addSpacing(6)
        layout.addWidget(self.phrase_label)
        layout.addWidget(self.note)
        layout.addWidget(self.detail)
        layout.addSpacing(10)
        layout.addWidget(self.cancel_btn, 0, Qt.AlignHCenter)

    def set_phase(self, index):
        self.phase_index = index

    def set_phrase(self, text):
        self.phrase_label.setText(text)
        self._refit()

    def _refit(self):
        """Grow (never shrink) the popup to fit its wrapped text, staying centred.

        The phrase and the live detail wrap to more lines than the card was
        shown with; without this the layout squeezes them and the text is
        clipped or overlaps the line below it. Only resizes when the content
        actually needs more room, so the popup does not jump on every line.
        """
        # A wrapped QLabel's sizeHint can be a couple of pixels short of
        # heightForWidth() (Windows font metrics: 95 vs 97 in the failing
        # test), so the layout would squeeze the label below the height its
        # text needs. Enforce heightForWidth as a minimum, so the dialog's
        # sizeHint includes the full wrapped height.
        for label in (self.phrase_label, self.detail):
            if label.isVisible() and label.width() > 0:
                needed = label.heightForWidth(label.width())
                if needed > label.minimumHeight():
                    label.setMinimumHeight(needed)
        if self.sizeHint().height() > self.height():
            self.adjustSize()
            self.place()

    def set_live(self, confirm_cancel):
        """A real scan: say so, show its latest activity, and confirm before stopping it."""
        self.note.setText("Live scan, read-only. This can take 30 to 60 minutes.")
        self.cancel_btn.setText("Stop scan")
        self.confirm_cancel = confirm_cancel
        self.detail.show()
        self._refit()

    def set_detail(self, text):
        self.detail.setText(text if len(text) <= 90 else text[:87] + "...")
        self._refit()

    def finish(self):
        """Close because the scan finished (not because the user cancelled)."""
        self._quiet = True
        self.accept()

    def reject(self):
        if not self._quiet:
            if self.confirm_cancel is not None and not self.confirm_cancel():
                return
            self.cancelled.emit()
        super().reject()


class PullRequestBanner(QFrame):
    """Pull requests from fix sessions for the scan on screen, one row each, with the next steps.

    A row stays while any of its findings is "PR open". Verify checks the scanned folder's current code,
    so each pull request is checked out and verified on its own.
    """
    open_requested = pyqtSignal(str)  # PR URL
    checkout_requested = pyqtSignal(str)
    verify_requested = pyqtSignal(str)

    def __init__(self):
        super().__init__()
        self.setObjectName("card")
        self.rows = {}  # PR URL -> {"label", "open_btn", "checkout_btn", "verify_btn"}
        self._box = QVBoxLayout(self)
        self._box.setContentsMargins(16, 10, 16, 10)
        self._box.setSpacing(6)
        self.hide()

    def set_prs(self, prs):
        """prs: [{"url", "number", "branch", "ids" (all it fixes), "open_ids" (still to verify), "checked_out"}]."""
        while self._box.count():
            item = self._box.takeAt(0)
            if item.widget() is not None:
                item.widget().deleteLater()
        self.rows = {}
        for pr in prs:
            row = QWidget()
            line = QHBoxLayout(row)
            line.setContentsMargins(0, 0, 0, 0)
            where = "checked out here" if pr["checked_out"] else f"branch {pr['branch'] or '?'}, not checked out"
            label = QLabel(f"Pull request #{pr['number']} fixes {', '.join(pr['ids'])}. "
                           f"Still to verify: {', '.join(pr['open_ids'])}  ({where})")
            label.setWordWrap(True)
            open_btn = QPushButton("Open PR ↗")
            open_btn.setObjectName("link")
            open_btn.setCursor(Qt.PointingHandCursor)
            checkout_btn = QPushButton("Check out the fix")
            checkout_btn.setToolTip("Put this pull request's code in the scanned folder so Verify can check it.")
            checkout_btn.setVisible(not pr["checked_out"])
            verify_btn = QPushButton("Verify")
            verify_btn.setToolTip(f"Verify {', '.join(pr['open_ids'])} in one run against the scanned folder's code.")
            if pr["checked_out"]:
                verify_btn.setObjectName("primary")
            else:
                checkout_btn.setObjectName("primary")
            url = pr["url"]
            open_btn.clicked.connect(lambda _=False, u=url: self.open_requested.emit(u))
            checkout_btn.clicked.connect(lambda _=False, u=url: self.checkout_requested.emit(u))
            verify_btn.clicked.connect(lambda _=False, u=url: self.verify_requested.emit(u))
            line.addWidget(label, 1)
            for btn in (open_btn, checkout_btn, verify_btn):
                line.addWidget(btn)
            self._box.addWidget(row)
            self.rows[url] = {"label": label, "open_btn": open_btn, "checkout_btn": checkout_btn,
                              "verify_btn": verify_btn}
        self.setVisible(bool(prs))


class ResultBanner(QFrame):
    """An inline summary after a scan: red, amber or green, with a count per severity. Dismissible."""
    BANNERS = {  # level: (background, border, text colour, icon)
        "high": ("#2A1010", "#6B2A2A", "#F87171", "⚠"),
        "other": ("#2A2410", "#6B5A1F", "#F5C451", "⚠"),
        "none": ("#0F2A1C", "#1F5A38", "#4ADE80", "✓"),
    }

    def __init__(self):
        super().__init__()
        self.setObjectName("resultBanner")
        self.level = None
        self.label = QLabel()
        self.label.setWordWrap(True)
        self.close_btn = QPushButton("✕")
        self.close_btn.setObjectName("iconButton")
        self.close_btn.setToolTip("Dismiss")
        self.close_btn.clicked.connect(self.hide)
        row = QHBoxLayout(self)
        row.setContentsMargins(16, 8, 8, 8)
        row.addWidget(self.label, 1)
        row.addWidget(self.close_btn)
        self.hide()

    def show_findings(self, findings, source="sample results", note=""):
        self.level = result_level(findings)
        background, border, colour, icon = self.BANNERS[self.level]
        count = len(findings)
        if count == 0:
            headline = "No vulnerabilities found"
        else:
            headline = f"{count} {'vulnerability' if count == 1 else 'vulnerabilities'} detected"
        summary = ", ".join(f"{n} {tier}" for tier, n in severity_summary(findings))
        parts = [f"{icon}  {headline}"] + ([summary] if summary else []) + [source] + ([note] if note else [])
        self.label.setText("  |  ".join(parts))
        self.setStyleSheet(
            f"QFrame#resultBanner {{ background: {background}; border: 1px solid {border}; border-radius: 12px; }}"
            f"QLabel {{ color: {colour}; background: transparent; font-size: 17px; font-weight: 600; }}"
            f"QPushButton {{ color: {colour}; }}")
        self.show()


class FindingPanel(QFrame):
    """What opens under a clicked finding: the issue, where it is, the proposed fix, and the actions.

    Accept fix opens an interactive Fix session (see gui/fix_session.py).
    Dispute only changes sample data and never touches a repository.
    """
    changed = pyqtSignal()  # the finding's status or decision changed
    verify_requested = pyqtSignal(object)  # a live finding: run the real verify on it
    fix_requested = pyqtSignal(object)  # a live finding: open a Fix session for it
    resized = pyqtSignal()  # the panel's height changed (a form opened, a note appeared)
    FIX_ACCEPTED_NOTE = (
        "Fix accepted: the /vulnhunter-fix run finished (exit 0). "
        "Check the run log and the branch or pull request it opened."
    )
    VERIFIED_NOTE = (
        "Verified: python -m agent --mode=verify passed for this finding's "
        "GitHub issue (exit 0)."
    )
    REASON_PROMPT = "Choose a reason"
    NOT_CONNECTED = "Accept fix and Verify are not connected to real findings in this version. Dispute still works."

    def __init__(self, finding, context=None):
        super().__init__()
        self.finding = finding
        self.context = dict(context or {})
        self.setObjectName("findingPanel")
        colours = SEVERITY_COLORS.get(finding.severity)
        accent = colours[1] if colours else "#6CB6FF"
        self.setStyleSheet(
            f"QFrame#findingPanel {{ background: #19191B; border-left: 3px solid {accent}; border-radius: 0; }}")

        self.heading = QLabel()
        self.heading.setStyleSheet("font-weight: 600;")
        self.cwe_link = QPushButton()
        self.cwe_link.setObjectName("link")
        self.cwe_link.setCursor(Qt.PointingHandCursor)
        self.cwe_link.clicked.connect(self._open_cwe)
        if finding.details:  # a live scan's finding: the report text saved with it
            wrong, attacker = finding_issue(finding)
        elif finding.imported:  # read from a real report: show what the report says
            root = finding.root_cause
            if not root:
                wrong = finding.title
            elif re.fullmatch(r"RC-\d+", root):  # a bare tag says nothing on its own
                wrong = f"{finding.title} ({root})"
            else:
                wrong = root
            attacker = finding.impact or "The report does not say."
        else:
            wrong, attacker = sample_issue(finding)
        self.wrong_text = self._body(wrong)
        self.attacker_text = self._body(attacker)
        self.entry_text = self._body(finding.entry_point)
        self.flow_text = self._body(finding.data_flow)
        self.location_label = self._body(finding.location_detail or finding.location)
        self.location_label.setObjectName("muted")
        self.github_btn = QPushButton("Open in GitHub ↗")
        self.github_btn.setObjectName("link")
        self.github_btn.setCursor(Qt.PointingHandCursor)
        self.github_btn.setToolTip(finding.github_url)
        self.github_btn.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(self.finding.github_url)))
        self.poc_btn = QPushButton("Open PoC")
        self.poc_btn.setObjectName("link")
        self.poc_btn.setCursor(Qt.PointingHandCursor)
        self.poc_btn.setToolTip("Open the proof of concept from the scan's results folder.")
        self.poc_btn.clicked.connect(self._open_poc)

        self.code_view = QPlainTextEdit()
        self.code_view.setReadOnly(True)
        self.code_view.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.code_view.setStyleSheet("font-family: Consolas, 'Courier New', monospace;")
        self._show_code()
        if finding.details:
            fix = finding.details.get("fix", "See the results folder.")
        elif finding.imported:
            fix = finding.fix or "The report has no fix for this finding."
        else:
            fix = sample_fix(finding)
        self.fix_text = self._body(fix)
        self.fix_heading = self._section("Proposed fix" if finding.details or finding.imported else "Proposed fix (sample)")
        self.saved_note = finding.details.get("note", "")  # shown again when a live finding is reopened
        self.decision_label = self._body("")
        self.decision_label.setObjectName("muted")
        self.action_note = self._body("")
        self.action_note.setObjectName("muted")
        self.action_note.hide()
        self.history_heading = self._section("History")
        self.history_label = self._body("")
        self.history_label.setObjectName("muted")
        self.history_heading.hide()
        self.history_label.hide()

        self.accept_btn = QPushButton("Accept fix")
        self.accept_btn.setObjectName("primary")
        self.dispute_btn = QPushButton("Dispute")
        self.verify_btn = QPushButton("Verify")
        self.accept_btn.setToolTip(
            "Run /vulnhunter-fix on the cloned repo for this scan. "
            "Needs a live scan, the Claude model and the Claude Code CLI."
        )
        self.dispute_btn.setToolTip("Dispute this finding: false positive, handled elsewhere, or the fix would "
                                    "break something. A reason is required.")
        self.accept_btn.clicked.connect(self._accept_fix)
        self.dispute_btn.clicked.connect(self._open_form)
        self.verify_btn.clicked.connect(self._verify)
        for btn in (self.accept_btn, self.dispute_btn, self.verify_btn):
            btn.setStyleSheet("padding: 6px 16px;")  # a widget's own stylesheet beats inherited ones
        actions = QHBoxLayout()
        actions.setSpacing(8)
        for btn in (self.accept_btn, self.dispute_btn, self.verify_btn):
            actions.addWidget(btn)
        actions.addStretch()

        # Inline dispute form: the reason is required, and "Other" needs a note.
        self.decision_form = QFrame()
        self.decision_form.hide()
        self.decision_title = QLabel()
        self.decision_title.setStyleSheet("font-weight: 600;")
        self.decision_reason = QComboBox()
        self.decision_note = QPlainTextEdit()
        self.decision_note.setPlaceholderText("Context (required for Other)")
        self.decision_note.setFixedHeight(70)
        self.decision_save = QPushButton("Save dispute")
        self.decision_save.setObjectName("primary")
        self.decision_cancel = QPushButton("Cancel")
        for btn in (self.decision_save, self.decision_cancel):
            btn.setStyleSheet("padding: 6px 16px;")
        self.decision_save.clicked.connect(self._save_dispute)
        self.decision_cancel.clicked.connect(self._close_form)
        self.decision_reason.currentIndexChanged.connect(self._validate_form)
        self.decision_note.textChanged.connect(self._validate_form)
        form_buttons = QHBoxLayout()
        form_buttons.addWidget(self.decision_save)
        form_buttons.addWidget(self.decision_cancel)
        form_buttons.addStretch()
        form = QVBoxLayout(self.decision_form)
        form.setContentsMargins(0, 4, 0, 0)
        form.setSpacing(6)
        form.addWidget(self.decision_title)
        form.addWidget(self.decision_reason)
        form.addWidget(self.decision_note)
        form.addLayout(form_buttons)

        box = QVBoxLayout(self)
        box.setContentsMargins(18, 8, 18, 8)
        box.setSpacing(2)
        top = QHBoxLayout()
        top.addWidget(self.heading)
        top.addStretch()
        top.addWidget(self.cwe_link)
        box.addLayout(top)
        box.addWidget(self._section("What is wrong"))
        box.addWidget(self.wrong_text)
        box.addWidget(self._section("What an attacker can do"))
        box.addWidget(self.attacker_text)
        if finding.imported and finding.entry_point:
            box.addWidget(self._section("Entry point"))
            box.addWidget(self.entry_text)
        if finding.imported and finding.data_flow:
            box.addWidget(self._section("Data flow"))
            box.addWidget(self.flow_text)
        where = QHBoxLayout()
        where.setSpacing(10)
        where.addWidget(self._section("Where"))
        where.addWidget(self.location_label, 1)
        where.addWidget(self.github_btn)
        where.addWidget(self.poc_btn)
        box.addLayout(where)
        box.addWidget(self.code_view)
        box.addWidget(self.fix_heading)
        box.addWidget(self.fix_text)
        box.addWidget(self.decision_label)
        box.addWidget(self.action_note)
        box.addWidget(self.history_heading)
        box.addWidget(self.history_label)
        box.addSpacing(4)
        box.addLayout(actions)
        box.addWidget(self.decision_form)
        self.run_log = QPlainTextEdit()
        self.run_log.setObjectName("fix-verify-log")
        self.run_log.setReadOnly(True)
        self.run_log.setMaximumHeight(160)
        self.run_log.setVisible(False)
        self._panel_layout = box
        self.refresh()

    @staticmethod
    def _body(text):
        label = QLabel(text)
        label.setWordWrap(True)
        return label

    @staticmethod
    def _section(text):
        label = QLabel(text)
        label.setObjectName("muted")
        label.setStyleSheet("margin-top: 2px;")
        return label

    def _show_code(self):
        live = bool(self.finding.details)
        if self.finding.imported and not live:  # a report has no source code to show, and sample code would be invented
            self.code_view.hide()
            return
        snippet = code_snippet(self.finding) if live else sample_snippet(self.finding)
        _path, flagged = split_location(self.finding.location)
        if not snippet:
            self.code_view.setPlainText("The code is not available." if live else "No sample code for this finding.")
            self.code_view.setFixedHeight(44)
            return
        lines = [f"{'>' if number == flagged else ' '} {number:>4} | {text}" for number, text in snippet]
        self.code_view.setPlainText("\n".join(lines))
        self.code_view.setFixedHeight(24 * len(lines) + 22)  # 15px monospace lines, no scrollbar
        selections = []
        for index, (number, _text) in enumerate(snippet):
            if number == flagged:
                selection = QTextEdit.ExtraSelection()
                selection.format.setBackground(QColor("#3B2A12"))
                selection.format.setProperty(QTextFormat.FullWidthSelection, True)
                selection.cursor = QTextCursor(self.code_view.document().findBlockByNumber(index))
                selections.append(selection)
        self.code_view.setExtraSelections(selections)

    def refresh(self):
        finding = self.finding
        self.heading.setText(f"{finding.id}  |  {finding.severity}  |  {finding.status}")
        url = cwe_url(finding.cwe)
        self.poc_btn.setVisible(bool(finding.poc_path))
        self.github_btn.setVisible(bool(finding.github_url))
        self.cwe_link.setVisible(bool(url))
        if url:
            name = cwe_name(finding.cwe)
            self.cwe_link.setText(f"{finding.cwe} {name} ↗" if name else f"{finding.cwe} ↗")
            self.cwe_link.setToolTip(url)
        status = finding.status
        if finding.details:  # live: opens a Fix session window running /vulnhunter-fix
            self.accept_btn.setEnabled(status not in ("Verified", "Disputed", "Fixing", "PR open"))
            if status == "Fixing":
                tip = "A fix session is working on this finding."
            elif status == "PR open":
                tip = (f"Already in pull request #{finding.details.get('pr_number', '?')}. Check it out and "
                       "verify it from the pull request bar.")
            else:
                tip = ("Fix this finding with /vulnhunter-fix in a Fix session window (in-place: writes tests, "
                       "changes code, opens a pull request). Trusted repos only.")
            self.accept_btn.setToolTip(tip)
        else:
            self.accept_btn.setEnabled(status not in ("Fix accepted", "Verified", "Merged", "Disputed"))
        self.dispute_btn.setEnabled(status not in ("Disputed", "Verified", "Merged"))
        if finding.details:  # live: re-check the scanned folder after you edit it
            can_verify = status not in ("Verified", "Disputed", "Fixing")
            self.verify_btn.setToolTip("Check the scanned folder again to see whether this finding is fixed."
                                       if can_verify else "Already verified or disputed.")
        else:
            can_verify = status in ("Fix accepted", "PR open", "Merged")
            self.verify_btn.setToolTip("Check that the fix resolved the finding (mocked on sample data)."
                                       if can_verify else "Accept the fix first.")
        self.verify_btn.setEnabled(can_verify)
        if finding.imported and not finding.details:  # the mocked buttons would record work that never happened
            for button in (self.accept_btn, self.verify_btn):
                button.setEnabled(False)
                button.setToolTip(self.NOT_CONNECTED)
            self._note(self.NOT_CONNECTED)
        if finding.decision:
            text = f"{finding.decision}: {finding.reason}"
            if finding.note:
                text += f". Context: {finding.note}"
            self.decision_label.setText(text)
        self.decision_label.setVisible(bool(finding.decision))

    def set_history(self, events):
        """Show what happened to this finding, newest first. Hidden when nothing has."""
        self.history_label.setText("\n".join(f"{activity.when_label(e)}   {e.text}" for e in events))
        self.history_heading.setVisible(bool(events))
        self.history_label.setVisible(bool(events))

    def _note(self, text):
        self.action_note.setText(text)
        self.action_note.setVisible(bool(text))
        if self.finding.details:  # live: keep the note with the finding (it is saved in the history)
            self.finding.details["note"] = text

    def _done(self):
        self.refresh()
        self.changed.emit()
        self.resized.emit()

    def show_note(self, text):
        self._note(text)
        self.resized.emit()

    def _accept_fix(self):
        if self.finding.details:
            self.fix_requested.emit(self.finding)
            return
        self.finding.status = "Fix accepted"
        self._note(self.FIX_ACCEPTED_NOTE)
        self._done()

    def _verify(self):
        if self.finding.details:
            self.verify_requested.emit(self.finding)
            return
        self.finding.status = "Verified"
        self._note(self.VERIFIED_NOTE)
        self._done()

    def _open_form(self):
        self.decision_title.setText(f"Dispute: {self.finding.id}")
        self.decision_reason.blockSignals(True)
        self.decision_reason.clear()
        self.decision_reason.addItem(self.REASON_PROMPT)
        self.decision_reason.model().item(0).setEnabled(False)
        self.decision_reason.addItems(DISPUTE_REASONS)
        self.decision_reason.setCurrentIndex(0)
        self.decision_reason.blockSignals(False)
        self.decision_note.clear()
        self._validate_form()
        self.decision_form.show()
        self.resized.emit()

    def _validate_form(self, *_args):
        reason = self.decision_reason.currentText()
        valid = self.decision_reason.currentIndex() > 0 and (
            reason != "Other" or bool(self.decision_note.toPlainText().strip()))
        self.decision_save.setEnabled(valid)

    def _save_dispute(self):
        if not self.decision_save.isEnabled():
            return
        apply_decision(self.finding, "Disputed", self.decision_reason.currentText(),
                       self.decision_note.toPlainText())
        self.decision_form.hide()
        self._note("")
        self._done()

    def _close_form(self):
        self.decision_form.hide()
        self.resized.emit()

    def _open_poc(self):
        if self.finding.poc_path:
            QDesktopServices.openUrl(QUrl.fromLocalFile(self.finding.poc_path))

    def _open_cwe(self):
        url = cwe_url(self.finding.cwe)
        if url:
            QDesktopServices.openUrl(QUrl(url))


class StepBar(QWidget):
    """The four scan steps as a row of segments: finished ones dim green, the current one bright."""

    def __init__(self):
        super().__init__()
        self.step = -1
        self.setFixedHeight(28)

    def set_step(self, step):
        self.step = step
        self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        count, gap = len(SCAN_PHASES), 6
        width = (self.width() - gap * (count - 1)) / count
        metrics = p.fontMetrics()
        for i, name in enumerate(SCAN_PHASES):
            rect = QRectF(i * (width + gap), 0, width, self.height())
            if i < self.step:
                fill, ink = "#164A38", "#86EFAC"
            elif i == self.step:
                fill, ink = "#4ADE80", "#08181A"
            else:
                fill, ink = "#28282A", "#A8A8AD"
            p.setPen(Qt.NoPen)
            p.setBrush(QColor(fill))
            p.drawRoundedRect(rect, 8, 8)
            p.setPen(QColor(ink))
            p.drawText(rect, Qt.AlignCenter, metrics.elidedText(name, Qt.ElideRight, int(width) - 12))


class ErrorBanner(QFrame):
    """A red message that stays until dismissed: why a live scan could not start or finish."""

    def __init__(self):
        super().__init__()
        self.setObjectName("errorBanner")
        self.setStyleSheet(
            "QFrame#errorBanner { background: #2A1010; border: 1px solid #6B2A2A; border-radius: 12px; }"
            "QLabel { color: #F87171; background: transparent; font-size: 16px; font-weight: 600; }"
            "QPushButton { color: #F87171; }")
        self.label = QLabel()
        self.label.setWordWrap(True)
        self.close_btn = QPushButton("✕")
        self.close_btn.setObjectName("iconButton")
        self.close_btn.setToolTip("Dismiss")
        self.close_btn.clicked.connect(self.hide)
        row = QHBoxLayout(self)
        row.setContentsMargins(16, 8, 8, 8)
        row.addWidget(self.label, 1)
        row.addWidget(self.close_btn, 0, Qt.AlignTop)
        self.hide()

    def show_message(self, text):
        self.label.setText(text)
        self.show()


class ScanPage(QWidget):
    finished = pyqtSignal(object)  # emits a ScanRecord
    repo_chart_requested = pyqtSignal(str)  # the small burndown was clicked: show the big one for this repo
    back_requested = pyqtSignal()
    finding_changed = pyqtSignal(str, object)  # repo, finding: a decision or status changed
    agents_requested = pyqtSignal(str)  # run id: show this scan's agent activity
    live_view_changed = pyqtSignal(bool)  # the page started or stopped showing a real (live) scan
    SIDE_WIDTH = 300
    COLUMN_FIT = {0: (130, 100), 1: (130, 104), 3: (320, 160), 4: (140, 104)}
    SORT_FIELDS = ("id", "severity", "title", "location", "status")

    def __init__(self, sample_findings, sample_output):
        super().__init__()
        self.sample_findings = sample_findings
        self.sample_output = sample_output
        self._line_index = 0
        self._run_output = []
        self._findings = []  # as filled
        self._rows = []  # findings in table order
        self._expanded = None  # the finding whose details are open under its row
        self._detail_row = None  # table row holding the details
        self.panel = None
        self._sort_field = None  # None: worst severity first
        self._sort_order = Qt.AscendingOrder
        self._scan_repo = ""
        self._shown_record = None  # the record open from history, if any
        self.state_loader = None  # fn(repo, findings): marks findings disputed in earlier sessions
        self.history_source = None  # fn(repo) -> [(label, open findings)]: the scan history behind the small chart
        self.activity_source = None  # fn(repo, finding id) -> [Event]: what happened to a finding
        self.confirm_live = self._ask_confirm_live  # fn(model, repo) -> bool: asked before any tokens are spent
        self.settings_source = None  # fn(provider): {api_key, model_id, base_url} connected in the app, or {}
        self.fix_connection_source = None  # fn(): verified Claude settings for Fix, or {}
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._next_line)
        self.phrase_timer = QTimer(self)
        self.phrase_timer.timeout.connect(self._rotate_phrase)
        self.phrases = PhraseRotator()
        self.progress = None  # the scanning popup while a scan runs
        self._dim = None  # darkens the window behind it
        self._chart_repo = None
        self._phase = 0
        self._live = None  # the LiveScan while a real scan or verify runs
        self._verify_findings = []
        self._live_model = ""
        self._results_dir = ""  # results folder of the live scan on screen
        self._live_stage = 0
        self._live_started_at = None
        self._live_timer = QTimer(self)
        self._live_timer.timeout.connect(self._tick_live_timer)

        self.breadcrumb = Breadcrumb("Findings", "New scan")
        self.breadcrumb.back_clicked.connect(self.back_requested)
        self.banner = ResultBanner()
        self.error_banner = ErrorBanner()
        self.alert_label = QLabel()  # a live scan that looks stuck, or is using a lot of tokens
        self.alert_label.setWordWrap(True)
        self.alert_label.setStyleSheet("background: #2A2410; border: 1px solid #6B5A1F; border-radius: 6px; "
                                       "color: #F5C451; padding: 8px 12px;")
        self.alert_label.hide()

        # Top row: repository, model, demo, scan
        self.repo = QLineEdit()
        self.repo.setPlaceholderText("GitHub URL or local folder")
        # Recent repos: click the field to pick one of the last five, instead of pasting it again.
        self.record_recent_repo = None
        self._recent_completer = QCompleter([], self.repo)
        self._recent_completer.setCaseSensitivity(Qt.CaseInsensitive)
        self._recent_completer.setCompletionMode(QCompleter.UnfilteredPopupCompletion)
        self.repo.setCompleter(self._recent_completer)
        self.repo.installEventFilter(self)
        self.model_box = QComboBox()
        self.model_box.addItems(list(MODEL_IDS))
        self.model_box.setToolTip("Model used for the scan.")
        self.repo.setToolTip("Repository to scan: a GitHub URL (cloned first) or a local folder. "
                             "Not used in demo mode.")
        self.demo = QCheckBox("Demo")
        self.demo.setToolTip("Replay sample data. No API key, network or Claude access needed. "
                             "Untick it to run a real scan with your API key.")
        self.demo.setChecked(True)
        self.browse_btn = QPushButton("Browse")
        self.browse_btn.setToolTip("Choose a project folder, or a .zip of one, to scan.")
        browse_menu = QMenu(self.browse_btn)
        browse_menu.addAction("Choose a folder...", self.browse_folder)
        browse_menu.addAction("Choose a zip file...", self.browse_zip)
        self.browse_btn.setMenu(browse_menu)
        self.browse_btn.setStyleSheet("padding: 6px 30px 6px 16px;")  # room for the menu arrow
        self.scan_btn = QPushButton("Scan")
        self.scan_btn.setToolTip("Hunt: look for exploitable vulnerabilities. "
                                 "With Demo unchecked this runs a real read-only scan.")
        self.scan_btn.setObjectName("primary")
        self.scan_btn.clicked.connect(self.start_scan)
        self.link_pr_btn = QPushButton("Link PR…")
        self.link_pr_btn.setToolTip("Connect a pull request from an earlier fix session to this scan's findings.")
        self.link_pr_btn.clicked.connect(self._link_pr)
        self.link_pr_btn.hide()
        self.clean_fix_btn = QPushButton("Clean up fix files")
        self.clean_fix_btn.setToolTip("Delete the fix sessions' working folder (.vulnhunter-fix) in the scanned "
                                      "folder. Pull requests are not affected.")
        self.clean_fix_btn.clicked.connect(self._clean_fix_files)
        self.clean_fix_btn.hide()
        self._pr_checker = None
        self.pr_banner = PullRequestBanner()
        self.pr_banner.open_requested.connect(lambda url: QDesktopServices.openUrl(QUrl(url)))
        self.pr_banner.checkout_requested.connect(self._checkout_pr)
        self.pr_banner.verify_requested.connect(self._verify_pr)
        self._fix_sessions = {}  # scanned folder -> its running FixSession (one at a time per folder)

        top = QHBoxLayout()
        top.setSpacing(8)
        top.addWidget(self.repo, 1)
        top.addWidget(self.browse_btn)
        top.addWidget(self.model_box)
        top.addWidget(self.demo)
        top.addWidget(self.link_pr_btn)
        top.addWidget(self.clean_fix_btn)
        top.addWidget(self.scan_btn)

        # Inline live-scan status: stage, indeterminate progress and elapsed
        # time, in the page itself. No popup, and the page stays usable while a scan runs.
        self._live_status = QFrame()
        self._live_status.setObjectName("card")
        self._live_stage_label = QLabel("Ready")
        self._live_stage_label.setObjectName("muted")
        self._live_progress = QProgressBar()
        self._live_progress.setRange(0, 0)  # indeterminate: a live scan reports no total
        self._live_progress.setTextVisible(False)
        self._live_progress.setMaximumHeight(8)
        self._live_progress.setStyleSheet(
            "QProgressBar { border: 1px solid #333336; border-radius: 4px; background: #19191B; }"
            "QProgressBar::chunk { background: #6CB6FF; border-radius: 4px; }")
        self._live_elapsed_label = QLabel("0:00")
        self._live_elapsed_label.setObjectName("muted")
        status_row = QHBoxLayout(self._live_status)
        status_row.setContentsMargins(12, 8, 12, 8)
        status_row.setSpacing(12)
        status_row.addWidget(self._live_stage_label)
        status_row.addWidget(self._live_progress, 1)
        status_row.addWidget(self._live_elapsed_label)
        self._live_status.hide()

        # Findings table: click a row to open its details underneath, click again to close.
        self.table = make_table(["ID", "Severity", "Finding", "Location", "Status"], sortable=range(5))
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.table.setColumnWidth(0, 130)
        self.table.setColumnWidth(1, 130)
        self.table.setColumnWidth(3, 320)
        self.table.setColumnWidth(4, 140)
        self.table.setItemDelegate(SeverityRowDelegate(self.table))
        self.table.cellClicked.connect(self._on_row_clicked)
        header = self.table.horizontalHeader()
        header.setSectionsClickable(True)
        header.sectionClicked.connect(self._toggle_sort)
        header.setContextMenuPolicy(Qt.CustomContextMenu)
        header.customContextMenuRequested.connect(self._clear_sort)

        # Right column: severity counts and the repo burndown
        self.tracker = SeverityTracker()
        self.repo_chart = BurndownChart(compact=True)
        chart_card = ClickableCard()
        chart_card.setToolTip("Click for a bigger chart")
        chart_card.clicked.connect(self._open_repo_chart)
        self.repo_chart_card = chart_card
        chart_box = QVBoxLayout(chart_card)
        chart_box.setContentsMargins(8, 8, 8, 8)
        chart_box.setSpacing(2)
        chart_heading = QLabel("This repo")
        chart_heading.setObjectName("severityHeading")
        self.chart_toggle = QPushButton("Enlarge")
        self.chart_toggle.setObjectName("link")
        self.chart_toggle.setCursor(Qt.PointingHandCursor)
        self.chart_toggle.setToolTip("Make the graph bigger or smaller")
        self.chart_toggle.clicked.connect(self.toggle_chart_size)
        heading_row = QHBoxLayout()
        heading_row.addWidget(chart_heading)
        heading_row.addStretch()
        heading_row.addWidget(self.chart_toggle)
        chart_note = QLabel("Open findings after each scan")
        chart_note.setObjectName("severityDetail")
        chart_note.setWordWrap(True)
        self.chart_note = chart_note
        chart_box.addLayout(heading_row)
        chart_box.addWidget(self.repo_chart, 1)
        chart_box.addWidget(chart_note)
        self.side = QWidget()
        self.side.setFixedWidth(self.SIDE_WIDTH)
        side_box = QVBoxLayout(self.side)
        side_box.setContentsMargins(0, 0, 0, 0)
        side_box.setSpacing(12)
        side_box.addWidget(self.tracker)
        side_box.addWidget(chart_card, 1)

        body = QHBoxLayout()
        body.setSpacing(16)
        body.addWidget(self.table, 1)
        body.addWidget(self.side)

        # Output: collapsed until asked for
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setMaximumHeight(180)
        self.output.hide()
        self.log_toggle = QPushButton("▸ Scan log")
        self.log_toggle.setObjectName("link")
        self.log_toggle.setCursor(Qt.PointingHandCursor)
        self.log_toggle.setToolTip("Show or hide the scan log.")
        self.log_toggle.clicked.connect(self._toggle_log)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(12)
        layout.addWidget(self.breadcrumb)
        layout.addWidget(self.banner)
        layout.addWidget(self.pr_banner)
        layout.addWidget(self.error_banner)
        layout.addLayout(top)
        layout.addWidget(self._live_status)
        layout.addWidget(self.alert_label)
        layout.addLayout(body, 1)
        self.agents_link = QPushButton("Agent activity")
        self.agents_link.setObjectName("link")
        self.agents_link.setCursor(Qt.PointingHandCursor)
        self.agents_link.setToolTip("See when each agent of this scan ran and how many tokens it used.")
        self.agents_link.clicked.connect(lambda: self.agents_requested.emit(self._run_id))
        self.agents_link.hide()
        self._run_id = ""
        log_row = QHBoxLayout()
        log_row.setSpacing(20)
        log_row.addWidget(self.log_toggle)
        log_row.addWidget(self.agents_link)
        log_row.addStretch()
        layout.addLayout(log_row)
        layout.addWidget(self.output)

    # Page states
    def reset(self):
        """Blank page for a new scan."""
        self._drop_live()
        self.timer.stop()
        self._live_timer.stop()
        self._live_started_at = None
        self._live_status.hide()
        self._close_progress()
        self.banner.hide()
        self.error_banner.hide()
        self._set_inputs_editable(True)
        self.repo.clear()
        self.demo.setChecked(True)
        self.repo_chart_card.show()
        self._results_dir = ""
        self._refresh_pr_banner()
        self._fill_table([])
        self._set_repo_chart(None)
        self.output.clear()
        self._scan_repo = ""
        self._run_id = ""
        self.agents_link.hide()
        self.breadcrumb.set_current("New scan")

    def show_record(self, record):
        """Read-only view of a past scan."""
        self._drop_live()
        self.error_banner.hide()
        self.alert_label.hide()
        self.timer.stop()
        self._live_timer.stop()
        self._live_started_at = None
        self._live_status.hide()
        self._close_progress()
        self.banner.hide()
        self._shown_record = record
        self.repo.setText(record.repo)
        self._scan_repo = record.repo
        self._run_id = record.run_id
        self.agents_link.setVisible(bool(record.logs))
        self.demo.setChecked(record.mode == "Demo")
        self._fill_table(record.findings)
        self._set_repo_chart(record.repo)
        self._results_dir, self._live_model = record.results_dir, record.model
        self._refresh_pr_banner()
        self._check_pr_states()
        self.output.setPlainText("\n".join(record.output))
        if record.mode == "Imported":
            warnings = sum(line.startswith("Warning:") for line in record.output)
            self.banner.show_findings(record.findings, "imported results",
                                      f"{warnings} warning{'s' * (warnings != 1)} (see scan log)" if warnings else "")
        self.breadcrumb.set_current(record.repo)
        self._set_inputs_editable(False)

    def refresh_recent_repos(self, repos):
        """Replace the repo-field suggestions with the recent repos, newest first."""
        self._recent_completer.setModel(QStringListModel(list(repos or [])))

    def eventFilter(self, obj, event):
        if obj is self.repo and event.type() in (QEvent.FocusIn, QEvent.MouseButtonPress):
            if self._recent_completer.model().rowCount() > 0:
                self._recent_completer.complete()
        return super().eventFilter(obj, event)

    def _toggle_log(self):
        show = self.output.isHidden()
        self.output.setVisible(show)
        self.log_toggle.setText("▾ Scan log" if show else "▸ Scan log")

    def showEvent(self, event):
        super().showEvent(event)
        self._resize_rows()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        fit_columns(self.table, self.COLUMN_FIT, stretch_min=200)
        self._resize_rows()

    CHART_WIDE_WIDTH = 560

    def toggle_chart_size(self):
        """Switch the graph between the small side column and a larger one."""
        enlarge = self.repo_chart.compact  # it is small now, so the next state is large
        self.repo_chart.set_compact(not enlarge)
        self.side.setFixedWidth(self.CHART_WIDE_WIDTH if enlarge else self.SIDE_WIDTH)
        self.chart_toggle.setText("Shrink" if enlarge else "Enlarge")

    # The small per-repo burndown opens the big one on the Reports page
    def _set_repo_chart(self, repo):
        """Open findings after each scan of this repo, from the app's scan history."""
        self._chart_repo = repo
        points = self.history_source(repo) if repo and self.history_source else []
        self.repo_chart.set_points(points)

    def _open_repo_chart(self):
        if self._chart_repo:
            self.repo_chart_requested.emit(self._chart_repo)

    # Finding details: open under the clicked row, close on a second click or a click on another finding
    def _finding_at(self, table_row):
        index = self._data_index(table_row)
        return self._rows[index] if index is not None else None

    def _data_index(self, table_row):
        """Index into self._rows for a table row, or None for the details row or a row past the end."""
        if self._detail_row is not None:
            if table_row == self._detail_row:
                return None
            if table_row > self._detail_row:
                table_row -= 1
        return table_row if 0 <= table_row < len(self._rows) else None

    def _on_row_clicked(self, row, _column):
        index = self._data_index(row)
        if index is None:
            return
        finding = self._rows[index]
        was_open = finding is self._expanded
        self._collapse()
        self.table.selectRow(index)
        if not was_open:
            self._expand(index)

    def select_finding(self, finding_id):
        """Select a finding by id and open its details (used when it is chosen on the Findings board)."""
        for index, finding in enumerate(self._rows):
            if finding.id == finding_id:
                self._collapse()
                self.table.selectRow(index)
                self._expand(index)
                return True
        return False

    def _expand(self, index):
        finding = self._rows[index]
        self.panel = FindingPanel(finding)
        self._show_history()
        self.panel.changed.connect(self._panel_changed)
        self.panel.verify_requested.connect(self._start_verify)
        if self.panel.saved_note:
            self.panel.show_note(self.panel.saved_note)
        self.panel.fix_requested.connect(self._start_fix)
        self.panel.resized.connect(self._panel_resized)
        row = index + 1
        self.table.insertRow(row)
        self.table.setSpan(row, 0, 1, self.table.columnCount())
        blocker = QTableWidgetItem()
        blocker.setFlags(Qt.NoItemFlags)  # the details row cannot be selected
        self.table.setItem(row, 0, blocker)
        self.table.setCellWidget(row, 0, self.panel)
        self._detail_row = row
        self._expanded = finding
        self._size_detail()
        # the clicked row goes to the top so the whole details panel is in view
        QTimer.singleShot(0, lambda: self._scroll_to(finding))  # after the view has updated its range

    def _scroll_to(self, finding):
        if finding is self._expanded and finding in self._rows:
            self.table.scrollToItem(self.table.item(self._rows.index(finding), 0), QAbstractItemView.PositionAtTop)

    def _collapse(self):
        if self._detail_row is None:
            return
        row = self._detail_row
        self.panel = None
        self._expanded = None
        self._detail_row = None
        self.table.removeCellWidget(row, 0)
        self.table.removeRow(row)

    def _size_detail(self):
        """Give the details row the height its content needs at the table's width."""
        if self._detail_row is None or self.panel is None:
            return
        self.panel.layout().activate()
        width = max(self.table.viewport().width(), 1)
        height = self.panel.heightForWidth(width) if self.panel.hasHeightForWidth() else 0
        self.table.setRowHeight(self._detail_row, max(height, self.panel.sizeHint().height()))

    def _panel_resized(self):
        """The panel grew (a form opened): resize its row, then keep its bottom edge in view."""
        self._size_detail()
        QTimer.singleShot(0, self._show_panel_bottom)

    def _show_panel_bottom(self):
        if self._detail_row is None:
            return
        bottom = self.table.rowViewportPosition(self._detail_row) + self.table.rowHeight(self._detail_row)
        overflow = bottom - self.table.viewport().height()
        # Never scroll the finding's own row out of view: a tall panel shows its top first. An open dispute form is
        # what the person is filling in, so then the bottom of the panel comes into view.
        if self.panel is None or self.panel.decision_form.isHidden():
            overflow = min(overflow, self.table.rowViewportPosition(self._detail_row - 1))
        if overflow > 0:
            bar = self.table.verticalScrollBar()
            bar.setValue(bar.value() + overflow)

    def _resize_rows(self):
        for row in range(self.table.rowCount()):
            if row != self._detail_row:
                self.table.resizeRowToContents(row)
        self._size_detail()

    def _panel_changed(self):
        finding = self._expanded
        if finding is None:
            return
        index = self._rows.index(finding)
        self.table.item(index, 4).setText(finding.status)
        self._repaint_row(index, finding)
        self.tracker.update_counts(self._findings)
        self.finding_changed.emit(self._scan_repo, finding)
        self._show_history()  # the window has logged the decision by now
        self._size_detail()

    def _show_history(self):
        if self.panel is not None and self._expanded is not None and self.activity_source is not None:
            self.panel.set_history(self.activity_source(self._scan_repo, self._expanded.id))

    def browse_folder(self):
        """Pick a project folder to scan. Returns the folder, or None if nothing was chosen."""
        folder = QFileDialog.getExistingDirectory(self, "Choose the project folder to scan", self._browse_start())
        if folder:
            self._use_folder(folder)
            return folder
        return None

    def browse_zip(self):
        """Pick a .zip of a project, unpack it safely, and scan the unpacked folder."""
        path, _filter = QFileDialog.getOpenFileName(self, "Choose a zip file of the project", self._browse_start(),
                                                    "Zip files (*.zip)")
        if not path:
            return None
        try:
            folder = archives.safe_extract(path)
        except archives.ArchiveError as error:
            self.error_banner.show_message(str(error))
            return None
        self._use_folder(str(folder))
        return str(folder)

    def _browse_start(self):
        current = self.repo.text().strip()
        if current and Path(current).expanduser().exists():
            return str(Path(current).expanduser().parent)
        return str(Path.home())

    def _use_folder(self, folder):
        self.error_banner.hide()
        self.demo.setChecked(False)  # a folder only makes sense for a real scan
        self.repo.setText(folder)

    def _repaint_row(self, row, finding):
        """Recolour a row after its status changed (open and closed findings look different)."""
        for col in range(self.table.columnCount()):
            item = self.table.item(row, col)
            if item is not None:
                style_finding_item(item, finding, col)

    def _set_inputs_editable(self, editable):
        self.repo.setReadOnly(not editable)
        self.browse_btn.setEnabled(editable)
        self.model_box.setEnabled(editable)
        self.demo.setEnabled(editable)
        self.scan_btn.setEnabled(editable)

    # Inline live-scan status: stage, progress bar and elapsed timer. The demo replay
    # keeps its own popup and never touches this; the live scan popup stays as well.
    def _live_status_start(self):
        from gui.live_scan import LIVE_STAGE_NAMES

        self._live_stage = 0
        self._live_started_at = time.monotonic()
        self._live_stage_label.setText(f"{LIVE_STAGE_NAMES[0]}...")
        self._live_elapsed_label.setText("0:00")
        self._live_progress.show()
        self._live_status.show()
        self._live_timer.start(1000)

    def _tick_live_timer(self):
        from gui.live_scan import format_elapsed

        if self._live_started_at is None:
            return
        self._live_elapsed_label.setText(format_elapsed(time.monotonic() - self._live_started_at))

    def _live_status_finish(self, ok, message=""):
        from gui.live_scan import format_elapsed

        self._live_timer.stop()
        if self._live_started_at is not None:
            self._live_elapsed_label.setText(
                format_elapsed(time.monotonic() - self._live_started_at))
        self._live_progress.hide()
        if ok:
            self._live_stage_label.setText("Done")
        elif "stopped" in (message or "").lower():
            self._live_stage_label.setText("Stopped")
        else:
            self._live_stage_label.setText("Failed")
        # The status stays visible, so the total time stays readable until the next scan.

    # Scan
    def start_scan(self):
        self.error_banner.hide()
        self.alert_label.hide()
        if not self.demo.isChecked():
            self._start_live()
            return

        # Demo: replay sample data
        self.banner.hide()
        self._fill_table([])
        self._set_repo_chart(None)
        self.repo_chart_card.show()
        self.output.clear()
        self.scan_btn.setEnabled(False)
        self._line_index = 0
        self._run_output = self._output_for_model()
        self._phase = 0
        self.phrases = PhraseRotator()
        self._open_progress()
        self.timer.start(self.REPLAY_INTERVAL_MS)
        self.phrase_timer.start(self.PHRASE_INTERVAL_MS)

    # Live scan helpers
    def live_running(self):
        return self._live is not None

    def _ask_confirm_live(self, model, repo):
        answer = QMessageBox.question(
            self, "Run a live scan",
            f"Scan {repo} with {model}?\n\nThis uses your own API key and spends real tokens, and a full scan can take "
            "a long time. The repository itself is only read, never changed.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        return answer == QMessageBox.Yes

    def _live_alert(self, text):
        self.alert_label.setText(text)
        self.alert_label.show()
        self.output.appendPlainText(f"Warning: {text}")

    # Scanning popup
    REPLAY_INTERVAL_MS = 300
    PHRASE_INTERVAL_MS = 2000

    def _open_progress(self):
        self._close_progress()
        self.progress = ScanProgressDialog(self)
        self.progress.cancelled.connect(self._cancel_scan)
        self.progress.set_phase(self._phase)
        self.progress.set_phrase(self.phrases.next(self._phase))
        window = self.window()
        if window is not self:
            self._dim = DimOverlay(window)
        self.progress.show()

    def _remove_dim(self):
        if self._dim is not None:
            dim, self._dim = self._dim, None
            dim.dismiss()

    def _close_progress(self):
        self.phrase_timer.stop()
        self._remove_dim()
        if self.progress is not None:
            dialog, self.progress = self.progress, None
            dialog.finish()
            dialog.deleteLater()

    def _rotate_phrase(self):
        if self.progress is not None:
            self.progress.set_phrase(self.phrases.next(self._phase))

    def _cancel_scan(self):
        """The user cancelled the scanning popup (a demo replay just stops)."""
        if self._live is not None and self._live.is_running():
            self.phrase_timer.stop()
            self._remove_dim()
            dialog, self.progress = self.progress, None
            if dialog is not None:
                dialog.deleteLater()
            self._on_live_line("Stopping the scan...")
            self._live.stop()
            return
        self.timer.stop()
        self.phrase_timer.stop()
        self._remove_dim()
        dialog, self.progress = self.progress, None
        if dialog is not None:
            dialog.deleteLater()
        self._fill_table([])
        self.output.setPlainText("Scan cancelled.")
        self.scan_btn.setEnabled(True)

    # Live scan
    def _show_log(self):
        if self.output.isHidden():
            self._toggle_log()

    def _connection_for(self, provider):
        return self.settings_source(provider) if self.settings_source is not None else {}

    def _fix_connection(self):
        """Verified Claude settings for Fix, or {}.

        Fix always runs on Claude Opus, whatever model scanned the repo: the
        /vulnhunter-fix skill's Step 0 gate stops any non-Opus model. This
        reads the Claude key verified this session, even while DeepSeek is
        the connected scan provider.
        """
        return self.fix_connection_source() if self.fix_connection_source is not None else {}

    def _start_live(self):
        target = self.repo.text().strip()
        self.banner.hide()
        self._fill_table([])
        self._set_repo_chart(None)
        self.output.clear()
        self._show_log()
        if not target:
            self.output.appendPlainText("Enter a GitHub URL or pick a folder to scan.")
            return
        if not is_repo_url(target):
            old = prior_results(target)
            if old and QMessageBox.question(
                    self, "Earlier results found",
                    f"This folder already has {len(old)} VulnHunter results folder"
                    f"{'s' if len(old) != 1 else ''}. A new scan could read them. Scan anyway?",
                    QMessageBox.Yes | QMessageBox.No, QMessageBox.No) != QMessageBox.Yes:
                return
        if not self.confirm_live(self.model_box.currentText(), target):
            self._set_repo_chart(None)
            return
        self._live_model = self.model_box.currentText()
        try:
            provider = provider_for_label(self._live_model)
        except ValueError as e:
            self.output.appendPlainText(str(e))
            return
        self._run_output = []
        self._phase = 0
        self.phrases = PhraseRotator()
        self._set_inputs_editable(False)
        live = LiveScan(self)
        live.line.connect(self._on_live_line)
        live.phase.connect(self._on_live_phase)
        live.finished.connect(self._on_live_finished)
        live.failed.connect(self._on_live_failed)
        live.alert.connect(self._live_alert)
        self._live = live
        self.live_view_changed.emit(True)
        self._open_progress()
        self.progress.set_live(self._confirm_stop)
        self.phrase_timer.start(self.PHRASE_INTERVAL_MS)
        conn = self._connection_for(provider)
        self._live_status_start()
        live.start(target, provider, conn.get("api_key", ""), conn.get("model_id", ""), conn.get("base_url", ""))

    def _confirm_stop(self):
        return QMessageBox.question(
            self.progress or self, "Stop scan", "Stop the scan? Its progress so far is lost.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No) == QMessageBox.Yes

    def _drop_live(self):
        """Forget a running live scan (its signals are ignored) and stop it."""
        if self._live is not None:
            live, self._live = self._live, None
            live.blockSignals(True)
            if live.is_running():
                live.stop()

    def _on_live_line(self, text):
        self.output.appendPlainText(text)
        self._run_output.append(text)
        if self.progress is not None:
            self.progress.set_detail(text)
        stage = stage_for_line(text, self._live_stage)
        if stage != self._live_stage:
            self._live_stage = stage
            self._live_stage_label.setText(f"{LIVE_STAGE_NAMES[stage]}...")

    def _on_live_phase(self, phase):
        self._phase = phase
        if self.progress is not None:
            self.progress.set_phase(phase)
            self.progress.set_phrase(self.phrases.next(phase))
        if 0 <= phase < len(LIVE_STAGE_NAMES):
            self._live_stage = phase
            self._live_stage_label.setText(f"{LIVE_STAGE_NAMES[phase]}...")

    def _on_live_finished(self, report, tokens, duration):
        self._close_progress()
        self._live_status_finish(report.complete, report.note)
        cost = getattr(self._live, "cost_usd", None)
        self._live = None
        self._set_inputs_editable(True)
        if not report.complete:
            self._on_live_line(report.note)
            return
        record = to_record(report, self._live_model, self._run_output, tokens, duration)
        record.cost_usd = cost
        self._results_dir = record.results_dir
        findings = record.findings
        self._scan_repo = record.repo
        if self.state_loader is not None:
            self.state_loader(record.repo, findings)
        self._fill_table(findings)
        self.breadcrumb.set_current(record.repo)
        self.finished.emit(record)
        self._set_repo_chart(record.repo)
        self.banner.show_findings(findings, "live scan")

    def _start_verify(self, finding):
        self._run_verify([finding])

    # Pull requests from fix sessions
    def _repo_dir(self):
        return Path(self._results_dir).parent if self._results_dir else None

    def _pr_findings(self, url):
        return [f for f in self._findings if f.details.get("pr_url") == url and f.status == "PR open"]

    def showing_live(self):
        """True while the page shows a live scan's results, or a live scan is running."""
        return bool(self._results_dir) or (self._live is not None and not self.demo.isChecked())

    def _refresh_pr_banner(self):
        self.live_view_changed.emit(self.showing_live())
        repo = self._repo_dir()
        self.link_pr_btn.setVisible(repo is not None)
        session = self._fix_sessions.get(str(repo)) if repo is not None else None
        self.clean_fix_btn.setVisible(
            repo is not None and (repo / ".vulnhunter-fix").is_dir()
            and not any(f.status in ("PR open", "Fixing") for f in self._findings)
            and not (session is not None and session.is_running()))
        prs = {}
        for f in self._findings:  # every PR, with all the findings it fixes
            url = f.details.get("pr_url")
            if url:
                pr = prs.setdefault(url, {"url": url, "number": f.details.get("pr_number") or pr_number(url),
                                          "branch": f.details.get("pr_branch", ""), "ids": [], "open_ids": []})
                pr["ids"].append(f.id)
                if f.status == "PR open":
                    pr["open_ids"].append(f.id)
        prs = {url: pr for url, pr in prs.items() if pr["open_ids"]}  # a PR leaves the bar once all are verified
        branch = current_branch(repo) if prs and repo is not None and repo.is_dir() else ""
        for pr in prs.values():
            pr["checked_out"] = bool(pr["branch"]) and pr["branch"] == branch
        self.pr_banner.set_prs(list(prs.values()))

    def _mark_pr(self, findings, url, number, branch):
        """These findings are fixed in one pull request: status PR open, with the PR in their details and note."""
        ids = [f.id for f in findings]
        for f in findings:
            if f.status in ("Verified", "Disputed"):
                continue
            f.details.update(pr_url=url, pr_number=number, pr_branch=branch)
            others = [i for i in ids if i != f.id]
            together = f" together with {', '.join(others)}" if others else ""
            self._update_finding(f, "PR open", f"In pull request #{number}{together}: {url}. Use Check out the fix, "
                                               "then Verify, in the pull request bar above.")

    def _checkout_pr(self, url):
        findings = self._pr_findings(url)
        repo = self._repo_dir()
        if not findings or repo is None:
            return
        number, branch = findings[0].details.get("pr_number") or pr_number(url), findings[0].details.get("pr_branch", "")
        if QMessageBox.question(
                self, "Check out the fix",
                f"This checks out pull request #{number} (branch {branch or '?'}) in {repo}, so Verify can check the "
                "fixed code.\n\nThe fix session's leftover worktree for that branch is removed first; its work is "
                "already in the pull request. Continue?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.Yes) != QMessageBox.Yes:
            return
        self._checkout_pr_now(url, findings)

    def _verify_pr(self, url):
        findings = self._pr_findings(url)
        if not findings:
            return
        row = self.pr_banner.rows.get(url)
        if row is not None and row["checkout_btn"].isVisibleTo(self.pr_banner):  # not checked out
            box = QMessageBox(QMessageBox.Question, "Verify",
                              "This pull request is not checked out in the scanned folder, so Verify would check "
                              "the old code and most likely say NOT_FIXED. Check it out first?", parent=self)
            checkout = box.addButton("Check out, then verify", QMessageBox.AcceptRole)
            anyway = box.addButton("Verify anyway", QMessageBox.DestructiveRole)
            box.addButton(QMessageBox.Cancel)
            box.exec_()
            if box.clickedButton() is checkout:
                if not self._checkout_pr_now(url, findings):
                    return
            elif box.clickedButton() is not anyway:
                return
        self._run_verify(findings)

    def _checkout_pr_now(self, url, findings):
        """Check out without asking again (the user just chose to). True when it worked."""
        repo = self._repo_dir()
        number, branch = findings[0].details.get("pr_number") or pr_number(url), findings[0].details.get("pr_branch", "")
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            error = checkout_pull_request(repo, number, branch)
        finally:
            QApplication.restoreOverrideCursor()
        if error:
            QMessageBox.warning(self, "Check out the fix", error)
        else:
            self.output.appendPlainText(f"Checked out pull request #{number} ({branch}) in {repo}.")
        self._refresh_pr_banner()
        return not error

    def _check_pr_states(self):
        """Ask GitHub (in the background) whether this scan's pull requests were merged or closed."""
        repo = self._repo_dir()
        urls = sorted({f.details.get("pr_url") for f in self._findings
                       if f.details.get("pr_url") and f.status in ("PR open", "Verified")})
        if repo is None or not urls or not repo.is_dir():
            return
        checker = PrStateChecker(repo, urls, self)  # owned by the page, so the quit hook below stays valid
        checker.done.connect(lambda states, r=self._results_dir: self._apply_pr_states(r, states))
        QApplication.instance().aboutToQuit.connect(lambda c=checker: c.wait(5000))  # never quit mid-check
        self._pr_checker = checker
        checker.start()

    def _apply_pr_states(self, results_dir, states):
        """Merged pull requests close their findings; one closed without merging reopens its PR open findings."""
        if results_dir != self._results_dir:  # another scan is on screen now
            return
        for f in list(self._findings):
            url = f.details.get("pr_url")
            state = states.get(url)
            if not state:
                continue
            f.details["pr_state"] = state
            number = f.details.get("pr_number") or pr_number(url)
            if state == "MERGED" and f.status in ("PR open", "Verified"):
                self._update_finding(f, "Merged", f"Pull request #{number} was merged: {url}.")
            elif state == "CLOSED" and f.status == "PR open":
                self._update_finding(f, "Open", f"Pull request #{number} was closed without merging: {url}.")

    def _clean_fix_files(self):
        repo = self._repo_dir()
        if repo is None:
            return
        folder = repo / ".vulnhunter-fix"
        if QMessageBox.question(
                self, "Clean up fix files",
                f"Delete {folder}?\n\nIt holds the fix sessions' evidence, results and working copies. Pull "
                "requests and your code are not affected, but Link PR… can no longer find those sessions.",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No) != QMessageBox.Yes:
            return
        error = clean_fix_files(repo)
        if error:
            QMessageBox.warning(self, "Clean up fix files", error)
        else:
            self.output.appendPlainText(f"Deleted {folder}.")
        self._refresh_pr_banner()

    def _link_pr(self):
        """Connect a pull request from an earlier fix session (by number or URL) to this scan's findings."""
        repo = self._repo_dir()
        if repo is None:
            return
        text, ok = QInputDialog.getText(self, "Link pull request", "Pull request number or URL from a fix session:")
        if not ok or not text.strip():
            return
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            info = pr_info(repo, text.strip())
        finally:
            QApplication.restoreOverrideCursor()
        if isinstance(info, str):
            QMessageBox.warning(self, "Link pull request", info)
            return
        ids = {r["id"] for r in fix_results(repo) if r["branch"] == info["branch"]}
        covered = [f for f in self._findings if f.id in ids]
        if not covered:
            QMessageBox.warning(self, "Link pull request",
                                f"No fix-session results for branch {info['branch']} were found in "
                                f"{repo / '.vulnhunter-fix'}, so the findings this pull request covers are unknown.")
            return
        self._mark_pr(covered, info["url"], info["number"], info["branch"])

    def _run_verify(self, findings):
        """Run /vulnhunt-fix-verify for live findings on the folder that was scanned (one run for all of them)."""
        if not findings:
            return
        results = Path(self._results_dir) if self._results_dir else None
        if results is None or not results.is_dir():
            for finding in findings:
                self._update_finding(finding, None, "Verify: INCONCLUSIVE. The scan's results folder is gone, "
                                                    "so it cannot be verified.")
            return
        provider = provider_for_label(self._live_model)
        conn = self._connection_for(provider)
        self._verify_findings = list(findings)
        ids = [f.id for f in findings]
        self._phase = 2  # Verification
        self.phrases = PhraseRotator()
        live = LiveScan(self)
        live.line.connect(self._on_live_line)
        live.verified.connect(self._on_verified)
        live.failed.connect(self._on_verify_failed)
        self._live = live
        self._show_log()
        self._open_progress()
        self.progress.set_live(self._confirm_stop)
        self.progress.note.setText(f"Verifying {', '.join(ids)}, read-only. This can take a few minutes.")
        self.phrase_timer.start(self.PHRASE_INTERVAL_MS)
        live.start_verify(str(results.parent), str(results), ids, provider,
                          conn.get("api_key", ""), conn.get("model_id", ""), conn.get("base_url", ""))

    def _start_fix(self, finding):
        """Open an interactive /vulnhunter-fix session (in-place) for one live finding."""
        results = Path(self._results_dir) if self._results_dir else None
        if results is None or not results.is_dir():
            self.panel.show_note("The scan's results folder is gone, so this finding cannot be fixed from here.")
            return
        repo = results.parent
        _branch, origin = scan_metadata(repo)
        if not origin.startswith("https://github.com/"):
            self.panel.show_note("In-place fixing needs the repo on GitHub: add an origin remote you can push to "
                                 "(for example: gh repo create --private --source . --push).")
            return
        running = self._fix_sessions.get(str(repo))
        if running is not None and running.is_running():
            running.raise_()
            running.activateWindow()
            self.panel.show_note("A fix session is already running for this folder. Finish it first.")
            return
        missing = fix_prerequisites()
        if missing:
            self.panel.show_note(missing)
            return
        conn = self._fix_connection()
        if not conn.get("api_key"):
            # Checked before the Yes dialog, not as a silent note after it:
            # Fix runs on Claude Opus whatever model scanned the repo, and
            # a DeepSeek scan leaves no Claude key connected for it.
            self.panel.show_note("Fix runs on Claude Opus. Connect Claude in the API settings first, "
                                 "then try Accept fix again.")
            QMessageBox.warning(self, "Connect Claude to fix",
                                "Fix runs on Claude Opus, whatever model scanned this repo. "
                                "Connect Claude in the API settings first, then try Accept fix again.")
            return
        if QMessageBox.question(
                self, "Fix with /vulnhunter-fix",
                f"This runs /vulnhunter-fix in {repo}.\n\nIt asks you questions in a Fix session window, "
                "writes tests, changes code, runs commands (all shown in the log) and opens a pull request. "
                "When it asks which findings to fix, every finding you check is fixed together in one pull "
                "request.\n\nFix runs on Claude Opus, whatever model scanned the repo.\n\n"
                "Only do this for code you trust. Continue?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No) != QMessageBox.Yes:
            return
        session = FixSession(self.window(), repo, results, finding.id, "claude", conn)
        ctx = self._fix_context(finding)
        session.selected.connect(lambda ids, c=ctx: self._on_fix_selected(c, ids))
        session.ended.connect(lambda pr, ids, c=ctx: self._on_fix_ended(c, pr, ids))
        error = session.start()
        if error:
            self.panel.show_note(error)
            session.deleteLater()
            return
        self._fix_sessions[ctx["repo"]] = session
        session.show()
        self.panel.show_note("Fix session running in its own window. The findings you pick there show as Fixing.")

    def _fix_context(self, finding):
        """What a fix session's events apply to: its scan's findings (even if another scan is on screen later)."""
        repo = self._repo_dir()
        return {"finding": finding, "scan": list(self._findings), "previous": {}, "repo": str(repo) if repo else ""}

    def _on_fix_selected(self, ctx, ids):
        """Findings picked on the session's question card are being fixed now (one pull request)."""
        for f in ctx["scan"]:
            if f.id in ids and f.status not in ("Verified", "Disputed", "PR open", "Fixing"):
                ctx["previous"][f.id] = f.status
                others = [i for i in ids if i != f.id]
                together = f" together with {', '.join(others)} (one pull request)" if others else ""
                self._update_finding(f, "Fixing", f"Being fixed in a fix session{together}.")

    def _on_fix_ended(self, ctx, pr_url, fixed_ids):
        """Findings the pull request covers become PR open; others picked for the session go back as they were."""
        self._fix_sessions.pop(ctx["repo"], None)
        scan, previous = ctx["scan"], ctx["previous"]
        covered = []
        if pr_url:
            covered = ([f for f in scan if f.id in fixed_ids] or [f for f in scan if f.id in previous]
                       or [ctx["finding"]])
            branches = {r["id"]: r["branch"] for r in fix_results(ctx["repo"])} if ctx["repo"] else {}
            branch = next((branches[f.id] for f in covered if branches.get(f.id)), "")
            self._mark_pr(covered, pr_url, pr_number(pr_url), branch)
        for f in scan:
            if f.id in previous and all(f is not c for c in covered):
                self._update_finding(f, previous[f.id], "The fix session ended without a pull request for this finding.")
        if not pr_url and ctx["finding"].id not in previous:
            self._update_finding(ctx["finding"], None, "Fix session ended without a pull request.")

    def _on_verified(self, verdicts):
        self._close_progress()
        self._live = None
        for finding in self._verify_findings:
            verdict, rationale = verdicts.get(finding.id, ("INCONCLUSIVE", "No verdict was written for this finding."))
            status = {"FIXED": "Verified", "NOT_FIXED": "Open", "PARTIAL": "Open"}.get(verdict)
            self._update_finding(finding, status, f"Verify: {verdict}. {rationale}".strip())

    def _on_verify_failed(self, message):
        self._close_progress()
        self._live = None
        self._on_live_line(message)
        for finding in self._verify_findings:
            self._update_finding(finding, None, f"Verify: INCONCLUSIVE. {message}".strip())

    def _update_finding(self, finding, status, note):
        """Change a live finding's status (None keeps it) and note: table row, open panel and saved history."""
        if status:
            finding.status = status
        finding.details["note"] = note
        index = next((i for i, f in enumerate(self._rows) if f is finding), None)  # same object, not equal fields
        if index is not None:
            row = index + 1 if self._detail_row is not None and index >= self._detail_row else index
            item = self.table.item(row, 4)
            if item is not None:
                item.setText(finding.status)
                self._repaint_row(row, finding)
        self.tracker.update_counts(self._findings)
        if self.panel is not None and self.panel.finding is finding:
            self.panel.refresh()
            self.panel.show_note(note)
        self.finding_changed.emit(self._scan_repo, finding)
        self._refresh_pr_banner()

    def _on_live_failed(self, message):
        self._close_progress()
        self._live_status_finish(False, message)
        self._live = None
        self.live_view_changed.emit(self.showing_live())
        self._set_inputs_editable(True)
        self._on_live_line(message)
        self._show_log()

    def _show_result(self, findings):
        self.banner.show_findings(findings)

    def _output_for_model(self):
        model = self.model_box.currentText()
        return [line.replace("{model_id}", MODEL_IDS.get(model, model)) for line in self.sample_output]

    def _next_line(self):
        if self._line_index < len(self._run_output):
            line = self._run_output[self._line_index]
            self.output.appendPlainText(line)
            self._line_index += 1
            phase = phase_of_line(line, self._phase)
            if phase != self._phase:
                self._phase = phase
                if self.progress is not None:
                    self.progress.set_phase(phase)
                    self.progress.set_phrase(self.phrases.next(phase))
            return
        self.timer.stop()
        self._close_progress()
        # Copies, so a decision on one scan never changes the sample data or other scans.
        findings = [replace(f) for f in self.sample_findings]
        repo = repo_name(self.repo.text().strip() or REPO_URL)
        self._scan_repo = repo
        if self.state_loader is not None:
            self.state_loader(repo, findings)
        self._fill_table(findings)
        self.scan_btn.setEnabled(True)
        now = datetime.now()
        record = ScanRecord(
            repo=repo,
            model=self.model_box.currentText(),
            mode="Demo",
            date=f"{now:%b} {now.day}, {now.year}",
            findings=findings,
            output=list(self._run_output),
            tokens="n/a",  # a demo replay measures nothing, so show no usage figures
            duration="n/a",
        )
        self.breadcrumb.set_current(record.repo)
        self.finished.emit(record)  # the scan joins the history first, so the chart below includes it
        self._set_repo_chart(repo)
        self._show_result(findings)

    def _fill_table(self, findings):
        self._collapse()
        self._findings = list(findings)
        self._refresh_pr_banner()
        self.tracker.update_counts(self._findings)
        self._render_rows()
        if self._rows:
            self.table.selectRow(0)

    def _sorted_findings(self):
        # A severity outside SEVERITY_ORDER sorts last instead of raising.
        if self._sort_field is None:
            return sorted(self._findings, key=lambda f: (is_closed(f), severity_rank(f.severity)))
        rows = sorted(self._findings, key=lambda f: finding_sort_key(f, self._sort_field))
        return rows[::-1] if self._sort_order == Qt.DescendingOrder else rows

    def _render_rows(self):
        self._rows = self._sorted_findings()
        self.table.setRowCount(len(self._rows))
        for row, f in enumerate(self._rows):
            for col, value in enumerate([f.id, f.severity, f.title, f.location, f.status]):
                item = QTableWidgetItem(value)
                style_finding_item(item, f, col)
                self.table.setItem(row, col, item)
        self.table.resizeRowsToContents()

    def retheme(self):
        """Draw the findings again in the current theme's colors, keeping the open details."""
        expanded = self._expanded.id if self._expanded is not None else None
        self._resort()
        self.tracker.update_counts(self._findings)
        if expanded:
            self.select_finding(expanded)

    def _resort(self):
        current = self._current_finding()
        self._collapse()
        self._render_rows()
        if current is not None and current in self._rows:
            self.table.selectRow(self._rows.index(current))

    def _toggle_sort(self, column):
        field = self.SORT_FIELDS[column]
        if self._sort_field == field:
            self._sort_order = Qt.DescendingOrder if self._sort_order == Qt.AscendingOrder else Qt.AscendingOrder
        else:
            self._sort_field, self._sort_order = field, Qt.AscendingOrder
        self.table.horizontalHeader().setSortIndicatorShown(True)
        self.table.horizontalHeader().setSortIndicator(column, self._sort_order)
        self._resort()

    def _clear_sort(self, _position=None):
        self._sort_field = None
        self.table.horizontalHeader().setSortIndicatorShown(False)
        self._resort()

    def _current_finding(self):
        rows = self.table.selectionModel().selectedRows()
        return self._finding_at(rows[0].row()) if rows else None


class MainWindow(QMainWindow):
    HOME, FINDINGS, SCAN, REPORTS, RUNS = 0, 1, 2, 3, 4
    MIN_ZOOM = 0.7
    MAX_ZOOM = 2.0
    DEFAULT_ZOOM = 1.0
    ZOOM_STEP = 0.1

    def __init__(self, settings=None, history_path=None):
        super().__init__()
        self.app_settings = settings if settings is not None else QSettings("VulnHunter", "VulnGUI")
        self.history_path = Path(history_path) if history_path is not None else default_history_path()
        self._zoom = self.DEFAULT_ZOOM
        self.setWindowTitle("VulnHunter")
        self.setMinimumSize(*MIN_WINDOW_SIZE)
        app = QApplication.instance()
        if app is not None:
            app.installEventFilter(self)
        screen = QApplication.primaryScreen().availableGeometry()
        self.resize(*default_window_size(screen.width(), screen.height()))
        # Newest first: saved live scans (history.json), earlier imports, then the invented sample scans if asked for.
        self._live_history = load_live_history(self.history_path)
        self.sample_records = []
        self.history = []
        if self.app_settings.value(SAMPLES_KEY, SAMPLES_BY_DEFAULT, type=bool):
            self.sample_records = sample_copies()
            self.history = list(self.sample_records)
        for folder in reversed(load_import_folders(self.app_settings)):  # earlier imports come back
            try:
                self.history.insert(0, record_from_results(parse_results_folder(folder)))
            except (ResultsError, OSError):
                pass  # the folder was moved or deleted
        self.history[:0] = self._live_history
        for record in self.history:
            apply_disputes(self.app_settings, record.repo, record.findings)
            apply_scan_name(self.app_settings, record)
        self.activity = activity.load_events(self.app_settings)
        self.agent_runs = []
        for folder in reversed(load_log_folders(self.app_settings)):  # agent logs from earlier sessions
            try:
                self.agent_runs.insert(0, parse_agent_logs(folder))
            except (LogsError, OSError):
                pass
        self._link_logs()

        self.home_page = HomePage()
        self.history_page = HistoryPage()
        self.scan_page = ScanPage(SAMPLE_FINDINGS, SAMPLE_OUTPUT)
        self.reports_page = ReportsPage()
        self.findings_page = FindingsPage()
        self.stack = QStackedWidget()
        self.stack.addWidget(self.home_page)
        self.stack.addWidget(self.findings_page)
        self.stack.addWidget(self.scan_page)
        self.stack.addWidget(self.reports_page)
        self.stack.addWidget(self.history_page)  # Scan history
        self._page_history = [self.HOME]
        self._page_history_position = 0
        self._scan_origin = self.RUNS  # the page the scan page leads back to

        # API settings live in a popup opened from the gear icon, not on a page of their own.
        self.connector_page = ApiConnectorPage()
        self.connector_page.connected.connect(self.on_llm_connected)
        self.connector_page.disconnected.connect(self.on_llm_disconnected)
        self.connector_page.connect_failed.connect(self.on_llm_connect_failed)
        self.connector_page.api_key.textChanged.connect(self._on_api_key_edited)
        self.api_popover = None
        self.connected_provider = None

        # Top bar, like Jira's: the logo, search, New scan, then the API status, theme and help on the right.
        header = QFrame()
        header.setObjectName("header")
        header.setFixedHeight(64)
        home = QPushButton("VulnHunter")
        home.setObjectName("home")
        home.setMinimumSize(220, 48)
        home.setCursor(Qt.PointingHandCursor)
        home.setToolTip("For you")
        home.clicked.connect(self.show_home)
        self.home_button = home
        self.sample_tag = QLabel("Sample data")
        self.sample_tag.setObjectName("sampleTag")
        self.sample_tag.setToolTip("Scans marked Imported or Live were read from real results folders. "
                                   "Every other scan and chart uses invented sample data.")
        self.status_pill = StatusPill()
        self.status_pill.clicked.connect(self.show_api_settings)
        self.help_button = QPushButton("?")
        self.help_button.setObjectName("roundButton")
        self.help_button.setCursor(Qt.PointingHandCursor)
        self.help_button.setToolTip("Help")
        self.help_menu = QMenu(self)
        self.help_actions = {
            "Getting started": self.help_menu.addAction("Getting started", self.show_getting_started),
            "Keyboard shortcuts": self.help_menu.addAction("Keyboard shortcuts", self.show_shortcuts),
        }
        self.help_menu.addSeparator()
        self.help_actions["Sample data"] = self.help_menu.addAction("Show sample data", self.toggle_samples)
        self.help_actions["Sample data"].setCheckable(True)
        self.help_menu.addSeparator()
        self.help_actions["About"] = self.help_menu.addAction("About VulnHunter", self.show_about)
        self.help_button.clicked.connect(self.open_help_menu)
        self.theme_button = QPushButton()
        self.theme_button.setObjectName("roundButton")
        self.theme_button.setCursor(Qt.PointingHandCursor)
        self.theme_button.clicked.connect(self.toggle_theme)
        centred = Qt.AlignVCenter  # small pills keep their own height instead of filling the bar
        # Left and right clusters get equal stretch, so the logo stays in the exact centre of the bar.
        left = QWidget()
        left_row = QHBoxLayout(left)
        left_row.setContentsMargins(0, 0, 0, 0)
        left_row.setSpacing(12)
        left_row.addWidget(self.sample_tag, 0, centred)
        left_row.addStretch()
        right = QWidget()
        right_row = QHBoxLayout(right)
        right_row.setContentsMargins(0, 0, 0, 0)
        right_row.setSpacing(12)
        right_row.addStretch()
        right_row.addWidget(self.status_pill, 0, centred)
        right_row.addWidget(self.theme_button, 0, centred)
        right_row.addWidget(self.help_button, 0, centred)
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(16, 0, 16, 0)
        header_layout.setSpacing(24)
        for side_widget in (left, right):  # both sides take exactly half of what is left, whatever they hold
            side_widget.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        header_layout.addWidget(left, 1)
        header_layout.addWidget(home, 0, centred)
        header_layout.addWidget(right, 1)
        self.header_layout = header_layout

        # Sidebar, like Jira's: the places, then each repository.
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(260)
        self.nav = {}
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(12, 16, 12, 16)
        side.setSpacing(2)
        self.side_new_scan = QPushButton("+  New scan")
        self.side_new_scan.setObjectName("primary")
        self.side_new_scan.setCursor(Qt.PointingHandCursor)
        self.side_new_scan.clicked.connect(self.new_scan)
        side.addWidget(self.side_new_scan)
        side.addSpacing(10)
        for name, action in (("For you", self.show_home), ("Findings", self.show_findings_list),
                             ("Scan history", self.show_history)):
            button = QPushButton(name)
            button.setObjectName("navItem")
            button.setCheckable(True)
            button.setCursor(Qt.PointingHandCursor)
            button.clicked.connect(lambda _c=False, a=action: a())
            side.addWidget(button)
            self.nav[name] = button
        self.repos_toggle = QPushButton("Repositories  ▸")
        self.repos_toggle.setObjectName("navItem")
        self.repos_toggle.setCursor(Qt.PointingHandCursor)
        self.repos_toggle.setToolTip("Show or hide your repositories")
        self.repos_toggle.clicked.connect(lambda: self.show_repo_list(self.repos_box.isHidden()))
        side.addWidget(self.repos_toggle)
        self.repos_box = QWidget()
        self.nav_repos = QVBoxLayout(self.repos_box)
        self.nav_repos.setContentsMargins(0, 0, 0, 0)
        self.nav_repos.setSpacing(2)
        self.repos_box.hide()
        side.addWidget(self.repos_box)
        reports = QPushButton("Reports")
        reports.setObjectName("navItem")
        reports.setCheckable(True)
        reports.setCursor(Qt.PointingHandCursor)
        reports.clicked.connect(lambda _c=False: self.show_reports())
        side.addWidget(reports)
        self.nav["Reports"] = reports
        self.nav_import = QPushButton("+  Import results")
        self.nav_import.setObjectName("homeLink")
        self.nav_import.setStyleSheet("padding: 8px 12px; text-align: left; background: transparent; border: 0; "
                                      "color: #6CB6FF; font-weight: 600;")
        self.nav_import.setCursor(Qt.PointingHandCursor)
        self.nav_import.setToolTip("Add a scan's results: pick the README.md in its results folder, or a .zip of it.")
        self.nav_import.clicked.connect(lambda: self.import_results())
        side.addWidget(self.nav_import)
        side.addStretch()
        self.repo_nav = {}

        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)
        body.addWidget(sidebar)
        body.addWidget(self.stack, 1)
        root = QWidget()
        root.setObjectName("root")
        layout = QVBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(header)
        layout.addLayout(body, 1)
        self.setCentralWidget(root)

        self.home_page.new_scan_requested.connect(self.new_scan)
        self.home_page.import_requested.connect(self.import_results)
        self.home_page.repo_requested.connect(self.show_repo_findings)
        self.home_page.finding_requested.connect(self.open_finding)
        self.home_page.record_requested.connect(self.open_record)
        self.home_page.samples_requested.connect(lambda: self.set_samples(True))
        self.history_page.scan_renamed.connect(self.rename_scan)
        for button in self.findings_page.view_buttons.values():
            button.clicked.connect(lambda _c=False: self._sync_nav())
        self.history_page.scan_delete_requested.connect(self.delete_scan)
        self.scan_page.back_requested.connect(self._leave_scan)
        self.reports_page.logs_requested.connect(self.import_logs)
        self.scan_page.agents_requested.connect(self.show_agents)
        self.findings_page.finding_selected.connect(self.open_finding)
        self.stack.currentChanged.connect(self._on_page_changed)
        self.scan_page.live_view_changed.connect(lambda _live: self._update_sample_tag())
        self.reports_page.new_scan_requested.connect(self.new_scan)
        self.home_page.getting_started_closed.connect(self._on_getting_started_closed)
        self.history_page.record_selected.connect(self.open_record)
        self.scan_page.finished.connect(self.add_record)
        self.scan_page.state_loader = lambda repo, findings: apply_disputes(self.app_settings, repo, findings)
        self.scan_page.settings_source = self._connected_settings
        self.scan_page.settings_provider = self.connector_page.get_settings
        self.scan_page.fix_connection_source = self._verified_claude_settings
        self.scan_page.refresh_recent_repos(load_recent_repos(self.app_settings))

        def _record_recent_repo(repo):
            repos = save_recent_repo(self.app_settings, repo)
            self.scan_page.refresh_recent_repos(repos)

        self.scan_page.record_recent_repo = _record_recent_repo
        self.scan_page.finding_changed.connect(self._on_finding_changed)
        self.scan_page.activity_source = lambda repo, finding_id: activity.for_finding(self.activity, repo, finding_id)
        self.scan_page.history_source = lambda repo: stats.open_over_time(self.history, repo)
        self.scan_page.repo_chart_requested.connect(self.show_repo_burndown)
        self.history_page.refresh(self.history)
        self.reports_page.set_agent_runs(self.agent_runs)
        self.reports_page.set_history(self.history)
        self.reports_page.set_activity(self.activity)
        self.home_page.set_data(self.history, self.activity)
        self._refresh_nav_repos()
        self._sync_nav()
        self.reports_page.tabs.currentChanged.connect(lambda _i: self._update_sample_tag())
        self.stack.currentChanged.connect(lambda _i: self._update_sample_tag())
        self._update_sample_tag()
        saved = self.app_settings.value(THEME_KEY, "dark", type=str)
        self.set_theme(saved if saved in ("dark", "light") else "dark", save=False)

    def show_home(self):
        self._navigate_to(self.HOME)

    def show_reports(self):
        self._navigate_to(self.REPORTS)

    def show_findings(self):
        self._navigate_to(self.FINDINGS)
        self._sync_nav()

    def show_findings_list(self):
        self.findings_page.set_view("List")
        self.show_findings()

    def show_board(self):
        self.findings_page.set_view("Board")
        self.show_findings()

    def show_findings_with_status(self, group):
        """Open Findings as a list filtered to one status."""
        self.findings_page.refresh(self.history)
        self.findings_page.set_view("List")
        self.findings_page.set_status_filter(group)
        self.show_findings()

    def show_repo_findings(self, repo):
        """Open Findings for one repository (a repository in the sidebar or on the home page was clicked)."""
        page = self.findings_page
        page.refresh(self.history)
        page.repo_filter.setCurrentText(repo)
        page.set_status_filter(None)
        self.show_findings()
        self._sync_nav(repo)

    def show_repo_list(self, show):
        self.repos_box.setVisible(show)
        self.repos_toggle.setText("Repositories  ▾" if show else "Repositories  ▸")

    def rename_scan(self, index, name):
        """Give a scan run your own name. An empty name goes back to the repository name."""
        if not 0 <= index < len(self.history):
            return
        record = self.history[index]
        record.name = "" if name == record.repo else name
        save_name(self.app_settings, scan_key(record), record.name)
        QTimer.singleShot(0, self._after_rename)  # after the editor has closed

    def _after_rename(self):
        self.history_page.refresh(self.history)
        self.home_page.set_data(self.history, self.activity)

    def _refresh_nav_repos(self):
        clear_layout(self.nav_repos)
        self.repo_nav = {}
        for repo in latest_scan_indexes(self.history):
            button = QPushButton(repo.split("/")[-1])
            button.setObjectName("navRepo")
            button.setCheckable(True)
            button.setToolTip(repo)
            button.setCursor(Qt.PointingHandCursor)
            button.clicked.connect(lambda _c=False, r=repo: self.show_repo_findings(r))
            self.nav_repos.addWidget(button)
            self.repo_nav[repo] = button

    def _sync_nav(self, repo=None):
        """Highlight where you are in the sidebar."""
        index = self.stack.currentIndex()
        page = self.findings_page
        current = {self.HOME: "For you", self.REPORTS: "Reports", self.RUNS: "Scan history"}.get(index)
        if index == self.FINDINGS:
            current = "Findings"
            if repo is None and page.repo_filter.currentText() != ALL_REPOS:
                repo = page.repo_filter.currentText()
        if repo is not None:
            self.show_repo_list(True)
        for name, button in self.nav.items():
            button.setChecked(name == current and repo is None)
        for name, button in self.repo_nav.items():
            button.setChecked(name == repo)

    def _on_page_changed(self, index):
        if index == self.HOME:  # For you follows every scan and decision
            self.home_page.set_data(self.history, self.activity)
        self._refresh_nav_repos()
        self._sync_nav()
        if index == self.FINDINGS:  # decisions made in a scan show up on the board
            self.findings_page.refresh(self.history)
        elif index == self.REPORTS:  # and in the numbers
            self.reports_page.set_history(self.history)
        self._update_sample_tag()


    def _set_scan_origin(self, page):
        self._scan_origin = page
        self.scan_page.breadcrumb.back_btn.setText("← Scan history" if page == self.RUNS else "← Findings")

    def _leave_scan(self):
        if self._scan_origin == self.RUNS:
            self.show_history()
        else:
            self.show_findings()

    def log_event(self, event):
        """Add one event to the activity history, keep it for next time, and refresh Reports."""
        if event is None:
            return
        self.activity = activity.add(self.activity, event)
        activity.save_events(self.app_settings, self.activity)
        self.reports_page.set_activity(self.activity)

    def _on_finding_changed(self, repo, finding):
        if finding.decision == "Disputed":  # disputes are remembered between sessions
            save_dispute(self.app_settings, repo, finding)
        elif finding.status in SAVED_STATUSES and not finding.details:  # and so are accepted fixes and verifications
            save_status(self.app_settings, repo, finding)
        event = activity.finding_event(repo, finding)
        last = activity.for_finding(self.activity, repo, finding.id, 1)
        if event is not None and not (last and last[0].kind == event.kind and last[0].text == event.text):
            self.log_event(event)  # a change that is not a new decision (a note opening) logs nothing
        if finding.details:  # a live finding: keep its new status in the saved history
            save_live_history(self._live_history, self.history_path)

    def show_repo_burndown(self, repo):
        """Open the Reports page on one repo's burndown (the big version of the scan page's chart)."""
        self.reports_page.set_history(self.history)  # so a repo scanned a moment ago can be picked
        self.reports_page.tabs.setCurrentIndex(0)
        self.reports_page.repo_box.setCurrentText(repo)
        self.show_reports()

    def show_api_settings(self):
        """Toggle the API settings popover under the status pill."""
        if self.api_popover is not None and self.api_popover.isVisible():
            self.api_popover.close()
            return
        if self.api_popover is None:
            self.api_popover = ApiPopover(self, self.connector_page, self.status_pill)
        self.api_popover.show()
        self.api_popover.raise_()

    def on_llm_connected(self, provider_key, provider_label):
        self.connected_provider = (provider_key, provider_label)
        if not self.scan_page.live_running() and not self.scan_page._findings:
            self.scan_page.demo.setChecked(False)
        self.status_pill.set_state("ok", f"Connected to {provider_label}")
        # Step one of Getting started is done: the card goes away by itself and stays away next time.
        self.home_page.set_getting_started_visible(False)
        set_reminder_hidden(self.app_settings, True)
        # The scan's model menu follows the connected provider.
        model = {"claude": "Claude Opus", "deepseek": "DeepSeek"}.get(provider_key)
        if model:
            self.scan_page.model_box.setCurrentText(model)

    def _connected_settings(self, provider):
        """Key, model and base URL checked on the API screen, when the scan uses that provider. In memory only."""
        if self.connected_provider and self.connected_provider[0] == provider:
            return self.connector_page.get_settings(provider)
        return {}

    def _verified_claude_settings(self):
        """Claude settings verified this session, for Fix.

        Fix always runs on Claude Opus, so it must not depend on Claude
        being the currently connected provider: the user may have connected
        DeepSeek to scan, and switching providers keeps both keys in memory.
        """
        return self.connector_page.get_verified_settings("claude")

    def on_llm_disconnected(self):
        self.connected_provider = None
        self.status_pill.set_state("off")

    def on_llm_connect_failed(self, message):
        self.connected_provider = None
        self.status_pill.set_state("error", f"The key was rejected: {message}")

    def _on_api_key_edited(self, text):
        # Clearing the key after a rejection goes back to the pulsing "not connected" state.
        if not text.strip() and self.status_pill.state() == "error":
            self.on_llm_disconnected()

    def open_help_menu(self):
        """Open the Help menu under the ? button (it does not block, so the window stays usable)."""
        self.help_actions["Sample data"].setChecked(bool(self.sample_records))
        below = self.help_button.mapToGlobal(QPoint(self.help_button.width() - self.help_menu.sizeHint().width(),
                                                     self.help_button.height() + 4))
        self.help_menu.popup(below)

    SHORTCUTS = (("Ctrl + plus / Ctrl + minus", "Make everything bigger or smaller"), ("Ctrl + 0", "Back to normal size"),
                 ("Ctrl + Left / Ctrl + Right", "Back and forward between pages"),
                 ("Mouse back / forward buttons", "Back and forward between pages"),
                 ("Right-click a column title", "Clear the sort"))

    def show_shortcuts(self):
        rows = "".join(f"<tr><td style='padding:4px 16px 4px 0'><b>{keys}</b></td><td>{what}</td></tr>"
                       for keys, what in self.SHORTCUTS)
        box = QMessageBox(self)
        box.setWindowTitle("Keyboard shortcuts")
        box.setTextFormat(Qt.RichText)
        box.setText(f"<table>{rows}</table>")
        box.setStandardButtons(QMessageBox.Close)
        box.setWindowModality(Qt.NonModal)  # it never blocks the window
        box.show()
        return box

    def show_about(self):
        box = QMessageBox(self)
        box.setWindowTitle("About VulnHunter")
        box.setText("VulnHunter GUI\n\nA desktop view of Capital One's open-source VulnHunter: scan repositories, "
                    "review every finding across them by status, and accept, dispute or verify fixes.\n\n"
                    "Built by a Temple University capstone team. Live scans run the VulnHunter skills through "
                    "Claude Code on this computer.")
        box.setStandardButtons(QMessageBox.Close)
        box.setWindowModality(Qt.NonModal)  # it never blocks the window
        box.show()
        return box

    def _update_sample_tag(self):
        """The tag shows while sample scans are loaded, except on a real agent log, which is not sample data."""
        reports = self.reports_page
        real_log = (self.stack.currentIndex() == self.REPORTS and bool(reports.agent_runs)
                    and reports.tabs.currentIndex() == reports.TABS.index("Agents"))
        live = self.stack.currentIndex() == self.SCAN and self.scan_page.showing_live()
        self.sample_tag.setVisible(bool(self.sample_records) and not real_log and not live)

    def toggle_samples(self):
        self.set_samples(not self.sample_records)

    def set_samples(self, show):
        """Add or remove the invented sample scans, everywhere, and remember the choice."""
        self.app_settings.setValue(SAMPLES_KEY, bool(show))
        self.app_settings.sync()
        if show and not self.sample_records:
            self.sample_records = sample_copies()
            for record in self.sample_records:
                apply_disputes(self.app_settings, record.repo, record.findings)
                apply_scan_name(self.app_settings, record)
            self.history.extend(self.sample_records)  # older than anything the user scanned
        elif not show and self.sample_records:
            samples = {id(r) for r in self.sample_records}
            self.history = [r for r in self.history if id(r) not in samples]
            self.sample_records = []
        self._update_sample_tag()
        self.history_page.refresh(self.history)
        self.findings_page.refresh(self.history)
        self.reports_page.set_history(self.history)
        self._history_changed()

    def show_getting_started(self):
        """Go home and show the Getting started card again (the ? button)."""
        self.show_home()
        self.home_page.set_getting_started_visible(True)
        return self.home_page.getting_started

    def maybe_show_reminder(self):
        """Show the Getting started card on launch, unless the key was connected or the card was closed before."""
        visible = not reminder_hidden(self.app_settings)
        self.home_page.set_getting_started_visible(visible)
        return visible

    def _on_getting_started_closed(self):
        # Closing it once is enough: it stays away on the next launch. The ? button brings it back.
        set_reminder_hidden(self.app_settings, True)

    def show_history(self):
        self._navigate_to(self.RUNS)
        self._sync_nav()

    def new_scan(self):
        self._set_scan_origin(self.RUNS)
        self.scan_page.reset()
        if self.connected_provider and not self.scan_page.live_running():
            self.scan_page.demo.setChecked(False)  # a connected person expects a real scan (it still asks first)
        self._navigate_to(self.SCAN)

    def open_record(self, row):
        self._set_scan_origin(self.RUNS)
        self.scan_page.show_record(self.history[row])
        self._navigate_to(self.SCAN)

    def open_finding(self, row, finding_id):
        """Open the scan holding a finding chosen on the findings board, with its panel open."""
        self.scan_page.show_record(self.history[row])
        self._set_scan_origin(self.FINDINGS)
        self._navigate_to(self.SCAN)
        self.scan_page.select_finding(finding_id)

    def _navigate_to(self, page_index):
        if self.stack.currentIndex() == page_index:
            return
        del self._page_history[self._page_history_position + 1:]
        self._page_history.append(page_index)
        self._page_history_position += 1
        self.stack.setCurrentIndex(page_index)

    def go_back(self):
        if self._page_history_position == 0:
            return
        self._page_history_position -= 1
        self.stack.setCurrentIndex(self._page_history[self._page_history_position])

    def go_forward(self):
        if self._page_history_position >= len(self._page_history) - 1:
            return
        self._page_history_position += 1
        self.stack.setCurrentIndex(self._page_history[self._page_history_position])

    def import_results(self, folder=None):
        """Read a VulnHunt results folder into the history and open it. Returns the record, or None."""
        if folder is None:
            start = self.app_settings.value(IMPORT_DIR_KEY, "", type=str)
            if not start or not Path(start).is_dir():
                downloads = Path.home() / "Downloads"
                start = str(downloads if downloads.is_dir() else Path.home())
            folder, _filter = QFileDialog.getOpenFileName(
                self, "Choose the README.md of a results folder, or a .zip of it", start,
                "VulnHunt results (README.md *.zip)")
        if not folder:
            return None
        try:
            folder = self._results_folder_for(folder)
            record = record_from_results(parse_results_folder(folder))
        except (ResultsError, archives.ArchiveError) as error:
            QMessageBox.warning(self, "Import results", str(error))
            return None
        self.app_settings.setValue(IMPORT_DIR_KEY, str(Path(folder).parent))
        self.history = [r for r in self.history if r.source != record.source]  # importing again refreshes it
        apply_disputes(self.app_settings, record.repo, record.findings)
        apply_scan_name(self.app_settings, record)
        self.history.insert(0, record)
        folders = [record.source] + [p for p in load_import_folders(self.app_settings) if p != record.source]
        save_import_folders(self.app_settings, folders)
        self._link_logs()
        self.history_page.refresh(self.history)
        self.findings_page.refresh(self.history)
        self.reports_page.set_history(self.history)
        self.reports_page.set_agent_runs(self.agent_runs)
        self.log_event(activity.scan_event(record))
        self._history_changed()
        self.open_record(0)
        return record

    @staticmethod
    def _results_folder_for(path):
        """The results folder behind what was chosen: the folder itself, its README.md, or a zip of it."""
        chosen = Path(path)
        if chosen.is_file():
            if chosen.suffix.lower() == ".zip":
                return str(archives.safe_extract(chosen))
            if chosen.name.lower() == "readme.md":
                return str(chosen.parent)
            raise ResultsError("Choose a results folder, a .zip of one, or its README.md.")
        return str(chosen)

    def _link_logs(self):
        """Give each scan the tokens and duration of the agent logs that carry its run id."""
        for run in self.agent_runs:
            for record in self.history:
                if run.run_id and record.run_id == run.run_id:
                    record.tokens = format_tokens(run.work_tokens)
                    record.duration = format_duration(run.wall_seconds)
                    record.logs = str(run.folder)

    def import_logs(self, folder=None):
        """Read the agent logs of a scan and show them on Reports > Agents. Returns the run, or None."""
        if folder is None:
            start = self.app_settings.value(IMPORT_DIR_KEY, "", type=str)
            if not start or not Path(start).is_dir():
                downloads = Path.home() / "Downloads"
                start = str(downloads if downloads.is_dir() else Path.home())
            folder = QFileDialog.getExistingDirectory(self, "Choose the agent logs folder of a scan", start)
        if not folder:
            return None
        try:
            run = parse_agent_logs(folder)
        except LogsError as error:
            QMessageBox.warning(self, "Open agent logs", str(error))
            return None
        self.app_settings.setValue(IMPORT_DIR_KEY, str(Path(folder).parent))
        self.agent_runs = [r for r in self.agent_runs if r.folder != run.folder]
        self.agent_runs.insert(0, run)
        save_log_folders(self.app_settings, [str(r.folder) for r in self.agent_runs])
        if not any(record.run_id == run.run_id for record in self.history if run.run_id):
            run.warnings.append("No imported scan has this run id. Import the scan's results folder to link them.")
        self._link_logs()
        self.history_page.refresh(self.history)
        self.findings_page.refresh(self.history)
        self.reports_page.set_agent_runs(self.agent_runs)
        self.reports_page.show_agent_run(run.run_id)
        self.show_reports()
        self._update_sample_tag()
        return run

    def show_agents(self, run_id):
        self.reports_page.show_agent_run(run_id)
        self.show_reports()

    def delete_scan(self, index):
        """Remove a scan (already confirmed) from the history and the findings board."""
        if 0 <= index < len(self.history):
            record = self.history[index]
            if record.source:  # an imported scan stays gone after a restart
                save_import_folders(self.app_settings,
                                    [p for p in load_import_folders(self.app_settings) if p != record.source])
            self.log_event(activity.deleted_event(record))
            self.sample_records = [r for r in self.sample_records if r is not record]
            del self.history[index]
            kept = [saved for saved in self._live_history
                    if saved is not record and not (
                        saved.repo == record.repo and saved.date == record.date
                        and saved.results_dir == record.results_dir)]
            if len(kept) != len(self._live_history):
                self._live_history = kept
                save_live_history(self._live_history, self.history_path)
            self.history_page.refresh(self.history)
            self.findings_page.refresh(self.history)
            self.reports_page.set_history(self.history)
            self._history_changed()

    def _history_changed(self):
        """A scan was added, imported or deleted: the sidebar's repositories and For you follow."""
        self._refresh_nav_repos()
        self._sync_nav()
        self.home_page.set_data(self.history, self.activity)

    def closeEvent(self, event):
        """A live scan or an API check must not outlive the window."""
        self.scan_page._drop_live()
        self.connector_page.shutdown()
        super().closeEvent(event)

    def add_record(self, record):
        apply_scan_name(self.app_settings, record)
        self.history.insert(0, record)
        if record.mode == "Live":  # demo replays are not saved; only live scans persist
            self._live_history.insert(0, record)
            save_live_history(self._live_history, self.history_path)
            if self.scan_page.record_recent_repo is not None:
                self.scan_page.record_recent_repo(record.repo)
        self.history_page.refresh(self.history)
        self.reports_page.set_history(self.history)  # a new scan, possibly of a new repo, changes every number
        self.log_event(activity.scan_event(record))
        self._history_changed()

    def _clamp_zoom(self, zoom):
        bounded_zoom = max(self.MIN_ZOOM, min(self.MAX_ZOOM, zoom))
        return round(bounded_zoom, 2)

    def toggle_theme(self):
        self.set_theme("dark" if THEME["name"] == "light" else "light")

    def set_theme(self, name, save=True):
        """Switch every page between the dark and light theme, and remember the choice."""
        THEME["name"] = name
        if save:
            self.app_settings.setValue(THEME_KEY, name)
            self.app_settings.sync()
        light = name == "light"
        self.theme_button.setText("☾" if light else "☀")
        self.theme_button.setToolTip("Switch to the dark theme" if light else "Switch to the light theme")
        self._apply_zoom(self._zoom)
        for widget in self.findChildren(QWidget):
            theme_widget(widget)
        # Table rows and charts pick their colors when drawn: draw them again.
        self.history_page.refresh(self.history)
        self.findings_page.refresh(self.history)
        self.reports_page.set_history(self.history)
        self.reports_page.set_agent_runs(self.agent_runs)
        self.home_page.set_data(self.history, self.activity)
        self.scan_page.retheme()
        for label in list(STATUS_LEGENDS):
            try:
                label.setText(legend_html())
            except RuntimeError:  # that legend's page was closed
                STATUS_LEGENDS.remove(label)
        for widget in self.findChildren(QWidget):
            widget.update()

    def _apply_zoom(self, target_zoom):
        self._zoom = self._clamp_zoom(target_zoom)
        stylesheet = themed(zoom_stylesheet(self._zoom))
        if self.styleSheet() != stylesheet:
            self.setStyleSheet(stylesheet)
        self.home_page.setStyleSheet(themed(scaled_stylesheet(HOME_QSS, self._zoom)))
        for table in self.findChildren(QTableWidget):
            table.resizeRowsToContents()
        # The logo never gets cut off, whatever the font turns out to be.
        logo = self.home_button
        logo.ensurePolished()
        logo.setMinimumWidth(max(220, logo.fontMetrics().horizontalAdvance(logo.text()) + 32))

    def zoom_in(self):
        target_zoom = self._clamp_zoom(self._zoom + self.ZOOM_STEP)
        if target_zoom > self._zoom:
            self._apply_zoom(target_zoom)

    def zoom_out(self):
        target_zoom = self._clamp_zoom(self._zoom - self.ZOOM_STEP)
        if target_zoom < self._zoom:
            self._apply_zoom(target_zoom)

    def reset_zoom(self):
        self._apply_zoom(self.DEFAULT_ZOOM)

    def _handle_zoom_shortcut(self, event):
        modifiers = event.modifiers()
        is_zoom_modifier = bool(modifiers & (Qt.ControlModifier | Qt.MetaModifier))
        if not is_zoom_modifier:
            return False

        if event.key() in (Qt.Key_Plus, Qt.Key_Equal):
            self.zoom_in()
            event.accept()
            return True
        if event.key() in (Qt.Key_Minus, Qt.Key_Underscore):
            self.zoom_out()
            event.accept()
            return True
        if event.key() == Qt.Key_0:
            self.reset_zoom()
            event.accept()
            return True
        return False

    def _handle_navigation_shortcut(self, event):
        modifiers = event.modifiers()
        if not modifiers & (Qt.ControlModifier | Qt.MetaModifier):
            return False
        if modifiers & Qt.ShiftModifier:
            return False
        if event.key() == Qt.Key_Left:
            self.go_back()
        elif event.key() == Qt.Key_Right:
            self.go_forward()
        else:
            return False
        event.accept()
        return True

    def _close_popover_on_outside_click(self, event):
        popover = self.api_popover
        if popover is None or not popover.isVisible() or QApplication.activePopupWidget() is not None:
            return
        point = event.globalPos()
        inside_popover = popover.frameGeometry().contains(point)
        pill_rect = self.status_pill.rect().translated(self.status_pill.mapToGlobal(QPoint(0, 0)))
        if not inside_popover and not pill_rect.contains(point):
            popover.close()

    def eventFilter(self, obj, event):
        if event.type() == QEvent.MouseButtonPress and isinstance(obj, QWidget):
            editor = self.history_page.editor()
            if editor is not None and obj is not editor and obj.parent() is not editor:
                self.history_page.finish_rename()
        if THEME["name"] == "light" and event.type() in (QEvent.StyleChange, QEvent.Polish) \
                and isinstance(obj, QWidget) and obj.styleSheet():
            theme_widget(obj)
        if event.type() == QEvent.MouseButtonPress:
            self._close_popover_on_outside_click(event)
        if event.type() == QEvent.KeyPress and self._handle_navigation_shortcut(event):
            return True
        if event.type() == QEvent.KeyPress and self._handle_zoom_shortcut(event):
            return True
        return super().eventFilter(obj, event)

    def keyPressEvent(self, event):
        if self._handle_navigation_shortcut(event):
            return
        if self._handle_zoom_shortcut(event):
            return
        super().keyPressEvent(event)


if __name__ == "__main__":
    QApplication.setAttribute(Qt.AA_DisableWindowContextHelpButton, True)  # no '?' on dialogs
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    window.maybe_show_reminder()
    sys.exit(app.exec_())
