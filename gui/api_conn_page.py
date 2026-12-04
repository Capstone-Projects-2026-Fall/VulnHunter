"""API Connector tab for VulnHunter (PyQt5).

Pick a provider, paste an API key, press Connect. The key is verified with a
tiny test request; on success the tab reports "Connected" and tells the rest
of the app. Keys are kept in memory for the session only, never written to disk.
"""
from PyQt5.QtCore import QPointF, QRectF, Qt, QThread, pyqtSignal
from PyQt5.QtGui import QColor, QFont, QIcon, QPainter, QPainterPath, QPen, QPixmap
from PyQt5.QtWidgets import (
    QCheckBox, QComboBox, QFormLayout, QFrame, QHBoxLayout, QLabel, QLineEdit,
    QPushButton, QVBoxLayout, QWidget,
)

PROVIDERS = {
    "claude": {"label": "Claude (Anthropic)", "base_url": "",
               "model_id": "claude-opus-5-5", "auth_mode": ""},
    "deepseek": {"label": "DeepSeek", "base_url": "https://api.deepseek.com/anthropic",
                 "model_id": "deepseek-v4-pro", "auth_mode": "deepseek"},
}

GREEN, RED, BLUE, MUTED = "#4ADE80", "#F87171", "#6CB6FF", "#85858B"


def eye_icon(slashed):
    """A small eye (key hidden) or a crossed-out eye (key visible), drawn so no icon font is needed."""
    size = 20
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing)
    pen = QPen(QColor(MUTED), 1.6)
    pen.setCapStyle(Qt.RoundCap)
    painter.setPen(pen)
    outline = QPainterPath()
    outline.moveTo(2, 10)
    outline.quadTo(10, 1, 18, 10)
    outline.quadTo(10, 19, 2, 10)
    painter.drawPath(outline)
    painter.drawEllipse(QPointF(10, 10), 2.8, 2.8)
    if slashed:
        painter.drawLine(QPointF(3.5, 17), QPointF(16.5, 3))
    painter.end()
    return QIcon(pixmap)


class ConnectWorker(QThread):
    """Verifies credentials with a 1-token request, off the UI thread."""
    done = pyqtSignal(bool, str)

    def __init__(self, provider, cfg):
        super().__init__()
        self.provider = provider
        self.cfg = cfg

    def run(self):
        try:
            if not self.cfg.get("api_key"):
                raise ValueError("Enter an API key first.")
            if not self.cfg.get("model_id"):
                raise ValueError("Enter a model ID.")
            if self.provider in ("claude", "deepseek"):
                import anthropic  # pip install anthropic
                # Fail fast on a wrong URL instead of waiting on the SDK's long defaults.
                kwargs = {"api_key": self.cfg["api_key"], "timeout": 20.0, "max_retries": 1}
                if self.cfg.get("base_url"):
                    kwargs["base_url"] = self.cfg["base_url"]
                reply = anthropic.Anthropic(**kwargs).messages.create(
                    model=self.cfg["model_id"], max_tokens=8,
                    messages=[{"role": "user", "content": "ping"}])
                self.done.emit(True, f"Model: {reply.model}")
        except ImportError as e:
            self.done.emit(False, f"Missing package '{e.name}'. Install it with pip, then retry.")
        except Exception as e:
            self.done.emit(False, str(e))


class ApiConnectorPage(QWidget):
    connected = pyqtSignal(str, str)  # provider key, display label
    disconnected = pyqtSignal()
    connect_failed = pyqtSignal(str)  # the key was tried and rejected

    def __init__(self):
        super().__init__()
        self.settings = {k: {"api_key": "", "base_url": p["base_url"],
                             "model_id": p["model_id"], "auth_mode": p["auth_mode"]}
                         for k, p in PROVIDERS.items()}
        self._current = "claude"
        self.connected_provider = None
        # Providers whose key was verified this session. Switching providers
        # keeps the other provider's key in memory (see settings), so Fix can
        # use Claude even while DeepSeek is the connected scan provider.
        self.verified_providers = set()
        self._worker = None
        self._busy = False  # True while a connection check is running

        title = QLabel("API settings")
        title.setObjectName("title")
        subtitle = QLabel("Connect VulnHunter to an AI model with your own API key.")
        subtitle.setStyleSheet(f"color: {MUTED};")
        self.title_label = title
        self.subtitle_label = subtitle

        self.provider_box = QComboBox()
        for key, p in PROVIDERS.items():
            self.provider_box.addItem(p["label"], key)
        self.provider_box.currentIndexChanged.connect(self._on_provider_changed)

        self.api_key = QLineEdit()
        self.api_key.setEchoMode(QLineEdit.Password)
        self.api_key.setPlaceholderText("Paste your API key")
        self.api_key.returnPressed.connect(self.connect_clicked)
        # An eye inside the field shows or hides the key.
        self.show_key = self.api_key.addAction(eye_icon(False), QLineEdit.TrailingPosition)
        self.show_key.setCheckable(True)
        self.show_key.setToolTip("Show the key")
        self.show_key.toggled.connect(self._on_show_key_toggled)
        key_row = QHBoxLayout()
        key_row.addWidget(self.api_key, 1)

        self.model_id = QLineEdit()
        self.base_url = QLineEdit()
        self.base_url.setPlaceholderText("Leave blank for the provider default")
        self.auth_mode = QLineEdit()
        self.auth_label = QLabel("Auth mode")

        # Advanced fields stay hidden until asked for.
        self.advanced_toggle = QCheckBox("Advanced settings")
        self.advanced_toggle.toggled.connect(self._apply_advanced_visibility)
        self.base_label = QLabel("Base URL")

        form = QFormLayout()
        form.setHorizontalSpacing(16)
        form.setVerticalSpacing(12)
        form.addRow("Provider", self.provider_box)
        form.addRow("API key", key_row)
        self.model_label = QLabel("Model ID")
        form.addRow(self.model_label, self.model_id)
        form.addRow(self.base_label, self.base_url)
        form.addRow(self.auth_label, self.auth_mode)

        self.connect_btn = QPushButton("Connect")
        self.connect_btn.setObjectName("primary")
        self.connect_btn.clicked.connect(self.connect_clicked)
        self.disconnect_btn = QPushButton("Disconnect")
        self.disconnect_btn.clicked.connect(self.disconnect_clicked)
        buttons = QHBoxLayout()
        buttons.setSpacing(10)
        buttons.addWidget(self.connect_btn)
        buttons.addWidget(self.disconnect_btn)
        buttons.addStretch()

        self.status = QLabel("")
        self.status.setWordWrap(True)
        note = QLabel("Your key stays in memory for this session only and is never saved to disk.")
        note.setWordWrap(True)
        note.setStyleSheet(f"color: {MUTED}; font-size: 12px;")

        card = QFrame()
        card.setObjectName("card")
        card.setMaximumWidth(1400)
        card.setMaximumHeight(1500)
        cl = QVBoxLayout(card)
        cl.setContentsMargins(20, 20, 20, 20)
        cl.setSpacing(16)
        heading = QLabel("Connection")
        heading.setFont(QFont("Segoe UI", 12, QFont.DemiBold))
        cl.addWidget(heading)
        cl.addLayout(form)
        cl.addWidget(self.advanced_toggle)
        cl.addLayout(buttons)
        cl.addWidget(self.status)
        cl.addWidget(note)

        layout = QVBoxLayout(self)
        self._outer_layout = layout
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(16)
        layout.addWidget(title)
        layout.addWidget(subtitle)
        layout.addWidget(card)
        layout.addStretch()

        self._load_form("claude")
        self._refresh_state()

    def _on_show_key_toggled(self, on):
        self.api_key.setEchoMode(QLineEdit.Normal if on else QLineEdit.Password)
        self.show_key.setIcon(eye_icon(on))
        self.show_key.setToolTip("Hide the key" if on else "Show the key")

    def set_compact(self, compact):
        """Compact (inside the popover under the status pill): no title or subtitle, no outer margin."""
        self.title_label.setVisible(not compact)
        self.subtitle_label.setVisible(not compact)
        margin = 0 if compact else 24
        self._outer_layout.setContentsMargins(margin, margin, margin, margin)

    # ---- form <-> settings
    def _form_values(self):
        return {"api_key": self.api_key.text().strip(), "base_url": self.base_url.text().strip(),
                "model_id": self.model_id.text().strip(), "auth_mode": self.auth_mode.text().strip()}

    def _load_form(self, provider):
        cfg = self.settings[provider]
        self.api_key.setText(cfg["api_key"])
        self.base_url.setText(cfg["base_url"])
        self.model_id.setText(cfg["model_id"])
        self.auth_mode.setText(cfg["auth_mode"])
        self._apply_advanced_visibility()

    def _apply_advanced_visibility(self):
        show = self.advanced_toggle.isChecked()
        for w in (self.base_label, self.base_url):
            w.setVisible(show)
        # For Claude and DeepSeek this model only checks the key; scans use the model picked on the scan page.
        check_only = self._current in ("claude", "deepseek")
        self.model_label.setText("Key check model" if check_only else "Model ID")
        self.model_id.setToolTip("Used only to check the key. Scans use the model picked on the scan page."
                                 if check_only else "")
        for w in (self.model_label, self.model_id):
            w.setVisible(show or not check_only)
        show_auth = show and self._current == "deepseek"
        for w in (self.auth_label, self.auth_mode):
            w.setVisible(show_auth)

    def _on_provider_changed(self):
        self.settings[self._current] = self._form_values()
        self._current = self.provider_box.currentData()
        self._load_form(self._current)
        self._refresh_state()

    # ---- status
    def _say(self, text, color=None):
        self.status.setStyleSheet(f"color: {color};" if color else "")
        self.status.setText(text)

    def _refresh_state(self):
        is_connected = self.connected_provider == self._current
        self.connect_btn.setEnabled(not self._busy)
        self.disconnect_btn.setEnabled(is_connected and not self._busy)
        self.connect_btn.setText("Reconnect" if is_connected else "Connect")
        if self._busy:
            return  # keep the "Connecting..." message
        if is_connected:
            self._say(f"● Connected to {PROVIDERS[self._current]['label']}", GREEN)
        elif self.connected_provider:
            self._say(f"Currently connected to {PROVIDERS[self.connected_provider]['label']}. "
                      f"Press Connect to switch to {PROVIDERS[self._current]['label']}.", MUTED)
        else:
            self._say("Not connected.", MUTED)

    # ---- actions
    def connect_clicked(self):
        if self._busy:
            return
        self.settings[self._current] = self._form_values()
        self._busy = True
        self.connect_btn.setEnabled(False)
        self.disconnect_btn.setEnabled(False)  # an in-flight check must not outlive a Disconnect
        self._say("Connecting...", BLUE)
        self._worker = ConnectWorker(self._current, dict(self.settings[self._current]))
        self._worker.done.connect(self._on_connect_done)
        self._worker.start()

    def _on_connect_done(self, ok, message):
        self._busy = False
        # The provider that was actually checked, which may differ from the one selected now.
        verified = self._worker.provider if self._worker is not None else self._current
        if ok:
            self.verified_providers.add(verified)
            self.connected_provider = verified
            self._refresh_state()
            if verified == self._current:
                self.status.setText(self.status.text() + f"   ({message})")
            self.connected.emit(verified, PROVIDERS[verified]["label"])
        else:
            self.verified_providers.discard(verified)
            self._refresh_state()
            prefix = "" if verified == self._current else f" to {PROVIDERS[verified]['label']}"
            self._say(f"Could not connect{prefix}: {message}", RED)
            self.connect_failed.emit(message)

    def disconnect_clicked(self):
        self.settings[self._current]["api_key"] = ""
        self.api_key.clear()
        self.verified_providers.discard(self._current)
        if self.connected_provider == self._current:
            self.connected_provider = None
            self.disconnected.emit()
        self._refresh_state()

    def shutdown(self):
        """Wait briefly for an in-flight check. Call from the main window's closeEvent so the
        app never exits with 'QThread: Destroyed while thread is still running'."""
        if self._worker is not None and self._worker.isRunning():
            self._worker.wait(3000)

    # ---- used by the scan page
    def get_settings(self, provider):
        """Saved settings for 'claude' or 'deepseek' (includes unsaved edits on screen)."""
        if provider == self._current:
            self.settings[provider] = self._form_values()
        return dict(self.settings.get(provider, {}))

    def get_verified_settings(self, provider):
        """Settings for a provider whose key was verified this session, or {}.

        Unlike get_settings, this does not hand out a key that was only typed
        and never verified, and it works even when another provider is the
        currently connected one: switching providers keeps both keys in
        memory, so Fix can use Claude while DeepSeek stays connected.
        """
        if provider in self.verified_providers:
            return self.get_settings(provider)
        return {}
