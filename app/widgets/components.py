"""Shared components for consistent page layouts."""

from PySide6.QtCore import QSize, Qt
from PySide6.QtWidgets import QFrame, QLabel, QPushButton, QVBoxLayout, QWidget

from app.widgets.icons import make_icon


def label(text: str, style: str, wrap: bool = False) -> QLabel:
    widget = QLabel(text)
    widget.setObjectName(style)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    widget.setWordWrap(wrap)
    return widget


def panel() -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setObjectName("panel")
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(19, 17, 19, 17)
    layout.setSpacing(10)
    return frame, layout


def glyph(icon: str, color: str, background: str, size: int = 34) -> QLabel:
    widget = QLabel()
    widget.setFixedSize(size, size)
    widget.setAlignment(Qt.AlignmentFlag.AlignCenter)
    widget.setStyleSheet(f"background: {background}; border-radius: 9px;")
    widget.setPixmap(make_icon(icon, color).pixmap(QSize(20, 20), 2))
    return widget


def action(text: str, primary: bool = True) -> QPushButton:
    widget = QPushButton(text)
    widget.setObjectName("primary" if primary else "secondary")
    widget.setCursor(Qt.CursorShape.PointingHandCursor)
    widget.setIcon(make_icon("plus", "#ffffff" if primary else "#a9c8ff", 16))
    return widget


def page_intro(layout: QVBoxLayout, title: str, description: str) -> None:
    heading = QWidget()
    heading_layout = QVBoxLayout(heading)
    heading_layout.setContentsMargins(0, 0, 0, 0)
    heading_layout.setSpacing(5)
    heading_layout.addWidget(label(title, "pageTitle"))
    heading_layout.addWidget(label(description, "muted", wrap=True))
    layout.addWidget(heading)
