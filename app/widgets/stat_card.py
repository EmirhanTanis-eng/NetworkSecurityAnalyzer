"""A reusable dashboard metric card."""

from PySide6.QtWidgets import QHBoxLayout, QWidget

from app.widgets.components import glyph, label, panel


def stat_card(
    title: str, value: int, icon: str, color: str, background: str
) -> QWidget:
    frame, layout = panel()
    layout.setSpacing(8)
    top = QHBoxLayout()
    top.addWidget(glyph(icon, color, background))
    top.addStretch()
    layout.addLayout(top)
    layout.addWidget(label(str(value), "metric"))
    layout.addWidget(label(title, "metricLabel", wrap=True))
    return frame
