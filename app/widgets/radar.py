"""Animated radar illustration for the dashboard welcome panel."""

from math import atan2, cos, degrees, radians, sin

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QConicalGradient, QPaintEvent, QPainter, QPen
from PySide6.QtWidgets import QWidget


class Radar(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self._time = 0.0
        self.setFixedSize(264, 152)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)

    def set_time(self, seconds: float) -> None:
        self._time = seconds
        self.update()

    def paintEvent(self, event: QPaintEvent) -> None:
        center = QPointF(136, 76)
        radius = 67
        with QPainter(self) as painter:
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            for offset in range(-120, 121, 24):
                color = QColor("#274b74")
                color.setAlpha(72 if offset else 125)
                painter.setPen(QPen(color, 1))
                painter.drawLine(QPointF(center.x() + offset, 7),
                                 QPointF(center.x() + offset, 145))
            painter.setPen(QPen(QColor("#254974"), 1))
            for offset in (-48, -24, 0, 24, 48):
                painter.drawLine(QPointF(12, center.y() + offset),
                                 QPointF(250, center.y() + offset))
            for ring in (21, 43, radius):
                painter.drawEllipse(center, ring, ring)

            bearing = (42 - self._time * 51) % 360
            sweep = QConicalGradient(center, bearing)
            sweep.setColorAt(0, QColor(61, 143, 255, 126))
            sweep.setColorAt(0.22, QColor(61, 143, 255, 0))
            sweep.setColorAt(1, QColor(61, 143, 255, 0))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(sweep)
            painter.drawEllipse(QRectF(center.x() - radius, center.y() - radius,
                                       radius * 2, radius * 2))
            angle = radians(bearing)
            painter.setPen(QPen(QColor("#639cff"), 1.3))
            painter.drawLine(center, center + QPointF(radius * cos(angle), -radius * sin(angle)))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor("#7fbbff"))
            painter.drawEllipse(center, 2.7, 2.7)
            for point in (QPointF(175, 37), QPointF(113, 109), QPointF(100, 56)):
                direction = degrees(atan2(center.y() - point.y(), point.x() - center.x()))
                distance = (direction - bearing) % 360
                glow = max(0.0, 1 - distance / 90)
                painter.setBrush(QColor(104, 184, 255, round(55 * glow)))
                painter.drawEllipse(point, 3 + 4 * glow, 3 + 4 * glow)
                painter.setBrush(QColor(139, 204, 255, round(128 + 127 * glow)))
                painter.drawEllipse(point, 2.5, 2.5)
