"""Draw a subdued network of nodes and animated connection pulses."""

from math import pi, sin

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QPaintEvent, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QFrame

NODES = (
    (0.01, 0.25), (0.10, 0.56), (0.15, 0.90), (0.19, 0.17),
    (0.29, 0.47), (0.32, 0.79), (0.39, 0.11), (0.43, 0.64),
    (0.51, 0.93), (0.53, 0.31), (0.61, 0.57), (0.65, 0.13),
    (0.69, 0.84), (0.76, 0.35), (0.82, 0.65), (0.85, 0.12),
    (0.94, 0.38), (0.98, 0.76), (0.89, 0.94), (0.99, 0.07),
)
CONNECTIONS = (
    (0, 1), (0, 3), (1, 2), (1, 3), (1, 4), (2, 5),
    (3, 4), (3, 6), (4, 5), (4, 6), (4, 7), (5, 7),
    (5, 8), (6, 9), (7, 8), (7, 9), (7, 10), (8, 12),
    (9, 10), (9, 11), (9, 13), (10, 12), (10, 13), (10, 14),
    (11, 13), (11, 15), (12, 14), (12, 18), (13, 15), (13, 16),
    (14, 16), (14, 17), (14, 18), (15, 16), (15, 19), (16, 17),
    (16, 19), (17, 18),
)


def paint_network(painter: QPainter, bounds: QRectF, seconds: float, intensity: float) -> None:
    points = tuple(QPointF(bounds.left() + x * bounds.width(),
                           bounds.top() + y * bounds.height()) for x, y in NODES)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(QPen(QColor(95, 152, 230, round(43 * intensity)), 1))
    for start, end in CONNECTIONS:
        painter.drawLine(points[start], points[end])

    painter.setPen(Qt.PenStyle.NoPen)
    for index, point in enumerate(points):
        glow = (1 + sin(seconds * 1.2 + index * 0.9)) / 2
        painter.setBrush(QColor(114, 183, 255, round((38 + 26 * glow) * intensity)))
        painter.drawEllipse(point, 1.8, 1.8)

    for index, (start, end) in enumerate(CONNECTIONS[::5]):
        progress = (seconds * (0.14 + index % 3 * 0.024) + index * 0.37) % 1
        point = points[start] + (points[end] - points[start]) * progress
        glow = sin(pi * progress)
        painter.setBrush(QColor(111, 205, 255, round(21 * glow * intensity)))
        painter.drawEllipse(point, 4.2, 4.2)
        painter.setBrush(QColor(143, 216, 255, round(105 * glow * intensity)))
        painter.drawEllipse(point, 1.7, 1.7)


class NetworkPanel(QFrame):
    """Paint the network on top of the welcome card's styled background."""

    def __init__(self) -> None:
        super().__init__()
        self._time = 0.0
        self.setObjectName("welcome")

    def set_time(self, seconds: float) -> None:
        self._time = seconds
        self.update()

    def paintEvent(self, event: QPaintEvent) -> None:
        super().paintEvent(event)
        with QPainter(self) as painter:
            clip = QPainterPath()
            clip.addRoundedRect(QRectF(self.rect()).adjusted(1, 1, -1, -1), 12, 12)
            painter.setClipPath(clip)
            bounds = QRectF(self.rect()).adjusted(self.width() * 0.30, 1, -1, -1)
            paint_network(painter, bounds, self._time, intensity=0.95)
