"""Small interface icons drawn with Qt so no font or image assets are needed."""

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap


def make_icon(name: str, color: str = "#a8b8d0", size: int = 20) -> QIcon:
    pixmap = QPixmap(size * 2, size * 2)
    pixmap.setDevicePixelRatio(2)
    pixmap.fill(Qt.GlobalColor.transparent)
    with QPainter(pixmap) as painter:
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.scale(size / 24, size / 24)
        painter.setPen(QPen(QColor(color), 1.55, Qt.PenStyle.SolidLine,
                            Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))

        def line(*points: tuple[float, float]) -> None:
            path = QPainterPath(QPointF(*points[0]))
            for point in points[1:]:
                path.lineTo(*point)
            painter.drawPath(path)

        def box(x: float, y: float, width: float, height: float) -> None:
            painter.drawRoundedRect(QRectF(x, y, width, height), 1.3, 1.3)

        match name:
            case "grid":
                for x in (4, 13):
                    for y in (4, 13):
                        box(x, y, 7, 7)
            case "shield":
                line((12, 3), (20, 6), (20, 12), (18, 16), (12, 21),
                     (6, 16), (4, 12), (4, 6), (12, 3))
                line((8.7, 11.8), (11, 14.1), (15.4, 9.6))
            case "scan":
                painter.drawEllipse(QRectF(5, 5, 14, 14))
                painter.drawEllipse(QRectF(10, 10, 4, 4))
                line((12, 2.5), (12, 7))
                line((12, 17), (12, 21.5))
                line((2.5, 12), (7, 12))
                line((17, 12), (21.5, 12))
            case "results":
                box(4, 5, 16, 14)
                line((8, 14), (8, 15))
                line((12, 10), (12, 15))
                line((16, 12), (16, 15))
            case "history":
                painter.drawEllipse(QRectF(4, 4, 16, 16))
                line((12, 7.5), (12, 12), (15.5, 14))
            case "findings":
                line((12, 4), (21, 19), (3, 19), (12, 4))
                line((12, 9), (12, 13))
                painter.drawPoint(QPointF(12, 16))
            case "reports":
                line((6, 4), (14, 4), (18, 8), (18, 20), (6, 20), (6, 4))
                line((14, 4), (14, 8), (18, 8))
                line((9, 12), (15, 12))
                line((9, 16), (15, 16))
            case "settings":
                for y, x in ((6, 9), (12, 15), (18, 11)):
                    line((4, y), (x - 2, y))
                    painter.drawEllipse(QRectF(x - 2, y - 2, 4, 4))
                    line((x + 2, y), (20, y))
            case "ports":
                box(4, 5, 16, 6)
                box(4, 13, 16, 6)
                painter.drawPoint(QPointF(7.5, 8))
                painter.drawPoint(QPointF(7.5, 16))
                line((13, 8), (17, 8))
                line((13, 16), (17, 16))
            case "plus":
                line((5, 12), (19, 12))
                line((12, 5), (12, 19))
    return QIcon(pixmap)
