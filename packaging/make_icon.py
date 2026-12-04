"""Draws Sextant's icon (an arc and its two arms, like the instrument) into sextant/data/sextant.ico."""
import os
import sys

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QBrush, QColor, QGuiApplication, QImage, QPainter, QPainterPath, QPen

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def draw(size: int) -> QImage:
    img = QImage(size, size, QImage.Format_ARGB32)
    img.fill(Qt.transparent)
    p = QPainter(img)
    p.setRenderHint(QPainter.Antialiasing)
    s = size / 64.0
    p.setBrush(QBrush(QColor("#1f3a68")))
    p.setPen(Qt.NoPen)
    p.drawRoundedRect(QRectF(2 * s, 2 * s, 60 * s, 60 * s), 12 * s, 12 * s)
    apex = QPointF(32 * s, 12 * s)
    pen = QPen(QColor("#f2c14e"), max(1.5, 4.5 * s), Qt.SolidLine, Qt.RoundCap)
    p.setPen(pen)
    p.drawLine(apex, QPointF(13 * s, 48 * s))
    p.drawLine(apex, QPointF(51 * s, 48 * s))
    arc = QPainterPath()
    rect = QRectF(32 * s - 40 * s, 12 * s - 40 * s, 80 * s, 80 * s)
    arc.arcMoveTo(rect, 242)
    arc.arcTo(rect, 242, 56)
    p.setBrush(Qt.NoBrush)
    p.drawPath(arc)
    p.setPen(QPen(QColor("#ffffff"), max(1.0, 3 * s), Qt.SolidLine, Qt.RoundCap))
    p.drawLine(apex, QPointF(40 * s, 50 * s))
    p.setBrush(QBrush(QColor("#ffffff")))
    p.setPen(Qt.NoPen)
    p.drawEllipse(apex, 3.5 * s, 3.5 * s)
    p.end()
    return img


def main():
    QGuiApplication(sys.argv)
    out = os.path.join(ROOT, "sextant", "data", "sextant.ico")
    # an ICO file of PNG images, one per size Windows asks for
    from PySide6.QtCore import QBuffer, QByteArray, QIODevice
    images = []
    for size in (16, 24, 32, 48, 64, 128, 256):
        data = QByteArray()
        buf = QBuffer(data)
        buf.open(QIODevice.WriteOnly)
        draw(size).save(buf, "PNG")
        images.append((size, bytes(data)))
    import struct
    head = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries = b""
    for size, png in images:
        entries += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(png), offset)
        offset += len(png)
    with open(out, "wb") as f:
        f.write(head + entries + b"".join(png for _, png in images))
    draw(256).save(os.path.join(ROOT, "sextant", "data", "sextant.png"), "PNG")
    print(out)


if __name__ == "__main__":
    main()
