"""The views of Sextant's window: listing, graph, pseudocode, hex, and filterable tables."""
from __future__ import annotations

import re

from PySide6.QtCore import QAbstractListModel, QModelIndex, QPointF, QRectF, QSize, QSortFilterProxyModel, Qt, Signal
from PySide6.QtGui import (QBrush, QColor, QFont, QFontDatabase, QPainter, QPainterPath, QPen, QStandardItem,
                           QStandardItemModel, QSyntaxHighlighter, QTextCharFormat, QTextCursor)
from PySide6.QtWidgets import (QAbstractItemView, QGraphicsPathItem, QGraphicsRectItem, QGraphicsScene,
                               QGraphicsSimpleTextItem, QGraphicsView, QHeaderView, QLineEdit, QListView, QPlainTextEdit,
                               QStyledItemDelegate, QTableView, QVBoxLayout, QWidget)

from .layout import layout

WORD = re.compile(r"[A-Za-z_$@?.][\w$@?.]*|0x[0-9A-Fa-f]+|[0-9A-Fa-f]{6,}")


def mono(size=10) -> QFont:
    f = QFontDatabase.systemFont(QFontDatabase.FixedFont)
    f.setPointSize(size)
    return f


COLORS = {
    "segment": "#7a7a7a", "blank": "#000000", "comment": "#7a7a7a", "function": "#1f5fbf", "label": "#1f5fbf",
    "insn": "#000080", "string": "#008000", "pointer": "#6a3d9a", "bytes": "#8b4513", "uninit": "#8b4513",
}


# ----------------------------------------------------------------------------------------------- listing ---
class ListingModel(QAbstractListModel):
    def __init__(self, program):
        super().__init__()
        self.program = program
        self.listing = program.listing()
        self._cache: dict[int, str] = {}
        self.marks: dict[int, str] = {}       # address -> background colour (breakpoints, the debugger's position)

    def set_marks(self, marks: dict[int, str]):
        self.marks = marks
        if self.listing.rows:
            self.dataChanged.emit(self.index(0), self.index(len(self.listing.rows) - 1), [Qt.BackgroundRole])

    def reload(self):
        self.beginResetModel()
        self.listing = self.program.listing()
        self._cache.clear()
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.listing.rows)

    def text(self, i: int) -> str:
        t = self._cache.get(i)
        if t is None:
            t = self.listing.text(self.listing.rows[i])
            if len(self._cache) > 20000:
                self._cache.clear()
            self._cache[i] = t
        return t

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid():
            return None
        row = self.listing.rows[index.row()]
        if role == Qt.DisplayRole:
            return self.text(index.row())
        if role == Qt.ForegroundRole:
            return QBrush(QColor(COLORS.get(row.kind, "#000000")))
        if role == Qt.BackgroundRole and self.marks and row.kind in ("insn", "typed", "struct", "array", "bytes",
                                                                    "string", "pointer"):
            color = self.marks.get(row.address)
            if color:
                return QBrush(QColor(color))
        return None


class LineDelegate(QStyledItemDelegate):
    """rows as high as a line of the font (styles pad list items)"""

    def sizeHint(self, option, index):
        size = super().sizeHint(option, index)
        return QSize(size.width(), option.fontMetrics.height() + 2)

    def paint(self, painter, option, index):
        # the model's background (breakpoints, the debugger's position): style sheets would hide it
        brush = index.data(Qt.BackgroundRole)
        if brush is not None:
            painter.fillRect(option.rect, brush)
        super().paint(painter, option, index)


class ListingView(QListView):
    """IDA's text view: double-click a name to follow it"""
    navigate = Signal(object)              # follow an address
    addressChanged = Signal(object)

    def __init__(self, program):
        super().__init__()
        self.program = program
        self.model_ = ListingModel(program)
        self.setModel(self.model_)
        self.setFont(mono())
        self.setUniformItemSizes(True)
        self.setSelectionMode(QAbstractItemView.SingleSelection)
        self.selectionModel().currentChanged.connect(self._current)
        self.setStyleSheet("QListView { background: #ffffff; } QListView::item { padding: 0px; margin: 0px; border: 0px; } "
                           "QListView::item:selected { background: #c8d8f0; color: black; }")
        self.setSpacing(0)
        self.setItemDelegate(LineDelegate(self))

    def set_marks(self, marks: dict[int, str]):
        self.model_.set_marks(marks)

    def reload(self):
        a = self.current_address()
        self.model_.reload()
        self.selectionModel().currentChanged.connect(self._current)
        if a is not None:
            self.goto(a)

    def _current(self, cur, _prev):
        if cur.isValid():
            self.addressChanged.emit(self.model_.listing.rows[cur.row()].address)

    def current_address(self) -> int | None:
        i = self.currentIndex()
        return self.model_.listing.rows[i.row()].address if i.isValid() else None

    def goto(self, address: int):
        i = self.model_.listing.row_of(address)
        idx = self.model_.index(i)
        self.setCurrentIndex(idx)
        self.scrollTo(idx, QAbstractItemView.PositionAtCenter)

    def word_at(self, pos) -> str | None:
        idx = self.indexAt(pos)
        if not idx.isValid():
            return None
        text = self.model_.text(idx.row())
        col = int(pos.x() / max(1, self.fontMetrics().horizontalAdvance("M")))
        for m in WORD.finditer(text):
            if m.start() <= col < m.end():
                return m.group()
        return None

    def selected_word(self) -> str | None:
        pos = self.viewport().mapFromGlobal(self.cursor().pos())
        return self.word_at(pos)

    def mouseDoubleClickEvent(self, e):
        w = self.word_at(e.position().toPoint())
        a = resolve(self.program, w) if w else None
        if a is not None:
            self.navigate.emit(a)
        else:
            super().mouseDoubleClickEvent(e)


def resolve(program, word: str) -> int | None:
    """the address a word names: a name, or a hex number inside the image"""
    if not word:
        return None
    a = program.address_of(word)
    if a is not None:
        return a
    m = re.fullmatch(r"(?:sub|loc|unk|off|byte|word|dword|qword)_([0-9A-Fa-f]+)", word)
    if m:
        return int(m.group(1), 16)
    try:
        v = int(word, 16)
        if program.binary.is_mapped(v):
            return v
    except ValueError:
        pass
    return None


# ------------------------------------------------------------------------------------------------- graph ---
class GraphView(QGraphicsView):
    """the basic blocks of a function and their control flow"""
    navigate = Signal(object)

    def __init__(self, program):
        super().__init__()
        self.program = program
        self.scene_ = QGraphicsScene(self)
        self.setScene(self.scene_)
        self.setRenderHint(QPainter.Antialiasing)
        self.setDragMode(QGraphicsView.ScrollHandDrag)
        self.setBackgroundBrush(QColor("#f4f6fa"))
        self.function = None
        self.boxes: dict[int, QGraphicsRectItem] = {}

    def wheelEvent(self, e):
        if e.modifiers() & Qt.ControlModifier:
            f = 1.15 if e.angleDelta().y() > 0 else 1 / 1.15
            self.scale(f, f)
        else:
            super().wheelEvent(e)

    def show_function(self, f, current: int | None = None, block_colors: dict | None = None):
        """the graph of function f (current: the block to highlight; block_colors: block start -> colour)"""
        self.scene_.clear()
        self.boxes = {}
        self.function = f
        if f is None or not f.blocks:
            self.scene_.addSimpleText("(no function here)")
            return
        p = self.program
        L = p.listing()
        font = mono(9)
        # boxes
        sizes = {}
        texts = {}
        fm_w = 7.2
        for n, blk in f.blocks.items():
            lines = []
            name = p.name_of(n)
            if name:
                lines.append(f"{name}:")
            for a in blk.insns:
                insn = p.analysis.insns.get(a)
                if insn:
                    lines.append(f"{a:x}  {insn.mnemonic} {L.operands(insn)}")
            texts[n] = "\n".join(lines)
            w = max(len(x) for x in lines) * fm_w + 16
            h = len(lines) * 14 + 12
            sizes[n] = (w, h)
        edges = [(n, s) for n, blk in f.blocks.items() for s in blk.succs if s in f.blocks]
        pos, routes = layout(sizes, edges, f.start)
        for n, (x, yy) in pos.items():
            w, h = sizes[n]
            box = self.scene_.addRect(QRectF(x, yy, w, h), QPen(QColor("#5470a0")),
                                      QBrush(QColor((block_colors or {}).get(n) or (
                                          "#fff7c2" if current is not None and f.blocks[n].start <= current < f.blocks[n].end
                                          else "#ffffff"))))
            box.setData(0, n)
            box.setZValue(1)
            t = QGraphicsSimpleTextItem(texts[n], box)
            t.setFont(font)
            t.setPos(x + 8, yy + 6)
            self.boxes[n] = box
        for n, s, pts in routes:
            blk = f.blocks[n]
            last = p.analysis.insns.get(blk.insns[-1]) if blk.insns else None
            if last is not None and (last.kind == "cjump" or last.conditional) and len(blk.succs) > 1:
                color = "#2e8b57" if s in last.targets else "#c0392b"
            else:
                color = "#3060c0"
            path = QPainterPath(QPointF(*pts[0]))
            for pt in pts[1:]:
                path.lineTo(QPointF(*pt))
            item = QGraphicsPathItem(path)
            item.setPen(QPen(QColor(color), 1.4))
            self.scene_.addItem(item)
            # the arrow head along the last segment
            (x1, y1), (x2, y2) = pts[-2], pts[-1]
            dx, dy = x2 - x1, y2 - y1
            norm = max((dx * dx + dy * dy) ** 0.5, 1e-6)
            ux, uy = dx / norm, dy / norm
            arrow = QPainterPath(QPointF(x2, y2))
            arrow.lineTo(x2 - 9 * ux - 4.5 * uy, y2 - 9 * uy + 4.5 * ux)
            arrow.lineTo(x2 - 9 * ux + 4.5 * uy, y2 - 9 * uy - 4.5 * ux)
            arrow.closeSubpath()
            head = self.scene_.addPath(arrow, QPen(QColor(color)), QBrush(QColor(color)))
            head.setZValue(2)
        self.setSceneRect(self.scene_.itemsBoundingRect().adjusted(-60, -60, 60, 60))
        if current is not None:
            for n, box in self.boxes.items():
                blk = f.blocks[n]
                if blk.start <= current < blk.end:
                    self.centerOn(box)
                    break
        else:
            self.centerOn(self.boxes[f.start])

    def mouseDoubleClickEvent(self, e):
        item = self.itemAt(e.position().toPoint())
        while item is not None and item.data(0) is None:
            item = item.parentItem()
        if item is not None:
            self.navigate.emit(item.data(0))


# ---------------------------------------------------------------------------------------------- pseudocode ---
class CHighlighter(QSyntaxHighlighter):
    KEYWORDS = r"\b(if|else|while|for|do|return|break|continue|goto|switch|case|default|struct|union|typedef|sizeof)\b"
    TYPES = (r"\b(void|bool|char|short|int|long|longlong|float|double|byte|sbyte|ushort|uint|ulonglong|undefined\d*|"
             r"code|wchar16|wchar32|unkint\d+|unkuint\d+|float10|float16)\b")

    def __init__(self, doc):
        super().__init__(doc)

        def fmt(color, bold=False):
            f = QTextCharFormat()
            f.setForeground(QColor(color))
            if bold:
                f.setFontWeight(QFont.Bold)
            return f
        self.rules = [(re.compile(self.KEYWORDS), fmt("#0000c0", True)), (re.compile(self.TYPES), fmt("#008080")),
                      (re.compile(r"\b0x[0-9a-fA-F]+\b|\b\d+\b"), fmt("#a05000")),
                      (re.compile(r"\b\w+(?=\()"), fmt("#6a1b9a")),
                      (re.compile(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\''), fmt("#008000")),
                      (re.compile(r"/\*.*?\*/|//.*$"), fmt("#7a7a7a"))]

    def highlightBlock(self, text):
        for rx, f in self.rules:
            for m in rx.finditer(text):
                self.setFormat(m.start(), m.end() - m.start(), f)


class PseudocodeView(QPlainTextEdit):
    navigate = Signal(object)

    def __init__(self, program):
        super().__init__()
        self.program = program
        self.setReadOnly(True)
        self.setFont(mono())
        self.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.highlighter = CHighlighter(self.document())
        self.address = None

    def show_code(self, address: int, text: str):
        self.address = address
        self.setPlainText(text)

    def word_under_cursor(self) -> str:
        c = self.textCursor()
        c.select(QTextCursor.WordUnderCursor)
        return c.selectedText()

    def mouseDoubleClickEvent(self, e):
        super().mouseDoubleClickEvent(e)
        w = self.word_under_cursor()
        a = resolve(self.program, w)
        if a is None:
            m = re.fullmatch(r"(?:FUN|DAT|LAB|sub|func_0x|PTR_)_?([0-9a-fA-F]+)", w) or re.search(r"Ram([0-9a-fA-F]{6,})$", w)
            if m:
                a = int(m.group(1), 16)
        if a is not None and self.program.binary.is_mapped(a):
            self.navigate.emit(a)


# --------------------------------------------------------------------------------------------------- hex ---
class HexView(QPlainTextEdit):
    WINDOW = 0x2000

    def __init__(self, program):
        super().__init__()
        self.program = program
        self.setReadOnly(True)
        self.setFont(mono())
        self.setLineWrapMode(QPlainTextEdit.NoWrap)

    def goto(self, address: int):
        p = self.program
        seg = p.binary.segment_at(address)
        if not seg:
            return
        start = max(seg.start, (address - self.WINDOW // 2) & ~0xF)
        end = min(seg.end, start + self.WINDOW)
        lines = []
        cursor_line = 0
        for a in range(start, end, 16):
            data = p.read(a, min(16, end - a))
            text = "".join(chr(c) if 0x20 <= c < 0x7F else "." for c in data)
            lines.append(f"{seg.name}:{a:0{max(8, p.binary.bits // 4)}X}  {data[:8].hex(' '):<23}  {data[8:].hex(' '):<23}  {text}")
            if a <= address < a + 16:
                cursor_line = len(lines) - 1
        self.setPlainText("\n".join(lines))
        block = self.document().findBlockByNumber(cursor_line)
        c = self.textCursor()
        c.setPosition(block.position())
        self.setTextCursor(c)
        self.centerCursor()


# ------------------------------------------------------------------------------------------------ tables ---
class Table(QWidget):
    """a table with a filter line; activated(address) on double-click"""
    activated = Signal(object)

    def __init__(self, headers: list[str]):
        super().__init__()
        self.model_ = QStandardItemModel(0, len(headers))
        self.model_.setHorizontalHeaderLabels(headers)
        self.proxy = QSortFilterProxyModel()
        self.proxy.setSourceModel(self.model_)
        self.proxy.setFilterCaseSensitivity(Qt.CaseInsensitive)
        self.proxy.setFilterKeyColumn(-1)
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("filter")
        self.filter.textChanged.connect(self.proxy.setFilterFixedString)
        self.view = QTableView()
        self.view.setModel(self.proxy)
        self.view.setSortingEnabled(True)
        self.view.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.view.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.view.verticalHeader().hide()
        self.view.verticalHeader().setSectionResizeMode(QHeaderView.Fixed)
        self.view.verticalHeader().setMinimumSectionSize(12)
        self.view.verticalHeader().setDefaultSectionSize(self.view.fontMetrics().height() + 4)
        self.view.horizontalHeader().setStretchLastSection(True)
        self.view.setWordWrap(False)
        self.view.setFont(mono(9))
        self.view.doubleClicked.connect(self._activated)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(self.filter)
        lay.addWidget(self.view)

    def keep_order(self):
        """rows stay in the order given (registers, stack)"""
        self.view.setSortingEnabled(False)
        self.proxy.sort(-1)

    def set_rows(self, rows: list[tuple[int, list]]):
        self.model_.setRowCount(0)
        for address, cells in rows:
            items = []
            for c in cells:
                it = QStandardItem()
                if isinstance(c, int):
                    it.setData(c, Qt.DisplayRole)
                    it.setText(f"{c:X}")
                else:
                    it.setText(str(c))
                it.setData(address, Qt.UserRole + 1)
                items.append(it)
            self.model_.appendRow(items)
        self.view.resizeColumnsToContents()
        for c in range(self.model_.columnCount() - 1):
            self.view.setColumnWidth(c, min(self.view.columnWidth(c), 260))

    def _activated(self, index):
        a = self.proxy.data(index, Qt.UserRole + 1)
        if a is not None:
            self.activated.emit(int(a))
