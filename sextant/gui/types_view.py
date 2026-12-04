"""The project's types: the C declarations, editable, and the layout of each structure."""
from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QHBoxLayout, QLabel, QPlainTextEdit, QPushButton, QSplitter, QVBoxLayout, QWidget)

from .. import typesys
from .views import CHighlighter, mono

EXAMPLE = """// The project's types, in C: struct, union, enum, typedef.
// #pragma pack(n) and __attribute__((packed)) change the layout.
// Apply, then set a type on data (Y on an address) or a function's prototype (Y in a function).
"""


class LocalTypesView(QWidget):
    changed = Signal()

    def __init__(self):
        super().__init__()
        self.program = None
        self.editor = QPlainTextEdit()
        self.editor.setFont(mono(10))
        self.editor.setLineWrapMode(QPlainTextEdit.NoWrap)
        CHighlighter(self.editor.document())
        self.layout_view = QPlainTextEdit(readOnly=True)
        self.layout_view.setFont(mono(9))
        self.layout_view.setLineWrapMode(QPlainTextEdit.NoWrap)
        CHighlighter(self.layout_view.document())
        split = QSplitter(Qt.Horizontal)
        split.addWidget(self.editor)
        split.addWidget(self.layout_view)
        split.setSizes([600, 400])
        self.status = QLabel()
        apply = QPushButton("Apply")
        apply.clicked.connect(self.apply)
        revert = QPushButton("Revert")
        revert.clicked.connect(self.load)
        bar = QHBoxLayout()
        bar.addWidget(self.status, 1)
        bar.addWidget(revert)
        bar.addWidget(apply)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(2, 2, 2, 2)
        lay.addWidget(split, 1)
        lay.addLayout(bar)

    def set_program(self, program):
        self.program = program
        self.load()

    def load(self):
        p = self.program
        if p is None:
            return
        self.editor.setPlainText(p.local_types() or EXAMPLE)
        self.status.setText(f"saved declarations do not parse: {p.types_error}" if p.types_error else "")
        self.show_layouts()

    def show_layouts(self):
        lib = self.program.types
        parts = []
        for t in lib.user_types():
            if isinstance(t, typesys.Struct) and t.complete and not t.anonymous:
                parts.append(t.definition())
            elif isinstance(t, typesys.Enum) and not t.anonymous:
                parts.append(f"enum {t.tag} {{ " + ", ".join(f"{k} = {v}" for k, v in t.values.items())
                             + f" }};    // size {t.size}")
            elif isinstance(t, typesys.Typedef):
                parts.append(f"typedef {t.target.c(t.name)};    // size {t.size:#x}")
        self.layout_view.setPlainText("\n\n".join(parts))

    def apply(self):
        p = self.program
        if p is None:
            return
        try:
            p.set_local_types(self.editor.toPlainText())
        except typesys.CParseError as e:
            self.status.setText(f"error: {e}")
            if e.line:
                block = self.editor.document().findBlockByLineNumber(e.line - 1)
                cursor = self.editor.textCursor()
                cursor.setPosition(block.position())
                self.editor.setTextCursor(cursor)
            return
        self.status.setText(f"{len(p.types.user_types())} type(s)")
        self.show_layouts()
        self.changed.emit()
