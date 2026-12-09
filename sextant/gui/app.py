"""Sextant's main window.

Keys (as in IDA-style tools): G go to, N rename, ; comment, : repeatable comment, X cross-references, P create a
function, Del delete the function, Space listing / graph, F5 pseudocode, Esc back, Ctrl+Enter forward, Alt+T text
search, Alt+B byte search, Y type / prototype (a structure given to a parameter goes to the functions the pointer
goes through), Ctrl+Shift+S recover the structures and arrays of the function's pointer parameters.
"""
from __future__ import annotations

import contextlib
import io
import os
import sys
import traceback

from PySide6.QtCore import QObject, QThread, QTimer, Qt, Signal
from PySide6.QtGui import QAction, QIcon, QKeySequence
from PySide6.QtWidgets import (QApplication, QDockWidget, QFileDialog, QHBoxLayout, QInputDialog, QLabel, QLineEdit,
                               QMainWindow, QMessageBox, QPlainTextEdit, QProgressDialog, QStackedWidget, QTabWidget,
                               QVBoxLayout, QWidget)

from .. import __version__, loader, typesys
from ..program import Program
from .dialogs import XrefsDialog, ask_address, ask_text
from .debug_view import BREAKPOINT_COLOR, IP_COLOR, IP_ON_BREAKPOINT, DebugController
from .types_view import LocalTypesView
from .views import GraphView, HexView, ListingView, PseudocodeView, Table, mono


class Loader(QObject):
    done = Signal(object, str)
    progress = Signal(object)

    def __init__(self, path, db, language, base):
        super().__init__()
        self.args = (path, db, language, base)

    def run(self):
        path, db, language, base = self.args
        try:
            p = Program.open(path, database=db, language=language, base=base, progress=self.progress.emit)
            p.listing()
            self.done.emit(p, "")
        except Exception as e:
            self.done.emit(None, f"{e}\n\n{traceback.format_exc()}")


class Console(QWidget):
    """the output window and a Python line: `program`, `ui` and `sextant` are defined"""

    def __init__(self, window):
        super().__init__()
        self.window = window
        self.out = QPlainTextEdit()
        self.out.setReadOnly(True)
        self.out.setFont(mono(9))
        self.line = QLineEdit()
        self.line.setFont(mono(9))
        self.line.setPlaceholderText("Python")
        self.line.returnPressed.connect(self.run)
        self.ns = {}
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(self.out)
        lay.addWidget(self.line)

    def log(self, text: str):
        self.out.appendPlainText(text.rstrip("\n"))

    def run(self):
        code = self.line.text()
        self.line.clear()
        if not code.strip():
            return
        import sextant
        self.ns.update(program=self.window.program, ui=self.window, sextant=sextant)
        self.log(f">>> {code}")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            try:
                try:
                    r = eval(compile(code, "<console>", "eval"), self.ns)
                    if r is not None:
                        print(repr(r))
                except SyntaxError:
                    exec(compile(code, "<console>", "exec"), self.ns)
            except Exception:
                traceback.print_exc()
        if buf.getvalue():
            self.log(buf.getvalue())
        self.window.refresh()


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.program: Program | None = None
        self.history: list[int] = []
        self.future: list[int] = []
        self.current: int | None = None
        self.setWindowTitle(f"Sextant {__version__}")
        icon = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "sextant.ico")
        if os.path.exists(icon):
            self.setWindowIcon(QIcon(icon))
        self.resize(1500, 920)
        self.console = Console(self)
        self._docks()
        self._actions()
        self.update_debug_actions()
        self.status = QLabel()
        self.statusBar().addWidget(self.status, 1)
        self.setCentralWidget(QLabel("File > Open (Ctrl+O), or drop a file here", alignment=Qt.AlignCenter))
        self.setAcceptDrops(True)

    # ----------------------------------------------------------------------------------------- layout ---
    def _dock(self, title, widget, area):
        d = QDockWidget(title, self)
        d.setObjectName(title)
        d.setWidget(widget)
        self.addDockWidget(area, d)
        return d

    def _docks(self):
        self.functions = Table(["Function name", "Start", "Length"])
        self.strings = Table(["Address", "Type", "String"])
        self.imports = Table(["Address", "Name", "Library"])
        self.exports = Table(["Address", "Name"])
        self.segments = Table(["Name", "Start", "End", "R", "W", "X"])
        for t in (self.functions, self.strings, self.imports, self.exports, self.segments):
            t.activated.connect(self.jump)
        self.d_functions = self._dock("Functions", self.functions, Qt.LeftDockWidgetArea)
        self.d_output = self._dock("Output", self.console, Qt.BottomDockWidgetArea)
        self.d_strings = self._dock("Strings", self.strings, Qt.BottomDockWidgetArea)
        self.d_imports = self._dock("Imports", self.imports, Qt.BottomDockWidgetArea)
        self.d_exports = self._dock("Exports", self.exports, Qt.BottomDockWidgetArea)
        self.d_segments = self._dock("Segments", self.segments, Qt.BottomDockWidgetArea)
        self.local_types = LocalTypesView()
        self.local_types.changed.connect(self.refresh)
        self.d_types = self._dock("Local types", self.local_types, Qt.BottomDockWidgetArea)
        for d in (self.d_strings, self.d_imports, self.d_exports, self.d_segments, self.d_types):
            self.tabifyDockWidget(self.d_output, d)
        # the debugger's panels, on the right
        self.debug = DebugController(self)
        self.d_registers = self._dock("Registers", self.debug.registers, Qt.RightDockWidgetArea)
        self.d_stack = self._dock("Stack", self.debug.stack, Qt.RightDockWidgetArea)
        self.d_modules = self._dock("Modules", self.debug.modules, Qt.RightDockWidgetArea)
        self.d_threads = self._dock("Threads", self.debug.threads, Qt.RightDockWidgetArea)
        self.tabifyDockWidget(self.d_stack, self.d_modules)
        self.tabifyDockWidget(self.d_stack, self.d_threads)
        self.d_stack.raise_()
        for d in (self.d_registers, self.d_stack, self.d_modules, self.d_threads):
            d.hide()
        self.d_output.raise_()
        self.resizeDocks([self.d_functions], [330], Qt.Horizontal)
        self.resizeDocks([self.d_output], [230], Qt.Vertical)

    def _act(self, menu, text, slot, key=None):
        a = QAction(text, self)
        if key:
            a.setShortcut(QKeySequence(key))
            a.setShortcutContext(Qt.ApplicationShortcut)
        a.triggered.connect(slot)
        menu.addAction(a)
        return a

    def _actions(self):
        m = self.menuBar()
        f = m.addMenu("&File")
        self._act(f, "&Open...", self.open_dialog, "Ctrl+O")
        self._act(f, "Open &raw binary...", self.open_raw_dialog)
        self._act(f, "&Run script...", self.run_script, "Alt+F7")
        self._act(f, "&Export listing...", self.export_listing)
        self._act(f, "Compare with a &newer version...", lambda: self.compare(True))
        self._act(f, "Compare with an &older version...", lambda: self.compare(False))
        self._act(f, "Apply Sextant's si&gnatures", self.apply_bundled_signatures)
        self._act(f, "Apply &signatures...", self.apply_signatures)
        self._act(f, "&Download library signatures", self.download_signatures)
        self._act(f, "&Make signatures...", self.make_signatures)
        f.addSeparator()
        self._act(f, "E&xit", self.close, "Alt+X")
        e = m.addMenu("&Edit")
        self._act(e, "&Rename", self.rename, "N")
        self._act(e, "&Comment", self.comment, ";")
        self._act(e, "Repeatable comment", lambda: self.comment("repeat"), ":")
        self._act(e, "Function comment", lambda: self.comment("func"))
        self._act(e, "&Create function", self.create_function, "P")
        self._act(e, "&Delete function", self.delete_function, "Del")
        self._act(e, "Set &type / prototype", self.set_type, "Y")
        self._act(e, "Recover &structures", self.recover_structures, "Ctrl+Shift+S")
        self._act(e, "Undefine data type", self.undefine, "U")
        self._act(e, "&Patch bytes...", self.patch_bytes)
        self._act(e, "&Bookmark", self.bookmark, "Alt+M")
        j = m.addMenu("&Jump")
        self._act(j, "Jump to &address...", self.goto_dialog, "G")
        self._act(j, "&Back", self.back, "Esc")
        self._act(j, "&Forward", self.forward, "Ctrl+Return")
        self._act(j, "&Cross-references", self.xrefs, "X")
        self._act(j, "Jump to &entry point", lambda: self.program and self.jump(self.program.binary.entries[0][0]), "Ctrl+E")
        s = m.addMenu("&Search")
        self._act(s, "&Text...", self.search_text, "Alt+T")
        self._act(s, "&Bytes...", self.search_bytes, "Alt+B")
        v = m.addMenu("&View")
        self._act(v, "Listing / &graph", self.toggle_graph, "Space")
        self._act(v, "&Pseudocode", self.pseudocode, "F5")
        self.a_inline = self._act(v, "&Inline call results", self.toggle_inline)
        self.a_inline.setCheckable(True)
        self.a_inline.setChecked(True)
        self._act(v, "&Hex", lambda: self.tabs and self.tabs.setCurrentIndex(2))
        for d in (self.d_functions, self.d_output, self.d_strings, self.d_imports, self.d_exports, self.d_segments,
                  self.d_types):
            v.addAction(d.toggleViewAction())
        d = m.addMenu("&Debugger")
        self.a_start = self._act(d, "&Start / continue", self._debug_start, "F9")
        self.a_pause = self._act(d, "&Pause", lambda: self.debug.pause())
        self.a_stop = self._act(d, "&Terminate", lambda: self.debug.terminate(), "Ctrl+F2")
        d.addSeparator()
        self.a_into = self._act(d, "Step &into", lambda: self.debug.command("into"), "F7")
        self.a_over = self._act(d, "Step &over", lambda: self.debug.command("over"), "F8")
        self.a_to = self._act(d, "&Run to cursor", lambda: self.debug.run_to_cursor(), "F4")
        d.addSeparator()
        self._act(d, "Toggle &breakpoint", lambda: self.debug.toggle_breakpoint(), "F2")
        self._act(d, "&Hardware breakpoint...", lambda: self.debug.hardware_breakpoint())
        d.addSeparator()
        self._act(d, "&Arguments...", lambda: self.debug.set_arguments())
        self.a_attach = self._act(d, "Attac&h to process...", self._debug_attach)
        self._act(d, "Re&mote debugging (GDB server)...", self._debug_remote)
        self.a_detach = self._act(d, "&Detach", lambda: self.debug.detach())
        h = m.addMenu("&Help")
        self._act(h, "&About", lambda: QMessageBox.about(self, "Sextant", f"Sextant {__version__}\nDisassembler and "
                  "decompiler: Ghidra's SLEIGH processors (pypcode) and decompiler (Apache-2.0), LIEF, Qt."))

    # ------------------------------------------------------------------------------------------- open ---
    def dragEnterEvent(self, e):
        if e.mimeData().hasUrls():
            e.acceptProposedAction()

    def dropEvent(self, e):
        urls = e.mimeData().urls()
        if urls:
            self.open(urls[0].toLocalFile())

    def open_dialog(self):
        path, _ = QFileDialog.getOpenFileName(self, "Open a binary")
        if path:
            self.open(path)

    def open_raw_dialog(self):
        path, _ = QFileDialog.getOpenFileName(self, "Open a raw binary")
        if not path:
            return
        language, ok = QInputDialog.getItem(self, "Processor", "Language:", loader.languages(), 0, True)
        if not ok:
            return
        base, ok = QInputDialog.getText(self, "Base", "Load address (hex):", text="0")
        if ok:
            self.open(path, language=language, base=int(base, 16))

    def open(self, path, db=None, language=None, base=None, goto=None):
        self._goto = goto                       # where to go once it is open (an address or a name)
        self.console.log(f"loading {path}")
        dlg = QProgressDialog("Analyzing...", None, 0, 0, self)
        dlg.setWindowModality(Qt.WindowModal)
        dlg.setMinimumDuration(200)
        self._thread = QThread()
        self._loader = Loader(path, db, language, base)
        self._loader.moveToThread(self._thread)
        self._thread.started.connect(self._loader.run)
        self._loader.progress.connect(lambda n: dlg.setLabelText(f"Analyzing... {n} functions"))

        def done(program, error):
            dlg.close()
            self._thread.quit()
            if program is None:
                QMessageBox.critical(self, "Sextant", f"Cannot open {path}:\n{error}")
                return
            self.set_program(program)
        self._loader.done.connect(done)
        self._thread.start()

    def set_program(self, p: Program):
        if self.debug.active:
            self.debug.terminate()
        if self.program:
            self.program.close()
        self.program = p
        b = p.binary
        self.setWindowTitle(f"Sextant {__version__} - {os.path.basename(b.path)}")
        self.listing = ListingView(p)
        self.graph = GraphView(p)
        self.pseudo = PseudocodeView(p)
        self.hex = HexView(p)
        self.disasm = QStackedWidget()
        self.disasm.addWidget(self.listing)
        self.disasm.addWidget(self.graph)
        self.tabs = QTabWidget()
        self.tabs.addTab(self.disasm, "Disassembly")
        self.tabs.addTab(self.pseudo, "Pseudocode")
        self.tabs.addTab(self.hex, "Hex")
        self.setCentralWidget(self.tabs)
        self._size_docks()
        QTimer.singleShot(0, self._size_docks)
        for v in (self.listing, self.graph, self.pseudo):
            v.navigate.connect(self.jump)
        self.listing.addressChanged.connect(self._moved)
        self.fill_tables()
        self.local_types.set_program(p)
        p.decompiler.inline_calls = self.a_inline.isChecked()
        self.console.log(f"{b.format} {b.language} ({b.compiler}), {len(p.analysis.functions)} functions, "
                         f"{len(p.analysis.insns)} instructions, {len(p.analysis.strings)} strings")
        self.history, self.future = [], []
        self.jump(b.entries[0][0] if b.entries else b.segments[0].start, record=False)
        self.set_debug_marks(None)
        goto, self._goto = getattr(self, "_goto", None), None
        if goto:
            a = p.address_of(goto)
            if a is None:
                try:
                    a = int(goto, 16)
                except ValueError:
                    a = None
            if a is not None and b.is_mapped(a):
                self.jump(a)
                if p.function_at(a):
                    self.pseudocode()
            else:
                self.console.log(f"{goto}: no such address or name")

    def _size_docks(self):
        self.resizeDocks([self.d_functions], [max(300, self.width() // 5)], Qt.Horizontal)
        self.resizeDocks([self.d_output], [max(180, self.height() // 4)], Qt.Vertical)

    def fill_tables(self):
        p = self.program
        self.functions.set_rows([(f.start, [p.name_of(f.start) or f.name, f.start, f.end - f.start]) for f in p.functions()])
        self.functions.view.sortByColumn(1, Qt.AscendingOrder)
        self.functions.view.setColumnWidth(0, 190)
        self.strings.set_rows([(s.address, [s.address, "UTF-16" if s.wide else "C", s.text]) for s in p.strings()])
        self.imports.set_rows([(i.slot, [i.slot, i.name, i.library]) for i in p.binary.imports])
        self.exports.set_rows([(a, [a, n]) for a, n in sorted(p.binary.exports.items())])
        self.segments.set_rows([(s.start, [s.name, s.start, s.end, "R" if s.read else "", "W" if s.write else "",
                                           "X" if s.execute else ""]) for s in p.binary.segments])

    def refresh(self):
        if not self.program:
            return
        self.listing.reload()
        self.fill_tables()
        if self.disasm.currentWidget() is self.graph and self.current is not None:
            self.graph.show_function(self.program.function_at(self.current), self.current)

    # ------------------------------------------------------------------------------------ navigation ---
    def _moved(self, address: int):
        self.current = address
        p = self.program
        seg = p.binary.segment_at(address)
        f = p.function_at(address)
        where = p.describe(address) if f else ""
        self.status.setText(f"{seg.name if seg else '?'}:{address:X}   {where}")

    def jump(self, address: int, record=True):
        if self.program is None or address is None:
            return
        if record and self.current is not None and self.current != address:
            self.history.append(self.current)
            self.future.clear()
        self.current = address
        self.listing.goto(address)
        if self.disasm.currentWidget() is self.graph:
            self.graph.show_function(self.program.function_at(address), address)
        if self.tabs.currentWidget() is self.pseudo:
            self.pseudocode()
        if self.tabs.currentWidget() is self.hex:
            self.hex.goto(address)
        self._moved(address)

    def back(self):
        if self.history:
            self.future.append(self.current)
            self.jump(self.history.pop(), record=False)

    def forward(self):
        if self.future:
            self.history.append(self.current)
            self.jump(self.future.pop(), record=False)

    def goto_dialog(self):
        if self.program:
            a = ask_address(self, self.program)
            if a is not None:
                self.jump(a)

    def toggle_graph(self):
        if not self.program or self.tabs.currentWidget() is not self.disasm:
            return
        if self.disasm.currentWidget() is self.listing:
            self.graph.show_function(self.program.function_at(self.current), self.current)
            self.disasm.setCurrentWidget(self.graph)
        else:
            self.disasm.setCurrentWidget(self.listing)
            self.listing.goto(self.current)

    def pseudocode(self):
        p = self.program
        if not p or self.current is None:
            return
        f = p.function_at(self.current)
        if f is None:
            self.console.log(f"{self.current:x}: not in a function (P creates one)")
            return
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            text = p.decompile(f.start)
        except Exception as e:
            text = f"/* the decompiler failed: {e} */"
        finally:
            QApplication.restoreOverrideCursor()
        self.pseudo.show_code(f.start, text)
        self.tabs.setCurrentWidget(self.pseudo)

    # --------------------------------------------------------------------------------------- editing ---
    def _target(self) -> int | None:
        """the address the command applies to: the name under the mouse in the listing, else the cursor"""
        return self.current

    def rename(self):
        p = self.program
        if not p or self.current is None:
            return
        a = self.current
        if self.tabs.currentWidget() is self.pseudo and self.pseudo.address is not None:
            from .. import refine
            from .views import resolve
            found = refine.field_at(p, self.pseudo.toPlainText(), self.pseudo.textCursor().position())
            if found is not None:                    # a structure's field: renamed in the local types
                struct, old = found
                name = ask_text(self, "Rename field", f"Name of {struct}.{old}:", old)
                if name is None or not name.strip() or name.strip() == old:
                    return
                try:
                    refine.rename_field(p, struct, old, name.strip())
                except (ValueError, typesys.CParseError) as e:
                    QMessageBox.warning(self, "Rename field", str(e))
                    return
                self.local_types.load()
                self.pseudocode()
                return
            w = self.pseudo.word_under_cursor()
            t = resolve(p, w)
            a = t if t is not None else self.pseudo.address
        name = ask_text(self, "Rename", f"Name of {a:X}:", p.name_of(a, auto=False) or "")
        if name is None:
            return
        name = name.strip()
        if name and p.address_of(name) not in (None, a):
            QMessageBox.warning(self, "Rename", f"{name} is already used")
            return
        p.set_name(a, name or None)
        self.refresh()
        if self.tabs.currentWidget() is self.pseudo:
            self.pseudocode()

    def comment(self, kind="eol"):
        p = self.program
        if not p or self.current is None:
            return
        a = self.current
        if kind == "func":
            f = p.function_at(a)
            if not f:
                return
            a = f.start
        text = ask_text(self, "Comment", f"Comment at {a:X}:", p.comment(a, kind) or "")
        if text is not None:
            p.set_comment(a, text or None, kind)
            self.refresh()

    def create_function(self):
        if self.program and self.current is not None:
            self.program.add_function(self.current)
            self.refresh()

    def delete_function(self):
        if self.program and self.current is not None and self.program.function_at(self.current):
            self.program.delete_function(self.current)
            self.refresh()

    def set_type(self):
        """Y: the prototype of the function here, or the type of the data here"""
        p = self.program
        if not p or self.current is None:
            return
        f = p.function_at(self.current)
        if f and (self.current in p.analysis.insns or self.tabs.currentWidget() is self.pseudo):
            decl = ask_text(self, "Prototype", f"Prototype of {p.name_of(f.start)}:",
                            p.prototypes().get(f.start, ""))
            if decl is None:
                return
            try:
                p.set_prototype(f.start, decl or None)
            except typesys.CParseError as e:
                QMessageBox.warning(self, "Prototype", str(e))
                return
            if decl:
                self._propagate(f.start)
        else:
            item = p.data_item(self.current)
            address = item[0] if item else self.current
            decl = ask_text(self, "Type", f"Type of the data at {p.describe(address) or hex(address)}"
                            " (struct point, char[16], DWORD *...):", p.data_types().get(address, ""))
            if decl is None:
                return
            try:
                p.set_data_type(address, decl or None)
            except (typesys.CParseError, ValueError) as e:
                QMessageBox.warning(self, "Type", str(e))
                return
        self.refresh()
        if self.tabs.currentWidget() is self.pseudo:
            self.pseudocode()

    def _propagate(self, address: int):
        """the structure types the user gave a function's parameters go to the functions the pointers go
        through"""
        from .. import refine
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            rec = refine.recover(self.program, address, create=False)
        except Exception as e:
            self.console.log(f"type propagation failed: {e}")
            return
        finally:
            QApplication.restoreOverrideCursor()
        for a, decl in sorted(rec.prototypes.items()):
            if a != address:
                self.console.log(f"{a:X}: {decl}")

    def recover_structures(self):
        """structures and arrays from how the function's pointer parameters are used, for every function
        the pointers go through"""
        from .. import refine
        p = self.program
        if not p or self.current is None:
            return
        f = p.function_at(self.current)
        if f is None:
            self.console.log(f"{self.current:x}: not in a function")
            return
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            rec = refine.recover(p, f.start)
        except Exception as e:
            QMessageBox.warning(self, "Recover structures", str(e))
            return
        finally:
            QApplication.restoreOverrideCursor()
        if not rec.structures and not rec.prototypes:
            self.console.log(f"{p.name_of(f.start)}: no structure or array found in its parameters")
            return
        for name in rec.structures:
            self.console.log(f"new type {name}")
        for a, decl in sorted(rec.prototypes.items()):
            self.console.log(f"{a:X}: {decl}")
        self.local_types.load()
        self.refresh()
        self.pseudocode()

    def toggle_inline(self, on: bool):
        if self.program:
            self.program.decompiler.inline_calls = on
            self.program.decompiler.invalidate()
            if self.tabs.currentWidget() is self.pseudo:
                self.pseudocode()

    def undefine(self):
        p = self.program
        if not p or self.current is None:
            return
        item = p.data_item(self.current)
        if item:
            p.set_data_type(item[0], None)
            self.refresh()

    def patch_bytes(self):
        p = self.program
        if not p or self.current is None:
            return
        old = p.read(self.current, 16).hex(" ")
        text = ask_text(self, "Patch bytes", f"Bytes at {self.current:X} (hex):", old)
        if text:
            try:
                p.patch(self.current, bytes.fromhex(text))
            except ValueError as e:
                QMessageBox.warning(self, "Patch", str(e))
            self.refresh()

    def bookmark(self):
        p = self.program
        if p and self.current is not None:
            text = ask_text(self, "Bookmark", f"Bookmark at {self.current:X}:", "")
            if text is not None:
                p.db.set_bookmark(self.current, text)

    def xrefs(self):
        p = self.program
        if not p or self.current is None:
            return
        a = self.current
        if self.tabs.currentWidget() is self.pseudo and self.pseudo.address is not None:
            from .views import resolve
            t = resolve(p, self.pseudo.word_under_cursor())
            a = t if t is not None else self.pseudo.address
        else:
            w = self.listing.selected_word()
            from .views import resolve
            t = resolve(p, w) if w else None
            if t is not None and p.xrefs_to(t):
                a = t
        dlg = XrefsDialog(self, p, a)
        if dlg.exec() and dlg.chosen is not None:
            self.jump(dlg.chosen)

    # ---------------------------------------------------------------------------------------- search ---
    def search_text(self):
        if not self.program:
            return
        text = ask_text(self, "Search", "Text in the listing:", getattr(self, "_last_text", ""))
        if not text:
            return
        self._last_text = text
        L = self.program.listing()
        start = L.row_of(self.current) + 1 if self.current is not None else 0
        n = len(L.rows)
        for k in range(n):
            i = (start + k) % n
            if text.lower() in L.text(L.rows[i]).lower():
                self.jump(L.rows[i].address)
                return
        self.console.log(f"not found: {text}")

    def search_bytes(self):
        if not self.program:
            return
        text = ask_text(self, "Search", "Bytes (hex):", "")
        if not text:
            return
        try:
            pattern = bytes.fromhex(text)
        except ValueError:
            return
        hits = self.program.search_bytes(pattern, (self.current or 0) + 1) or self.program.search_bytes(pattern)
        if hits:
            self.jump(hits[0])
            self.console.log(f"{len(hits)} occurrence(s), first at {hits[0]:X}")
        else:
            self.console.log("not found")

    # ---------------------------------------------------------------------------------------- scripts ---
    def run_script(self):
        if not self.program:
            return
        path, _ = QFileDialog.getOpenFileName(self, "Run a script", filter="Python (*.py)")
        if not path:
            return
        import runpy
        import sextant
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            try:
                runpy.run_path(path, init_globals={"program": self.program, "ui": self, "sextant": sextant},
                               run_name="__main__")
            except Exception:
                traceback.print_exc()
        self.console.log(buf.getvalue())
        self.refresh()

    def export_listing(self):
        if not self.program:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export the listing", filter="Text (*.lst *.asm *.txt)")
        if path:
            L = self.program.listing()
            with open(path, "w", encoding="utf-8") as f:
                for r in L.rows:
                    f.write(L.text(r) + "\n")
            self.console.log(f"listing written to {path}")

    def apply_signatures(self):
        p = self.program
        if not p:
            return
        paths, _ = QFileDialog.getOpenFileNames(self, "Apply signatures", "", "Sextant signatures (*.sxsig)")
        total = 0
        for path in paths:
            try:
                found = p.apply_signatures(path)
            except Exception as e:
                QMessageBox.warning(self, "Signatures", f"{os.path.basename(path)}: {e}")
                continue
            total += len(found)
            self.console.log(f"{os.path.basename(path)}: {len(found)} function(s) recognized")
            for a, name in sorted(found.items()):
                self.console.log(f"  {a:#x}  {name}")
        if paths:
            self.refresh()

    def compare(self, other_is_newer: bool):
        """patch diffing: this program and another version of it"""
        if not self.program:
            return
        path, _ = QFileDialog.getOpenFileName(self, "The " + ("newer" if other_is_newer else "older") + " version")
        if not path:
            return
        from .diff_view import DiffWindow
        self._diff_window = DiffWindow(self, path, other_is_newer)
        self._diff_window.show()

    def apply_bundled_signatures(self):
        """the signatures shipped with Sextant for this binary's processor and platform"""
        p = self.program
        if not p:
            return
        from .. import signatures
        def progress(text):
            self.console.log(text)
            QApplication.processEvents()
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            found = p.apply_bundled_signatures(progress=progress)
        finally:
            QApplication.restoreOverrideCursor()
        files = signatures.bundled(p.binary)
        if not files:
            self.console.log("no signatures for this processor and platform" if signatures.bundled() else
                             "no signature pack: File > Download library signatures")
            return
        self.console.log(f"{len(found)} function(s) recognized ({', '.join(f['name'] for f in files)})")
        by_lib = {}
        for a, name in found.items():
            lib = (p.comment(a, "func") or "").removeprefix("library: ")
            lib = lib.split(" (similar")[0] + (" (similar code)" if "similar" in lib else "")
            by_lib[lib] = by_lib.get(lib, 0) + 1
        for lib, n in sorted(by_lib.items()):
            self.console.log(f"  {lib}: {n}")
        self.refresh()

    def download_signatures(self):
        """the latest signature pack published with Sextant (the installer has one already)"""
        from .. import signatures
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            signatures.download_pack(lambda t: (self.console.log(t), QApplication.processEvents()))
        except Exception as e:
            QMessageBox.warning(self, "Signatures", f"the download failed: {e}")
        finally:
            QApplication.restoreOverrideCursor()

    def make_signatures(self):
        """signatures of this binary's named functions (to recognize them elsewhere)"""
        p = self.program
        if not p:
            return
        from .. import signatures
        path, _ = QFileDialog.getSaveFileName(self, "Make signatures", os.path.splitext(p.binary.path)[0] + ".sxsig",
                                              "Sextant signatures (*.sxsig)")
        if not path:
            return
        sigs = signatures.make([p], name=os.path.splitext(os.path.basename(path))[0])
        sigs.save(path)
        self.console.log(f"{path}: {len(sigs)} signatures")

    # -------------------------------------------------------------------------------------- debugger ---
    def _show_debug_docks(self):
        for d in (self.d_registers, self.d_stack, self.d_modules, self.d_threads):
            d.show()
        self.d_stack.raise_()
        self.resizeDocks([self.d_registers], [max(360, self.width() // 4)], Qt.Horizontal)

    def _debug_start(self):
        self._show_debug_docks()
        self.debug.start()

    def _debug_remote(self):
        self._show_debug_docks()
        self.debug.remote()

    def _debug_attach(self):
        self._show_debug_docks()
        self.debug.attach()

    def set_debug_marks(self, ip: int | None):
        """breakpoints and the debugger's position in the listing"""
        if not self.program or not hasattr(self, "listing"):
            return
        marks = {a: BREAKPOINT_COLOR for a in self.program.breakpoints()}
        if ip is not None:
            marks[ip] = IP_ON_BREAKPOINT if ip in marks else IP_COLOR
        self.listing.set_marks(marks)

    def update_debug_actions(self):
        active, running = self.debug.active, self.debug.running
        self.a_pause.setEnabled(active and running)
        self.a_stop.setEnabled(active)
        for a in (self.a_into, self.a_over, self.a_to):
            a.setEnabled(active and not running)
        self.a_attach.setEnabled(not active)
        self.a_detach.setEnabled(active and not running and bool(self.debug.dbg and self.debug.dbg.attached))

    def closeEvent(self, e):
        self.debug.shutdown()
        if self.program:
            self.program.close()
        super().closeEvent(e)


def run(path=None, db=None, language=None, base=None, goto=None) -> int:
    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName("Sextant")
    app.setStyle("Fusion")
    w = MainWindow()
    w.show()
    if path:
        w.open(path, db, language, base, goto)
    return app.exec()
