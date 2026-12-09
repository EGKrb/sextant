"""The project database (SQLite, <binary>.sxdb by default): what the user changes or adds — names, comments,
functions created or removed, prototypes, bookmarks, byte patches — and how the binary was loaded. The automatic
analysis is recomputed when the project is opened (it is deterministic and takes seconds).
"""
from __future__ import annotations

import hashlib
import os
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS names (address INTEGER PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS comments (address INTEGER, kind TEXT, text TEXT NOT NULL, PRIMARY KEY (address, kind));
CREATE TABLE IF NOT EXISTS functions (address INTEGER PRIMARY KEY, action TEXT NOT NULL, thumb INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS prototypes (address INTEGER PRIMARY KEY, decl TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS bookmarks (address INTEGER PRIMARY KEY, text TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS patches (address INTEGER PRIMARY KEY, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS local_types (id INTEGER PRIMARY KEY CHECK (id = 1), source TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS data_types (address INTEGER PRIMARY KEY, decl TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS breakpoints (address INTEGER PRIMARY KEY, kind TEXT NOT NULL, size INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS call_types (address INTEGER PRIMARY KEY, decl TEXT NOT NULL);
"""

# comment kinds: "eol" (after the instruction), "repeat" (also shown where the address is referenced),
# "pre" (a line before the item), "func" (at the start of a function)
COMMENT_KINDS = ("eol", "repeat", "pre", "func")


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


USER_TABLES = ("names", "comments", "functions", "prototypes", "bookmarks", "patches", "local_types", "data_types", "breakpoints",
               "call_types")


class _Empty:
    """stands for the connection while the file does not exist: every query returns nothing"""

    def execute(self, *args):
        return iter(())

    def close(self):
        pass


class Database:
    """The file is created on the first change, so looking at a binary leaves nothing behind."""

    def __init__(self, path: str):
        self.path = path
        self._meta: dict[str, str] = {}
        if os.path.exists(path):
            self._con = sqlite3.connect(path)
            self._con.executescript(SCHEMA)
            self._meta = dict(self._con.execute("SELECT key, value FROM meta"))
        else:
            self._con = None

    @property
    def exists(self) -> bool:
        return self._con is not None

    @property
    def con(self):
        """the connection for reading (an empty stand-in before the file exists)"""
        return self._con or _Empty()

    def _write(self):
        """the connection for writing, creating the file with the recorded metadata"""
        if self._con is None:
            self._con = sqlite3.connect(self.path)
            self._con.executescript(SCHEMA)
            self._con.executemany("INSERT OR REPLACE INTO meta VALUES (?, ?)", self._meta.items())
            self._con.commit()
        return self._con

    def is_empty(self) -> bool:
        """no user change recorded"""
        return all(next(iter(self.con.execute(f"SELECT 1 FROM {t} LIMIT 1")), None) is None for t in USER_TABLES)

    def reset(self) -> None:
        """forget everything (the file is removed)"""
        if self._con is not None:
            self._con.close()
            self._con = None
            os.remove(self.path)
        self._meta = {}

    # ------------------------------------------------------------------------------------------- meta ---
    def meta(self, key: str, default: str | None = None) -> str | None:
        return self._meta.get(key, default)

    def set_meta(self, key: str, value) -> None:
        self._meta[key] = str(value)
        if self._con is not None:
            self._con.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, str(value)))
            self._con.commit()

    # ------------------------------------------------------------------------------------------ names ---
    def names(self) -> dict[int, str]:
        return dict(self.con.execute("SELECT address, name FROM names"))

    def set_name(self, address: int, name: str | None) -> None:
        if name:
            self._write().execute("INSERT OR REPLACE INTO names VALUES (?, ?)", (address, name))
        else:
            self._write().execute("DELETE FROM names WHERE address = ?", (address,))
        self._write().commit()

    # --------------------------------------------------------------------------------------- comments ---
    def comments(self) -> dict[tuple[int, str], str]:
        return {(a, k): t for a, k, t in self.con.execute("SELECT address, kind, text FROM comments")}

    def set_comment(self, address: int, text: str | None, kind: str = "eol") -> None:
        if kind not in COMMENT_KINDS:
            raise ValueError(f"comment kind {kind}")
        if text:
            self._write().execute("INSERT OR REPLACE INTO comments VALUES (?, ?, ?)", (address, kind, text))
        else:
            self._write().execute("DELETE FROM comments WHERE address = ? AND kind = ?", (address, kind))
        self._write().commit()

    # -------------------------------------------------------------------------------------- functions ---
    def function_changes(self) -> dict[int, tuple[str, bool]]:
        return {a: (act, bool(t)) for a, act, t in self.con.execute("SELECT address, action, thumb FROM functions")}

    def set_function(self, address: int, action: str | None, thumb: bool = False) -> None:
        if action:
            self._write().execute("INSERT OR REPLACE INTO functions VALUES (?, ?, ?)", (address, action, int(thumb)))
        else:
            self._write().execute("DELETE FROM functions WHERE address = ?", (address,))
        self._write().commit()

    # ------------------------------------------------------------------------ prototypes, bookmarks ---
    def prototypes(self) -> dict[int, str]:
        return dict(self.con.execute("SELECT address, decl FROM prototypes"))

    def set_prototype(self, address: int, decl: str | None) -> None:
        if decl:
            self._write().execute("INSERT OR REPLACE INTO prototypes VALUES (?, ?)", (address, decl))
        else:
            self._write().execute("DELETE FROM prototypes WHERE address = ?", (address,))
        self._write().commit()

    def call_types(self) -> dict[int, str]:
        return dict(self.con.execute("SELECT address, decl FROM call_types"))

    def set_call_type(self, address: int, decl: str | None) -> None:
        if decl:
            self._write().execute("INSERT OR REPLACE INTO call_types VALUES (?, ?)", (address, decl))
        else:
            self._write().execute("DELETE FROM call_types WHERE address = ?", (address,))
        self._write().commit()

    def bookmarks(self) -> dict[int, str]:
        return dict(self.con.execute("SELECT address, text FROM bookmarks"))

    def set_bookmark(self, address: int, text: str | None) -> None:
        if text is not None:
            self._write().execute("INSERT OR REPLACE INTO bookmarks VALUES (?, ?)", (address, text))
        else:
            self._write().execute("DELETE FROM bookmarks WHERE address = ?", (address,))
        self._write().commit()

    # ---------------------------------------------------------------------------------------- patches ---
    def patches(self) -> dict[int, bytes]:
        return {a: bytes(d) for a, d in self.con.execute("SELECT address, data FROM patches")}

    def set_patch(self, address: int, data: bytes | None) -> None:
        if data:
            self._write().execute("INSERT OR REPLACE INTO patches VALUES (?, ?)", (address, data))
        else:
            self._write().execute("DELETE FROM patches WHERE address = ?", (address,))
        self._write().commit()

    # ------------------------------------------------------------------------------------------ types ---
    def local_types(self) -> str:
        """the C declarations of the user's types"""
        row = next(iter(self.con.execute("SELECT source FROM local_types WHERE id = 1")), None)
        return row[0] if row else ""

    def set_local_types(self, source: str) -> None:
        if source.strip():
            self._write().execute("INSERT OR REPLACE INTO local_types VALUES (1, ?)", (source,))
        else:
            self._write().execute("DELETE FROM local_types")
        self._write().commit()

    def data_types(self) -> dict[int, str]:
        return dict(self.con.execute("SELECT address, decl FROM data_types"))

    def set_data_type(self, address: int, decl: str | None) -> None:
        if decl:
            self._write().execute("INSERT OR REPLACE INTO data_types VALUES (?, ?)", (address, decl))
        else:
            self._write().execute("DELETE FROM data_types WHERE address = ?", (address,))
        self._write().commit()

    # ------------------------------------------------------------------------------------ breakpoints ---
    def breakpoints(self) -> dict[int, tuple[str, int]]:
        """address -> (kind: "sw", "x", "w", "rw"; size)"""
        return {a: (k, n) for a, k, n in self.con.execute("SELECT address, kind, size FROM breakpoints")}

    def set_breakpoint(self, address: int, kind: str | None, size: int = 1) -> None:
        if kind:
            self._write().execute("INSERT OR REPLACE INTO breakpoints VALUES (?, ?, ?)", (address, kind, size))
        else:
            self._write().execute("DELETE FROM breakpoints WHERE address = ?", (address,))
        self._write().commit()

    def close(self):
        if self._con is not None:
            self._con.close()
            self._con = None
