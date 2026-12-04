"""What the debuggers (Windows, and remote through the GDB protocol) have in common: the stop events, the modules,
the breakpoints."""
from __future__ import annotations

import os
from dataclasses import dataclass


class DebuggerError(OSError):
    pass


EXCEPTION_NAMES = {
    0xC0000005: "access violation", 0xC000001D: "illegal instruction", 0xC0000094: "integer division by zero",
    0xC0000095: "integer overflow", 0xC00000FD: "stack overflow", 0xC0000096: "privileged instruction",
    0x80000002: "datatype misalignment", 0xC0000409: "stack buffer overrun", 0xE06D7363: "C++ exception",
    0xC0000374: "heap corruption", 0x40010006: "debug print", 0x406D1388: "thread name",
}

SIGNALS = {1: "SIGHUP", 2: "SIGINT", 3: "SIGQUIT", 4: "SIGILL", 5: "SIGTRAP", 6: "SIGABRT", 7: "SIGEMT", 8: "SIGFPE",
           9: "SIGKILL", 10: "SIGBUS", 11: "SIGSEGV", 12: "SIGSYS", 13: "SIGPIPE", 14: "SIGALRM", 15: "SIGTERM"}


@dataclass
class Module:
    base: int
    path: str
    size: int = 0

    @property
    def name(self):
        return os.path.basename(self.path) if self.path else f"module_{self.base:x}"


@dataclass
class Event:
    """why the process stopped"""
    kind: str                 # entry, breakpoint, step, exception, pause, system, exited, ...
    address: int = 0
    thread: int = 0
    code: int = 0             # exception code / exit code
    first_chance: bool = True
    text: str = ""

    def __str__(self):
        if self.kind == "exited":
            return f"the process exited with code {self.code:#x}"
        if self.kind == "signal":
            return f"{SIGNALS.get(self.code, f'signal {self.code}')} at {self.address:#x}{self.text}"
        if self.kind == "exception":
            name = EXCEPTION_NAMES.get(self.code, f"exception {self.code:#010x}")
            return f"{name} at {self.address:#x} ({'first' if self.first_chance else 'second'} chance){self.text}"
        return f"{self.kind} at {self.address:#x} (thread {self.thread})"


@dataclass
class Breakpoint:
    address: int
    original: bytes = b""
    enabled: bool = True
    temporary: bool = False
    hardware: str | None = None     # None (int3), "x" (execute), "w" (write), "rw" (read/write)
    size: int = 1
    hits: int = 0


