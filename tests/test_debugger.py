"""The Windows debugger: launch, breakpoints (int3 and hardware), steps, registers, memory, attach, exit."""
import os
import subprocess
import sys
import time

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="the debugger runs on Windows")

from sextant import Program  # noqa: E402


def setup(sample, arch):
    path = sample(f"dbgtest-{arch}.exe")
    p = Program.open(path)
    f = p.function_at(p.address_of("compute"))
    counter = next(r for blk in f.blocks.values() for a in blk.insns for r in p.analysis.insns[a].refs
                   if p.binary.segment_at(r).write)
    return path, p, f.start, counter


def args(d):
    r = d.registers()
    if d.wow64:
        return d.read_pointer(r["esp"] + 4), d.read_pointer(r["esp"] + 8)
    return r["rcx"], r["rdx"]


@pytest.mark.parametrize("arch", ["x86_64", "i686"])
def test_breakpoints_steps_exit(sample, arch):
    from sextant.debugger import Debugger
    path, p, compute, counter = setup(sample, arch)
    d = Debugger.launch(path, new_console=False)
    try:
        assert d.last.kind == "entry" and d.wow64 == (arch == "i686")
        delta = d.base - p.binary.base
        assert d.last.address - delta == p.binary.entries[0][0]
        assert d.read(compute + delta, 16) == p.read(compute, 16)          # the image, rebased
        d.add_breakpoint(compute + delta)
        ev = d.cont()
        assert ev.kind == "breakpoint" and ev.address == compute + delta
        assert args(d) == (6, 7)
        assert d.read(compute + delta, 1) == p.read(compute, 1)            # breakpoints are hidden
        sp = d.sp()
        ev = d.step_into()
        assert ev.kind == "step" and d.ip() > compute + delta and d.sp() == sp
        d.add_breakpoint(counter + delta, hardware="w", size=4)
        ev = d.cont()
        assert ev.kind == "breakpoint"
        assert int.from_bytes(d.read(counter + delta, 4), "little") == 42
        ev = d.cont()
        assert ev.address == compute + delta and d.breakpoints[compute + delta].hits == 2
        assert args(d) == (2, 3)
        d.remove_breakpoint(compute + delta)
        d.remove_breakpoint(counter + delta)
        ev = d.cont()
        assert ev.kind == "exited" and ev.code == 48
    finally:
        d.kill()
        p.close()


@pytest.mark.parametrize("arch", ["x86_64", "i686"])
def test_step_over_and_write(sample, arch):
    from sextant.debugger import Debugger
    path, p, compute, counter = setup(sample, arch)
    start = p.address_of("start")
    d = Debugger.launch(path, new_console=False)
    try:
        delta = d.base - p.binary.base
        # step over the instructions of start up to after the first call: compute does not stop us
        calls = 0
        for _ in range(12):
            size, is_call = d._decode(d.ip())
            ev = d.step_over()
            assert ev.kind == "step"
            calls += is_call
            if calls:
                break
        assert calls == 1 and p.function_at(d.ip() - delta).start == start
        # change compute's result: the exit code follows
        d.write(counter + delta, (100).to_bytes(4, "little"))
        assert int.from_bytes(d.read(counter + delta, 4), "little") == 100
        d.set_register("rax" if not d.wow64 else "eax", 1000)
        assert d.registers()["rax" if not d.wow64 else "eax"] == 1000
        ev = d.cont()
        assert ev.kind == "exited"
    finally:
        d.kill()
        p.close()


def test_kill(sample):
    from sextant.debugger import Debugger
    d = Debugger.launch(sample("dbgtest-x86_64.exe"), new_console=False)
    d.kill()
    assert d.exited


def test_attach_detach():
    from sextant.debugger import Debugger
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                            creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        time.sleep(1.0)
        d = Debugger.attach(proc.pid)
        assert d.last.kind == "system"
        names = {m.name.lower() for m in d.modules.values()}
        assert "ntdll.dll" in names and "kernel32.dll" in names
        assert d.memory_map()
        d.detach()
        time.sleep(0.3)
        assert proc.poll() is None            # still running after the debugger left
    finally:
        proc.kill()


def test_project_breakpoints_and_cli(sample):
    from test_formats import run_cli
    path = sample("dbgtest-x86_64.exe")
    p = Program.open(path)
    p.set_breakpoint(p.address_of("compute"))
    assert p.breakpoints() == {p.address_of("compute"): ("sw", 1)}
    p.close()
    out = run_cli("debug", path)
    assert out.count("breakpoint at") == 2 and "exited with code 0x30" in out
