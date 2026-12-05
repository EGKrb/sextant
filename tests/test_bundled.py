"""What Sextant ships: the platforms' function prototypes and the signatures of common libraries."""
import os

import pytest

from sextant import Program, decompiler, signatures, typesys


def has_server():
    try:
        decompiler.find_server()
        return True
    except Exception:
        return False


NOTEPAD = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "notepad.exe")


def test_type_libraries_load(sample):
    p = Program.open(sample("dbgtest-x86_64.exe"))
    f = p.system_prototype("CreateFileW")
    assert f is not None and [n for n, _ in f.params][:2] == ["lpFileName", "dwDesiredAccess"]
    assert str(f.params[0][1]) == "LPCWSTR" and f.params[0][1].size == 8
    sa = p.types.lookup("LPSECURITY_ATTRIBUTES").resolved.target.resolved
    assert isinstance(sa, typesys.Struct) and sa.size == 24
    p.close()
    p = Program.open(sample("dbgtest-i686.exe"))
    f = p.system_prototype("CreateFileW")
    assert f.conv == "__stdcall" and f.params[0][1].size == 4
    p.close()
    p = Program.open(sample("sample-x86_64-linux-gnu.elf"))
    pf = p.system_prototype("printf")
    assert pf.varargs and p.system_prototype("pthread_create") is not None
    assert p.system_prototype("stat") is not None and p.types.lookup("struct stat").size == 144
    p.close()


@pytest.mark.skipif(not os.path.exists(NOTEPAD), reason="no notepad.exe")
def test_imports_typed_in_decompiler(tmp_path):
    p = Program.open(NOTEPAD, database=str(tmp_path / "n.sxdb"))
    protos = p.import_prototypes()
    assert len(protos) > len(p.binary.imports) // 2
    slot = next(i.slot for i in p.binary.imports if i.name == "CreateFileW")
    text = "\n".join(p.listing().text(r) for r in p.listing().rows if r.address == slot)
    assert "HANDLE CreateFileW(LPCWSTR lpFileName" in text
    if has_server():
        caller = p.function_at(next(a for a, _ in p.xrefs_to(slot)))
        c = p.decompile(caller.start)
        assert "CreateFileW(" in c and "(LPSECURITY_ATTRIBUTES)" in c
    p.close()


def test_bundled_index():
    files = signatures.bundled()
    names = {f["name"] for f in files}
    for env in ("clang64", "gcc64", "mingw32"):
        assert {f"mingw-crt-{env}", f"zlib-{env}", f"openssl-{env}"} <= names
    assert {"gcc-runtimes-gcc64", "gcc-runtimes-mingw32", "llvm-runtimes-clang64"} <= names
    for arch in ("x86_64", "arm64"):
        assert {f"glibc-linux-{arch}", f"gcc-runtimes-linux-{arch}", f"zlib-linux-{arch}"} <= names
    for f in files:
        if f.get("local"):
            continue                    # made on this machine (Visual C++)
        assert f["licence"] and f["source"] and f["signatures"] > 0 and f["versions"]
        assert f["processor"] in ("x86:LE:64", "x86:LE:32", "AARCH64:LE:64")
    glibc = next(f for f in files if f["name"] == "glibc-linux-x86_64")
    assert len(glibc["versions"]) >= 6                     # several releases, old ones too


def test_bundled_signatures_name_zlib(sample):
    truth = Program.open(sample("zlibtest-x64-symbols.exe"))
    p = Program.open(sample("zlibtest-x64.exe"))
    assert {f["name"] for f in signatures.bundled(p.binary)} >= {"zlib-clang64", "mingw-crt-clang64"}
    assert not any("msvc" in (f.get("toolchain") or ()) for f in signatures.bundled(p.binary))
    assert not any(f["platform"] == "linux" for f in signatures.bundled(p.binary))
    found = p.apply_bundled_signatures()
    assert {"compress", "uncompress", "deflate", "inflate", "crc32_z", "adler32_z"} <= set(found.values())
    wrong = [(hex(a), n, truth.name_of(a)) for a, n in found.items()
             if truth.name_of(a) != n and not truth.name_of(a).startswith(("sub_", "loc_"))
             and n.lstrip("_") != truth.name_of(a).lstrip("_")]
    assert not wrong
    assert len(found) >= 80
    p.close()
    truth.close()
