"""Programs built with Visual C++: run-time type information, the runtime's signatures made from the Visual
Studio installed here, and the recognition of functions from another version of a library (similar code)."""
import os
import re

import pytest

from sextant import Program, signatures
from sextant import msvc
from conftest import SAMPLES

# names the linker gives one function (identical code folding, aliases)
ALIASES = [{"??_Gtype_info@@UEAAPEAXI@Z", "??_Etype_info@@UEAAPEAXI@Z"}, {"??_Gtype_info@@UAEPAXI@Z", "??_Etype_info@@UAEPAXI@Z"},
           {"_alloca_probe", "__chkstk", "_chkstk", "__alloca_probe"}, {"memmove", "memcpy"},
           {"_filter_x86_sse2_floating_point_exception_default", "__filter_x86_sse2_floating_point_exception"}]


def link_map(name):
    out = {}
    for line in open(os.path.join(SAMPLES, name), errors="replace"):
        m = re.match(r"\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8,16})\s+(f\s+)?(?:i\s+)?(\S+)", line)
        if m:
            out.setdefault(int(m.group(2), 16), (m.group(1), bool(m.group(3)), m.group(4)))
    return out


def same(ours, theirs):
    from sextant.objfile import undecorate_x86
    if ours == theirs or ours == undecorate_x86(theirs) or ours.lstrip("_") == theirs.lstrip("_"):
        return True
    return any(ours in a and theirs in a for a in ALIASES)


@pytest.mark.parametrize("arch", ["x64", "x86"])
def test_rtti(sample, arch):
    p = Program.open(sample(f"msvc-{arch}-MT.exe"))
    vtables = {a: n for a, (n, f, obj) in link_map(f"msvc-{arch}-MT.map").items() if n.startswith("??_7")}
    assert len(vtables) >= 5
    for a, n in vtables.items():
        assert p.name_of(a) == n
        assert a in p.analysis.classes
    p.close()


def test_toolchains(sample):
    from sextant import loader
    assert signatures.toolchains(loader.load(sample("msvc-x64-MT.exe"))) == {"msvc"}
    assert "msvc" not in signatures.toolchains(loader.load(sample("zlibtest-x64.exe")))


needs_vc = pytest.mark.skipif(not msvc.toolsets(), reason="no Visual C++ installed")


@needs_vc
@pytest.mark.parametrize("arch,expected", [("x64", 400), ("x86", 440)])
def test_visual_cpp_signatures(sample, arch, expected):
    if not any(t.arch == arch for t in msvc.toolsets()):
        pytest.skip(f"no Visual C++ libraries for {arch}")
    p = Program.open(sample(f"msvc-{arch}-MT.exe"))
    found = p.apply_bundled_signatures(rename=False)            # makes the signatures the first time
    assert any("msvc" in (f.get("toolchain") or ()) for f in signatures.bundled(p.binary))
    truth = link_map(f"msvc-{arch}-MT.map")
    wrong = [(hex(a), n, truth[a][0]) for a, n in found.items()
             if a in truth and not truth[a][0].startswith("$$") and not same(n, truth[a][0])]
    assert not wrong
    # the samples were built with the 14.44 toolset: with another one, fewer functions are the same
    same_toolset = any(t.version.startswith("14.44.") and t.arch == arch for t in msvc.toolsets())
    assert len(found) >= (expected if same_toolset else 100)
    p.close()


def test_similar_code_of_another_version(sample):
    """signatures of zlib 1.3.2 on a program linking zlib 1.3.1"""
    sigs = signatures.SignatureSet.load(os.path.join(SAMPLES, "zlib132-clang64.sxsig"))
    truth = Program.open(sample("zlib131test-x64-symbols.exe"))
    p = Program.open(sample("zlib131test-x64.exe"))
    exact = signatures.find(p, sigs, similar=False)
    found = signatures.find(p, sigs)
    similar = {a: m for a, m in found.items() if m.similar}
    assert len(found) >= len(exact) + 25 and len(similar) >= 25
    assert all(m.similar >= signatures.SIMILAR for m in similar.values())
    wrong = [(hex(a), m.signature.name, truth.name_of(a)) for a, m in found.items()
             if truth.name_of(a) != m.signature.name]
    assert not wrong
    p.apply_signatures(sigs)
    a = next(iter(similar))
    assert "similar code" in p.comment(a, "func")
    p.close()
    truth.close()
