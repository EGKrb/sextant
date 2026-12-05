"""Signatures of Microsoft's C and C++ runtime libraries, made on this machine from the Visual Studio (or Build
Tools) and Windows SDK installed here. Microsoft's libraries are not redistributable, so Sextant does not ship
their signatures: it makes them once, the first time a program built with Visual C++ needs them, and keeps them
in %LOCALAPPDATA%\\Sextant\\sigs.

    for t in toolsets(): print(t.version, t.arch, t.libraries)
    make_all()                    # every toolset and architecture found, if not made already
"""
from __future__ import annotations

import glob
import json
import os
import subprocess
from dataclasses import dataclass, field

# the static parts of the runtime: /MT (libcmt, libvcruntime, libcpmt, libucrt), /MD (msvcrt, msvcprt and
# vcruntime hold the startup code and inline parts linked into every program), ConcRT, and the debug builds
LIBRARIES = ["libcmt.lib", "libvcruntime.lib", "libcpmt.lib", "libconcrt.lib", "msvcrt.lib", "msvcprt.lib",
             "vcruntime.lib", "legacy_stdio_definitions.lib", "oldnames.lib",
             "libcmtd.lib", "libvcruntimed.lib", "libcpmtd.lib", "msvcrtd.lib", "msvcprtd.lib", "vcruntimed.lib"]
UCRT = ["libucrt.lib", "ucrt.lib", "libucrtd.lib"]
ARCHES = {"x64": "x86:LE:64", "x86": "x86:LE:32", "arm64": "AARCH64:LE:64"}


@dataclass
class Toolset:
    version: str             # MSVC toolset version (14.44.35207)
    arch: str                # x64, x86, arm64
    folder: str              # ...\VC\Tools\MSVC\<version>\lib\<arch>
    ucrt: str | None         # ...\Windows Kits\10\Lib\<sdk>\ucrt\<arch>
    sdk: str | None
    libraries: list[str] = field(default_factory=list)

    @property
    def name(self) -> str:
        return f"msvc-{self.version}-{self.arch}"


def cache_dir() -> str:
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, "Sextant", "sigs")


def _installations() -> list[str]:
    out = []
    vswhere = os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                           "Microsoft Visual Studio", "Installer", "vswhere.exe")
    if os.path.exists(vswhere):
        try:
            r = subprocess.run([vswhere, "-all", "-products", "*", "-prerelease", "-property", "installationPath"],
                               capture_output=True, text=True, timeout=60,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            out += [line.strip() for line in r.stdout.splitlines() if line.strip()]
        except Exception:
            pass
    for root in (os.environ.get("ProgramFiles", r"C:\Program Files"),
                 os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")):
        out += glob.glob(os.path.join(root, "Microsoft Visual Studio", "*", "*"))
    seen = []
    for p in out:
        if os.path.isdir(os.path.join(p, "VC", "Tools", "MSVC")) and os.path.normcase(p) not in map(os.path.normcase, seen):
            seen.append(p)
    return seen


def _sdk_ucrt(arch: str) -> tuple[str | None, str | None]:
    root = os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), "Windows Kits", "10", "Lib")
    best = None
    for d in sorted(glob.glob(os.path.join(root, "10.*")), key=lambda p: [int(x) for x in os.path.basename(p).split(".")
                                                                        if x.isdigit()]):
        u = os.path.join(d, "ucrt", arch)
        if os.path.exists(os.path.join(u, "libucrt.lib")):
            best = (u, os.path.basename(d))
    return best or (None, None)


def toolsets() -> list[Toolset]:
    """the MSVC toolsets installed here, one per version and architecture (the same version installed twice
    counts once)"""
    found: dict[tuple[str, str], Toolset] = {}
    for inst in _installations():
        for vdir in glob.glob(os.path.join(inst, "VC", "Tools", "MSVC", "*")):
            version = os.path.basename(vdir)
            for arch in ARCHES:
                folder = os.path.join(vdir, "lib", arch)
                libs = [n for n in LIBRARIES if os.path.exists(os.path.join(folder, n))]
                if "libcmt.lib" not in libs or (version, arch) in found:
                    continue
                ucrt, sdk = _sdk_ucrt(arch)
                found[(version, arch)] = Toolset(version, arch, folder, ucrt, sdk, libs)
    return sorted(found.values(), key=lambda t: (t.arch, t.version))


def made(t: Toolset) -> bool:
    return os.path.exists(os.path.join(cache_dir(), t.name + ".sxsig"))


def make(t: Toolset, progress=None) -> str:
    """make the signatures of one toolset; returns the file"""
    from . import signatures
    paths = [os.path.join(t.folder, n) for n in t.libraries]
    if t.ucrt:
        paths += [os.path.join(t.ucrt, n) for n in UCRT if os.path.exists(os.path.join(t.ucrt, n))]
    if progress:
        progress(f"making the signatures of Visual C++ {t.version} ({t.arch}) from {len(paths)} libraries...")
    sigs = signatures.make_from_objects(paths, name=t.name)
    folder = cache_dir()
    os.makedirs(folder, exist_ok=True)
    out = os.path.join(folder, t.name + ".sxsig")
    sigs.save(out)
    index_path = os.path.join(folder, "index.json")
    try:
        with open(index_path, encoding="utf-8") as f:
            index = json.load(f)
    except (OSError, ValueError):
        index = {}
    index[t.name] = {"description": f"Microsoft Visual C++ {t.version} runtime ({t.arch})"
                                    + (f" and Universal CRT {t.sdk}" if t.sdk else ""),
                     "platform": "windows", "processor": sigs.processor, "signatures": len(sigs),
                     "licence": "made on this machine from Microsoft's libraries; not redistributable",
                     "source": t.folder + (f"; {t.ucrt}" if t.ucrt else ""), "local": True, "toolchain": "msvc",
                     "libraries": [os.path.basename(p) for p in paths]}
    with open(index_path, "w", encoding="utf-8") as f:
        json.dump(dict(sorted(index.items())), f, indent=1)
    if progress:
        progress(f"  {len(sigs)} signatures in {out}")
    return out


def make_all(processor: str | None = None, progress=None, force: bool = False) -> list[str]:
    """make the signatures of every toolset found (only those of a processor: "x86:LE:64"...), unless made"""
    out = []
    for t in toolsets():
        if processor and ARCHES[t.arch] != processor:
            continue
        if made(t) and not force:
            continue
        out.append(make(t, progress))
    return out
