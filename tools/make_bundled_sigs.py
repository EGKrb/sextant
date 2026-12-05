"""Builds the signature files shipped with Sextant (sextant/data/sigs) from the static libraries
tools/fetch_libraries.py downloaded: one file per library and toolchain, holding every version fetched (the
functions that did not change between versions are kept once).

    python tools/make_bundled_sigs.py <cache folder> [--only zlib]
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from sextant import signatures  # noqa: E402

# output suffix -> (description, MSYS2 environments): UCRT64 and MINGW64 build the same code with the same GCC
WINDOWS_ENVS = {"clang64": ("Windows x64, Clang (MSYS2 CLANG64)", ["clang64"]),
                "gcc64": ("Windows x64, GCC (MSYS2 UCRT64 and MINGW64)", ["ucrt64", "mingw64"]),
                "mingw32": ("Windows x86, GCC (MSYS2 MINGW32)", ["mingw32"])}
LINUX_ARCHES = {"amd64": ("x86_64", "Linux x86-64 (Ubuntu builds)"), "arm64": ("arm64", "Linux ARM64 (Debian builds)")}

# library -> (description, licence, packages (MSYS2 names), library files (patterns))
WINDOWS_LIBS = {
    "mingw-crt": ("MinGW-w64 C runtime (UCRT and MSVCRT parts, startup code) and winpthreads",
                  "ZPL-2.1 / public domain, MIT (winpthreads)", ["crt-git", "winpthreads"],
                  ["libmingwex.a", "libmingw32.a", "libucrt.a", "libucrtbase.a", "libmsvcrt.a", "libmsvcrt-os.a",
                   "libmoldname.a", "crt2.o", "dllcrt2.o", "libwinpthread.a"]),
    "gcc-runtimes": ("GCC runtimes: libstdc++, libsupc++, libgcc, libgcc_eh, libssp, libquadmath, libgomp, libatomic",
                     "GPL-3.0-or-later WITH GCC-exception-3.1", ["gcc"],
                     ["libstdc++.a", "libsupc++.a", "libgcc.a", "libgcc_eh.a", "libssp.a", "libquadmath.a",
                      "libgomp.a", "libatomic.a", "crtbegin.o", "crtend.o"]),
    "llvm-runtimes": ("LLVM libc++, libc++abi, libunwind and compiler-rt builtins", "Apache-2.0 WITH LLVM-exception",
                      ["libc++", "libunwind", "compiler-rt"],
                      ["libc++.a", "libc++abi.a", "libunwind.a", "libclang_rt.builtins-*.a"]),
    "zlib": ("zlib", "Zlib", ["zlib"], ["libz.a"]),
    "openssl": ("OpenSSL libcrypto and libssl", "Apache-2.0", ["openssl"], ["libcrypto.a", "libssl.a"]),
    "zstd": ("Zstandard", "BSD-3-Clause", ["zstd"], ["libzstd.a"]),
    "xz": ("liblzma (XZ Utils)", "0BSD", ["xz"], ["liblzma.a"]),
    "bzip2": ("bzip2", "bzip2-1.0.6", ["bzip2"], ["libbz2.a"]),
    "sqlite3": ("SQLite", "public domain", ["sqlite3"], ["libsqlite3.a"]),
    "curl": ("libcurl", "curl", ["curl"], ["libcurl.a"]),
    "libxml2": ("libxml2", "MIT", ["libxml2"], ["libxml2.a"]),
    "expat": ("Expat", "MIT", ["expat"], ["libexpat.a"]),
    "pcre2": ("PCRE2 (8-bit)", "BSD-3-Clause WITH PCRE2-exception", ["pcre2"], ["libpcre2-8.a"]),
    "brotli": ("Brotli", "MIT", ["brotli"], ["libbrotlicommon.a", "libbrotlidec.a", "libbrotlienc.a"]),
    "libffi": ("libffi", "MIT", ["libffi"], ["libffi.a"]),
    "libiconv": ("GNU libiconv", "LGPL-2.1-or-later", ["libiconv"], ["libiconv.a", "libcharset.a"]),
}
LINUX_LIBS = {
    "glibc": ("GNU C Library (libc, libm, libmvec, libpthread, librt, libdl, libresolv, libutil, startup code)",
              "LGPL-2.1-or-later", ["libc6-dev"],
              ["libc.a", "libm-*.a", "libm.a", "libmvec.a", "libpthread.a", "librt.a", "libdl.a", "libresolv.a",
               "libutil.a", "libc_nonshared.a", "crt1.o", "crti.o", "Scrt1.o"]),
    "gcc-runtimes": ("GCC runtimes: libstdc++, libsupc++, libgcc, libgcc_eh, libatomic, libgomp, libquadmath",
                     "GPL-3.0-or-later WITH GCC-exception-3.1", ["libstdc++-*-dev", "libgcc-*-dev"],
                     ["libstdc++.a", "libsupc++.a", "libgcc.a", "libgcc_eh.a", "libatomic.a", "libgomp.a",
                      "libquadmath.a", "crtbegin*.o", "crtend*.o"]),
    "zlib": ("zlib", "Zlib", ["zlib1g-dev"], ["libz.a"]),
    "openssl": ("OpenSSL libcrypto and libssl", "Apache-2.0", ["libssl-dev"], ["libcrypto.a", "libssl.a"]),
    "zstd": ("Zstandard", "BSD-3-Clause", ["libzstd-dev"], ["libzstd.a"]),
    "xz": ("liblzma (XZ Utils)", "0BSD", ["liblzma-dev"], ["liblzma.a"]),
    "bzip2": ("bzip2", "bzip2-1.0.6", ["libbz2-dev"], ["libbz2.a"]),
    "sqlite3": ("SQLite", "public domain", ["libsqlite3-dev"], ["libsqlite3.a"]),
    "expat": ("Expat", "MIT", ["libexpat1-dev"], ["libexpat.a"]),
    "pcre2": ("PCRE2 (8-bit)", "BSD-3-Clause WITH PCRE2-exception", ["libpcre2-dev"], ["libpcre2-8.a"]),
    "libffi": ("libffi", "MIT", ["libffi-dev"], ["libffi.a"]),
}


def collect(cache: str, manifest: dict, source: str, packages: list[str], patterns: list[str]):
    """(library paths, [(package, version)]) of the packages fetched from a source"""
    paths, versions = [], []
    for key, info in sorted(manifest.items()):
        src, _, rest = key.partition("/")
        if src != source:
            continue
        pkg = re.sub(r"^mingw-w64-(?:clang-|ucrt-)?(?:x86_64|i686)-", "", info["package"])
        if not any(fnmatch.fnmatch(pkg, p) or fnmatch.fnmatch(pkg, p + "-git") for p in packages):
            continue
        folder = os.path.join(cache, src, rest.replace(":", "_"))
        hit = False
        for rel in info["libraries"]:
            base = os.path.basename(rel)
            if any(fnmatch.fnmatch(base, p) for p in patterns):
                paths.append(os.path.join(folder, *rel.split("/")))
                hit = True
        if hit:
            versions.append((info["package"], info["version"]))
    return paths, versions


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cache")
    ap.add_argument("--out", default=os.path.join(ROOT, "sextant", "data", "sigs"))
    ap.add_argument("--only", action="append", help="only these libraries")
    ap.add_argument("--pack", help="also write the signature pack (a zip) to publish")
    args = ap.parse_args()
    manifest = json.load(open(os.path.join(args.cache, "sources.json")))
    os.makedirs(args.out, exist_ok=True)
    jobs = []
    for suffix, (where, envs) in WINDOWS_ENVS.items():
        for lib, (desc, licence, packages, patterns) in WINDOWS_LIBS.items():
            if lib == "gcc-runtimes" and suffix == "clang64" or lib == "llvm-runtimes" and suffix != "clang64":
                continue
            jobs.append((f"{lib}-{suffix}", f"{desc}; {where}", licence, "windows", [f"msys2-{e}" for e in envs],
                         packages, patterns))
    for arch, (suffix, where) in LINUX_ARCHES.items():
        for lib, (desc, licence, packages, patterns) in LINUX_LIBS.items():
            jobs.append((f"{lib}-linux-{suffix}", f"{desc}; {where}", licence, "linux", [f"linux-{arch}"], packages,
                         patterns))
    index = {}
    for name, desc, licence, platform, sources, packages, patterns in jobs:
        if args.only and not any(name.startswith(o) for o in args.only):
            continue
        paths, versions = [], []
        for source in sources:
            more_paths, more_versions = collect(args.cache, manifest, source, packages, patterns)
            paths += more_paths
            versions += [(f"{p} ({source.split('-', 1)[1]})" if len(sources) > 1 else p, v) for p, v in more_versions]
        if not paths:
            print(f"{name}: nothing fetched", file=sys.stderr)
            continue
        t = time.perf_counter()
        sigs = signatures.make_from_objects(paths, name=name)
        sigs.save(os.path.join(args.out, name + ".sxsig"))
        origin = "MSYS2" if sources[0].startswith("msys2") else "Ubuntu" if "amd64" in sources[0] else "Debian"
        index[name] = {"description": desc, "platform": platform, "processor": sigs.processor, "licence": licence,
                       "signatures": len(sigs),
                       "source": f"{origin}: " + ", ".join(f"{p} {v}" for p, v in versions),
                       "versions": sorted({v for _, v in versions}),
                       "toolchain": [x.split("-", 1)[1] for x in sources] if sources[0].startswith("msys2")
                       else ["linux"]}
        print(f"{name}: {len(sigs)} signatures from {len(versions)} package(s), {time.perf_counter() - t:.1f} s",
              flush=True)
    path = os.path.join(args.out, "index.json")
    old = json.load(open(path)) if os.path.exists(path) and args.only else {}
    old.update(index)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(dict(sorted(old.items())), f, indent=1)
    sources = os.path.join(args.out, "SOURCES.md")
    with open(sources, "w", encoding="utf-8") as f:
        f.write(sources_text(old))
    if args.pack:
        import zipfile
        with zipfile.ZipFile(args.pack, "w", zipfile.ZIP_STORED) as z:       # the files are compressed already
            for name in sorted(old):
                z.write(os.path.join(args.out, name + ".sxsig"), name + ".sxsig")
            z.write(path, "index.json")
            z.write(sources, "SOURCES.md")
        print(f"{args.pack}: {os.path.getsize(args.pack) // (1 << 20)} MB")


def sources_text(index: dict) -> str:
    lines = ["# Sextant's signature pack", "",
             "Function signatures made by `tools/make_bundled_sigs.py` from the static libraries of the packages",
             "below (MSYS2 for Windows, Ubuntu for Linux x86-64, Debian for Linux ARM64). Each file holds every",
             "version listed; a signature is a function's bytes with the bytes the link changes masked, the names",
             "of the functions it calls and the sequence of its instructions' mnemonics. The libraries are under",
             "the licences given.", "",
             "| File | Signatures | Library | Licence | Packages |", "|---|---|---|---|---|"]
    for name, info in sorted(index.items()):
        lines.append(f"| `{name}` | {info['signatures']} | {info['description']} | {info['licence']} | "
                     f"{info['source']} |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    main()
