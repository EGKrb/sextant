"""Builds the signature files shipped with Sextant (sextant/data/sigs) from static libraries of open-source
projects: MSYS2's CLANG64 packages for Windows x64, Ubuntu's development packages for Linux x86-64.

    python tools/make_bundled_sigs.py --msys2 C:\\msys64 --linux \\\\wsl.localhost\\Ubuntu
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from sextant import signatures  # noqa: E402

# name: (platform, description, licence, package, [library files relative to the platform's lib folder])
WINDOWS = {
    "mingw-crt-x64": ("MinGW-w64 C runtime (UCRT and MSVCRT parts, winpthreads, startup code)",
                      "ZPL-2.1 / public domain, MIT (winpthreads)", ["crt", "winpthreads"],
                      ["libmingwex.a", "libmingw32.a", "libucrt.a", "libucrtbase.a", "libmsvcrt.a", "libmoldname.a",
                       "libwinpthread.a", "libssp.a", "crt2.o", "dllcrt2.o", "crtbegin.o", "crtend.o"]),
    "llvm-runtimes-x64": ("LLVM libc++, libc++abi, libunwind and compiler-rt builtins",
                          "Apache-2.0 WITH LLVM-exception", ["libc++", "libunwind", "compiler-rt"],
                          ["libc++.a", "libc++abi.a", "libunwind.a",
                           "clang/{clang}/lib/windows/libclang_rt.builtins-x86_64.a"]),
    "zlib-x64": ("zlib", "Zlib", ["zlib"], ["libz.a"]),
    "zstd-x64": ("Zstandard", "BSD-3-Clause", ["zstd"], ["libzstd.a"]),
    "xz-x64": ("liblzma (XZ Utils)", "0BSD", ["xz"], ["liblzma.a"]),
    "bzip2-x64": ("bzip2", "bzip2-1.0.6", ["bzip2"], ["libbz2.a"]),
    "openssl-x64": ("OpenSSL libcrypto and libssl", "Apache-2.0", ["openssl"], ["libcrypto.a", "libssl.a"]),
    "curl-x64": ("libcurl", "curl", ["curl"], ["libcurl.a"]),
    "libxml2-x64": ("libxml2", "MIT", ["libxml2"], ["libxml2.a"]),
    "libffi-x64": ("libffi", "MIT", ["libffi"], ["libffi.a"]),
    "sqlite3-x64": ("SQLite", "public domain", ["sqlite3"], ["libsqlite3.a"]),
    "pcre2-x64": ("PCRE2 (8-bit)", "BSD-3-Clause WITH PCRE2-exception", ["pcre2"], ["libpcre2-8.a"]),
    "libiconv-x64": ("GNU libiconv", "LGPL-2.1-or-later", ["libiconv"], ["libiconv.a"]),
    "expat-x64": ("Expat", "MIT", ["expat"], ["libexpat.a"]),
    "brotli-x64": ("Brotli", "MIT", ["brotli"], ["libbrotlicommon.a", "libbrotlidec.a", "libbrotlienc.a"]),
}
LINUX = {
    "glibc-x86_64": ("GNU C Library (libc, libm, libmvec, libpthread, librt, libdl, libresolv, libutil)",
                     "LGPL-2.1-or-later", ["libc6-dev"],
                     ["x86_64-linux-gnu/libc.a", "x86_64-linux-gnu/libm-2.43.a", "x86_64-linux-gnu/libmvec.a",
                      "x86_64-linux-gnu/libpthread.a", "x86_64-linux-gnu/librt.a", "x86_64-linux-gnu/libdl.a",
                      "x86_64-linux-gnu/libresolv.a", "x86_64-linux-gnu/libutil.a"]),
    "gcc-runtimes-x86_64": ("GCC runtimes: libstdc++, libsupc++, libgcc, libgcc_eh, libatomic, libgomp, libquadmath",
                            "GPL-3.0-or-later WITH GCC-exception-3.1", ["libstdc++-15-dev", "libgcc-15-dev"],
                            ["gcc/x86_64-linux-gnu/15/libstdc++.a", "gcc/x86_64-linux-gnu/15/libsupc++.a",
                             "gcc/x86_64-linux-gnu/15/libgcc.a", "gcc/x86_64-linux-gnu/15/libgcc_eh.a",
                             "gcc/x86_64-linux-gnu/15/libatomic.a", "gcc/x86_64-linux-gnu/15/libgomp.a",
                             "gcc/x86_64-linux-gnu/15/libquadmath.a"]),
    "zlib-x86_64": ("zlib", "Zlib", ["zlib1g-dev"], ["x86_64-linux-gnu/libz.a"]),
    "libffi-x86_64": ("libffi", "MIT", ["libffi-dev"], ["x86_64-linux-gnu/libffi.a"]),
    "pcre2-x86_64": ("PCRE2 (8-bit)", "BSD-3-Clause WITH PCRE2-exception", ["libpcre2-dev"],
                     ["x86_64-linux-gnu/libpcre2-8.a"]),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--msys2", help="the MSYS2 root (its clang64\\lib is read)")
    ap.add_argument("--clang", default="23", help="the clang version folder of compiler-rt")
    ap.add_argument("--linux", help="a Linux root (its usr/lib is read), e.g. \\\\wsl.localhost\\Ubuntu")
    ap.add_argument("--versions", help="a JSON file {package: version}")
    ap.add_argument("--out", default=os.path.join(ROOT, "sextant", "data", "sigs"))
    args = ap.parse_args()
    versions = json.load(open(args.versions)) if args.versions else {}
    os.makedirs(args.out, exist_ok=True)
    index_path = os.path.join(args.out, "index.json")
    index = json.load(open(index_path)) if os.path.exists(index_path) else {}
    jobs = []
    if args.msys2:
        jobs += [(n, v, os.path.join(args.msys2, "clang64", "lib"), "windows", "MSYS2 CLANG64 mingw-w64-clang-x86_64-")
                 for n, v in WINDOWS.items()]
    if args.linux:
        jobs += [(n, v, os.path.join(args.linux, "usr", "lib"), "linux", "Ubuntu ") for n, v in LINUX.items()]
    for name, (desc, licence, packages, files), lib, platform, origin in jobs:
        t = time.perf_counter()
        paths = [os.path.join(lib, f.format(clang=args.clang).replace("/", os.sep)) for f in files]
        missing = [p for p in paths if not os.path.exists(p)]
        paths = [p for p in paths if os.path.exists(p)]
        if not paths:
            print(f"{name}: no library found", file=sys.stderr)
            continue
        sigs = signatures.make_from_objects(paths, name=name)
        sigs.save(os.path.join(args.out, name + ".sxsig"))
        index[name] = {"description": desc, "platform": platform, "processor": sigs.processor,
                       "licence": licence, "signatures": len(sigs),
                       "source": ", ".join(f"{origin}{p} {versions.get(p, '')}".strip() for p in packages),
                       "libraries": [os.path.basename(p) for p in paths]}
        print(f"{name}: {len(sigs)} signatures, {time.perf_counter() - t:.1f} s"
              + (f" (missing: {', '.join(map(os.path.basename, missing))})" if missing else ""))
    with open(index_path, "w", encoding="utf-8") as f:
        json.dump(dict(sorted(index.items())), f, indent=1)


if __name__ == "__main__":
    main()
