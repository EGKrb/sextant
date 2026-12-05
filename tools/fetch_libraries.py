"""Downloads the static libraries the shipped signatures are made from: several versions of each package, for
several toolchains (MSYS2's CLANG64, UCRT64 and MINGW64 for Windows x64, MINGW32 for Windows x86) and Linux
releases (Ubuntu for x86-64, Debian for ARM64). Only the .a and .o files are kept.

    python tools/fetch_libraries.py <cache folder> [--versions 3]

Each package lands in <cache>/<source>/<package>-<version>/ with a manifest (sources.json) of what was fetched.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import sys
import tarfile
import time
import urllib.request

MSYS2 = "https://repo.msys2.org/mingw/{env}/"
MSYS2_PREFIX = {"clang64": "mingw-w64-clang-x86_64", "ucrt64": "mingw-w64-ucrt-x86_64",
                "mingw64": "mingw-w64-x86_64", "mingw32": "mingw-w64-i686"}
# package -> how many upstream versions to take
MSYS2_PACKAGES = {
    "crt-git": 2, "winpthreads": 2, "gcc": 1, "libc++": 2, "libunwind": 1, "compiler-rt": 2,
    "zlib": 3, "openssl": 3, "zstd": 2, "xz": 3, "bzip2": 1, "sqlite3": 3, "curl": 2, "libxml2": 2,
    "expat": 3, "pcre2": 3, "brotli": 3, "libffi": 3, "libiconv": 2,
}
CLANG_ONLY = {"libc++", "libunwind", "compiler-rt"}
GCC_ONLY = {"gcc"}

# x86-64: Ubuntu (a mirror that keeps the older releases' packages); ARM64: Debian
LINUX_POOLS = {"amd64": ("Ubuntu", "https://mirrors.edge.kernel.org/ubuntu/pool/main/"),
               "arm64": ("Debian", "http://deb.debian.org/debian/pool/main/")}
# source package -> binary packages; the versions are taken from the pool (one per Ubuntu / Debian release)
LINUX_PACKAGES = {
    "glibc": ["libc6-dev"],
    "gcc-15": ["libstdc++-15-dev", "libgcc-15-dev"], "gcc-14": ["libstdc++-14-dev", "libgcc-14-dev"],
    "gcc-13": ["libstdc++-13-dev", "libgcc-13-dev"], "gcc-12": ["libstdc++-12-dev", "libgcc-12-dev"],
    "gcc-11": ["libstdc++-11-dev", "libgcc-11-dev"], "gcc-10": ["libstdc++-10-dev", "libgcc-10-dev"],
    "gcc-9": ["libstdc++-9-dev", "libgcc-9-dev"],
    "zlib": ["zlib1g-dev"], "libffi": ["libffi-dev"], "pcre2": ["libpcre2-dev"], "openssl": ["libssl-dev"],
    "libzstd": ["libzstd-dev"], "xz-utils": ["liblzma-dev"], "bzip2": ["libbz2-dev"],
    "sqlite3": ["libsqlite3-dev"], "expat": ["libexpat1-dev"],
}
LINUX_VERSIONS = 5          # the most recent versions of each Linux package
LINUX_MORE = {"glibc": 9}   # the C library: the older releases' too (Ubuntu 18.04 has 2.27)


def get(url: str, tries: int = 4) -> bytes:
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "sextant-fetch"})
            with urllib.request.urlopen(req, timeout=300) as r:
                return r.read()
        except Exception:
            if i == tries - 1:
                raise
            time.sleep(2 + 3 * i)
    return b""


def version_key(v: str):
    """a sort key for package versions (numbers compare as numbers, before letters)"""
    v = re.sub(r"^\d+:", "", v.lower())
    return [(0, int(x), "") if x.isdigit() else (1, 0, x) for x in re.findall(r"\d+|[a-z]+", v)]


def keep_libraries(members, dest: str) -> list[str]:
    os.makedirs(dest, exist_ok=True)
    kept = []
    for name, data in members:
        base = os.path.basename(name)
        if not (base.endswith(".a") or base.endswith(".o")) or base.endswith(".dll.a"):
            continue
        rel = name.lstrip("./")
        path = os.path.join(dest, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        kept.append(rel)
    return kept


def tar_members(data: bytes, compression: str):
    if compression == "zst":
        import compression.zstd as zstd
        data = zstd.decompress(data)
        mode = "r:"
    elif compression == "xz":
        mode = "r:xz"
    elif compression == "gz":
        mode = "r:gz"
    else:
        mode = "r:"
    with tarfile.open(fileobj=io.BytesIO(data), mode=mode) as t:
        for m in t.getmembers():
            if m.isfile():
                yield m.name, t.extractfile(m).read()


def deb_members(data: bytes):
    """the files of a .deb (an ar archive holding data.tar.*)"""
    pos = 8
    while pos + 60 <= len(data):
        head = data[pos:pos + 60]
        name = head[:16].decode("latin-1").strip().rstrip("/")
        size = int(head[48:58].decode("latin-1").strip())
        body = data[pos + 60:pos + 60 + size]
        pos += 60 + size + (size & 1)
        if name.startswith("data.tar"):
            yield from tar_members(body, name.rsplit(".", 1)[-1] if "." in name[8:] else "")


# ---------------------------------------------------------------------------------------------------- MSYS2 ---
def fetch_msys2(cache: str, manifest: dict, versions: int):
    for env, prefix in MSYS2_PREFIX.items():
        listing = get(MSYS2.format(env=env)).decode("utf-8", "replace")
        files = re.findall(r'href="(' + re.escape(prefix) + r'-[^"]+\.pkg\.tar\.(?:zst|xz))"', listing)
        by_pkg: dict[str, dict[str, str]] = {}
        for f in files:
            m = re.match(re.escape(prefix) + r"-(.+?)-((?:\d+:)?[0-9][^-]*)-(\d+)-any\.pkg\.tar\.(zst|xz)$", f)
            if m:
                pkg, ver, rel = m.group(1), m.group(2), int(m.group(3))
                cur = by_pkg.setdefault(pkg, {}).get(ver)
                if cur is None or rel > int(re.search(r"-(\d+)-any", cur).group(1)):
                    by_pkg[pkg][ver] = f
        for pkg, n in MSYS2_PACKAGES.items():
            if env == "clang64" and pkg in GCC_ONLY or env != "clang64" and pkg in CLANG_ONLY:
                continue
            if env == "mingw32" and pkg in CLANG_ONLY:
                continue
            choices = by_pkg.get(pkg) or by_pkg.get(pkg + "-git") or {}
            for ver in sorted(choices, key=version_key)[-n:]:
                fname = choices[ver]
                dest = os.path.join(cache, f"msys2-{env}", f"{pkg}-{ver}")
                key = f"msys2-{env}/{pkg}-{ver}"
                if key in manifest and os.path.isdir(dest):
                    continue
                print(f"{key}: {fname}", flush=True)
                data = get(MSYS2.format(env=env) + fname)
                kept = keep_libraries(tar_members(data, fname.rsplit(".", 1)[-1]), dest)
                manifest[key] = {"source": f"MSYS2 {env.upper()}", "package": f"{prefix}-{pkg}", "version": ver,
                                 "file": fname, "libraries": kept}


# ---------------------------------------------------------------------------------------------------- Linux ---
def fetch_linux(cache: str, manifest: dict):
    for arch, (distro, pool) in LINUX_POOLS.items():
        for src, binaries in LINUX_PACKAGES.items():
            folder = f"{src[0] if not src.startswith('lib') else src[:4]}/{src}/"
            try:
                listing = get(pool + folder).decode("utf-8", "replace")
            except Exception as e:
                print(f"{distro} {arch} {src}: {e}", file=sys.stderr)
                continue
            for binary in binaries:
                found = re.findall(r'href="(' + re.escape(binary) + r'_([^_"]+)_' + arch + r'\.deb)"', listing)
                # one version per upstream release (the latest build of each)
                by_upstream: dict[str, tuple[str, str]] = {}
                for fname, ver in found:
                    up = re.sub(r"^\d+:", "", ver).split("-")[0]
                    cur = by_upstream.get(up)
                    if cur is None or version_key(ver) > version_key(cur[1]):
                        by_upstream[up] = (fname, ver)
                for up in sorted(by_upstream, key=version_key)[-LINUX_MORE.get(src, LINUX_VERSIONS):]:
                    fname, ver = by_upstream[up]
                    key = f"linux-{arch}/{binary}-{ver}"
                    dest = os.path.join(cache, f"linux-{arch}", f"{binary}-{ver}".replace(":", "_"))
                    if key in manifest and os.path.isdir(dest):
                        continue
                    print(f"{key}: {fname}", flush=True)
                    try:
                        data = get(pool + folder + fname)
                    except Exception as e:
                        print(f"  {e}", file=sys.stderr)
                        continue
                    kept = keep_libraries(deb_members(data), dest)
                    manifest[key] = {"source": f"{distro} {arch}", "package": binary, "version": ver,
                                     "file": fname, "libraries": kept}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cache")
    ap.add_argument("--versions", type=int, default=3)
    ap.add_argument("--only", choices=["msys2", "linux"])
    args = ap.parse_args()
    os.makedirs(args.cache, exist_ok=True)
    path = os.path.join(args.cache, "sources.json")
    manifest = json.load(open(path)) if os.path.exists(path) else {}
    try:
        if args.only != "linux":
            fetch_msys2(args.cache, manifest, args.versions)
        if args.only != "msys2":
            fetch_linux(args.cache, manifest)
    finally:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=1)
    print(f"{len(manifest)} packages in {args.cache}")


if __name__ == "__main__":
    main()
