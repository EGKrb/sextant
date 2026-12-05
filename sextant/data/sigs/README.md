# Signature pack

The signatures of common libraries are published apart from the sources, as a release of this repository
(`signatures-<date>`): too large for git. The installer and the release archive hold them; from the sources:

    python -m sextant sigupdate

downloads the latest pack into your user folder (`%LOCALAPPDATA%\Sextant\pack`). `tools/fetch_libraries.py`
and `tools/make_bundled_sigs.py --pack` make a pack.
