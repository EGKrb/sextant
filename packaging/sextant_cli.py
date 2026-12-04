"""sextant.exe: the command line (and `sextant.exe gui` for the window)."""
import sys

from sextant.cli import main

if __name__ == "__main__":
    sys.exit(main())
