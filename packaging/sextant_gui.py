"""sextant-gui.exe: the window. A file given on the command line is opened (Explorer's Open with), with its
project (--db) and at an address or a name (--goto) when given."""
import argparse
import sys

from sextant.gui.app import run

if __name__ == "__main__":
    ap = argparse.ArgumentParser(prog="sextant-gui")
    ap.add_argument("file", nargs="?")
    ap.add_argument("--db")
    ap.add_argument("--goto")
    args, _ = ap.parse_known_args()
    sys.exit(run(args.file, db=args.db, goto=args.goto))
