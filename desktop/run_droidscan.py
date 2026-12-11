"""Entry point for the portable Windows build (PyInstaller)."""
import sys

from droidscan.cli import main

if __name__ == "__main__":
    sys.exit(main())
