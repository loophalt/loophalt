#!/usr/bin/env python3
"""Thin shim — the scanner now lives in the loophalt/ package (issue #30).

`python3 loophalt.py scan ...` keeps working exactly as before: this file
re-exports the package and runs its main(). The GitHub Action, the
pre-commit hook and `pip install loophalt` keep working unchanged.
(The `loophalt` shell launcher retired — the `loophalt/` directory took
its name; the `pip install` console script covers that use.)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from loophalt import *  # noqa: F401,F403
from loophalt import main

if __name__ == "__main__":
    sys.exit(main())
