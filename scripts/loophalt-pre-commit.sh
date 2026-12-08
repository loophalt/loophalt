#!/bin/sh
# pre-commit hook entry for Loophalt (issue #53).
#
# pre-commit passes every staged file in one invocation, and
# `loophalt scan` takes several paths (issue #47), so one scan covers
# them all. The scanner exits 1 when a file has critical/high findings,
# 2 on a scanner error, 0 when all files pass.
set -u
ROOT="$(dirname "$0")/.."
if [ "$#" -eq 0 ]; then
    exit 0
fi
# The `--` separator keeps a staged filename that looks like an
# option (e.g. a file literally named `--rules`) from being parsed
# as a scanner flag: without it the scanner would handle --rules and
# exit before scanning any staged file.
# The `loophalt` shell launcher retired with the package split (issue #30):
# the loophalt/ package directory took its name. Call the shim directly.
exec python3 "$ROOT/loophalt.py" scan --no-color -- "$@"
