"""Loophalt command-line interface: argument parsing, --diff /
--history helpers and main().
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

from .config import SEV_ORDER, VERSION, load_config, load_ignore_patterns
from .engine import Color, _rule_errors, _scan_roots, read_text
from .rules import RULES, explain_rule, rule_cwe, write_rules_json
from .reports import _baseline_key, _baseline_root, load_baseline, print_annotations, print_fix_dry, print_report, write_baseline, write_gitlab, write_html, write_json, write_junit, write_sarif


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    p = argparse.ArgumentParser(
        prog="loophalt",
        description="Loophalt v%s — static security scanner for "
                    "JS/TS, Python, Go and PHP." % VERSION)
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="scan files or directories")
    s.add_argument("paths", nargs="*", metavar="path",
                   help="one or more files or directories to scan "
                        "(not needed with --rules or --explain)")
    s.add_argument("--json", dest="json_out", metavar="FILE",
                   help="write findings as JSON (with --rules: the "
                        "rule catalogue as JSON)")
    s.add_argument("--sarif", dest="sarif_out", metavar="FILE",
                   help="write findings as SARIF 2.1.0")
    s.add_argument("--format", default="text",
                   choices=["text", "annotations"],
                   help="output format: text (default) or annotations "
                        "(GitHub workflow commands, one ::error/::warning "
                        "per finding — no SARIF upload needed)")
    s.add_argument("--annotations", action="store_true",
                   help="shorthand for --format annotations")
    s.add_argument("--fix-dry", action="store_true",
                   help="print suggested patches as diffs (never modifies)")
    s.add_argument("--severity", default="medium",
                   choices=["critical", "high", "medium"],
                   help="minimum severity for the whole run: findings "
                        "below it appear in no output (console, JSON, "
                        "SARIF, HTML, JUnit, GitLab, baseline) and never "
                        "affect the exit code (default: medium)")
    s.add_argument("--fail-on", default=None, dest="fail_on",
                   choices=["critical", "high", "medium", "never"],
                   help="exit 1 when a finding at or above this severity "
                        "survives filtering (default: high); 'never' "
                        "always exits 0. Affects the exit code only, not "
                        "what --severity reports")
    s.add_argument("--exclude", default="",
                   help="comma-separated dir names to skip")
    s.add_argument("--max-size", type=int, default=1024, metavar="KB",
                   help="skip files larger than KB kilobytes (default: "
                        "1024); 0 disables the size cap. Files with a "
                        "NUL byte in the first 8 KB are always skipped "
                        "as binary, unless they are UTF-16 text.")
    s.add_argument("--no-color", action="store_true",
                   help="disable colored output")
    s.add_argument("--config", metavar="FILE",
                   help="config file (default: .loophalt.json in the "
                        "scanned root, if present)")
    s.add_argument("--baseline", metavar="FILE",
                   help="baseline file: findings recorded in it are "
                        "hidden (see --write-baseline)")
    s.add_argument("--write-baseline", metavar="FILE",
                   dest="write_baseline",
                   help="scan, write all findings to this baseline "
                        "file, exit 0")
    s.add_argument("--html", metavar="FILE", dest="html_out",
                   help="also write a self-contained HTML report")
    s.add_argument("--junit", metavar="FILE", dest="junit_out",
                   help="also write a JUnit XML report (for CI dashboards)")
    s.add_argument("--gitlab", metavar="FILE", dest="gitlab_out",
                   help="also write a GitLab SAST report (schema 15.x)")
    s.add_argument("--cache", metavar="FILE",
                   help="opt-in incremental cache file: repeat scans "
                        "reuse findings for unchanged files (see README)")
    s.add_argument("--jobs", type=int, default=1, metavar="N",
                   help="scan files with N parallel workers (default: "
                        "1, sequential); 0 means one worker per CPU. "
                        "Findings, order, summary counts and exit code "
                        "are identical at any job count (see README)")
    s.add_argument("--rules", action="store_true",
                   help="list all rule IDs and exit")
    s.add_argument("--diff", metavar="REF", default=None,
                   help="only report findings on lines changed vs the "
                        "given git ref (e.g. --diff HEAD, --diff "
                        "origin/main) — for PR-scoped CI scans")
    s.add_argument("--history", action="store_true",
                   help="scan the git HISTORY (all refs) of the target "
                        "repo instead of its working tree — catches "
                        "secrets that were committed and later removed")
    s.add_argument("--explain", metavar="RULEID",
                   help="show detail for one rule ID and exit")
    return p


def _changed_lines(root, ref):
    """{abspath: set(line numbers)} added/modified under `root` vs the
    git ref, from `git diff --unified=0 --relative`. Raises ValueError
    with git's own message when the ref or repo cannot be read."""
    proc = subprocess.run(
        ["git", "-C", root, "diff", "--unified=0", "--no-color",
         "--relative", ref, "--", "."],
        capture_output=True, text=True)
    if proc.returncode != 0:
        raise ValueError((proc.stderr or "git diff failed").strip())
    changed = {}
    cur = None
    for line in proc.stdout.splitlines():
        if line.startswith("+++ "):
            target = line[4:].strip()
            if target == "/dev/null" or not target.startswith("b/"):
                cur = None
                continue
            cur = os.path.abspath(os.path.join(root, target[2:]))
            changed.setdefault(cur, set())
        elif line.startswith("@@") and cur is not None:
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if m:
                start = int(m.group(1))
                count = int(m.group(2)) if m.group(2) is not None else 1
                for ln in range(start, start + count):
                    changed[cur].add(ln)
    return changed


def _materialize_history(root, cap=2000):
    """Write every unique blob from the repo's history (all refs)
    into a temp tree as <sha12>/<path>, so the normal scanner can run
    over history unchanged. Returns (tmpdir, {tmpfile: (path, sha)},
    total_blobs). A file target selects its containing repository,
    not just that file's history. Raises ValueError outside a git repo."""
    if os.path.isfile(root):
        root = os.path.dirname(os.path.abspath(root))
    def git(*a):
        proc = subprocess.run(["git", "-C", root] + list(a),
                              capture_output=True, text=True)
        if proc.returncode != 0:
            raise ValueError((proc.stderr or "git failed").strip())
        return proc.stdout
    git("rev-parse", "--git-dir")
    paths = {}
    for line in git("rev-list", "--all", "--objects").splitlines():
        sha, _, path = line.partition(" ")
        if path and sha not in paths:
            paths[sha] = path
    types = {}
    for line in git("cat-file", "--batch-all-objects",
                    "--batch-check=%(objectname) %(objecttype)"
                    ).splitlines():
        sha, _, t = line.partition(" ")
        types[sha] = t
    blobs = sorted(s for s, t in types.items()
                   if t == "blob" and s in paths)
    total = len(blobs)
    tmpdir = tempfile.mkdtemp(prefix="loophalt-history-")
    mapping = {}
    for sha in blobs[:cap]:
        rel = paths[sha]
        dest = os.path.join(tmpdir, sha[:12], rel)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        proc = subprocess.run(["git", "-C", root, "cat-file", "blob", sha],
                              capture_output=True)
        if proc.returncode != 0 or len(proc.stdout) > 1024 * 1024:
            continue
        with open(dest, "wb") as fh:
            fh.write(proc.stdout)
        mapping[os.path.abspath(dest)] = (rel, sha)
    return tmpdir, mapping, total


def _write_report(write, out_path, label):
    """Run a report writer, reporting an unwritable path cleanly.

    Returns True when the report was written. A failed write used to
    escape as a raw traceback with exit code 1 — indistinguishable
    from "findings found" — so CI could not tell a broken report path
    from a dirty scan (issue #203). Only OSError is caught: anything
    else is a bug in the writer and should still surface.
    """
    try:
        write()
    except OSError as exc:
        print(f"loophalt: cannot write {out_path}: "
              f"{exc.strerror or exc}", file=sys.stderr)
        return False
    print(f"{label}: {out_path}")
    return True


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    args.fail_on_explicit = args.fail_on is not None
    args.fail_on = args.fail_on or "high"
    # each CLI run counts its own rule exceptions (issue #103)
    _rule_errors.clear()

    if args.command == "scan" and args.explain:
        # --rules already loads the config to list custom rules; do the
        # same here so both commands know the same ids (issue #200).
        explain_config = load_config(
            args.config, args.paths[0] if args.paths else ".")
        return explain_rule(args.explain,
                            explain_config.get("custom_rules", []))

    if args.command == "scan" and args.rules:
        rules_config = load_config(args.config,
                                   args.paths[0] if args.paths else ".")
        if args.json_out:
            # Machine-readable catalogue (issue #149); the plain
            # --rules table below stays byte-identical.
            if not _write_report(
                    lambda: write_rules_json(args.json_out),
                    args.json_out, "JSON report"):
                return 2
            return 0
        for rid, langs, _fn in RULES:
            print(f"{rid:10} {rule_cwe(rid):10} {','.join(langs)}")
        for rule in rules_config.get("custom_rules", []):
            print(f"{rule['id']:10} {'':10} "
                  f"{','.join(rule['languages'])} (custom)")
        print(f"\n{len(RULES)} rules total.")
        return 0

    if not args.paths:
        parser.error("the following arguments are required: path")

    missing = [p for p in args.paths if not os.path.exists(p)]
    if missing:
        for p in missing:
            print(f"loophalt: no such file or directory: {p}",
                  file=sys.stderr)
        return 2

    if args.max_size < 0:
        # A negative cap would silently behave like 0 (no cap);
        # reject it loudly instead (issue #229).
        print("loophalt: --max-size must be >= 0", file=sys.stderr)
        return 2

    if args.jobs < 0:
        # A negative worker count has no meaning; 0 already means
        # "one worker per CPU" (issue #28).
        print("loophalt: --jobs must be >= 0", file=sys.stderr)
        return 2

    use_color = not args.no_color and sys.stdout.isatty()
    color = Color(use_color)

    excludes = [e.strip() for e in args.exclude.split(",") if e.strip()]
    # --history: materialize every unique blob version from the repo's
    # git history into a temp tree and scan THAT; config/ignore still
    # come from the real root. Findings are re-labelled path@sha after
    # the scan (below).
    history_map = None
    scan_paths = args.paths
    if getattr(args, "history", False):
        if len(args.paths) != 1:
            print("loophalt: --history takes exactly one repo path",
                  file=sys.stderr)
            return 2
        try:
            tmpdir, history_map, total_blobs = _materialize_history(
                args.paths[0])
        except ValueError as exc:
            print(f"loophalt: --history: {exc}", file=sys.stderr)
            return 2
        import atexit
        atexit.register(shutil.rmtree, tmpdir, ignore_errors=True)
        print(f"loophalt: scanning {len(history_map)} unique file "
              f"version(s) from git history ({total_blobs} blobs)",
              file=sys.stderr)
        scan_paths = [tmpdir]
    # Each root keeps its own .loophalt.json / .loophaltignore; an
    # explicit --config wins for every root.
    plan = [(root, load_config(args.config, orig),
             load_ignore_patterns(orig))
            for root, orig in zip(scan_paths, args.paths)]
    stats = {}
    findings, ignored = _scan_roots(plan, excludes,
                                    cache_path=args.cache, stats=stats,
                                    max_size_kb=args.max_size,
                                    jobs=args.jobs)
    cached = stats.get("cached", 0)
    skipped = stats.get("skipped", 0)

    # --severity is the minimum severity for the whole run (issue #71):
    # filter once, here, so the console report, every report writer
    # (JSON/SARIF/HTML/JUnit/GitLab), the summary counts, baseline
    # records and the exit-code decision all see the same findings and
    # can never contradict each other. Filtering after cache retrieval
    # keeps the cache severity-agnostic.
    findings = [f for f in findings
                if SEV_ORDER[f.severity] <= SEV_ORDER[args.severity]]

    if getattr(args, "diff", None):
        # Diff-aware scan (competitor study): keep only findings on
        # lines the change actually touched, so a PR scan is not
        # drowned in pre-existing findings on legacy lines.
        changed = {}
        for root in args.paths:
            base = root if os.path.isdir(root) else os.path.dirname(root)
            try:
                changed.update(_changed_lines(base, args.diff))
            except ValueError as exc:
                print(f"loophalt: --diff {args.diff}: {exc}",
                      file=sys.stderr)
                return 2
        findings = [f for f in findings
                    if f.line in changed.get(os.path.abspath(f.path),
                                             set())]

    if history_map:
        for f in findings:
            orig = history_map.get(os.path.abspath(f.path))
            if orig:
                f.path = f"{orig[0]}@{orig[1][:8]}"

    if stats.get("scanned", 0) == 0:
        # A scan whose only scannable files were ignored or excluded
        # is not "nothing scannable found" (issue #155): say so, so
        # the warning does not contradict the skipped-file count.
        if ignored or skipped:
            print(f"loophalt: warning: scanned 0 files under "
                  f"{', '.join(args.paths)} "
                  f"(all scannable files were ignored/excluded)",
                  file=sys.stderr)
        else:
            print(f"loophalt: warning: scanned 0 files under "
                  f"{', '.join(args.paths)} "
                  f"(nothing scannable found)", file=sys.stderr)

    if args.write_baseline:
        try:
            scan_roots = getattr(args, "paths", None) or [args.path]
            baseline_root = _baseline_root(scan_roots)
        except ValueError as exc:
            print(f"loophalt: cannot write baseline: {exc}",
                  file=sys.stderr)
            return 2
        try:
            write_baseline(findings, args.write_baseline, baseline_root)
        except OSError as exc:
            print(f"loophalt: cannot write {args.write_baseline}: "
                  f"{exc.strerror or exc}", file=sys.stderr)
            return 2
        print(f"Baseline written: {args.write_baseline} "
              f"({len(findings)} findings recorded)")
        return 0
    if args.baseline:
        try:
            known = load_baseline(args.baseline)
        except (OSError, ValueError, KeyError) as exc:
            print(f"loophalt: cannot read baseline {args.baseline}: "
                  f"{exc}", file=sys.stderr)
            return 2
        try:
            scan_roots = getattr(args, "paths", None) or [args.path]
            baseline_root = _baseline_root(scan_roots)
        except ValueError as exc:
            print(f"loophalt: cannot read baseline: {exc}",
                  file=sys.stderr)
            return 2
        findings = [f for f in findings
                    if (_baseline_key(f, baseline_root) not in known and
                        _baseline_key(f) not in known)]

    if args.format == "annotations" or args.annotations:
        print_annotations(findings, args.severity)
    else:
        print_report(findings, color, args.severity)
    if ignored:
        print(color.dim(f"{ignored} file(s) skipped by .loophaltignore"))
    if skipped:
        print(color.dim(f"{skipped} file(s) skipped (binary or oversized)"))
    if args.cache:
        print(color.dim(f"{cached} file(s) served from cache "
                        f"({args.cache})"))

    if args.json_out:
        if not _write_report(
                lambda: write_json(findings, args.json_out, ignored,
                                   cached=cached, skipped=skipped,
                                   rule_errors=len(_rule_errors)),
                args.json_out, "JSON report"):
            return 2
    if args.sarif_out:
        # Custom rules come from every root's config; dedupe by id so
        # a rule defined under two roots gets one SARIF card.
        custom_rules = []
        seen_custom = set()
        for _root, _cfg, _ign in plan:
            for rule in _cfg.get("custom_rules", []):
                if rule.get("id") not in seen_custom:
                    seen_custom.add(rule.get("id"))
                    custom_rules.append(rule)
        if not _write_report(
                lambda: write_sarif(findings, args.sarif_out,
                                    custom_rules),
                args.sarif_out, "SARIF report"):
            return 2
    if args.html_out:
        if not _write_report(
                lambda: write_html(findings, args.html_out),
                args.html_out, "HTML report"):
            return 2
    if args.junit_out:
        if not _write_report(
                lambda: write_junit(findings, args.junit_out),
                args.junit_out, "JUnit report"):
            return 2
    if args.gitlab_out:
        if not _write_report(
                lambda: write_gitlab(findings, args.gitlab_out),
                args.gitlab_out, "GitLab SAST report"):
            return 2
    if args.fix_dry:
        print(color.bold("\n── Suggested fixes (dry run — nothing modified) ──\n"))
        files_lines = {}
        for path in {f.path for f in findings}:
            try:
                files_lines[path] = read_text(path).splitlines()
            except OSError:
                continue
        print_fix_dry(findings, files_lines)

    if args.fail_on == "never":
        return 0
    bad = any(SEV_ORDER[f._threshold_severity if args.fail_on_explicit
                         else f.severity] <= SEV_ORDER[args.fail_on]
              for f in findings)
    return 1 if bad else 0
