#!/usr/bin/env python3
"""Loophalt MCP server — zero-dependency stdio transport.

Exposes the Loophalt scanner to MCP clients (Claude Code, Cursor and
other coding agents) as three tools:

  scan          run a scan (full, --diff vs a git ref, or --history)
  explain_rule  the full write-up for one rule ID
  list_rules    the rule catalogue (ID, CWE, languages)

Protocol: JSON-RPC 2.0 over stdio, newline-delimited messages, MCP
protocol version 2024-11-05. Standard library only — the same
zero-dependency promise as the scanner itself. The server shells out
to the scanner and relays its JSON report; it implements no scanning
logic of its own. It finds the scanner as the `loophalt.py` shim next
to this file in a checkout, else the installed `loophalt` console
script, else the installed package (`python -m loophalt`).

Run:  python3 loophalt_mcp.py        (then speak MCP on stdin/stdout)
Configure a client with the path to this file, e.g. Claude Code:
  { "mcpServers": { "loophalt": {
      "command": "python3",
      "args": ["/path/to/loophalt_mcp.py"] } } }
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCANNER = os.path.join(HERE, "loophalt.py")


def _scanner_cmd():
    """Command that runs the scanner from this server's layout.

    Checkout: the `loophalt.py` shim sits next to this file.
    Installed (wheel): the shim is not installed — the `loophalt`
    package is — so prefer the `loophalt` console script when it is
    on PATH, else run the installed package as a module.
    """
    if os.path.exists(SCANNER):
        return [sys.executable, SCANNER]
    exe = shutil.which("loophalt")
    if exe:
        return [exe]
    return [sys.executable, "-m", "loophalt"]
PROTOCOL = "2024-11-05"

# Derive the advertised version and rule count from the scanner itself
# so the next release cannot drift again (issue #377). Fall back to the
# current values if the scanner cannot be imported; the selftest pins
# both values against the scanner, so drift is caught in CI.
try:
    sys.path.insert(0, HERE)
    import loophalt as _scanner
    SERVER = {"name": "loophalt", "version": _scanner.VERSION}
    _RULE_COUNT = len(_scanner.RULES)
except Exception:  # pragma: no cover - scanner ships next to this file
    SERVER = {"name": "loophalt", "version": "1.4.0"}
    _RULE_COUNT = 134

MAX_FINDINGS_IN_REPLY = 100

TOOLS = [
    {
        "name": "scan",
        "description": (
            "Scan code for security vulnerabilities with Loophalt "
            f"({_RULE_COUNT} rules, taint tracking). Returns the "
            "findings with rule IDs, severities, locations and fixes."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string",
                         "description": "File or directory to scan."},
                "severity": {"type": "string",
                             "enum": ["critical", "high", "medium"],
                             "description": "Minimum severity to report "
                                            "(default: medium = all)."},
                "diff": {"type": "string",
                         "description": "Git ref (e.g. origin/main): "
                                        "report only findings on lines "
                                        "changed vs this ref."},
                "history": {"type": "boolean",
                            "description": "Scan the git history (all "
                                           "refs) instead of the working "
                                           "tree — finds secrets that "
                                           "were committed and removed."},
                "baseline": {"type": "string",
                             "description": "Path to a baseline JSON file "
                                            "(relative to the scanned root); "
                                            "findings recorded in it are "
                                            "hidden (matches --baseline)."},
                "exclude": {"type": "string",
                            "description": "Comma-separated directory names "
                                           "or patterns to skip (matches "
                                           "--exclude)."},
                "config": {"type": "string",
                           "description": "Path to a Loophalt config JSON "
                                          "file (relative to the scanned "
                                          "root; matches --config)."},
                "max_size": {"type": "integer",
                             "minimum": 1,
                             "description": "Skip files larger than this "
                                            "many kilobytes (minimum 1; "
                                            "matches --max-size)."},
                "cache": {"type": "string",
                          "description": "Path to an incremental scan cache "
                                         "JSON file (.loophalt-cache.json, "
                                         "relative to the scanned directory; "
                                         "matches --cache)."},
                "jobs": {"type": "integer",
                         "minimum": 0,
                         "description": "Number of parallel worker "
                                        "processes (0 = one per CPU, clamped "
                                        "to CPU count; matches --jobs)."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "explain_rule",
        "description": "Explain one Loophalt rule: what it detects, "
                       "why it matters and how to fix it.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rule_id": {"type": "string",
                            "description": "Rule ID, e.g. SQLI002."},
            },
            "required": ["rule_id"],
        },
    },
    {
        "name": "list_rules",
        "description": "List every Loophalt rule with its CWE and "
                       "languages.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _run_scanner(args):
    return subprocess.run(_scanner_cmd() + args,
                          capture_output=True, text=True, cwd=HERE)


def _text(text, is_error=False):
    return {"content": [{"type": "text", "text": text}],
            "isError": is_error}


def _resolve_under_root(scan_path, raw_path, label):
    root = os.path.realpath(
        scan_path if os.path.isdir(scan_path)
        else (os.path.dirname(os.path.abspath(scan_path)) or ".")
    )
    candidate = os.path.realpath(
        raw_path if os.path.isabs(raw_path) else os.path.join(root, raw_path)
    )
    try:
        inside = os.path.commonpath([root, candidate]) == root
    except ValueError:
        inside = False
    if not inside:
        return None, f"loophalt: {label} path escapes scanned root: {raw_path}"
    return candidate, None


def _check_workspace_root(path):
    """If LOOPHALT_MCP_ROOT is configured, ensure path stays inside it."""
    ws = os.environ.get("LOOPHALT_MCP_ROOT", "").strip()
    if not ws:
        return None
    ws_real = os.path.realpath(ws)
    target_real = os.path.realpath(path)
    try:
        inside = os.path.commonpath([ws_real, target_real]) == ws_real
    except ValueError:
        inside = False
    if not inside:
        return f"loophalt: path escapes configured workspace root: {path}"
    return None


def tool_scan(args):
    path = args.get("path", "")
    if not path or not os.path.exists(path):
        return _text(f"loophalt: no such file or directory: {path}",
                     is_error=True)
    ws_err = _check_workspace_root(path)
    if ws_err:
        return _text(ws_err, is_error=True)
    resolved_paths = {}
    for key in ("baseline", "config", "cache"):
        val = args.get(key)
        if val:
            resolved, err = _resolve_under_root(path, str(val), key)
            if err:
                return _text(err, is_error=True)
            if key == "cache":
                if not os.path.isdir(path):
                    return _text(
                        "loophalt: cache requires path to be a directory",
                        is_error=True)
                if not os.path.basename(resolved).endswith(
                        ".loophalt-cache.json"):
                    return _text(
                        "loophalt: cache filename must end with "
                        ".loophalt-cache.json",
                        is_error=True)
            resolved_paths[key] = resolved
    max_size = args.get("max_size")
    if max_size is not None:
        max_size = int(max_size)
        if max_size < 1:
            return _text("loophalt: max_size must be >= 1", is_error=True)
    jobs = args.get("jobs")
    if jobs is not None:
        jobs = int(jobs)
        if jobs < 0:
            return _text("loophalt: jobs must be >= 0", is_error=True)
        cpu_cap = os.cpu_count() or 1
        if jobs > cpu_cap:
            jobs = cpu_cap
    with tempfile.NamedTemporaryFile(suffix=".json",
                                     delete=False) as tmp:
        out_path = tmp.name
    try:
        cmd = ["scan", path, "--json", out_path, "--no-color"]
        if args.get("severity"):
            cmd += ["--severity", args["severity"]]
        if args.get("diff"):
            cmd += ["--diff", args["diff"]]
        if args.get("history"):
            cmd += ["--history"]
        for key in ("baseline", "config", "cache"):
            if key in resolved_paths:
                cmd += [f"--{key}", resolved_paths[key]]
        if args.get("exclude"):
            cmd += ["--exclude", str(args["exclude"])]
        if max_size is not None:
            cmd += ["--max-size", str(max_size)]
        if jobs is not None:
            cmd += ["--jobs", str(jobs)]
        proc = _run_scanner(cmd)
        if proc.returncode == 2:
            return _text(proc.stderr.strip() or "loophalt: scan error",
                         is_error=True)
        with open(out_path) as fh:
            report = json.load(fh)
    finally:
        os.unlink(out_path)
    findings = report.get("findings", [])
    if not findings:
        return _text(f"No loophalts found in {path}.")
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    head = (f"Loophalt found {len(findings)} issue(s) in {path}: "
            + ", ".join(f"{n} {sev}" for sev, n in
                        sorted(counts.items())) + "\n")
    lines = [head]
    for f in findings[:MAX_FINDINGS_IN_REPLY]:
        lines.append(f"- [{f['severity']}] {f['rule_id']} "
                     f"{f['path']}:{f['line']} — {f['title']}\n"
                     f"  fix: {f['fix']}")
    if len(findings) > MAX_FINDINGS_IN_REPLY:
        lines.append(f"… and {len(findings) - MAX_FINDINGS_IN_REPLY} "
                     "more (raise the severity floor to narrow).")
    return _text("\n".join(lines))


def tool_explain(args):
    rid = (args.get("rule_id") or "").strip()
    if not rid:
        return _text("explain_rule needs a rule_id.", is_error=True)
    proc = _run_scanner(["scan", "--explain", rid, "."])
    out = (proc.stdout or proc.stderr).strip()
    return _text(out or f"no explanation for {rid}",
                 is_error=proc.returncode != 0)


def tool_rules(_args):
    proc = _run_scanner(["scan", "--rules", "."])
    return _text((proc.stdout or "").strip(),
                 is_error=proc.returncode != 0)


TOOL_FUNCS = {"scan": tool_scan, "explain_rule": tool_explain,
              "list_rules": tool_rules}


def handle(msg):
    """One JSON-RPC message in -> one response dict (or None)."""
    method = msg.get("method", "")
    mid = msg.get("id")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": PROTOCOL,
            "capabilities": {"tools": {}},
            "serverInfo": SERVER}}
    if method.startswith("notifications/"):
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid,
                "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = msg.get("params") or {}
        fn = TOOL_FUNCS.get(params.get("name", ""))
        if fn is None:
            return {"jsonrpc": "2.0", "id": mid, "error": {
                "code": -32602,
                "message": f"unknown tool: {params.get('name')}"}}
        try:
            result = fn(params.get("arguments") or {})
        except Exception as exc:  # a tool bug must not kill the server
            result = _text(f"loophalt tool error: {exc}", is_error=True)
        return {"jsonrpc": "2.0", "id": mid, "result": result}
    if mid is not None:
        return {"jsonrpc": "2.0", "id": mid, "error": {
            "code": -32601, "message": f"method not found: {method}"}}
    return None


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        resp = handle(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
