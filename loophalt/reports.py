"""Loophalt report writers: terminal, GitHub annotations, JSON,
SARIF, HTML, JUnit, GitLab SAST, baselines and --fix-dry suggestions.
"""

import difflib
from datetime import datetime, timezone
import hashlib
import html
import json
import os
import re
import xml.etree.ElementTree as ET

from .config import RULE_DOC_URL, SEVERITIES, SEV_ORDER, VERSION, rule_help_uri
from .engine import sev_color
from .rules import RULES, _CWE_TAXONOMY_GUID, _load_all_rule_meta, cwe_help_uri, cwe_taxa, rule_cwe


# ---------------------------------------------------------------------------
# Output: terminal
# ---------------------------------------------------------------------------

def print_report(findings, color, min_sev="medium"):
    sev_ok = lambda s: SEV_ORDER[s] <= SEV_ORDER[min_sev]
    shown = [f for f in findings if sev_ok(f.severity)]
    if not shown:
        print(color.green("✓ No loophalts found."))
        return
    counts = {}
    for f in shown:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = ", ".join(
        f"{sev_color(color, s)(str(counts.get(s, 0)) + ' ' + s)}"
        for s in SEVERITIES if counts.get(s))
    print(color.bold(f"Loophalt found {len(shown)} issue(s): {summary}\n"))
    for sev in SEVERITIES:
        group = sorted((f for f in shown if f.severity == sev),
                       key=lambda f: (-f.priority_score(), f.path, f.line))
        if not group:
            continue
        print(sev_color(color, sev)(f"── {sev.upper()} ({len(group)}) " +
                                   "─" * 50))
        for f in group:
            print(f"  {color.bold(f.rule_id)} {f.title} "
                  f"{color.dim('[' + f.priority_band() + ']')}")
            print(f"  {color.dim(f.path)}:{color.bold(str(f.line))}")
            print(f"  {color.dim('›')} {f.snippet}")
            if f.taint:
                print(f"  {color.red('taint:')} {f.taint}")
            if f.trace:
                hops = " → ".join("line %d (%s)" % (ln, label)
                                   for ln, label in f.trace)
                print(f"  {color.red('trace:')} {hops}")
            print(f"  {color.dim('why:')} {f.why}")
            print(f"  {color.green('fix:')} {f.fix}\n")


# ---------------------------------------------------------------------------
# Output: GitHub workflow-command annotations (issue #27)
# ---------------------------------------------------------------------------

def _escape_workflow_data(text):
    """Escape message data for a GitHub workflow command.

    The workflow-command spec escapes ``%`` first, then carriage
    return and line feed.
    """
    return (text.replace("%", "%25")
                .replace("\r", "%0D")
                .replace("\n", "%0A"))


def _escape_workflow_property(text):
    """Escape a workflow-command property value.

    Properties escape ``%``, ``\r`` and ``\n`` like message data, plus
    ``:`` and ``,`` — which would otherwise end the property list.
    The ``%`` step runs first (via _escape_workflow_data) so the
    ``%`` introduced by e.g. ``%3A`` is not escaped a second time.
    """
    return (_escape_workflow_data(text)
            .replace(":", "%3A")
            .replace(",", "%2C"))


_ANNOTATION_COMMAND = {"critical": "error", "high": "error",
                       "medium": "warning"}


def annotation_line(finding):
    """One workflow command for a finding, e.g.::

        ::error file=app.py,line=3,title=SEC002::Hardcoded password — ...

    Critical/high findings become ``::error``, medium ones
    ``::warning`` — the same mapping write_sarif uses for SARIF
    levels. The message is the rule title plus the offending source
    line, with workflow-command escaping applied.
    """
    command = _ANNOTATION_COMMAND[finding.severity]
    props = ("file=" + _escape_workflow_property(finding.path) +
             ",line=" + str(finding.line) +
             ",title=" + _escape_workflow_property(finding.rule_id))
    message = _escape_workflow_data(
        f"{finding.title} — {finding.snippet}")
    return f"::{command} {props}::{message}"


def print_annotations(findings, min_sev="medium"):
    """Print one workflow command per finding (issue #27).

    Replaces the human report when ``--format annotations`` is used,
    so a GitHub Actions step annotates the PR diff with no SARIF
    upload step. The ``--severity`` filter applies exactly as it
    does to the human report, and the exit code is unchanged.
    """
    sev_ok = lambda s: SEV_ORDER[s] <= SEV_ORDER[min_sev]
    for f in findings:
        if sev_ok(f.severity):
            print(annotation_line(f))


# ---------------------------------------------------------------------------
# Output: JSON / SARIF
# ---------------------------------------------------------------------------

def write_json(findings, out_path, ignored=0, cached=0, skipped=0,
               rule_errors=0):
    data = {
        "tool": "loophalt",
        "version": VERSION,
        "findings": [f.to_dict() for f in findings],
        "summary": {
            s: sum(1 for f in findings if f.severity == s)
            for s in SEVERITIES
        },
    }
    data["summary"]["ignored"] = ignored
    data["summary"]["cached"] = cached
    data["summary"]["skipped"] = skipped
    data["summary"]["rule_errors"] = rule_errors
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    return out_path


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning"}


def write_sarif(findings, out_path, custom_rules=None):
    """SARIF 2.1.0 report.

    The `rules` array carries full metadata for EVERY rule in RULES —
    shortDescription, fullDescription (why), help (fix), helpUri and
    defaultConfiguration — even when a scan finds nothing, so code
    scanning always shows a complete rule card. The rule functions
    stay the single source of truth: metadata is re-read from their
    own literals via _load_all_rule_meta(). Multi-variant rules (e.g.
    DESER001, XSS005) use their first variant for the rule card; each
    individual result still carries its own variant's title and fix
    in its message text. Custom rules from .loophalt.json (issue #25)
    get a rule card too, marked with "custom": true.

    CWE (Issue #31): the run also carries a `taxonomies` component
    named "CWE" with one taxa entry per distinct CWE used by the
    rules (SARIF 2.1.0 reserves `run.taxonomies` for standard
    taxonomies; `tool.driver.taxa` is for tool-defined ones). Every
    rule entry links to its CWE via `properties.cwe` and a
    `relationships` target (guid + index into the taxonomy's taxa),
    and each result carries the same reference in its own `taxa`, so
    a CWE is visible per finding as well as per rule.
    """
    meta = _load_all_rule_meta()
    taxa_pairs = cwe_taxa(findings)
    taxa_index = {cwe: i for i, (cwe, _entry) in enumerate(taxa_pairs)}
    cwe_taxonomy = {"name": "CWE", "guid": _CWE_TAXONOMY_GUID,
                    "taxa": [entry for _cwe, entry in taxa_pairs]}
    rules = []
    for rid, _langs, _fn in RULES:
        variants = meta.get(rid, [])
        cwe = rule_cwe(rid)
        entry = {"id": rid, "helpUri": rule_help_uri(rid)}
        if variants:
            first = variants[0]
            entry["name"] = first["title"]
            entry["shortDescription"] = {"text": first["title"]}
            entry["fullDescription"] = {"text": first["why"]}
            entry["help"] = {"text": first["fix"]}
            entry["defaultConfiguration"] = {
                "level": _SARIF_LEVEL[first["severity"]]}
            entry["properties"] = {"severity": first["severity"]}
        else:
            # No metadata could be extracted for this rule; keep the
            # bare stub (with its doc link) rather than dropping it.
            entry["name"] = rid
            entry["shortDescription"] = {"text": rid}
            entry["properties"] = {}
        if cwe:
            entry["properties"]["cwe"] = cwe
            entry["relationships"] = [{
                "target": {"id": cwe, "index": taxa_index[cwe],
                           "toolComponent": {"guid": _CWE_TAXONOMY_GUID}},
                "kinds": ["relevant"],
            }]
        rules.append(entry)
    for rule in custom_rules or []:
        entry = {"id": rule["id"], "helpUri": rule_help_uri(rule["id"]),
                 "name": rule["title"],
                 "shortDescription": {"text": rule["title"]},
                 "defaultConfiguration": {
                     "level": _SARIF_LEVEL[rule["severity"]]},
                 "properties": {"severity": rule["severity"],
                                "custom": True}}
        if rule["why"]:
            entry["fullDescription"] = {"text": rule["why"]}
        if rule["fix"]:
            entry["help"] = {"text": rule["fix"]}
        rules.append(entry)
    level = _SARIF_LEVEL

    def _result(f):
        loc = {"physicalLocation": {
            "artifactLocation": {"uri": f.path},
            "region": {"startLine": f.line,
                       "snippet": {"text": f.snippet}},
        }}
        # partialFingerprints let GitHub code scanning track a finding
        # across runs and line moves (Semgrep/CodeQL both emit them).
        # Keyed on rule + file + the line's own text, not its number,
        # so unrelated edits above the finding do not churn it.
        fp = hashlib.sha1(
            ("%s|%s|%s" % (f.rule_id, f.path, f.snippet.strip()))
            .encode("utf-8", "replace")).hexdigest()
        r = {
            "ruleId": f.rule_id,
            "level": level[f.severity],
            "message": {"text": f"{f.title} — {f.fix}"},
            "taxa": [{"id": f.cwe, "index": taxa_index[f.cwe],
                      "toolComponent": {"guid": _CWE_TAXONOMY_GUID}}]
            if f.cwe else [],
            "locations": [loc],
            "partialFingerprints": {"loophalt/v1": fp},
            "properties": {"priority": f.priority_score(),
                           "priorityBand": f.priority_band()},
        }
        if f.taint:
            # The engine already walks the taint path; surface it as a
            # SARIF codeFlow so code scanning can render the flow. With
            # a line-numbered trace, each hop becomes a threadFlow
            # location; without one, the sink location alone is used.
            if f.trace:
                flow_locs = [{
                    "location": {"physicalLocation": {
                        "artifactLocation": {"uri": f.path},
                        "region": {"startLine": ln},
                    }},
                    "kinds": ["taint"],
                    "importance": "essential" if k == len(f.trace) - 1
                    else "important",
                    "state": {"step": {"text": label}},
                } for k, (ln, label) in enumerate(f.trace)]
            else:
                flow_locs = [{
                    "location": loc,
                    "kinds": ["sink"],
                    "importance": "essential",
                }]
            r["codeFlows"] = [{
                "message": {"text": "Taint flow: %s" % f.taint},
                "threadFlows": [{
                    "id": "taint",
                    "message": {"text": f.taint},
                    "locations": flow_locs,
                }],
            }]
        return r

    results = [_result(f) for f in findings]
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Loophalt",
                "version": VERSION,
                "informationUri": RULE_DOC_URL,
                "rules": rules,
            }},
            "taxonomies": [cwe_taxonomy],
            "results": results,
        }],
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(sarif, f, indent=2)
    return out_path


# ---------------------------------------------------------------------------
# Output: HTML report (single file, inline CSS, no external assets)
# ---------------------------------------------------------------------------

_HTML_CSS = (
    "body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:"
    "60rem;padding:0 1rem;color:#1a1a1a}h1{font-size:1.5rem}"
    ".summary{color:#555}.finding{border:1px solid #ddd;border-left:"
    "6px solid #999;border-radius:4px;padding:.6rem 1rem;margin:.8rem 0}"
    ".finding.critical{border-left-color:#c0392b}.finding.high{"
    "border-left-color:#e67e22}.finding.medium{border-left-color:#2980b9}"
    ".loc{color:#555;font-family:ui-monospace,monospace}"
    ".cwe{color:#555;font-family:ui-monospace,monospace}"
    "pre{background:"
    "#f6f6f6;padding:.5rem;overflow-x:auto}.taint{color:#c0392b}"
    "h2.critical{color:#c0392b}h2.high{color:#e67e22}h2.medium{"
    "color:#2980b9}")


def write_html(findings, out_path):
    """Self-contained HTML report: findings grouped by severity."""
    esc = html.escape
    counts = {s: sum(1 for f in findings if f.severity == s)
              for s in SEVERITIES}
    summary = ", ".join(f"{counts[s]} {s}" for s in SEVERITIES
                        if counts[s]) or "no findings"
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        "<title>Loophalt scan report</title>",
        f"<style>{_HTML_CSS}</style></head><body>",
        f"<h1>Loophalt v{esc(VERSION)} — scan report</h1>",
        f'<p class="summary">{len(findings)} finding(s): '
        f"{esc(summary)}</p>",
    ]
    for sev in SEVERITIES:
        group = [f for f in findings if f.severity == sev]
        if not group:
            continue
        parts.append(f'<h2 class="{sev}">{sev.upper()} '
                     f"({len(group)})</h2>")
        for f in group:
            parts.append(f'<div class="finding {sev}">')
            parts.append(f"<h3>{esc(f.rule_id)} — {esc(f.title)}</h3>")
            parts.append(f'<p class="loc">{esc(f.path)}:{f.line}</p>')
            if f.cwe:
                parts.append(f'<p class="cwe">CWE: {esc(f.cwe)}</p>')
            parts.append(f"<pre>{esc(f.snippet)}</pre>")
            if f.taint:
                parts.append(f'<p class="taint">taint: '
                             f"{esc(f.taint)}</p>")
            parts.append(f"<p><strong>Why:</strong> {esc(f.why)}</p>")
            parts.append(f"<p><strong>Fix:</strong> {esc(f.fix)}</p>")
            parts.append("</div>")
    parts.append("</body></html>")
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(parts))
    return out_path


# ---------------------------------------------------------------------------
# Output: JUnit XML report (test-style results for CI dashboards)
# ---------------------------------------------------------------------------

def _junit_text(text):
    """Render XML 1.0-invalid characters as visible backslash escapes."""
    # XML 1.0 Char: https://www.w3.org/TR/xml/#charsets
    return re.sub(
        r"[^\x09\x0a\x0d\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]",
        lambda match: match.group().encode("unicode_escape").decode("ascii"),
        text)


def write_junit(findings, out_path):
    """JUnit XML report: one testsuite, one testcase per finding.

    XML-invalid characters become visible backslash escapes before
    ElementTree escapes markup in text and attributes, keeping the
    output well-formed. A clean scan emits an empty suite with
    tests="0" failures="0".
    """
    suite = ET.Element("testsuite", {
        "name": "loophalt",
        "tests": str(len(findings)),
        "failures": str(len(findings)),
        "errors": "0",
        "skipped": "0",
    })
    for f in findings:
        case = ET.SubElement(suite, "testcase", {
            "classname": _junit_text(f.rule_id),
            "name": _junit_text(f"{f.path}:{f.line}"),
        })
        failure = ET.SubElement(case, "failure", {
            "message": _junit_text(f"[{f.severity}] {f.rule_id}: {f.title}"),
            "type": _junit_text(f.rule_id),
        })
        failure.text = _junit_text(f"{f.path}:{f.line}: {f.title}\n"
                                   f"{f.why}\nFix: {f.fix}\n{f.snippet}")
    ET.ElementTree(suite).write(out_path, encoding="utf-8",
                                xml_declaration=True)
    return out_path


# ---------------------------------------------------------------------------
# Output: GitLab SAST report (schema 15.x, for the GitLab Security
# Dashboard / merge request widget)
# ---------------------------------------------------------------------------

_GITLAB_SEVERITY = {"critical": "Critical", "high": "High",
                    "medium": "Medium"}
_GITLAB_SCHEMA_VERSION = "15.0.0"
_GITLAB_SCHEMA_URL = (
    "https://gitlab.com/gitlab-org/security-products/"
    "security-report-schemas/-/raw/v15.0.0/dist/sast-report-format.json")


def _gitlab_vuln_id(f):
    """Stable vulnerability id: sha256 of the baseline key
    (rule id, path, snippet) — so the same finding keeps the same id
    across scans, and a finding survives small line shifts."""
    key = "|".join((f.rule_id, f.path, f.snippet))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _gitlab_vuln_ids(findings):
    """One unique vulnerability id per finding, in findings order.

    The schema requires each vulnerability `id` to be unique within
    the report, but the baseline key (rule id, path, snippet) is not:
    the same construct flagged on two lines — or two messages from
    one rule on one line — shares a baseline key. The first finding
    with a given key keeps the plain baseline hash, so existing ids
    do not change; later duplicates hash the key plus their line
    (plus an occurrence counter if even that collides), which keeps
    their ids unique and stable across scans of the same code."""
    ids = []
    seen = set()
    for f in findings:
        vid = _gitlab_vuln_id(f)
        if vid in seen:
            key = "|".join((f.rule_id, f.path, f.snippet,
                            str(f.line)))
            vid = hashlib.sha256(key.encode("utf-8")).hexdigest()
            n = 2
            while vid in seen:
                vid = hashlib.sha256(
                    f"{key}|{n}".encode("utf-8")).hexdigest()
                n += 1
        seen.add(vid)
        ids.append(vid)
    return ids


def write_gitlab(findings, out_path):
    """GitLab SAST report (schema 15.x).

    One vulnerability entry per finding: `id` is the stable hash of
    the baseline key, made unique per finding when two findings share
    a baseline key (see `_gitlab_vuln_ids`), `category` is always
    "sast", `severity` maps
    Loophalt's critical/high/medium onto GitLab's Critical/High/
    Medium, and `identifiers` carries the Loophalt rule id (with a
    link to the rule docs) plus the rule's CWE identifier (with a
    link to the MITRE CWE page). `confidence` is High for
    taint-tracked findings and Medium otherwise. A clean scan emits
    an empty `vulnerabilities` list with the same `scan` block.
    """
    # Schema 15.x pins start_time/end_time to
    # ^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$ (UTC, no "Z" suffix and
    # no numeric offset), so format the UTC time without either.
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    vuln_ids = _gitlab_vuln_ids(findings)
    vulns = [{
        "id": vid,
        "category": "sast",
        "name": f.title,
        "message": f.why,
        "description": f.why,
        "severity": _GITLAB_SEVERITY[f.severity],
        "confidence": "High" if f.taint else "Medium",
        "solution": f.fix,
        "scanner": {"id": "loophalt", "name": "Loophalt"},
        "identifiers": [{
            "type": "loophalt_rule",
            "name": f"Loophalt {f.rule_id}",
            "value": f.rule_id,
            "url": rule_help_uri(f.rule_id),
        }] + ([{
            "type": "cwe",
            "name": f.cwe,
            "value": f.cwe[4:],
            "url": cwe_help_uri(f.cwe),
        }] if f.cwe else []),
        "location": {"file": f.path, "start_line": f.line,
                     "end_line": f.line},
    } for f, vid in zip(findings, vuln_ids)]
    report = {
        "version": _GITLAB_SCHEMA_VERSION,
        "schema": _GITLAB_SCHEMA_URL,
        "scan": {
            "type": "sast",
            "status": "success",
            "start_time": now,
            "end_time": now,
            "scanner": {
                "id": "loophalt",
                "name": "Loophalt",
                "version": VERSION,
                "vendor": {"name": "Loophalt"},
            },
            "analyzer": {
                "id": "loophalt",
                "name": "Loophalt",
                "version": VERSION,
                "vendor": {"name": "Loophalt"},
            },
        },
        "vulnerabilities": vulns,
    }
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    return out_path


# ---------------------------------------------------------------------------
# Baseline: known findings you accept today, so CI only fails on NEW ones
# ---------------------------------------------------------------------------

_BASELINE_FORMAT = 2


def _baseline_path(path, root=None):
    """Normalize a finding path for baseline storage and comparison.

    With a scan root, return a root-relative path. A single-file root is
    normalized against its containing directory so its filename is kept.
    Without a root, normalize the supplied spelling; callers can still use
    that baseline with the same path spelling, while passing root enables
    portable root-relative matching.
    """
    if root is None:
        rel = os.path.normpath(path)
    else:
        abs_path = os.path.abspath(path)
        abs_root = os.path.abspath(root)
        if os.path.isfile(abs_root):
            abs_root = os.path.dirname(abs_root)
        try:
            rel = os.path.relpath(abs_path, abs_root)
        except ValueError:  # paths on different drives (Windows)
            rel = path
    return rel.replace(os.sep, "/")

def _baseline_root(roots):
    """Return a stable common root for a one- or multi-path scan."""
    roots = [os.path.abspath(root) for root in roots]
    try:
        return os.path.commonpath(roots)
    except ValueError:  # roots on different drives (Windows)
        raise ValueError("a baseline cannot span scan roots on different "
                         "drives")


def _baseline_key(f, root=None):
    # snippet (not just line) so a finding survives small line shifts
    path = _baseline_path(f.path, root)
    return (f.rule_id, path, f.snippet)


def write_baseline(findings, out_path, root=None):
    """Write a baseline, using root-relative keys when root is provided.

    A rootless call normalizes each finding's existing path spelling; the
    scanner also checks that normalized path for compatibility.
    """
    data = {
        "tool": "loophalt",
        "version": VERSION,
        "format": _BASELINE_FORMAT,
        "entries": [
            {"rule_id": f.rule_id, "path": f.path,
             "normalized_path": _baseline_path(f.path, root),
             "line": f.line, "snippet": f.snippet}
            for f in findings
        ],
    }
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    return out_path


def load_baseline(path):
    """Return the set of (rule_id, path, snippet) keys in a baseline.

    Format 2 entries prefer normalized_path. Root-aware entries are
    relative to the scan root; rootless entries retain a normalized form of
    the original finding path. Older baselines lack the format marker and
    are rejected because their paths are not comparable safely."""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    baseline_format = data.get("format", 1)
    if baseline_format == 1:
        raise ValueError("baseline format 1 uses legacy paths; regenerate "
                         "it with --write-baseline")
    if baseline_format != _BASELINE_FORMAT:
        raise ValueError("unsupported baseline format %r (this version "
                         "supports format %d)" %
                         (baseline_format, _BASELINE_FORMAT))
    return {(e["rule_id"], e.get("normalized_path", e["path"]),
             e["snippet"])
            for e in data.get("entries", [])}


# ---------------------------------------------------------------------------
# --fix-dry: suggested patches as unified diffs (never modifies files)
# ---------------------------------------------------------------------------

def _one_line_diff(path, lineno, old_line, new_line):
    return "".join(difflib.unified_diff(
        [old_line + "\n"], [new_line + "\n"],
        fromfile=f"{path}:{lineno} (current)",
        tofile=f"{path}:{lineno} (suggested)"))


def suggest_fix(finding, lines):
    """Return (old_line, new_line, note) or None if no safe suggestion."""
    raw = lines[finding.line - 1]
    rid = finding.rule_id
    if rid == "RAND001" and "Math.random()" in raw:
        new = raw.replace("Math.random()",
                          "crypto.randomInt(0, Number.MAX_SAFE_INTEGER)")
        return raw, new, "needs: import crypto from 'node:crypto'"
    if rid == "RAND002" and "random.random()" in raw:
        new = raw.replace("random.random()", "secrets.SystemRandom().random()")
        return raw, new, "needs: import secrets"
    if rid == "RAND005" and re.search(r"\brand\s*\(", raw):
        # Replace the whole receiver-and-method prefix: a bare rand()
        # becomes SecureRandom.random_number(), and Kernel.rand() /
        # Random.rand() do too — keeping the receiver would emit the
        # broken Kernel.SecureRandom.random_number().
        new = re.sub(r"(?<![\w.])(?:Kernel\.|Random\.)?rand\s*\(",
                     "SecureRandom.random_number(", raw)
        return raw, new, "needs: require 'securerandom'"
    if rid == "CRY001" and "md5" in raw:
        # Only the function reference: hashlib.md5, a package call such as
        # md5.New(), md5(...), or a 'md5' literal. Never identifiers that
        # merely contain md5 (md5_hash) or attribute names (self.md5).
        new = re.sub(r"(?<=hashlib\.)md5\b"
                     r"|(?<![\w.])md5(?=\s*[.(])"
                     r"|(?<=['\"])md5(?=['\"])", "sha256", raw)
        return raw, new, ("mechanical rename only — for passwords use "
                         "bcrypt/argon2, not SHA-256")
    if rid == "CRY002" and "sha1" in raw:
        new = re.sub(r"(?<=hashlib\.)sha1\b"
                     r"|(?<![\w.])sha1(?=\s*[.(])"
                     r"|(?<=['\"])sha1(?=['\"])", "sha256", raw,
                     flags=re.IGNORECASE)
        return raw, new, ("mechanical rename only — for passwords use "
                         "bcrypt/argon2, not SHA-256")
    if rid == "DBG001" and "debug=True" in raw:
        return raw, raw.replace("debug=True", "debug=False"), None
    if rid == "DBG001" and "DEBUG = True" in raw:
        return raw, raw.replace("DEBUG = True", "DEBUG = False"), None
    if rid == "TLS001":
        for a, b in (("verify=False", "verify=True"),  # loophalt: skip=TLS001
                     ("rejectUnauthorized: false",
                      "rejectUnauthorized: true"),
                     ("InsecureSkipVerify: true",
                      "InsecureSkipVerify: false")):
            if a in raw:
                return raw, raw.replace(a, b), None
    if rid == "TLS004" and "InsecureSkipVerify: true" in raw:
        return raw, raw.replace("InsecureSkipVerify: true",
                                "InsecureSkipVerify: false"), None
    if rid == "XSS001" and ".innerHTML =" in raw:
        return raw, raw.replace(".innerHTML =", ".textContent ="), \
            "only safe when you meant to insert text, not HTML"
    if rid == "TLS002":
        if finding.path.endswith((".rb", ".erb")):
            # Ruby ssl_version pins (issue #287): a dotted "TLSv1.2" is
            # not a valid Ruby ssl_version value, so suggest the
            # underscore form instead. The _1 form must come before the
            # bare form, or ":TLSv1" would match inside ":TLSv1_1" and
            # corrupt it.
            for a, b in ((":TLSv1_1", ":TLSv1_2"), (":TLSv1", ":TLSv1_2"),
                         (":SSLv3", ":TLSv1_2"), (":SSLv23", ":TLSv1_2"),
                         ('"TLSv1_1"', '"TLSv1_2"'), ('"TLSv1"', '"TLSv1_2"'),
                         ('"SSLv3"', '"TLSv1_2"'), ('"SSLv23"', '"TLSv1_2"'),
                         ("'TLSv1_1'", "'TLSv1_2'"), ("'TLSv1'", "'TLSv1_2'"),
                         ("'SSLv3'", "'TLSv1_2'"), ("'SSLv23'", "'TLSv1_2'")):
                if a in raw:
                    return raw, raw.replace(a, b), None
            return None
        for a, b in (("tls.VersionTLS10", "tls.VersionTLS12"),
                     ("tls.VersionTLS11", "tls.VersionTLS12"),
                     ("'TLSv1.1'", "'TLSv1.2'"), ('"TLSv1.1"', '"TLSv1.2"'),
                     ("'TLSv1'", "'TLSv1.2'"), ('"TLSv1"', '"TLSv1.2"')):
            if a in raw:
                return raw, raw.replace(a, b), None
    if rid == "RAND004":
        # rand()/mt_rand() -> random_int() is a drop-in: same (min, max)
        # arguments, CSPRNG-backed since PHP 7. Only when the call takes
        # arguments — random_int() with none is a fatal error. uniqid() /
        # lcg_value() / array_rand() / str_shuffle() have no drop-in
        # replacement, so they stay suggestion-less.
        new = re.sub(r"(?<![\w.])(?:mt_)?rand\s*\(\s*(?=[^)\s])",
                     "random_int(", raw)
        if new != raw:
            return raw, new, "needs: PHP 7+ (random_int)"
    if rid == "TLS003":
        new = raw
        note = None
        new = re.sub(r"ssl\.CERT_NONE\b", "ssl.CERT_REQUIRED", new)
        new = re.sub(r"_create_unverified_context\s*\(",
                     "create_default_context(", new)
        new = re.sub(r"(check_hostname\s*=\s*)False", r"\1True", new)
        new = re.sub(r"(strictSSL\s*:\s*)false", r"\1true", new)
        new = re.sub(
            r"(NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"])0(['\"])",
            r"\g<1>1\g<2>", new)
        new = re.sub(
            r"(NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*)0(?![\d'\"])",
            r"\g<1>1", new)
        before_verifyhost = new
        new = re.sub(r"(CURLOPT_SSL_VERIFYHOST\s*,\s*)(0|false)\b",
                     r"\g<1>2", new)
        if new != before_verifyhost:
            note = ("2 = verify the host name matches the certificate "
                    "(0 = no check at all)")
        new = re.sub(r"(['\"]verify['\"]\s*=>\s*)false", r"\1true", new)
        if new != raw:
            return raw, new, note
    if rid == "COOKIE001":
        new = raw
        new = re.sub(
            r"((?:SESSION|CSRF)_COOKIE_(?:HTTPONLY|SECURE)\s*=\s*)False",
            r"\1True", new)

        def _true_for(m):
            # Preserve the literal's capitalisation: Python True,
            # JS/PHP true.
            return m.group(1) + ("True" if m.group(2)[:1].isupper()
                                  else "true")

        new = re.sub(r"(?i)(httponly['\"]?\s*(?::|=>|=)\s*)(false)",
                     _true_for, new)
        new = re.sub(r"(?i)(secure['\"]?\s*(?::|=>|=)\s*)(false)",
                     _true_for, new)
        if new != raw:
            return raw, new, None
        # Heuristic shape: .set_cookie(...) with no HttpOnly flag at all.
        # Python only: Flask/Django set_cookie() both accept httponly as
        # a keyword argument, so appending it before the closing paren is
        # safe. The JS res.cookie() shape is left out — a third positional
        # argument may already be the options object, so appending a
        # fourth would silently not apply.
        if "httponly" not in raw.lower() and re.search(
                r"\.set_cookie\s*\(.*\)\s*$", raw):
            new = re.sub(r"\)\s*$", ", httponly=True)", raw.rstrip())
            if new != raw:
                return raw, new, None
    if rid == "JWT002":
        new = raw
        notes = []
        # Weak secret literal -> environment lookup (language from the
        # finding's file extension).
        ext = os.path.splitext(finding.path)[1].lower()
        env_expr = {
            ".py": 'os.environ["JWT_SECRET"]',
            ".js": "process.env.JWT_SECRET",
            ".ts": "process.env.JWT_SECRET",
            ".mts": "process.env.JWT_SECRET",
            ".cts": "process.env.JWT_SECRET",
            ".php": "getenv('JWT_SECRET')",
            ".rb": 'ENV["JWT_SECRET"]',
            ".erb": 'ENV["JWT_SECRET"]',
        }.get(ext)
        if env_expr:
            m = re.search(
                r"(?i)\bjwt(?:\.|::)(?:verify|decode|sign|encode)\b"
                r"[^\n]*?(['\"])(?:secret|changeme|password|123456|key)\1",
                raw)
            if m:
                new = raw[:m.start(1)] + env_expr + raw[m.end(0):]
                notes.append("set JWT_SECRET in the environment"
                             + ("; needs: import os" if ext == ".py"
                                else ""))
        # 'none' in the accepted algorithms -> HS256 (the standard
        # default). Only the token inside the algorithms list is
        # touched, so a stray 'none' string elsewhere on the line is
        # left alone.
        for pat in (r"(?i)algorithms?\s*[:=]\s*\[[^\]]*['\"]none['\"]",
                    r"WithValidMethods\s*\([^)]*['\"]none['\"]"):
            m = re.search(pat, new)
            if m:
                span = m.group(0)
                fixed = re.sub(
                    r"(?i)(['\"])none\1",
                    lambda g: g.group(1) + "HS256" + g.group(1),
                    span, count=1)
                new = new[:m.start()] + fixed + new[m.end():]
                notes.append("HS256 is the standard default — only allow "
                             "algorithms your issuer actually uses")
                break
        fixed_sig = re.sub(r"(['\"]verify_signature['\"]\s*:\s*)False",
                           r"\1True", new)
        if fixed_sig != new:
            new = fixed_sig
            notes.append("signature verification restored")
        if new != raw:
            return raw, new, "; ".join(notes) or None
    if rid == "PERM001":
        new = re.sub(r"0o777\b", "0o755", raw)
        new = re.sub(r"0o666\b", "0o644", new)
        new = re.sub(r"(?<![\d])0777\b", "0755", new)
        new = re.sub(r"(?<![\d])0666\b", "0644", new)
        if new != raw:
            return raw, new, ("tightened to owner-writable — verify "
                              "the app does not rely on group/world "
                              "access")
    if rid == "TF001":
        for a in ('"public-read-write"', '"public-read"'):
            if a in raw:
                return raw, raw.replace(a, '"private"'), \
                    "existing objects keep their ACLs — audit the " \
                    "bucket after applying"
    if rid == "TF003" and "storage_encrypted" in raw:
        new = re.sub(r"(storage_encrypted\s*=\s*)false\b", r"\1true", raw)
        if new != raw:
            return raw, new, ("Terraform will recreate the instance "
                              "from an encrypted snapshot")
    if rid == "KUB001" and "privileged:" in raw:
        return raw, raw.replace("privileged: true", "privileged: false"), \
            "the workload must not need host devices or extra capabilities"
    if rid == "KUB002" and "allowPrivilegeEscalation:" in raw:
        return raw, raw.replace("allowPrivilegeEscalation: true",
                                "allowPrivilegeEscalation: false"), None
    if rid == "KUB003":
        for a in ("hostNetwork: true", "hostPID: true", "hostIPC: true"):
            if a in raw:
                return raw, raw.replace(a, a.replace("true", "false")), \
                    "expose the workload through a Service instead"
    return None


def print_fix_dry(findings, files_lines):
    any_fix = False
    for f in findings:
        lines = files_lines.get(f.path)
        if not lines:
            continue
        sug = suggest_fix(f, lines)
        if not sug:
            continue
        any_fix = True
        old, new, note = sug
        print(f"### {f.rule_id} {f.title} — {f.path}:{f.line}")
        print(_one_line_diff(f.path, f.line, old.rstrip("\n"), new.rstrip("\n")),
              end="")
        if note:
            print(f"# note: {note}")
        print()
    if not any_fix:
        print("No safe mechanical fixes suggested for these findings "
              "(they need human judgment).")
