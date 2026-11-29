#!/usr/bin/env python3
"""Loophole self-test: vulnerable fixtures must be caught, clean ones pass.

Run:  python3 tests/selftest.py
"""
import hashlib
import copy
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCANNER = os.path.join(ROOT, "loophole.py")
FIX = os.path.join(HERE, "fixtures")


def scan(path, *extra):
    """Run the scanner, return (exit_code, parsed_json_findings)."""
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        out = tmp.name
    try:
        cmd = [sys.executable, SCANNER, "scan", path,
               "--json", out, "--no-color"] + list(extra)
        proc = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
        with open(out) as fh:
            data = json.load(fh)
        return proc.returncode, data["findings"]
    finally:
        os.unlink(out)


def rule_ids(findings):
    return {f["rule_id"] for f in findings}


def scan_json(path, *extra):
    """Run the scanner, return (exit_code, full parsed JSON report)."""
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        out = tmp.name
    try:
        cmd = [sys.executable, SCANNER, "scan", path,
               "--json", out, "--no-color"] + list(extra)
        proc = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
        with open(out) as fh:
            data = json.load(fh)
        return proc.returncode, data
    finally:
        os.unlink(out)


def run_scan_full(path, *extra):
    """Run the scanner, return (CompletedProcess, parsed JSON report).

    The JSON report is None when the scanner exits before writing one
    (for example exit code 2 on an unreadable baseline); the process
    result still carries the exit code and stderr.
    """
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        out = tmp.name
    try:
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", path,
             "--json", out, "--no-color"] + list(extra),
            capture_output=True, text=True, cwd=ROOT)
        try:
            with open(out) as fh:
                return proc, json.load(fh)
        except (OSError, ValueError):
            return proc, None
    finally:
        os.unlink(out)


def scan_sarif(path):
    """Run the scanner with --sarif, return (exit_code, parsed SARIF)."""
    with tempfile.NamedTemporaryFile(suffix=".sarif", delete=False) as tmp:
        out = tmp.name
    try:
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", path,
             "--sarif", out, "--no-color"],
            capture_output=True, text=True, cwd=ROOT)
        with open(out) as fh:
            return proc.returncode, json.load(fh)
    finally:
        os.unlink(out)


def scan_gitlab(path):
    """Run the scanner with --gitlab, return (exit_code, parsed report)."""
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        out = tmp.name
    try:
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", path,
             "--gitlab", out, "--no-color"],
            capture_output=True, text=True, cwd=ROOT)
        with open(out) as fh:
            return proc.returncode, json.load(fh)
    finally:
        os.unlink(out)


def scan_annotations(path, *extra):
    """Run the scanner with --format annotations, return (exit_code, lines)."""
    proc = subprocess.run(
        [sys.executable, SCANNER, "scan", path,
         "--format", "annotations", "--no-color"] + list(extra),
        capture_output=True, text=True, cwd=ROOT)
    return proc.returncode, proc.stdout.splitlines()
# SARIF level values (SARIF 2.1.0, section 3.27.9). write_sarif only
# emits "error" and "warning", but any of these is structurally valid.
SARIF_LEVELS = {"error", "warning", "note", "none"}


def validate_sarif(sarif, testcase):
    """Hand-rolled SARIF 2.1.0 structural validation (issue #50).

    No jsonschema package — plain assertions, per the project's
    zero-dependency rule. Raises AssertionError on the first defect.
    Returns the set of rule IDs that produced a result.
    """
    # the document round-trips through JSON and carries $schema/version
    testcase.assertEqual(json.loads(json.dumps(sarif)), sarif,
                         "SARIF document does not round-trip through JSON")
    testcase.assertEqual(
        sarif.get("$schema"),
        "https://json.schemastore.org/sarif-2.1.0.json",
        "SARIF $schema is missing or wrong")
    testcase.assertEqual(sarif.get("version"), "2.1.0",
                         "SARIF version is not 2.1.0")
    runs = sarif.get("runs")
    testcase.assertIsInstance(runs, list, "SARIF runs is not a list")
    testcase.assertEqual(len(runs), 1, "SARIF must have exactly one run")
    run = runs[0]
    driver = run["tool"]["driver"]
    testcase.assertEqual(driver.get("name"), "Loophole",
                         "SARIF driver name is not Loophole")
    version = driver.get("version")
    testcase.assertIsInstance(version, str, "SARIF driver version is not a string")
    testcase.assertTrue(version.strip(), "SARIF driver version is empty")
    rules = driver.get("rules")
    testcase.assertIsInstance(rules, list, "SARIF driver rules is not a list")
    testcase.assertTrue(rules, "SARIF driver rules is empty")
    rule_ids = [r["id"] for r in rules]
    testcase.assertEqual(len(rule_ids), len(set(rule_ids)),
                         "SARIF driver rule IDs are not unique")
    rule_by_id = {r["id"]: r for r in rules}
    results = run.get("results")
    testcase.assertIsInstance(results, list, "SARIF results is not a list")
    testcase.assertTrue(results, "SARIF scan produced no results")
    fired = {r["ruleId"] for r in results}
    testcase.assertTrue(
        fired <= set(rule_ids),
        "a result references a rule missing from driver rules: "
        f"{sorted(fired - set(rule_ids))}")
    # every rule that fired carries full metadata on its driver entry
    for rid in sorted(fired):
        entry = rule_by_id[rid]
        for key in ("shortDescription", "fullDescription",
                    "help", "helpUri", "defaultConfiguration"):
            testcase.assertIn(key, entry,
                              f"firing rule {rid}: missing {key}")
            if key in ("shortDescription", "fullDescription", "help"):
                testcase.assertTrue(entry[key]["text"].strip(),
                                    f"firing rule {rid}: empty {key}")
    # per-result checks, with regions bounded by the scanned files
    file_lines = {}
    for result in results:
        testcase.assertIn(result.get("level"), SARIF_LEVELS,
                          f"{result.get('ruleId')}: invalid SARIF level "
                          f"{result.get('level')!r}")
        message = result.get("message", {}).get("text", "")
        testcase.assertIsInstance(message, str,
                                  f"{result.get('ruleId')}: message is not text")
        testcase.assertTrue(message.strip(),
                            f"{result.get('ruleId')}: empty result message")
        locations = result.get("locations")
        testcase.assertIsInstance(locations, list,
                                  f"{result.get('ruleId')}: locations is not a list")
        testcase.assertTrue(locations,
                            f"{result.get('ruleId')}: result has no locations")
        for loc in locations:
            phys = loc["physicalLocation"]
            uri = phys["artifactLocation"]["uri"]
            testcase.assertTrue(uri, "SARIF location has an empty uri")
            if uri not in file_lines:
                with open(uri, encoding="utf-8", errors="replace") as fh:
                    file_lines[uri] = fh.read().splitlines()
            lines = file_lines[uri]
            region = phys["region"]
            start_line = region.get("startLine")
            testcase.assertIsInstance(start_line, int,
                                      f"{uri}: startLine is not an integer")
            testcase.assertGreaterEqual(start_line, 1,
                                        f"{uri}: startLine {start_line} < 1")
            testcase.assertLessEqual(
                start_line, len(lines),
                f"{uri}: startLine {start_line} is past end of file "
                f"({len(lines)} lines)")
            if "startColumn" in region:
                column = region["startColumn"]
                testcase.assertIsInstance(column, int,
                                          f"{uri}: startColumn is not an integer")
                testcase.assertGreaterEqual(column, 1,
                                            f"{uri}: startColumn {column} < 1")
                testcase.assertLessEqual(
                    column, len(lines[start_line - 1]) + 1,
                    f"{uri}:{start_line}: startColumn {column} is past "
                    f"end of line")
            if "endLine" in region:
                testcase.assertGreaterEqual(region["endLine"], start_line,
                                            f"{uri}: endLine < startLine")
                testcase.assertLessEqual(region["endLine"], len(lines),
                                         f"{uri}: endLine is past end of file")
            snippet = region.get("snippet", {}).get("text")
            if snippet is not None:
                testcase.assertTrue(snippet.strip(),
                                    f"{uri}:{start_line}: empty snippet")
                testcase.assertEqual(
                    snippet.strip(), lines[start_line - 1].strip(),
                    f"{uri}:{start_line}: snippet does not match the "
                    f"source line")
    return fired


# rule -> fixtures that must trigger it (subset assertion: each listed rule
# must appear at least once in the fixture's findings)
EXPECTED = {
    "js_vuln.js": {"SEC001", "SEC002", "SQLI001", "AUTH001", "XSS001", "XSS002", "XSS003", "CRY004",
                   "CMD001", "EVAL001", "EVAL002", "JWT001", "CORS001", "TLS001",
                   "ERR001", "RAND001",
                   "PROTO001", "NOSQL001", "REDIR001", "JWT002", "UPL001",
                   "REDOS001", "REDOS002", "LOG001", "ZIP001", "TLS002", "CRY001", "CRY005",
                   "LDAP001", "CSRF001", "HDR001", "DESER001", "DBG001"},
    "ts_vuln.ts": {"SQLI001", "SSRF001", "PATH001", "PATH002", "HDR001"},
    "ts_vuln.mts": {"SQLI001", "SSRF001", "PATH001", "PATH002", "HDR001"},
    "ts_vuln.cts": {"SQLI001", "SSRF001", "PATH001", "PATH002", "HDR001"},
    "py_vuln.py": {"SEC001", "SEC002", "SQLI002", "CMD002", "SSRF001", "TLS001",
                   "PATH001", "EVAL001", "RAND002", "CRY001", "CRY002",
                   "AUTH001", "DBG001", "ERR001",
                   "DESER001", "NOSQL001", "XXE001", "REDIR001", "ZIP001",
                   "CSRF001", "UPL001", "REDOS001", "REDOS002", "JWT002", "TLS002",
                   "CRY005", "LOG001", "LDAP001", "HDR001"},
    "mktemp_vuln.py": {"PATH003"},
    "go_vuln.go": {"SEC001", "SEC002", "SQLI003", "CMD003", "CRY003", "CRY004", "RAND003",
                   "TLS004", "TLS002", "REDOS001", "LOG001", "XSS005", "AUTH001",
                   "HDR001", "CRY005", "ERR001", "CORS001"},
    "go_bare_listen.go": {"HDR001", "SEC002"},
    "php_vuln.php": {"SEC001", "SEC002", "SQLI004", "XSS004", "CMD004", "EVAL001", "EVAL003",
                     "CRY001", "CRY002", "SSRF001", "TLS001", "PATH001",
                     "DESER001", "XXE001", "REDIR001", "ZIP001", "UPL001",
                     "REDOS001", "TLS002", "CRY005", "LOG001", "LDAP001",
                     "RAND004", "JWT001", "JWT002", "NOSQL001", "ERR001", "CORS001", "DBG001"},
    "mixed_vuln.py": {"SEC003", "SEC004", "SEC005", "PATH002", "CORS001",
                      "DBG001"},
    "v2_vuln.js": {"SSTI001", "COOKIE001", "TLS003", "CORS002", "CRLF001",
                   "CMP001", "REDIR002", "XXE002", "XSS005", "DESER002"},
    "v2_vuln.py": {"SSTI001", "COOKIE001", "TLS003", "CORS002", "CRLF001",
                   "CMP001", "DESER002"},
    "v2_vuln.php": {"SSTI001", "COOKIE001", "TLS003", "CORS002", "CRLF001",
                    "CMP001", "RAND004"},
    "v2_vuln.go": {"SSTI001", "CORS002", "CMP001", "XSS005"},
    "ruby_vuln.rb": {"SQLI005", "CMD005", "EVAL001", "DESER001", "RAND005"},
    "ruby_vuln.erb": {"SQLI005", "CMD005", "EVAL001"},
}

# Same rules must fire for the alternate extensions as for their .php counterpart.
EXPECTED["php_vuln.phtml"] = EXPECTED["php_vuln.php"]

CLEAN = ["js_clean.js", "ts_clean.ts", "ts_clean.mts", "php_clean.phtml", "py_clean.py", "go_clean.go",
         "php_clean.php", "all_clean.js", "v2_clean.js", "v2_clean.py",
         "v2_clean.php", "v2_clean.go", "mktemp_clean.py",
         "go_text_template_clean.go", "ruby_clean.rb", "ruby_clean.erb"]


class TestFixtures(unittest.TestCase):
    def test_vulnerable_fixtures(self):
        for name, expected in EXPECTED.items():
            with self.subTest(fixture=name):
                code, findings = scan(os.path.join(FIX, name))
                got = rule_ids(findings)
                missing = expected - got
                self.assertFalse(
                    missing,
                    f"{name}: expected rules not fired: {sorted(missing)} "
                    f"(got {sorted(got)})")
                self.assertEqual(
                    code, 1,
                    f"{name}: exit code should be 1 (critical/high present)")

    def test_ruby_per_line_findings(self):
        """Each Ruby command form must fire on its own line (PR #186).

        test_vulnerable_fixtures only checks rule IDs, so one form
        (e.g. system(cmd)) can mask a missed one (backticks, exec,
        Open3). The prefix must match code at the start of the line,
        so a sink named inside a string or a comment cannot satisfy
        it. Also pins the instance-var taint copy and the weak rand()
        next to an unrelated SecureRandom use.
        """
        _, findings = scan(os.path.join(FIX, "ruby_vuln.rb"))
        by_line = {}
        for f in findings:
            by_line.setdefault(f["line"], set()).add(f["rule_id"])
        with open(os.path.join(FIX, "ruby_vuln.rb")) as fh:
            lines = fh.read().splitlines()
        cases = [
            ("system(cmd)", "CMD005"),
            ('system("ls #{cmd}")', "CMD005"),
            ("output = `echo #{name}`", "CMD005"),
            ('exec("ls #{cmd}")', "CMD005"),
            ('Open3.capture3("ls #{cmd}")', "CMD005"),
            ("system(input)", "CMD005"),
            ("User.where(query)", "SQLI005"),
            ("otp = rand(100000); token = SecureRandom.hex(16)", "RAND005"),
        ]
        for prefix, rule in cases:
            hits = [n + 1 for n, l in enumerate(lines)
                    if l.strip().startswith(prefix)]
            self.assertTrue(hits, f"fixture lacks form: {prefix}")
            for n in hits:
                self.assertIn(rule, by_line.get(n, set()),
                              f"ruby_vuln.rb:{n} ({prefix}): no {rule} "
                              f"(got {sorted(by_line.get(n, set()))})")

    def test_clean_fixtures(self):
        for name in CLEAN:
            with self.subTest(fixture=name):
                code, findings = scan(os.path.join(FIX, name))
                self.assertEqual(
                    findings, [],
                    f"{name}: clean fixture produced findings: "
                    f"{[(f['rule_id'], f['line']) for f in findings]}")
                self.assertEqual(code, 0, f"{name}: exit code should be 0")

    def test_sarif_output(self):
        code, sarif = scan_sarif(os.path.join(FIX, "py_vuln.py"))
        self.assertEqual(code, 1)
        self.assertEqual(sarif["version"], "2.1.0")
        driver = sarif["runs"][0]["tool"]["driver"]
        rules = driver["rules"]
        results = sarif["runs"][0]["results"]
        self.assertTrue(results, "SARIF has no results")
        self.assertTrue(all("ruleId" in r for r in results))
        # every rule carries full metadata, not just the ones that fired
        self.assertEqual(len(rules), 68, "SARIF should list all 68 rules")
        self.assertEqual(len({r["id"] for r in rules}), 68,
                         "SARIF rule IDs must be unique")
        for rule in rules:
            with self.subTest(rule=rule["id"]):
                for key in ("shortDescription", "fullDescription",
                            "help", "helpUri", "defaultConfiguration"):
                    self.assertIn(key, rule,
                                  f"{rule['id']}: missing {key}")
                self.assertTrue(
                    rule["shortDescription"]["text"].strip(),
                    f"{rule['id']}: empty shortDescription")
                self.assertTrue(
                    rule["fullDescription"]["text"].strip(),
                    f"{rule['id']}: empty fullDescription")
                self.assertTrue(rule["help"]["text"].strip(),
                                f"{rule['id']}: empty help")
                self.assertEqual(
                    rule["helpUri"],
                    "https://github.com/rootsiemen/loophole#rule-"
                    + rule["id"].lower())
                self.assertIn(rule["defaultConfiguration"]["level"],
                              ("error", "warning"))
                self.assertIn(rule["properties"]["severity"],
                              ("critical", "high", "medium"))
        rule_ids = {r["id"] for r in rules}
        self.assertTrue(all(r["ruleId"] in rule_ids for r in results),
                        "a result references a rule missing from rules")

    def test_annotations_output(self):
        """Issue #27: --format annotations emits one workflow command
        per finding — ::error for critical/high, ::warning for medium —
        with workflow-command escaping, and exit code unchanged."""
        code, lines = scan_annotations(os.path.join(FIX, "py_vuln.py"))
        self.assertEqual(code, 1)
        self.assertEqual(len(lines), 44)
        errors = [l for l in lines if l.startswith("::error ")]
        warnings = [l for l in lines if l.startswith("::warning ")]
        self.assertEqual(len(errors), 32)
        self.assertEqual(len(warnings), 12)
        for line in lines:
            self.assertRegex(
                line,
                r"^::(error|warning) file=[^,]+,line=\d+,title=[A-Z0-9]+::.+",
                f"malformed annotation line: {line!r}")
        # exact line for a known fixture finding, including % escaping
        fixture = os.path.join(FIX, "py_vuln.py")
        self.assertIn(
            f"::error file={fixture},line=20,title=SQLI002::"
            "SQL injection via string formatting (Python) — "
            "cursor.execute(\"SELECT * FROM orders WHERE id = %25s\" %25 oid)"
            "  # SQLI002 %25 format",
            lines)
        # medium findings become ::warning, e.g. DBG001
        self.assertIn(
            f"::warning file={fixture},line=85,title=DBG001::"
            "Debug mode enabled — app.run(debug=True)  # DBG001",
            lines)
        # no unescaped % may survive: every % starts %25, %0D or %0A
        for line in lines:
            self.assertIsNone(
                re.search(r"%(?!25|0D|0A)", line),
                f"unescaped % in annotation line: {line!r}")
        # annotations replace the human report, not duplicate it
        self.assertFalse(any("Loophole found" in l for l in lines))

    def test_annotations_severity_filter(self):
        """Issue #27: --severity filters annotations like the human
        report, and the exit code still reflects critical/high."""
        code, lines = scan_annotations(os.path.join(FIX, "py_vuln.py"),
                                       "--severity", "high")
        self.assertEqual(code, 1)
        self.assertEqual(len(lines), 32)
        self.assertFalse(any(l.startswith("::warning ") for l in lines))

    def test_annotations_flag_alias(self):
        """Issue #27: --annotations is shorthand for --format annotations."""
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan",
             os.path.join(FIX, "py_vuln.py"),
             "--annotations", "--no-color"],
            capture_output=True, text=True, cwd=ROOT)
        _code, lines = scan_annotations(os.path.join(FIX, "py_vuln.py"))
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout.splitlines(), lines)

    def test_annotation_escaping(self):
        """Issue #27: workflow-command escaping escapes % first, so the
        % introduced by later steps is not double-escaped."""
        sys.path.insert(0, ROOT)
        import loophole
        self.assertEqual(
            loophole._escape_workflow_data("100% sure\r\nnext"),
            "100%25 sure%0D%0Anext")
        self.assertEqual(
            loophole._escape_workflow_property("a:b,c%d"),
            "a%3Ab%2Cc%25d")
        self.assertEqual(
            loophole._escape_workflow_property("%3A"), "%253A")
        finding = loophole.Finding(
            "SEC002", "high", "Hardcoded password", "we,ird:path.py", 3,
            "x = 100% ok", "why", "fix")
        self.assertEqual(
            loophole.annotation_line(finding),
            "::error file=we%2Cird%3Apath.py,line=3,title=SEC002::"
            "Hardcoded password — x = 100%25 ok")

    def test_sarif_structure_validation(self):
        """Issue #50: write_sarif output is structurally valid SARIF
        2.1.0 — driver metadata, unique rules covering every firing
        rule, valid levels and messages, and regions inside the scanned
        files' bounds — checked over a multi-language fixture scan."""
        fixtures = ["py_vuln.py", "js_vuln.js", "ts_vuln.ts",
                    "go_vuln.go", "php_vuln.php"]
        all_fired = set()
        for name in fixtures:
            with self.subTest(fixture=name):
                code, sarif = scan_sarif(os.path.join(FIX, name))
                self.assertEqual(code, 1,
                                 f"{name}: SARIF scan should exit 1")
                all_fired |= validate_sarif(sarif, self)
        families = {rid.rstrip("0123456789") for rid in all_fired}
        self.assertGreaterEqual(
            len(all_fired), 40,
            "multi-language SARIF scan fired too few rules: "
            f"{sorted(all_fired)}")
        self.assertGreaterEqual(
            len(families), 10,
            "multi-language SARIF scan covered too few rule families: "
            f"{sorted(families)}")

    def test_sarif_structure_validation_rejects_broken(self):
        """Issue #50: the structural validator is load-bearing — it must
        reject a SARIF document with a required field removed."""
        _code, sarif = scan_sarif(os.path.join(FIX, "py_vuln.py"))
        fired = {r["ruleId"] for r in sarif["runs"][0]["results"]}
        first_fired = sorted(fired)[0]

        bad_docs = []

        doc = copy.deepcopy(sarif)
        doc.pop("$schema")
        bad_docs.append(("missing $schema", doc))

        doc = copy.deepcopy(sarif)
        doc["runs"][0]["results"][0]["message"] = {"text": ""}
        bad_docs.append(("empty result message", doc))

        doc = copy.deepcopy(sarif)
        doc["runs"][0]["results"][0]["level"] = "fatal"
        bad_docs.append(("invalid result level", doc))

        doc = copy.deepcopy(sarif)
        doc["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"]["region"]["startLine"] = 99999
        bad_docs.append(("startLine past end of file", doc))

        doc = copy.deepcopy(sarif)
        doc["runs"][0]["tool"]["driver"]["rules"] = [
            r for r in doc["runs"][0]["tool"]["driver"]["rules"]
            if r["id"] != first_fired]
        bad_docs.append(("driver rules missing a firing rule", doc))

        doc = copy.deepcopy(sarif)
        doc["runs"][0]["tool"]["driver"]["rules"].append(
            copy.deepcopy(doc["runs"][0]["tool"]["driver"]["rules"][0]))
        bad_docs.append(("duplicate rule id in driver rules", doc))

        for label, doc in bad_docs:
            with self.subTest(case=label):
                with self.assertRaises(AssertionError):
                    validate_sarif(doc, self)

    def test_sarif_zero_findings_full_rules(self):
        """A clean scan (0 results) still lists all 68 rules with full
        descriptions and help links (issue #7)."""
        code, sarif = scan_sarif(os.path.join(FIX, "py_clean.py"))
        self.assertEqual(code, 0)
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual(sarif["runs"][0]["results"], [])
        self.assertEqual(len(rules), 68)
        self.assertTrue(all(
            r.get("fullDescription", {}).get("text", "").strip()
            and r.get("help", {}).get("text", "").strip()
            and r.get("helpUri", "").startswith(
                "https://github.com/rootsiemen/loophole#rule-")
            for r in rules),
            "0-finding SARIF must still carry full rule metadata")

    def test_sarif_help_uris_match_readme(self):
        """Every SARIF helpUri fragment has a matching named anchor in
        the README rules table, so the links actually land on the rule."""
        _code, sarif = scan_sarif(os.path.join(FIX, "py_clean.py"))
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        with open(os.path.join(ROOT, "README.md")) as fh:
            readme = fh.read()
        anchors = set(re.findall(r'<a name="(rule-[a-z0-9]+)">', readme))
        missing = [r["id"] for r in rules
                   if "rule-" + r["id"].lower() not in anchors]
        self.assertFalse(missing,
                         f"README has no anchor for: {missing}")

    def test_readme_rule_severities_match_explain(self):
        """README rule-table severities match `--explain` for every rule
        (issue #169), so the table cannot drift from the scanner again."""
        with open(os.path.join(ROOT, "README.md")) as fh:
            readme = fh.read()
        table = dict(re.findall(
            r'\| <a name="rule-[a-z0-9]+"></a>([A-Z]+\d{3}) \| (\w+) \|',
            readme))
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--rules", "."],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0)
        ids = sorted(set(re.findall(r"\b[A-Z]+\d{3}\b", proc.stdout)))
        self.assertEqual(sorted(table), ids,
                         "README rule table and --rules disagree on rule IDs")
        mismatches = []
        for rid in ids:
            exp = subprocess.run(
                [sys.executable, SCANNER, "scan", "--explain", rid],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(exp.returncode, 0,
                             f"--explain {rid} must exit 0")
            sev = re.search(r"Severity:\s*(\w+)", exp.stdout)
            self.assertIsNotNone(sev,
                                 f"--explain {rid} printed no Severity line")
            if table[rid].lower() != sev.group(1).lower():
                mismatches.append(
                    f"{rid}: README says {table[rid]}, "
                    f"--explain says {sev.group(1)}")
        self.assertFalse(
            mismatches,
            "README severities drifted from --explain:\n"
            + "\n".join(mismatches))

    def test_fix_dry_does_not_modify(self):
        target = os.path.join(FIX, "py_vuln.py")
        with open(target, "rb") as fh:
            before = fh.read()
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", target,
             "--fix-dry", "--no-color"],
            capture_output=True, text=True, cwd=ROOT)
        with open(target, "rb") as fh:
            after = fh.read()
        self.assertEqual(before, after, "--fix-dry modified the file!")
        self.assertIn("---", proc.stdout,
                      "--fix-dry printed no diff suggestions")

    def test_rules_list(self):
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--rules", "."],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("68 rules total", proc.stdout)
        total = re.search(r"\b(\d+) rules total\b", proc.stdout)
        self.assertIsNotNone(total, "--rules output has no rule count")
        with open(os.path.join(ROOT, "action.yml"), encoding="utf-8") as fh:
            action = fh.read()
        description = re.search(r"^description:.*$", action, re.MULTILINE)
        self.assertIsNotNone(description, "action.yml has no description")
        listing_count = re.search(r"\b(\d+) rules\b", description.group())
        self.assertIsNotNone(listing_count,
                             "action.yml description has no rule count")
        self.assertEqual(listing_count.group(1), total.group(1),
                         "action.yml rule count differs from --rules")

    def test_explain_every_rule(self):
        """--explain works for every ID from --rules: non-empty
        description and fix text for each, exit 0."""
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--rules", "."],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0)
        ids = sorted(set(re.findall(r"\b[A-Z]+\d{3}\b", proc.stdout)))
        self.assertEqual(len(ids), 68,
                         "--rules should list 68 rule IDs")
        for rid in ids:
            with self.subTest(rule=rid):
                proc = subprocess.run(
                    [sys.executable, SCANNER, "scan", "--explain", rid],
                    capture_output=True, text=True, cwd=ROOT)
                self.assertEqual(
                    proc.returncode, 0,
                    f"--explain {rid} failed: {proc.stderr}")
                self.assertIn(rid, proc.stdout)
                self.assertIn("Languages:", proc.stdout)
                self.assertIn("Severity:", proc.stdout)
                why = [ln for ln in proc.stdout.splitlines()
                       if ln.strip().startswith("Why:")]
                fix = [ln for ln in proc.stdout.splitlines()
                       if ln.strip().startswith("Fix:")]
                self.assertTrue(why,
                                f"--explain {rid} printed no Why line")
                self.assertTrue(fix,
                                f"--explain {rid} printed no Fix line")
                self.assertTrue(
                    all(ln.split("Why:", 1)[1].strip() for ln in why),
                    f"--explain {rid} has an empty description")
                self.assertTrue(
                    all(ln.split("Fix:", 1)[1].strip() for ln in fix),
                    f"--explain {rid} has empty fix guidance")

    def test_explain_unknown_rule(self):
        """An unknown rule ID fails with exit 2 and a clean stderr
        message (no traceback)."""
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--explain", "NOPE123"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("unknown rule", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_explain_close_match_and_case(self):
        """Rule IDs match case-insensitively, and a near-miss suggests
        the closest valid IDs."""
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--explain", "sec001"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0,
                         "IDs should match case-insensitively")
        self.assertIn("SEC001", proc.stdout)
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--explain", "SEC01"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("SEC001", proc.stderr,
                      "close matches should be suggested")

    def test_no_rule_crashes(self):
        """Every rule function must run without raising (regression net for
        bad-regex crashes that scan_file would otherwise swallow)."""
        sys.path.insert(0, ROOT)
        import loophole
        bad = []
        for rule_id, langs, func in loophole.RULES:
            for lang in langs:
                ctx = loophole.Ctx("t." + lang, lang, ["x = 1"])
                try:
                    func(ctx)
                except Exception as exc:  # noqa: BLE001
                    bad.append((rule_id, lang, repr(exc)))
        self.assertFalse(bad, f"rules crashed: {bad}")

    def test_inline_suppression(self):
        sys.path.insert(0, ROOT)
        import loophole
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write('API_KEY = "sk-live-abcdef1234567890"  '
                      '# loophole: skip=SEC001\n')
            tmp.write('SECRET_KEY = "sk-live-abcdef1234567890"\n')
            path = tmp.name
        try:
            findings = loophole.scan_file(path)
            line1 = {f.rule_id for f in findings if f.line == 1}
            line2 = {f.rule_id for f in findings if f.line == 2}
            self.assertNotIn("SEC001", line1,
                             "suppression comment did not silence line 1")
            self.assertIn("SEC001", line2,
                          "unsuppressed twin line should still fire")
        finally:
            os.unlink(path)

    def test_dedupe_identical_findings(self):
        """Issue #55: a rule double-emitting the same finding on one
        line must be reported once across text, JSON and SARIF outputs,
        while genuinely different messages from the same rule on the
        same line stay separate."""
        sys.path.insert(0, ROOT)
        import loophole
        # --- unit level: the dedupe helper itself ---------------------
        def mk(**kw):
            return loophole.Finding(
                kw.get("rule_id", "SEC001"), kw.get("severity", "high"),
                kw.get("title", "Hardcoded API key / token / secret"),
                kw.get("path", "app.py"), kw.get("line", 3),
                kw.get("snippet", 'API_KEY = "sk-live-" + "abcdef1234567890"'),
                kw.get("why", "why"), kw.get("fix", "fix"),
                kw.get("taint"))
        dup = mk()
        less_severe = mk(severity="medium")
        more_severe = mk(severity="critical")
        merged = loophole._dedupe_findings([less_severe, more_severe])
        self.assertEqual(len(merged), 1,
                         "overlapping roots should still report one finding")
        self.assertIs(merged[0], less_severe)
        self.assertEqual(merged[0].severity, "medium",
                         "deduplication must preserve the first displayed severity")
        self.assertEqual(merged[0]._threshold_severity, "critical",
                         "threshold evaluation must retain the strongest severity")
        deduped = loophole._dedupe_findings([
            dup,
            mk(rule_id="SEC002"),            # different rule: kept
            mk(),                             # exact duplicate: dropped
            mk(line=4),                       # different line: kept
            mk(title="Different title"),      # different message: kept
            mk(taint="req.query.q -> query"),  # different taint: kept
        ])
        self.assertEqual(len(deduped), 5,
                         f"dedupe collapsed the wrong findings: "
                         f"{[(f.rule_id, f.line, f.title, f.taint) for f in deduped]}")
        self.assertIs(deduped[0], dup, "first occurrence must be kept")
        # --- integration: scan_path collapses a double-emit ----------
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "vuln.py")
            with open(target, "w") as fh:
                # Built at runtime so this test file itself carries no
                # literal secret for the scanner to flag.
                fh.write('API_KEY = "' + "sk-live-" + "abcdef1234567890"
                         + '"\n')
            baseline, _ = loophole.scan_path(tmp, [])
            self.assertTrue(
                any(f.rule_id == "SEC001" for f in baseline),
                "fixture did not trigger SEC001 as expected")
            orig_scan_file = loophole.scan_file

            def double_emit(path, config=None, max_size_kb=None):
                # Simulate a rule double-emitting the same finding.
                return orig_scan_file(path, config, max_size_kb) * 2

            loophole.scan_file = double_emit
            try:
                doubled, _ = loophole.scan_path(tmp, [])
            finally:
                loophole.scan_file = orig_scan_file
            self.assertEqual(
                [(f.rule_id, f.path, f.line) for f in doubled],
                [(f.rule_id, f.path, f.line) for f in baseline],
                "scan_path must report a double-emitted finding once")
            self.assertEqual(
                {loophole._baseline_key(f) for f in doubled},
                {loophole._baseline_key(f) for f in baseline},
                "baseline keys must be unchanged by dedupe")
            # --- every output format sees the finding once -----------
            import io
            from contextlib import redirect_stdout
            buf = io.StringIO()
            with redirect_stdout(buf):
                loophole.print_report(doubled, loophole.Color(False))
            self.assertEqual(buf.getvalue().count("SEC001"), 1,
                             "text report repeated the finding")
            json_path = os.path.join(tmp, "out.json")
            loophole.write_json(doubled, json_path)
            with open(json_path) as fh:
                data = json.load(fh)
            self.assertEqual(
                [f["rule_id"] for f in data["findings"]].count("SEC001"),
                1, "JSON report repeated the finding")
            sarif_path = os.path.join(tmp, "out.sarif")
            loophole.write_sarif(doubled, sarif_path)
            with open(sarif_path) as fh:
                sarif = json.load(fh)
            results = sarif["runs"][0]["results"]
            self.assertEqual(
                [r["ruleId"] for r in results].count("SEC001"), 1,
                "SARIF report repeated the finding")

    def test_skip_binary_and_oversized_files(self):
        """Issue #49: binary files and files over --max-size are
        skipped, counted in summary.skipped, and yield no findings,
        while files under the default cap are still scanned."""
        # Built at runtime so this test file itself carries no
        # literal secret for the scanner to flag.
        secret = 'API_KEY = "' + "sk-live-" + "abcdef1234567890" + '"\n'
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "binary.py"), "wb") as fh:
                # NUL bytes plus a line that would otherwise be
                # flagged (SEC001) — must yield no findings.
                fh.write(b"\x00\x01\x02binary\x00data\n")
                fh.write(secret.encode())
            with open(os.path.join(tmp, "big.py"), "w") as fh:
                fh.write(secret * 200)
            # With a 1 KB cap both files are skipped.
            proc, data = run_scan_full(tmp, "--max-size", "1")
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            self.assertEqual(data["findings"], [])
            self.assertEqual(data["summary"]["skipped"], 2)
            self.assertEqual(data["summary"]["ignored"], 0)
            self.assertIn("2 file(s) skipped (binary or oversized)",
                          proc.stdout)
            # With the default cap only the binary file is skipped;
            # the oversized-under-default file is scanned and flagged.
            code, data = scan_json(tmp)
            self.assertEqual(code, 1,
                             "SEC001 must be flagged when scanned")
            self.assertTrue(data["findings"])
            self.assertEqual(data["summary"]["skipped"], 1)

    def test_deser001_php_taint(self):
        """DESER001 (PHP): unserialize() is high + tainted on user input,
        medium on dynamic data of unknown origin, and silent on string
        literals, allowed_classes and json_decode (issue #10)."""
        sys.path.insert(0, ROOT)
        import loophole
        src = (
            "<?php\n"
            "$a = unserialize($_COOKIE['prefs']);\n"
            "$prefs = $_POST['prefs'];\n"
            "$b = unserialize($prefs);\n"
            "$c = unserialize($stored);\n"
            "$d = unserialize('a:1:{i:0;s:3:\"foo\";}');\n"
            "$e = unserialize($x, ['allowed_classes' => false]);\n"
            "$f = json_decode($_GET['data'], true);\n"
            "$g = unserialize(file_get_contents('php://input'));\n"
        )
        with tempfile.NamedTemporaryFile(
                suffix=".php", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = [f for f in loophole.scan_file(path)
                        if f.rule_id == "DESER001"]
            by_line = {f.line: f for f in findings}
            for ln in (2, 4, 9):
                self.assertIn(ln, by_line,
                              f"line {ln}: tainted unserialize() not "
                              "flagged")
                self.assertEqual(by_line[ln].severity, "high",
                                 f"line {ln}: tainted unserialize() "
                                 "should be high")
                self.assertTrue(by_line[ln].taint,
                                f"line {ln}: finding should carry a "
                                "taint flow note")
                self.assertIn("unserialize", by_line[ln].taint)
            # The taint note must name the real source and variable chain,
            # not just the sink — otherwise broken flow reporting passes.
            self.assertIn("$_COOKIE", by_line[2].taint,
                          "line 2: taint note should name the $_COOKIE source")
            self.assertIn("$prefs", by_line[4].taint,
                          "line 4: taint note should name the $prefs variable")
            self.assertIn("$_POST", by_line[4].taint,
                          "line 4: taint note should name the $_POST source")
            self.assertIn("php://input", by_line[9].taint,
                          "line 9: taint note should name the php://input source")
            self.assertIn(5, by_line,
                          "line 5: dynamic unserialize() not flagged")
            self.assertEqual(by_line[5].severity, "medium",
                             "line 5: untainted dynamic data should be "
                             "medium, not high")
            self.assertFalse(by_line[5].taint,
                             "line 5: no taint flow should be recorded")
            for ln in (6, 7, 8):
                self.assertNotIn(ln, by_line,
                                 f"line {ln}: safe counterpart flagged")
        finally:
            os.unlink(path)

    def test_deser001_php_review_fixes(self):
        """DESER001 (PHP): review fixes on PR #56 — multiline calls,
        allowed_classes values, copied/reassigned taint, taint confined
        to the payload argument, comment-only sources, and literal
        payloads with an options argument."""
        sys.path.insert(0, ROOT)
        import loophole
        src = (
            "<?php\n"                                              # 1
            "$a = $_GET['data'];\n"                               # 2
            "$b = $a;\n"                                          # 3
            "$c = unserialize($b);\n"                             # 4 high (copy)
            "$d = unserialize(\n"                                 # 5 high (multiline)
            "    $_COOKIE['prefs']\n"                             # 6
            ");\n"                                                 # 7
            "$e = unserialize('a:0:{}', ['allowed_classes' => ['A']]);\n"  # 8 silent
            "$f = unserialize($x, ['allowed_classes' => true]);\n"  # 9 medium
            "$g = unserialize($y); // allowed_classes => false\n"  # 10 medium
            "$h = $clean; // copied from $_GET\n"                 # 11
            "$i = unserialize($h);\n"                            # 12 medium
            "$j = $_POST['x'];\n"                                # 13
            "$j = 'safe';\n"                                     # 14
            "$k = unserialize($j);\n"                            # 15 medium
            "$l = unserialize($m);\n"                            # 16 medium
            "$m = $_GET['x'];\n"                                 # 17
            "$n = 'a:0:{}';\n"                                   # 18
            "$o = unserialize($n, $_GET['opts']);\n"             # 19 medium
            "$p = unserialize($u); $q = unserialize($_GET['z']);\n"  # 20 medium+high
        )
        with tempfile.NamedTemporaryFile(
                suffix=".php", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = [f for f in loophole.scan_file(path)
                        if f.rule_id == "DESER001"]
            by_line = {f.line: f for f in findings}
            self.assertEqual(by_line[4].severity, "high",
                             "line 4: copied taint should stay high")
            self.assertIn("$b", by_line[4].taint)
            self.assertIn("$_GET", by_line[4].taint)
            self.assertEqual(by_line[5].severity, "high",
                             "line 5: multiline tainted call should be high")
            self.assertIn("$_COOKIE", by_line[5].taint)
            self.assertNotIn(8, by_line,
                             "line 8: literal payload with options flagged")
            for ln in (9, 10, 12, 15, 16, 19):
                self.assertIn(ln, by_line,
                              f"line {ln}: unserialize() not flagged")
                self.assertEqual(by_line[ln].severity, "medium",
                                 f"line {ln}: should be medium, not high")
                self.assertFalse(by_line[ln].taint,
                                 f"line {ln}: no taint flow should be recorded")
            line20 = [f for f in findings if f.line == 20]
            self.assertEqual(len(line20), 2,
                             "line 20: both calls on the line should be flagged")
            self.assertEqual({f.severity for f in line20},
                             {"medium", "high"},
                             "line 20: second call (tainted) should be high")
        finally:
            os.unlink(path)

    def test_taint_is_position_aware(self):
        """Taint is evaluated as of the sink line (issue #70): a sink above
        the tainted assignment, or after a reassignment to a literal, is
        not a taint-based SSRF001 finding. A sink after the source is."""
        sys.path.insert(0, ROOT)
        import loophole
        src = (
            "import requests\n"
            "def before(request):\n"
            "    r = requests.get(u)\n"
            "    u = request.args.get('u')\n"
            "    return r\n"
            "def cleared(request):\n"
            "    u = request.args.get('u')\n"
            "    u = 'https://example.com/'\n"
            "    requests.get(u)\n"
            "def after(request):\n"
            "    u = request.args.get('u')\n"
            "    requests.get(u)\n"
        )
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            flagged = sorted(f.line for f in loophole.scan_file(path)
                             if f.rule_id == "SSRF001")
            self.assertEqual(flagged, [12])
        finally:
            os.unlink(path)

    def test_taint_respects_branches_and_loops(self):
        """Control flow: a clean reassignment inside a branch does not clear
        taint for later sinks, and a sink in a loop sees taint assigned
        later in the same loop body (next iteration)."""
        sys.path.insert(0, ROOT)
        import loophole
        src = (
            "import requests\n"
            "def branch(request, c):\n"
            "    u = request.args.get('u')\n"
            "    if c:\n"
            "        u = 'https://example.com/'\n"
            "    requests.get(u)\n"
            "def loop(request, items):\n"
            "    for _ in items:\n"
            "        requests.get(u)\n"
            "        u = request.args.get('u')\n"
            "def loop_cleared(request, items):\n"
            "    for _ in items:\n"
            "        requests.get(w)\n"
            "        w = request.args.get('w')\n"
            "        w = 'https://example.com/'\n"
        )
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            flagged = sorted(f.line for f in loophole.scan_file(path)
                             if f.rule_id == "SSRF001")
            self.assertEqual(flagged, [6, 9])
        finally:
            os.unlink(path)

    def test_taint_propagates_through_plain_copies(self):
        """Taint follows plain variable copies (u -> w -> sink), but not
        through a call that may sanitise (w = sanitize(u))."""
        sys.path.insert(0, ROOT)
        import loophole
        src = (
            "import requests\n"
            "def chain(request):\n"
            "    u = request.args.get('u')\n"
            "    w = u\n"
            "    requests.get(w)\n"
            "def sanitised(request):\n"
            "    u = request.args.get('u')\n"
            "    s = sanitize(u)\n"
            "    requests.get(s)\n"
        )
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = [f for f in loophole.scan_file(path)
                        if f.rule_id == "SSRF001"]
            self.assertEqual(sorted(f.line for f in findings), [5],
                             "copy chain must flag line 5 only")
            self.assertIn("request.args.get", findings[0].taint,
                          "taint note should name the original source")
        finally:
            os.unlink(path)

    def test_go_taint_framework_sources(self):
        """Go taint sources cover gin / chi / mux / headers / body
        (issue #101): framework request access taints like the stdlib
        sources, feeding SQLI003, SSRF001 and CMD003 — while same-named
        methods on non-request objects (db.Query, w.Header) stay silent,
        and a gin source line does not flag itself as SQLI003."""
        sys.path.insert(0, ROOT)
        import loophole
        src = (
            "package main\n"
            "var db *sql.DB\n"
            "func ginSSRF(c *gin.Context) {\n"
            "    u := c.Query(\"u\")\n"
            "    http.Get(u)\n"
            "}\n"
            "func ginSQL(c *gin.Context) {\n"
            "    u := c.Query(\"u\")\n"
            "    db.Query(u)\n"
            "}\n"
            "func muxSQL(w http.ResponseWriter, r *http.Request) {\n"
            "    id := mux.Vars(r)[\"id\"]\n"
            "    db.Query(id)\n"
            "}\n"
            "func chiSQL(w http.ResponseWriter, r *http.Request) {\n"
            "    id := chi.URLParam(r, \"id\")\n"
            "    db.Query(id)\n"
            "}\n"
            "func headerSQL(w http.ResponseWriter, r *http.Request) {\n"
            "    h := r.Header.Get(\"X-Forwarded-For\")\n"
            "    db.Query(h)\n"
            "}\n"
            "func cookieSQL(w http.ResponseWriter, r *http.Request) {\n"
            "    ck := r.Cookie(\"session\")\n"
            "    db.Query(ck)\n"
            "}\n"
            "func bodySQL(w http.ResponseWriter, r *http.Request) {\n"
            "    body := io.ReadAll(r.Body)\n"
            "    db.Query(body)\n"
            "}\n"
            "func stdlibSSRF(w http.ResponseWriter, r *http.Request) {\n"
            "    u := r.URL.Query().Get(\"u\")\n"
            "    http.Get(u)\n"
            "}\n"
            "func cmdGin(c *gin.Context) {\n"
            "    cmd := c.Param(\"cmd\")\n"
            "    exec.Command(\"sh\", \"-c\", cmd)\n"
            "}\n"
            "func cleanDB(w http.ResponseWriter, r *http.Request) {\n"
            "    q := db.Query(\"u\")\n"
            "    _ = q\n"
            "    x := w.Header().Get(\"X-Test\")\n"
            "    db.Query(x)\n"
            "    v := db.Query(\"SELECT 1\")\n"
            "    _ = v\n"
            "}\n"
        )
        with tempfile.NamedTemporaryFile(
                suffix=".go", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = loophole.scan_file(path)
            by_rule = {}
            for f in findings:
                by_rule.setdefault(f.rule_id, []).append(f)
            ssrf = sorted(f.line for f in by_rule.get("SSRF001", []))
            self.assertEqual(ssrf, [5, 33],
                             "gin c.Query (line 5) and stdlib r.URL.Query "
                             "(line 33) must both flag SSRF001")
            self.assertIn("c.Query",
                          by_rule["SSRF001"][0].taint,
                          "taint note should name the gin source")
            sqli = sorted(f.line for f in by_rule.get("SQLI003", []))
            self.assertEqual(sqli, [9, 13, 17, 21, 25, 29],
                             "gin/mux/chi/header/cookie/body sources must "
                             "feed SQLI003, and no source line itself")
            cmd = by_rule.get("CMD003", [])
            self.assertEqual(sorted(f.line for f in cmd), [37],
                             "gin c.Param must feed CMD003")
            self.assertEqual(cmd[0].severity, "critical",
                             "sh -c with tainted input is critical")
            clean_lines = {f.line for f in findings} & set(range(40, 46))
            self.assertEqual(clean_lines, set(),
                             "db.Query literals and w.Header must stay "
                             "silent")
        finally:
            os.unlink(path)

    def test_ignore_suppression(self):
        """loophole:ignore (space and = forms, plus bare) silences rules."""
        sys.path.insert(0, ROOT)
        import loophole
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write('API_KEY = "sk-live-abcdef1234567890"  '
                      '# loophole:ignore SEC001\n')
            tmp.write('API_SECRET = "sk-live-abcdef1234567890"  '
                      '# loophole:ignore=SEC001\n')
            tmp.write('AUTH_TOKEN = "sk-live-abcdef1234567890"  '
                      '# loophole:ignore\n')
            tmp.write('CLIENT_SECRET = "sk-live-abcdef1234567890"\n')
            path = tmp.name
        try:
            findings = loophole.scan_file(path)
            by_line = {}
            for f in findings:
                by_line.setdefault(f.line, set()).add(f.rule_id)
            for ln in (1, 2, 3):
                self.assertNotIn(
                    "SEC001", by_line.get(ln, set()),
                    f"loophole:ignore did not silence line {ln}")
            self.assertIn("SEC001", by_line.get(4, set()),
                          "unsuppressed line should still fire")
        finally:
            os.unlink(path)

    def test_config_file(self):
        """A .loophole.json can disable rules, override severities and
        exclude paths — picked up automatically from the scanned root."""
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write('API_KEY = "sk-live-abcdef1234567890"\n')
                fh.write('DB_PASSWORD = "hunter2hunter2"\n')
            with open(os.path.join(d, "skipme.py"), "w") as fh:
                fh.write('API_KEY = "sk-live-abcdef1234567890"\n')
            with open(os.path.join(d, ".loophole.json"), "w") as fh:
                json.dump({"disable": ["SEC002"],
                           "severity": {"SEC001": "medium"},
                           "exclude": ["skipme.py"]}, fh)
            code, findings = scan(d)
            ids = rule_ids(findings)
            self.assertIn("SEC001", ids)
            self.assertNotIn("SEC002", ids,
                             "config disable did not apply")
            self.assertTrue(
                all("skipme.py" not in f["path"] for f in findings),
                "config exclude did not apply")
            sec1 = [f for f in findings if f["rule_id"] == "SEC001"]
            self.assertTrue(
                all(f["severity"] == "medium" for f in sec1),
                "config severity override did not apply")
            self.assertEqual(code, 0,
                             "only-medium findings should exit 0")

    def test_custom_rules(self):
        """Issue #25: a `custom_rules` entry in .loophole.json fires on
        its pattern, flows through JSON, SARIF and --rules, honors
        `disable`, and stays silent on the safe counterpart."""
        cfg = {"custom_rules": [{
            "id": "ACME001", "severity": "high",
            "languages": ["py", "js"],
            "pattern": r"acme_(exec|eval)\s*\(",
            "title": "Banned acme exec helper",
            "why": "acme_exec runs its argument as code.",
            "fix": "Use the safe acme.run() helper instead."}]}
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(os.path.join(FIX, "custom_rule_vuln.py"),
                        os.path.join(d, "app.py"))
            shutil.copy(os.path.join(FIX, "custom_rule_clean.py"),
                        os.path.join(d, "clean.py"))
            with open(os.path.join(d, ".loophole.json"), "w") as fh:
                json.dump(cfg, fh)
            code, findings = scan(d)
            acme = [f for f in findings if f["rule_id"] == "ACME001"]
            self.assertEqual(len(acme), 1,
                             f"ACME001 should fire once: {findings}")
            self.assertEqual(acme[0]["severity"], "high")
            self.assertEqual(acme[0]["title"],
                             "Banned acme exec helper")
            self.assertTrue(acme[0]["path"].endswith("app.py"))
            self.assertEqual(code, 1,
                             "a high custom finding should exit 1")
            # --rules lists it, marked as custom
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", "--rules", d],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0)
            self.assertIn("ACME001", proc.stdout)
            self.assertIn("(custom)", proc.stdout)
            # SARIF carries the custom rule card and the result
            _, sarif = scan_sarif(d)
            driver = sarif["runs"][0]["tool"]["driver"]
            card = [r for r in driver["rules"] if r["id"] == "ACME001"]
            self.assertEqual(len(card), 1,
                             "SARIF should carry one ACME001 rule card")
            self.assertTrue(card[0]["properties"]["custom"])
            self.assertEqual(
                [r["ruleId"] for r in sarif["runs"][0]["results"]],
                ["ACME001"])
            # `disable` silences a custom rule like a built-in one
            cfg["disable"] = ["ACME001"]
            with open(os.path.join(d, ".loophole.json"), "w") as fh:
                json.dump(cfg, fh)
            code, findings = scan(d)
            self.assertNotIn("ACME001", rule_ids(findings),
                             "config disable did not apply to ACME001")
            self.assertEqual(code, 0)

    def test_custom_rules_malformed(self):
        """Issue #25: a malformed custom_rules entry warns on stderr
        and is skipped — the scan continues, the valid rule still
        fires, and no traceback is printed."""
        cfg = {"custom_rules": [
            {"id": "ACME001", "severity": "high", "languages": ["py"],
             "pattern": r"acme_exec\s*\(",
             "title": "Banned acme exec helper",
             "why": "Runs its argument as code.",
             "fix": "Use acme.run()."},
            {"id": "ACME001", "severity": "high", "languages": ["py"],
             "pattern": r"acme_exec\s*\(", "title": "dup",
             "why": "x", "fix": "x"},
            {"id": "bad-lower", "severity": "high",
             "languages": ["py"], "pattern": "x",
             "title": "x", "why": "x", "fix": "x"},
            {"id": "BADPAT", "severity": "high", "languages": ["py"],
             "pattern": "(", "title": "x", "why": "x", "fix": "x"},
            {"id": "SEC001", "severity": "high", "languages": ["py"],
             "pattern": "x", "title": "x", "why": "x", "fix": "x"},
            {"id": "BADSEV", "severity": "extreme",
             "languages": ["py"], "pattern": "x",
             "title": "x", "why": "x", "fix": "x"},
            {"id": "BADLANG", "severity": "high",
             "languages": ["cobol"], "pattern": "x",
             "title": "x", "why": "x", "fix": "x"},
            "not an object",
        ]}
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(os.path.join(FIX, "custom_rule_vuln.py"),
                        os.path.join(d, "app.py"))
            with open(os.path.join(d, ".loophole.json"), "w") as fh:
                json.dump(cfg, fh)
            proc, data = run_scan_full(d)
            self.assertIsNotNone(
                data, "malformed custom rules stopped the JSON report")
            self.assertNotIn("Traceback", proc.stderr,
                             "malformed custom rules crashed the scan")
            self.assertIn("warning", proc.stderr,
                          "malformed custom rules did not warn")
            for needle in ("duplicate id", "bad-lower", "BADPAT",
                           "SEC001", "BADSEV", "BADLANG",
                           "expected an object"):
                self.assertIn(needle, proc.stderr,
                              f"warning did not name {needle!r}")
            self.assertIn("ACME001", rule_ids(data["findings"]),
                          "the valid custom rule stopped firing")
            self.assertEqual(
                len([f for f in data["findings"]
                     if f["rule_id"] == "ACME001"]), 1,
                "the duplicate ACME001 entry fired a second finding")

    def test_custom_rules_skip_and_severity(self):
        """PR #127 review: a digit-less custom id (ACME_CHECK) in
        `skip=` suppresses only that rule, and a top-level severity
        override applies to a custom rule instead of warning
        'unknown rule'."""
        cfg = {"custom_rules": [{
            "id": "ACME_CHECK", "severity": "medium",
            "languages": ["py"],
            "pattern": r"acme_check\s*\(",
            "title": "Banned acme check helper",
            "why": "acme_check runs its argument as code.",
            "fix": "Use acme.run()."}],
            "severity": {"ACME_CHECK": "critical"}}
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write('API_KEY = "abcdefghijklm"; acme_check(API_KEY)'
                         '  # loophole: skip=ACME_CHECK\n')
            with open(os.path.join(d, ".loophole.json"), "w") as fh:
                json.dump(cfg, fh)
            proc, data = run_scan_full(d)
            self.assertIsNotNone(data, "scan wrote no JSON report")
            self.assertNotIn("unknown rule", proc.stderr,
                             "severity override for a custom rule warned")
            self.assertIn("SEC001", rule_ids(data["findings"]),
                          "skip=ACME_CHECK silenced the whole line")
            self.assertNotIn("ACME_CHECK", rule_ids(data["findings"]),
                             "skip=ACME_CHECK did not suppress ACME_CHECK")
            # Without the skip comment the override still applies:
            # the custom finding fires, at the overridden severity.
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write('API_KEY = "abcdefghijklm"; acme_check(API_KEY)\n')
            proc, data = run_scan_full(d)
            hit = [f for f in data["findings"]
                   if f["rule_id"] == "ACME_CHECK"]
            self.assertEqual(len(hit), 1,
                             f"ACME_CHECK should fire once: {data['findings']}")
            self.assertEqual(hit[0]["severity"], "critical",
                             "severity override did not apply to ACME_CHECK")

    def test_loopholeignore(self):
        """A .loopholeignore in the scanned root skips matching files
        (name match, glob match, directory prefix); comments and blank
        lines are ignored; removing the file restores the findings; the
        JSON summary counts ignored files; --exclude still combines."""
        vuln = 'API_KEY = "sk-live-abcdef1234567890"\n'
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(d, "skipme.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(d, "app.min.js"), "w") as fh:
                fh.write(vuln)
            os.mkdir(os.path.join(d, "generated"))
            with open(os.path.join(d, "generated", "gen.py"), "w") as fh:
                fh.write(vuln)
            ignore = os.path.join(d, ".loopholeignore")
            with open(ignore, "w") as fh:
                fh.write("# ignore generated output and vendored files\n"
                         "\n"
                         "skipme.py\n"
                         "*.min.js\n"
                         "generated/\n")
            code, findings = scan(d)
            paths = {f["path"] for f in findings}
            self.assertTrue(
                any(p.endswith("app.py") for p in paths),
                "app.py findings missing under .loopholeignore")
            self.assertFalse(
                any("skipme.py" in p or "app.min.js" in p or
                    "generated" in p for p in paths),
                f"ignored files still scanned: {sorted(paths)}")
            self.assertEqual(code, 1)

            with tempfile.NamedTemporaryFile(suffix=".json",
                                             delete=False) as tmp:
                out = tmp.name
            try:
                proc = subprocess.run(
                    [sys.executable, SCANNER, "scan", d,
                     "--json", out, "--no-color"],
                    capture_output=True, text=True, cwd=ROOT)
                self.assertEqual(proc.returncode, 1)
                with open(out) as fh:
                    data = json.load(fh)
                self.assertEqual(data["summary"]["ignored"], 3,
                                 "JSON summary should count the 3 "
                                 "ignored files")
            finally:
                os.unlink(out)

            # --exclude combines with the ignore file
            code, findings = scan(d, "--exclude", "app.py")
            self.assertEqual(findings, [],
                             "--exclude did not combine with "
                             ".loopholeignore")

            # removing the file restores every finding
            os.unlink(ignore)
            code, findings = scan(d)
            paths = {f["path"] for f in findings}
            for name in ("app.py", "skipme.py", "app.min.js",
                         os.path.join("generated", "gen.py")):
                self.assertTrue(
                    any(p.endswith(name) for p in paths),
                    f"{name} findings did not return after removing "
                    f".loopholeignore")

    def test_loopholeignore_negation(self):
        """Issue #45: a '!pattern' line in .loopholeignore re-includes
        a file inside an ignored directory — the last matching pattern
        wins — while the rest of the directory stays ignored and
        counted; a later ignore pattern can re-ignore the file."""
        vuln = 'API_KEY = "sk-live-abcdef1234567890"\n'
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, "generated"))
            with open(os.path.join(d, "generated", "gen.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(d, "generated", "keep.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(d, ".loopholeignore"), "w") as fh:
                fh.write("generated/\n!generated/keep.py\n")
            code, findings = scan(d)
            paths = {f["path"] for f in findings}
            self.assertTrue(
                any(p.endswith(os.path.join("generated", "keep.py"))
                    for p in paths),
                "negated generated/keep.py was not scanned")
            self.assertTrue(
                any(p.endswith("app.py") for p in paths),
                "app.py findings missing under negation")
            self.assertFalse(
                any(p.endswith(os.path.join("generated", "gen.py"))
                    for p in paths),
                "generated/gen.py should stay ignored")
            self.assertEqual(code, 1)

            code, data = scan_json(d)
            self.assertEqual(data["summary"]["ignored"], 1,
                             "JSON summary should count only "
                             "generated/gen.py as ignored")

            # last matching pattern wins: a later ignore pattern for
            # keep.py re-ignores it
            with open(os.path.join(d, ".loopholeignore"), "w") as fh:
                fh.write("generated/\n!generated/keep.py\n"
                         "generated/keep.py\n")
            code, findings = scan(d)
            paths = {f["path"] for f in findings}
            self.assertFalse(
                any("keep.py" in p for p in paths),
                "keep.py should be ignored again when a later "
                "pattern re-ignores it")

    def test_fail_on_threshold(self):
        """--fail-on sets the exit-code threshold: a medium-only tree
        exits 0 by default, 1 with --fail-on medium, and 0 with
        --fail-on never; a critical finding still fails --fail-on high."""
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write('API_KEY = "sk-live-abcdef1234567890"\n')
            with open(os.path.join(d, ".loophole.json"), "w") as fh:
                json.dump({"severity": {"SEC001": "medium"}}, fh)

            def scan(path, *extra):
                env = os.environ.copy()
                env["PYTHONIOENCODING"] = "utf-8"
                proc = subprocess.run(
                    [sys.executable, SCANNER, "scan", path, "--no-color",
                     *extra],
                    capture_output=True, text=True, cwd=ROOT, env=env)
                self.assertNotIn("Traceback", proc.stderr)
                return proc

            proc = scan(d)
            self.assertEqual(proc.returncode, 0, "default should ignore medium")
            self.assertIn("SEC001", proc.stdout,
                          "default scan should report the medium finding")
            proc = scan(d, "--fail-on", "medium")
            self.assertEqual(proc.returncode, 1,
                             "--fail-on medium should fail on medium")
            self.assertIn("SEC001", proc.stdout,
                          "threshold failure must come from a finding")
            self.assertIn("Loophole found", proc.stdout)
            self.assertEqual(scan(d, "--fail-on", "high").returncode, 0)
            self.assertEqual(scan(d, "--fail-on", "never").returncode, 0)

        clean = os.path.join(FIX, "py_clean.py")
        for threshold in ("critical", "high", "medium", "never"):
            proc = scan(clean, "--fail-on", threshold)
            self.assertEqual(proc.returncode, 0,
                             f"clean fixture should pass --fail-on {threshold}")
            self.assertIn("No loopholes found", proc.stdout)

        target = os.path.join(FIX, "py_vuln.py")
        proc = scan(target, "--fail-on", "critical")
        self.assertEqual(proc.returncode, 1,
                         "critical fixture should fail --fail-on critical")
        self.assertIn("Loophole found", proc.stdout)
        self.assertIn("CMD002", proc.stdout,
                      "critical threshold failure must be caused by a finding")

    def test_severity_validation(self):
        """An unsupported --severity fails fast with a clean CLI error
        (no traceback), and a bad severity level in .loophole.json is
        ignored with a warning naming the rule — never a crash."""
        target = os.path.join(FIX, "py_vuln.py")
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", target,
             "--severity", "low", "--no-color"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 2,
                         "--severity low should be an argparse error")
        self.assertIn("invalid choice", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write('API_KEY = "sk-live-abcdef1234567890"\n')
            with open(os.path.join(d, ".loophole.json"), "w") as fh:
                json.dump({"severity": {"SEC001": "low",
                                        "SEC002": ["high"]}}, fh)
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", d, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertNotIn("Traceback", proc.stderr,
                             "bad config severity crashed the scan")
            self.assertIn("SEC001", proc.stderr,
                          "warning should name the offending rule id")
            self.assertIn("SEC002", proc.stderr,
                          "warning should name the offending rule id")

    def test_baseline_roundtrip(self):
        """--write-baseline records findings; --baseline then hides them."""
        target = os.path.join(FIX, "py_vuln.py")
        with tempfile.NamedTemporaryFile(suffix=".json",
                                         delete=False) as tmp:
            base = tmp.name
        try:
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", target,
                 "--write-baseline", base, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0)
            with open(base) as fh:
                data = json.load(fh)
            self.assertTrue(data["entries"],
                            "baseline file has no entries")
            code, findings = scan(target, "--baseline", base)
            self.assertEqual(findings, [],
                             "baseline did not suppress known findings")
            self.assertEqual(code, 0)

            sys.path.insert(0, ROOT)
            import loophole
            direct_findings = loophole.scan_file(target)
            loophole.write_baseline(direct_findings, base)
            code, findings = scan(target, "--baseline", base)
            self.assertEqual(findings, [],
                             "rootless baseline did not match its original "
                             "path spelling")
            self.assertEqual(code, 0)
        finally:
            os.unlink(base)

    def test_baseline_path_spellings(self):
        """Issue #69: equivalent root spellings suppress known findings,
        while a finding added after baseline creation remains visible."""
        vuln = 'API_KEY = "sk-live-abcdef1234567890"\n'
        temp_root = tempfile.TemporaryDirectory(dir=ROOT)
        proj = os.path.join(temp_root.name, "proj")
        os.mkdir(proj)
        with open(os.path.join(proj, "known.py"), "w") as fh:
            fh.write(vuln)
        abs_root = os.path.abspath(proj)
        rel_root = os.path.relpath(proj, ROOT)
        with tempfile.NamedTemporaryFile(suffix=".json",
                                         delete=False) as tmp:
            base = tmp.name
        try:
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", abs_root,
                 "--write-baseline", base, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0)
            with open(base) as fh:
                data = json.load(fh)
            self.assertTrue(data["entries"],
                            "baseline file has no entries")
            self.assertTrue(data["entries"][0]["path"].endswith(
                os.path.join("proj", "known.py")))
            self.assertEqual(data["entries"][0]["normalized_path"],
                             "known.py")
            with open(os.path.join(proj, "new.py"), "w") as fh:
                fh.write(vuln)
            code, findings = scan(os.path.join(".", rel_root),
                                  "--baseline", base)
            self.assertEqual(len(findings), 1,
                             "baseline must suppress only known findings")
            self.assertTrue(findings[0]["path"].endswith("new.py"),
                            "finding added after baseline was not retained")
            self.assertEqual(code, 1)
        finally:
            os.unlink(base)
            temp_root.cleanup()

    def test_baseline_single_file_root(self):
        """A scan root that is a single file keeps its filename in the
        baseline key, so a baseline from a.py must not hide the same
        finding in b.py."""
        vuln = 'API_KEY = "sk-live-abcdef1234567890"\n'
        with tempfile.TemporaryDirectory() as d:
            a = os.path.join(d, "a.py")
            b = os.path.join(d, "b.py")
            for p in (a, b):
                with open(p, "w") as fh:
                    fh.write(vuln)
            base = os.path.join(d, "base.json")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", a,
                 "--write-baseline", base, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0)
            with open(base) as fh:
                data = json.load(fh)
            self.assertTrue(all(entry["normalized_path"] == "a.py"
                                for entry in data["entries"]))
            _, findings = scan(a, "--baseline", base)
            self.assertEqual(findings, [],
                             "baseline did not suppress its own file")
            _, findings = scan(b, "--baseline", base)
            self.assertEqual(len(findings), 1,
                             "baseline from a.py hid a finding in b.py")

    def test_config_parser_edge_cases(self):
        """Issue #51: a broken .loophole.json warns on stderr and is
        ignored — the scan still completes with the same findings and
        no traceback. Covers malformed JSON, a JSON array, wrong-type
        exclude / disable / severity values, a severity override for
        an unknown rule id, and --config pointing at a directory."""
        vuln = ('API_KEY = "sk-live-abcdef1234567890"\n'
                'DB_PASSWORD = "hunter2hunter2"\n')  # loophole: skip=SEC002
        cases = [
            ("malformed JSON", "{not json", "cannot read config"),
            ("JSON array", '["SEC001"]', "not a JSON object"),
            ("exclude as a string",
             json.dumps({"exclude": "skipme.py"}), "exclude"),
            ("disable as a string",
             json.dumps({"disable": "SEC002"}), "disable"),
            ("severity for an unknown rule",
             json.dumps({"severity": {"NOPE999": "medium"}}), "NOPE999"),
            ("severity not an object",
             json.dumps({"severity": "high"}), "severity"),
        ]
        for label, content, needle in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as d:
                    with open(os.path.join(d, "app.py"), "w") as fh:
                        fh.write(vuln)
                    with open(os.path.join(d, "skipme.py"), "w") as fh:
                        fh.write(vuln)
                    _, base = scan(d)
                    base_keys = sorted(
                        (f["rule_id"], os.path.basename(f["path"]),
                         f["line"], f["severity"]) for f in base)
                    with open(os.path.join(d, ".loophole.json"),
                              "w") as fh:
                        fh.write(content)
                    proc, data = run_scan_full(d)
                    self.assertIsNotNone(
                        data, "broken config stopped the JSON report")
                    self.assertNotIn("Traceback", proc.stderr,
                                     f"{label}: scan crashed")
                    self.assertIn("warning", proc.stderr,
                                  f"{label}: broken config did not warn")
                    self.assertIn(needle, proc.stderr,
                                  f"{label}: warning did not name the "
                                  f"problem ({needle!r})")
                    got_keys = sorted(
                        (f["rule_id"], os.path.basename(f["path"]),
                         f["line"], f["severity"])
                        for f in data["findings"])
                    self.assertEqual(
                        got_keys, base_keys,
                        f"{label}: findings changed under broken config")
                    if label == "exclude as a string":
                        self.assertTrue(
                            any(f["rule_id"] == "SEC001" and
                                f["path"].endswith("skipme.py")
                                for f in data["findings"]),
                            "string exclude must not exclude anything")
                    if label == "disable as a string":
                        self.assertIn(
                            "SEC002", rule_ids(data["findings"]),
                            "string disable must not disable anything")
                    if label == "severity for an unknown rule":
                        sec1 = [f for f in data["findings"]
                                if f["rule_id"] == "SEC001"]
                        base_sec1 = [f for f in base
                                     if f["rule_id"] == "SEC001"]
                        self.assertEqual(
                            [f["severity"] for f in sec1],
                            [f["severity"] for f in base_sec1],
                            "unknown-rule severity must not change "
                            "any finding")

        with self.subTest(case="--config is a directory"):
            with tempfile.TemporaryDirectory() as d:
                with open(os.path.join(d, "app.py"), "w") as fh:
                    fh.write(vuln)
                _, base = scan(d)
                base_keys = sorted(
                    (f["rule_id"], os.path.basename(f["path"]),
                     f["line"], f["severity"]) for f in base)
                cfgdir = os.path.join(d, "cfgdir")
                os.mkdir(cfgdir)
                proc, data = run_scan_full(d, "--config", cfgdir)
                self.assertIsNotNone(
                    data, "--config directory stopped the JSON report")
                self.assertNotIn("Traceback", proc.stderr,
                                 "--config directory crashed the scan")
                self.assertIn("warning", proc.stderr,
                              "--config directory did not warn")
                self.assertIn("cannot read config", proc.stderr)
                got_keys = sorted(
                    (f["rule_id"], os.path.basename(f["path"]),
                     f["line"], f["severity"])
                    for f in data["findings"])
                self.assertEqual(got_keys, base_keys,
                                 "--config directory changed findings")

    def test_loopholeignore_edge_cases(self):
        """Issue #51: CRLF line endings, blank lines and '#' comments
        interleaved with patterns, and a pattern naming a file that
        does not exist must never crash a scan — ignored files stay
        skipped and the rest scan as normal."""
        vuln = 'API_KEY = "sk-live-abcdef1234567890"\n'
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(d, "skipme.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(d, "app.min.js"), "w") as fh:
                fh.write(vuln)
            os.mkdir(os.path.join(d, "generated"))
            with open(os.path.join(d, "generated", "gen.py"),
                      "w") as fh:
                fh.write(vuln)
            with open(os.path.join(d, ".loopholeignore"), "wb") as fh:
                fh.write(b"# ignore generated output\r\n"
                         b"\r\n"
                         b"skipme.py\r\n"
                         b"# vendored files\r\n"
                         b"\r\n"
                         b"*.min.js\r\n"
                         b"generated/\r\n")
            proc, data = run_scan_full(d)
            self.assertIsNotNone(
                data, "CRLF .loopholeignore stopped the JSON report")
            self.assertNotIn("Traceback", proc.stderr,
                             "CRLF .loopholeignore crashed the scan")
            self.assertEqual(proc.returncode, 1)
            paths = {f["path"] for f in data["findings"]}
            self.assertTrue(
                any(p.endswith("app.py") for p in paths),
                "app.py findings missing under CRLF .loopholeignore")
            self.assertFalse(
                any("skipme.py" in p or "app.min.js" in p or
                    "generated" in p for p in paths),
                f"ignored files still scanned: {sorted(paths)}")
            self.assertEqual(data["summary"]["ignored"], 3,
                             "JSON summary should count the 3 ignored "
                             "files under a CRLF ignore file")

        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(d, "skipme.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(d, ".loopholeignore"), "w") as fh:
                fh.write("skipme.py\nno-such-file.py\n")
            proc, data = run_scan_full(d)
            self.assertIsNotNone(
                data, "nonexistent ignore pattern stopped the report")
            self.assertNotIn("Traceback", proc.stderr,
                             "nonexistent ignore pattern crashed the "
                             "scan")
            paths = {f["path"] for f in data["findings"]}
            self.assertTrue(
                any(p.endswith("app.py") for p in paths),
                "app.py findings missing with a nonexistent pattern")
            self.assertFalse(
                any("skipme.py" in p for p in paths),
                "skipme.py was not ignored")
            self.assertEqual(data["summary"]["ignored"], 1,
                             "a pattern naming no file must not inflate "
                             "the ignored count")

    def test_baseline_edge_cases(self):
        """Issue #51: a baseline whose entries miss keys exits 2 with
        a clear 'cannot read baseline' message and no traceback,
        while extra keys in entries (or at the top level) are ignored
        and suppression still works."""
        target = os.path.join(FIX, "py_vuln.py")
        missing_key_cases = [
            ("entry missing path and snippet",
             [{"rule_id": "SEC001"}]),
            ("entry missing rule_id",
             [{"path": "py_vuln.py", "snippet": "x"}]),
        ]
        for label, entries in missing_key_cases:
            with self.subTest(case=label):
                with tempfile.NamedTemporaryFile(
                        suffix=".json", delete=False, mode="w") as tmp:
                    json.dump({"tool": "loophole", "version": "1.2.0",
                               "entries": entries}, tmp)
                    base = tmp.name
                try:
                    proc = subprocess.run(
                        [sys.executable, SCANNER, "scan", target,
                         "--baseline", base, "--no-color"],
                        capture_output=True, text=True, cwd=ROOT)
                    self.assertEqual(proc.returncode, 2,
                                     f"{label}: bad baseline did not "
                                     f"exit 2")
                    self.assertIn("cannot read baseline", proc.stderr,
                                  f"{label}: no clear baseline error")
                    self.assertNotIn("Traceback", proc.stderr,
                                     f"{label}: bad baseline crashed "
                                     f"with a traceback")
                finally:
                    os.unlink(base)

        with tempfile.NamedTemporaryFile(suffix=".json",
                                         delete=False) as tmp:
            base = tmp.name
        try:
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", target,
                 "--write-baseline", base, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0)
            with open(base) as fh:
                data = json.load(fh)
            self.assertTrue(data["entries"],
                            "baseline file has no entries")
            for entry in data["entries"]:
                entry["extra_key"] = "ignored"
            data["extra_top_level"] = True
            with open(base, "w") as fh:
                json.dump(data, fh)
            code, findings = scan(target, "--baseline", base)
            self.assertEqual(findings, [],
                             "extra baseline keys broke suppression")
            self.assertEqual(code, 0)

            data["format"] = 3
            with open(base, "w") as fh:
                json.dump(data, fh)
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", target,
                 "--baseline", base, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("unsupported baseline format 3", proc.stderr)
            self.assertNotIn("older loophole", proc.stderr)
        finally:
            os.unlink(base)

    def test_html_report(self):
        with tempfile.NamedTemporaryFile(suffix=".html",
                                         delete=False) as tmp:
            out = tmp.name
        try:
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan",
                 os.path.join(FIX, "js_vuln.js"),
                 "--html", out, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 1)
            with open(out) as fh:
                page = fh.read()
            self.assertIn("Loophole", page)
            self.assertIn("SEC001", page)
            self.assertNotIn("http://", page.replace(
                "http://www.w3.org", ""),
                "HTML report must not reference external assets")
        finally:
            os.unlink(out)

    def test_junit_report(self):
        with tempfile.NamedTemporaryFile(suffix=".xml",
                                         delete=False) as tmp:
            out = tmp.name
        try:
            target = os.path.join(FIX, "js_vuln.js")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", target,
                 "--junit", out, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 1)
            suite = ET.parse(out).getroot()
            self.assertEqual(suite.tag, "testsuite")
            cases = suite.findall("testcase")
            _, findings = scan(target)
            self.assertEqual(len(cases), len(findings),
                             "JUnit testcase count != JSON findings count")
            self.assertEqual(suite.get("tests"), str(len(findings)))
            self.assertEqual(suite.get("failures"), str(len(findings)))
            for case in cases:
                failure = case.find("failure")
                self.assertIsNotNone(failure, "testcase has no <failure>")
                self.assertEqual(case.get("classname"),
                                 failure.get("type"))
                self.assertIn(case.get("classname"),
                              failure.get("message"),
                              "failure message must name the rule")
                self.assertIn("[", failure.get("message"),
                              "failure message must include the severity")
            # clean fixture: an empty suite
            with tempfile.NamedTemporaryFile(suffix=".xml",
                                             delete=False) as tmp2:
                clean_out = tmp2.name
            try:
                proc = subprocess.run(
                    [sys.executable, SCANNER, "scan",
                     os.path.join(FIX, "js_clean.js"),
                     "--junit", clean_out, "--no-color"],
                    capture_output=True, text=True, cwd=ROOT)
                self.assertEqual(proc.returncode, 0)
                clean_suite = ET.parse(clean_out).getroot()
                self.assertEqual(clean_suite.get("tests"), "0")
                self.assertEqual(clean_suite.get("failures"), "0")
                self.assertEqual(clean_suite.findall("testcase"), [])
            finally:
                os.unlink(clean_out)
        finally:
            os.unlink(out)

    def test_gitlab_output(self):
        """--gitlab emits a schema-15.x SAST report (issue #26): one
        vulnerability per finding, stable hashed ids, GitLab severity
        names, rule identifiers and file/start_line locations."""
        target = os.path.join(FIX, "py_vuln.py")
        code, report = scan_gitlab(target)
        self.assertEqual(code, 1)
        self.assertEqual(report["version"], "15.0.0")
        self.assertTrue(report["schema"].endswith(
            "sast-report-format.json"))
        scan_block = report["scan"]
        self.assertEqual(scan_block["type"], "sast")
        self.assertEqual(scan_block["status"], "success")
        self.assertEqual(scan_block["scanner"]["id"], "loophole")
        self.assertEqual(scan_block["scanner"]["name"], "Loophole")
        self.assertTrue(scan_block["scanner"]["version"])
        _, findings = scan(target)
        vulns = report["vulnerabilities"]
        self.assertEqual(len(vulns), len(findings),
                         "GitLab vulnerability count != JSON findings count")
        expected_sev = {"critical": "Critical", "high": "High",
                        "medium": "Medium"}
        by_key = {(f["rule_id"], f["path"], f["line"]): f
                  for f in findings}
        seen_ids = set()
        for vuln in vulns:
            with self.subTest(vuln=vuln.get("id")):
                for key in ("id", "category", "name", "message",
                            "severity", "scanner", "identifiers",
                            "location"):
                    self.assertIn(key, vuln, f"missing {key}")
                self.assertEqual(vuln["category"], "sast")
                self.assertIn(vuln["severity"],
                              ("Critical", "High", "Medium"))
                self.assertEqual(vuln["scanner"]["id"], "loophole")
                rule_id = vuln["identifiers"][0]["value"]
                self.assertEqual(
                    vuln["identifiers"][0]["type"], "loophole_rule")
                self.assertTrue(vuln["identifiers"][0]["url"].endswith(
                    "#rule-" + rule_id.lower()))
                loc = vuln["location"]
                f = by_key[(rule_id, loc["file"], loc["start_line"])]
                self.assertEqual(vuln["severity"],
                                 expected_sev[f["severity"]],
                                 "severity mapping is wrong")
                self.assertTrue(vuln["name"].strip())
                self.assertTrue(vuln["message"].strip())
                # id is the stable hash of rule|path|snippet
                key = "|".join((f["rule_id"], f["path"], f["snippet"]))
                self.assertEqual(
                    vuln["id"],
                    hashlib.sha256(key.encode("utf-8")).hexdigest())
                self.assertNotIn(vuln["id"], seen_ids,
                                 "vulnerability ids must be unique")
                seen_ids.add(vuln["id"])
        # ids are stable across scans
        _, report2 = scan_gitlab(target)
        self.assertEqual(
            {v["id"] for v in report2["vulnerabilities"]}, seen_ids,
            "vulnerability ids must be stable across scans")
        # clean fixture: an empty vulnerabilities list, scan block intact
        clean_code, clean_report = scan_gitlab(
            os.path.join(FIX, "py_clean.py"))
        self.assertEqual(clean_code, 0)
        self.assertEqual(clean_report["vulnerabilities"], [])
        self.assertEqual(clean_report["scan"]["type"], "sast")
        self.assertEqual(clean_report["scan"]["status"], "success")


class TestRubyReviewFalseNegatives(unittest.TestCase):
    """PR #186 review: Ruby sinks that used to go unreported."""

    def _ruby_lines(self, source, rule_id, suffix=".rb"):
        sys.path.insert(0, ROOT)
        import loophole
        with tempfile.NamedTemporaryFile(
                suffix=suffix, mode="w", delete=False) as tmp:
            tmp.write(source)
            path = tmp.name
        try:
            return sorted(f.line for f in loophole.scan_file(path)
                          if f.rule_id == rule_id)
        finally:
            os.unlink(path)

    def test_interp_sink_inside_interpolation(self):
        # 1. A sink executing inside #{...} is real code, not string text.
        self.assertEqual(self._ruby_lines(
            'x = "result: #{system(params[:cmd])}"\n', "CMD005"), [1])

    def test_no_parentheses_calls(self):
        # 2. `system cmd`, `eval code`, `User.where query` are valid Ruby.
        src = ("cmd = params[:cmd]\n"
               "system cmd\n"
               "code = params[:code]\n"
               "eval code\n"
               "query = params[:query]\n"
               "User.where query\n")
        self.assertEqual(self._ruby_lines(src, "CMD005"), [2])
        self.assertEqual(self._ruby_lines(src, "EVAL001"), [4])
        self.assertEqual(self._ruby_lines(src, "SQLI005"), [6])

    def test_yaml_unsafe_load(self):
        # 3. YAML.unsafe_load(_file) is an unsafe deserializer too.
        src = ("doc = YAML.unsafe_load(params[:yaml])\n"
               "doc2 = YAML.unsafe_load_file(params[:path])\n")
        self.assertEqual(self._ruby_lines(src, "DESER001"), [1, 2])

    def test_qualified_sinks(self):
        # 4. Kernel.system, Process.exec, Kernel.rand are covered sinks.
        src = ("cmd = params[:cmd]\n"
               "Kernel.system(cmd)\n"
               "Process.exec(cmd)\n"
               "token = Kernel.rand(1000000)\n")
        self.assertEqual(self._ruby_lines(src, "CMD005"), [2, 3])
        self.assertEqual(self._ruby_lines(src, "RAND005"), [4])

    def test_marshal_interpolated_payload(self):
        # 5. Marshal.load("#{data}") is a dynamic payload, not a constant.
        src = ("data = params[:data]\n"
               "obj = Marshal.load(\"#{data}\")\n")
        self.assertEqual(self._ruby_lines(src, "DESER001"), [2])

    def test_multiline_sink_call(self):
        # 6. Arguments on later lines still belong to the sink call.
        src = ("name = params[:name]\n"
               "User.where(\n"
               "  \"name = '#{name}'\")\n")
        self.assertEqual(self._ruby_lines(src, "SQLI005"), [2])

    def test_direct_query_source(self):
        # 7. params[:query] passed straight to a query sink is SQLi.
        self.assertEqual(self._ruby_lines(
            "User.where(params[:query])\n", "SQLI005"), [1])

    def test_tainted_instance_var_query(self):
        # 8. A tainted @var used as the whole query argument is SQLi.
        src = ("@query = params[:query]\n"
               "User.where(@query)\n")
        self.assertEqual(self._ruby_lines(src, "SQLI005"), [2])

    def test_concatenated_query_var(self):
        # 9. Taint flows through string concatenation into the query var.
        src = ("name = params[:name]\n"
               "q = \"SELECT * FROM users WHERE name = '\" + name + \"'\"\n"
               "User.where(q)\n")
        self.assertEqual(self._ruby_lines(src, "SQLI005"), [3])

    def test_instance_and_global_var_assignments(self):
        # 10. @var / $var assignments are tracked, and copies from an
        # instance variable keep taint (query = @raw).
        src = ("@query = params[:query]\n"
               "User.where(@query)\n"
               "@raw = params[:q]\n"
               "query = @raw\n"
               "User.where(query)\n")
        self.assertEqual(self._ruby_lines(src, "SQLI005"), [2, 5])

    def test_hash_at_instance_interpolation(self):
        # 11. #@name / #$name interpolate in double-quoted strings.
        src = ("@name = params[:name]\n"
               "User.where(\"name = '#@name'\")\n")
        self.assertEqual(self._ruby_lines(src, "SQLI005"), [2])

    def test_bare_rails_where(self):
        # 12. where / find_by_sql without a receiver are Rails sinks too.
        src = ("name = params[:name]\n"
               "where(\"name = '#{name}'\")\n")
        self.assertEqual(self._ruby_lines(src, "SQLI005"), [2])

    def test_loop_carried_taint(self):
        # 13. A query using a var assigned from params later in an
        # `each do` block sees it on the next iteration.
        src = ("items.each do |item|\n"
               "  User.where(qid)\n"
               "  qid = params[:qid]\n"
               "end\n")
        self.assertEqual(self._ruby_lines(src, "SQLI005"), [2])

    def test_percent_format_and_heredoc_sql(self):
        # 14. `%` string formatting and interpolated heredocs are dynamic SQL.
        src = ("name = params[:name]\n"
               "q = \"name = '%s'\" % name\n"
               "User.where(q)\n"
               "User.where(\"name = '%s'\" % name)\n")
        self.assertEqual(self._ruby_lines(src, "SQLI005"), [3, 4])
        src = ("name = params[:name]\n"
               "q = <<~SQL\n"
               "  SELECT * FROM users WHERE name = '#{name}'\n"
               "SQL\n"
               "User.where(q)\n")
        self.assertEqual(self._ruby_lines(src, "SQLI005"), [5])

    def test_percent_x_command(self):
        # 15. %x{...} executes a shell command like backticks.
        src = ("cmd = params[:cmd]\n"
               "%x{echo #{cmd}}\n")
        self.assertEqual(self._ruby_lines(src, "CMD005"), [2])

    def test_erb_hash_in_html(self):
        # 16. An unquoted # in ERB HTML text must not swallow the sink.
        src = "Issue #<%= system(params[:cmd]) %>\n"
        self.assertEqual(self._ruby_lines(src, "CMD005", ".erb"), [1])

    def test_later_call_on_same_line(self):
        # 17. A vulnerable call is found even after a safe call on the
        # same line.
        src = ("cmd = params[:cmd]\n"
               "name = params[:name]\n"
               "User.where(\"id = 1\"); User.where(\"name = '#{name}'\")\n")
        self.assertEqual(self._ruby_lines(src, "SQLI005"), [3])


class TestNosqlPhp(unittest.TestCase):
    """NOSQL001 on PHP: MongoDB library calls only, scalar casts silent."""

    def _nosql_ids(self, source):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "app.php")
            with open(path, "w") as fh:
                fh.write(source)
            _, findings = scan(path)
        return rule_ids(findings)

    def test_superglobal_operator_injection_flagged(self):
        got = self._nosql_ids(
            "<?php\n"
            "$client = new MongoDB\\Client('mongodb://localhost');\n"
            "$users = $client->app->users;\n"
            "$users->findOne(['user' => $_POST['u']]);\n")
        self.assertIn("NOSQL001", got,
                      f"expected rules not fired: {sorted(['NOSQL001'])} "
                      f"(got {sorted(got)})")

    def test_scalar_cast_variable_not_flagged(self):
        got = self._nosql_ids(
            "<?php\n"
            "use MongoDB\\Collection;\n"
            "$uid = (int) $_GET['id'];\n"
            "$users->find(['_id' => $uid]);\n"
            "$users->find(['_id' => (int) $_GET['id']]);\n")
        self.assertNotIn("NOSQL001", got)

    def test_non_mongo_repository_not_flagged(self):
        got = self._nosql_ids(
            "<?php\n"
            "$repo = $em->getRepository(User::class);\n"
            "$repo->find($_GET['id']);\n")
        self.assertNotIn("NOSQL001", got)


class TestCookieSecureExplicitOff(unittest.TestCase):
    """COOKIE001 (issue #163): cookies with Secure explicitly disabled
    (secure: false / secure=False / 'secure' => false) must fire, while
    secure: true controls and non-cookie `secure: false` lines stay
    silent. The Python `httponly=False` form of the explicit-off check
    is covered too, since the same branch now accepts `=` separators."""

    def _cookie_findings(self, source, suffix):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "app" + suffix)
            with open(path, "w") as fh:
                fh.write(source)
            _, findings = scan(path)
        return [f for f in findings if f["rule_id"] == "COOKIE001"]

    def test_secure_explicitly_off_js(self):
        got = self._cookie_findings(
            "const express = require('express');\n"
            "const app = express();\n"
            "app.get('/c', (req, res) => {\n"
            "  res.cookie('session', 'abc123', "
            "{ httpOnly: true, secure: false });\n"
            "});\n", ".js")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Cookie Secure explicitly off", 4)])

    def test_secure_explicitly_off_py(self):
        got = self._cookie_findings(
            "from flask import Flask, make_response\n"
            "app = Flask(__name__)\n"
            "@app.route('/c')\n"
            "def cookies():\n"
            "    resp = make_response('ok')\n"
            "    resp.set_cookie('session', 'abc123', "
            "httponly=True, secure=False)\n"
            "    return resp\n", ".py")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Cookie Secure explicitly off", 6)])

    def test_secure_explicitly_off_php(self):
        got = self._cookie_findings(
            "<?php\n"
            "setcookie('session', $sid, "
            "['httponly' => true, 'secure' => false]);\n", ".php")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Cookie Secure explicitly off", 2)])

    def test_secure_true_controls_stay_silent(self):
        for source, suffix in (
                ("const express = require('express');\n"
                 "const app = express();\n"
                 "app.get('/c', (req, res) => {\n"
                 "  res.cookie('session', 'abc123', "
                 "{ httpOnly: true, secure: true, sameSite: 'lax' });\n"
                 "});\n", ".js"),
                ("from flask import Flask, make_response\n"
                 "app = Flask(__name__)\n"
                 "@app.route('/c')\n"
                 "def cookies():\n"
                 "    resp = make_response('ok')\n"
                 "    resp.set_cookie('session', 'abc123', "
                 "httponly=True, secure=True, samesite='Lax')\n"
                 "    return resp\n", ".py"),
                ("<?php\n"
                 "setcookie('session', $sid, "
                 "['httponly' => true, 'secure' => true, "
                 "'samesite' => 'Lax']);\n", ".php")):
            with self.subTest(suffix=suffix):
                self.assertEqual(self._cookie_findings(source, suffix), [])

    def test_secure_false_off_cookie_line_stays_silent(self):
        got = self._cookie_findings(
            "const opts = { secure: false };\n", ".js")
        self.assertEqual(got, [])

    def test_httponly_explicitly_off_py(self):
        got = self._cookie_findings(
            "from flask import Flask, make_response\n"
            "app = Flask(__name__)\n"
            "@app.route('/c')\n"
            "def cookies():\n"
            "    resp = make_response('ok')\n"
            "    resp.set_cookie('session', 'abc123', "
            "httponly=False, secure=True)\n"
            "    return resp\n", ".py")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Cookie HttpOnly explicitly off", 6)])


class TestPrecommit(unittest.TestCase):
    """pre-commit hook (issue #53): the hooks file parses, the hook
    entry is executable, and the entry fails on vulnerable fixtures
    while passing clean ones. This is the local simulation of
    `pre-commit try-repo . loophole --files <fixture>`, since pre-commit
    itself is a dev-side tool and is not installed in CI."""

    HOOKS_FILE = os.path.join(ROOT, ".pre-commit-hooks.yaml")
    ENTRY = os.path.join(ROOT, "scripts", "loophole-pre-commit.sh")

    def test_hooks_yaml_parses(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed; cannot parse YAML")
        with open(self.HOOKS_FILE) as fh:
            data = yaml.safe_load(fh)
        self.assertIsInstance(data, list)
        self.assertEqual(len(data), 1)
        hook = data[0]
        self.assertEqual(hook["id"], "loophole")
        self.assertEqual(hook["name"], "Loophole security scan")
        self.assertEqual(hook["language"], "script")
        self.assertEqual(hook["entry"], "scripts/loophole-pre-commit.sh")
        for tag in ("javascript", "jsx", "ts", "tsx", "python", "go",
                    "php"):
            self.assertIn(tag, hook["types_or"],
                          f"types_or is missing {tag}")

    def test_hooks_yaml_structure_without_yaml(self):
        """The hook definition is present even where PyYAML is missing."""
        with open(self.HOOKS_FILE) as fh:
            text = fh.read()
        for needle in ("id: loophole", "name: Loophole security scan",
                       "entry: scripts/loophole-pre-commit.sh",
                       "language: script", "types_or:"):
            self.assertIn(needle, text)

    def test_hook_entry_is_executable(self):
        self.assertTrue(os.path.isfile(self.ENTRY),
                        "hook entry script is missing")
        self.assertTrue(os.access(self.ENTRY, os.X_OK),
                        "hook entry must be executable")

    def _run_hook(self, *files):
        proc = subprocess.run([self.ENTRY] + list(files),
                              capture_output=True, text=True, cwd=ROOT)
        return proc

    def test_hook_fails_on_vulnerable_fixture(self):
        proc = self._run_hook(os.path.join(FIX, "py_vuln.py"))
        self.assertEqual(proc.returncode, 1,
                         "hook should fail on py_vuln.py:\n" + proc.stdout)

    def test_hook_passes_on_clean_fixture(self):
        proc = self._run_hook(os.path.join(FIX, "py_clean.py"))
        self.assertEqual(proc.returncode, 0,
                         "hook should pass on py_clean.py:\n" + proc.stdout)

    def test_hook_scans_each_staged_file(self):
        """Several staged files in one invocation: the hook scans them
        all in a single scan (issue #47) instead of failing with an
        argparse error."""
        proc = self._run_hook(os.path.join(FIX, "py_clean.py"),
                              os.path.join(FIX, "py_vuln.py"))
        self.assertEqual(proc.returncode, 1,
                         "hook should fail when any file is vulnerable")
        proc = self._run_hook(os.path.join(FIX, "py_clean.py"),
                              os.path.join(FIX, "js_clean.js"))
        self.assertEqual(proc.returncode, 0,
                         "hook should pass when every file is clean:\n"
                         + proc.stdout)

    def test_hook_scans_flag_like_filename(self):
        """A staged file literally named like an option (e.g. --rules)
        must not make the hook skip the whole staged scan: the hook
        passes staged names after `--`, so the scanner treats them as
        paths instead of flags."""
        with tempfile.TemporaryDirectory() as d:
            flaglike = os.path.join(d, "--rules")
            with open(flaglike, "w") as fh:
                fh.write("x = 1\n")
            vuln = os.path.join(d, "vuln.py")
            with open(vuln, "w") as fh:
                fh.write('API_KEY = "sk-live-abcdef1234567890"\n')
            proc = subprocess.run(
                [self.ENTRY, "--rules", "vuln.py"],
                capture_output=True, text=True, cwd=d)
            self.assertEqual(proc.returncode, 1,
                             "the hook must scan the staged files even "
                             "when one name looks like an option:\n"
                             + proc.stdout + proc.stderr)


class TestCache(unittest.TestCase):
    """--cache: cold cache, warm cache, invalidation on file change,
    stale-version fallback, and baseline filtering after retrieval."""
    VULN = 'API_KEY = "sk-live-abcdef1234567890"\n'

    def _tree(self, d):
        with open(os.path.join(d, "vuln.py"), "w") as fh:
            fh.write(self.VULN)
        with open(os.path.join(d, "clean.py"), "w") as fh:
            fh.write("def greet(name):\n    return 'hello ' + name\n")

    def test_cache_cold_then_warm(self):
        with tempfile.TemporaryDirectory() as d:
            self._tree(d)
            cache = os.path.join(d, "cache.json")
            code1, data1 = scan_json(d, "--cache", cache)
            self.assertEqual(data1["summary"]["cached"], 0,
                             "cold cache should serve nothing")
            self.assertTrue(os.path.isfile(cache),
                            "first --cache run should write the cache")
            sys.path.insert(0, ROOT)
            import loophole
            with open(cache) as fh:
                stored = json.load(fh)
            self.assertEqual(stored["version"], loophole.VERSION,
                             "cache must record the ruleset version")
            code2, data2 = scan_json(d, "--cache", cache)
            self.assertEqual(data2["summary"]["cached"], 2,
                             "warm cache should serve both files")
            self.assertEqual(data1["findings"], data2["findings"],
                             "cached run must produce identical findings")
            self.assertEqual(code1, code2)

    def test_cache_warm_with_multi_rule_disable(self):
        """A config disabling two or more rules must still fingerprint
        deterministically: the cache warms on the second run instead
        of being discarded on a config mismatch (issue #150).

        load_config stores ``disable`` as a set, and serialising a set
        depends on the per-process hash seed, so the fingerprint of an
        unchanged config changed on (almost) every run and load_cache
        saw a config mismatch. Each scan_json call is a fresh process,
        so this exercises the cross-process determinism directly."""
        with tempfile.TemporaryDirectory() as d:
            self._tree(d)
            with open(os.path.join(d, ".loophole.json"), "w") as fh:
                json.dump({"disable": ["SEC001", "SEC002", "SEC003",
                                       "CRY001"]}, fh)
            cache = os.path.join(d, "cache.json")
            code1, data1 = scan_json(d, "--cache", cache)
            self.assertEqual(data1["summary"]["cached"], 0,
                             "cold cache should serve nothing")
            code2, data2 = scan_json(d, "--cache", cache)
            self.assertEqual(data2["summary"]["cached"], 2,
                             "warm cache must serve both files even with "
                             "several rules disabled")
            self.assertEqual(data1["findings"], data2["findings"],
                             "cached run must produce identical findings")
            self.assertEqual(code1, code2)
        with tempfile.TemporaryDirectory() as d:
            self._tree(d)
            cache = os.path.join(d, "cache.json")
            scan_json(d, "--cache", cache)
            _, warm = scan_json(d, "--cache", cache)
            self.assertEqual(warm["summary"]["cached"], 2)
            # edit only clean.py: it becomes vulnerable
            with open(os.path.join(d, "clean.py"), "w") as fh:
                fh.write(self.VULN)
            _, data = scan_json(d, "--cache", cache)
            self.assertEqual(
                data["summary"]["cached"], 1,
                "only the unchanged file should be served from cache")
            self.assertTrue(
                any(f["path"].endswith("clean.py")
                    for f in data["findings"]),
                "edited file must be rescanned and its finding shown")
            _, data2 = scan_json(d, "--cache", cache)
            self.assertEqual(data2["summary"]["cached"], 2,
                             "cache should be warm again after the rescan")
            self.assertEqual(data["findings"], data2["findings"])

    def test_cache_version_mismatch_falls_back(self):
        with tempfile.TemporaryDirectory() as d:
            self._tree(d)
            cache = os.path.join(d, "cache.json")
            with open(cache, "w") as fh:
                json.dump(
                    {"tool": "loophole", "version": "0.0.0",
                     "config": "bogus",
                     "entries": {"vuln.py": {
                         "key": {"size": 0, "mtime_ns": 0, "sha256": "x"},
                         "findings": [{"rule_id": "FAKE001",
                                       "severity": "high", "title": "fake",
                                       "path": "vuln.py", "line": 1,
                                       "snippet": "x", "why": "y",
                                       "fix": "z"}]}}}, fh)
            _, data = scan_json(d, "--cache", cache)
            self.assertEqual(
                data["summary"]["cached"], 0,
                "stale-version cache must not be trusted")
            self.assertFalse(
                any(f["rule_id"] == "FAKE001" for f in data["findings"]),
                "stale cache entries must never be served")
            self.assertIn("SEC001", rule_ids(data["findings"]),
                          "real findings must still be produced")

    def test_old_cache_schema_falls_back_after_rule_update(self):
        with tempfile.TemporaryDirectory() as d:
            self._tree(d)
            cache = os.path.join(d, "cache.json")
            scan_json(d, "--cache", cache)
            with open(cache) as fh:
                stored = json.load(fh)
            stored.pop("cache_version", None)
            with open(cache, "w") as fh:
                json.dump(stored, fh)
            _, data = scan_json(d, "--cache", cache)
            self.assertEqual(
                data["summary"]["cached"], 0,
                "pre-update caches must be rescanned after rule changes")

    def test_cache_with_baseline(self):
        """Baseline filtering applies after cache retrieval, so a warm
        cached run hides baselined findings exactly like a fresh run."""
        with tempfile.TemporaryDirectory() as d:
            self._tree(d)
            cache = os.path.join(d, "cache.json")
            base = os.path.join(d, "base.json")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", d,
                 "--write-baseline", base, "--cache", cache, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0)
            _, data = scan_json(d, "--cache", cache, "--baseline", base)
            self.assertEqual(data["findings"], [],
                             "baseline must hide cached findings too")
            self.assertEqual(data["summary"]["cached"], 2)

    def test_single_root_cache_keeps_old_format(self):
        """A cache written before the multi-path change (entries with
        no per-entry config tag) must still serve a single-root scan:
        single-path invocations behave byte-identically to today, and
        a warm cache must not be lost on upgrade."""
        with tempfile.TemporaryDirectory() as d:
            self._tree(d)
            cache = os.path.join(d, "cache.json")
            code1, data1 = scan_json(d, "--cache", cache)
            self.assertEqual(data1["summary"]["cached"], 0)
            # Rewrite the cache the way the previous version wrote
            # it: same config fingerprint (the config object), but
            # entries carry no per-entry config tag.
            sys.path.insert(0, ROOT)
            import loophole
            with open(cache) as fh:
                stored = json.load(fh)
            self.assertEqual(stored["config"],
                             loophole._config_fingerprint({}),
                             "a single-root cache must fingerprint the "
                             "config object, as before")
            for entry in stored["entries"].values():
                entry.pop("cfg", None)
            with open(cache, "w") as fh:
                json.dump(stored, fh)
            code2, data2 = scan_json(d, "--cache", cache)
            self.assertEqual(data2["summary"]["cached"], 2,
                             "an old-format cache must still serve a "
                             "single-root scan")
            self.assertEqual(data1["findings"], data2["findings"])
            self.assertEqual(code1, code2)


def scan_many(paths, *extra):
    """Run the scanner over several paths, return (exit_code, report)."""
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        out = tmp.name
    try:
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan"] + list(paths) +
            ["--json", out, "--no-color"] + list(extra),
            capture_output=True, text=True, cwd=ROOT)
        with open(out) as fh:
            return proc.returncode, json.load(fh)
    finally:
        os.unlink(out)


class TestMultipleScanPaths(unittest.TestCase):
    """One invocation may scan several paths (issue #47): findings are
    the union of the separate runs, overlapping paths never duplicate,
    each root keeps its own config / ignore file, and ignored tallies
    sum across roots."""

    VULN_A = 'API_KEY = "sk-live-abcdef1234567890"\n'
    VULN_B = 'DB_PASSWORD = "hunter2hunter2"\n'

    def _tree(self, base):
        a = os.path.join(base, "a")
        b = os.path.join(base, "b")
        os.mkdir(a)
        os.mkdir(b)
        with open(os.path.join(a, "vuln.py"), "w") as fh:
            fh.write(self.VULN_A)
        with open(os.path.join(a, "clean.py"), "w") as fh:
            fh.write("x = 1\n")
        with open(os.path.join(b, "vuln.py"), "w") as fh:
            fh.write(self.VULN_B)
        return a, b

    def test_two_directories_union_matches_separate_runs(self):
        with tempfile.TemporaryDirectory() as base:
            a, b = self._tree(base)
            code_a, data_a = scan_json(a)
            code_b, data_b = scan_json(b)
            code_both, data_both = scan_many([a, b])
            self.assertEqual(
                sorted(map(lambda f: json.dumps(f, sort_keys=True),
                           data_a["findings"] + data_b["findings"])),
                sorted(map(lambda f: json.dumps(f, sort_keys=True),
                           data_both["findings"])),
                "two roots together must yield exactly the union of "
                "the separate runs")
            self.assertEqual(code_both, max(code_a, code_b),
                             "exit code must match the worst separate run")

    def test_overlapping_paths_report_no_duplicates(self):
        with tempfile.TemporaryDirectory() as base:
            a, b = self._tree(base)
            sub = os.path.join(a, "sub")
            os.mkdir(sub)
            with open(os.path.join(sub, "deep.py"), "w") as fh:
                fh.write(self.VULN_A)
            _, data_a = scan_json(a)
            _, data_base = scan_json(base)
            for roots, expected in (
                    ([a, a], data_a),
                    ([a, sub], data_a),
                    ([a, os.path.join(a, "sub", "deep.py")], data_a),
                    ([a, base], data_base)):
                code, data = scan_many(roots)
                self.assertEqual(
                    data["findings"], expected["findings"],
                    f"overlapping roots {roots} duplicated or lost "
                    "findings")
                self.assertEqual(code, 1)

    def test_mixed_file_and_directory(self):
        with tempfile.TemporaryDirectory() as base:
            a, b = self._tree(base)
            lone = os.path.join(b, "vuln.py")
            _, data_a = scan_json(a)
            _, data_lone = scan_json(lone)
            code, data = scan_many([lone, a])
            self.assertEqual(
                sorted(map(lambda f: json.dumps(f, sort_keys=True),
                           data["findings"])),
                sorted(map(lambda f: json.dumps(f, sort_keys=True),
                           data_a["findings"] + data_lone["findings"])),
                "a lone file plus a directory must yield the union "
                "of the two separate runs")
            self.assertEqual(code, 1)

    def test_per_root_config_and_ignore(self):
        """Each root uses its own .loophole.json / .loopholeignore;
        ignored tallies sum across roots."""
        vuln = 'API_KEY = "sk-live-abcdef1234567890"\n'
        with tempfile.TemporaryDirectory() as base:
            a, b = self._tree(base)
            # root a: disable SEC001 and ignore one vuln copy.
            with open(os.path.join(a, "skip.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(a, ".loophole.json"), "w") as fh:
                json.dump({"disable": ["SEC001"]}, fh)
            with open(os.path.join(a, ".loopholeignore"), "w") as fh:
                fh.write("skip.py\n")
            # root b: ignore vuln.py only; nothing disabled.
            with open(os.path.join(b, "other.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(b, ".loopholeignore"), "w") as fh:
                fh.write("vuln.py\n")
            code, data = scan_many([a, b])
            self.assertEqual(
                [(f["rule_id"], os.path.basename(f["path"]))
                 for f in data["findings"]],
                [("SEC001", "other.py")],
                "root a's disable must silence only root a, and each "
                "root's ignore file must apply to that root alone")
            self.assertEqual(data["summary"]["ignored"], 2,
                             "ignored tallies must sum across roots "
                             "(skip.py + vuln.py)")
            self.assertEqual(code, 1)
            # ...while a scan of b alone still fires SEC001: b must
            # not inherit a's config.
            _, data_b = scan_json(b)
            self.assertTrue(any(f["rule_id"] == "SEC001"
                                for f in data_b["findings"]),
                            "root b must not inherit root a's config")

    def test_missing_second_path_exits_2_and_names_it(self):
        with tempfile.TemporaryDirectory() as base:
            a, _b = self._tree(base)
            missing = os.path.join(base, "no-such-dir")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", a, missing,
                 "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 2,
                             "a missing path among several must exit 2")
            self.assertIn("no-such-dir", proc.stderr)
            self.assertNotIn("No loopholes found", proc.stdout)

    def test_cache_spans_roots(self):
        """--cache stays warm across roots: a second multi-root run
        serves every unchanged file from the cache."""
        with tempfile.TemporaryDirectory() as base:
            a, b = self._tree(base)
            cache = os.path.join(base, "cache.json")
            code1, data1 = scan_many([a, b], "--cache", cache)
            self.assertEqual(data1["summary"]["cached"], 0,
                             "cold multi-root cache should serve nothing")
            code2, data2 = scan_many([a, b], "--cache", cache)
            self.assertEqual(data2["summary"]["cached"], 3,
                             "warm multi-root cache should serve all "
                             "three files")
            self.assertEqual(data1["findings"], data2["findings"])
            self.assertEqual(code1, code2)

    def test_shared_file_uses_each_root_config(self):
        """A file reachable through two roots is scanned under each
        root's config: the result is the union of the separate runs
        in either root order, so a finding hidden by one root's
        config is still reported by the other."""
        vuln = 'API_KEY = "sk-live-abcdef1234567890"\n'
        with tempfile.TemporaryDirectory() as base:
            shared = os.path.join(base, "shared")
            os.mkdir(shared)
            with open(os.path.join(shared, "vuln.py"), "w") as fh:
                fh.write(vuln)
            # Root a disables SEC001; root b (the shared dir) has no
            # config, so it must still fire SEC001 for the shared
            # file.
            with open(os.path.join(base, ".loophole.json"), "w") as fh:
                json.dump({"disable": ["SEC001"]}, fh)
            for roots in ([base, shared], [shared, base]):
                code, data = scan_many(roots)
                self.assertEqual(code, 1)
                self.assertTrue(
                    any(f["rule_id"] == "SEC001"
                        and f["path"].endswith(
                            os.path.join("shared", "vuln.py"))
                        for f in data["findings"]),
                    f"SEC001 must fire for the shared file under "
                    f"roots {roots}: root order must not hide it")

    def test_overlapping_roots_preserve_default_output_and_exit(self):
        """Without --fail-on, duplicate display severity and exit code
        stay compatible with the previous behavior."""
        with tempfile.TemporaryDirectory() as base:
            shared = os.path.join(base, "shared")
            os.mkdir(shared)
            with open(os.path.join(shared, "app.py"), "w") as fh:
                fh.write(self.VULN_A)
            with open(os.path.join(base, ".loophole.json"), "w") as fh:
                json.dump({"severity": {"SEC001": "medium"}}, fh)
            with open(os.path.join(shared, ".loophole.json"), "w") as fh:
                json.dump({"severity": {"SEC001": "critical"}}, fh)

            code, report = scan_many([base, shared])
            findings = [f for f in report["findings"]
                        if f["rule_id"] == "SEC001"
                        and f["path"].endswith(
                            os.path.join("shared", "app.py"))]
            self.assertEqual(len(findings), 1,
                             "the overlapping file should produce one finding")
            self.assertEqual(findings[0]["severity"], "medium",
                             "deduplication must preserve the first displayed severity")
            self.assertEqual(code, 0,
                             "omitting --fail-on must preserve the previous exit code")

    def test_explicit_fail_on_uses_strongest_overlapping_severity(self):
        """An explicit threshold must consider the strongest duplicate
        severity without changing the displayed finding."""
        with tempfile.TemporaryDirectory() as base:
            shared = os.path.join(base, "shared")
            os.mkdir(shared)
            with open(os.path.join(shared, "app.py"), "w") as fh:
                fh.write(self.VULN_A)
            with open(os.path.join(base, ".loophole.json"), "w") as fh:
                json.dump({"severity": {"SEC001": "medium"}}, fh)
            with open(os.path.join(shared, ".loophole.json"), "w") as fh:
                json.dump({"severity": {"SEC001": "critical"}}, fh)

            code, report = scan_many([base, shared], "--fail-on", "high")
            findings = [f for f in report["findings"]
                        if f["rule_id"] == "SEC001"
                        and f["path"].endswith(
                            os.path.join("shared", "app.py"))]
            self.assertEqual(len(findings), 1,
                             "the overlapping file should produce one finding")
            self.assertEqual(findings[0]["severity"], "medium",
                             "threshold metadata must not alter report output")
            self.assertEqual(code, 1,
                             "the explicit high threshold must see the duplicate critical severity")

    def test_symlink_spellings_both_scanned(self):
        """Within one root, a file and a symlink to it are both
        reported: a single-path scan listed both spellings before
        multi-path, so dropping one would change single-path output."""
        vuln = 'API_KEY = "sk-live-abcdef1234567890"\n'
        with tempfile.TemporaryDirectory() as base:
            target = os.path.join(base, "vuln.py")
            with open(target, "w") as fh:
                fh.write(vuln)
            link = os.path.join(base, "link.py")
            try:
                os.symlink(target, link)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are not supported here")
            code, data = scan_json(base)
            self.assertEqual(code, 1)
            hit = {os.path.basename(f["path"])
                   for f in data["findings"] if f["rule_id"] == "SEC001"}
            self.assertEqual(hit, {"vuln.py", "link.py"},
                             "both spellings of the symlinked file "
                             "must be reported")

    def test_cache_invalidates_when_root_ownership_changes(self):
        """Moving a file between roots must not restore findings from
        the old owner: two root plans with the same config sequence
        but different root identities must not share a cache."""
        vuln = 'API_KEY = "sk-live-abcdef1234567890"\n'
        with tempfile.TemporaryDirectory() as base:
            p = os.path.join(base, "p")
            pa = os.path.join(p, "a")
            pc = os.path.join(p, "c")
            os.makedirs(pa)
            os.makedirs(pc)
            with open(os.path.join(pa, "vuln.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(pc, "clean.py"), "w") as fh:
                fh.write("x = 1\n")
            # Identical configs disabling SEC001 for a and c; p
            # itself has no config, so it must fire SEC001 for
            # p/a/vuln.py.
            for d in (pa, pc):
                with open(os.path.join(d, ".loophole.json"), "w") as fh:
                    json.dump({"disable": ["SEC001"]}, fh)
            cache = os.path.join(base, "cache.json")
            code1, data1 = scan_many([pa, p], "--cache", cache)
            self.assertEqual(code1, 1,
                             "root p must fire SEC001 for p/a/vuln.py")
            self.assertTrue(any(f["rule_id"] == "SEC001"
                                for f in data1["findings"]))
            # Same config sequence, different owner: the second plan
            # must not restore the first plan's cache entries.
            code2, data2 = scan_many([pc, p], "--cache", cache)
            self.assertEqual(code2, 1,
                             "the second plan must still fire SEC001")
            self.assertTrue(any(f["rule_id"] == "SEC001"
                                and f["path"].endswith(
                                    os.path.join("a", "vuln.py"))
                                for f in data2["findings"]),
                            "stale cache entries from the old owner "
                            "must not hide the finding")


class TestShellCompletions(unittest.TestCase):
    """Shell completions stay in sync with the CLI (issue #52).

    Every long flag in `loophole scan --help` must appear in both
    completion files, so a new flag cannot land without completion
    support. `bash -n` guards the bash script's syntax.
    """

    COMPLETIONS = ("completions/loophole.bash", "completions/_loophole")

    def _scan_help_flags(self):
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--help"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0,
                         "loophole scan --help must exit 0")
        return sorted(set(re.findall(r"--[a-z][a-z-]*", proc.stdout)))

    def _completion_text(self, name):
        path = os.path.join(ROOT, name)
        self.assertTrue(os.path.exists(path), f"{name} is missing")
        with open(path) as fh:
            return fh.read()

    def test_completions_cover_all_scan_flags(self):
        flags = self._scan_help_flags()
        self.assertIn("--severity", flags)
        for name in self.COMPLETIONS:
            text = self._completion_text(name)
            self.assertIn("scan", text,
                          f"{name} does not complete the scan subcommand")
            missing = [f for f in flags if f not in text]
            self.assertFalse(
                missing, f"{name} is missing flags: {missing}")

    def test_completions_cover_severity_choices(self):
        for name in self.COMPLETIONS:
            text = self._completion_text(name)
            for choice in ("critical", "high", "medium"):
                self.assertIn(
                    choice, text,
                    f"{name} does not offer --severity choice {choice}")

    def test_zsh_completion_covers_every_scan_path(self):
        """The zsh completion must offer file/directory completion for
        every scan path, not just the first one: `scan` takes several
        paths (issue #47)."""
        text = self._completion_text("completions/_loophole")
        self.assertIn("*:scan target:_files", text,
                      "zsh completion must complete every scan path")
        self.assertNotIn("1:scan target:_files", text,
                         "zsh completion must not limit file "
                         "completion to the first scan path")

    def test_bash_completion_syntax(self):
        proc = subprocess.run(
            ["bash", "-n",
             os.path.join(ROOT, "completions", "loophole.bash")],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0,
                         f"bash -n failed: {proc.stderr}")

    def test_bash_equals_completion_offers_fail_on_choices(self):
        completion = self._completion_text(
            "completions/loophole.bash").replace("\r\n", "\n")
        script = (
            completion + '\nCOMP_WORDS=(loophole scan --fail-on=); '
            'COMP_CWORD=2; _loophole; printf "%s\\n" "${COMPREPLY[@]}"'
        )
        proc = subprocess.run(
            ["bash"], input=script.encode("utf-8"), capture_output=True)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        self.assertEqual(proc.stdout.decode("utf-8").splitlines(),
                         ["critical", "high", "medium", "never"])

    @unittest.skipUnless(shutil.which("zsh"), "zsh not installed")
    def test_zsh_completion_syntax(self):
        proc = subprocess.run(
            ["zsh", "-n", os.path.join(ROOT, "completions", "_loophole")],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0,
                         f"zsh -n failed: {proc.stderr}")


class TestVersionMetadata(unittest.TestCase):
    """The self-reported version must match the newest CHANGELOG release."""

    def test_version_matches_latest_changelog_release(self):
        sys.path.insert(0, ROOT)
        import loophole
        with open(os.path.join(ROOT, "CHANGELOG.md"), encoding="utf-8") as fh:
            changelog = fh.read()
        releases = re.findall(r"^## (\d+\.\d+\.\d+)\b", changelog,
                              re.MULTILINE)
        self.assertTrue(releases,
                        "CHANGELOG.md has no versioned release heading")
        latest = max(releases,
                     key=lambda v: tuple(int(p) for p in v.split(".")))
        self.assertEqual(
            loophole.VERSION, latest,
            f"VERSION is {loophole.VERSION} but the newest CHANGELOG "
            f"release is {latest}")


class TestScanTargetValidation(unittest.TestCase):
    """A missing scan target must not look like a clean scan (issue #68):
    exit 2 and name the path; a target with nothing scannable warns but
    keeps normal scan semantics."""

    def test_missing_path_exits_2_and_names_the_path(self):
        base = tempfile.mkdtemp()
        missing = os.path.join(base, "no-such-dir")
        try:
            proc, report = run_scan_full(missing)
            self.assertEqual(
                proc.returncode, 2,
                "a missing scan path must exit 2, not look clean")
            self.assertIsNone(
                report, "no JSON report should be written for a missing "
                        "path")
            self.assertIn("no-such-dir", proc.stderr)
            self.assertNotIn("No loopholes found", proc.stdout)
        finally:
            shutil.rmtree(base)

    def test_empty_directory_warns_zero_files(self):
        empty = tempfile.mkdtemp()
        try:
            proc, report = run_scan_full(empty)
            self.assertEqual(proc.returncode, 0)
            self.assertIsNotNone(report)
            self.assertEqual(report["findings"], [])
            self.assertIn("scanned 0", proc.stderr)
        finally:
            shutil.rmtree(empty)

    def test_unsupported_file_warns_zero_files(self):
        d = tempfile.mkdtemp()
        try:
            with open(os.path.join(d, "notes.xyz"), "w",
                      encoding="utf-8") as fh:
                fh.write("hello\n")
            proc, report = run_scan_full(d)
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(report["findings"], [])
            self.assertIn("scanned 0", proc.stderr)
        finally:
            shutil.rmtree(d)

    def test_real_scan_does_not_warn_zero(self):
        d = tempfile.mkdtemp()
        try:
            with open(os.path.join(d, "clean.py"), "w",
                      encoding="utf-8") as fh:
                fh.write("x = 1\n")
            proc, report = run_scan_full(d)
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(report["findings"], [])
            self.assertNotIn("scanned 0", proc.stderr)
        finally:
            shutil.rmtree(d)


class TestSSRFHttpClients(unittest.TestCase):
    """SSRF001 must cover httpx (Python) and https/http.get (Node)."""

    PY_SAMPLE = (
        "import httpx\n"
        "from flask import request\n"
        "\n"
        "@app.route('/tainted')\n"
        "def tainted():\n"
        "    url = request.args.get('url')\n"
        "    return httpx.get(url).text\n"  # loophole: skip=SSRF001
        "\n"
        "@app.route('/literal')\n"
        "def literal():\n"
        "    return httpx.get('https://example.com/status').text\n"
    )

    JS_SAMPLE = (
        "const https = require('https');\n"
        "const http = require('http');\n"
        "app.get('/tainted', (req, res) => {\n"
        "  const target = req.query.url;\n"
        "  https.get(target, (r) => r.pipe(res));\n"
        "  http.get(target, (r) => r.pipe(res));\n"
        "});\n"
        "app.get('/literal', (req, res) => {\n"
        "  https.get('https://example.com/status', (r) => r.pipe(res));\n"
        "  http.get('http://example.com/status', (r) => r.pipe(res));\n"
        "});\n"
    )

    def _ssrf_lines(self, sample, suffix):
        d = tempfile.mkdtemp()
        try:
            path = os.path.join(d, "sample" + suffix)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(sample)
            _, findings = scan(path)
            return sorted(f["line"] for f in findings
                          if f["rule_id"] == "SSRF001")
        finally:
            shutil.rmtree(d)

    def test_httpx_and_node_http_get_flagged_only_when_dynamic(self):
        py_lines = self._ssrf_lines(self.PY_SAMPLE, ".py")
        js_lines = self._ssrf_lines(self.JS_SAMPLE, ".js")
        self.assertEqual(py_lines, [7],
                         f"httpx.get(tainted) must fire on line 7 only, "
                         f"got lines {py_lines}")
        self.assertEqual(js_lines, [5, 6],
                         f"https/http.get(tainted) must fire on lines 5-6 "
                         f"only, got lines {js_lines}")

    def test_aiohttp_session_and_go_client_flagged_only_when_dynamic(self):
        aio_sample = (
            "import aiohttp\n"
            "from flask import request\n"
            "\n"
            "@app.route('/tainted')\n"
            "async def tainted():\n"
            "    url = request.args.get('url')\n"
            "    async with aiohttp.ClientSession() as session:\n"
            "        async with session.get(url) as resp:\n"
            "            return await resp.text()\n"
            "\n"
            "@app.route('/literal')\n"
            "async def literal():\n"
            "    async with aiohttp.ClientSession() as session:\n"
            "        async with session.get('https://example.com/s') as resp:\n"
            "            return await resp.text()\n"
        )
        go_sample = (
            "package main\n"
            "\n"
            "import (\n"
            "\t\"net/http\"\n"
            ")\n"
            "\n"
            "var client = &http.Client{}\n"
            "\n"
            "func tainted(w http.ResponseWriter, r *http.Request) {\n"
            "\ttarget := r.FormValue(\"url\")\n"
            "\tresp, err := client.Get(target)\n"
            "\t_, _ = resp, err\n"
            "}\n"
            "\n"
            "func literal(w http.ResponseWriter, r *http.Request) {\n"
            "\tresp, err := client.Get(\"https://example.com/s\")\n"
            "\t_, _ = resp, err\n"
            "}\n"
            "\n"
            "type svc struct{ client *http.Client }\n"
            "\n"
            "func (s *svc) fetch(r *http.Request) {\n"
            "\ttarget := r.FormValue(\"url\")\n"
            "\tresp, err := s.client.Get(target)\n"
            "\t_, _ = resp, err\n"
            "}\n"
        )
        aio_lines = self._ssrf_lines(aio_sample, ".py")
        go_lines = self._ssrf_lines(go_sample, ".go")
        self.assertEqual(aio_lines, [8],
                         f"aiohttp session.get(tainted) must fire on line 8 "
                         f"only, got lines {aio_lines}")
        self.assertEqual(go_lines, [11, 24],
                         f"http.Client client.Get(tainted) must fire on lines "
                         f"11 and 24 (selector receiver s.client) only, got "
                         f"lines {go_lines}")


class TestRuleExceptionDiagnostics(unittest.TestCase):
    """A crashing rule must not kill a scan, but must not be silent
    either: with LOOPHOLE_DEBUG set it is reported on stderr (issue #103)."""

    def test_crashing_rule_reported_with_debug(self):
        import io
        from contextlib import redirect_stderr
        sys.path.insert(0, ROOT)
        import loophole

        def rule_crash(ctx):
            raise ValueError("boom")

        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write("x = 1\n")
            path = tmp.name
        lang = loophole.detect_lang(path)
        entry = ("CRASH999", (lang,), rule_crash)
        errors = getattr(loophole, "_rule_errors", [])
        saved_errors = list(errors)
        old_env = os.environ.get("LOOPHOLE_DEBUG")
        loophole.RULES.append(entry)
        os.environ["LOOPHOLE_DEBUG"] = "1"
        err = io.StringIO()
        try:
            with redirect_stderr(err):
                loophole.scan_file(path)
        finally:
            loophole.RULES.remove(entry)
            errors[:] = saved_errors  # drop the synthetic CRASH999 entry
            if old_env is None:
                os.environ.pop("LOOPHOLE_DEBUG", None)
            else:
                os.environ["LOOPHOLE_DEBUG"] = old_env
            os.unlink(path)
        self.assertIn("CRASH999", err.getvalue(),
                      "no debug diagnostic for crashing rule on stderr")


class TestCorpusNoRuleExceptions(unittest.TestCase):
    """Every rule runs without raising over the fixture corpus and over
    malformed input (issue #103): a crashing rule fails CI."""

    MALFORMED = {
        "empty.py": "",
        "unterminated.js": "function (((  \r\n`open\n'never closed\n",
        "mixed_eol.php": "<?php\r\n$x = 'a';\r$y = \"b\n\n",
        "long_line.go": "package main\n" + "x := " + "1+" * 50000 + "1\n",
        "unicode.ts": "const s = \"héllo 世界\";\n\t const = ;\n",
        "nul.py": "x = 1\n\x00\x00 eval(\n",
    }

    def test_no_rule_exceptions_on_corpus_or_malformed(self):
        import loophole
        fixtures = os.path.join(ROOT, "tests", "fixtures")
        paths = [os.path.join(fixtures, n)
                 for n in sorted(os.listdir(fixtures))
                 if os.path.isfile(os.path.join(fixtures, n))]
        tmpdir = tempfile.mkdtemp()
        try:
            for name, text in self.MALFORMED.items():
                p = os.path.join(tmpdir, name)
                with open(p, "w", encoding="utf-8", newline="") as f:
                    f.write(text)
                paths.append(p)
            errors = loophole._rule_errors
            saved = list(errors)
            del errors[:]
            try:
                for p in paths:
                    loophole.scan_file(p)
                raised = list(errors)
            finally:
                errors[:] = saved
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
        self.assertEqual(raised, [],
                         f"rules raised exceptions: {raised}")


class TestCry004JsIvPosition(unittest.TestCase):
    """CRY004 (JS) must check the IV (third) argument of createCipheriv."""

    def test_hardcoded_iv_flagged_not_key(self):
        src = ("const a = crypto.createCipheriv('aes-256-cbc', 'mysecretkey123456', iv);\n"
               "const b = crypto.createCipheriv('aes-256-cbc', key, '0123456789abcdef');\n")
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cipher.js")
            with open(path, "w") as fh:
                fh.write(src)
            _, findings = scan(path)
        lines = sorted(f["line"] for f in findings if f["rule_id"] == "CRY004")
        self.assertIn(2, lines,
                      "CRY004 must flag a hardcoded IV in the third argument")
        self.assertNotIn(1, lines,
                         "CRY004 must not flag a hardcoded key in the second argument")

    def test_no_match_across_statements(self):
        src = "createCipheriv(x, y); f(a, 'longliteral8');\n"
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cipher.js")
            with open(path, "w") as fh:
                fh.write(src)
            _, findings = scan(path)
        self.assertNotIn("CRY004", [f["rule_id"] for f in findings],
                         "CRY004 must not match across a statement boundary")

    def test_lexer_respects_nested_arguments_strings_and_comments(self):
        src = (
            "createCipheriv(\n"
            "  'aes-256-cbc', makeKey('comma, inside'),\n"
            "  '0123456789abcdef' /* comment, with punctuation */\n"
            ");\n"
            "createCipheriv('aes-256-cbc', 'key; with, punctuation', iv);\n"
            "// createCipheriv('aes-256-cbc', key, '0123456789abcdef');\n"
        )
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cipher.js")
            with open(path, "w") as fh:
                fh.write(src)
            _, findings = scan(path)
        lines = [f["line"] for f in findings if f["rule_id"] == "CRY004"]
        self.assertEqual(lines, [1],
                         "only the actual hardcoded third argument should match")

    def test_static_template_iv_is_reported_but_interpolation_is_not(self):
        tick = chr(96)
        src = (
            "createCipheriv('aes-256-cbc', key, " + tick
            + "0123456789abcdef" + tick + ");\n"
            "createCipheriv('aes-256-cbc', key, " + tick
            + "prefix$" + "{iv}suffix" + tick + ");\n"
        )
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cipher.js")
            with open(path, "w") as fh:
                fh.write(src)
            _, findings = scan(path)
        lines = [f["line"] for f in findings if f["rule_id"] == "CRY004"]
        self.assertEqual(lines, [1])


if __name__ == "__main__":
    unittest.main(verbosity=2)

