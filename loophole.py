#!/usr/bin/env python3
"""
Loophole — a lightweight static security scanner for catching loopholes in code.

Scans JavaScript/TypeScript, Python, Go, PHP and Ruby for common security flaws:
hardcoded secrets, SQL injection, XSS, command injection, path traversal,
insecure randomness, weak crypto, eval(), SSRF, missing auth, CORS/JWT/TLS
misconfigurations and debug leaks — with lightweight taint tracking from
user-controlled input to dangerous sinks.

Usage:
    python3 loophole.py scan <path> [<path> ...] [--json out.json]
                                    [--sarif out.sarif]
                                    [--html report.html] [--junit report.xml]
                                    [--gitlab gl-sast-report.json]
                                    [--fix-dry]
                                    [--severity critical]
                                    [--exclude dir1,dir2] [--no-color]
                                    [--config .loophole.json]
                                    [--baseline base.json]
                                    [--write-baseline base.json]
                                    [--cache cache.json]

    Several paths may be given in one invocation; each is scanned with
    its own .loophole.json / .loopholeignore and all findings are merged
    into a single report. A file reachable through two of the paths is
    scanned and reported once.

Exit code is 1 when any critical/high finding exists (CI-friendly), else 0.

Taint tracking (v1): single-file, intra-procedural. Variables assigned from
request/user-controlled sources (req.query, req.body, $_GET, request.args,
r.URL.Query(), os.Args, input(), ...) are marked tainted; when a tainted
variable reaches a sink (db query, exec, eval, file open, innerHTML, fetch)
the finding is reported with the data-flow noted. Two hops max (source ->
variable -> sink); no inter-procedural or cross-file analysis yet.

Stdlib only. No dependencies.
"""

import argparse
import ast
import difflib
from datetime import datetime, timezone
import fnmatch
import hashlib
import html
import json
import math
import os
import re
import sys
import xml.etree.ElementTree as ET

VERSION = "1.2.2"
CACHE_VERSION = 2

# Home of the rule docs: the README rules table carries one named anchor
# per rule (<a name="rule-sec001">), so every rule links to its own row.
RULE_DOC_URL = "https://github.com/rootsiemen/loophole"


def rule_help_uri(rule_id):
    """Doc URL for one rule, e.g. .../loophole#rule-cry002."""
    return f"{RULE_DOC_URL}#rule-{rule_id.lower()}"

# ---------------------------------------------------------------------------
# Finding model
# ---------------------------------------------------------------------------

SEVERITIES = ("critical", "high", "medium")
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2}


class Finding:
    """One detected loophole."""

    __slots__ = ("rule_id", "severity", "title", "path", "line", "snippet",
                 "why", "fix", "taint", "_threshold_severity")

    def __init__(self, rule_id, severity, title, path, line, snippet,
                 why, fix, taint=None):
        self.rule_id = rule_id
        self.severity = severity
        self.title = title
        self.path = path
        self.line = line            # 1-based
        self.snippet = snippet      # single source line, stripped
        self.why = why              # why it matters
        self.fix = fix              # how to fix it
        self.taint = taint          # e.g. "req.query.q -> query" or None
        self._threshold_severity = severity

    def to_dict(self):
        d = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "path": self.path,
            "line": self.line,
            "snippet": self.snippet,
            "why": self.why,
            "fix": self.fix,
        }
        if self.taint:
            d["taint_flow"] = self.taint
        return d


# ---------------------------------------------------------------------------
# Terminal colors
# ---------------------------------------------------------------------------

class Color:
    def __init__(self, enabled):
        self.enabled = enabled

    def _w(self, code, text):
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def red(self, t): return self._w("91", t)
    def yellow(self, t): return self._w("93", t)
    def cyan(self, t): return self._w("96", t)
    def green(self, t): return self._w("92", t)
    def bold(self, t): return self._w("1", t)
    def dim(self, t): return self._w("2", t)


def sev_color(color, sev):
    return {"critical": color.red, "high": color.yellow,
            "medium": color.cyan}[sev]


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------

def shannon_entropy(s):
    """Shannon entropy of a string (bits per char)."""
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def snippet_of(lines, lineno, width=100):
    line = lines[lineno - 1].strip()
    return line if len(line) <= width else line[: width - 3] + "..."


def is_string_literal(arg):
    """True if the argument looks like a plain string literal (no interpolation)."""
    a = arg.strip()
    if len(a) >= 2 and a[0] == a[-1] and a[0] in "\"'":
        inner = a[1:-1]
        # template literal / interpolation markers inside
        if "${" in inner or "%s" in inner or "%(" in inner:
            return False
        return True
    if a.startswith("`") and a.endswith("`"):  # JS template literal
        return "${" not in a
    return False


def is_single_string_literal(arg):
    """True if arg is exactly one string literal (nothing else).

    is_string_literal() is fooled by concatenation — '"a" + x + "b"'
    starts and ends with a quote — so strip the literals first and
    require that nothing but whitespace remains. Needed by rules that
    must flag concatenations, e.g. template.HTML("<b>" + bio).
    """
    a = arg.strip()
    code = re.sub(r'"(?:\\.|[^"\\])*"', '""', a)
    code = re.sub(r'`[^`]*`', '``', code)
    code = re.sub(r"'(?:\\.|[^'\\])*'", "''", code)
    return not code.strip(" \t\"'`")


def _is_constant_payload(arg):
    """True if a PHP unserialize() payload is a constant string literal.

    Checks the payload argument alone (an options argument must not
    make a literal look dynamic). PHP double-quoted strings interpolate
    $vars, so those are dynamic, not constant.
    """
    if not is_single_string_literal(arg):
        return False
    a = arg.strip()
    if a.startswith('"') and re.search(r"\$[A-Za-z_{]", a):
        return False
    return True


def word_in(text, word):
    """Whole-word (or $var) occurrence check."""
    return re.search(r"(?<![\w$])" + re.escape(word) + r"(?![\w])", text) is not None


# ---------------------------------------------------------------------------
# Language detection
# ---------------------------------------------------------------------------

LANG_BY_EXT = {
    ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js",
    ".ts": "js", ".tsx": "js",          # TypeScript handled by the JS engine
    ".mts": "js", ".cts": "js",         # explicit ESM / CJS TypeScript modules
    ".py": "py",
    ".go": "go",
    ".php": "php", ".phtml": "php",
    ".rb": "ruby", ".erb": "ruby",  # ERB templates: plain Ruby text
}

DEFAULT_EXCLUDES = {
    ".git", "node_modules", "vendor", "__pycache__", ".venv", "venv",
    "dist", "build", ".next", "target", "coverage",
}


def detect_lang(path):
    _, ext = os.path.splitext(path)
    return LANG_BY_EXT.get(ext.lower())


# ---------------------------------------------------------------------------
# Taint tracking (v1) — lightweight, single-file, intra-procedural
# ---------------------------------------------------------------------------
#
# Pass 1: find variables assigned from user-controlled sources.
# Pass 2: sink rules check whether a tainted variable name flows into a
#         dangerous call. Findings note the flow, e.g. "req.query.id -> query".
#
# Sources are request/user input per language. Sinks are the dangerous calls
# each rule watches. Two hops max: source -> var -> sink.

TAINT_SOURCES = {
    # JS/TS: express-style request objects, CLI args
    "js": [
        r"req\.(query|body|params|headers|cookies)\b",
        r"process\.argv\b",
        r"location\.search\b",
        r"new\s+URLSearchParams\b",
    ],
    # Python: web frameworks + stdin/argv
    "py": [
        r"request\.(args|form|json|data|values|cookies)\b",
        # Django: request.GET/POST/FILES/body/COOKIES/META/headers.
        # The lookbehind keeps myrequest.GET out while still matching
        # self.request.GET; the trailing \b keeps request.GETTER out.
        r"(?<![A-Za-z0-9_])request\.(GET|POST|FILES|body|COOKIES|META|headers)\b",
        # FastAPI / Django REST framework request object.
        r"(?<![A-Za-z0-9_])request\.(query_params|path_params)\b",
        r"await\s+request\.(json|form)\s*\(",
        r"flask\s*\.\s*request\b",
        r"(?<![\w.])input\s*\(",
        r"sys\.argv\b",
        r"os\.environ\.get\s*\(\s*['\"]HTTP_",
    ],
    # Go: net/http request + CLI args + framework request access
    # (gin, chi, gorilla/mux — issue #101). Receivers are anchored so
    # same-named methods on other objects stay silent: db.Query( is a
    # SQL sink, not a source, and w.Header().Get( reads response
    # headers the handler itself set.
    "go": [
        r"r\.URL\.Query\(\)",
        r"r\.FormValue\s*\(",
        r"r\.PostFormValue\s*\(",
        r"os\.Args\b",
        # gin: *gin.Context, usually `c` (sometimes `ctx`).
        r"(?<![A-Za-z0-9_])(c|ctx)\.(Query|DefaultQuery|Param|PostForm|DefaultPostForm|GetHeader|Cookie)\s*\(",
        # gin request body.
        r"(?<![A-Za-z0-9_])(c|ctx)\.Request\.Body\b",
        # chi: chi.URLParam(r, "id").
        r"(?<![A-Za-z0-9_])chi\.URLParam\s*\(",
        # gorilla/mux: mux.Vars(r)["id"].
        r"(?<![A-Za-z0-9_])mux\.Vars\s*\(",
        # stdlib request headers / cookies (chi/mux handlers use `r`
        # too; gin reaches the same request as c.Request).
        r"(?<![A-Za-z0-9_])(?:r|req|c\.Request|ctx\.Request)\.Header\.Get\s*\(",
        r"(?<![A-Za-z0-9_])(?:r|req|c\.Request|ctx\.Request)\.Cookie\s*\(",
        # request body reads.
        r"(?<![A-Za-z0-9_])(?:io|ioutil)\.ReadAll\s*\(\s*(?:(?:r|req)\.Body|(?:c|ctx)\.Request\.Body)\b",
        r"(?<![A-Za-z0-9_])json\.NewDecoder\s*\(\s*(?:(?:r|req)\.Body|(?:c|ctx)\.Request\.Body)\s*\)\s*\.Decode\s*\(",
        # bare request-body value.
        r"(?<![A-Za-z0-9_])(?:(?:r|req)\.Body|(?:c|ctx)\.Request\.Body)\b",
    ],
    # PHP: superglobals
    "php": [
        r"\$_(GET|POST|REQUEST|COOKIE)\b",
        r"\$_FILES\b",
        r"php://input\b",
    ],
    # Ruby (Rails / plain): params, cookies, request body, STDIN/gets.
    # Bare `params` covers params[:id] and request.params alike.
    "ruby": [
        r"params\b",
        r"cookies\b",
        r"request\.body\b",
        r"STDIN\b",
        r"(?<![\w.])gets\b",
    ],
}

# (variable-name pattern, assignment regex) per language. Group 1 = var name.
ASSIGN_PATTERNS = {
    "js": [
        # const user = req.query.user   /   let x = req.body
        r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(.+)",
        # destructuring: const {a, b} = req.query
        r"(?:const|let|var)\s+\{([^}]+)\}\s*=\s*(.+)",
        # plain re-assign: x = req.query.x
        r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*(?![=>])(.+)",
    ],
    "py": [
        r"([A-Za-z_]\w*)\s*=\s*(.+)",
    ],
    "go": [
        r"([A-Za-z_]\w*)\s*:?=\s*(.+)",
    ],
    "php": [
        r"(\$[A-Za-z_]\w*)\s*=\s*(.+)",
    ],
    "ruby": [
        # @var / $var / @@var as well as bare names: @query = params[:q]
        r"([@$]*[A-Za-z_]\w*)\s*=\s*(.+)",
    ],
}


def _source_hit(rhs, lang):
    return any(re.search(p, rhs) for p in TAINT_SOURCES[lang])


def _copy_assign(code, lang):
    """(lhs, rhs_var) if `code` is a plain copy `lhs = var`, else None.

    Only a bare identifier on the right counts; a call such as
    sanitize(u) is not a copy, so taint does not flow through it.
    """
    for pat in ASSIGN_PATTERNS[lang]:
        if "{" in pat:
            continue
        m = re.search(pat, code)
        if not m:
            continue
        if lang == "ruby" and not _ruby_pos_outside_string(code, m.start()):
            continue  # `name = '...'` inside a string is not an assignment
        lhs, rhs = m.group(1), m.group(2)
        # avoid `==`, `!=`, `<=`, `>=` false matches
        if re.match(r"[@$]*[A-Za-z_]\w*\s*[=!<>]=\s*", code[m.start():]):
            return None
        var = re.fullmatch(r"\s*([@$]*[A-Za-z_$][\w$]*)\s*;?\s*", rhs)
        return (lhs, var.group(1)) if var else None
    return None


def _ruby_has_interp(text):
    """True if Ruby interpolation (#{...}, #@var, #$var) occurs in text.

    Only interpolation inside a double-quoted string, a backtick
    command, or a %x literal counts — or outside any string at all
    (heredoc bodies). `#...` inside a single-quoted string is literal
    text, not code, so it does not count.
    """
    in_str = None
    i = 0
    while i < len(text):
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if (in_str in ("\"", "`") and ch == "#"
                    and i + 1 < len(text) and text[i + 1] in "{@$"):
                return True
            if ch == in_str:
                in_str = None
        elif ch in "\"'`":
            in_str = ch
        elif ch == "#" and i + 1 < len(text) and text[i + 1] in "{@$":
            # Outside any string: a heredoc body (or %x literal).
            return True
        i += 1
    return False


def _ruby_pct_format(text):
    """True if text builds a string with Ruby `%` formatting.

    The quoted format string must carry a format directive (%s, %d,
    %<name>s, ...) and be followed by the % operator, so a bare
    `"50% off"` or a modulo use never counts.
    """
    return (re.search(r"%[sdifegxXobc<{]", text) is not None
            and re.search(r"""['"]\s*%\s""", text) is not None)


def _derived_assign(code, lang, tainted):
    """(lhs, tainted_var) if `code` builds a value from a tainted var.

    Ruby only: string concatenation (`"a" + name`), interpolation
    (`"a #{name}"`, `"#@name"`) and `%` formatting (`"a %s" % name`)
    carry taint into the assigned variable. A right-hand side that
    calls a method (parens or not) is not counted — the call may
    sanitize — and a plain copy is _copy_assign's job.
    """
    if lang != "ruby":
        return None
    for pat in ASSIGN_PATTERNS[lang]:
        if "{" in pat:
            continue
        m = re.search(pat, code)
        if not m:
            continue
        if not _ruby_pos_outside_string(code, m.start()):
            continue  # `name = '...'` inside a string is not an assignment
        lhs, rhs = m.group(1), m.group(2)
        # avoid `==`, `!=`, `<=`, `>=` false matches
        if re.match(r"[@$]*[A-Za-z_]\w*\s*[=!<>]=\s*", code[m.start():]):
            return None
        var = tainted_in_call(
            _ruby_code_only(rhs) if lang == "ruby" else rhs, tainted)
        if not var:
            return None
        if (_ruby_has_interp(rhs)
                or re.search(r"""['"]\s*\+\s*|\+[\s]*['"]""", rhs)
                or _ruby_pct_format(rhs)):
            return lhs, var
    return None


def _ruby_pct_literal_start(line, i):
    """(open, close, paired) if a %-literal starts at line[i], else None.

    `%x{...}`, `%w[...]`, `%(...)` and friends: `%` plus an optional
    letter, then a delimiter. `%` after a value (`"a" % b`, `x % 2`,
    `a %= b`) is the modulo/format operator, not a literal, so the
    character before `%` must not be a word char, quote, or closer.
    """
    if line[i] != "%":
        return None
    if i > 0 and (line[i - 1].isalnum() or line[i - 1] in "_)]}'\""):
        return None
    j = i + 1
    if j < len(line) and line[j].isalpha():
        j += 1
    if j >= len(line) or line[j] not in "{[<>(!|/":
        return None
    pairs = {"{": "}", "[": "]", "(": ")", "<": ">"}
    open_c = line[j]
    if open_c in pairs:
        return (open_c, pairs[open_c], True)
    return (open_c, open_c, False)


def _strip_ruby_comment_plain(line):
    """Remove a trailing Ruby `#` comment from one line.

    `#` inside a single/double-quoted string is literal (and `#{...}`
    inside a double-quoted string is interpolation, not a comment), and
    `#` inside a backtick command or a %-literal such as `%x{...}` is
    shell/text — so the scan tracks string state, with backticks
    counting as strings too; `\\` escapes are honoured. Without this,
    a source or sink named only in a comment could taint a variable or
    fire a rule.
    """
    in_str = None
    pct = None  # (open, close, depth) while inside a %-literal
    i = 0
    while i < len(line):
        ch = line[i]
        if pct is not None:
            open_c, close_c, depth = pct
            if ch == "\\":
                i += 2
                continue
            if depth is not None:
                if ch == open_c:
                    pct = (open_c, close_c, depth + 1)
                elif ch == close_c:
                    if depth == 1:
                        pct = None
                    else:
                        pct = (open_c, close_c, depth - 1)
            elif ch == close_c:
                pct = None
            i += 1
            continue
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        elif ch in "\"'`":
            in_str = ch
        elif ch == "%":
            start = _ruby_pct_literal_start(line, i)
            if start is not None:
                open_c, close_c, paired = start
                pct = (open_c, close_c, 1 if paired else None)
                i += 1  # '%'
                if i < len(line) and line[i].isalpha():
                    i += 1  # %-letter (the `x` in %x)
                i += 1  # opening delimiter (already counted in depth)
                continue
        elif ch == "#":
            return line[:i]
        i += 1
    return line


def _strip_ruby_comment(line):
    """Remove a trailing Ruby `#` comment from one line.

    In an ERB template the `#` in HTML text is not a comment, so on a
    line with a `<% ... %>` block comments are stripped only inside
    the Ruby blocks and the surrounding template text is preserved —
    otherwise `Issue #<%= system(...) %>` would lose its sink.
    """
    if "<%" not in line or not _ruby_outside_string(
            line, re.compile(r"<%")):
        return _strip_ruby_comment_plain(line)
    out = []
    i = 0
    while i < len(line):
        j = line.find("<%", i)
        if j == -1:
            out.append(line[i:])
            break
        out.append(line[i:j])
        k = line.find("%>", j + 2)
        if k == -1:
            out.append(_strip_ruby_comment_plain(line[j:]))
            break
        out.append(_strip_ruby_comment_plain(line[j:k + 2]))
        i = k + 2
    return "".join(out)


def _code_line(line, lang):
    """A line with its line comment removed, for taint purposes.

    Go strips `//` comments, Ruby strips `#` comments (see
    _strip_ruby_comment); other languages keep the raw line, as before.
    """
    if lang == "go":
        return line.split("//")[0]
    if lang == "ruby":
        return _strip_ruby_comment(line)
    return line


def _ruby_code_only(code):
    """A copy of Ruby code with string-literal text blanked out.

    Positions are preserved, so a regex match in the result lines up
    with the same offset in the original. `#{...}`, `#@var` and
    `#$var` interpolation contents are kept as code — they execute —
    while the surrounding literal text is blanked, so a sink named
    only in a string never matches. Backtick commands and `%x{...}`
    are shell text and are blanked the same way, except for their
    interpolation, which is Ruby code.
    """
    out = list(code)
    n = len(code)
    i = 0
    in_str = None  # quote char while inside a quoted string
    pct = None  # (open, close, depth) while inside a %-literal

    def _blank_interp(j):
        """Blank `#{...}` at code[j] ('#' at j); return index past `}`."""
        depth = 1
        k = j + 2
        while k < n and depth:
            if code[k] == "\\":
                k += 2
                continue
            if code[k] == "{":
                depth += 1
            elif code[k] == "}":
                depth -= 1
            k += 1
        out[j] = " "
        out[j + 1] = " "
        if k - 1 < n:
            out[k - 1] = " "
        return k

    while i < n:
        ch = code[i]
        if pct is not None:
            open_c, close_c, depth = pct
            if ch == "\\":
                out[i] = " "
                if i + 1 < n:
                    out[i + 1] = " "
                i += 2
                continue
            if code[i] == "#" and i + 1 < n and code[i + 1] == "{":
                # %x interpolation is Ruby code: keep its contents.
                i = _blank_interp(i)
                continue
            if depth is not None:
                if ch == open_c:
                    out[i] = " "
                    pct = (open_c, close_c, depth + 1)
                elif ch == close_c:
                    out[i] = " "
                    pct = None if depth == 1 else (open_c, close_c, depth - 1)
                else:
                    out[i] = " "
            elif ch == close_c:
                out[i] = " "
                pct = None
            else:
                out[i] = " "
            i += 1
            continue
        if in_str:
            if ch == "\\":
                out[i] = " "
                if i + 1 < n:
                    out[i + 1] = " "
                i += 2
                continue
            if (in_str in ("\"", "`") and ch == "#"
                    and i + 1 < n and code[i + 1] == "{"):
                i = _blank_interp(i)
                continue
            if (in_str in ("\"", "`") and ch == "#"
                    and i + 1 < n and code[i + 1] in "@$"):
                # #@var / #$var interpolation: keep the variable name.
                out[i] = " "
                j = i + 1
                while j < n and (code[j].isalnum() or code[j] in "_@$"):
                    j += 1
                i = j
                continue
            if ch == in_str:
                out[i] = " "
                in_str = None
            else:
                out[i] = " "
            i += 1
            continue
        if ch in "\"'`":
            in_str = ch
            out[i] = " "
            i += 1
            continue
        if ch == "%":
            start = _ruby_pct_literal_start(code, i)
            if start is not None:
                open_c, close_c, paired = start
                pct = (open_c, close_c, 1 if paired else None)
                out[i] = " "  # '%'
                i += 1
                # Blank the optional %-letter too (e.g. the `x` in %x),
                # then the opening delimiter (already counted in depth).
                if i < n and code[i].isalpha() and i + 1 < n \
                        and code[i + 1] in "{[<>(!|/":
                    out[i] = " "
                    i += 1
                if i < n:
                    out[i] = " "
                    i += 1
                continue
        i += 1
    return "".join(out)


def _ruby_outside_string(code, rx):
    """First `rx` match in Ruby code outside string literals, or None.

    Single/double-quoted strings (with `\\` escapes) and backtick
    commands are skipped, so a sink named inside a string literal —
    e.g. `msg = "call system(cmd) to debug"` — never matches. `#{...}`
    interpolation is executable code, so the expressions inside it are
    searched too (a sink there is a real sink).
    """
    blanked = _ruby_code_only(code)
    i = 0
    n = len(blanked)
    while i < n:
        m = rx.match(blanked, i)
        if m:
            return m
        i += 1
    return None


def _balanced_paren_args(text, open_idx):
    """Argument text of the call whose `(` is at text[open_idx].

    Parens are balanced across lines; parens inside string literals
    do not count. Returns the text after `(` up to the matching `)`,
    or the rest of the text when the call never closes.
    """
    depth = 1
    in_str = None
    i = open_idx + 1
    start = i
    while i < len(text):
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        elif ch in "\"'`":
            in_str = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[start:i]
        i += 1
    return text[start:]


def _ruby_iter_call_args(lines, start_line, func_pat):
    """Yield the argument text of every func_pat call starting on
    start_line (1-based), in order.

    Paren calls may span lines — arguments are collected until the
    parens balance. No-parentheses calls (`system cmd`, `eval code`,
    `User.where query`) take the rest of the line. Calls inside string
    literals are skipped; calls inside `#{...}` interpolation are
    found, since that code executes. A match that is only a longer
    name (`evaluator(` for `eval`) or an assignment (`system = ...`)
    or a method definition (`def eval code`) is not a call.
    """
    first = _strip_ruby_comment(lines[start_line - 1])
    blanked = _ruby_code_only(first)
    text = "\n".join(_strip_ruby_comment(l) for l in lines[start_line - 1:])
    rx = re.compile(func_pat)
    for m in rx.finditer(blanked):
        j = m.end()
        if j < len(blanked) and (blanked[j].isalnum() or blanked[j] == "_"):
            continue  # `evaluator(` is not `eval(`
        while j < len(blanked) and blanked[j] in " \t":
            j += 1
        if j < len(blanked) and blanked[j] == "(":
            if re.search(r"\bdef\s+(?:self\.)?\s*$", blanked[:m.start()]):
                continue  # `def system(cmd)` defines a method, not a call
            yield _balanced_paren_args(text, j)
            continue
        # No-parentheses call: the rest of the line is the argument.
        if re.search(r"\bdef\s*$", blanked[:m.start()]):
            continue  # `def eval code` defines a method, it is not a call
        rest = first[m.end():].strip()
        rest_blanked = _ruby_code_only(rest)
        cut = rest_blanked.find(";")
        if cut != -1:
            rest = rest[:cut].strip()
        if not rest:
            continue
        if re.match(r"[=!<>+\-*/%&|^?,\.;]", rest):
            continue  # `system = "ls"`, `where == 1`: not a call
        if re.match(r"(if|unless|while|until|and|or|not)\b", rest):
            continue  # bare `eval if x` has no argument at all
        if rest.startswith("{") or re.match(r"do\b", rest):
            continue  # a block, not an argument
        yield rest


def _ruby_call_args(code, func_pat):
    """Argument text of the first func_pat(...) call outside strings.

    Like call_args(), but the call itself must sit in Ruby code, not
    inside a string literal (see _ruby_outside_string). Returns None
    when no such call is found. No-parentheses calls are recognised
    too, and a call inside `#{...}` interpolation counts.
    """
    for args in _ruby_iter_call_args([code], 1, func_pat):
        return args
    return None


def _ruby_pos_outside_string(code, pos):
    """True when `pos` in Ruby code sits outside string literals.

    Used to reject assignment-looking text inside a string, e.g. the
    `name = '...'` inside `User.where("name = '#{params[:name]}'")`
    in an ERB template — that is SQL text, not an assignment, and must
    not taint a variable.
    """
    in_str = None
    i = 0
    while i < pos:
        ch = code[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        elif ch in "\"'`":
            in_str = ch
        i += 1
    return in_str is None


def _ruby_backtick_spans(code):
    """Backtick-command spans outside string literals on one line."""
    spans = []
    in_str = None
    i = 0
    n = len(code)
    while i < n:
        ch = code[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in "\"'":
            in_str = ch
            i += 1
            continue
        if ch == "`":
            j = code.find("`", i + 1)
            if j == -1:
                break
            spans.append(code[i:j + 1])
            i = j + 1
            continue
        i += 1
    return spans


def _ruby_percent_x_spans(code):
    """`%x{...}` / `%x[...] / ...` command spans outside strings.

    `%x` runs through the shell like backticks, so interpolation or a
    tainted variable inside is command injection.
    """
    spans = []
    in_str = None
    i = 0
    n = len(code)
    while i < n:
        ch = code[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in "\"'`":
            in_str = ch
            i += 1
            continue
        if ch == "%" and i + 1 < n and code[i + 1] in "xX":
            start = _ruby_pct_literal_start(code, i)
            if start is not None:
                open_c, close_c, paired = start
                j = i + 2  # past `%x`
                if paired:
                    depth = 1
                    j += 1  # past the opening delimiter
                    while j < n and depth:
                        if code[j] == "\\":
                            j += 2
                            continue
                        if code[j] == open_c:
                            depth += 1
                        elif code[j] == close_c:
                            depth -= 1
                        j += 1
                    spans.append(code[i:j])
                    i = j
                    continue
                j += 1  # past the opening delimiter
                k = code.find(close_c, j)
                if k == -1:
                    break
                spans.append(code[i:k + 1])
                i = k + 1
                continue
        i += 1
    return spans


def find_tainted_vars(lines, lang):
    """Return {var_name: source_description} for tainted variables.

    Source assignments are found first; plain copies of tainted variables
    (u = src; w = u) are then propagated to a fixpoint.
    """
    tainted = {}
    for line in lines:
        code = _code_line(line, lang)
        for pat in ASSIGN_PATTERNS[lang]:
            m = re.search(pat, code)
            if not m:
                continue
            if lang == "ruby" and not _ruby_pos_outside_string(code, m.start()):
                continue  # `name = '...'` inside a string is not an assignment
            lhs, rhs = m.group(1), m.group(2)
            # A source name inside a string literal is text, not a read:
            # x = "params are accepted" must not taint x. Blank the
            # literal contents first; #{...} interpolation is kept as
            # code by _ruby_code_only, so x = "#{params[:id]}" still
            # taints.
            rhs_src = _ruby_code_only(rhs) if lang == "ruby" else rhs
            if not _source_hit(rhs_src, lang):
                continue
            # destructuring: mark each name
            if lang == "js" and "{" in pat:
                for name in lhs.split(","):
                    name = name.strip().split(":")[0].split("=")[0].strip()
                    if re.match(r"^[A-Za-z_$][\w$]*$", name):
                        tainted[name] = rhs.strip()[:60]
            else:
                # avoid `==`, `!=`, `<=`, `>=` false matches
                before = code[m.start():]
                if re.match(r"[@$]*[A-Za-z_]\w*\s*[=!<>]=\s*", before):
                    continue
                tainted[lhs] = rhs.strip()[:60]
            break
    changed = True
    while changed:
        changed = False
        for line in lines:
            code = _code_line(line, lang)
            copy = _copy_assign(code, lang)
            if copy and copy[1] in tainted and copy[0] not in tainted:
                tainted[copy[0]] = tainted[copy[1]]
                changed = True
            derived = _derived_assign(code, lang, tainted)
            if derived and derived[0] not in tainted:
                tainted[derived[0]] = tainted[derived[1]]
                changed = True
    return tainted


LOOP_HEAD_RE = re.compile(r"^\s*(for|while|foreach)\b")
# Ruby iterator blocks: `items.each do |x|`, `3.times do`, `loop do`.
RUBY_BLOCK_RE = re.compile(r"(\.\s*[A-Za-z_]\w*[?!]?\s+do\b|^\s*loop\s+do\b)")


def _indent(line):
    return len(line) - len(line.lstrip())


def _taint_step(tainted, origin, line, lang, clear=True):
    """Apply one source line to a running taint map, in place.

    A source assignment taints its target and records the line's indent in
    `origin`. A plain reassignment to a value that uses no tainted variable
    clears the name only when it sits at the same or an outer indent as the
    source: a clean reassignment nested deeper (in an if/else or other
    block) may not run, so the flow is kept. Anything else (e.g. a call that
    still receives a tainted argument) leaves the map unchanged. With
    clear=False only source assignments are applied.
    """
    code = _code_line(line, lang)
    single = find_tainted_vars([line], lang)
    if single:
        tainted.update(single)
        for name in single:
            origin[name] = _indent(line)
        return
    copy = _copy_assign(code, lang)
    if copy and copy[1] in tainted:
        tainted[copy[0]] = tainted[copy[1]]
        origin[copy[0]] = _indent(line)
        return
    if not clear:
        return
    derived = _derived_assign(code, lang, tainted)
    if derived:
        tainted[derived[0]] = tainted[derived[1]]
        origin[derived[0]] = _indent(line)
        return
    for pat in ASSIGN_PATTERNS[lang]:
        m = re.search(pat, code)
        if not m or "{" in pat:
            continue
        if lang == "ruby" and not _ruby_pos_outside_string(code, m.start()):
            continue  # `name = '...'` inside a string is not an assignment
        lhs, rhs = m.group(1), m.group(2)
        if re.match(r"[@$]*[A-Za-z_]\w*\s*[=!<>]=\s*", code[m.start():]):
            continue
        if (lhs in tainted and tainted_in_call(rhs, tainted) is None
                and _indent(line) <= origin.get(lhs, 0)):
            del tainted[lhs]
            origin.pop(lhs, None)
        break


def _enclosing_loops(lines, idx):
    """0-based indexes of the loop headers whose body contains lines[idx],
    innermost first. Blocks are recognised by indentation."""
    loops = []
    floor = _indent(lines[idx])
    for j in range(idx - 1, -1, -1):
        if floor == 0:
            break
        if not lines[j].strip():
            continue
        ind = _indent(lines[j])
        if ind < floor:
            if LOOP_HEAD_RE.match(lines[j]) or RUBY_BLOCK_RE.search(lines[j]):
                loops.append(j)
            floor = ind
    return loops


def _loop_end(lines, j):
    """0-based index of the last non-blank line of the loop headed at j."""
    head = _indent(lines[j])
    end = j
    for k in range(j + 1, len(lines)):
        if lines[k].strip():
            if _indent(lines[k]) <= head:
                break
            end = k
    return end


def _php_tainted_asof(lines, upto_line):
    """Tainted PHP vars as of a given call line (1-based, inclusive).

    DESER001-only view of taint: assignments are replayed in order, so
    a reassignment to trusted data — or an assignment that only happens
    after the call — does not count. Taint propagates through plain
    copies ($b = $a) but not through function calls, which may validate
    or sanitize (e.g. path.resolve). Line comments are stripped first
    so a source named only in a comment cannot taint a variable.
    """
    tainted = {}
    pat = ASSIGN_PATTERNS["php"][0]
    for line in lines[:upto_line]:
        code = line.split("//")[0].split("#")[0]
        m = re.search(pat, code)
        if not m:
            continue
        lhs, rhs = m.group(1), m.group(2)
        # avoid `==`, `!=`, `<=`, `>=` false matches
        before = code[m.start():]
        if re.match(r"[A-Za-z_$\w]*\s*[=!<>]=\s*", before):
            continue
        if _source_hit(rhs, "php"):
            tainted[lhs] = rhs.strip()[:60]
        else:
            src_var = tainted_in_call(rhs, tainted)
            if src_var and "(" not in rhs:
                # plain copy of a tainted variable: propagate its source
                tainted[lhs] = tainted[src_var]
            elif lhs in tainted:
                # reassigned to untainted data: taint no longer flows
                del tainted[lhs]
    return tainted


def tainted_in_call(arg_text, tainted):
    """Return the tainted var name flowing into this call, or None."""
    for var in tainted:
        if word_in(arg_text, var):
            return var
    return None


def _flow_in(args, tainted, lang):
    """Taint flow into call arguments against an explicit tainted map.

    Returns (var_name_or_None, source_text_or_None). Detects variables
    assigned from tainted sources AND direct source usage such as
    query($_GET['id']) (1-hop).
    """
    if args is None:
        return None, None
    var = tainted_in_call(args, tainted)
    if var:
        return var, tainted[var]
    for pat in TAINT_SOURCES[lang]:
        m = re.search(pat, args)
        if m:
            return None, m.group(0)
    return None, None


def call_args(line, func_pat):
    """Extract the argument text of the first func_pat( ... ) call on a line.

    Handles one level of nested parens. Returns None if no call found.
    """
    m = re.search(func_pat + r"\s*\(", line)
    if not m:
        return None
    i = m.end()
    depth = 1
    start = i
    in_str = None
    while i < len(line):
        ch = line[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        elif ch in "\"'`":
            in_str = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return line[start:i]
        i += 1
    return line[start:]  # unterminated; return what we have


def _first_arg(args):
    """Return the first top-level comma-separated argument."""
    parts = _split_top_level_args(args)
    return parts[0] if parts else args


def _split_top_level_args(args):
    """Split argument text on top-level commas (nesting/string aware)."""
    parts = []
    depth = 0
    in_str = None
    start = 0
    i = 0
    while i < len(args):
        ch = args[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        elif ch in "\"'`":
            in_str = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(args[start:i])
            start = i + 1
        i += 1
    parts.append(args[start:])
    return parts


def _iter_call_args(lines, start_line, func_pat):
    """Yield the argument text of every func_pat(...) call starting on
    start_line (1-based), collecting across physical lines until the
    parens balance. Handles several calls on one line.
    """
    text = "\n".join(lines[start_line - 1:])
    first_line = lines[start_line - 1]
    for m in re.finditer(func_pat + r"\s*\(", first_line):
        start = m.end()  # just after '('; same offset in joined text
        depth = 1
        in_str = None
        i = start
        while i < len(text):
            ch = text[i]
            if in_str:
                if ch == "\\":
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
            elif ch in "\"'`":
                in_str = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    yield text[start:i]
                    break
            i += 1
        else:
            yield text[start:]  # unterminated; return what we have


def find_formatted_vars(lines, lang):
    """Variables assigned a dynamically-built string.

    q = f"SELECT ...{x}" / q = `...${x}` / q := fmt.Sprintf(...) /
    $q = "...$x..." — string-built before reaching a sink (SQLi-relevant).
    """
    pats = {
        "js": r"([A-Za-z_$][\w$]*)\s*=\s*`[^`]*\$\{",
        "py": r"([A-Za-z_]\w*)\s*=\s*f['\"]",
        "go": r"([A-Za-z_]\w*)\s*:?=\s*fmt\.Sprintf\s*\(",
        "php": r"(\$[A-Za-z_]\w*)\s*=\s*\"[^\"]*\$",
        "ruby": r"([@$]*[A-Za-z_]\w*)\s*=\s*\"[^\"]*#(?:\{|@|\$)",
    }
    found = set()
    pat = pats.get(lang)
    if not pat:
        return found
    for line in lines:
        m = re.search(pat, _code_line(line, lang))
        if m:
            found.add(m.group(1))
    if lang == "ruby":
        # `%`-formatted SQL: q = "name = '%s'" % name
        # Interpolated heredocs: q = <<~SQL ... #{name} ... SQL
        for line in lines:
            code = _code_line(line, lang)
            m = re.search(
                r"([@$]*[A-Za-z_]\w*)\s*=\s*([\"']).*?\2\s*%",
                code)
            if m and _ruby_pct_format(code[m.start():]):
                found.add(m.group(1))
        i = 0
        while i < len(lines):
            m = re.search(
                r"([@$]*[A-Za-z_]\w*)\s*=\s*<<[-~]?([\"']?)([A-Za-z_]\w*)\2",
                lines[i])
            if m:
                # A heredoc body interpolates #{...}/#@var/#$var unless
                # the delimiter is single-quoted (<<'SQL'); the quotes
                # inside the body are SQL text, not Ruby strings.
                var, quote, term = m.group(1), m.group(2), m.group(3)
                j = i + 1
                while j < len(lines):
                    if re.match(r"\s*" + re.escape(term) + r"\s*$",
                                lines[j]):
                        break
                    if quote != "'" and ("#{" in lines[j]
                                        or "#@" in lines[j]
                                        or "#$" in lines[j]):
                        found.add(var)
                    j += 1
                i = j
            i += 1
    return found


def _ruby_formatted_asof(lines, upto_line):
    """Vars holding a dynamically-built Ruby string as of upto_line.

    Assignments are replayed in order, so a variable reassigned to a
    plain literal before the sink — or only interpolated after it —
    is not treated as formatted at the sink. Mirrors the taint_asof
    replay; heredoc bodies are scanned only up to the sink line and
    skipped as code afterwards (body text is not Ruby code).
    """
    found = set()
    i = 0
    while i < upto_line:
        line = lines[i]
        code = _code_line(line, "ruby")
        m = re.search(
            r"([@$]*[A-Za-z_]\w*)\s*=\s*<<[-~]?([\"']?)([A-Za-z_]\w*)\2",
            line)
        if m and _ruby_pos_outside_string(code, m.start()):
            var, quote, term = m.group(1), m.group(2), m.group(3)
            j = i + 1
            dynamic = False
            while j < upto_line:
                if re.match(r"\s*" + re.escape(term) + r"\s*$", lines[j]):
                    break
                if quote != "'" and ("#{" in lines[j]
                                    or "#@" in lines[j]
                                    or "#$" in lines[j]):
                    dynamic = True
                j += 1
            if dynamic:
                found.add(var)
            else:
                found.discard(var)
            i = j + 1
            continue
        for pat in ASSIGN_PATTERNS["ruby"]:
            m = re.search(pat, code)
            if not m:
                continue
            if not _ruby_pos_outside_string(code, m.start()):
                continue
            lhs, rhs = m.group(1), m.group(2)
            # avoid `==`, `!=`, `<=`, `>=` false matches
            if re.match(r"[@$]*[A-Za-z_]\w*\s*[=!<>]=\s*",
                        code[m.start():]):
                break
            rhs_s = rhs.strip()
            dynamic = ((rhs_s.startswith('"') and _ruby_has_interp(rhs))
                       or _ruby_pct_format(code[m.start():]))
            if dynamic:
                found.add(lhs)
            else:
                # Reassigned to a plain value: the interpolated
                # string no longer reaches the sink.
                found.discard(lhs)
            break
        i += 1
    return found


def _taint_note(var, src, sink):
    """Human-readable taint flow note, or None."""
    if var:
        return f"{src} -> {var} -> {sink}"
    if src:
        return f"{src} -> {sink}"
    return None


# ---------------------------------------------------------------------------
# Rule context + generic helpers
# ---------------------------------------------------------------------------

class Ctx:
    """Per-file scan context."""

    def __init__(self, path, lang, lines):
        self.path = path
        self.lang = lang
        self.lines = lines
        self.tainted = find_tainted_vars(lines, lang)
        self.formatted = find_formatted_vars(lines, lang)
        self._asof_line = 0      # lines replayed into _asof_state so far
        self._asof_state = {}
        self._asof_origin = {}

    def hit(self, rule_id, severity, title, lineno, why, fix, taint=None):
        return Finding(rule_id, severity, title, self.path, lineno,
                       snippet_of(self.lines, lineno), why, fix, taint)

    def taint_asof(self, lineno):
        """Tainted variables as of a sink line (1-based, inclusive).

        Assignments are replayed in file order, so a source below the sink
        does not taint it. Rules scan lines in order, so the replay is
        incremental; going backwards restarts it. Inside a for/while body
        the next iteration also reaches the sink with whatever taint the
        rest of the body leaves behind (loop back-edge), so that is added.
        """
        if lineno < self._asof_line:
            self._asof_line = 0
            self._asof_state = {}
            self._asof_origin = {}
        while self._asof_line < lineno:
            _taint_step(self._asof_state, self._asof_origin,
                        self.lines[self._asof_line], self.lang)
            self._asof_line += 1
        result = dict(self._asof_state)
        idx = lineno - 1
        for j in _enclosing_loops(self.lines, idx):
            tail, tail_origin = {}, {}
            for line in self.lines[idx + 1:_loop_end(self.lines, j) + 1]:
                _taint_step(tail, tail_origin, line, self.lang)
            result.update(tail)
        return result

    def formatted_asof(self, lineno):
        """Vars holding a dynamically-built string as of a sink line.

        Ruby replays assignments up to the line, so a stale or
        not-yet-made interpolation does not count; other languages
        keep the file-wide set.
        """
        if self.lang != "ruby":
            return self.formatted
        return _ruby_formatted_asof(self.lines, lineno)

    def flow(self, args, lineno=None):
        """Taint flow into call arguments.

        Returns (var_name_or_None, source_text_or_None). Detects variables
        assigned from tainted sources AND direct source usage such as
        query($_GET['id']) (1-hop). With lineno, taint is evaluated as of
        that sink line; without it, the file-wide view is used.
        """
        tainted = self.tainted if lineno is None else self.taint_asof(lineno)
        return _flow_in(args, tainted, self.lang)


def regex_rule(ctx, rule_id, severity, title, patterns, why, fix,
               exclude=None):
    """Generic regex-per-line rule. patterns: {lang: [regex, ...]}."""
    findings = []
    for i, line in enumerate(ctx.lines, 1):
        for pat in patterns.get(ctx.lang, []):
            if re.search(pat, line):
                if exclude and exclude(line):
                    continue
                findings.append(ctx.hit(rule_id, severity, title, i, why, fix))
                break  # one finding per line per rule
    return findings


# Lines that are clearly test/example placeholders, not real secrets.
PLACEHOLDER_RE = re.compile(
    r"(?i)(your[_-]?|test[_-]?|example[_-]?|sample[_-]?|xxx+|changeme|"
    r"placeholder|dummy|fake|<[^>]+>|\{[^}]*\}|\$\{|\bpassword123\b|"
    r"\b123456\b|\bqwerty\b)")


def _secret_value_ok(value):
    v = value.strip()
    if PLACEHOLDER_RE.search(v):
        return False
    if len(set(v)) < 4:          # "aaaaaaa", "xxxxxxxx"
        return False
    return True


# ---------------------------------------------------------------------------
# SEC — hardcoded secrets
# ---------------------------------------------------------------------------

def rule_SEC001(ctx):
    """Hardcoded API key / token / secret."""
    pats = {
        "js": [r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophole: skip=SEC005
               r"access[_-]?token|secret[_-]?key|client[_-]?secret)\s*[:=]\s*"
               r"['\"]([^'\"\s]{12,})['\"]"],
        "py": [r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophole: skip=SEC005
               r"access[_-]?token|secret[_-]?key|client[_-]?secret)\s*=\s*"
               r"['\"]([^'\"\s]{12,})['\"]"],
        "go": [r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophole: skip=SEC005
               r"access[_-]?token|secret[_-]?key|client[_-]?secret)\s*[:=]\s*"
               r"\"([^\"]{12,})\""],
        "php": [r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophole: skip=SEC005
                r"access[_-]?token|secret[_-]?key|client[_-]?secret)\s*=>?\s*"
                r"['\"]([^'\"\s]{12,})['\"]"],
    }

    def exclude(line):
        if re.search(r"(?i)(process\.env|os\.environ|getenv|getenv\s*\()", line):
            return True
        m = re.search(r"['\"]([^'\"]+)['\"]\s*$", line)
        return m is not None and not _secret_value_ok(m.group(1))

    return regex_rule(
        ctx, "SEC001", "high", "Hardcoded API key / token / secret", pats,
        "Secrets baked into source leak through version control, logs and "
        "build artifacts. Anyone with read access owns the credential.",
        "Load secrets from environment variables or a secrets manager "
        "(e.g. process.env.API_KEY, os.environ[\"API_KEY\"]). Rotate any "
        "exposed key immediately.",
        exclude=exclude)


def rule_SEC002(ctx):
    """Hardcoded password."""
    pats = {
        "js": [r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?![A-Za-z])\s*[:=]\s*['\"]([^'\"\s]{4,})['\"]"],
        "py": [r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?![A-Za-z])\s*=\s*['\"]([^'\"\s]{4,})['\"]"],
        "go": [r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?![A-Za-z])\s*[:=]\s*\"([^\"]{4,})\""],
        "php": [r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?![A-Za-z])\s*=>?\s*['\"]([^'\"\s]{4,})['\"]"],
    }

    def exclude(line):
        if re.search(r"(?i)(process\.env|os\.environ|getenv|getpass|prompt\s*\()", line):
            return True
        m = re.search(r"['\"]([^'\"]+)['\"]", line)
        return m is not None and not _secret_value_ok(m.group(1))

    return regex_rule(
        ctx, "SEC002", "high", "Hardcoded password", pats,
        "Passwords in source are visible to everyone with repo access and "
        "persist in git history forever.",
        "Read credentials from env vars or a vault at runtime. Rotate any "
        "exposed password.",
        exclude=exclude)


def rule_SEC003(ctx):
    """Private key material committed to source."""
    pats = {lang: [r"-----BEGIN (?:RSA )?PRIVATE KEY-----"]
            for lang in ("js", "py", "go", "php")}
    return regex_rule(
        ctx, "SEC003", "critical", "Private key in source code", pats,
        "A committed private key is a fully compromised identity. Cloning "
        "the repo (or any leak of it) hands attackers the key.",
        "Delete the key from the repo AND from git history (e.g. git filter-"
        "repo), revoke/replace the keypair, load keys from a secrets manager.",
        exclude=lambda line: "BEGIN PUBLIC KEY" in line)


def rule_SEC004(ctx):
    """AWS access key ID."""
    pats = {lang: [r"\bAKIA[0-9A-Z]{16}\b"]
            for lang in ("js", "py", "go", "php")}
    return regex_rule(
        ctx, "SEC004", "high", "Hardcoded AWS access key ID", pats,
        "AWS keys in code get harvested by scanners within minutes of a "
        "public push and abused for cryptomining / data theft.",
        "Use IAM roles / instance profiles or env vars. Deactivate the "
        "exposed key in the AWS console immediately.")


def rule_SEC005(ctx):
    """High-entropy string assigned to a secret-looking variable."""
    name_pat = re.compile(
        r"(?i)(token|secret|api[_-]?key|password|passwd|private[_-]?key)")
    str_pat = {
        "js": re.compile(r"['\"`]([^'\"`\s]{20,})['\"`]"),
        "py": re.compile(r"['\"]([^'\"\s]{20,})['\"]"),
        "go": re.compile(r"\"([^\"]{20,})\""),
        "php": re.compile(r"['\"]([^'\"\s]{20,})['\"]"),
    }
    # don't double-report lines already caught by SEC001/SEC002
    findings = []
    lit = str_pat[ctx.lang]
    for i, line in enumerate(ctx.lines, 1):
        if not name_pat.search(line):
            continue
        if re.search(r"(?i)(process\.env|os\.environ|getenv|getpass)", line):
            continue
        m = lit.search(line)
        if not m:
            continue
        val = m.group(1)
        if not _secret_value_ok(val):
            continue
        if shannon_entropy(val) >= 4.5:
            findings.append(ctx.hit(
                "SEC005", "medium", "High-entropy secret-like string", i,
                "A long, random-looking string stored under a secret-like "
                "name is almost certainly a real credential baked into code.",
                "Move it to an environment variable or secrets manager and "
                "rotate it."))
    return findings


# ---------------------------------------------------------------------------
# SQLI — SQL injection
# ---------------------------------------------------------------------------

SQLI_WHY = ("User input concatenated into a SQL string lets attackers break "
            "out of the query — classic `' OR '1'='1` — to read, modify or "
            "delete data, or escalate to OS command execution.")
SQLI_FIX = ("Use parameterized queries / prepared statements with bound "
            "parameters (?, $1, %s, :name). Never build SQL by concatenating "
            "strings.")


def _sqli_js(ctx):
    out = []
    for i, line in enumerate(ctx.lines, 1):
        args = call_args(line, r"\.(query|execute)")
        if args is None:
            continue
        first = _first_arg(args).strip()
        taint_var, taint_src = ctx.flow(args, i)
        if ("${" in first
                or re.search(r"['\"`]\s*\+\s*|\+\s*['\"`]", first)
                or first in ctx.formatted):
            out.append(ctx.hit("SQLI001", "high",
                               "SQL injection via string building (JS/TS)", i,
                               SQLI_WHY, SQLI_FIX,
                               taint=_taint_note(taint_var, taint_src,
                                                 "query")))
        elif taint_var and "?" not in first and "$1" not in first:
            out.append(ctx.hit(
                "SQLI001", "high", "Tainted input into SQL query (JS/TS)", i,
                SQLI_WHY, SQLI_FIX,
                taint=_taint_note(taint_var, taint_src, "query")))
    return out


def _sqli_py(ctx):
    out = []
    for i, line in enumerate(ctx.lines, 1):
        args = call_args(line, r"\.(execute|executemany|executescript)")
        if args is None:
            continue
        first = _first_arg(args).strip()
        taint_var, taint_src = ctx.flow(args, i)
        dynamic = (re.match(r"""f['"]""", first) is not None
                   or re.search(r"""['"]\s*%\s*(\(|\w)""", first) is not None
                   or ".format(" in first
                   or re.search(r"""['"]\s*\+\s*|\+\s*['"]""", first)
                   is not None
                   or first in ctx.formatted)
        has_placeholder = ("?" in first or "%s" in first
                           or re.search(r":\w|%\(", first) is not None)
        if dynamic:
            out.append(ctx.hit("SQLI002", "high",
                               "SQL injection via string formatting (Python)",
                               i, SQLI_WHY, SQLI_FIX,
                               taint=_taint_note(taint_var, taint_src,
                                                 "execute")))
        elif taint_var and not has_placeholder:
            out.append(ctx.hit(
                "SQLI002", "high", "Tainted input into SQL execute (Python)",
                i, SQLI_WHY, SQLI_FIX,
                taint=_taint_note(taint_var, taint_src, "execute")))
    return out


def _sqli_go(ctx):
    out = []
    for i, line in enumerate(ctx.lines, 1):
        args = call_args(line, r"\.(Query|QueryRow|Exec)\b")
        if args is None:
            continue
        first = _first_arg(args).strip()
        taint_var, taint_src = ctx.flow(args, i)
        if ("fmt.Sprintf" in first
                or re.search(r'"\s*\+\s*|\+\s*"', first) is not None
                or first in ctx.formatted):
            out.append(ctx.hit("SQLI003", "high",
                               "SQL injection via string building (Go)", i,
                               SQLI_WHY, SQLI_FIX,
                               taint=_taint_note(taint_var, taint_src,
                                                 "Query")))
        elif taint_var and "?" not in first and "$1" not in first \
                and not is_string_literal(first):
            # A bare literal cannot carry taint: flow() matches a tainted
            # variable name as a word inside the literal, so without this
            # a gin source line flags itself — u := c.Query("u") contains
            # .Query("u"), and "u" is the tainted variable's name (#101).
            # String building above is unaffected (it is checked first).
            out.append(ctx.hit(
                "SQLI003", "high", "Tainted input into SQL query (Go)", i,
                SQLI_WHY, SQLI_FIX,
                taint=_taint_note(taint_var, taint_src, "Query")))
    return out


def _sqli_php(ctx):
    out = []
    for i, line in enumerate(ctx.lines, 1):
        args = call_args(line, r"(mysql_query|mysqli_query|->query)")
        if args is None:
            continue
        # mysqli_query($conn, $sql): the query may be the 2nd arg
        taint_var, taint_src = ctx.flow(args, i)
        formatted_hit = any(word_in(args, v) for v in ctx.formatted)
        if (re.search(r"""\$\w+\s*\.\s*['"]|['"]\s*\.\s*\$\w+""", args)  # loophole: skip=REDOS002
                or formatted_hit):
            out.append(ctx.hit("SQLI004", "high",
                               "SQL injection via string concat (PHP)", i,
                               SQLI_WHY, SQLI_FIX,
                               taint=_taint_note(taint_var, taint_src,
                                                 "query")))
        elif taint_var and "?" not in args:
            out.append(ctx.hit(
                "SQLI004", "high", "Tainted input into SQL query (PHP)", i,
                SQLI_WHY, SQLI_FIX,
                taint=_taint_note(taint_var, taint_src, "query")))
    return out


def _sqli_ruby(ctx):
    out = []
    # Receiver-qualified (.where / .find_by_sql) and bare Rails calls
    # (where / find_by_sql inside a model or scope).
    pat = (r"(?:\.(where|find_by_sql)\b"
           r"|(?<![\w.])(where|find_by_sql)\b)")
    for i, line in enumerate(ctx.lines, 1):
        for args in _ruby_iter_call_args(ctx.lines, i, pat):
            first = _first_arg(args).strip()
            taint_var, taint_src = ctx.flow(args, i)
            dynamic = (_ruby_has_interp(first)
                       or re.search(r"""['"]\s*\+\s*|\+[\s]*['"]""", first)
                       is not None
                       or _ruby_pct_format(first)
                       or first in ctx.formatted_asof(i))
            # `?` and `:name` bind parameters; a hash form (where(id: id))
            # passes values as data, not SQL text. Only placeholders
            # inside a string literal count: `:sym` in params[:sym]
            # indexing is a symbol, not a bind parameter, and a `?`
            # inside an array literal (find_by_sql(["... ?", ...]))
            # still counts because the string holds it.
            _strs = re.findall(r'"(?:\\.|[^"\\])*"'
                               r"|'(?:\\.|[^'\\])*'", first)
            has_placeholder = any(
                "?" in s or re.search(r":\w+", s) for s in _strs)
            is_hash = (re.match(r"\s*[A-Za-z_]\w*\s*:", first) is not None
                       or "=>" in first)
            if dynamic:
                out.append(ctx.hit("SQLI005", "high",
                                   "SQL injection via string interpolation (Ruby)",
                                   i, SQLI_WHY, SQLI_FIX,
                                   taint=_taint_note(taint_var, taint_src,
                                                     "where")))
                break
            elif (taint_var or taint_src) and not has_placeholder \
                    and not is_hash and (
                        re.fullmatch(r"[@$]*[A-Za-z_]\w*", first)
                        or (taint_src and re.search(
                            r"(?:params|cookies)\s*\[|request\.body\b|"
                            r"STDIN\b|(?<![\w.])gets\b", first))):
                # A bare tainted variable used as the whole query, or a
                # direct source (params[:query]) passed straight in. A
                # quoted string is NOT enough on its own: flow() matches
                # a tainted variable name as a word inside the literal,
                # so without this a source line flags itself - id =
                # params[:id] contains .where("id"), and "id" is the
                # tainted var's name (#101).
                out.append(ctx.hit(
                    "SQLI005", "high", "Tainted input into SQL query (Ruby)",
                    i, SQLI_WHY, SQLI_FIX,
                    taint=_taint_note(taint_var, taint_src, "where")))
                break
    return out


# ---------------------------------------------------------------------------
# XSS — cross-site scripting
# ---------------------------------------------------------------------------

def rule_XSS001(ctx):
    """innerHTML / outerHTML assigned (+=) dynamic content."""
    pats = {"js": [r"\.(innerHTML|outerHTML)\s*\+?=(?!=)\s*(?![\"'`]\s*;)"]}
    findings = []
    for i, line in enumerate(ctx.lines, 1):
        m = re.search(pats["js"][0], line)
        if not m:
            continue
        rhs = line[m.end():]
        rhs_code = re.sub(r"\s*//.*$", "", rhs)  # ignore trailing comment
        if is_string_literal(rhs_code.rstrip(" ;")):
            continue  # static HTML string: safe
        taint_var, taint_src = ctx.flow(rhs, i)
        findings.append(ctx.hit(
            "XSS001", "high", "Dynamic HTML via innerHTML", i,
            "Assigning attacker-influenced strings to innerHTML executes "
            "arbitrary JavaScript in the victim's browser (session theft, "
            "defacement, malware).",
            "Use textContent for text, or sanitize HTML with DOMPurify before "
            "assigning to innerHTML.",
            taint=_taint_note(taint_var, taint_src, "innerHTML")))
    return findings


def rule_XSS002(ctx):
    """document.write with dynamic content."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        args = call_args(line, r"document\.write(?:ln)?")
        if args is None or is_string_literal(args):
            continue
        taint_var, taint_src = ctx.flow(args, i)
        out.append(ctx.hit(
            "XSS002", "medium", "Dynamic document.write()", i,
            "document.write with dynamic content is an XSS sink and also "
            "blocks page rendering.",
            "Build DOM with createElement/textContent or sanitize first.",
            taint=_taint_note(taint_var, taint_src, "document.write")))
    return out


def rule_XSS003(ctx):
    """React dangerouslySetInnerHTML."""
    pats = {"js": [r"dangerouslySetInnerHTML\s*="]}
    return regex_rule(
        ctx, "XSS003", "high", "dangerouslySetInnerHTML used", pats,
        "The name says it all: raw HTML is injected into the DOM. If any "
        "part of __html comes from user input, it is stored/reflected XSS.",
        "Avoid it; render text/JSX instead, or sanitize with DOMPurify.")


def rule_XSS004(ctx):
    """PHP echo/print of superglobals without escaping.

    Also covers the attacker-influenced $_SERVER keys (issue #94):
    PHP_SELF and REQUEST_URI carry the request path, HTTP_REFERER and
    HTTP_USER_AGENT are attacker-controlled headers, so echoing any of
    them unescaped is reflected XSS — e.g. <form action="<?php echo
    $_SERVER['PHP_SELF']; ?>">.
    """
    # $_SERVER keys an attacker can influence (issue #94).
    server_keys = r"(PHP_SELF|REQUEST_URI|HTTP_REFERER|HTTP_USER_AGENT)"
    server = r"\$_SERVER\[['\"]?" + server_keys + r"['\"]?\]"
    pats = {"php": [r"<\?=\s*\$_(GET|POST|REQUEST|COOKIE)\b",
                    r"\b(echo|print)\s+[^;]*\$_(GET|POST|REQUEST|COOKIE)\b",
                    r"<\?=\s*" + server,
                    r"\b(echo|print)\s*\(?\s*[^;]*" + server]}
    findings = []
    for i, line in enumerate(ctx.lines, 1):
        for pat in pats["php"]:
            m = re.search(pat, line)
            if not m:
                continue
            if "htmlspecialchars" in line or "htmlentities" in line:
                break  # escaped: safe
            findings.append(ctx.hit(
                "XSS004", "high", "Unescaped echo of user input (PHP)", i,
                "Printing $_GET/$_POST — or the attacker-influenced "
                "$_SERVER keys PHP_SELF, REQUEST_URI, HTTP_REFERER and "
                "HTTP_USER_AGENT — directly reflects attacker input into "
                "the page: reflected XSS.",
                "Escape with htmlspecialchars($v, ENT_QUOTES, 'UTF-8')."))
            break
    return findings


# ---------------------------------------------------------------------------
# CMD — command injection
# ---------------------------------------------------------------------------

CMD_WHY = ("Passing user-influenced strings to a shell lets attackers append "
           "commands (`; rm -rf /`, `$(...)`, `&& ...`) that run with the "
           "app's privileges — full server compromise.")
CMD_FIX = ("Avoid shells entirely: use execFile/spawn with an argument array "
           "(no shell), or shlex.quote() / escapeshellarg(). Never "
           "concatenate input into a command string.")


def _cmd_dynamic(args, tainted):
    if args is None:
        return False, None
    if is_string_literal(args):
        return False, None
    taint_var = tainted_in_call(args, tainted)
    # variable / concat / interpolation present
    if (re.search(r"\+\s*['\"]|['\"]\s*\+|\$\{|`[^`]*\$\{", args)
            or taint_var
            or re.search(r"[A-Za-z_$][\w$]*", args)):
        return True, taint_var
    return False, None


def rule_CMD001(ctx):
    """JS child_process exec/spawn with dynamic command."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        for func in (r"(?:child_process\.|cp\.)?(exec|execSync)\b",
                     r"(?:child_process\.|cp\.)?(spawn|spawnSync)\b"):
            if not re.search(func + r"\s*\(", line):
                continue
            args = call_args(line, func)
            if args is None:
                continue
            first = _first_arg(args).strip()
            taint_var, taint_src = ctx.flow(args, i)
            shell_true = re.search(r"shell\s*:\s*true", args) is not None
            # the *command* (first arg) must be dynamic to be injectable;
            # execFile("ls") with a literal is safe
            dynamic = (not is_string_literal(first)
                       or "${" in first
                       or taint_var is not None)
            if dynamic or (shell_true and taint_var):
                out.append(ctx.hit(
                    "CMD001", "critical",
                    "Command injection via child_process (JS/TS)", i,
                    CMD_WHY, CMD_FIX,
                    taint=_taint_note(taint_var, taint_src, "exec")))
                break
    return out


def rule_CMD002(ctx):
    """Python os.system / shell=True with dynamic command."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        for func in (r"os\.system", r"os\.popen",
                     r"subprocess\.(call|run|Popen|check_output)"):
            args = call_args(line, func)
            if args is None:
                continue
            if "subprocess" in func and not re.search(
                    r"shell\s*=\s*True", args):
                continue  # list-form subprocess without shell: safe
            dyn, taint_var = _cmd_dynamic(args, ctx.taint_asof(i))
            if dyn:
                out.append(ctx.hit(
                    "CMD002", "critical",
                    "Command injection via shell (Python)", i,
                    CMD_WHY,
                    "Use subprocess.run([...]) with an argument list and "
                    "shell=False (the default).",
                    taint=(f"{ctx.tainted[taint_var]} -> {func.split('.')[-1]}"
                           if taint_var else None)))
                break
    return out


def rule_CMD003(ctx):
    """Go exec.Command with dynamic args / sh -c."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        args = call_args(line, r"exec\.Command")
        if args is None:
            continue
        taint_var, taint_src = ctx.flow(args, i)
        if re.search(r'"sh"\s*,\s*"-c"', args) and (
                taint_var or re.search(r",\s*[a-zA-Z_]\w*\s*\)?\s*$", args)):
            out.append(ctx.hit(
                "CMD003", "critical", "Shell invocation via exec.Command (Go)",
                i, CMD_WHY,
                "Call the binary directly with exec.Command(name, args...) "
                "and never route user input through sh -c.",
                taint=_taint_note(taint_var, taint_src, "exec.Command")))
        elif taint_var:
            out.append(ctx.hit(
                "CMD003", "high", "Tainted arg to exec.Command (Go)", i,
                "User input reaches a process argument. Lower risk than "
                "sh -c, but argument injection is still possible.",
                "Validate/allowlist the argument; avoid sh -c entirely.",
                taint=_taint_note(taint_var, taint_src, "exec.Command")))
    return out


def rule_CMD004(ctx):
    """PHP exec/system/shell_exec/passthru with dynamic command."""
    pats = {"php": [r"(?i)\b(exec|system|shell_exec|passthru|popen|"
                    r"proc_open)\s*\("]}
    out = []
    for i, line in enumerate(ctx.lines, 1):
        m = re.search(pats["php"][0], line)
        if not m:
            continue
        args = call_args(line, r"(?i)\b" + m.group(1))
        if args is None or is_string_literal(args):
            continue
        taint_var, taint_src = ctx.flow(args, i)
        if "$" in args or taint_var:
            out.append(ctx.hit(
                "CMD004", "critical",
                f"Command injection via {m.group(1)}() (PHP)", i,
                CMD_WHY,
                "Use escapeshellarg() on every argument, or avoid shell "
                "functions entirely.",
                taint=_taint_note(taint_var, taint_src,
                                     m.group(1) + "()")))
    return out


def _ruby_safe_arg(arg):
    """True if a Ruby command argument is a constant.

    A string literal without interpolation, a number, a symbol, or an
    array of constants never carries attacker-controlled shell text,
    so system(["ls", "-la"]) is as safe as system("ls", "-la").
    """
    a = arg.strip()
    if not a:
        return False
    if is_string_literal(a) and not _ruby_has_interp(a):
        return True
    if re.fullmatch(r"\d+(?:_\d+)*(?:\.\d+)?", a):
        return True
    if re.fullmatch(r":[A-Za-z_]\w*[?!]?", a):
        return True
    if a.startswith("[") and a.endswith("]"):
        inner = a[1:-1].strip()
        if not inner:
            return True
        return all(_ruby_safe_arg(p) for p in _split_top_level_args(inner))
    return False


def rule_CMD005(ctx):
    """Ruby system/backticks/exec/Open3 with a dynamic command."""
    out = []
    sinks = [
        ("system", r"(?<![\w.])(?:Kernel\.|Process\.)?system"),
        ("exec", r"(?<![\w.])(?:Kernel\.|Process\.)?exec"),
        ("Open3", r"Open3\.(capture3|capture2|capture2e|popen3|popen2|"
                  r"popen2e)"),
    ]
    for i, line in enumerate(ctx.lines, 1):
        code = _strip_ruby_comment(line)
        hit = False
        # backticks and %x{...} run through the shell, so interpolation
        # or a tainted variable inside is command injection; a literal
        # command with no input is safe, like the other CMD rules.
        for span in _ruby_backtick_spans(code):
            taint_var, taint_src = ctx.flow(span, i)
            if _ruby_has_interp(span) or taint_var:
                out.append(ctx.hit(
                    "CMD005", "critical",
                    "Command injection via backticks (Ruby)", i,
                    CMD_WHY,
                    "Avoid backticks for dynamic commands; use "
                    "Open3.capture3 with an argument array, or "
                    "Shellwords.escape() on every argument.",
                    taint=_taint_note(taint_var, taint_src, "backticks")))
                hit = True
                break
        if not hit:
            for span in _ruby_percent_x_spans(code):
                taint_var, taint_src = ctx.flow(span, i)
                if _ruby_has_interp(span) or taint_var:
                    out.append(ctx.hit(
                        "CMD005", "critical",
                        "Command injection via %x (Ruby)", i,
                        CMD_WHY,
                        "Avoid %x for dynamic commands; use "
                        "Open3.capture3 with an argument array, or "
                        "Shellwords.escape() on every argument.",
                        taint=_taint_note(taint_var, taint_src, "%x")))
                    hit = True
                    break
        if hit:
            continue
        for label, func in sinks:
            for args in _ruby_iter_call_args(ctx.lines, i, func):
                parts = [p.strip() for p in
                         _split_top_level_args(args) if p.strip()]
                # Every argument a constant: safe. A double-quoted
                # string still counts as dynamic when it interpolates
                # (is_string_literal alone would call "ls #{dir}" safe).
                if parts and all(_ruby_safe_arg(p) for p in parts):
                    continue  # every argument a literal: safe
                # Argv form: a literal command with separate argv
                # arguments never goes through a shell, so even a
                # tainted argv value (system("ls", dir)) cannot inject.
                # Only a dynamic first argument (the program itself)
                # stays suspicious.
                if len(parts) >= 2 and _ruby_safe_arg(parts[0]):
                    continue
                taint_var, taint_src = ctx.flow(args, i)
                if (_ruby_has_interp(args) or taint_var or taint_src
                        or re.search(r"""['"]\s*\+|\+[\s]*['"]""", args)
                        or re.search(r"[A-Za-z_]\w*", args)):
                    out.append(ctx.hit(
                        "CMD005", "critical",
                        f"Command injection via {label} (Ruby)", i,
                        CMD_WHY,
                        "Avoid shells entirely: use Open3.capture3 with "
                        "an argument array, or Shellwords.escape() on "
                        "every argument.",
                        taint=_taint_note(taint_var, taint_src, label)))
                    hit = True
                    break
            if hit:
                break
    return out


# ---------------------------------------------------------------------------
# PATH — path traversal / local file inclusion
# ---------------------------------------------------------------------------

FILE_SINKS = {
    "js": [r"(?:fs\.)?(readFile|readFileSync|writeFile|writeFileSync|"
           r"createReadStream|createWriteStream)\s*\("],
    "py": [r"(?<![\w.])open\s*\("],
    "go": [r"(?:os|ioutil)\.(Open|OpenFile|ReadFile|WriteFile|Create)\s*\("],
    "php": [r"(?i)\b(file_get_contents|file_put_contents|fopen|readfile|"
            r"include|include_once|require|require_once)\s*\(?"],
}


def rule_PATH001(ctx):
    """File operation on user-influenced path."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        for pat in FILE_SINKS[ctx.lang]:
            m = re.search(pat, line)
            if not m:
                continue
            func = m.group(0)
            fname = re.sub(r"\s*\($", "", func)
            args = call_args(line, re.escape(fname))
            if args is None:
                # PHP allows paren-less: include $file; / require "x.php";
                rest = line[m.end():].strip().rstrip(";").strip()
                args = rest if rest else None
            if args is None or is_string_literal(args):
                continue
            taint_var, taint_src = ctx.flow(args, i)
            dynamic = (taint_var is not None or taint_src is not None
                       or re.search(r"\+\s*|\.\s*\$|\$\{", args)
                       is not None)
            if dynamic and ".." not in args:
                out.append(ctx.hit(
                    "PATH001", "high",
                    "File access with user-influenced path", i,
                    "An attacker-controlled path reaches a file operation: "
                    "read arbitrary files (/etc/passwd), overwrite code, or "
                    "include remote/local payloads.",
                    "Resolve against an allowlisted base directory "
                    "(realpath + startswith check), reject '..' and absolute "
                    "paths, map input through an allowlist.",
                    taint=_taint_note(taint_var, taint_src, fname + "()")))
                break
    return out


def rule_PATH002(ctx):
    """'..' traversal sequence combined with user input."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        for pat in FILE_SINKS[ctx.lang]:
            m = re.search(pat, line)
            if not m:
                continue
            func = m.group(0)
            fname = re.sub(r"\s*\($", "", func)
            args = call_args(line, re.escape(fname))
            if args is None:
                # PHP allows paren-less: include $file;
                rest = line[m.end():].strip().rstrip(";").strip()
                args = rest if rest else None
            if args is None or ".." not in args:
                continue
            taint_var, taint_src = ctx.flow(args, i)
            if taint_var or taint_src or re.search(
                    r"\+\s*|\.\s*\$|\$\{", args):
                out.append(ctx.hit(
                    "PATH002", "medium",
                    "Directory traversal ('..') with user input", i,
                    "'..' sequences let attackers escape the intended "
                    "directory and read/write files elsewhere on disk.",
                    "Canonicalize the path (realpath) and verify it stays "
                    "inside the intended base directory.",
                    taint=_taint_note(taint_var, taint_src, fname + "()")))
                break
    return out


def rule_PATH003(ctx):
    """tempfile.mktemp() returns a predictable name (race/symlink attack)."""
    if ctx.lang != "py":
        return []
    imported = any(
        re.search(r"^\s*import\s+tempfile\b", line)
        or re.search(r"^\s*from\s+tempfile\s+import\b", line)
        for line in ctx.lines
    )
    if not imported:
        return []
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if (re.search(r"\btempfile\.mktemp\s*\(", line)
                or re.search(r"(?<![\w.])mktemp\s*\(", line)):
            out.append(ctx.hit(
                "PATH003", "high",
                "Predictable temporary file name (tempfile.mktemp)",
                i,
                "tempfile.mktemp() returns a name without creating the "
                "file, so an attacker who can write to that directory can "
                "win the race with a symlink and make the application "
                "write through it.",
                "Create the file atomically with tempfile.mkstemp() or "
                "tempfile.NamedTemporaryFile(delete=False), which open "
                "with O_EXCL."))
    return out


# ---------------------------------------------------------------------------
# RAND — insecure randomness
# ---------------------------------------------------------------------------

def rule_RAND001(ctx):
    """Math.random() used for security-sensitive values (JS/TS)."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if not re.search(r"Math\.random\s*\(\)", line):
            continue
        context = line if i == 1 else ctx.lines[i - 2] + chr(10) + line
        if not re.search(r"(?i)(token|secret|password|passwd|key|nonce|otp|"
                         r"session|uuid|captcha|salt)", context):
            continue
        out.append(ctx.hit(
            "RAND001", "medium",
            "Math.random() for security-sensitive value", i,
            "Math.random() is predictable (not cryptographically secure). "
            "Tokens/sessions built on it can be guessed.",
            "Use crypto.randomUUID(), crypto.randomBytes() or "
            "crypto.randomInt() from node:crypto / WebCrypto."))
    return out


def rule_RAND002(ctx):
    """random module used for secrets (Python)."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if not re.search(r"\brandom\.(random|randint|choice|randrange|"
                         r"uniform)\s*\(", line):
            continue
        if "secrets" in line:
            continue
        context = line if i == 1 else ctx.lines[i - 2] + chr(10) + line
        if not re.search(r"(?i)(token|secret|password|passwd|key|nonce|otp|"
                         r"session|uuid|captcha|salt)", context):
            continue
        out.append(ctx.hit(
            "RAND002", "medium",
            "random module for security-sensitive value (Python)", i,
            "The random module is deterministic/Mersenne-Twister based — "
            "unsuitable for tokens, passwords or salts.",
            "Use the secrets module: secrets.token_urlsafe(), "
            "secrets.randbelow(), secrets.choice()."))
    return out


def rule_RAND003(ctx):
    """math/rand used for secrets (Go)."""
    out = []
    # rand.X resolves to crypto/rand when that is the only rand import
    imports_crypto = any('"crypto/rand"' in l for l in ctx.lines)
    imports_math = any('"math/rand"' in l for l in ctx.lines)
    if imports_crypto and not imports_math:
        return out
    for i, line in enumerate(ctx.lines, 1):
        if not re.search(r"\brand\.(Intn|Int|Float64|Read|Shuffle)\s*\(",
                         line):
            continue
        if "crypto/rand" in line:
            continue
        context = line if i == 1 else ctx.lines[i - 2] + "\n" + line
        if not re.search(r"(?i)(token|secret|password|passwd|key|nonce|otp|"
                         r"session|uuid|captcha|salt)", context):
            continue
        out.append(ctx.hit(
            "RAND003", "medium",
            "math/rand for security-sensitive value (Go)", i,
            "math/rand is predictable. Tokens built on it can be brute-"
            "forced.",
            "Use crypto/rand: rand.Int(rand.Reader, big.NewInt(n))."))
    return out


def rule_RAND005(ctx):
    """rand() used for security-sensitive values (Ruby)."""
    out = []
    rand_rx = re.compile(r"(?<![\w.])(?:Kernel\.)?rand\s*\(")
    for i, line in enumerate(ctx.lines, 1):
        code = _strip_ruby_comment(line)
        # Match in code outside string literals: message text such as
        # "call rand(5) for the token" is not a rand() call.
        blanked = _ruby_code_only(code)
        for m in rand_rx.finditer(blanked):
            # A rand() that is an argument inside a SecureRandom call
            # (SecureRandom.random_number(rand(6))) still draws from
            # SecureRandom, so only that call is exempt — an unrelated
            # rand() sharing the line is judged on its own.
            before = blanked[:m.start()]
            if re.search(r"SecureRandom\.\w+\s*\([^)]*$", before):
                continue
            # Sensitive context comes from code, not string text, on
            # this line and the previous one.
            prev = ("" if i == 1 else _ruby_code_only(
                _strip_ruby_comment(ctx.lines[i - 2])))
            context = blanked if i == 1 else prev + "\n" + blanked
            if not re.search(r"(?i)(token|secret|password|passwd|key|nonce|otp|"
                             r"session|uuid|captcha|salt)", context):
                continue
            out.append(ctx.hit(
                "RAND005", "medium",
                "rand() for security-sensitive value (Ruby)", i,
                "Kernel.rand is a seeded PRNG (Mersenne Twister) — "
                "unsuitable for tokens, passwords or salts.",
                "Use SecureRandom: SecureRandom.hex(16), "
                "SecureRandom.random_number(n), SecureRandom.uuid."))
            break  # one finding per line
    return out


# ---------------------------------------------------------------------------
# CRY — weak crypto
# ---------------------------------------------------------------------------

def rule_CRY001(ctx):
    """MD5 used with passwords."""
    pats = {
        "js": [r"(?i)(md5|createHash\s*\(\s*['\"]md5['\"]).{0,60}password|"
               r"password.{0,60}(md5|createHash\s*\(\s*['\"]md5['\"])"],
        "py": [r"(?i)(hashlib\.md5|md5\s*\().{0,60}password|"
               r"password.{0,60}(hashlib\.md5|\bmd5\s*\()"],
        "go": [r"(?i)(md5\.New|md5\.Sum).{0,60}password|"
               r"password.{0,60}(md5\.New|md5\.Sum)"],
        "php": [r"(?i)(md5\s*\().{0,60}password|"
               r"password.{0,60}\bmd5\s*\("],
    }
    return regex_rule(
        ctx, "CRY001", "high", "MD5 used for password hashing", pats,
        "MD5 is broken (collisions in seconds) and far too fast — password "
        "hashes fall to brute force almost instantly.",
        "Use bcrypt, scrypt or Argon2id (never fast hashes) for passwords.")


def rule_CRY002(ctx):
    """SHA-1 used with passwords."""
    pats = {
        "js": [r"(?i)(sha1|createHash\s*\(\s*['\"]sha1['\"]).{0,60}password|"
               r"password.{0,60}(sha1|createHash\s*\(\s*['\"]sha1['\"])"],
        "py": [r"(?i)(hashlib\.sha1|\bsha1\s*\().{0,60}password|"
               r"password.{0,60}(hashlib\.sha1|\bsha1\s*\()"],
        "go": [r"(?i)(sha1\.New|sha1\.Sum).{0,60}password|"
               r"password.{0,60}(sha1\.New|sha1\.Sum)"],
        "php": [r"(?i)(sha1\s*\().{0,60}password|"
               r"password.{0,60}\bsha1\s*\("],
    }
    return regex_rule(
        ctx, "CRY002", "high", "SHA-1 used for password hashing", pats,
        "SHA-1 is shattered (practical collisions) and too fast for password "
        "storage.",
        "Use bcrypt, scrypt or Argon2id for passwords.")


def rule_CRY003(ctx):
    """DES / 3DES / RC4 / deprecated ciphers."""
    pats = {
        "js": [r"createCipher\s*\(", r"(?i)['\"]des(-ede3?)?['\"]",  # loophole: skip=CRY003
               r"(?i)['\"]rc4['\"]"],
        "py": [r"(?i)\bDES(\.new|_new)?\s*\(", r"(?i)\bARC4\s*\("],
        "go": [r"\bdes\.NewCipher\b", r"\bdes\.NewTripleDESCipher\b",
               r"\brc4\.NewCipher\b"],
        "php": [r"(?i)['\"]des(-ede3?)?['\"]", r"MCRYPT_DES\b"],  # loophole: skip=CRY003
    }
    return regex_rule(
        ctx, "CRY003", "medium", "Weak cipher (DES/3DES/RC4)", pats,
        "DES has a 56-bit key (brute-forced); RC4 is biased and broken. "
        "Data encrypted with them is recoverable.",
        "Use AES-256-GCM (or ChaCha20-Poly1305) via a modern library.")


def _js_skip_space_comments(source, i, end):
    """Skip JavaScript whitespace and comments between tokens."""
    while i < end:
        if source[i].isspace():
            i += 1
        elif source.startswith("//", i):
            newline = source.find("\n", i + 2, end)
            i = end if newline < 0 else newline + 1
        elif source.startswith("/*", i):
            close = source.find("*/", i + 2, end)
            i = end if close < 0 else close + 2
        else:
            break
    return i


def _js_string_end(source, i, end):
    """Return the offset after a quoted JS string, or None if unterminated."""
    quote = source[i]
    i += 1
    while i < end:
        if source[i] == "\\":
            i += 2
        elif source[i] == quote:
            return i + 1
        else:
            i += 1
    return None


def _js_template_end(source, i, end):
    """Return the offset after a template literal, or None if unterminated."""
    i += 1
    while i < end:
        if source[i] == "\\":
            i += 2
        elif source[i] == "`":
            return i + 1
        else:
            i += 1
    return None


def _js_call_args(source, open_paren):
    """Split one JS call's arguments, ignoring strings, comments, and nesting."""
    end = len(source)
    args = []
    start = open_paren + 1
    stack = []
    pairs = {"(": ")", "[": "]", "{": "}"}
    i = start
    while i < end:
        if source.startswith("//", i):
            newline = source.find("\n", i + 2)
            i = end if newline < 0 else newline + 1
        elif source.startswith("/*", i):
            close = source.find("*/", i + 2)
            if close < 0:
                return None
            i = close + 2
        elif source[i] in "'\"":
            i = _js_string_end(source, i, end)
            if i is None:
                return None
        elif source[i] == "`":
            i = _js_template_end(source, i, end)
            if i is None:
                return None
        elif source[i] in pairs:
            stack.append(pairs[source[i]])
            i += 1
        elif source[i] in ")]}":
            if stack:
                if source[i] != stack[-1]:
                    return None
                stack.pop()
                i += 1
            elif source[i] == ")":
                args.append((start, i))
                return args
            else:
                return None
        elif source[i] == "," and not stack:
            args.append((start, i))
            start = i + 1
            i += 1
        else:
            i += 1
    return None


def _js_static_string(source, start, end):
    """Return a static quoted string's contents, ignoring surrounding comments."""
    start = _js_skip_space_comments(source, start, end)
    if start >= end:
        return None
    if source[start] in "'\"":
        literal_end = _js_string_end(source, start, end)
        if literal_end is None or _js_skip_space_comments(source, literal_end, end) != end:
            return None
        return source[start + 1:literal_end - 1]
    if source[start] == "`":
        literal_end = _js_template_end(source, start, end)
        if (literal_end is None or "${" in source[start + 1:literal_end - 1]
                or _js_skip_space_comments(source, literal_end, end) != end):
            return None
        return source[start + 1:literal_end - 1]
    return None


def _js_hardcoded_cipher_ivs(source):
    """Yield offsets of static third arguments to createCipheriv calls."""
    end = len(source)
    i = 0
    while i < end:
        if source.startswith("//", i):
            newline = source.find("\n", i + 2)
            i = end if newline < 0 else newline + 1
            continue
        if source.startswith("/*", i):
            close = source.find("*/", i + 2)
            i = end if close < 0 else close + 2
            continue
        if source[i] in "'\"":
            i = _js_string_end(source, i, end) or end
            continue
        if source[i] == "`":
            i = _js_template_end(source, i, end) or end
            continue
        if source[i].isalpha() or source[i] in "_$":
            token_start = i
            i += 1
            while i < end and (source[i].isalnum() or source[i] in "_$"):
                i += 1
            if source[token_start:i] != "createCipheriv":
                continue
            if token_start and (source[token_start - 1].isalnum()
                                or source[token_start - 1] in "_$"):
                continue
            open_paren = _js_skip_space_comments(source, i, end)
            if open_paren >= end or source[open_paren] != "(":
                continue
            args = _js_call_args(source, open_paren)
            if args and len(args) >= 3:
                arg_start, arg_end = args[2]
                value = _js_static_string(source, arg_start, arg_end)
                if value is not None and len(value) >= 8:
                    yield token_start
            continue
        i += 1


def rule_CRY004(ctx):
    """Hardcoded initialization vector."""
    pats = {
        "js": [r"(?i)\biv\s*=\s*['\"][0-9a-fA-F]{16,}['\"]"],
        "py": [r"(?i)\biv\s*=\s*[b]?['\"][^'\"]{8,}['\"]"],
        "go": [r"(?i)\biv\s*:?=\s*\[\]byte\s*\(\s*\"[^\"]{8,}\""],
        "php": [r"(?i)\$iv\s*=\s*['\"][^'\"]{8,}['\"]"],
    }
    findings = regex_rule(
        ctx, "CRY004", "medium", "Hardcoded IV", pats,
        "Reusing a fixed IV with CBC/GCM leaks plaintext patterns and, for "
        "GCM, can destroy confidentiality entirely.",
        "Generate a fresh random IV per encryption (crypto.randomBytes / "
        "os.urandom / crypto/rand) and store it with the ciphertext.")
    if ctx.lang == "js":
        source = "\n".join(ctx.lines)
        for offset in _js_hardcoded_cipher_ivs(source):
            line = source.count("\n", 0, offset) + 1
            findings.append(ctx.hit(
                "CRY004", "medium", "Hardcoded IV", line,
                "Reusing a fixed IV with CBC/GCM leaks plaintext patterns and, for GCM, can destroy confidentiality entirely.",
                "Generate a fresh random IV per encryption (crypto.randomBytes / os.urandom / crypto/rand) and store it with the ciphertext."))
    return findings


# ---------------------------------------------------------------------------
# EVAL — dynamic code execution
# ---------------------------------------------------------------------------

def rule_EVAL001(ctx):
    """eval() / instance_eval() with dynamic input (exec/compile: Python only)."""
    out = []
    # eval() everywhere; exec()/compile() are Python builtins — in JS exec
    # means child_process (CMD001's territory) and PHP has no such builtins.
    # Ruby adds instance_eval, the same code-execution sink on an object.
    sinks = [("eval", r"(?<![\w.])eval")]
    if ctx.lang == "py":
        sinks += [("exec", r"(?<![\w.])exec"),
                  ("compile", r"(?<![\w.])compile")]
    if ctx.lang == "ruby":
        sinks += [("instance_eval", r"\binstance_eval")]
    for i, line in enumerate(ctx.lines, 1):
        # Ruby: ignore `#` comments and sinks named inside string
        # literals, so `eval(...)` in a comment or a message stays silent.
        code = _strip_ruby_comment(line) if ctx.lang == "ruby" else line
        for name, pat in sinks:
            if ctx.lang == "ruby":
                # Every call on the line, paren or no-paren
                # (`eval code`), including calls inside #{...} and
                # calls whose arguments span lines.
                arg_list = list(_ruby_iter_call_args(ctx.lines, i, pat))
            else:
                if not re.search(pat + r"\s*\(", code):
                    continue
                arg_list = [call_args(line, pat)]
            for args in arg_list:
                if args is None:
                    continue
                # compile() executes its FIRST argument; the filename/mode
                # arguments are inert, and a constant pattern string stays clean.
                check = _first_arg(args) if name == "compile" else args
                # A Ruby double-quoted string still counts as dynamic when it
                # interpolates (is_string_literal alone calls "x#{y}" safe).
                if is_string_literal(check) and not (
                        ctx.lang == "ruby" and _ruby_has_interp(check)):
                    continue  # eval("1+1") / exec("x = 1") — smelly but not exploitable
                taint_var, taint_src = ctx.flow(check, i)
                if re.search(r"\$\w+|\+\s*['\"]|['\"]\s*\+|\$\{|%s|f['\"]", check) \
                        or taint_var or taint_src or re.search(r"[A-Za-z_$][\w$]*", check):
                    out.append(ctx.hit(
                        "EVAL001", "critical", f"{name}() with dynamic input", i,
                        f"{name}() runs attacker-controlled strings as code in "
                        "the app's context — arbitrary code execution.",
                        f"Never {name}() dynamic input. Use JSON.parse, "
                        "ast.literal_eval, or a proper parser instead.",
                        taint=_taint_note(taint_var, taint_src, f"{name}()")))
                    break
    return out


def rule_EVAL002(ctx):
    """new Function() with dynamic input (JS/TS)."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        m = re.search(r"\bnew\s+Function\s*\(", line)
        if not m:
            continue
        args = call_args(line, r"\bnew\s+Function")
        if args is None or is_string_literal(args):
            continue
        taint_var, taint_src = ctx.flow(args, i)
        out.append(ctx.hit(
            "EVAL002", "high", "new Function() with dynamic input", i,
            "new Function() compiles strings to code — same arbitrary-code-"
            "execution risk class as eval().",
            "Refactor to static functions or a lookup table.",
            taint=_taint_note(taint_var, taint_src, "new Function()")))
    if ctx.lang in ("js", "ts"):
        # Issue #87: setTimeout / setInterval with a string first argument
        # compile it as code, exactly like eval. A function reference or
        # arrow function is the normal modern usage and must stay silent.
        for name in ("setTimeout", "setInterval"):
            for i, line in enumerate(ctx.lines, 1):
                m = re.search(r"\b" + name + r"\s*\(", line)  # loophole: skip=REDOS002
                if not m:
                    continue
                args = call_args(line, r"\b" + name)
                if args is None:
                    continue
                first = _first_arg(args)
                if first is None:
                    continue
                f = first.strip()
                if not f:
                    continue
                if f.startswith("function") or "=>" in f:
                    continue  # arrow / function expression: safe
                if re.fullmatch(r"[A-Za-z_$][\w$]*", f):
                    continue  # plain function reference, e.g. setTimeout(tick, 10)
                taint_var, taint_src = ctx.flow(first, i)
                dynamic = (
                    taint_var is not None or taint_src is not None
                    or re.search(r"\+\s*['\"]|['\"]\s*\+|\$\{|%s", f) is not None
                    or (("." in f or "[" in f) and re.search(r"[A-Za-z_$]", f) is not None)
                )
                if not dynamic and is_string_literal(f):
                    inner = f.strip()[1:-1]
                    dynamic = re.search(r"[();=]|\breturn\b", inner) is not None
                if not dynamic:
                    continue
                out.append(ctx.hit(
                    "EVAL002", "high", name + "() with string / dynamic code", i,
                    name + "() compiles a string first argument as code — "
                    "same arbitrary-code-execution risk class as eval().",
                    "Pass a function reference or arrow function instead of "
                    "a string.",
                    taint=_taint_note(taint_var, taint_src, name + "()")))
    return out


# ---------------------------------------------------------------------------
# EVAL003 — PHP extract / parse_str on request data (variable overwrite)
# ---------------------------------------------------------------------------

def rule_EVAL003(ctx):
    """extract() / parse_str() importing request data as variables (PHP)."""
    if ctx.lang != "php":
        return []
    out = []
    for name in ("extract", "parse_str"):
        for i, line in enumerate(ctx.lines, 1):
            # Skip method/static calls ($obj->extract(), Foo::extract()):
            # only the global function imports into the local scope.
            if re.search(r"(->|::)\s*" + name + r"\s*\(", line):  # loophole: skip=REDOS002
                continue
            # Every extract()/parse_str() call starting on this line,
            # with its full argument list even when the call spans lines.
            for args in _iter_call_args(ctx.lines, i,
                                       r"(?<![\w>:])" + name):
                parts = _split_top_level_args(args)
                first = parts[0].strip() if parts else ""
                if not first:
                    continue
                if name == "parse_str" and len(parts) > 1:
                    # Two-argument form writes into an array: safe.
                    continue
                # Taint as of this call only: assignments after it, and
                # reassignments to trusted data before it, do not count.
                tainted_here = _php_tainted_asof(ctx.lines, i)
                taint_var, taint_src = _flow_in(first, tainted_here,
                                                ctx.lang)
                if taint_var is None and taint_src is None:
                    # $_SERVER['QUERY_STRING'] is the raw query string:
                    # attacker-controlled, but not a TAINT_SOURCES entry.
                    if re.search(
                            r"\$_SERVER\s*\[\s*['\"]QUERY_STRING['\"]\s*\]",
                            first):
                        taint_src = "$_SERVER['QUERY_STRING']"
                    elif re.fullmatch(r"\$[A-Za-z_]\w*", first):
                        # Variable holding the query string, assigned above.
                        for prev in ctx.lines[:i - 1]:
                            code = prev.split("//")[0]
                            m = re.search(
                                r"(\$[A-Za-z_]\w*)\s*=\s*(.+)", code)
                            if m and m.group(1) == first \
                                    and "QUERY_STRING" in m.group(2):
                                taint_src = "$_SERVER['QUERY_STRING']"
                                break
                if taint_var or taint_src:
                    if name == "extract":
                        out.append(ctx.hit(
                            "EVAL003", "high",
                            "extract() on request data (variable overwrite)",
                            i,
                            "extract() imports attacker-controlled array keys "
                            "as local variables, silently overwriting e.g. "
                            "$isAdmin or $config before the code that reads "
                            "them.",
                            "Never import request data into the local scope. "
                            "Read named keys explicitly (e.g. $id = "
                            "$_GET['id']).",
                            taint=_taint_note(taint_var, taint_src,
                                             "extract()")))
                    else:
                        out.append(ctx.hit(
                            "EVAL003", "high",
                            "parse_str() on request data (variable "
                            "overwrite)", i,
                            "parse_str() with a single argument imports "
                            "attacker-controlled query-string keys as local "
                            "variables, silently overwriting e.g. $isAdmin or "
                            "$config before the code that reads them.",
                            "Pass a second argument so the values land in an "
                            "array instead of the local scope, or read named "
                            "keys explicitly.",
                            taint=_taint_note(taint_var, taint_src,
                                             "parse_str()")))
    return out


# ---------------------------------------------------------------------------
# SSRF — server-side request forgery
# ---------------------------------------------------------------------------

def rule_SSRF001(ctx):
    """Outbound request to a user-influenced URL."""
    sinks = {
        "js": [r"(?<![\w.])fetch\s*\(", r"axios\.(get|post|request)\s*\(",
               r"request\s*\(\s*['\"]?https?",
               r"(?<![\w.])https?\.(get|request)\s*\("],
        "py": [r"requests\.(get|post|put|delete|request)\s*\(",
               r"httpx\.(get|post|put|delete|request|stream)\s*\(",
               r"urllib\.request\.urlopen\s*\("],
        "go": [r"http\.Get\s*\(", r"http\.Post\s*\(",
               r"http\.NewRequest\s*\("],
        "php": [r"curl_init\s*\(",
                r"file_get_contents\s*\(\s*['\"]https?://"],
    }
    pats = list(sinks[ctx.lang])
    # Client-object sinks, gated on the client library being imported so a
    # generic `session.get(...)` / `client.Get(...)` elsewhere is not matched.
    # The Python gate needs a real import line (not a comment or docstring),
    # and is skipped when the file also uses requests.Session, since a bare
    # `session.get(` is then ambiguous.
    if ctx.lang == "py":
        imports_aio = any(re.search(r"^\s*(import\s+aiohttp\b|from\s+aiohttp\b)", l)
                          for l in ctx.lines)
        uses_requests_session = any(re.search(r"\brequests\.[Ss]ession\s*\(", l)
                                    for l in ctx.lines)
        if imports_aio and not uses_requests_session:
            pats.append(r"\bsession\.(get|post|put|delete|request|ws_connect)\s*\(")
    if ctx.lang == "go" and any('"net/http"' in l for l in ctx.lines):
        # \b (not a lookbehind on '.') so selector receivers such as
        # `s.client.Get(...)` or `c.http.Do(...)` are matched too. A receiver
        # named `http` is an http.Client field; the package-level `http.Get`
        # is already a sink, and the loop reports one finding per line.
        pats.append(r"\b(client|http)\.(Get|Post|Do)\s*\(")
    out = []
    for i, line in enumerate(ctx.lines, 1):
        for pat in pats:
            m = re.search(pat, line)
            if not m:
                continue
            fname = re.sub(r"\s*\($", "", m.group(0))
            args = call_args(line, re.escape(fname))
            if args is None:
                continue
            if is_string_literal(args):
                continue  # fixed URL: safe
            taint_var, taint_src = ctx.flow(args, i)
            dynamic = (taint_var is not None or taint_src is not None
                       or re.search(r"\+\s*['\"]|['\"]\s*\+|\.\s*\$|\$\{|"
                                   r"%\s*\(|f['\"]", args) is not None)
            if dynamic:
                out.append(ctx.hit(
                    "SSRF001", "high",
                    "SSRF: user-influenced URL in outbound request", i,
                    "An attacker-controlled URL makes the server issue "
                    "requests to internal services (169.254.169.254 cloud "
                    "metadata, intranet) — credential and network theft.",
                    "Validate against an allowlist of hosts/schemes, block "
                    "private/reserved IP ranges, disable redirects or "
                    "re-validate after each hop.",
                    taint=_taint_note(taint_var, taint_src,
                                                 fname + "()")))
                break
    return out


# ---------------------------------------------------------------------------
# AUTH — missing authentication (heuristic)
# ---------------------------------------------------------------------------

_SENSITIVE_PATH = re.compile(
    r"(?i)/(admin|administrator|private|internal|dashboard|manage|"
    r"management|settings|config|account)(/|$|\?)")

# Middleware / handler names that look like authentication, shared by the
# Go branch of AUTH001 (gin / chi / gorilla-mux).
_AUTH_SHAPED = re.compile(
    r"(?i)(auth|jwt|session|login|verifyToken|ensureAuth|checkAuth|"
    r"requireAuth|isAuthenticated|passport)")

# Route-registration methods: gin (GET/POST/...), chi (Get/Post/...),
# gorilla/mux (HandleFunc/Handle).
_GO_ROUTE_METHODS = (
    "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS",
    "Get", "Post", "Put", "Patch", "Delete", "Head", "Options",
    "HandleFunc", "Handle")


def _auth001_go(ctx):
    """Go branch of AUTH001: gin / chi / gorilla-mux routes.

    Two passes: first collect route groups (gin ``Group``, mux
    ``PathPrefix(...).Subrouter()``) and any ``.Use(auth...)`` middleware
    so a group defined after its routes still counts; then scan route
    registrations, resolving each route's full path through its group or
    enclosing chi ``Route`` block and flagging sensitive paths with no
    auth-shaped middleware on the line, the group, or the block.
    """
    out = []
    groups = {}      # var -> {"prefix": str, "auth": bool}
    authed_vars = set()
    for raw in ctx.lines:
        # trailing // comments must not count: a fixture note like
        # "// AUTH001" contains "auth" but is not middleware
        line = raw.split("//")[0]
        m = re.search(
            r"(\w+)\s*:?=\s*(\w+)\.Group\(\s*\"([^\"]*)\"\s*(?:,\s*(.*?))?\)",
            line)
        if m:
            recv = m.group(2)
            prefix = groups.get(recv, {}).get("prefix", "") + m.group(3)
            groups[m.group(1)] = {
                "prefix": prefix,
                "auth": bool(m.group(4)
                             and _AUTH_SHAPED.search(m.group(4))),
            }
            continue
        m = re.search(
            r"(\w+)\s*:?=\s*(\w+)\.PathPrefix\(\s*\"([^\"]*)\"\s*\)"
            r"\.Subrouter\(\)", line)
        if m:
            recv = m.group(2)
            prefix = groups.get(recv, {}).get("prefix", "") + m.group(3)
            groups[m.group(1)] = {"prefix": prefix, "auth": False}
            continue
        m = re.search(r"(\w+)\.Use\(\s*(.*)\)", line)
        if m and _AUTH_SHAPED.search(m.group(2)):
            if m.group(1) in groups:
                groups[m.group(1)]["auth"] = True
            else:
                authed_vars.add(m.group(1))
    methods = "|".join(_GO_ROUTE_METHODS)
    depth = 0
    blocks = []  # [prefix, auth, depth-after-opening-line]
    for i, raw in enumerate(ctx.lines, 1):
        line = raw.split("//")[0]
        while blocks and blocks[-1][2] > depth:
            blocks.pop()
        # chi Route / Group closure: r.Route("/admin", func(r chi.Router) {
        m = re.search(
            r"(\w+)\.Route\(\s*\"([^\"]*)\"\s*,\s*func\s*\(\s*(\w+)", line)
        if m:
            recv = m.group(1)
            prefix = groups.get(recv, {}).get("prefix", "") + m.group(2)
            blocks.append([prefix, False, 0])
        else:
            m = re.search(r"(\w+)\.Group\(\s*func\s*\(\s*(\w+)", line)
            if m:
                recv = m.group(1)
                blocks.append([groups.get(recv, {}).get("prefix", ""),
                               False, 0])
        # .Use(auth...) inside a block protects the whole block
        m = re.search(r"(\w+)\.Use\(\s*(.*)\)", line)
        if m and blocks and _AUTH_SHAPED.search(m.group(2)):
            blocks[-1][1] = True
        m = re.search(
            r"(\w+)\.(" + methods + r")\s*\(\s*\"([^\"]*)\"", line)
        if m:
            recv, path = m.group(1), m.group(3)
            full = path
            if blocks:
                full = blocks[-1][0] + path
            elif recv in groups:
                full = groups[recv]["prefix"] + path
            if _SENSITIVE_PATH.search(full):
                # auth may sit before the call (r.With(auth).Get(...)),
                # after the path (..., AuthMiddleware(), h), on the
                # group, or on the enclosing block — but never in the
                # path string itself.
                before, rest = line[:m.start()], line[m.end():]
                if not (_AUTH_SHAPED.search(before)
                        or _AUTH_SHAPED.search(rest)
                        or recv in authed_vars
                        or (recv in groups and groups[recv]["auth"])
                        or (blocks and blocks[-1][1])):
                    out.append(ctx.hit(
                        "AUTH001", "medium",
                        "Sensitive Go route without auth middleware?", i,
                        "A Go route under /admin (or similar) shows no auth "
                        "middleware in its handler chain or on its route "
                        "group — it may be exposed to anonymous users. "
                        "(Heuristic: verify manually.)",
                        "Add authentication middleware (e.g. "
                        "AuthMiddleware / RequireAuth) to the route or its "
                        "group."))
        # brace depth AFTER this line: a block stays open while the
        # current depth is at least the depth its opening line reached
        delta = line.count("{") - line.count("}")
        depth += delta
        if blocks and blocks[-1][2] == 0:
            blocks[-1][2] = depth
    return out


def rule_AUTH001(ctx):
    """Sensitive route without visible auth middleware (heuristic)."""
    out = []
    if ctx.lang == "go":
        return _auth001_go(ctx)
    for i, line in enumerate(ctx.lines, 1):
        # Express-style: app.get('/admin/...', handler) or with middleware
        m = re.search(
            r"(?:app|router)\.(get|post|put|patch|delete|all|use)\s*\(\s*"
            r"['\"]([^'\"]+)['\"]\s*,(.*)", line)
        if m and ctx.lang == "js":
            path, rest = m.group(2), m.group(3)
            if _SENSITIVE_PATH.search(path) and not re.search(
                    r"(?i)(auth|requireAuth|isAuthenticated|ensureAuth|"
                    r"verifyToken|checkAuth|passport\.authenticate)", rest):
                # same-line arrow handler with no middleware
                out.append(ctx.hit(
                    "AUTH001", "medium",
                    "Sensitive route without auth middleware?", i,
                    "A route under /admin (or similar) shows no auth "
                    "middleware in its handler chain — it may be exposed to "
                    "anonymous users. (Heuristic: verify manually.)",
                    "Add authentication/authorization middleware "
                    "(e.g. requireAuth) before the handler."))
            continue
        # Flask-style: @app.route('/admin/...') — check decorator above  # loophole: skip=AUTH001
        m2 = re.search(r"@(?:app|bp|blueprint)\.route\s*\(\s*['\"]([^'\"]+)['\"]",
                       line)
        if m2 and ctx.lang == "py":
            path = m2.group(1)
            if _SENSITIVE_PATH.search(path):
                # auth decorator may sit above the route OR between the
                # route and its def (Flask applies decorators top-down):
                #   @app.route('/admin') / @login_required / def view()
                nearby = "\n".join(ctx.lines[max(0, i - 4): i + 3])
                if not re.search(r"(?i)(login_required|requires_auth|"
                                 r"@auth\.|permission_required)", nearby):
                    out.append(ctx.hit(
                        "AUTH001", "medium",
                        "Sensitive route without auth decorator?", i,
                        "A Flask route under /admin (or similar) has no "
                        "@login_required (or equivalent) nearby. "
                        "(Heuristic: verify manually.)",
                        "Add @login_required plus a role/permission check."))
    return out


# ---------------------------------------------------------------------------
# CORS / JWT / TLS
# ---------------------------------------------------------------------------

def rule_CORS001(ctx):
    """Wildcard CORS origin."""
    pats = {
        "js": [r"(?i)Access-Control-Allow-Origin['\"]?\s*\]?\s*[,=:]\s*['\"]\*['\"]",
               r"origin\s*:\s*['\"]\*['\"]"],
        "py": [r"(?i)Access-Control-Allow-Origin['\"]?\s*\]?\s*[,=:]\s*['\"]\*['\"]",
               r"allow_origins\s*=\s*\[[^\]]*\*[^\]]*\]",
               r"CORS\s*\([^)]*origins\s*=\s*['\"]\*['\"]"],
        "go": [r"Access-Control-Allow-Origin[\"']?\s*[:=]\s*[\"']\*",
               r"AllowedOrigins\s*:\s*\[\]string\{\s*\"\*\""],
        "php": [r"Access-Control-Allow-Origin:\s*\*",
                r"header\s*\(\s*['\"]Access-Control-Allow-Origin:\s*\*"],
    }
    return regex_rule(
        ctx, "CORS001", "medium", "Wildcard CORS origin (*)", pats,
        "Any website can read responses from this API, enabling CSRF-style "
        "data theft when credentials are involved.",
        "Allowlist explicit origins instead of '*'.")


def rule_JWT001(ctx):
    """JWT decoded without verification."""
    pats = {
        "js": [r"(?i)\bjwt\.decode\s*\("],
        "py": [r"(?i)\bjwt\.decode\s*\("],
        "go": [],
        "php": [r"(?i)JWT::decode\s*\("],
    }
    out = []
    for i, line in enumerate(ctx.lines, 1):
        for pat in pats[ctx.lang]:
            if re.search(pat, line):
                # jwt.decode(..., {complete:true}) style is fine for header  # loophole: skip=JWT001
                # peeking; flag the risky verify-less trust pattern
                out.append(ctx.hit(
                    "JWT001", "high", "JWT decoded without verification", i,
                    "jwt.decode() does NOT verify the signature. Trusting "  # loophole: skip=JWT001
                    "its claims for auth lets attackers forge tokens "
                    "(alg=none / key confusion).",
                    "Always use jwt.verify() (or equivalent) with an "
                    "explicit algorithms allowlist."))
                break
    return out


def rule_TLS001(ctx):
    """TLS certificate verification disabled."""
    pats = {
        "js": [r"rejectUnauthorized\s*:\s*false"],
        "py": [r"\bverify\s*=\s*False\b"],
        "php": [r"CURLOPT_SSL_VERIFYPEER\s*,\s*false"],
    }
    return regex_rule(
        ctx, "TLS001", "high", "TLS verification disabled", pats,
        "Disabling certificate verification opens every HTTPS call to "
        "man-in-the-middle interception and credential theft.",
        "Keep verification enabled; pin or properly provision CA certs "
        "instead of disabling the check.")


# ---------------------------------------------------------------------------
# DBG — debug mode / error leaks
# ---------------------------------------------------------------------------

def rule_DBG001(ctx):
    """Debug mode enabled."""
    pats = {
        "js": [r"(?i)\bdebug\s*:\s*true\b"],
        "py": [r"\bapp\.run\s*\([^)]*debug\s*=\s*True",
               r"(?i)^DEBUG\s*=\s*True"],
        "go": [],
        "php": [r"ini_set\s*\(\s*['\"]display_errors['\"]\s*,\s*['\"]?1",
                r"(?i)\bdisplay_errors\s*=\s*On"],
    }
    return regex_rule(
        ctx, "DBG001", "medium", "Debug mode enabled", pats,
        "Debug mode exposes stack traces, the interactive debugger and "
        "config values to anyone who triggers an error.",
        "Disable debug in production (env-gated config, DEBUG=False).")


def rule_ERR001(ctx):
    """Stack traces / exception details sent to the client."""
    pats = {
        "js": [r"\.(send|json)\s*\([^)]*err\.stack",
               r"\.(send|json)\s*\([^)]*\.stack\b"],
        "py": [r"(return|send)[^;\n]*traceback\.format_exc\s*\("],
        "go": [r"(?i)(http\.Error|WriteHeader)[^;\n]*err\.Error\(\)"],
        "php": [r"\b(die|echo|print)\s*\(\s*\$e->getMessage\s*\(\s*\)",
                r"\becho\s+\$e->getMessage\s*\(\s*\)"],
    }
    return regex_rule(
        ctx, "ERR001", "medium", "Exception details leaked to client", pats,
        "Stack traces and raw exception messages disclose paths, library "
        "versions and internals that help attackers aim exploits.",
        "Log the full error server-side; return a generic message and "
        "correlation ID to the client.")


# ---------------------------------------------------------------------------
# PROTO — prototype pollution (JS/TS)
# ---------------------------------------------------------------------------

def rule_PROTO001(ctx):
    """Prototype pollution via deep-merge / assign of user-controlled keys."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        hit = False
        # lodash-style deep merges are the classic pollution vector
        if re.search(r"(?:_|\blodash)\.(?:merge|mergeWith|defaultsDeep|set)"
                     r"\s*\(", line):
            hit = True
        # Object.assign into a fresh object with request data flowing in
        args = call_args(line, r"Object\.assign")
        if args is not None and ctx.flow(args, i) != (None, None):
            hit = True
        # direct __proto__ writes
        if re.search(r"\.__proto__\b|\[\s*['\"]__proto__['\"]\s*\]", line):
            hit = True
        if hit:
            out.append(ctx.hit(
                "PROTO001", "high", "Possible prototype pollution (JS/TS)",
                i,
                "Deep-merging attacker-controlled JSON (keys like "
                "__proto__) mutates Object.prototype, corrupting every "
                "object in the process — auth checks and defaults can be "
                "silently rewritten.",
                "Never deep-merge untrusted input. Reject __proto__ / "
                "constructor / prototype keys, use Object.create(null) "
                "maps, or merge with a schema-validated allowlist."))
    return out


# ---------------------------------------------------------------------------
# DESER — unsafe deserialization
# ---------------------------------------------------------------------------

def rule_DESER001(ctx):
    """Untrusted data fed to native object deserializers."""
    out = []
    if ctx.lang == "py":
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"\b(pickle|marshal|dill)\.loads?\s*\(", line) \
                    or re.search(r"\bcpickle\.loads?\s*\(", line):
                out.append(ctx.hit(
                    "DESER001", "high",
                    "Unsafe deserialization (pickle/marshal)", i,
                    "Unpickling attacker-controlled bytes is arbitrary "
                    "code execution — the pickle opcodes run during load, "
                    "before any validation can happen.",
                    "Never unpickle untrusted data. Use JSON (or sign the "
                    "payload with HMAC and verify before loading)."))
            elif re.search(r"\byaml\.load\s*\(", line) \
                    and not re.search(r"(SafeLoader|CSafeLoader)", line):
                out.append(ctx.hit(
                    "DESER001", "high", "yaml.load without SafeLoader", i,
                    "yaml.load with the default Loader constructs arbitrary "
                    "Python objects from YAML tags — code execution from a "
                    "crafted document.",
                    "Use yaml.safe_load(), or pass Loader=yaml.SafeLoader "
                    "explicitly."))
            elif re.search(r"\bshelve\.open\s*\(", line):
                args = call_args(line, r"\bshelve\.open")
                if args is None or is_string_literal(_first_arg(args)):
                    continue
                out.append(ctx.hit(
                    "DESER001", "high",
                    "shelve DB opened on dynamic path", i,
                    "shelve stores values pickled — opening a database "
                    "file chosen by user input lets an attacker point it "
                    "at a crafted db whose values execute code on read.",
                    "Never let untrusted input choose the shelve path — "
                    "use a fixed path under your data directory, and "
                    "prefer JSON or SQLite for untrusted data."))
    elif ctx.lang == "php":
        for i, line in enumerate(ctx.lines, 1):
            # Every unserialize() call starting on this line, with its
            # full argument list even when the call spans lines.
            for args in _iter_call_args(ctx.lines, i, r"\bunserialize"):
                first = _first_arg(args)
                rest = _split_top_level_args(args)
                # Only a locked-down options argument silences the call:
                # ['allowed_classes' => false]. Any other value (true,
                # a class list) — or the text appearing only in a
                # comment — leaves the payload reportable.
                if len(rest) > 1 and re.search(
                        r"""['"]allowed_classes['"]\s*=>\s*false\b""",
                        rest[1]):
                    continue
                if _is_constant_payload(first):
                    continue  # unserializing a constant string: inert
                # Taint as of this call only: assignments after it, and
                # reassignments to trusted data before it, do not count.
                # Flow is checked on the payload argument alone, so
                # tainted options cannot implicate a clean payload.
                tainted_here = _php_tainted_asof(ctx.lines, i)
                taint_var, taint_src = _flow_in(first, tainted_here,
                                                ctx.lang)
                if taint_var or taint_src:
                    # Confirmed user-controlled input (direct superglobal or
                    # a variable assigned from one): object injection.
                    out.append(ctx.hit(
                        "DESER001", "high",
                        "unserialize() on user-controlled input", i,
                        "PHP unserialize() on attacker-controlled strings "
                        "enables object injection — magic methods "
                        "(__wakeup/__unserialize) in any loaded class become "
                        "attacker-controlled.",
                        "Never unserialize user input; use json_decode/"
                        "json_encode, or sign the payload (HMAC) and verify "
                        "before unserializing.",
                        taint=_taint_note(taint_var, taint_src,
                                          "unserialize")))
                else:
                    # Dynamic data whose origin is not visible in this file:
                    # dangerous if it is ever attacker-controlled, so still
                    # flagged, at lower severity than confirmed taint.
                    out.append(ctx.hit(
                        "DESER001", "medium",
                        "unserialize() on dynamic data", i,
                        "PHP unserialize() on a string of unknown origin "
                        "enables object injection if the data is ever "
                        "attacker-controlled — magic methods "
                        "(__wakeup/__unserialize) in any loaded class become "
                        "attacker-controlled.",
                        "Use json_decode() for untrusted data, or pass "
                        "['allowed_classes' => false] to unserialize()."))
    elif ctx.lang == "js":
        pats = [r"\bserialize\.unserialize\s*\(",
                r"require\s*\(\s*['\"]node-serialize['\"]\s*\)"]
        out = regex_rule(
            ctx, "DESER001", "high",
            "Unsafe deserialization (node-serialize)", {"js": pats},
            "node-serialize's unserialize() evaluates embedded functions "
            "in the payload — remote code execution from a crafted string.",
            "Use JSON.parse() for untrusted data; never a deserializer "
            "that revives functions/objects.")
    elif ctx.lang == "ruby":
        for i, line in enumerate(ctx.lines, 1):
            code = _strip_ruby_comment(line)
            for args in _ruby_iter_call_args(
                    ctx.lines, i, r"\bMarshal\.(load|restore)"):
                # An interpolated string ("#{data}") is a dynamic payload,
                # not a constant (is_string_literal alone calls it safe).
                if is_string_literal(args) and not _ruby_has_interp(args):
                    continue
                taint_var, taint_src = ctx.flow(args, i)
                out.append(ctx.hit(
                    "DESER001", "high",
                    "Unsafe deserialization (Marshal.load)", i,
                    "Marshal.load revives arbitrary Ruby objects from "
                    "bytes — a crafted payload runs code during load, "
                    "before any validation can happen.",
                    "Never Marshal.load untrusted data. Use JSON.parse "
                    "(or sign the payload with HMAC and verify before "
                    "loading).",
                    taint=_taint_note(taint_var, taint_src,
                                      "Marshal.load")))
                break
            else:
                if list(_ruby_iter_call_args(
                        ctx.lines, i,
                        r"\bYAML\.(unsafe_load(_file)?|load(_file)?)")):
                    out.append(ctx.hit(
                        "DESER001", "high",
                        "YAML.load without safe_load", i,
                        "YAML.load constructs arbitrary Ruby objects from "
                        "YAML tags — code execution from a crafted document.",
                        "Use YAML.safe_load(), or pass "
                        "permitted_classes: explicitly."))
    return out


# ---------------------------------------------------------------------------
# NOSQL — NoSQL injection
# ---------------------------------------------------------------------------

_NOSQL_SINKS = {
    "js": r"\.(find|findOne|findById|updateOne|updateMany|deleteOne|"
          r"deleteMany|replaceOne|aggregate|countDocuments)\s*\(",
    "py": r"\.(find|find_one|update_one|update_many|delete_one|"
          r"delete_many|aggregate|count_documents)\s*\(",
    "php": r"->(find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|"
           r"updateMany|deleteOne|deleteMany|replaceOne|aggregate|"
           r"countDocuments)\s*\(",
}

# PHP scalar casts of a superglobal read ((int)$_GET['x'], intval($_GET['x'])):
# the value is a scalar, so it cannot smuggle an operator array or $where.
_PHP_SCALAR_SRC_RE = re.compile(
    r"\(\s*(?:int|integer|float|double|bool|boolean)\s*\)\s*"
    r"\$_(?:GET|POST|REQUEST|COOKIE)\[[^\]]*\]"
    r"|\b(?:intval|floatval|boolval)\s*\(\s*"
    r"\$_(?:GET|POST|REQUEST|COOKIE)\[[^\]]*\]\s*\)")
_PHP_SCALAR_ONLY_RE = re.compile(
    r"\s*(?:" + _PHP_SCALAR_SRC_RE.pattern + r")\s*;?\s*")


def rule_NOSQL001(ctx):
    """User input flowing into a MongoDB-style query."""
    out = []
    sink = _NOSQL_SINKS.get(ctx.lang)
    if not sink:
        return out
    # The PHP sink pattern is a bare method-name match, so it only applies
    # to files that use the MongoDB library (not e.g. Doctrine ORM repos).
    if ctx.lang == "php" and not any("MongoDB" in l for l in ctx.lines):
        return out
    for i, line in enumerate(ctx.lines, 1):
        m = re.search(sink, line)
        if not m:
            continue
        args = line[m.start():]
        if ctx.lang == "php":
            args = _PHP_SCALAR_SRC_RE.sub("0", args)
        taint_var, taint_src = ctx.flow(args, i)
        if (ctx.lang == "php" and taint_var
                and _PHP_SCALAR_ONLY_RE.fullmatch(
                    ctx.taint_asof(i).get(taint_var, ""))):
            # $uid = (int)$_GET['id'] carries a scalar, not a structure
            taint_var = taint_src = None
        if taint_var or taint_src or "$where" in args:
            out.append(ctx.hit(
                "NOSQL001", "high", "NoSQL injection (query from input)",
                i,
                "Passing request data straight into a MongoDB-style query "
                "lets attackers inject operators ($ne, $gt, $where) — the "
                "classic login bypass is {user: x, pass: {$ne: null}}.",
                "Build queries from validated scalar values only; reject "
                "objects/arrays from request bodies (e.g. with a schema "
                "validator) and cast ids explicitly (ObjectId(...)).",
                taint=_taint_note(taint_var, taint_src, "find")))
    return out


# ---------------------------------------------------------------------------
# XXE — XML external entity
# ---------------------------------------------------------------------------

def rule_XXE001(ctx):
    """XML parsing with external entities enabled / not hardened."""
    out = []
    text = "\n".join(ctx.lines)
    if ctx.lang == "py":
        if "defusedxml" in text:
            return out
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"lxml\.etree\.(parse|fromstring|XML|XMLParser)"
                         r"\s*\(", line) \
                    and "resolve_entities=False" not in line:
                out.append(ctx.hit(
                    "XXE001", "high", "lxml parsing (entities resolvable)",
                    i,
                    "lxml resolves external entities by default in several "
                    "entry points — a crafted XML file can read local files "
                    "(file:///etc/passwd) or hit internal services (SSRF).",
                    "Parse with resolve_entities=False, no_network=True — "
                    "or switch to defusedxml."))
            elif re.search(r"xml\.dom\.minidom\.(parse|parseString)\s*\(",
                           line) \
                    or re.search(r"xml\.sax\.(parse|parseString|make_parser)"
                                 r"\b", line):
                out.append(ctx.hit(
                    "XXE001", "high", "XML parser without XXE hardening", i,
                    "The stdlib SAX/minidom parsers can expand external "
                    "entities in untrusted XML — local file disclosure and "
                    "SSRF from an uploaded document.",
                    "Use defusedxml, or disable DTDs/external entities on "
                    "the parser before parsing untrusted XML."))
    elif ctx.lang == "php":
        hardened = "libxml_disable_entity_loader" in text \
            or "LIBXML_NONET" in text
        if hardened:
            return out
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"simplexml_load_(string|file)\s*\(", line) \
                    or re.search(r"->\s*loadXML?\s*\(", line):
                out.append(ctx.hit(
                    "XXE001", "high", "XML load without XXE hardening", i,
                    "Loading untrusted XML without disabling external "
                    "entities lets a crafted document read local files or "
                    "call internal URLs (XXE / SSRF).",
                    "Pass LIBXML_NONET (and LIBXML_NOENT off) to the load "
                    "call, or disable the entity loader on PHP < 8."))
    return out


# ---------------------------------------------------------------------------
# REDIR — open redirect
# ---------------------------------------------------------------------------

_REDIR_SINKS = {
    "js": [r"\.redirect\s*\("],
    "py": [r"(?<![\w.])redirect\s*\(", r"HttpResponseRedirect\s*\(",
           r"RedirectResponse\s*\("],
    "php": [r"\bheader\s*\("],
    "go": [r"http\.Redirect\s*\("],
}


def rule_REDIR001(ctx):
    """Redirect target taken from user input."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        for pat in _REDIR_SINKS[ctx.lang]:
            m = re.search(pat, line)
            if not m:
                continue
            args = line[m.start():]
            if ctx.lang == "php" and "Location:" not in args:
                continue
            if is_string_literal(_first_arg(
                    args[args.find("(") + 1:]) if "(" in args else args):
                continue  # fixed target: safe
            taint_var, taint_src = ctx.flow(args, i)
            dynamic = (taint_var or taint_src
                       or re.search(r"\+\s*['\"\$]|['\"]\s*\+\s*\$|\$\{"
                                    r"|%\s*\(|f['\"]|\.\s*\$", args))
            if dynamic:
                out.append(ctx.hit(
                    "REDIR001", "medium",
                    "Open redirect (target from user input)", i,
                    "Redirecting to a user-supplied URL turns your trusted "
                    "domain into a phishing springboard and can bypass "
                    "allowlist checks on OAuth/SSO flows.",
                    "Redirect only to paths from an allowlist, or require "
                    "the target to be a local path (starts with a single "
                    "'/' and contains no host).",
                    taint=_taint_note(taint_var, taint_src, "redirect")))
            break
    return out


# ---------------------------------------------------------------------------
# ZIP — Zip Slip (archive extraction path traversal)
# ---------------------------------------------------------------------------

_ZIP_GUARD = re.compile(
    r"(commonpath|abspath|is_within|resolve\s*\(\s*\)|startsWith\s*\(|"
    r"beginPath|canonical)")


def rule_ZIP001(ctx):
    """Archive extraction without validating member paths."""
    text = "\n".join(ctx.lines)
    guarded = _ZIP_GUARD.search(text) is not None
    out = []
    if ctx.lang == "py":
        if guarded:
            return out
        archive_ctx = "zipfile" in text or "tarfile" in text
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"\.extractall\s*\(", line) \
                    or (archive_ctx and re.search(r"\.extract\s*\(", line)):
                out.append(ctx.hit(
                    "ZIP001", "high",
                    "Archive extraction without path validation (Zip Slip)",
                    i,
                    "extractall()/extract() trust member names inside the "
                    "archive — a crafted zip/tar entry named '../../evil' "
                    "writes outside the destination folder (Zip Slip).",
                    "Validate each member: resolve its absolute target "
                    "path and require it to stay inside the destination "
                    "directory (os.path.commonpath check) before writing."))
    elif ctx.lang == "php":
        if guarded:
            return out
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"->\s*extractTo\s*\(", line):
                out.append(ctx.hit(
                    "ZIP001", "high",
                    "ZipArchive::extractTo without path validation", i,
                    "extractTo() writes archive member names verbatim — "
                    "entries with '../' escape the target directory and "
                    "can overwrite application files.",
                    "Iterate entries, resolve each target path, and "
                    "reject any that escape the destination directory."))
    elif ctx.lang == "js":
        if guarded:
            return out
        pats = [r"\.extractAllTo\s*\(", r"extract-zip",
                r"createReadStream\s*\([^)]*\)\s*\.pipe\s*\(\s*unzip"]
        out = regex_rule(
            ctx, "ZIP001", "high",
            "Archive extraction without path validation (Zip Slip)",
            {"js": pats},
            "Bulk-extract helpers write member names verbatim — a "
            "crafted archive entry ('../../evil.js') escapes the target "
            "folder and overwrites files.",
            "Extract entry-by-entry, resolve each output path, and "
            "reject anything outside the destination directory.")
    return out


# ---------------------------------------------------------------------------
# CSRF — cross-site request forgery protection missing (app-level)
# ---------------------------------------------------------------------------

_CSRF_MARKERS = re.compile(
    r"(?i)(csurf|csrf|xsrf|flask_wtf|validate_on_submit|FlaskForm|"
    r"csrf_exempt_check|authenticity_token)")


def rule_CSRF001(ctx):
    """State-changing routes with no CSRF defence anywhere in the file."""
    text = "\n".join(ctx.lines)
    if _CSRF_MARKERS.search(text):
        return []
    out = []
    if ctx.lang == "js":
        if not re.search(r"express\s*\(|require\s*\(\s*['\"]express", text):
            return out
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"\.(post|put|patch|delete)\s*\(", line):
                out.append(ctx.hit(
                    "CSRF001", "medium",
                    "State-changing routes, no CSRF protection (Express)",
                    i,
                    "This Express app mutates state on POST/PUT/DELETE "
                    "but no CSRF token middleware (csurf, csrf-csrf, …) "
                    "appears anywhere in the file — a malicious page can "
                    "ride a logged-in victim's session. (Heuristic.)",
                    "Add CSRF token middleware for cookie-authenticated "
                    "routes, or use SameSite=Lax/Strict cookies plus "
                    "origin checks."))
                break
    elif ctx.lang == "py":
        if "django" in text and "MIDDLEWARE" in text:
            for i, line in enumerate(ctx.lines, 1):
                if "MIDDLEWARE" in line \
                        and "CsrfViewMiddleware" not in text:
                    out.append(ctx.hit(
                        "CSRF001", "medium",
                        "Django MIDDLEWARE without CsrfViewMiddleware", i,
                        "Django's CSRF middleware is absent from "
                        "MIDDLEWARE — POST forms lose Django's built-in "
                        "forgery protection.",
                        "Restore 'django.middleware.csrf."
                        "CsrfViewMiddleware' to MIDDLEWARE."))
                    break
            return out
        if not re.search(r"Flask\s*\(", text):
            return out
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"methods\s*=\s*\[[^\]]*(POST|PUT|PATCH|DELETE)",
                         line) or re.search(r"\.(post|put|delete)\s*\(",
                                             line):
                out.append(ctx.hit(
                    "CSRF001", "medium",
                    "State-changing routes, no CSRF protection (Flask)",
                    i,
                    "This Flask app accepts state-changing requests but "
                    "no CSRF protection (Flask-WTF CSRFProtect, csrf "
                    "tokens, …) appears anywhere in the file. "
                    "(Heuristic.)",
                    "Enable Flask-WTF's CSRFProtect(app) or validate a "
                    "per-session CSRF token on every mutating route."))
                break
    return out


# ---------------------------------------------------------------------------
# UPL — file upload without type validation
# ---------------------------------------------------------------------------

_UPL_MARKERS = re.compile(
    r"(?i)(allowed_file|ALLOWED_EXTENSIONS|fileFilter|mimetype|"
    r"content_type|magic|finfo|getimagesize|pathinfo\s*\([^)]*PATHINFO_EXTENSION"
    r"|extension\s+in|allowedExtensions)")


def rule_UPL001(ctx):
    """Uploads accepted/saved with no file-type validation in the file."""
    text = "\n".join(ctx.lines)
    if _UPL_MARKERS.search(text):
        return []
    out = []
    if ctx.lang == "js":
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"\bmulter\s*\(", line) \
                    or re.search(r"\.single\s*\(|\.array\s*\(", line):
                out.append(ctx.hit(
                    "UPL001", "high",
                    "File upload (multer) without type validation", i,
                    "multer is configured with no fileFilter and no type "
                    "allowlist anywhere in the file — attackers can upload "
                    "executable scripts or oversized files.",
                    "Add a fileFilter that allowlists extensions/MIME "
                    "types, set limits.fileSize, and store uploads "
                    "outside the web root with generated names."))
                break
    elif ctx.lang == "py":
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"request\.files\s*(\[|\.get\s*\()", line):
                out.append(ctx.hit(
                    "UPL001", "high",
                    "File upload saved without type validation", i,
                    "request.files is consumed with no extension/MIME "
                    "allowlist anywhere in the file — a visitor can "
                    "upload a script or malicious payload. "
                    "(secure_filename() alone only sanitizes the name.)",
                    "Validate against an extension allowlist "
                    "(allowed_file()), verify content type, cap size, "
                    "and save with a generated name outside the web root."))
                break
    elif ctx.lang == "php":
        if "$_FILES" not in text:
            return out
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"\bmove_uploaded_file\s*\(", line):
                out.append(ctx.hit(
                    "UPL001", "high",
                    "move_uploaded_file without type validation", i,
                    "$_FILES uploads are stored with no extension/MIME "
                    "validation anywhere in the file — the classic route "
                    "to uploading a web shell.",
                    "Allowlist extensions, verify with finfo/"
                    "mime_content_type, rename uploads randomly, and "
                    "store them outside the web root."))
                break
    return out


# ---------------------------------------------------------------------------
# REDOS — catastrophic-backtracking regex
# ---------------------------------------------------------------------------

_REDOS_CONTEXT = {
    "js": re.compile(r"new\s+RegExp\s*\(|=\s*/[^/\n]+/[gimsuy]*|"
                     r"\.(test|match|replace|split)\s*\("),
    "py": re.compile(r"\bre\.(compile|match|search|fullmatch|findall|sub)"
                     r"\s*\("),
    "go": re.compile(r"regexp\.(Compile|MustCompile)\s*\("),
    "php": re.compile(r"preg_(match|replace|split|grep)\s*\("),
}


def _string_literals(line):
    """Contents of quoted literals on a line (quotes/backticks)."""
    lits = []
    i = 0
    in_str = None
    start = 0
    while i < len(line):
        ch = line[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                lits.append(line[start:i])
                in_str = None
        elif ch in "\"'`":
            in_str = ch
            start = i + 1
        i += 1
    return lits


def _nested_quantifier(rx):
    """True when a (…) group holding + or * is itself repeated — the
    classic catastrophic-backtracking shape, e.g. (a+)+ or (\\w*)*."""
    i = 0
    while i < len(rx):
        if rx[i] == "(" and (i == 0 or rx[i - 1] != "\\"):
            depth = 1
            j = i + 1
            while j < len(rx) and depth:
                if rx[j] == "\\":
                    j += 2
                    continue
                if rx[j] == "(":
                    depth += 1
                elif rx[j] == ")":
                    depth -= 1
                j += 1
            if depth:
                return False
            body = rx[i + 1:j - 1]
            after = rx[j] if j < len(rx) else ""
            if after and after in "+*{":
                inner = re.sub(r"\[[^\]]*\]", "", body)
                inner = re.sub(r"\\.", "", inner)
                if "+" in inner or "*" in inner:
                    return True
            i = j
        else:
            i += 1
    return False


def rule_REDOS001(ctx):
    """Regex with nested quantifiers (ReDoS)."""
    out = []
    pat = _REDOS_CONTEXT[ctx.lang]
    for i, line in enumerate(ctx.lines, 1):
        if not pat.search(line):
            continue
        candidates = _string_literals(line)
        m = re.search(r"=+\s*/(.+?)/[gimsuy]*", line)
        if m:
            candidates.append(m.group(1))
        if any(_nested_quantifier(c) for c in candidates):
            out.append(ctx.hit(
                "REDOS001", "medium",
                "ReDoS-prone regex (nested quantifiers)", i,
                "A repeated group that itself repeats — (a+)+, (\\w*)* — "
                "backtracks exponentially on near-miss input. One crafted "
                "string can pin a CPU and hang the process.",
                "Rewrite without nested quantifiers (possessive/atomic "
                "groups, character classes, or a bounded length + simple "
                "pattern), and cap input length."))
    return out


# ---------------------------------------------------------------------------
# REDOS002 — RegExp built from user input (pattern injection / ReDoS)
# ---------------------------------------------------------------------------

# Recognisable regex-escaping helpers: wrapping the user input in one of
# these is the safe idiom and stays silent (issue #92). Python's is
# re.escape() (issue #160).
_ESCAPE_REGEXP_HELPERS = re.compile(
    r"(?:escapeRegExp|escapeRegex|escapeRegexp|escapeStringRegexp|"
    r"escapeRegExpString|RegExp\.escape)\s*\(")
_RE_ESCAPE_HELPER = re.compile(r"\bre\.escape\s*\(")

# re.<func> calls whose first argument is the regex pattern — the same
# function set REDOS001 already uses for its _REDOS_CONTEXT["py"].
_REDOS_PY_FUNCS = r"\bre\.(compile|match|search|fullmatch|findall|sub)"


def rule_REDOS002(ctx):
    """new RegExp() constructed from user input (JS/TS); re.compile() etc. (Python)."""
    out = []
    if ctx.lang == "py":
        for i, line in enumerate(ctx.lines, 1):
            m = re.search(_REDOS_PY_FUNCS + r"\s*\(", line)
            if not m:
                continue
            args = call_args(line, _REDOS_PY_FUNCS)
            if args is None:
                continue
            first = _first_arg(args)
            if first is None:
                continue
            f = first.strip()
            if not f:
                continue
            # A literal pattern is always clean — but is_string_literal()
            # is fooled by concatenation, so use the strict check. An
            # f-string (f"...{x}...") is not a single literal either:
            # is_single_string_literal() leaves its `f` prefix behind.
            # Raw/bytes literals (r"...", rb'...') are plain literals too,
            # but their prefix also defeats that check — and the `{n,m}`
            # quantifiers inside them would then trip the `{` dynamic
            # check below. Strip a non-f prefix before testing.
            lit = re.sub(r"^[rRbBuU]{1,2}(?=[\"'])", "", f)
            if is_single_string_literal(lit):
                continue
            if _RE_ESCAPE_HELPER.search(f):
                continue  # re.escape()-wrapped: the safe idiom
            taint_var, taint_src = ctx.flow(f)
            # f-string interpolation ({...}), %-formatting (%s) and
            # .format() placeholders are all `{...}` in the raw text, so
            # one `{` check covers them. (A tainted argument still fires
            # through ctx.flow above, placeholder or not.)
            dynamic = (
                taint_var is not None or taint_src is not None
                or re.search(r"\+\s*['\"`]|['\"`]\s*\+|\{|%[sd]", f)
                is not None
            )
            if not dynamic:
                continue
            out.append(ctx.hit(
                "REDOS002", "high", "RegExp built from user input", i,
                "Building a regular expression out of request data hands the "
                "attacker control of a program that runs against server-side "
                "strings: a crafted pattern can cause catastrophic backtracking "
                "(ReDoS) or match far more than intended.",
                "Validate the input against an allowlist, or escape it with "
                "re.escape() before passing it to re.compile() / re.search() "
                "and friends.",
                taint=_taint_note(taint_var, taint_src, f"re.{m.group(1)}()")))
        return out
    for i, line in enumerate(ctx.lines, 1):
        m = re.search(r"\bnew\s+RegExp\s*\(", line)
        if not m:
            continue
        args = call_args(line, r"\bnew\s+RegExp")
        if args is None:
            continue
        first = _first_arg(args)
        if first is None:
            continue
        f = first.strip()
        if not f:
            continue
        # A literal pattern is always clean — but is_string_literal() is
        # fooled by concatenation ('"a" + x + "b"' starts and ends with a
        # quote) and by template literals, so use the strict check and
        # reject interpolation explicitly.
        if is_single_string_literal(f) and "${" not in f:
            continue
        if _ESCAPE_REGEXP_HELPERS.search(f):
            continue  # escapeRegExp-wrapped: the safe idiom
        taint_var, taint_src = ctx.flow(f)
        dynamic = (
            taint_var is not None or taint_src is not None
            or re.search(r"\+\s*['\"`]|['\"`]\s*\+|\$\{", f) is not None
        )
        if not dynamic:
            continue
        out.append(ctx.hit(
            "REDOS002", "high", "RegExp built from user input", i,
            "Building a regular expression out of request data hands the "
            "attacker control of a program that runs against server-side "
            "strings: a crafted pattern can cause catastrophic backtracking "
            "(ReDoS) or match far more than intended.",
            "Validate the input against an allowlist, or escape it with an "
            "escapeRegExp helper before passing it to new RegExp().",
            taint=_taint_note(taint_var, taint_src, "new RegExp()")))
    return out


# ---------------------------------------------------------------------------
# JWT002 — JWT 'none' algorithm / weak secret accepted
# ---------------------------------------------------------------------------

def rule_JWT002(ctx):
    """JWT verification weakened: alg=none allowed or a trivial secret."""
    out = []
    none_pat = re.compile(
        r"(?i)algorithms?\s*[:=]\s*\[[^\]]*['\"]none['\"]")
    weak_pat = re.compile(
        r"(?i)\bjwt(?:\.|::)(verify|decode|sign|encode)\b[^\n]*"
        r"['\"](secret|changeme|password|123456|key)['\"]")
    verify_off = re.compile(
        r"['\"]verify_signature['\"]\s*:\s*False")
    for i, line in enumerate(ctx.lines, 1):
        if none_pat.search(line) or weak_pat.search(line) \
                or verify_off.search(line):
            out.append(ctx.hit(
                "JWT002", "high",
                "JWT 'none' algorithm or weak secret accepted", i,
                "Allowing the 'none' algorithm, disabling signature "
                "verification, or signing with a guessable secret "
                "('secret', 'changeme') lets anyone forge tokens for any "
                "user — full authentication bypass.",
                "Pin algorithms to ['HS256'] (or your RS256), remove "
                "'none', keep verification on, and use a long random "
                "secret from the environment / a KMS."))
    return out


# ---------------------------------------------------------------------------
# TLS002 — weak / outdated TLS protocol versions
# ---------------------------------------------------------------------------

def rule_TLS002(ctx):
    """Outdated TLS protocol versions pinned or negotiated."""
    pats = {
        "js": [r"minVersion\s*:\s*['\"](TLSv1|TLSv1\.1|SSLv3)['\"]",
               r"secureProtocol\s*:\s*['\"](SSLv3|TLSv1)(_method)?['\"]"],
        "py": [r"PROTOCOL_(SSLv2|SSLv3|TLSv1|TLSv1_1)\b",
               r"ssl\.wrap_socket\s*\(",
               r"minimum_version\s*=\s*ssl\.TLSVersion\.TLSv1\b"],
        "go": [r"MinVersion\s*:\s*tls\.VersionTLS1[01]\b",
               r"MaxVersion\s*:\s*tls\.VersionTLS1[01]\b"],
        "php": [r"(?i)\bsslv3\b", r"(?i)\btlsv1\.0\b",
                r"STREAM_CRYPTO_METHOD_(SSLv|TLSv1_0)"],
    }
    return regex_rule(
        ctx, "TLS002", "medium", "Weak/outdated TLS version allowed", pats,
        "TLS 1.0/1.1 and SSLv3 are broken (BEAST, POODLE) and rejected by "
        "modern browsers and compliance regimes — pinning them downgrades "
        "every connection.",
        "Require TLS 1.2+ (prefer 1.3): ssl.PROTOCOL_TLS_CLIENT / "
        "MinVersion: tls.VersionTLS12 / minVersion: 'TLSv1.2'.")


# ---------------------------------------------------------------------------
# CRY005 — ECB mode / zero or static IV beyond CRY004's literal patterns
# ---------------------------------------------------------------------------

# Go zero-IV shapes: a zero slice assigned to a variable, later filled from
# crypto/rand (io.ReadFull(rand.Reader, iv) / rand.Read(iv)), and the CBC
# call sites that consume an IV.
_CRY005_GO_ZERO_IV_ASSIGN = re.compile(
    r"^\s*(?:var\s+)?([A-Za-z_]\w*)\s*(?::=|=)\s*make\s*\(\s*\[\]byte\s*,")
_CRY005_GO_RAND_FILL = re.compile(
    r"(?:io\.ReadFull\s*\(\s*rand\.Reader\s*,|rand\.Read\s*\()"
    r"\s*([A-Za-z_]\w*)")
_CRY005_GO_CBC_CALL = re.compile(r"NewCBC(Encrypter|Decrypter)\s*\(")
_CRY005_GO_CBC_IV_ARG = re.compile(
    r"NewCBC(Encrypter|Decrypter)\s*\(\s*[^,]+,\s*([A-Za-z_]\w*)")
_CRY005_GO_INLINE_ZERO_IV = re.compile(
    r"NewCBC(Encrypter|Decrypter)\s*\([^)]*make\s*\(\s*\[\]byte\s*,")
_CRY005_GO_DES_CALL = re.compile(
    r"\bdes\.(NewCipher|NewTripleDESCipher)\s*\(")


def _rule_CRY005_go(ctx):
    """Go: zero IV into CBC, or DES cipher use (CRY003's des.NewCipher
    is also flagged here so the port's DES coverage is explicit)."""
    why = ("ECB encrypts identical plaintext blocks identically (the famous "
           "ECB penguin), and a zero or fixed IV destroys CBC/GCM "
           "confidentiality the same way a hardcoded one does.")
    fix = ("Generate a fresh random IV per message with "
           "io.ReadFull(rand.Reader, iv) (crypto/rand), or use AES-GCM "
           "(cipher.NewGCM) which handles nonces for you. Never encrypt "
           "with DES.")
    zero_iv_vars = set()
    filled_vars = set()
    for line in ctx.lines:
        m = _CRY005_GO_ZERO_IV_ASSIGN.search(line)
        if m:
            zero_iv_vars.add(m.group(1))
        m = _CRY005_GO_RAND_FILL.search(line)
        if m:
            filled_vars.add(m.group(1))
    unsafe_iv = zero_iv_vars - filled_vars
    findings = []
    for i, line in enumerate(ctx.lines, 1):
        if _CRY005_GO_DES_CALL.search(line):
            findings.append(ctx.hit(
                "CRY005", "medium", "ECB mode or zero/static IV", i, why, fix))
            continue
        if not _CRY005_GO_CBC_CALL.search(line):
            continue
        # The call may span lines; check this line and the next.
        window = line
        if i < len(ctx.lines):
            window += "\n" + ctx.lines[i]
        if _CRY005_GO_INLINE_ZERO_IV.search(window):
            findings.append(ctx.hit(
                "CRY005", "medium", "ECB mode or zero/static IV", i, why, fix))
            continue
        m = _CRY005_GO_CBC_IV_ARG.search(window)
        if m and m.group(2) in unsafe_iv:
            findings.append(ctx.hit(
                "CRY005", "medium", "ECB mode or zero/static IV", i, why, fix))
    return findings


def rule_CRY005(ctx):
    """ECB mode, or a zero/derived-static IV feeding a cipher."""
    if ctx.lang == "go":
        return _rule_CRY005_go(ctx)
    pats = {
        "js": [r"(?i)createCipheriv\s*\(\s*['\"][^'\"]*-ecb['\"]",
               r"createCipheriv\s*\([^;)]*Buffer\.alloc\s*\(",
               r"(?i)\biv\s*[:=]\s*Buffer\.alloc\s*\("],
        "py": [r"MODE_ECB\b",  # loophole: skip=CRY005
               r"(?i)\biv\s*=\s*bytes\s*\(\s*\d+\s*\)",
               r"(?i)\biv\s*=\s*b['\"]0+['\"]"],
        "php": [r"(?i)['\"][a-z0-9-]*-ecb['\"]",
                r"(?i)openssl_encrypt\s*\([^)]*['\"][^'\"]*ecb['\"]",
                r"(?i)\$iv\s*=\s*str_repeat\s*\("],
    }
    return regex_rule(
        ctx, "CRY005", "medium", "ECB mode or zero/static IV", pats,
        "ECB encrypts identical plaintext blocks identically (the famous "
        "ECB penguin), and a zero or fixed IV destroys CBC/GCM "
        "confidentiality the same way a hardcoded one does.",
        "Use AES-256-GCM with a fresh random IV per message "
        "(crypto.randomBytes / os.urandom), stored beside the "
        "ciphertext.")


# ---------------------------------------------------------------------------
# LOG — sensitive data written to logs
# ---------------------------------------------------------------------------

_LOG_SINKS = {
    "js": re.compile(r"console\.(log|info|debug|warn|error)\s*\(|"
                     r"\blogger\.\w+\s*\("),
    "py": re.compile(r"\bprint\s*\(|\blogging\.\w+\s*\(|"
                     r"\blogger\.\w+\s*\("),
    "go": re.compile(r"\blog\.(Print|Printf|Println|Fatal|Fatalf)\s*\(|"
                     r"\bfmt\.(Print|Printf|Println)\s*\("),
    "php": re.compile(r"\berror_log\s*\(|\bvar_dump\s*\(|"
                      r"\bprint_r\s*\("),
}
_LOG_SENSITIVE = re.compile(
    r"(?i)(?<![\w])(password|passwd|pwd|token|secret|api[_-]?key|"
    r"apikey|authorization|credential|private[_-]?key)(?![\w])")  # loophole: skip=SEC005


def _strip_strings(line):
    """Line with quoted-literal contents removed (code left behind)."""
    out = []
    i = 0
    in_str = None
    while i < len(line):
        ch = line[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
                out.append(ch)
        elif ch in "\"'`":
            in_str = ch
            out.append(ch)
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _interpolated(line):
    """Names interpolated into template/f-strings on the line."""
    names = re.findall(r"\$\{\s*([A-Za-z_$][\w$.]*)", line)
    names += re.findall(r"\{\s*([A-Za-z_][\w.]*)\s*\}", line)
    return " ".join(names)


def rule_LOG001(ctx):
    """Passwords / tokens / secrets passed to logging calls."""
    out = []
    sink = _LOG_SINKS[ctx.lang]
    for i, line in enumerate(ctx.lines, 1):
        if not sink.search(line):
            continue
        code = _strip_strings(line)
        if _LOG_SENSITIVE.search(code) \
                or _LOG_SENSITIVE.search(_interpolated(line)):
            out.append(ctx.hit(
                "LOG001", "medium", "Sensitive data written to logs", i,
                "Logs are copied everywhere — aggregators, backups, "
                "support tickets — and rarely encrypted. Passwords and "
                "tokens in logs become standing credentials for anyone "
                "with log access.",
                "Never log secrets or full tokens/passwords. Log "
                "redacted values (user id, token fingerprint) instead."))
    return out


# ---------------------------------------------------------------------------
# LDAP — LDAP injection
# ---------------------------------------------------------------------------

_LDAP_SINKS = {
    "js": r"\.search\s*\(",
    "py": r"\.(search_s|search_ext_s|search|search_ext)\s*\(",
    "php": r"\bldap_search\s*\(|\bldap_list\s*\(|\bldap_read\s*\(",
}

# A bare ".search(" only counts as an LDAP sink when the file actually
# uses an LDAP library (otherwise it matches re.search() and friends).
_LDAP_GATE = re.compile(
    r"(^\s*import\s+ldap|^\s*from\s+ldap|ldap\.initialize|import\s+ldap3|"
    r"require\s*\(\s*['\"][^'\"]*ldap|from\s+['\"][^'\"]*ldap)",
    re.MULTILINE)


def rule_LDAP001(ctx):
    """LDAP filter/DN built from unescaped user input."""
    out = []
    sink = _LDAP_SINKS.get(ctx.lang)
    if not sink:
        return out
    gated = _LDAP_GATE.search("\n".join(ctx.lines)) is not None
    for i, line in enumerate(ctx.lines, 1):
        m = re.search(sink, line)
        if not m:
            continue
        if ctx.lang in ("js", "py") and not gated \
                and not re.search(r"search_(s|ext)\s*\(", line):
            continue  # generic .search( without any LDAP library in play
        region = line[m.start():]
        if ctx.lang == "js":
            region = line
            if not re.search(r"filter\s*[:=]", line):
                continue
        args = call_args(line, sink) or region
        if is_string_literal(_first_arg(args)):
            continue  # static filter: safe
        taint_var, taint_src = ctx.flow(args, i)
        dynamic = (taint_var or taint_src
                   or re.search(r"\$\{|['\"]\s*\+|\+\s*['\"]|%\s*\(|"
                                r"f['\"]|\.\s*\$", args))
        if dynamic:
            out.append(ctx.hit(
                "LDAP001", "high", "LDAP injection via unescaped input",
                i,
                "Building LDAP filters from raw input lets attackers "
                "inject wildcards and boolean clauses ((|(uid=*))) to "
                "enumerate the directory or bypass authentication.",
                "Escape filter values (ldap.filter.escape_filter_chars "
                "/ RFC 4515 escaping) and DN components; never concat "
                "raw input into a filter.",
                taint=_taint_note(taint_var, taint_src, "ldap_search")))
    return out


# ---------------------------------------------------------------------------
# HDR — missing security headers (app-level heuristic)
# ---------------------------------------------------------------------------

_HDR_MARKERS = re.compile(
    r"(?i)(helmet|Content-Security-Policy|X-Frame-Options|"
    r"X-Content-Type-Options|Strict-Transport-Security|talisman|"
    r"(?<![A-Za-z0-9_])secure\.New\s*\()")


def rule_HDR001(ctx):
    """Web app with no security-header protection anywhere in the file."""
    text = "\n".join(ctx.lines)
    if _HDR_MARKERS.search(text):
        return []
    out = []
    if ctx.lang == "js":
        if not re.search(r"express\s*\(|require\s*\(\s*['\"]express", text):
            return out
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"\bexpress\s*\(\s*\)", line):
                out.append(ctx.hit(
                    "HDR001", "medium",
                    "No security headers configured (Express)", i,
                    "No helmet and no manual Content-Security-Policy / "
                    "X-Frame-Options / HSTS headers anywhere in the file "
                    "— the app misses the baseline browser protections "
                    "against clickjacking and MIME sniffing. (Heuristic.)",
                    "Add helmet (app.use(helmet())) or set CSP, "
                    "X-Frame-Options, X-Content-Type-Options and HSTS "
                    "headers in middleware."))
                break
    elif ctx.lang == "py":
        if not re.search(r"Flask\s*\(", text):
            return out
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"Flask\s*\(", line):
                out.append(ctx.hit(
                    "HDR001", "medium",
                    "No security headers configured (Flask)", i,
                    "No Content-Security-Policy / X-Frame-Options (or "
                    "flask-talisman) anywhere in the file — the app "
                    "misses the baseline browser protections against "
                    "clickjacking and MIME sniffing. (Heuristic.)",
                    "Add an @app.after_request hook setting CSP, "
                    "X-Frame-Options, X-Content-Type-Options and HSTS — "
                    "or use flask-talisman."))
                break
    elif ctx.lang == "go":
        if not re.search(r"ListenAndServe(TLS)?\s*\(|ServeTLS\s*\(|http\.Server\s*\{|"
                         r"http\.HandleFunc\s*\(|(?:http|mux)\.Handle\s*\(|"
                         r"mux\.NewRouter\s*\(|http\.NewServeMux\s*\(", text):
            return out
        # Report once, at the server setup line (ListenAndServe /
        # http.Server); fall back to the first handler registration.
        setup_re = re.compile(r"ListenAndServe(TLS)?\s*\(|ServeTLS\s*\(|http\.Server\s*\{")
        reg_re = re.compile(r"http\.HandleFunc\s*\(|(?:http|mux)\.Handle\s*\(|"
                            r"mux\.NewRouter\s*\(|http\.NewServeMux\s*\(")
        target = None
        for i, line in enumerate(ctx.lines, 1):
            if setup_re.search(line):
                target = i
                break
        if target is None:
            for i, line in enumerate(ctx.lines, 1):
                if reg_re.search(line):
                    target = i
                    break
        if target is not None:
            out.append(ctx.hit(
                "HDR001", "medium",
                "No security headers configured (Go net/http)", target,
                "No Content-Security-Policy / X-Frame-Options / "
                "X-Content-Type-Options / HSTS headers (or a headers "
                "middleware) anywhere in the file — the Go service "
                "misses the baseline browser protections against "
                "clickjacking and MIME sniffing. Go sets none of "
                "these by default. (Heuristic.)",
                "Wrap handlers in middleware setting CSP, "
                "X-Frame-Options, X-Content-Type-Options and HSTS — "
                "or use github.com/unrolled/secure."))
    return out


# ---------------------------------------------------------------------------
# SSTI — server-side template injection
# ---------------------------------------------------------------------------

def _dynamic_arg(ctx, args, lineno=None):
    """True when the FIRST call argument is not a plain literal: tainted,
    concatenated, interpolated or a bare variable/expression. (Only the
    first argument is judged — later arguments are usually data.)"""
    if args is None:
        return False
    first = _first_arg(args).strip()
    if is_string_literal(first):
        return False
    taint_var, taint_src = ctx.flow(first, lineno)
    if taint_var or taint_src:
        return True
    return bool(re.search(r"\+\s*['\"]|['\"]\s*\+|\$\{|%\s*\(|\.\s*\$",
                          first)
                or re.match(r"f['\"]", first))


_SSTI_SINKS = {
    "js": [r"\bejs\.(?:render|compile)", r"\bpug\.(?:render|compile)",
           r"\bnunjucks\.renderString", r"\bHandlebars\.compile",
           r"_\.template"],
    "php": [r"->\s*createTemplate", r"Blade::render"],
}

_SSTI_WHY = ("Template engines execute the expressions inside the "
             "template string itself. When user input becomes the "
             "template — instead of data passed to a fixed one — "
             "attackers inject {{ }} / <% %> payloads that evaluate on "
             "the server: full remote code execution.")
_SSTI_FIX = ("Render only fixed, developer-written templates and pass "
             "user input as context data. If users need markup, use a "
             "plain-text or sandboxed renderer, never the raw engine.")


def rule_SSTI001(ctx):
    """User input rendered AS a template (SSTI)."""
    out = []
    if ctx.lang == "py":
        text = "\n".join(ctx.lines)
        if "jinja2" not in text and "render_template_string" not in text:
            return out
        sinks = [r"render_template_string", r"\bTemplate"]
    elif ctx.lang == "go":
        text = "\n".join(ctx.lines)
        if "text/template" not in text and "html/template" not in text:
            return out
        for i, line in enumerate(ctx.lines, 1):
            if not re.search(r"(?:\b\w*[Tt]emplate\w*|\btmpl\b|\btpl\b|\bt)"
                             r"\s*\.\s*Parse\s*\("
                             r"|\.New\s*\([^)]*\)\s*\.Parse\s*\(", line):
                continue
            if _dynamic_arg(ctx, call_args(line, r"\.Parse"), i):
                out.append(ctx.hit(
                    "SSTI001", "high",
                    "Server-side template injection (input parsed as "
                    "template)", i, _SSTI_WHY, _SSTI_FIX))
        return out
    else:
        sinks = _SSTI_SINKS[ctx.lang]
    for i, line in enumerate(ctx.lines, 1):
        for pat in sinks:
            args = call_args(line, pat)
            if args is not None and _dynamic_arg(ctx, args, i):
                out.append(ctx.hit(
                    "SSTI001", "high",
                    "Server-side template injection (input used as "
                    "template)", i, _SSTI_WHY, _SSTI_FIX))
                break
    return out


# ---------------------------------------------------------------------------
# COOKIE — session cookies without HttpOnly / Secure
# ---------------------------------------------------------------------------

_COOKIE_WHY = ("Cookies without HttpOnly are readable from JavaScript, "
               "so any XSS becomes session theft; without Secure they "
               "also travel over plain HTTP. Several frameworks default "
               "HttpOnly OFF for hand-set cookies.")
_COOKIE_FIX = ("Set HttpOnly, Secure and SameSite on session cookies: "
               "res.cookie(..., { httpOnly: true, secure: true, "
               "sameSite: 'lax' }) / set_cookie(..., httponly=True, "
               "secure=True, samesite='Lax') / setcookie(..., "
               "['httponly' => true, 'secure' => true, "
               "'samesite' => 'Lax']).")


def rule_COOKIE001(ctx):
    """Cookies set without HttpOnly / Secure (explicit off, or not mentioned)."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        low = line.lower()
        if ctx.lang == "py" and re.search(
                r"\b(SESSION|CSRF)_COOKIE_(HTTPONLY|SECURE)\s*=\s*False",
                line):
            out.append(ctx.hit(
                "COOKIE001", "medium",
                "Session cookie flag disabled in settings", i,
                _COOKIE_WHY, _COOKIE_FIX))
            continue
        if re.search(r"(?i)httponly['\"]?\s*(?::|=>|=)\s*false", line):
            out.append(ctx.hit(
                "COOKIE001", "medium", "Cookie HttpOnly explicitly off",
                i, _COOKIE_WHY, _COOKIE_FIX))
            continue
        heuristic = False
        if ctx.lang == "js":
            heuristic = bool(
                re.search(r"\.cookie\s*\(", line)
                or re.search(r"setHeader\s*\(\s*['\"]Set-Cookie", line))
        elif ctx.lang == "py":
            heuristic = bool(re.search(r"\.set_cookie\s*\(", line))
        elif ctx.lang == "php":
            heuristic = bool(re.search(r"\bset(raw)?cookie\s*\(", line))
        if heuristic and re.search(
                r"(?i)secure['\"]?\s*(?::|=>|=)\s*false", line):
            out.append(ctx.hit(
                "COOKIE001", "medium", "Cookie Secure explicitly off",
                i, _COOKIE_WHY, _COOKIE_FIX))
            continue
        if heuristic and "httponly" not in low:
            out.append(ctx.hit(
                "COOKIE001", "medium",
                "Cookie set without HttpOnly flag", i,
                _COOKIE_WHY + " (Heuristic: options set on a following "
                "line are not seen by this check.)", _COOKIE_FIX))
    return out


# ---------------------------------------------------------------------------
# RAND004 — weak randomness (PHP)
# ---------------------------------------------------------------------------

def rule_RAND004(ctx):
    """rand()/mt_rand()/uniqid() used for security-sensitive values (PHP)."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if not re.search(r"\b(rand|mt_rand|uniqid|lcg_value|array_rand|"
                         r"str_shuffle)\s*\(", line):
            continue
        context = line if i == 1 else ctx.lines[i - 2] + "\n" + line
        if not re.search(r"(?i)(token|secret|password|passwd|key|nonce|"
                         r"otp|session|uuid|captcha|salt)", context):
            continue
        out.append(ctx.hit(
            "RAND004", "medium",
            "Weak PHP randomness for security-sensitive value", i,
            "rand()/mt_rand() are seeded PRNGs and uniqid() is just the "
            "microsecond clock — tokens, OTPs and reset codes built on "
            "them can be predicted or brute-forced.",
            "Use the CSPRNG: random_bytes() / random_int() — e.g. "
            "bin2hex(random_bytes(32)) for tokens."))
    return out


# ---------------------------------------------------------------------------
# TLS003 — certificate validation off via CERT_NONE & friends
# ---------------------------------------------------------------------------

def rule_TLS003(ctx):
    """Cert validation disabled via CERT_NONE / unverified context /
    VERIFYHOST=0 / NODE_TLS_REJECT_UNAUTHORIZED=0 (TLS001's siblings)."""
    pats = {
        "js": [r"process\.env\.NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*"
               r"['\"]?0['\"]?",
               r"strictSSL\s*:\s*false"],
        "py": [r"ssl\.CERT_NONE\b", r"_create_unverified_context\s*\(",
               r"check_hostname\s*=\s*False"],
        "php": [r"(?i)CURLOPT_SSL_VERIFYHOST\s*,\s*(0|false)\b",
                r"['\"]verify['\"]\s*=>\s*false"],
    }
    return regex_rule(
        ctx, "TLS003", "high",
        "TLS certificate validation disabled (CERT_NONE / unverified)",
        pats,
        "CERT_NONE, unverified SSL contexts, VERIFYHOST=0 and friends "
        "switch off the check that proves you are talking to the real "
        "server — every HTTPS call becomes interceptable (MITM), the "
        "same hole as verify=False.",  # loophole: skip=TLS001
        "Validate certificates: use the default SSL context "
        "(CERT_REQUIRED + hostname checking), keep VERIFYPEER on and "
        "VERIFYHOST=2, and never ship NODE_TLS_REJECT_UNAUTHORIZED=0.")


# ---------------------------------------------------------------------------
# TLS004 — Go tls.Config with InsecureSkipVerify
# ---------------------------------------------------------------------------

def rule_TLS004(ctx):
    """Go tls.Config disables certificate verification."""
    pats = {
        "go": [r"InsecureSkipVerify\s*:\s*true"],
    }
    return regex_rule(
        ctx, "TLS004", "high", "Go TLS verification disabled (InsecureSkipVerify)", pats,
        "InsecureSkipVerify: true turns off certificate validation, so "
        "any man-in-the-middle can impersonate the server.",
        "Remove InsecureSkipVerify and configure proper root CAs instead.")


# ---------------------------------------------------------------------------
# CORS002 — reflected Origin / credentials combined with wildcard
# ---------------------------------------------------------------------------

_CORS_REFLECT = {
    "js": r"Access-Control-Allow-Origin['\"]?\s*\]?\s*[,=:]\s*[^;\n]*"
          r"req\.(headers\.origin|get\s*\(|header\s*\()",
    "py": r"Access-Control-Allow-Origin['\"]?\s*\]?\s*[,=:]\s*[^;\n]*"
          r"request\.(headers|get_header)",
    "go": r"Access-Control-Allow-Origin[\"']?\s*[,;:=]\s*[^;\n]*"
          r"\.Header\.Get\(\"Origin\"\)",
    "php": r"Access-Control-Allow-Origin[^;\n]*"
           r"\$_SERVER\[['\"]HTTP_ORIGIN['\"]\]",
}

_CORS_CRED = {
    "js": r"credentials\s*:\s*true",
    "py": r"(?i)(supports_credentials\s*=\s*True|allow_credentials\s*=\s*"
          r"True|CORS_ALLOW_CREDENTIALS\s*=\s*True)",
    "go": r"AllowCredentials\s*:\s*true",
    "php": r"(?i)Access-Control-Allow-Credentials['\"]?\s*:\s*true",
}

_CORS_WILD = {
    "js": r"(origin\s*:\s*['\"]\*['\"]|Access-Control-Allow-Origin"
          r"['\"]?\s*\]?\s*[,=:]\s*['\"]\*['\"])",
    "py": r"(allow_origins\s*=\s*\[[^\]]*\*|origins\s*=\s*['\"]\*['\"]|"
          r"CORS_ALLOW_ALL_ORIGINS\s*=\s*True)",
    "go": r"(AllowedOrigins\s*:\s*\[\]string\{\s*\"\*\"|"
          r"Access-Control-Allow-Origin[\"']?\s*[:=]\s*[\"']\*)",
    "php": r"Access-Control-Allow-Origin:\s*\*",
}

_CORS002_WHY = ("Reflecting any Origin — or combining credentials with "
                "a wildcard origin — lets ANY website make credentialed "
                "cross-origin requests with the victim's session and "
                "read the responses: cross-site data theft, worse than "
                "a plain wildcard (CORS001).")
_CORS002_FIX = ("Allowlist exact trusted origins and echo back only "
                "those; never reflect arbitrary Origin values, and "
                "never combine credentials with '*'.")


def rule_CORS002(ctx):
    """CORS that reflects any Origin, or credentials + wildcard origin."""
    out = []
    reflect = re.compile(_CORS_REFLECT[ctx.lang])
    hit_lines = set()
    for i, line in enumerate(ctx.lines, 1):
        if reflect.search(line):
            hit_lines.add(i)
            out.append(ctx.hit(
                "CORS002", "high",
                "CORS: request Origin reflected to any site", i,
                _CORS002_WHY, _CORS002_FIX))
    text = "\n".join(ctx.lines)
    cred = re.search(_CORS_CRED[ctx.lang], text)
    wild = re.search(_CORS_WILD[ctx.lang], text)
    if cred and wild:
        for i, line in enumerate(ctx.lines, 1):
            if i not in hit_lines and re.search(_CORS_CRED[ctx.lang],
                                                line):
                out.append(ctx.hit(
                    "CORS002", "high",
                    "CORS: credentials allowed with wildcard origin", i,
                    _CORS002_WHY, _CORS002_FIX))
                break
    return out


# ---------------------------------------------------------------------------
# CRLF — HTTP header injection / response splitting
# ---------------------------------------------------------------------------

def rule_CRLF001(ctx):
    """User-influenced value written into a response header."""
    out = []
    why = ("A value containing CR/LF written into a response header "
           "lets attackers inject whole new headers or split the "
           "response — session fixation, cache poisoning, and XSS via "
           "a forged Content-Type or Location.")
    fix = ("Strip or reject CR and LF in any value placed in a header, "
           "and validate values against an allowlist where they have a "
           "known shape (ids, tokens, filenames).")
    for i, line in enumerate(ctx.lines, 1):
        args = None
        if ctx.lang == "js":
            if re.search(r"\.(setHeader|writeHead)\s*\(", line):
                args = call_args(line, r"\.(?:setHeader|writeHead)")
        elif ctx.lang == "py":
            m = re.search(r"\.headers\s*\[[^\]]*\]\s*=\s*(.+)$", line)
            if m:
                args = m.group(1)
            elif re.search(r"\bset_header\s*\(", line):
                args = call_args(line, r"set_header")
        elif ctx.lang == "php":
            if re.search(r"\bheader\s*\(", line) \
                    and "Location:" not in line:
                args = call_args(line, r"\bheader")
        if args is None:
            continue
        if is_string_literal(args.strip().rstrip(";")):
            continue  # static value (e.g. a fixed CSP header): safe
        taint_var, taint_src = ctx.flow(args, i)
        dynamic = (taint_var or taint_src
                   or re.search(r"\+\s*['\"]|['\"]\s*\+|\.\s*\$|\$\{|"
                                r"%\s*\(|\bf['\"]", args))
        if dynamic:
            out.append(ctx.hit(
                "CRLF001", "medium",
                "HTTP header injection (value from user input)", i,
                why, fix,
                taint=_taint_note(taint_var, taint_src, "header")))
    return out


# ---------------------------------------------------------------------------
# CMP — secrets compared with == / === (timing side channel)
# ---------------------------------------------------------------------------

_CMP_SAFE = re.compile(
    r"(?i)(compare_digest|timingSafeEqual|hash_equals|"
    r"ConstantTimeCompare|secure_compare)")
_CMP_NAME = re.compile(
    r"(?i)(token|secret|password|passwd|api[_-]?key|apikey|signature|"
    r"hmac|digest|otp)")


def _operand_left(text):
    """The operand expression immediately left of a comparison operator."""
    text = text.rstrip()
    m = re.search(r"([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|"
                  r"\[[^\]]*\]|\([^()]*\))*)$", text)
    return m.group(1) if m else text[-24:]


def _operand_right(text):
    """The operand expression immediately right of a comparison operator."""
    text = text.lstrip()
    m = re.match(r"([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|"
                 r"\[[^\]]*\]|\([^()]*\))*)", text)
    return m.group(1) if m else text[:24]


def _is_literal_operand(op):
    op = op.strip()
    if not op:
        return True
    if op[0] in "\"'`" or op[0].isdigit():
        return True
    return re.match(r"(?i)(none|true|false|null|undefined|nil)\b",
                    op) is not None


def rule_CMP001(ctx):
    """Secret/token compared with == or === instead of constant-time."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if _CMP_SAFE.search(line):
            continue
        m = re.search(r"(?<![=!<>])={2,3}(?![=])", line)
        if not m:
            continue
        left = _operand_left(line[:m.start()])
        right = _operand_right(line[m.end():])
        if _is_literal_operand(left) or _is_literal_operand(right):
            continue  # constant check (== "", == null, == 0): not this
        if not (_CMP_NAME.search(left) or _CMP_NAME.search(right)):
            continue
        out.append(ctx.hit(
            "CMP001", "medium",
            "Secret compared with == (timing side channel)", i,
            "== / === returns on the first differing byte, leaking how "
            "much of a guess was right — over many requests an attacker "
            "recovers tokens and HMACs byte by byte. In PHP, loose == "
            "also invites type-juggling bypasses ('0e123' == '0').",
            "Compare in constant time: hmac.compare_digest (Python), "
            "crypto.timingSafeEqual (JS), hash_equals (PHP), "
            "subtle.ConstantTimeCompare (Go)."))
    return out


# ---------------------------------------------------------------------------
# REDIR002 — DOM open redirect (client-side)
# ---------------------------------------------------------------------------

def rule_REDIR002(ctx):
    """location assigned / navigated to a user-influenced URL (JS/TS)."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        hit = False
        m = re.search(r"(?<![\w$.])(?:window\.|document\.)?location"
                      r"(?:\.href)?\s*=\s*(.+)$", line)
        if m and not re.search(r"\b(const|let|var)\s+(window\.)?location"
                               r"\b", line):
            rhs = m.group(1).strip().rstrip(";")
            if not is_string_literal(rhs):
                taint_var, taint_src = ctx.flow(rhs, i)
                hit = bool(taint_var or taint_src
                           or re.search(r"\+|\$\{|`", rhs))
        if not hit:
            for pat in (r"location\.assign", r"location\.replace"):
                args = call_args(line, pat)
                if args is not None and _dynamic_arg(ctx, args, i):
                    hit = True
                    break
        if hit:
            out.append(ctx.hit(
                "REDIR002", "medium",
                "DOM open redirect (location set from input)", i,
                "Assigning location from URL parameters or other input "
                "(location.search, document.referrer, postMessage data) "
                "sends victims to attacker sites from your trusted "
                "origin — phishing and OAuth token theft. (Server-side "
                "redirects are REDIR001.)",
                "Only navigate to allowlisted local paths: parse the "
                "target, require same-origin and a path starting with "
                "a single '/'."))
    return out


# ---------------------------------------------------------------------------
# XXE002 — libxmljs entity expansion (JS/TS)
# ---------------------------------------------------------------------------

def rule_XXE002(ctx):
    """libxmljs parsing with DTD loading / entity expansion enabled."""
    pats = {"js": [r"\bnoent\s*:\s*true", r"\bdtdload\s*:\s*true",
                   r"\bnonet\s*:\s*false"]}
    return regex_rule(
        ctx, "XXE002", "high",
        "XXE: libxmljs entity expansion enabled (noent/dtdload)", pats,
        "The libxmljs options noent/dtdload (or nonet off) switch on "
        "DTD loading and entity substitution — the two switches that "
        "turn an XML parser into an XXE file-reading / SSRF weapon "
        "(the JS sibling of XXE001).",
        "Parse with noent: false, dtdload: false, nonet: true — or "
        "use a parser that never resolves external entities.")


# ---------------------------------------------------------------------------
# XSS005 — framework HTML-injection sinks beyond innerHTML (JS), plus Go
# html/template escaping bypass via template.HTML, and text/template
# rendered into HTTP responses (no escaping at all)
# ---------------------------------------------------------------------------

def rule_XSS005(ctx):
    """insertAdjacentHTML, Vue v-html, Angular bypassSecurityTrust* (js);
    template.HTML() on dynamic values, and text/template executed into
    an http.ResponseWriter (go)."""
    out = []
    if ctx.lang == "go":
        go_why = ("template.HTML marks a string as trusted HTML, "
                  "switching off html/template's automatic escaping. "
                  "Anything user-controlled flowing into it is "
                  "stored/reflected XSS — the same hole as innerHTML "
                  "(XSS001) through a Go door.")
        go_fix = ("Pass the value to the template as plain data and let "
                  "html/template escape it; only wrap strings you fully "
                  "control in template.HTML, or sanitize with bluemonday "
                  "first.")
        for i, line in enumerate(ctx.lines, 1):
            args = call_args(line, r"template\.HTML")
            if args is None:
                continue
            if is_single_string_literal(args):
                continue  # static HTML string: safe
            taint_var, taint_src = ctx.flow(args, i)
            out.append(ctx.hit(
                "XSS005", "high",
                "Dynamic content via template.HTML (escaping bypass)", i,
                go_why, go_fix,
                taint=_taint_note(taint_var, taint_src, "template.HTML")))
        # text/template executed into an HTTP response: unlike
        # html/template it performs no contextual escaping at all, so
        # any user-controlled value in the template data lands in the
        # page raw. Only flag when the file imports text/template AND
        # the template is executed into an http.ResponseWriter;
        # rendering plain text (email, config) into another writer
        # stays clean. Template variables are tracked back to the
        # text/template package so an html/template variable in a
        # file that also imports text/template is not flagged.
        text = "\n".join(ctx.lines)
        if '"text/template"' in text and "http.ResponseWriter" in text:
            writers = set(re.findall(
                r"(\w+)\s+http\.ResponseWriter", text))
            pkg = "template"
            for line in ctx.lines:
                m = re.search(r"(\w+)\s+\"text/template\"", line)
                if m:
                    pkg = m.group(1)
                    break
            tmpls = set()
            for line in ctx.lines:
                m = re.search(
                    r"(?:^|\s)(?:var\s+)?(\w+)\s*(?:,\s*\w+\s*)?[:=]\s*"
                    r".*\b" + re.escape(pkg) +
                    r"\.(?:New|Must|ParseFiles|ParseGlob|Parse)\s*\(",
                    line)
                if m:
                    tmpls.add(m.group(1))
            tt_why = ("text/template performs no contextual escaping "
                      "at all — unlike html/template, it writes values "
                      "into the page raw. Executing it into an "
                      "http.ResponseWriter means any user-controlled "
                      "value in the template data reaches the browser "
                      "unescaped: stored/reflected XSS.")
            tt_fix = ("Import html/template instead of text/template "
                      "for anything rendered as HTML. Keep text/template "
                      "only for plain-text output (emails, config "
                      "files) that never reaches a browser.")
            for i, line in enumerate(ctx.lines, 1):
                args = call_args(line, r"\.(?:Execute|ExecuteTemplate)")
                if args is None:
                    continue
                m = re.search(r"\.(?:Execute|ExecuteTemplate)\s*\(", line)
                recv = line[:m.start()].rstrip()
                last = re.search(r"(\w+)\s*$", recv)
                inline = re.search(r"\b" + re.escape(pkg) + r"\.",
                                   line[:m.start()])
                if last is None or (last.group(1) not in tmpls
                                    and not inline):
                    continue
                if _first_arg(args).strip() in writers:
                    out.append(ctx.hit(
                        "XSS005", "high",
                        "text/template executed into HTTP response "
                        "(no HTML escaping)", i, tt_why, tt_fix))
        return out
    why = ("These APIs inject raw HTML into the DOM, bypassing the "
           "framework's automatic escaping. With user-influenced "
           "content they are stored/reflected XSS — the same hole as "
           "innerHTML (XSS001) through a framework door.")
    fix = ("Render text through the framework's normal interpolation; "
           "if HTML is unavoidable, sanitize with DOMPurify first and "
           "treat bypassSecurityTrust* / v-html as code-review flags.")
    for i, line in enumerate(ctx.lines, 1):
        args = call_args(line, r"\.insertAdjacentHTML")
        if args is not None:
            rest = args.split(",", 1)[1] if "," in args else args
            if not is_string_literal(rest.strip()):
                out.append(ctx.hit(
                    "XSS005", "high",
                    "Dynamic HTML via insertAdjacentHTML", i, why, fix))
            continue
        if re.search(r"v-html\s*=", line):
            out.append(ctx.hit(
                "XSS005", "high", "Vue v-html (raw HTML rendering)", i,
                why, fix))
        elif re.search(r"bypassSecurityTrust\w*\s*\(", line):
            out.append(ctx.hit(
                "XSS005", "high",
                "Angular bypassSecurityTrust* (sanitizer disabled)", i,
                why, fix))
    return out


# ---------------------------------------------------------------------------
# DESER002 — jsonpickle / Node v8 deserialization
# ---------------------------------------------------------------------------

def rule_DESER002(ctx):
    """jsonpickle.decode (py) / v8.deserialize (js) on dynamic data."""  # loophole: skip=DESER002
    out = []
    why = ("jsonpickle reconstructs arbitrary Python objects from JSON "
           "tags, and Node's v8.deserialize runs the V8 serializer on "
           "attacker bytes with known gadget chains — both turn "
           "untrusted input into code execution (DESER001's extended "
           "family).")
    fix = ("Use plain json.loads() / JSON.parse() for untrusted data; "
           "never an object-reviving deserializer.")
    if ctx.lang == "py":
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"\bjsonpickle\.(decode|loads)\s*\(", line):
                out.append(ctx.hit(
                    "DESER002", "high",
                    "Unsafe deserialization (jsonpickle)", i, why, fix))
    elif ctx.lang == "js":
        for i, line in enumerate(ctx.lines, 1):
            args = call_args(line, r"\bv8\.deserialize")
            if args is not None \
                    and not is_string_literal(_first_arg(args)):
                out.append(ctx.hit(
                    "DESER002", "high",
                    "Unsafe deserialization (v8.deserialize)", i,
                    why, fix))
    return out


# ---------------------------------------------------------------------------
# Rule registry — 68 rules
# ---------------------------------------------------------------------------

RULES = [
    # id,       languages,        check function
    ("SEC001", ("js", "py", "go", "php"), rule_SEC001),
    ("SEC002", ("js", "py", "go", "php"), rule_SEC002),
    ("SEC003", ("js", "py", "go", "php"), rule_SEC003),
    ("SEC004", ("js", "py", "go", "php"), rule_SEC004),
    ("SEC005", ("js", "py", "go", "php"), rule_SEC005),
    ("SQLI001", ("js",), _sqli_js),
    ("SQLI002", ("py",), _sqli_py),
    ("SQLI003", ("go",), _sqli_go),
    ("SQLI004", ("php",), _sqli_php),
    ("SQLI005", ("ruby",), _sqli_ruby),
    ("XSS001", ("js",), rule_XSS001),
    ("XSS002", ("js",), rule_XSS002),
    ("XSS003", ("js",), rule_XSS003),
    ("XSS004", ("php",), rule_XSS004),
    ("CMD001", ("js",), rule_CMD001),
    ("CMD002", ("py",), rule_CMD002),
    ("CMD003", ("go",), rule_CMD003),
    ("CMD004", ("php",), rule_CMD004),
    ("CMD005", ("ruby",), rule_CMD005),
    ("PATH001", ("js", "py", "go", "php"), rule_PATH001),
    ("PATH002", ("js", "py", "go", "php"), rule_PATH002),
    ("PATH003", ("py",), rule_PATH003),
    ("RAND001", ("js",), rule_RAND001),
    ("RAND002", ("py",), rule_RAND002),
    ("RAND003", ("go",), rule_RAND003),
    ("RAND005", ("ruby",), rule_RAND005),
    ("CRY001", ("js", "py", "go", "php"), rule_CRY001),
    ("CRY002", ("js", "py", "go", "php"), rule_CRY002),
    ("CRY003", ("js", "py", "go", "php"), rule_CRY003),
    ("CRY004", ("js", "py", "go", "php"), rule_CRY004),
    ("EVAL001", ("js", "py", "go", "php", "ruby"), rule_EVAL001),
    ("EVAL002", ("js",), rule_EVAL002),
    ("EVAL003", ("php",), rule_EVAL003),
    ("SSRF001", ("js", "py", "go", "php"), rule_SSRF001),
    ("AUTH001", ("js", "py", "go"), rule_AUTH001),
    ("CORS001", ("js", "py", "go", "php"), rule_CORS001),
    ("JWT001", ("js", "py", "php"), rule_JWT001),
    ("TLS001", ("js", "py", "php"), rule_TLS001),
    ("DBG001", ("js", "py", "php"), rule_DBG001),
    ("ERR001", ("js", "py", "go", "php"), rule_ERR001),
    ("PROTO001", ("js",), rule_PROTO001),
    ("DESER001", ("js", "py", "php", "ruby"), rule_DESER001),
    ("NOSQL001", ("js", "py", "php"), rule_NOSQL001),
    ("XXE001", ("py", "php"), rule_XXE001),
    ("REDIR001", ("js", "py", "go", "php"), rule_REDIR001),
    ("ZIP001", ("js", "py", "php"), rule_ZIP001),
    ("CSRF001", ("js", "py"), rule_CSRF001),
    ("UPL001", ("js", "py", "php"), rule_UPL001),
    ("REDOS001", ("js", "py", "go", "php"), rule_REDOS001),
    ("REDOS002", ("js", "py"), rule_REDOS002),
    ("JWT002", ("js", "py", "php"), rule_JWT002),
    ("TLS002", ("js", "py", "go", "php"), rule_TLS002),
    ("CRY005", ("js", "py", "php", "go"), rule_CRY005),
    ("LOG001", ("js", "py", "go", "php"), rule_LOG001),
    ("LDAP001", ("js", "py", "php"), rule_LDAP001),
    ("HDR001", ("js", "py", "go"), rule_HDR001),
    ("SSTI001", ("js", "py", "go", "php"), rule_SSTI001),
    ("COOKIE001", ("js", "py", "php"), rule_COOKIE001),
    ("RAND004", ("php",), rule_RAND004),
    ("TLS003", ("js", "py", "php"), rule_TLS003),
    ("TLS004", ("go",), rule_TLS004),
    ("CORS002", ("js", "py", "go", "php"), rule_CORS002),
    ("CRLF001", ("js", "py", "php"), rule_CRLF001),
    ("CMP001", ("js", "py", "go", "php"), rule_CMP001),
    ("REDIR002", ("js",), rule_REDIR002),
    ("XXE002", ("js",), rule_XXE002),
    ("XSS005", ("js", "go"), rule_XSS005),
    ("DESER002", ("js", "py"), rule_DESER002),
]


# ---------------------------------------------------------------------------
# Rule metadata for `scan --explain`
#
# The rule functions are the single source of truth for their own
# metadata: each one passes its title, severity, why and fix to
# ctx.hit() or regex_rule(). The helpers below re-read those literals
# from this file's AST at runtime, so the text --explain prints can
# never drift from what a scan actually reports.
# ---------------------------------------------------------------------------

def _static_str(node, consts, local):
    """Best-effort static string for an AST node, else None.

    Handles plain literals, implicit concatenation, f-strings (with
    {expr} kept visible), names bound to string constants and
    "a" + "b" joins. Anything else returns None.
    """
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.JoinedStr):
        parts = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                parts.append(val.value)
            elif isinstance(val, ast.FormattedValue):
                parts.append("{" + ast.unparse(val.value) + "}")
            else:
                return None
        return "".join(parts)
    if isinstance(node, ast.Name):
        if node.id in local:
            return local[node.id]
        return consts.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _static_str(node.left, consts, local)
        right = _static_str(node.right, consts, local)
        if left is not None and right is not None:
            return left + right
        return None
    return None


class _RuleMetaVisitor(ast.NodeVisitor):
    """Collect (severity, title, why, fix) variants from one rule
    function, in source order. Nested function definitions are not
    descended into, so their locals cannot leak into the rule's own
    metadata. Local string assignments seen before a hit call are
    used to resolve names such as `why` and `fix`."""

    def __init__(self, consts, rule_id):
        self.consts = consts
        self.rule_id = rule_id
        self.local = {}
        self.variants = []

    def visit_FunctionDef(self, node):
        return

    def visit_AsyncFunctionDef(self, node):
        return

    def visit_Lambda(self, node):
        return

    def visit_Assign(self, node):
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            val = _static_str(node.value, self.consts, self.local)
            if val is not None:
                self.local[node.targets[0].id] = val
        self.generic_visit(node)

    def _arg(self, call, pos, name):
        for kw in call.keywords:
            if kw.arg == name:
                return kw.value
        if len(call.args) > pos:
            return call.args[pos]
        return None

    def _record(self, rule_id, severity, title, why, fix):
        if not (severity and title and why and fix):
            return
        variant = {"severity": severity, "title": title,
                   "why": why, "fix": fix}
        if variant not in self.variants:
            self.variants.append(variant)

    def visit_Call(self, node):
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "hit":
            rid = _static_str(self._arg(node, 0, "rule_id"),
                              self.consts, self.local)
            sev = _static_str(self._arg(node, 1, "severity"),
                              self.consts, self.local)
            title = _static_str(self._arg(node, 2, "title"),
                                self.consts, self.local)
            why = _static_str(self._arg(node, 4, "why"),
                              self.consts, self.local)
            fix = _static_str(self._arg(node, 5, "fix"),
                              self.consts, self.local)
            if rid == self.rule_id:
                self._record(rid, sev, title, why, fix)
        elif isinstance(func, ast.Name) and func.id == "regex_rule":
            rid = _static_str(self._arg(node, 1, "rule_id"),
                              self.consts, self.local)
            sev = _static_str(self._arg(node, 2, "severity"),
                              self.consts, self.local)
            title = _static_str(self._arg(node, 3, "title"),
                                self.consts, self.local)
            why = _static_str(self._arg(node, 5, "why"),
                              self.consts, self.local)
            fix = _static_str(self._arg(node, 6, "fix"),
                              self.consts, self.local)
            if rid == self.rule_id:
                self._record(rid, sev, title, why, fix)
        self.generic_visit(node)


_ALL_RULE_META = None


def _load_all_rule_meta():
    """Metadata variants for every rule in RULES, parsed once.

    Returns {rule_id: [{severity, title, why, fix}, ...]} in source
    order. The rule functions stay the single source of truth — the
    literals are re-read from this file's AST — but the file is parsed
    a single time and the result cached, so emitting SARIF (which needs
    all 68 rules, fired or not) stays fast. Returns {} when the file
    cannot be read.
    """
    global _ALL_RULE_META
    if _ALL_RULE_META is not None:
        return _ALL_RULE_META
    meta = {}
    try:
        with open(__file__, encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
    except OSError:
        _ALL_RULE_META = meta
        return meta
    consts = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name):
            val = _static_str(node.value, consts, {})
            if val is not None:
                consts[node.targets[0].id] = val
    funcs = {node.name: node for node in tree.body
             if isinstance(node, ast.FunctionDef)}
    for rule_id, _langs, func in RULES:
        node = funcs.get(func.__name__)
        if node is None:
            continue
        visitor = _RuleMetaVisitor(consts, rule_id)
        for stmt in node.body:
            visitor.visit(stmt)
        if visitor.variants:
            meta[rule_id] = visitor.variants
    _ALL_RULE_META = meta
    return meta


def _extract_rule_meta(func, rule_id):
    """Variants of one rule function, in source order.

    Returns a list of {severity, title, why, fix} dicts read from the
    ctx.hit() / regex_rule() calls inside the function, or [] when
    nothing could be extracted. Only hits for this rule's own ID are
    kept. Backed by the single-parse cache in _load_all_rule_meta().
    """
    return list(_load_all_rule_meta().get(rule_id, []))


def get_rule_info(rule_id):
    """Metadata for one rule ID, or None when the ID is unknown.

    Returns id, languages, severity (the first variant's severity),
    description (the rule function's docstring, or "") and variants,
    a list of {severity, title, why, fix} in source order.
    """
    rid = rule_id.strip().upper()
    for _rid, langs, func in RULES:
        if _rid != rid:
            continue
        doc = (func.__doc__ or "").strip()
        variants = _extract_rule_meta(func, rid)
        return {"id": rid, "languages": list(langs),
                "severity": variants[0]["severity"] if variants else "",
                "description": doc,
                "variants": variants}
    return None


def explain_rule(rule_id):
    """Print one rule's detail for `scan --explain`. Returns exit code."""
    info = get_rule_info(rule_id)
    if info is None:
        valid = [r for r, _, _ in RULES]
        close = difflib.get_close_matches(rule_id.strip().upper(), valid,
                                          n=3, cutoff=0.6)
        print(f"loophole: unknown rule '{rule_id}'", file=sys.stderr)
        if close:
            print(f"did you mean: {', '.join(close)}?", file=sys.stderr)
        print("run `loophole scan --rules` to list all rule IDs.",
              file=sys.stderr)
        return 2
    if not info["variants"]:
        print(f"loophole: no metadata found for rule {info['id']} "
              "(internal error)", file=sys.stderr)
        return 2
    print(info["id"])
    print(f"  Languages: {', '.join(info['languages'])}")
    print(f"  Severity: {info['severity']}")
    if info["description"]:
        print(f"  Description: {info['description']}")
    if len(info["variants"]) == 1:
        variant = info["variants"][0]
        print(f"  Title: {variant['title']}")
        print(f"  Why: {variant['why']}")
        print(f"  Fix: {variant['fix']}")
    else:
        for i, variant in enumerate(info["variants"], 1):
            print(f"  [{i}] {variant['title']} — {variant['severity']}")
            print(f"      Why: {variant['why']}")
            print(f"      Fix: {variant['fix']}")
    return 0


# ---------------------------------------------------------------------------
# Inline suppressions:
#   # loophole: skip              -> every rule on the line
#   # loophole: skip=SEC001,CRY003
#   // loophole:ignore SEC001     -> space form, same effect ("ignore"
#                                    is an alias of "skip")
# ---------------------------------------------------------------------------

_SKIP_RE = re.compile(r"loophole\s*:\s*(?:skip|ignore)\b(.*)",
                      re.IGNORECASE)
# Rule ids are LETTERS+DIGITS (SEC001) or underscore-joined words
# (ACME_CHECK): custom ids need not contain digits, so the token
# must not require them -- otherwise a digit-less id in skip=
# matches nothing and _suppressed() falls through to silencing
# the whole line.
_RULE_ID_TOKEN = re.compile(r"[A-Z]{2,}(?:_[A-Z0-9]+)+|[A-Z]{2,}[0-9]+")


def _suppressed(line, rule_id):
    """True when the line carries a loophole skip/ignore comment that
    covers this rule."""
    m = _SKIP_RE.search(line)
    if not m:
        return False
    rest = m.group(1).strip().lstrip("=").strip()
    if not rest:
        return True  # bare skip/ignore silences every rule on the line
    ids = {t.upper() for t in _RULE_ID_TOKEN.findall(rest)}
    if not ids:
        return True  # free-text reason only ("ignore, because ...")
    return rule_id.upper() in ids


# ---------------------------------------------------------------------------
# Config file (.loophole.json)
# ---------------------------------------------------------------------------

# Custom rule ids: uppercase, start with a letter (e.g. ACME001).
_CUSTOM_ID_RE = re.compile(r"[A-Z][A-Z0-9_]+$")


def _load_custom_rules(data, path):
    """Validate the `custom_rules` array from a config dict (issue #25).

    Returns a list of rule dicts {id, severity, languages, pattern
    (compiled), title, why, fix}. An invalid entry warns on stderr and
    is skipped — a broken custom rule must never kill a scan.
    """
    raw = data.get("custom_rules")
    if raw is None:
        return []
    if not isinstance(raw, list):
        print(f"loophole: warning: config {path}: ignoring invalid "
              f"custom_rules {raw!r} (expected a list)", file=sys.stderr)
        return []
    known = {r for r, _, _ in RULES}
    langs = sorted(set(LANG_BY_EXT.values()))
    rules = []
    seen = set()
    for i, entry in enumerate(raw):
        if not isinstance(entry, dict):
            print(f"loophole: warning: config {path}: ignoring invalid "
                  f"custom rule #{i} {entry!r} (expected an object)",
                  file=sys.stderr)
            continue
        rid = entry.get("id")
        if not isinstance(rid, str) or not _CUSTOM_ID_RE.match(
                rid.strip().upper()):
            print(f"loophole: warning: config {path}: ignoring custom "
                  f"rule #{i}: invalid id {rid!r} (use uppercase "
                  f"letters/digits, e.g. ACME001)", file=sys.stderr)
            continue
        rid = rid.strip().upper()
        label = f"custom rule {rid}"
        if rid in known:
            print(f"loophole: warning: config {path}: ignoring "
                  f"{label}: id collides with a built-in rule",
                  file=sys.stderr)
            continue
        if rid in seen:
            print(f"loophole: warning: config {path}: ignoring "
                  f"{label}: duplicate id", file=sys.stderr)
            continue
        severity = entry.get("severity", "medium")
        if not isinstance(severity, str) \
                or severity.strip().lower() not in SEV_ORDER:
            print(f"loophole: warning: config {path}: ignoring "
                  f"{label}: invalid severity {severity!r} (choose "
                  f"from critical, high, medium)", file=sys.stderr)
            continue
        severity = severity.strip().lower()
        entry_langs = entry.get("languages")
        if entry_langs is None:
            entry_langs = langs
        elif not isinstance(entry_langs, list) or not entry_langs \
                or any(not isinstance(x, str)
                       or x.strip().lower() not in langs
                       for x in entry_langs):
            print(f"loophole: warning: config {path}: ignoring "
                  f"{label}: invalid languages {entry_langs!r} "
                  f"(choose from {', '.join(langs)})", file=sys.stderr)
            continue
        else:
            entry_langs = [x.strip().lower() for x in entry_langs]
        pattern = entry.get("pattern")
        if not isinstance(pattern, str) or not pattern:
            print(f"loophole: warning: config {path}: ignoring "
                  f"{label}: missing or invalid 'pattern'",
                  file=sys.stderr)
            continue
        try:
            compiled = re.compile(pattern)
        except re.error as exc:
            print(f"loophole: warning: config {path}: ignoring "
                  f"{label}: invalid regex {pattern!r}: {exc}",
                  file=sys.stderr)
            continue
        title = entry.get("title", rid)
        why = entry.get("why", "")
        fix = entry.get("fix", "")
        if not isinstance(title, str) or not isinstance(why, str) \
                or not isinstance(fix, str):
            print(f"loophole: warning: config {path}: ignoring "
                  f"{label}: 'title', 'why' and 'fix' must be strings",
                  file=sys.stderr)
            continue
        seen.add(rid)
        rules.append({"id": rid, "severity": severity,
                      "languages": entry_langs, "pattern": compiled,
                      "title": title, "why": why, "fix": fix})
    return rules


def load_config(explicit_path, root):
    """Load scan config: {"exclude": [...], "disable": [rule ids],
    "severity": {rule id: level}, "custom_rules": [...]}.

    --config wins; otherwise a .loophole.json in the scanned root (or
    the scanned file's directory) is picked up automatically. A broken
    config warns on stderr and is ignored — a scan must never die
    because of its config file.
    """
    path = explicit_path
    if not path:
        base = root if os.path.isdir(root) else os.path.dirname(
            os.path.abspath(root))
        cand = os.path.join(base, ".loophole.json")
        path = cand if os.path.isfile(cand) else None
    if not path:
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"loophole: warning: cannot read config {path}: {exc}",
              file=sys.stderr)
        return {}
    if not isinstance(data, dict):
        print(f"loophole: warning: config {path} is not a JSON object",
              file=sys.stderr)
        return {}
    cfg = {"exclude": [], "disable": set(), "severity": {},
           "custom_rules": []}
    if "exclude" in data and not isinstance(data["exclude"], list):
        print(f"loophole: warning: config {path}: ignoring invalid "
              f"exclude {data['exclude']!r} (expected a list)",
              file=sys.stderr)
    elif isinstance(data.get("exclude"), list):
        cfg["exclude"] = [str(x) for x in data["exclude"]]
    if "disable" in data and not isinstance(data["disable"], list):
        print(f"loophole: warning: config {path}: ignoring invalid "
              f"disable {data['disable']!r} (expected a list)",
              file=sys.stderr)
    elif isinstance(data.get("disable"), list):
        cfg["disable"] = {str(x).upper() for x in data["disable"]}
    # Load custom rules before the severity block: an override may
    # target a custom id, and it is not an "unknown rule" (issue #25).
    cfg["custom_rules"] = _load_custom_rules(data, path)
    if "severity" in data and not isinstance(data["severity"], dict):
        print(f"loophole: warning: config {path}: ignoring invalid "
              f"severity {data['severity']!r} (expected an object)",
              file=sys.stderr)
    elif isinstance(data.get("severity"), dict):
        known = {r for r, _, _ in RULES} | \
            {r["id"] for r in cfg["custom_rules"]}
        for rid, level in data["severity"].items():
            rule = str(rid).upper()
            norm = str(level).strip().lower()
            if rule not in known:
                print(f"loophole: warning: config {path}: ignoring "
                      f"unknown rule {rule}", file=sys.stderr)
            elif norm in SEV_ORDER:
                cfg["severity"][rule] = norm
            else:
                print(f"loophole: warning: config {path}: ignoring "
                      f"invalid severity {level!r} for rule "
                      f"{rule} (choose from critical, high, "
                      f"medium)", file=sys.stderr)
    return cfg


def load_ignore_patterns(root):
    """Read .loopholeignore from the scanned root (or the scanned
    file's directory): gitignore-style patterns, one per line. Blank
    lines and '#' comments are ignored. A leading '!' negates a
    pattern (see ignore_match): the last matching pattern wins. A
    broken file warns on stderr and is ignored — a scan must never
    die because of its ignore file. Returns the pattern list (empty
    when no file exists).
    """
    base = root if os.path.isdir(root) else os.path.dirname(
        os.path.abspath(root))
    path = os.path.join(base, ".loopholeignore")
    if not os.path.isfile(path):
        return []
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError as exc:
        print(f"loophole: warning: cannot read ignore file {path}: {exc}",
              file=sys.stderr)
        return []
    patterns = []
    for line in lines:
        pat = line.strip()
        if not pat or pat.startswith("#"):
            continue
        patterns.append(pat)
    return patterns


def _single_match(rel, parts, pat):
    """True if one gitignore-style pattern (without a leading '!')
    matches a '/'-separated path relative to the scanned root.

    - 'name' matches a file or directory name at any depth.
    - 'path/' matches everything under that directory.
    - '*', '?' globs match a path component ('*.min.js') or, when the
      pattern contains '/', the relative path ('generated/*').
    """
    if pat.endswith("/"):
        prefix = pat.rstrip("/")
        return rel == prefix or rel.startswith(prefix + "/")
    if "/" not in pat:
        if "*" in pat or "?" in pat:
            return any(fnmatch.fnmatch(p, pat) for p in parts)
        return pat in parts
    return fnmatch.fnmatch(rel, pat)


def ignore_match(rel, patterns):
    """True if a gitignore-style pattern matches a '/'-separated
    path relative to the scanned root, with the last matching pattern
    winning.

    - 'name' matches a file or directory name at any depth.
    - 'path/' matches everything under that directory.
    - '*', '?' globs match a path component ('*.min.js') or, when the
      pattern contains '/', the relative path ('generated/*').
    - '!pattern' negates: a path matching a '!' pattern is re-included
      unless a later ignore pattern matches it again.
    """
    parts = rel.split("/")
    ignored = False
    for pat in patterns:
        negate = pat.startswith("!")
        if negate:
            pat = pat[1:]
            if not pat:
                continue
        if _single_match(rel, parts, pat):
            ignored = not negate
    return ignored


def _negation_may_match(rel, patterns):
    """True if a '!' pattern could re-include a file at or under
    directory `rel` (a '/'-separated path relative to the scanned
    root), so the directory must still be walked instead of pruned.

    Conservative on purpose: a bare name pattern matches at any depth,
    and a path pattern counts whenever its components overlap the
    directory's path (globs included). Walking a little extra never
    misses a negated file; the per-file check in iter_source_files
    still skips everything that stays ignored.
    """
    rel_parts = rel.split("/")
    for pat in patterns:
        if not pat.startswith("!"):
            continue
        neg = pat[1:]
        if not neg:
            continue
        if neg.endswith("/"):
            prefix = neg.rstrip("/")
            if (rel == prefix or rel.startswith(prefix + "/")
                    or prefix.startswith(rel + "/")):
                return True
            continue
        if "/" not in neg:
            return True
        neg_parts = neg.split("/")
        if all(rp == np or fnmatch.fnmatch(rp, np)
               or fnmatch.fnmatch(np, rp)
               for rp, np in zip(rel_parts, neg_parts)):
            return True
    return False


def _count_scannable(path):
    """Count scannable source files under a directory (for the
    ignored tally when an ignored directory is pruned from the walk)."""
    n = 0
    for _dirpath, _dirnames, filenames in os.walk(path):
        for fn in filenames:
            if detect_lang(os.path.join(_dirpath, fn)):
                n += 1
    return n


SKIP_SNIFF_BYTES = 8192
DEFAULT_MAX_SIZE_KB = 1024


def skip_reason(path, max_size_kb=None):
    """Why a file must not be scanned, or None when it should be.

    A file is skipped when its first 8 KB contain a NUL byte (binary)
    or when it is larger than max_size_kb kilobytes. max_size_kb of
    None means the default (1024 KB); 0 disables the size cap. Binary
    files are always skipped. Unreadable files are not skipped here —
    scan_file() already returns no findings for those.
    """
    if max_size_kb is None:
        max_size_kb = DEFAULT_MAX_SIZE_KB
    try:
        size = os.path.getsize(path)
    except OSError:
        return None
    if max_size_kb > 0 and size > max_size_kb * 1024:
        return "oversized"
    try:
        with open(path, "rb") as fh:
            if b"\x00" in fh.read(SKIP_SNIFF_BYTES):
                return "binary"
    except OSError:
        return None
    return None


_rule_errors = []  # (rule_id, path) for every rule that raised this run


def scan_file(path, config=None, max_size_kb=None):
    """Scan one file. Returns a list of Findings.

    Binary files and files larger than max_size_kb kilobytes are
    skipped and return no findings; see skip_reason(). max_size_kb
    defaults to 1024; 0 disables the size cap.
    """
    if skip_reason(path, max_size_kb):
        return []
    lang = detect_lang(path)
    if not lang:
        return []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return []
    disabled = config.get("disable", ()) if config else ()
    overrides = config.get("severity", {}) if config else {}
    ctx = Ctx(path, lang, lines)
    findings = []
    for rule_id, langs, func in RULES:
        if lang in langs and rule_id not in disabled:
            try:
                findings.extend(func(ctx))
            except Exception as exc:
                # a broken rule must never kill a scan; the failure is
                # counted in the JSON summary and, with LOOPHOLE_DEBUG
                # set, reported on stderr (issue #103)
                _rule_errors.append((rule_id, path))
                if os.environ.get("LOOPHOLE_DEBUG"):
                    print(f"loophole: rule {rule_id} raised "
                          f"{type(exc).__name__}: {exc} on {path}",
                          file=sys.stderr)
                continue
    # user-defined custom rules from .loophole.json (issue #25):
    # one regex hit per line, exactly like a built-in regex rule, and
    # honoring `disable` plus the severity overrides below.
    for rule in (config.get("custom_rules", ()) if config else ()):
        if lang in rule["languages"] and rule["id"] not in disabled:
            findings.extend(regex_rule(
                ctx, rule["id"], rule["severity"], rule["title"],
                {lang: [rule["pattern"]]}, rule["why"], rule["fix"]))
    # config severity overrides (before sorting / suppression)
    for f in findings:
        if f.rule_id in overrides:
            f.severity = overrides[f.rule_id]
            f._threshold_severity = f.severity
    # honor inline suppressions:  # loophole: skip  /  loophole:ignore ID
    findings = [f for f in findings
                if not _suppressed(lines[f.line - 1], f.rule_id)]
    findings.sort(key=lambda f: (SEV_ORDER[f.severity], f.path, f.line))
    return findings


def iter_source_files(root, excludes, ignore_patterns=None, stats=None):
    """Yield scannable files under root. Directory names in `excludes`
    (plus the built-ins) are pruned; file paths matching an exclude
    glob are skipped. Patterns from .loopholeignore are applied the
    same way — ignored directories are pruned and their scannable
    files counted in stats["ignored"], ignored files are skipped and
    counted too. An ignored directory that may contain a negated
    ('!pattern') descendant is still walked, so the negated files can
    be re-included while the rest stay ignored.
    """
    excluded = set(DEFAULT_EXCLUDES) | set(excludes or [])
    ignore_patterns = ignore_patterns or []
    if os.path.isfile(root):
        if detect_lang(root):
            yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        keep = []
        for d in dirnames:
            rel = d if rel_dir == "." else rel_dir + "/" + d
            if d in excluded or d.startswith("."):
                continue
            if ignore_patterns and ignore_match(rel, ignore_patterns):
                if _negation_may_match(rel, ignore_patterns):
                    # a negated file may live under this directory:
                    # walk it and let the per-file check decide
                    keep.append(d)
                    continue
                if stats is not None:
                    stats["ignored"] += _count_scannable(
                        os.path.join(dirpath, d))
                continue
            keep.append(d)
        dirnames[:] = keep
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            if not detect_lang(p):
                continue
            rel = os.path.relpath(p, root)
            if any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(fn, pat)
                   for pat in (excludes or [])):
                continue
            if ignore_patterns and ignore_match(rel, ignore_patterns):
                if stats is not None:
                    stats["ignored"] += 1
                continue
            yield p


def _finding_from_dict(d):
    """Rebuild a Finding from its to_dict() form, or None if malformed."""
    if not isinstance(d, dict):
        return None
    try:
        return Finding(d["rule_id"], d["severity"], d["title"], d["path"],
                       d["line"], d["snippet"], d["why"], d["fix"],
                       d.get("taint_flow"))
    except (KeyError, TypeError):
        return None


def _file_cache_key(path):
    """Fingerprint a file for the cache: path is the dict key; the value
    is size + mtime + SHA-256 of the contents. Any content change — even
    one that keeps size and mtime — changes the hash, so a stale entry
    can never be served. Returns None when the file cannot be read."""
    try:
        st = os.stat(path)
        with open(path, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
    except OSError:
        return None
    return {"size": st.st_size, "mtime_ns": st.st_mtime_ns,
            "sha256": digest}


def _config_fingerprint(config):
    """Hash of the scan config, so a changed config (disabled rules,
    severity overrides) invalidates the whole cache.

    The fingerprint must be deterministic across processes: load_config
    stores ``disable`` as a set, and ``str(set)`` — which json.dumps
    falls back to via ``default=str`` — orders elements by the
    per-process hash seed, so the same config hashed differently on
    every run and the cache was silently discarded. Sets are therefore
    normalised to sorted lists before serialising."""
    def _stable(value):
        if isinstance(value, (set, frozenset)):
            return sorted(_stable(v) for v in value)
        if isinstance(value, dict):
            return {k: _stable(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [_stable(v) for v in value]
        return value

    blob = json.dumps(_stable(config or {}), sort_keys=True, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def load_cache(path, config_hash):
    """Load a cache file. Returns {file_path: entry} or {} on any doubt:
    missing/unreadable/corrupt file, a version mismatch (a Loophole
    upgrade invalidates old entries automatically) or a config change."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    if (data.get("tool") != "loophole" or data.get("version") != VERSION
            or data.get("cache_version") != CACHE_VERSION):
        return {}
    if data.get("config") != config_hash:
        return {}
    entries = data.get("entries")
    return entries if isinstance(entries, dict) else {}


def save_cache(path, entries, config_hash):
    """Write the cache atomically (temp file + rename in the same
    directory). A cache that cannot be written is a warning, never a
    failed scan."""
    data = {"tool": "loophole", "version": VERSION,
            "cache_version": CACHE_VERSION,
            "config": config_hash, "entries": entries}
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        os.replace(tmp, path)
    except OSError as exc:
        print(f"loophole: cannot write cache {path}: {exc}",
              file=sys.stderr)
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _dedupe_findings(findings):
    """Collapse exact duplicate findings, keeping the first occurrence.

    Two rules — or a pattern check and a taint check inside one rule —
    can flag the same construct, so the same finding may be emitted
    twice. The key is (path, line, rule_id, title, snippet, taint):
    identical findings collapse to one, while two genuinely different
    messages from the same rule on the same line are kept. Baseline
    keys are (rule_id, path, snippet), so non-duplicate findings keep
    exactly the same keys as before.
    """
    seen = {}
    deduped = []
    for f in findings:
        key = (f.path, f.line, f.rule_id, f.title, f.snippet, f.taint)
        if key in seen:
            existing = deduped[seen[key]]
            if SEV_ORDER[f.severity] < SEV_ORDER[existing._threshold_severity]:
                existing._threshold_severity = f.severity
            continue
        seen[key] = len(deduped)
        deduped.append(f)
    return deduped


def _scan_roots(plan, excludes, cache_path=None, stats=None,
                max_size_kb=None):
    """Scan several roots; returns (findings, ignored_count).

    plan is a list of (root, config, ignore_patterns) — one entry per
    scan root, so each root keeps its own .loophole.json and
    .loopholeignore. --exclude and each config's 'exclude' combine
    with the ignore patterns, as in scan_path.

    Binary files and files larger than max_size_kb kilobytes (see
    skip_reason(); default 1024, 0 disables the cap) are skipped
    before any cache lookup and counted in stats["skipped"], under
    their own counter so the count stays distinguishable from the
    .loopholeignore tally in stats["ignored"].

    A file reachable through two roots is scanned under each root's
    own config and ignore policy, so the result is the union of the
    separate runs regardless of root order; findings are deduplicated
    afterwards, so a shared file is still reported once. When two
    roots share the same effective config, the file is scanned once:
    the later root reuses the earlier root's results. Within one
    root every spelling is scanned, so a file and a symlink to it are
    both reported, exactly as a single-path scan did before.

    The --cache is loaded once and saved once, so entries from every
    root survive. A single-root scan fingerprints the config object
    itself, exactly as before, so an existing warm cache stays valid.
    A multi-root scan fingerprints the ordered (root, config) pairs,
    so moving a file between roots — same config sequence, different
    owner — invalidates the cache instead of restoring findings
    produced under the old owner. Each cache entry also records the
    effective config it was produced under, and an entry is only
    reused while that config still applies to the file. stats, when
    given, gains stats["cached"] and stats["scanned"] (totals across
    roots) and stats["ignored"] sums the ignored-file tallies of all
    roots.
    """
    findings = []
    if stats is None:
        stats = {"ignored": 0}
    stats.setdefault("ignored", 0)
    stats.setdefault("skipped", 0)
    cache = {}
    config_hash = None
    cache_abs = os.path.abspath(cache_path) if cache_path else None
    if cache_path:
        if len(plan) == 1:
            # The config object itself, as before: an existing warm
            # single-path cache stays valid after the upgrade.
            config_hash = _config_fingerprint(plan[0][1])
        else:
            # Root identity rides along with each config, so a change
            # of root ownership invalidates the cache instead of
            # restoring findings produced under the old owner.
            config_hash = _config_fingerprint(
                [[os.path.abspath(root), cfg]
                 for root, cfg, _pats in plan])
        cache = load_cache(cache_path, config_hash)
    kept = {}  # entries for files seen on this run only (prunes deletions)
    # resolved path -> config fingerprints it was scanned under by
    # earlier roots; a later root with the same config reuses those
    # results, a later root with another config scans it again.
    seen_cfg = {}
    cached = 0
    scanned = 0
    for root, config, ignore_patterns in plan:
        eff = _config_fingerprint(config)
        root_excludes = list(excludes or [])
        if config:
            root_excludes += config.get("exclude", [])
        root_seen = set()  # resolved paths scanned under this root
        for path in sorted(iter_source_files(root, root_excludes,
                                             ignore_patterns, stats)):
            if cache_abs and os.path.abspath(path) == cache_abs:
                continue  # never scan the cache file itself
            if skip_reason(path, max_size_kb):
                # Checked before the cache lookup so a skipped file is
                # never hashed, cached, or counted as scanned.
                stats["skipped"] += 1
                continue
            resolved = os.path.realpath(path)
            if eff in seen_cfg.get(resolved, ()):
                # Already scanned under an earlier root with the same
                # effective config: the findings would be identical.
                continue
            root_seen.add(resolved)
            scanned += 1
            key = _file_cache_key(path) if cache_path else None
            entry = cache.get(path) if key is not None else None
            if (isinstance(entry, dict) and entry.get("key") == key
                    and entry.get("cfg", eff) == eff
                    and isinstance(entry.get("findings"), list)):
                restored = [_finding_from_dict(d)
                            for d in entry["findings"]]
                if all(f is not None for f in restored):
                    findings.extend(restored)
                    kept[path] = entry
                    cached += 1
                    continue
            fresh = scan_file(path, config, max_size_kb)
            findings.extend(fresh)
            if cache_path and key is not None:
                kept[path] = {"key": key, "cfg": eff,
                              "findings": [f.to_dict() for f in fresh]}
        for resolved in root_seen:
            seen_cfg.setdefault(resolved, set()).add(eff)
    if cache_path:
        save_cache(cache_path, kept, config_hash)
    stats["cached"] = cached
    stats["scanned"] = scanned
    findings = _dedupe_findings(findings)
    findings.sort(key=lambda f: (SEV_ORDER[f.severity], f.path, f.line))
    return findings, stats["ignored"]


def scan_path(root, excludes, config=None, ignore_patterns=None,
              cache_path=None, stats=None, max_size_kb=None):
    """Scan root; returns (findings, ignored_count). --exclude and
    config 'exclude' combine with .loopholeignore patterns.

    Binary files and files larger than max_size_kb kilobytes (see
    skip_reason(); default 1024, 0 disables the cap) are skipped
    before any cache lookup and counted in stats["skipped"], under
    their own counter so the count stays distinguishable from the
    .loopholeignore tally in stats["ignored"].

    With cache_path, repeat scans reuse stored findings for files whose
    fingerprint (size + mtime + content hash) is unchanged; anything
    else is rescanned. Cached findings are the raw per-file results,
    so baseline and severity filtering — applied by the caller, after
    this returns — behave exactly as for fresh findings. stats, when
    given, gains stats["cached"], the number of files served from the
    cache. Without --cache, behaviour is unchanged.
    """
    return _scan_roots([(root, config, ignore_patterns)], excludes,
                       cache_path, stats, max_size_kb=max_size_kb)


# ---------------------------------------------------------------------------
# Output: terminal
# ---------------------------------------------------------------------------

def print_report(findings, color, min_sev="medium"):
    sev_ok = lambda s: SEV_ORDER[s] <= SEV_ORDER[min_sev]
    shown = [f for f in findings if sev_ok(f.severity)]
    if not shown:
        print(color.green("✓ No loopholes found."))
        return
    counts = {}
    for f in shown:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = ", ".join(
        f"{sev_color(color, s)(str(counts.get(s, 0)) + ' ' + s)}"
        for s in SEVERITIES if counts.get(s))
    print(color.bold(f"Loophole found {len(shown)} issue(s): {summary}\n"))
    for sev in SEVERITIES:
        group = [f for f in shown if f.severity == sev]
        if not group:
            continue
        print(sev_color(color, sev)(f"── {sev.upper()} ({len(group)}) " +
                                   "─" * 50))
        for f in group:
            print(f"  {color.bold(f.rule_id)} {f.title}")
            print(f"  {color.dim(f.path)}:{color.bold(str(f.line))}")
            print(f"  {color.dim('›')} {f.snippet}")
            if f.taint:
                print(f"  {color.red('taint:')} {f.taint}")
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
        "tool": "loophole",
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
    in its message text. Custom rules from .loophole.json (issue #25)
    get a rule card too, marked with "custom": true.
    """
    meta = _load_all_rule_meta()
    rules = []
    for rid, _langs, _fn in RULES:
        variants = meta.get(rid, [])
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
    results = [{
        "ruleId": f.rule_id,
        "level": level[f.severity],
        "message": {"text": f"{f.title} — {f.fix}"},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": f.path},
                "region": {"startLine": f.line,
                           "snippet": {"text": f.snippet}},
            }
        }],
    } for f in findings]
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Loophole",
                "version": VERSION,
                "informationUri": RULE_DOC_URL,
                "rules": rules,
            }},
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
    ".loc{color:#555;font-family:ui-monospace,monospace}pre{background:"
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
        "<title>Loophole scan report</title>",
        f"<style>{_HTML_CSS}</style></head><body>",
        f"<h1>Loophole v{esc(VERSION)} — scan report</h1>",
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

def write_junit(findings, out_path):
    """JUnit XML report: one testsuite, one testcase per finding.

    ElementTree escapes all text and attribute values, so the output is
    always well-formed. A clean scan emits an empty suite with
    tests="0" failures="0".
    """
    suite = ET.Element("testsuite", {
        "name": "loophole",
        "tests": str(len(findings)),
        "failures": str(len(findings)),
        "errors": "0",
        "skipped": "0",
    })
    for f in findings:
        case = ET.SubElement(suite, "testcase", {
            "classname": f.rule_id,
            "name": f"{f.path}:{f.line}",
        })
        failure = ET.SubElement(case, "failure", {
            "message": f"[{f.severity}] {f.rule_id}: {f.title}",
            "type": f.rule_id,
        })
        failure.text = (f"{f.path}:{f.line}: {f.title}\n"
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


def write_gitlab(findings, out_path):
    """GitLab SAST report (schema 15.x).

    One vulnerability entry per finding: `id` is the stable hash of
    the baseline key, `category` is always "sast", `severity` maps
    Loophole's critical/high/medium onto GitLab's Critical/High/
    Medium, and `identifiers` carries the Loophole rule id (with a
    link to the rule docs; a CWE identifier is added once rules
    carry CWE ids). `confidence` is High for taint-tracked findings
    and Medium otherwise. A clean scan emits an empty
    `vulnerabilities` list with the same `scan` block.
    """
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    vulns = [{
        "id": _gitlab_vuln_id(f),
        "category": "sast",
        "name": f.title,
        "message": f.why,
        "description": f.why,
        "severity": _GITLAB_SEVERITY[f.severity],
        "confidence": "High" if f.taint else "Medium",
        "solution": f.fix,
        "scanner": {"id": "loophole", "name": "Loophole"},
        "identifiers": [{
            "type": "loophole_rule",
            "name": f"Loophole {f.rule_id}",
            "value": f.rule_id,
            "url": rule_help_uri(f.rule_id),
        }],
        "location": {"file": f.path, "start_line": f.line,
                     "end_line": f.line},
    } for f in findings]
    report = {
        "version": _GITLAB_SCHEMA_VERSION,
        "schema": _GITLAB_SCHEMA_URL,
        "scan": {
            "type": "sast",
            "status": "success",
            "start_time": now,
            "end_time": now,
            "scanner": {
                "id": "loophole",
                "name": "Loophole",
                "version": VERSION,
                "vendor": {"name": "Loophole"},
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
        "tool": "loophole",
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
    if rid == "CRY001" and "md5" in raw:
        new = re.sub(r"md5", "sha256", raw)
        return raw, new, ("mechanical rename only — for passwords use "
                         "bcrypt/argon2, not SHA-256")
    if rid == "CRY002" and "sha1" in raw:
        new = re.sub(r"sha1", "sha256", raw, flags=re.IGNORECASE)
        return raw, new, ("mechanical rename only — for passwords use "
                         "bcrypt/argon2, not SHA-256")
    if rid == "DBG001" and "debug=True" in raw:
        return raw, raw.replace("debug=True", "debug=False"), None
    if rid == "DBG001" and "DEBUG = True" in raw:
        return raw, raw.replace("DEBUG = True", "DEBUG = False"), None
    if rid == "TLS001":
        for a, b in (("verify=False", "verify=True"),  # loophole: skip=TLS001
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


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    p = argparse.ArgumentParser(
        prog="loophole",
        description="Loophole v%s — static security scanner for "
                    "JS/TS, Python, Go, PHP and Ruby." % VERSION)
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="scan files or directories")
    s.add_argument("paths", nargs="*", metavar="path",
                   help="one or more files or directories to scan "
                        "(not needed with --rules or --explain)")
    s.add_argument("--json", dest="json_out", metavar="FILE",
                   help="write findings as JSON")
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
                   help="minimum severity to display: "
                        "critical, high or medium (default: medium)")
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
                        "as binary.")
    s.add_argument("--no-color", action="store_true",
                   help="disable colored output")
    s.add_argument("--config", metavar="FILE",
                   help="config file (default: .loophole.json in the "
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
    s.add_argument("--rules", action="store_true",
                   help="list all rule IDs and exit")
    s.add_argument("--explain", metavar="RULEID",
                   help="show detail for one rule ID and exit")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    args.fail_on_explicit = args.fail_on is not None
    args.fail_on = args.fail_on or "high"
    # each CLI run counts its own rule exceptions (issue #103)
    _rule_errors.clear()

    if args.command == "scan" and args.explain:
        return explain_rule(args.explain)

    if args.command == "scan" and args.rules:
        rules_config = load_config(args.config,
                                   args.paths[0] if args.paths else ".")
        for rid, langs, _fn in RULES:
            print(f"{rid:10} {','.join(langs)}")
        for rule in rules_config.get("custom_rules", []):
            print(f"{rule['id']:10} {','.join(rule['languages'])} "
                  f"(custom)")
        print(f"\n{len(RULES)} rules total.")
        return 0

    if not args.paths:
        parser.error("the following arguments are required: path")

    missing = [p for p in args.paths if not os.path.exists(p)]
    if missing:
        for p in missing:
            print(f"loophole: no such file or directory: {p}",
                  file=sys.stderr)
        return 2

    use_color = not args.no_color and sys.stdout.isatty()
    color = Color(use_color)

    excludes = [e.strip() for e in args.exclude.split(",") if e.strip()]
    # Each root keeps its own .loophole.json / .loopholeignore; an
    # explicit --config wins for every root.
    plan = [(root, load_config(args.config, root),
             load_ignore_patterns(root)) for root in args.paths]
    stats = {}
    findings, ignored = _scan_roots(plan, excludes,
                                    cache_path=args.cache, stats=stats,
                                    max_size_kb=args.max_size)
    cached = stats.get("cached", 0)
    skipped = stats.get("skipped", 0)

    if stats.get("scanned", 0) == 0:
        print(f"loophole: warning: scanned 0 files under "
              f"{', '.join(args.paths)} "
              f"(nothing scannable found)", file=sys.stderr)

    if args.write_baseline:
        try:
            scan_roots = getattr(args, "paths", None) or [args.path]
            baseline_root = _baseline_root(scan_roots)
        except ValueError as exc:
            print(f"loophole: cannot write baseline: {exc}",
                  file=sys.stderr)
            return 2
        write_baseline(findings, args.write_baseline, baseline_root)
        print(f"Baseline written: {args.write_baseline} "
              f"({len(findings)} findings recorded)")
        return 0
    if args.baseline:
        try:
            known = load_baseline(args.baseline)
        except (OSError, ValueError, KeyError) as exc:
            print(f"loophole: cannot read baseline {args.baseline}: "
                  f"{exc}", file=sys.stderr)
            return 2
        try:
            scan_roots = getattr(args, "paths", None) or [args.path]
            baseline_root = _baseline_root(scan_roots)
        except ValueError as exc:
            print(f"loophole: cannot read baseline: {exc}",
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
        print(color.dim(f"{ignored} file(s) skipped by .loopholeignore"))
    if skipped:
        print(color.dim(f"{skipped} file(s) skipped (binary or oversized)"))
    if args.cache:
        print(color.dim(f"{cached} file(s) served from cache "
                        f"({args.cache})"))

    if args.json_out:
        write_json(findings, args.json_out, ignored, cached=cached,
                   skipped=skipped, rule_errors=len(_rule_errors))
        print(f"JSON report: {args.json_out}")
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
        write_sarif(findings, args.sarif_out, custom_rules)
        print(f"SARIF report: {args.sarif_out}")
    if args.html_out:
        write_html(findings, args.html_out)
        print(f"HTML report: {args.html_out}")
    if args.junit_out:
        write_junit(findings, args.junit_out)
        print(f"JUnit report: {args.junit_out}")
    if args.gitlab_out:
        write_gitlab(findings, args.gitlab_out)
        print(f"GitLab SAST report: {args.gitlab_out}")
    if args.fix_dry:
        print(color.bold("\n── Suggested fixes (dry run — nothing modified) ──\n"))
        files_lines = {}
        for path in {f.path for f in findings}:
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    files_lines[path] = fh.read().splitlines()
            except OSError:
                continue
        print_fix_dry(findings, files_lines)

    if args.fail_on == "never":
        return 0
    bad = any(SEV_ORDER[f._threshold_severity if args.fail_on_explicit
                         else f.severity] <= SEV_ORDER[args.fail_on]
              for f in findings)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

