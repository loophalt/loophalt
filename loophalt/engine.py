"""Loophalt scan engine: language detection, taint tracking,
the rule context, file scanning, caching and parallel execution.
"""

import bisect
import fnmatch
from functools import lru_cache
import hashlib
import hmac
import json
import math
import multiprocessing
import os
import re
import stat
import sys
from urllib.parse import quote

from .config import (
    ASSIGN_PATTERNS,
    CACHE_VERSION,
    DEFAULT_EXCLUDES,
    DEFAULT_MAX_SIZE_KB,
    LANG_BY_EXT,
    LANG_BY_NAME,
    SEV_ORDER,
    SHEBANG_SNIFF_BYTES,
    SKIP_SNIFF_BYTES,
    TAINT_SOURCES,
    VERSION,
    _above_line_suppressed,
    _as_compiled,
    _compile_table,
    _negation_may_match,
    _suppressed,
    ignore_match,
)


class Finding:
    """One detected loophalt."""

    __slots__ = ("rule_id", "severity", "title", "path", "line", "snippet",
                 "why", "fix", "taint", "trace", "cwe", "_threshold_severity",
                 "call")

    def __init__(self, rule_id, severity, title, path, line, snippet,
                 why, fix, taint=None, cwe=None, trace=None, call=None):
        from .rules import rule_cwe  # lazy: rules imports engine
        self.rule_id = rule_id
        self.severity = severity
        self.title = title
        self.path = path
        self.line = line            # 1-based
        self.snippet = snippet      # single source line, stripped
        self.why = why              # why it matters
        self.fix = fix              # how to fix it
        self.taint = taint          # e.g. "req.query.q -> query" or None
        self.trace = trace          # [(line, label), ...] taint hops or None
        # Argument text of the sink call that produced this finding
        # (issue #386): two findings from one rule on one line share
        # the snippet, so without it _dedupe_findings collapses
        # distinct same-line sinks with the same taint note into one.
        # Only the CMD rules set it; None keeps every other rule's
        # dedupe behaviour exactly as before.
        self.call = call
        self._threshold_severity = severity
        # CWE id: usually the rule's CWE (RULE_CWE), but a rule may
        # override it per finding when one rule reports distinct
        # weaknesses (e.g. COOKIE001: CWE-614 Secure vs CWE-1004
        # HttpOnly; CRY004: CWE-329 CBC IV vs CWE-323 GCM nonce).
        # Findings rebuilt from a cache entry via _finding_from_dict
        # pass their stored CWE back in, so the override survives a
        # cache round-trip.
        self.cwe = cwe if cwe is not None else rule_cwe(rule_id)

    # -- priority (fix-first ranking) ------------------------------------
    # Borrowed from the VM platforms (Qualys TruRisk, Rapid7 Real Risk,
    # Wiz): users do not need a longer findings list, they need to know
    # what to fix first. The score is computed, never stored, so fresh
    # findings and cache-rebuilt findings always agree.
    _PRIORITY_BASE = {"critical": 70, "high": 50, "medium": 30}

    def priority_score(self):
        # .get(): findings built by hand in tests/tools may carry a
        # placeholder severity; never let ranking crash a report.
        score = self._PRIORITY_BASE.get(self.severity, 30)
        if self.taint:
            # user input provably reaches the sink: exploitable as-is
            score += 20
        if self.rule_id.startswith("SEC"):
            # a leaked secret needs no user interaction to abuse
            score += 10
        return min(score, 100)

    def priority_band(self):
        s = self.priority_score()
        if s >= 80:
            return "P1"
        if s >= 60:
            return "P2"
        if s >= 40:
            return "P3"
        return "P4"

    def to_dict(self):
        # Findings with no CWE (e.g. custom rules, which config
        # files cannot map — issue #379) omit the key instead of
        # emitting an empty string, so consumers never see "cwe": "".
        d = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "path": self.path,
            "line": self.line,
            "snippet": self.snippet,
            "why": self.why,
            "fix": self.fix,
            "priority": self.priority_score(),
            "priority_band": self.priority_band(),
        }
        if self.cwe:
            d["cwe"] = self.cwe
        if self.taint:
            d["taint_flow"] = self.taint
        if self.trace:
            d["taint_trace"] = [{"line": ln, "step": label}
                                for ln, label in self.trace]
        if self.call is not None:
            d["call"] = self.call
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


def _fixed_string_expression(expr, lang):
    """Only literal strings joined by the language's concatenation operator.

    Unlike the loose starts/ends-with-quote check, this accounts for every
    character outside literals. Keep interpolation dynamic, including PHP's
    bare $var form and Ruby's #{...} form.
    """
    operator = "." if lang == "php" else "+"
    end = 0
    found = False
    for match in _STR_LIT.finditer(expr):
        between = expr[end:match.start()].strip()
        if between != (operator if found else ""):
            return False
        token = match.group()
        if not is_string_literal(token):
            return False
        if lang == "php" and token.startswith('"') and "$" in token:
            return False
        if lang == "rb" and _rb_interp_present(token):
            return False
        found = True
        end = match.end()
    return found and not expr[end:].strip()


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
    """Whole-word (or $var) occurrence check.

    A sigil is part of the name: bare `x` must not match inside `@x`
    (a different Ruby variable), so `@` joins `$` in the lookbehind.
    """
    return re.search(r"(?<![\w$@])" + re.escape(word) + r"(?![\w])", text) is not None


def _interpreter_lang(name):
    """The language an interpreter name stands for, or None.

    Version suffixes are ordinary in a shebang (`python3`, `ruby2.7`),
    so they are matched rather than enumerated.
    """
    name = name.lower()
    if re.fullmatch(r"python[\d.]*", name):
        return "py"
    if re.fullmatch(r"ruby[\d.]*", name):
        return "rb"
    if re.fullmatch(r"php[\d.]*", name):
        return "php"
    if name in ("node", "nodejs"):
        return "js"
    return None


def shebang_lang(path):
    """The language named by a script's `#!` line, or None.

    Reads only the first line, the way skip_reason() already reads a
    file head. `env`, its `-S`, and interpreter flags are stepped over,
    so `#!/usr/bin/env -S python3 -u` resolves like `#!/usr/bin/python3`.
    """
    try:
        with open(path, "rb") as fh:
            first = fh.readline(SHEBANG_SNIFF_BYTES)
    except OSError:
        return None
    if not first.startswith(b"#!"):
        return None
    for word in first[2:].decode("utf-8", errors="replace").split():
        base = os.path.basename(word)
        if base in ("env", "-S") or base.startswith("-"):
            continue
        lang = _interpreter_lang(base)
        if lang:
            return lang
        break  # the interpreter is the first real word; stop there
    return None


def detect_lang(path, allow_shebang=True):
    """The language to scan a file as, or None to leave it alone.

    The extension decides when there is one. A file without one is
    matched by name (Rakefile, Gemfile, …) and then by its shebang, so
    extensionless scripts are no longer invisible (issue #226).
    With allow_shebang False the shebang is not consulted: a stdin
    scan must not infer the piped language from whatever file happens
    to sit at --stdin-filename on disk (PR #417 review fix).
    """
    base = os.path.basename(path)
    if base.lower().startswith("dockerfile"):
        return "docker"  # Dockerfile, Dockerfile.prod, Dockerfile.dev…
    _, ext = os.path.splitext(base)
    if ext:
        return (LANG_BY_EXT.get(ext.lower()) or
                LANG_BY_NAME.get(base.lower()))
    return LANG_BY_NAME.get(base.lower()) or (
        shebang_lang(path) if allow_shebang else None)


def _rb_string_spans(text):
    """(start, end, interpolates) for top-level Ruby string spans in text.

    Covers '...', "...", `...`, and %q/%Q/%w/%i/%r/%s/%x/%(...) literals
    with paired or unpaired delimiters, terminated heredocs, and slash
    regexes in value position. Comments outside literals are skipped.
    `interpolates` is True for
    "...", `...`, %Q, %x and bare %() — forms where #{...} is live code.
    A span's `#{...}` interpolation is skipped as a unit (braces nest,
    strings nest inside it), so the whole outer span is one span. `%`
    is only a literal in value position, not `a % b` (modulo).
    """
    spans = []
    n = len(text)
    pairs = {"(": ")", "[": "]", "{": "}", "<": ">"}

    def _consume_quoted(j, quote):
        # j at the opening quote; return index just past the close.
        k = j + 1
        while k < n:
            c = text[k]
            if c == "\\":
                k += 2
                continue
            if quote != "'" and c == "#" and k + 1 < n \
                    and text[k + 1] == "{":
                k = _skip_interp(k)
                continue
            if c == quote:
                return k + 1
            k += 1
        return n

    def _skip_interp(k):
        # k at the '#' of '#{'; return index just past the matching '}'.
        depth = 1
        k += 2
        while k < n and depth:
            c = text[k]
            if c == "\\":
                k += 2
                continue
            if c in "\"'`":
                k = _consume_quoted(k, c)
                continue
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
            k += 1
        return k

    def _consume_percent(j, kind):
        # j at '%'; return (end, interpolates).
        interp = kind in (None, "Q", "x")
        if kind is None:
            d = text[j + 1]
            k = j + 2
        else:
            d = text[j + 2]
            k = j + 3
        if d in pairs:
            closer, depth = pairs[d], 1
            while k < n:
                c = text[k]
                if c == "\\":
                    k += 2
                    continue
                if interp and c == "#" and k + 1 < n \
                        and text[k + 1] == "{":
                    k = _skip_interp(k)
                    continue
                if c == d:
                    depth += 1
                elif c == closer:
                    depth -= 1
                    if depth == 0:
                        return k + 1, interp
                k += 1
            return n, interp
        while k < n:
            c = text[k]
            if c == "\\":
                k += 2
                continue
            if interp and c == "#" and k + 1 < n and text[k + 1] == "{":
                k = _skip_interp(k)
                continue
            if c == d:
                return k + 1, interp
            k += 1
        return n, interp

    i = 0
    while i < n:
        ch = text[i]
        if (i == 0 or text[i - 1] == "\n") and text.startswith("__END__", i) \
                and text[i + 7:i + 8] in ("", "\n"):
            spans.append((i, n, False))
            break
        if ch == "#":
            end = text.find("\n", i)
            i = n if end < 0 else end + 1
            continue
        if (i == 0 or text[i - 1] == "\n") and re.match(
                r"[ \t]*=begin(?:\s|$)", text[i:]):
            end = re.search(r"(?m)^[ \t]*=end(?:[ \t].*)?$", text[i:])
            i = i + end.end() if end else n
            continue
        value_position = False
        if ch in "</":
            prev = i - 1
            while prev >= 0 and text[prev] in " \t":
                prev -= 1
            value_position = prev < 0 or text[prev] in "=([,{;!&|<>+*%?:~^\n"
        if text.startswith("<<", i) and value_position:
            header = re.match(
                r"<<([-~]?)(['\"`]?)([A-Za-z_]\w*)\2[ \t]*\r?\n", text[i:])
            if header:
                indent = r"[ \t]*" if header.group(1) else ""
                # Constant indentation + escaped identifier. # loophalt: skip=REDOS002
                end = re.search(r"(?m)^" + indent
                                + re.escape(header.group(3)) + r"[ \t]*$",
                                text[i + header.end():])
                if end:
                    stop = i + header.end() + end.end()
                    spans.append((i, stop, header.group(2) != "'"))
                    i = stop
                    continue
        if ch == "/":
            prefix = text[text.rfind("\n", 0, i) + 1:i]
            after_keyword = re.search(
                r"\b(?:if|unless|while|until|when|return|yield)\s*$", prefix)
            if value_position or after_keyword:
                end, in_class = i + 1, False
                while end < n:
                    c = text[end]
                    if c == "\\":
                        end += 2
                        continue
                    if c == "[":
                        in_class = True
                    elif c == "]":
                        in_class = False
                    elif c == "/" and not in_class:
                        spans.append((i, end + 1, True))
                        i = end + 1
                        break
                    end += 1
                if i > end:
                    continue
        if ch in "\"'`":
            end = _consume_quoted(i, ch)
            spans.append((i, end, ch != "'"))
            i = end
            continue
        if ch == "%" and i + 1 < n:
            nxt = text[i + 1]
            kind = None
            if nxt in "xqQwirs" and i + 2 < n \
                    and not text[i + 2].isalnum() \
                    and text[i + 2] not in " \t\r\n":
                kind = nxt
            elif not nxt.isalnum() and nxt not in " \t\r\n\"'`":
                kind = None
            else:
                i += 1
                continue
            k = i - 1
            while k >= 0 and text[k] in " \t":
                k -= 1
            if k >= 0 and text[k] not in "=([,{;!&|<>+-*/%?:~^":
                i += 1  # modulo / division, not a literal
                continue
            end, interp = _consume_percent(i, kind)
            spans.append((i, end, interp))
            i = end
            continue
        i += 1
    return spans


def _rb_interpolation_spans(text, start, end):
    """Return code-expression spans inside an interpolating Ruby string."""
    spans = []
    i = start + 1
    while i < end - 1:
        if text[i] == "\\":
            i += 2
            continue
        if not text.startswith("#{", i):
            i += 1
            continue

        depth = 1
        j = i + 2
        quote = None
        while j < end - 1 and depth:
            ch = text[j]
            if ch == "\\":
                j += 2
                continue
            if quote:
                if ch == quote:
                    quote = None
            elif ch in "\"'`":
                quote = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            j += 1
        if depth == 0:
            spans.append((i + 2, j - 1))
            i = j
        else:
            i += 2
    return spans


def _rb_mask_string_contents(text):
    """Mask Ruby string text while leaving executable interpolation visible."""
    masked = list(text)
    for start, end, interpolates in _rb_string_spans(text):
        for pos in range(start, end):
            if masked[pos] != "\n":
                masked[pos] = " "
        if interpolates:
            for expr_start, expr_end in _rb_interpolation_spans(
                    text, start, end):
                expr = _rb_mask_string_contents(
                    text[expr_start:expr_end])
                masked[expr_start:expr_end] = expr
    return "".join(masked)


def _rb_mask_heredoc_bodies(text):
    """Strip comments and mask Ruby heredoc text, preserving live interpolation."""
    lines = text.splitlines(keepends=True)
    opener = re.compile(
        r"(?<![\w)\]}])<<(?P<indent>[-~]?)(?P<quote>['\"]?)(?P<marker>[A-Za-z_]\w*)(?P=quote)"
    )
    output = []
    pending = []
    body = []
    block_comment = False

    def blank(value):
        return "".join(ch if ch in "\r\n" else " " for ch in value)

    def mask_body(value, interpolates):
        masked = list(blank(value))
        if interpolates:
            for start, end in _rb_interpolation_spans(
                    value, -1, len(value) + 1):
                expression = value[start:end]
                clean_lines = []
                for expression_line in expression.splitlines(keepends=True):
                    content = expression_line.rstrip("\r\n")
                    newline = expression_line[len(content):]
                    clean = _rb_code_line(content)
                    clean_lines.append(
                        clean + " " * (len(content) - len(clean)) + newline)
                masked[start:end] = "".join(clean_lines)
        return "".join(masked)

    for line in lines:
        content = line.rstrip("\r\n")
        newline = line[len(content):]
        if pending:
            marker, allow_indent, interpolates = pending[0]
            terminator = content.lstrip(" \t") if allow_indent else content
            if terminator == marker:
                output.append(mask_body("".join(body), interpolates))
                output.append(blank(content) + newline)
                body = []
                pending.pop(0)
            else:
                body.append(line)
            continue

        if block_comment:
            output.append(blank(line))
            if content == "=end" or content.startswith("=end "):
                block_comment = False
            continue
        if content == "=begin" or content.startswith("=begin "):
            output.append(blank(line))
            block_comment = True
            continue

        code_line = _rb_code_line(content)
        output.append(code_line + newline)
        strings = _rb_string_spans(code_line)
        for match in opener.finditer(code_line):
            if any(start <= match.start() < end
                   for start, end, _interpolates in strings):
                continue
            pending.append((
                match.group("marker"),
                bool(match.group("indent")),
                match.group("quote") != "'",
            ))

    if pending:
        output.append(mask_body("".join(body), pending[0][2]))

    return "".join(output)


def _rb_mask_regex_literals(text):
    """Mask slash-delimited Ruby regex text before quoted strings are scanned."""
    string_spans = _rb_string_spans(text)
    masked = list(text)

    def in_string(pos):
        return any(start <= pos < end for start, end, _ in string_spans)

    def regex_can_start(pos):
        prefix = text[:pos].rstrip()
        return (
            not prefix
            or re.search(r"(?:=~|!~|=>|[=(:,;!&|?{\[])\s*$", prefix) is not None
            or re.search(
                r"\b(?:if|unless|while|until|when|return|yield|then|not|and|or)\s*$",
                prefix,
            ) is not None
        )

    i = 0
    while i < len(text):
        if text[i] != "/" or in_string(i) or not regex_can_start(i):
            i += 1
            continue

        pos = i + 1
        in_class = False
        while pos < len(text):
            char = text[pos]
            if char == "\\":
                pos += 2
                continue
            if text.startswith("#{", pos):
                depth = 1
                pos += 2
                quote = None
                while pos < len(text) and depth:
                    char = text[pos]
                    if char == "\\":
                        pos += 2
                        continue
                    if quote:
                        if char == quote:
                            quote = None
                    elif char in "\"'`":
                        quote = char
                    elif char == "{":
                        depth += 1
                    elif char == "}":
                        depth -= 1
                    pos += 1
                continue
            if char == "[" and not in_class:
                in_class = True
            elif char == "]" and in_class:
                in_class = False
            elif char == "/" and not in_class:
                end = pos + 1
                while end < len(text) and text[end] in "imxounes":
                    end += 1
                expressions = _rb_interpolation_spans(text, i, pos + 1)
                for mask_pos in range(i, end):
                    if any(start <= mask_pos < stop for start, stop in expressions):
                        continue
                    if masked[mask_pos] not in "\r\n":
                        masked[mask_pos] = " "
                i = end
                break
            pos += 1
        else:
            i += 1

    return "".join(masked)


def _rb_has_live_interp(span_text):
    """True if an interpolating string span holds an unescaped #{...}.

    A `#{` is escaped only by an ODD run of immediately preceding
    backslashes: `\\#{...}` is an escaped backslash followed by live
    interpolation, so it still counts.
    """
    for m in re.finditer(r"#\{", span_text):
        backslashes = 0
        j = m.start() - 1
        while j >= 0 and span_text[j] == "\\":
            backslashes += 1
            j -= 1
        if backslashes % 2 == 0:
            return True
    return False


def _rb_strip_literals(text):
    """Ruby text with inert string-literal contents removed.

    Single-quoted (and %q/%w/%i/%r/%s) literals are inert, and
    double-quoted/backtick/%Q/%x literals without `#{...}` are constant
    text, so a source word inside either (e.g. `x = "params"`) must not
    taint. A literal WITH live interpolation is kept: its `#{...}`
    expressions are code.
    """
    parts, pos = [], 0
    for s, e, interp in _rb_string_spans(text):
        parts.append(text[pos:s])
        span = text[s:e]
        if interp and _rb_has_live_interp(span):
            parts.append(span)
        elif span.startswith("`"):
            parts.append("``")
        elif span.startswith("'") or re.match(r"%[qwirs]", span):
            parts.append("''")
        else:
            parts.append('""')
        pos = e
    parts.append(text[pos:])
    return "".join(parts)


def _rb_interp_present(text, shell=False):
    """True if `#{...}` appears as live Ruby interpolation in text.

    `#{` inside a single-quoted literal is plain text, not
    interpolation — and single quotes nested inside a double-quoted
    string do not protect it (`"a '#{x}'"` interpolates). With
    shell=True the text is backtick/%x content whose delimiters are
    already stripped: shell quotes never stop Ruby interpolation, so
    any unescaped `#{` counts.
    """
    if shell:
        return _rb_has_live_interp(text)
    for s, e, interp in _rb_string_spans(text):
        if interp and _rb_has_live_interp(text[s:e]):
            return True
    return False


def _source_hit(rhs, lang):
    if lang == "rb":
        rhs = _rb_strip_literals(rhs)
    elif lang == "rs":
        # a source pattern named inside a string literal is inert text
        rhs = _rs_strip_strings(rhs)
    return any(re.search(p, rhs) for p in TAINT_SOURCES[lang])


def _rs_char_literal(line, i):
    """True if the `'` at line[i] opens a Rust char literal, not a lifetime.

    A lifetime is `'` + identifier with no closing quote (e.g. `&'static`,
    `&'a`); a char literal is `'x'`, an escape (`'\\n'`, `'\\u{...}'`), or
    `'` + identifier + `'`.
    """
    if i + 1 >= len(line):
        return False
    if line[i + 1] == "\\":
        return True
    j = i + 1
    while j < len(line) and (line[j].isalnum() or line[j] == "_"):
        j += 1
    return j > i + 1 and j < len(line) and line[j] == "'"


def _rs_strip_strings(text):
    """Rust text with string-literal contents blanked.

    A tainted name that merely appears inside a literal ("echo cmd") is
    inert text, not a variable reference — blanking it keeps flow checks
    from matching it. `{...}` interpolations of a `format!` string are
    live code and are kept; other literal contents (including char
    literals) are dropped. Lifetimes (`&'static`) are not strings.
    Raw strings (`r"..."`, `r#"..."#`) and byte strings (`b"..."`) are
    blanked the same way.
    """
    out = []
    i, n = 0, len(text)

    def _blank_dq(start, is_format):
        """(end, blanked) for a "..." string starting at start."""
        j = start + 1
        parts = ['"']
        while j < n:
            c = text[j]
            if c == "\\":
                j += 2
                continue
            if c == '"':
                return j + 1, "".join(parts) + '"'
            if is_format and c == "{":
                if j + 1 < n and text[j + 1] == "{":
                    j += 2  # escaped literal brace
                    continue
                k = text.find("}", j + 1)
                if k == -1:
                    return n, "".join(parts) + '"'
                parts.append(text[j:k + 1])
                j = k + 1
                continue
            if is_format and c == "}" and j + 1 < n and text[j + 1] == "}":
                j += 2  # escaped literal brace
                continue
            j += 1
        return n, "".join(parts) + '"'

    def _blank_raw(start, hashes, is_format):
        """(end, blanked) for a raw string starting at start."""
        closer = '"' + '#' * hashes
        j = start + 1
        parts = ['"']
        while j < n:
            if text.startswith(closer, j):
                return j + len(closer), "".join(parts) + closer
            c = text[j]
            if is_format and c == "{":
                if j + 1 < n and text[j + 1] == "{":
                    j += 2
                    continue
                k = text.find("}", j + 1)
                if k == -1:
                    return n, "".join(parts) + closer
                parts.append(text[j:k + 1])
                j = k + 1
                continue
            if is_format and c == "}" and j + 1 < n and text[j + 1] == "}":
                j += 2
                continue
            j += 1
        return n, "".join(parts) + closer

    while i < n:
        ch = text[i]
        start = None
        hashes = 0
        raw = False
        if ch == "r" and i + 1 < n and text[i + 1] == '"':
            start, raw = i + 1, True
        elif ch == "r" and i + 1 < n and text[i + 1] == "#":
            j = i + 1
            while j < n and text[j] == "#":
                j += 1
            if j < n and text[j] == '"':
                start, hashes, raw = j, j - (i + 1), True
        elif ch == "b" and i + 2 < n and text[i + 1] == "r" \
                and text[i + 2] == '"':
            start, raw = i + 2, True
        elif ch == "b" and i + 2 < n and text[i + 1] == "r" \
                and text[i + 2] == "#":
            j = i + 2
            while j < n and text[j] == "#":
                j += 1
            if j < n and text[j] == '"':
                start, hashes, raw = j, j - (i + 2), True
        elif ch == "b" and i + 1 < n and text[i + 1] == '"':
            start = i + 1
        if start is not None:
            is_format = bool(re.search(r"format!\s*\($", text[:start]))
            out.append(text[i:start])
            if raw:
                end, blanked = _blank_raw(start, hashes, is_format)
            else:
                end, blanked = _blank_dq(start, is_format)
            out.append(blanked)
            i = end
            continue
        if ch == '"':
            is_format = bool(re.search(r"format!\s*\($", text[:i]))
            end, blanked = _blank_dq(i, is_format)
            out.append(blanked)
            i = end
            continue
        if ch == "'":
            if _rs_char_literal(text, i):
                j = i + 1
                while j < n:
                    if text[j] == "\\":
                        j += 2
                        continue
                    if text[j] == "'":
                        break
                    j += 1
                out.append("''")
                i = j + 1 if j < n else n
                continue
            out.append(ch)  # lifetime: not a string
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _rs_format_taint(rhs, tainted):
    """Tainted var flowing through a Rust format!/concat build, or None.

    `format!("...{}", x)` and `"a" + &x` build a new string from x, so
    the result carries x's taint; other calls may sanitize, so only
    these string-building shapes propagate. String contents are blanked
    first: a tainted name that merely appears inside a literal is inert.
    """
    blank = _rs_strip_strings(rhs)
    if "format!" not in blank and not (
            "+" in blank and ('""' in blank or "+ &" in blank
                              or "+&" in blank)):
        return None
    return tainted_in_call(blank, tainted)


# RHS shapes of a dynamically-built Rust string (without the `lhs =`).
_RS_CONCAT_RES = [
    # "<lit>" [+ .to_string()/.to_owned()] + non-literal
    r'"(?:[^"\\]|\\.)*"\s*(?:\.\s*(?:to_string|to_owned)\s*\(\s*\))?'
    r'\s*\+\s*(?![\s"])',
    # String::from("<lit>") + non-literal
    r'String::from\s*\(\s*"(?:[^"\\]|\\.)*"\s*\)\s*\+\s*(?![\s"])',
    # <expr> + "<lit>"
    r"[A-Za-z_][\w.\[\]()]*\s*\+\s*\"",
]


def _rs_rhs_built(rhs):
    """True if a Rust assignment RHS builds a string dynamically.

    A `format!` with a literal format string and no `{}` placeholder is
    a constant, not a build; a `format!` over a variable template stays
    a build (its contents are unknown).
    """
    if "format!" in rhs:
        m = re.search(r'format!\s*\(\s*"([^"\\]*(?:\\.[^"\\]*)*)"', rhs)
        if m is not None and "{" not in m.group(1):
            return False
        return True
    return any(re.search(p, rhs) for p in _RS_CONCAT_RES)


def _rs_extractor_param(part):
    """(extractor, param) if a Rust handler parameter carries web input.

    Axum destructured `Query(params): Query<Params>` and actix/plain
    `path: web::Path<String>` — the parameter itself is the request
    input, with no call site to seed it from. Anything else is None.
    """
    m = re.match(
        r"\s*(?:web::)?(Query|Json|Form|Path)\s*\(\s*(?:mut\s+)?"
        r"([A-Za-z_]\w*)\s*\)", part)
    if m:
        return m.group(1), m.group(2)
    m = re.match(
        r"\s*(?:mut\s+)?([A-Za-z_]\w*)\s*:\s*&?\s*(?:web::)?"
        r"(Query|Json|Form|Path)\b", part)
    if m:
        return m.group(2), m.group(1)
    return None


def _rb_code_text(text):
    """Ruby text with comments stripped, string-aware across lines.

    `#` starts a comment only outside a string: a `#` inside
    `"..."`, `'...'` or backticks is literal text (e.g. `"user #1"`),
    and `#{...}` inside `"..."/backticks is live interpolation that
    must survive. `%x`/`%q`/`%Q`/`%w`/`%i`/`%r`/`%s` literals are
    consumed as strings too, so a `#` inside `%x[echo #tag]` does not
    truncate the command. Unlike the old per-line stripper, a string
    opened on one line keeps consuming later lines until it closes,
    so a `#` (or `#{...}`) on a continuation line of a multi-line
    `%Q{...}` is string content, not a comment.
    """
    out = []
    i, n = 0, len(text)
    pairs = {"(": ")", "[": "]", "{": "}", "<": ">"}

    def _consume_string(j, quote):
        """Copy a quoted string starting at j; return the end index."""
        out.append(text[j])
        j += 1
        while j < n:
            c = text[j]
            if c == "\\":
                out.append(text[j:j + 2])
                j += 2
                continue
            if quote in "\"`" and c == "#" and j + 1 < n \
                    and text[j + 1] == "{":
                out.append("#{")
                j += 2
                depth = 1
                while j < n and depth:
                    c2 = text[j]
                    if c2 == "\\":
                        out.append(text[j:j + 2])
                        j += 2
                        continue
                    if c2 in "\"'`":
                        j = _consume_string(j, c2)
                        continue
                    if c2 == "{":
                        depth += 1
                    elif c2 == "}":
                        depth -= 1
                    out.append(c2)
                    j += 1
                continue
            out.append(c)
            j += 1
            if c == quote:
                break
        return j

    def _consume_percent(j):
        """Copy a %x/%q/... (or bare %...) literal starting at j.

        Returns the end index. The delimiter is text[j+2] after a kind
        letter (%x, %q, ...), or text[j+1] for a bare %() literal.
        """
        if text[j + 1] in "xqQwirs":
            d = text[j + 2]
            out.append(text[j:j + 3])
            j += 3
        else:
            d = text[j + 1]
            out.append(text[j:j + 2])
            j += 2
        if d in pairs:
            depth = 1
            while j < n:
                c = text[j]
                if c == "\\":
                    out.append(text[j:j + 2])
                    j += 2
                    continue
                if c == d:
                    depth += 1
                elif c == pairs[d]:
                    depth -= 1
                    if depth == 0:
                        out.append(c)
                        return j + 1
                out.append(c)
                j += 1
            return j
        while j < n:
            c = text[j]
            if c == "\\":
                out.append(text[j:j + 2])
                j += 2
                continue
            out.append(c)
            j += 1
            if c == d:
                break
        return j

    while i < n:
        ch = text[i]
        if ch in "\"'`":
            i = _consume_string(i, ch)
            continue
        if ch == "%" and i + 1 < n:
            # %x/%q/%w/... or bare %(...) string literal — but only in
            # value position, not `a % b` (modulo): the previous
            # non-space char must not end an expression.
            nxt = text[i + 1]
            if (nxt in "xqQwirs" and i + 2 < n
                    and not text[i + 2].isalnum()
                    and text[i + 2] not in " \t\r\n") \
                    or (nxt not in " \t\r\n" and not nxt.isalnum()
                        and nxt not in "\"'`"):
                k = i - 1
                while k >= 0 and text[k] in " \t\r\n":
                    k -= 1
                if k < 0 or text[k] in "=([,{;!&|<>+-*/%?:~^":
                    i = _consume_percent(i)
                    continue
        if ch == "#":
            # Comment runs to the end of this line only; the newline
            # itself is kept so later lines keep their positions.
            j = text.find("\n", i)
            i = n if j == -1 else j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_line_comment(line, markers, lang=None):
    """Line up to its first comment marker that lies outside a string.

    Splitting on the marker alone also cuts one inside a literal, which
    threw away the rest of
    ``u := "http://" + r.URL.Query().Get("host")`` — the taint source
    included — so the flow was invisible (issue #151).

    A ``/* */`` block comment is skipped rather than scanned, so a
    quote inside one (``/* don't */``) cannot flip the state and keep a
    real trailing comment alive, which would taint an assignment from
    the comment's own text.

    For Rust, a lifetime apostrophe (`&'static`) is not a string
    delimiter: it must not open quote state and swallow the rest of
    the line.
    """
    in_str = None
    in_block = False
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if in_block:
            if line.startswith("*/", i):
                in_block = False
                i += 2
                continue
            i += 1
            continue
        if in_str:
            # A backtick string is raw in Go: no escapes, so a trailing
            # backslash does not swallow the closing delimiter.
            if ch == "\\" and in_str != "`":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if line.startswith("/*", i):
            in_block = True
            i += 2
            continue
        if ch in "\"'`":
            if ch == "'" and lang == "rs" \
                    and not _rs_char_literal(line, i):
                i += 1  # Rust lifetime: not a string
                continue
            in_str = ch
            i += 1
            continue
        if any(line.startswith(mark, i) for mark in markers):
            return line[:i]
        i += 1
    return line


def _rb_code_line(line):
    """Ruby line with comments stripped, string-aware."""
    return _rb_code_text(line)


def _code_line(line, lang):
    """Line with comments stripped (Go/C# //, Ruby # outside strings).

    A comment naming a source (e.g. `# params are validated`) must not
    taint an assignment, and a sink named only in a comment must not
    flag. Ruby `#{...}` interpolation is kept: `#` followed by `{`
    inside a string is code, not a comment.
    """
    if lang in ("go", "rs"):
        return _strip_line_comment(line, ("//",), lang)
    if lang == "cs":
        # C# uses // line comments like Go; a sink or source named only
        # in a comment must stay silent (issue #42).
        return _strip_line_comment(line, ("//",), lang)
    if lang == "rb":
        return _rb_code_line(line)
    return line


# Tokens that can change quote/comment state while scanning a line.
# Used by _in_string to jump between interesting positions instead of
# walking every character (issue #141: a 1 MB minified line makes the
# per-character walk quadratic when called for each match on the line).
_IN_STR_RE = re.compile(r"""//|/\*|\*/|["'`\\]""")


# Cache of computed string/comment spans per line (issue #691).
# _in_string is asked once per regex match and once per call site, so
# a one-line minified file asks the same question thousands of times;
# rescanning the line from position 0 for each one is quadratic in
# line length. Spans are computed once per distinct line and reused;
# the cache is bounded by total retained line text (files are capped
# at 1 MB, so one file's lines always fit) and evicts oldest first.
_STRING_SPANS_CACHE = {}
_STRING_SPANS_BYTES = 0
_STRING_SPANS_BUDGET = 8 * 1024 * 1024


def _compute_string_spans(line, lang):
    """[(start, end)] spans of string literals and comments on a line.

    One linear pass with the same token state machine as _in_string,
    so the spans answer exactly the questions _in_string answers.
    A span (s, e) covers positions s < pos <= e: the opening quote
    itself is code, the closing quote is still string, and a comment
    runs to end of line. Unterminated strings and block comments run
    to end of line.
    """
    spans = []
    in_str = None
    in_block_comment = False
    str_start = None
    comment_start = None
    i = 0
    n = len(line)
    c_like = lang in ("js", "go", "php", "cs", "rs")
    while i < n:
        m = _IN_STR_RE.search(line, i)
        if m is None:
            break
        j = m.start()
        tok = m.group(0)
        if in_block_comment:
            if tok == "*/":
                spans.append((comment_start, j))
                in_block_comment = False
            i = m.end()
            continue
        if in_str:
            if tok == "\\":
                i = j + 2
                continue
            if tok == in_str:
                spans.append((str_start, j))
                in_str = None
            i = m.end()
            continue
        if c_like and tok == "//":
            spans.append((j, n))
            break  # rest of the line is a comment
        if c_like and tok == "/*":
            in_block_comment = True
            comment_start = j
            i = m.end()
            continue
        if tok in "\"'`":
            if tok == "'" and lang == "rs" \
                    and not _rs_char_literal(line, j):
                pass  # Rust lifetime (e.g. &'static): not a string
            else:
                in_str = tok
                str_start = j
        i = m.end()
    if in_str is not None:
        spans.append((str_start, n))
    if in_block_comment:
        spans.append((comment_start, n))
    return spans


def _string_spans(line, lang):
    """(starts, ends) of the string/comment spans on a line, cached.

    The cached value is a pair of tuples so _in_string can binary
    search it without rebuilding a list per query.
    """
    global _STRING_SPANS_BYTES
    key = (line, lang)
    hit = _STRING_SPANS_CACHE.get(key)
    if hit is not None:
        return hit
    spans = _compute_string_spans(line, lang)
    value = (tuple(s for s, _e in spans), tuple(e for _s, e in spans))
    _STRING_SPANS_CACHE[key] = value
    _STRING_SPANS_BYTES += len(line)
    while (_STRING_SPANS_BYTES > _STRING_SPANS_BUDGET
           and _STRING_SPANS_CACHE):
        old_key, _old = _STRING_SPANS_CACHE.popitem(last=False)
        _STRING_SPANS_BYTES -= len(old_key[0])
    return value


def _in_string(line, pos, lang=None):
    """True if pos lies inside a quoted string on this line.

    Tracks quote state with backslash escapes, like call_args does.
    An assignment written inside a string (e.g. SQL text
    "… WHERE id = #{params[:id]}") is not an assignment at all, so
    it must not taint a variable. For js/go/php, a `//` or `/* */`
    comment before pos also counts: an apostrophe inside a comment
    must not flip the quote state and hide a later assignment.

    The quote state is answered from the line's string/comment spans
    (computed once per line, issue #691) instead of rescanning the
    line from position 0 on every call.
    """
    starts, ends = _string_spans(line, lang)
    idx = bisect.bisect_left(starts, pos) - 1
    return idx >= 0 and pos <= ends[idx]


def _assign_match(code, pat, lang=None):
    """First `pat` match not starting inside a string literal, else None."""
    for m in re.finditer(pat, code):
        if not _in_string(code, m.start(), lang):
            return m
    return None


def _rb_statement_spans(code):
    """[(start_offset, statement)] for each `;`/newline-separated part.

    Splitting is string-aware via `_rb_string_spans`, so a `;` or
    newline inside a `%Q{...; ...}` literal (any delimiter) never
    splits it, while a multi-line `%Q` assignment stays one statement
    and a newline between two real statements still separates them.
    """
    spans = _rb_string_spans(code)
    parts, start, i, s = [], 0, 0, 0
    while i < len(code):
        while s < len(spans) and spans[s][1] <= i:
            s += 1
        if s < len(spans) and spans[s][0] <= i < spans[s][1]:
            i = spans[s][1]
            continue
        if code[i] in ";\n":
            parts.append((start, code[start:i]))
            start = i + 1
        i += 1
    parts.append((start, code[start:]))
    return [(o, p) for o, p in parts if p.strip()]


def _rb_statements(code):
    """Split Ruby code on `;` and newlines outside string literals.

    One physical line can hold several statements (`a = 1; b =
    params[:x]`); taint must be tracked per statement, in order, or a
    later statement's source taints the wrong variable and the earlier
    statement's clean reassignment is never seen.
    """
    return [stmt for _, stmt in _rb_statement_spans(code)]


_RB_ASSIGN_PAT = (r"([@$]{0,2}[A-Za-z_]\w*)\s*"
                  r"(\|\|=|&&=|=(?![=>]))\s*(.+)")


def _rb_assign_match(stmt, spans=None, base=0):
    """(var, op, rhs) for the first assignment in a Ruby statement.

    The variable token keeps its sigil — `@q`, `@@q` and `$q` are
    distinct from the bare local `q` — and a match whose variable
    starts inside a string span is skipped in favour of a later real
    assignment in the same statement, so printed text such as
    `puts 'q = "safe"'` never clears formatted state. `spans` (from
    `_rb_string_spans` on the whole text, with `base` the statement's
    offset) avoids recomputing spans per statement.
    """
    if spans is None:
        spans = _rb_string_spans(stmt)
    for m in re.finditer(_RB_ASSIGN_PAT, stmt, re.DOTALL):
        pos = base + m.start()
        if any(a <= pos < b for a, b, _ in spans):
            continue
        return m.group(1), m.group(2), m.group(3)
    return None


def _rb_hash_literal(rhs):
    """True if rhs is (only) a hash literal, possibly unterminated.

    `{name: x}` is a hash; `{sql: x}[:sql]` hands back the stored
    value, not the hash, so it must not earn the hash exemption. An
    unterminated `{` counts as a hash: the literal was cut by
    statement splitting and continues in a later statement.
    """
    s = rhs.strip()
    if not s.startswith("{"):
        return False
    spans = _rb_string_spans(s)
    depth, i, p = 0, 0, 0
    while i < len(s):
        while p < len(spans) and spans[p][1] <= i:
            p += 1
        if p < len(spans) and spans[p][0] <= i < spans[p][1]:
            i = spans[p][1]
            continue
        if s[i] == "{":
            depth += 1
        elif s[i] == "}":
            depth -= 1
            if depth == 0:
                return not s[i + 1:].strip()
        i += 1
    return True


def _rb_truthiness(rhs, truthy):
    """True/False if rhs is known truthy / nil-or-false, else None.

    Only nil and false are falsy in Ruby. A string, number, symbol,
    regex, hash or array literal is truthy; a bare variable copies
    its known truthiness. Anything else (a call, an expression) is
    unknown.
    """
    s = rhs.strip()
    while s.startswith("(") and s.endswith(")"):
        s = s[1:-1].strip()
    if s in ("nil", "false"):
        return False
    if s == "true":
        return True
    if s and (s[0] in "\"'`%[{/" or s[0] == ":"
            or s[0].isdigit()
            or (s[0] in "+-" and len(s) > 1 and s[1].isdigit())):
        return True
    if re.fullmatch(r"[@$]{0,2}[A-Za-z_]\w*", s):
        return truthy.get(s)
    return None


_PY_PREFIX_RE = re.compile(r"[rRbBuUfF]*")
_PHP_VAR_RE = re.compile(r"\$[A-Za-z_]\w*")
_IDENT_RE = re.compile(r"[A-Za-z_$][\w$]*")


def _blank_strings_keep_interp(text, lang):
    """Text with string-literal contents blanked, live interpolations kept.

    A tainted name that merely appears inside a literal ("call u") is
    inert text, not a variable reference — but f-string `{u}`, JS
    template `${u}` and PHP `"$u"` interpolations ARE live code and are
    kept, so derived-expression taint (issue #222) can see them. String
    prefixes (f/r/b/u) are blanked too, so `u"..."` does not read as a
    reference to a variable named u. Only py/js/go/php are handled; other
    languages are returned unchanged.
    """
    if lang not in ("py", "js", "go", "php"):
        return text
    if '"' not in text and "'" not in text and "`" not in text:
        return text  # no string literal: nothing to blank
    out = []
    i, n = 0, len(text)

    def _interp_end(j, opener, closer):
        """Index just past the `closer` matching the opener at j.

        Strings nested inside the interpolation are skipped as units,
        so a `}` inside one cannot end the interpolation early.
        """
        depth = 0
        while j < n:
            c = text[j]
            if c in "\"'`":
                j = _string_end(j)
                continue
            if c == opener:
                depth += 1
            elif c == closer:
                depth -= 1
                if depth == 0:
                    return j + 1
            j += 1
        return n

    def _string_end(j):
        """Index just past the string starting at j (j at the quote)."""
        q = text[j]
        k = j + 1
        while k < n:
            if text[k] == "\\":
                k += 2
                continue
            if text[k] == q:
                return k + 1
            k += 1
        return n

    while i < n:
        # --- string start at i? (pos-based matching: text[i:] would copy
        # the rest of the line on every character, quadratic on long lines)
        prefix, quote, triple, interp = "", None, False, False
        if lang == "py":
            m = _PY_PREFIX_RE.match(text, i)
            pre = m.group(0)
            j = i + len(pre)
            if text[j:j + 3] in ("\"\"\"", "'''"):
                quote, triple = text[j:j + 3], True
            elif j < n and text[j] in "\"'":
                quote = text[j]
            if quote:
                prefix, interp = pre, ("f" in pre or "F" in pre)
        elif lang == "js":
            if text[i] in "\"'`":
                quote = text[i]
                interp = quote == "`"
        elif lang == "go":
            if text[i] in "\"`":
                quote = text[i]
        elif lang == "php":
            if text[i] in "\"'":
                quote = text[i]
                interp = quote == '"'
        if quote is None:
            out.append(text[i])
            i += 1
            continue
        # blank the prefix + opening quote
        open_end = i + len(prefix) + len(quote)
        out.append(" " * (open_end - i))
        i = open_end
        close = quote[-1] if triple else quote
        # --- consume the string body ---
        while i < n:
            c = text[i]
            if c == "\\":
                out.append("  ")
                i += 2
                continue
            if triple:
                if text[i:i + 3] == quote:
                    out.append("   ")
                    i += 3
                    break
            elif c == close:
                out.append(" ")
                i += 1
                break
            if interp and lang == "py" and c == "{":
                if text[i + 1:i + 2] == "{":
                    out.append("  ")
                    i += 2
                    continue
                end = _interp_end(i, "{", "}")
                out.append("{")
                out.append(_blank_strings_keep_interp(
                    text[i + 1:end - 1], lang))
                out.append("}")
                i = end
                continue
            if interp and lang == "py" and c == "}":
                if text[i + 1:i + 2] == "}":
                    out.append("  ")
                    i += 2
                    continue
                out.append(" ")
                i += 1
                continue
            if interp and lang == "js" and c == "$" \
                    and text[i + 1:i + 2] == "{":
                end = _interp_end(i + 1, "{", "}")
                out.append("${")
                out.append(_blank_strings_keep_interp(
                    text[i + 2:end - 1], lang))
                out.append("}")
                i = end
                continue
            if interp and lang == "php" and c == "$":
                m = _PHP_VAR_RE.match(text, i)
                if m:
                    out.append(m.group(0))
                    i += len(m.group(0))
                    if i < n and text[i] == "[":
                        end = _interp_end(i, "[", "]")
                        out.append("[")
                        out.append(_blank_strings_keep_interp(
                            text[i + 1:end - 1], lang))
                        out.append("]")
                        i = end
                    continue
                if text[i + 1:i + 2] == "{":
                    end = _interp_end(i + 1, "{", "}")
                    out.append("${")
                    out.append(_blank_strings_keep_interp(
                        text[i + 2:end - 1], lang))
                    out.append("}")
                    i = end
                    continue
                out.append(" ")
                i += 1
                continue
            if interp and lang == "php" and c == "{" \
                    and text[i + 1:i + 2] == "$":
                end = _interp_end(i, "{", "}")
                out.append("{")
                out.append(_blank_strings_keep_interp(
                    text[i + 1:end - 1], lang))
                out.append("}")
                i = end
                continue
            out.append(" ")
            i += 1
    return "".join(out)


# Bare calls that build a string from their argument instead of
# validating it: taint flows through them (issue #222).
_PURE_CTORS = {"py": {"str"}, "js": {"String"}, "go": set(), "php": set()}
# Last segment of a dotted callee that builds a string from its
# arguments: `"{}".format(u)`, `fmt.Sprintf("%s", q)`.
_STRING_BUILDERS = {"format", "Sprintf", "sprintf"}
# Keywords that look like calls (`if (u)`) but are not function calls.
_CALL_KEYWORDS = {"if", "elif", "else", "for", "while", "return", "switch",
                  "catch", "and", "or", "not", "in", "is", "typeof", "echo",
                  "foreach", "elseif"}


def _var_ref(code, var):
    """True if `var` is referenced as a value, not as a property name.

    `myctx.query.id` must not count as a reference to a variable named
    `id` (issue #222 follow-up): the name after a `.` is a property,
    while `u.strip()`, `d["k"]` and `u + "x"` reference the variable.
    """
    return re.search(r"(?<![\w$.@])" + re.escape(var) + r"(?![\w])",
                     code) is not None


def _strip_nonpropagating_calls(code, tainted, lang):
    """Code with bare function-call spans removed (issue #222).

    A call may validate or sanitize, so `sanitize(u)` and
    `path.resolve(BASE, f)` do not propagate taint. Kept: a call on a
    tainted receiver (`u.strip()`, `args.get(...)`), a known-pure
    constructor (`str(u)`, `String(u)`), and a known string-builder
    (`"...".format(u)`, `fmt.Sprintf("%s", q)`).
    """
    out = []
    i, n = 0, len(code)
    while i < n:
        m = _IDENT_RE.match(code, i)
        if not m:
            out.append(code[i])
            i += 1
            continue
        name = m.group(0)
        j = i + len(name)
        k = j
        while k < n and code[k] == " ":
            k += 1
        if k < n and code[k] == "(" and name not in _CALL_KEYWORDS:
            # immediate receiver: identifier before `.` / `->` ahead of
            # this callee (`u` in `u.strip(`, `$args` in `$args->get(`).
            # A backwards scan (no code[:q] slice) keeps long lines fast.
            recv = None
            p = i - 1
            while p >= 0 and code[p] == " ":
                p -= 1
            if p >= 0 and code[p] == ".":
                recv = _ident_ending_at(code, p)
            elif p >= 1 and code[p - 1:p + 1] == "->":
                recv = _ident_ending_at(code, p - 1)
            keep = ((recv is not None and recv in tainted)
                    or name in _PURE_CTORS.get(lang, ())
                    or name in _STRING_BUILDERS)
            if not keep:
                depth, p = 0, k
                while p < n:
                    c = code[p]
                    if c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    p += 1
                end = p + 1 if p < n else n
                out.append(" " * (end - i))
                i = end
                continue
        out.append(code[i:j])
        i = j
    return "".join(out)


def _ident_ending_at(code, end):
    """Identifier ending just before `end`, or None (issue #222).

    A backwards scan over identifier characters only, so the cost is
    the identifier length, not the line length.
    """
    j = end
    while j > 0 and (code[j - 1].isalnum() or code[j - 1] in "_$"):
        j -= 1
    if j < end and (code[j].isalpha() or code[j] in "_$"):
        return code[j:end]
    return None


_derived_pat_cache = {}


def _derived_pat(tainted):
    """Compiled value-reference pattern for a tainted-name set,
    memoised: the set grows one name at a time during a fixpoint, so
    rebuilding and recompiling the alternation on every call would
    thrash the regex cache."""
    key = tuple(tainted)
    pat = _derived_pat_cache.get(key)
    if pat is None:
        names = "|".join(re.escape(v) for v in tainted)
        pat = re.compile(r"(?<![\w$.@])(?:" + names + r")(?![\w])")
        if len(_derived_pat_cache) >= 256:
            _derived_pat_cache.clear()
        _derived_pat_cache[key] = pat
    return pat


def _derived_taint(rhs, tainted, lang):
    """Tainted var flowing into an assignment RHS through a pure derived
    expression (issue #222), or None.

    Concatenation, interpolation, method/attribute access on the tainted
    value, subscripting, conditionals and container literals all carry
    the taint; a bare function call wrapping the value (sanitize(u),
    escape(u)) does not — the call may validate — except for known-pure
    constructors (str(u), String(u)) and string-builders
    (`"...".format(u)`, `fmt.Sprintf`). String-literal contents are
    inert: a tainted name that merely appears inside one does not count,
    while f-string / template / PHP-double-quoted interpolations are
    live code.
    """
    if lang not in ("py", "js", "go", "php") or not tainted:
        return None
    # One combined value-reference pattern for all tainted names: a
    # single C-level regex pass over the RHS instead of one search per
    # name. It is also the cheap gate — blanking and call-stripping
    # only remove references, so a raw RHS with no value reference
    # cannot gain one. The second search runs only when the gate
    # passes, and returns the matched name directly.
    pat = _derived_pat(tainted)
    if pat.search(rhs) is None:
        return None
    code = _strip_nonpropagating_calls(
        _blank_strings_keep_interp(rhs, lang), tainted, lang)
    # A line holding several statements (`a = 1; b = u`, minified
    # `var a = 1, b = u`) matches the first assignment and swallows the
    # rest into its RHS — a tainted name there belongs to a later
    # statement, not this one, so the flow must not be attributed here.
    # A trailing `;` is just the statement terminator.
    body = code.strip()
    if body.endswith(";"):
        body = body[:-1]
    if ";" in body or re.search(r",\s*[A-Za-z_$][\w$]*\s*=", body):
        return None
    m = pat.search(code)
    return m.group(0) if m else None


_AUGASSIGN_PATTERNS = {
    "py": re.compile(r"(?<!\w)([A-Za-z_]\w*)\s*\+=\s*(.+)"),
    "js": re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\+=\s*(.+)"),
    "go": re.compile(r"(?<!\w)([A-Za-z_]\w*)\s*\+=\s*(.+)"),
    # PHP string concat-assign is `.=`; numeric `+=` does not build a path.
    "php": re.compile(r"(?<!\w)(\$[A-Za-z_]\w*)\s*\.=\s*(.+)"),
}


def _augassign_match(code, lang):
    """(lhs, rhs) for `lhs += rhs` (PHP: `lhs .= rhs`), else None."""
    pat = _AUGASSIGN_PATTERNS.get(lang)
    if not pat:
        return None
    m = pat.search(code)
    return (m.group(1), m.group(2)) if m else None


def _copy_assign(code, lang):
    """(lhs, rhs_var) if `code` is a plain copy `lhs = var`, else None.

    Only a bare identifier on the right counts; a call such as
    sanitize(u) is not a copy, so taint does not flow through it.
    Ruby lines can hold several statements, so each statement is
    tried in order.
    """
    stmts = _rb_statements(code) if lang == "rb" else [code]
    for stmt in stmts:
        for pat in ASSIGN_PATTERNS[lang]:
            if lang == "js" and "{" in _as_compiled(pat).pattern:
                continue  # JS destructuring: group(1) is a name list,
                # not a single variable. The Ruby sigil pattern
                # ([@$]{1,2}...) only has a `{1,2}` quantifier, so it
                # must NOT be skipped: `@q = q` copies into @q, and
                # skipping it would match the bare `q` inside `@q`.
            m = _assign_match(stmt, pat, lang)
            if not m:
                continue
            lhs, rhs = m.group(1), m.group(2)
            # avoid `==`, `!=`, `<=`, `>=` false matches
            if re.match(r"[@$]{0,2}[A-Za-z_$\w]*\s*[=!<>]=\s*", stmt[m.start():]):
                continue
            var = re.fullmatch(r"\s*([@$]{0,2}[A-Za-z_$][\w$]*)\s*;?\s*", rhs)
            if var:
                return (lhs, var.group(1))
    return None


def find_tainted_vars(lines, lang, returners=None, seeds=None):
    """Return {var_name: source_description} for tainted variables.

    Source assignments are found first; plain copies of tainted variables
    (u = src; w = u) are then propagated to a fixpoint. `returners` maps
    helper names whose return value is tainted to a source description, so
    `x = helper()` is a source; `seeds` pre-taints helper parameters (see
    _interproc_facts).
    """
    returners = returners or {}
    tainted = dict(seeds or {})
    if lang not in ASSIGN_PATTERNS:
        return tainted  # e.g. Dockerfile: no taint model, rules are textual
    for line in lines:
        code = _code_line(line, lang)
        stmts = _rb_statements(code) if lang == "rb" else [code]
        for stmt in stmts:
            for pat in ASSIGN_PATTERNS[lang]:
                m = _assign_match(stmt, pat, lang)
                if not m:
                    continue
                lhs, rhs = m.group(1), m.group(2)
                if _source_hit(rhs, lang):
                    desc = rhs.strip()[:60]
                else:
                    desc = _returner_desc(rhs, returners)
                    if desc is None and lang == "js" and "{" in _as_compiled(pat).pattern:
                        # Destructuring the request object itself
                        # (`const {query} = req`, issue #222): each name
                        # is user input, like req.query.
                        bare = rhs.strip().rstrip(";").strip()
                        if bare in ("req", "request"):
                            desc = bare
                    if desc is None:
                        continue
                # destructuring: mark each name
                if lang == "js" and "{" in _as_compiled(pat).pattern:
                    for name in lhs.split(","):
                        name = name.strip().split(":")[0].split("=")[0].strip()
                        if re.match(r"^[A-Za-z_$][\w$]*$", name):
                            tainted[name] = desc
                else:
                    # avoid `==`, `!=`, `<=`, `>=` false matches
                    before = stmt[m.start():]
                    if re.match(r"[@$]{0,2}[A-Za-z_$\w]*\s*[=!<>]=\s*", before):
                        continue
                    tainted[lhs] = desc
                break
        if lang == "rs":
            # stdin reads into an existing buffer (`read_line(&mut x)`)
            # taint the buffer, not an assignment result (issue #43).
            m = re.search(
                r"(?:stdin\s*\(\s*\)|(?<![A-Za-z0-9_.])stdin)\s*\.\s*"
                r"read_(?:line|to_string)\s*\(\s*&mut\s+([A-Za-z_]\w*)",
                code)
            if m:
                tainted.setdefault(m.group(1), m.group(0).strip()[:60])
    changed = True
    while changed:
        changed = False
        for line in lines:
            code = _code_line(line, lang)
            copy = _copy_assign(code, lang)
            if copy and copy[1] in tainted and copy[0] not in tainted:
                tainted[copy[0]] = tainted[copy[1]]
                changed = True
            if (lang in ("py", "js", "go", "php") and tainted
                    and "=" in code and not copy):
                # Taint flows through derived expressions (issue #222):
                # `p = "/data/" + u`, `p = u.strip()`, `p = f"{u}"`.
                # Skipped for plain copies (handled above) and for lines
                # with no assignment at all.
                for pat in ASSIGN_PATTERNS[lang]:
                    m = _assign_match(code, pat, lang)
                    if not m:
                        continue
                    if lang == "js" and "{" in _as_compiled(pat).pattern:
                        break  # destructuring: handled in the first pass
                    # avoid `==`, `!=`, `<=`, `>=` false matches: a
                    # comparison is not an assignment.
                    if re.match(r"[@$]{0,2}[A-Za-z_$\w]*\s*[=!<>]=\s*",
                                code[m.start():]):
                        continue
                    lhs, rhs = m.group(1), m.group(2)
                    src = _derived_taint(rhs, tainted, lang)
                    if src and lhs not in tainted:
                        tainted[lhs] = tainted[src]
                        changed = True
                    break
                # Augmented assignment: `p += u` / PHP `$p .= $u`.
                aug = _augassign_match(code, lang)
                if aug:
                    src = _derived_taint(aug[1], tainted, lang)
                    if src and aug[0] not in tainted:
                        tainted[aug[0]] = tainted[src]
                        changed = True
            if lang == "rs":
                # taint flows through format!/concat builds of a tainted
                # value (issue #43): `let u = format!("...{}", x)`.
                for pat in ASSIGN_PATTERNS["rs"]:
                    m = _assign_match(code, pat, "rs")
                    if not m:
                        continue
                    lhs, rhs = m.group(1), m.group(2)
                    src_var = _rs_format_taint(rhs, tainted)
                    if src_var and lhs not in tainted:
                        tainted[lhs] = tainted[src_var]
                        changed = True
                    break
    return tainted


# Inter-procedural taint (issue #223), within one file: py / js / go only.
_FUNC_DECL = {
    "py": re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\("),
    "js": re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\s*\*?\s*"
                     r"([A-Za-z_$][\w$]*)\s*\("),
    "go": re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\("),
    "rs": re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+"
                     r"([A-Za-z_]\w*)\s*\("),
}
# JS class / object methods have no `function` keyword: `run(cmd) { ... }`.
# A line starting with a name followed by `(...) {` is a method definition
# unless the name is a control keyword (issue #387).
_JS_METHOD_DECL = re.compile(
    r"^\s*(?:(?:static|async|get|set|private|public|protected|readonly|"
    r"override)\s+)*\*?\s*([A-Za-z_$][\w$]*)\s*\(")
_JS_CTRL_KEYWORDS = {"if", "for", "while", "switch", "catch", "with",
                     "do", "else", "try", "return", "class", "function"}
_FUNC_HEAD = {
    "py": r"\bdef\s+",
    "js": r"\bfunction\s*\*?\s*",
    "go": r"\bfunc\s+(?:\([^)]*\)\s*)?",
    "rs": r"\bfn\s+",
}
_PARAM_NAME = {
    "py": r"\s*\*{0,2}([A-Za-z_]\w*)",
    "js": r"\s*(?:\.\.\.)?([A-Za-z_$][\w$]*)",
    "go": r"\s*([A-Za-z_]\w*)",
    # Rust: plain `name: Type`, or a destructured extractor parameter
    # `Query(params): Query<Params>` — the inner name is the parameter.
    "rs": r"\s*(?:(?:web::)?(?:Query|Json|Form|Path)\s*\(\s*(?:mut\s+)?"
          r"([A-Za-z_]\w*)\s*\)|(?:mut\s+)?([A-Za-z_]\w*)\s*:)",
}
_STR_LIT = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`[^`]*`')


def _function_spans(lines, lang):
    """[(name, start, end, param_names)] for each function declared here.

    start/end are 0-based inclusive line indexes of the whole declaration.
    Python bodies end by indentation; js/go bodies by brace matching.
    A parameter that is destructured or unnamed is None.
    """
    spans = []
    for i, line in enumerate(lines):
        code = _code_line(line, lang)
        m = _FUNC_DECL[lang].match(code)
        args = None
        if m:
            args = call_args(line, _FUNC_HEAD[lang] + re.escape(m.group(1)))
        elif lang == "js":
            # Class / object methods have no `function` keyword:
            # `run(cmd) { ... }` (issue #387). A bare call `run(cmd);`
            # must not become a span, so the declaration must open a
            # block — `)` followed by `{`, allowing a TS return type.
            mm = _JS_METHOD_DECL.match(code)
            if mm and mm.group(1) not in _JS_CTRL_KEYWORDS:
                m = mm
                args, nxt = _call_args_at(
                    line, r"(?<![\w$])" + re.escape(mm.group(1)))
                if (args is None or nxt is None
                        or not re.match(r"(?::[^;{]*)?\{",
                                        line[nxt:].lstrip())):
                    m = None
        if not m:
            continue
        name = m.group(1)
        if args is None:
            args = call_args(line, _FUNC_HEAD[lang] + re.escape(name))
        params = []
        if args and args.strip():
            for part in _split_top_level_args(args):
                pm = re.match(_PARAM_NAME[lang], part)
                # the Rust pattern has two groups (destructured extractor
                # vs plain `name: Type`); take whichever matched.
                params.append(next((g for g in pm.groups() if g), None)
                              if pm else None)
        if lang == "py":
            end = i
            for j in range(i + 1, len(lines)):
                if not lines[j].strip():
                    continue
                if _indent(lines[j]) <= _indent(line):
                    break
                end = j
        else:
            end = _brace_end(lines, i, lang)
        spans.append((name, i, end, params))
    return spans


def _brace_end(lines, idx, lang):
    """0-based index of the line closing the first `{` at or after idx."""
    depth, opened = 0, False
    for j in range(idx, len(lines)):
        code = _STR_LIT.sub('""', _code_line(lines[j], lang))
        for ch in code:
            if ch == "{":
                depth += 1
                opened = True
            elif ch == "}":
                depth -= 1
                if opened and depth == 0:
                    return j
    return len(lines) - 1


def _call_sites(lines, lang, name, method=False):
    """Argument lists (top-level split) of each call `name(...)`.

    Declaration headers are skipped so `def run(x):` never seeds itself,
    while calls placed on the same line after `:` / `{` (issue #388)
    are still collected. `obj.name(...)` is ignored unless method=True,
    which collects those `obj.name(...)` calls (issue #387).
    """
    if method:
        pat = r"\." + re.escape(name)
    else:
        pat = r"(?<![\w.$])" + re.escape(name)
    call_re = re.compile(pat + r"\s*\(")
    sites = []
    for i, line in enumerate(lines):
        if name not in line:
            continue  # neither a declaration nor a call of `name`
        code = _code_line(line, lang)
        dm = _FUNC_DECL[lang].match(code)
        if dm:
            _, nxt = _call_args_at(
                line, _FUNC_HEAD[lang] + re.escape(dm.group(1)))
            sep = ":" if lang == "py" else "{"
            pos = line.find(sep, nxt) if nxt is not None else -1
            if pos < 0:
                continue
            body = line[pos + 1:]
            if not call_re.search(_code_line(body, lang)):
                continue
            for args in _iter_call_args([body] + lines[i + 1:], 1, pat):
                sites.append(_split_top_level_args(args))
            continue
        if not call_re.search(code):
            continue
        for args in _iter_call_args(lines, i + 1, pat):
            sites.append(_split_top_level_args(args))
    return sites


def _returner_desc(text, returners):
    """Source description if text calls a tainted-return helper, else None.

    Plain helpers match `name(`; a helper recorded under "method:name"
    (issue #387) matches `obj.name(` instead, so a plain `get(` call is
    never tainted by a method returner of the same name.
    """
    if not returners:
        return None
    # Only helpers actually called in the text can match; collect the
    # called names once instead of compiling a regex per returner on
    # every check (issue #393). Order and matching are unchanged.
    called = set(re.findall(r"([A-Za-z_$][\w$]*)\s*\(", text))
    for name, desc in returners.items():
        if name.startswith("method:"):
            if name[7:] not in called:
                continue
            if re.search(r"\." + re.escape(name[7:]) + r"\s*\(", text):
                return desc
        elif name in called and re.search(
                r"(?<![\w.$])" + re.escape(name) + r"\s*\(", text):
            return desc
    return None


def _flow_desc(text, tainted, lang, returners):
    """Source description of a tainted value in text, or None."""
    var, src = _flow_in(text, tainted, lang)
    if var:
        return tainted[var]
    if src:
        return src
    return _returner_desc(text, returners)


def _span_is_method(lines, lang, start, name, params):
    """True if the function span starting at `start` is a method.

    py: a `def` indented inside a `class` block; go: a `func` with a
    receiver `(...)` before the name; js: a span matched as a class /
    object method rather than a `function` declaration; rs: a first
    parameter that is `self` (issue #387).
    """
    decl = _code_line(lines[start], lang)
    if lang == "go":
        return bool(re.match(r"^\s*func\s+\(", decl))
    if lang == "js":
        return not _FUNC_DECL["js"].match(decl)
    if lang == "rs":
        args = call_args(lines[start], _FUNC_HEAD["rs"] + re.escape(name))
        if args:
            first = _split_top_level_args(args)[0].strip()
            return bool(re.match(r"^&?\s*(?:mut\s+)?self\b", first))
        return False
    if lang == "py":
        ind = _indent(lines[start])
        if ind == 0:
            return False
        for j in range(start - 1, -1, -1):
            if not lines[j].strip():
                continue
            if _indent(lines[j]) < ind:
                return bool(re.match(r"^\s*class\s+[A-Za-z_]", lines[j]))
        return False
    return False


def _method_arg_offset(lines, lang, start, name, params):
    """Call-arg index of the first real parameter of a method span.

    Python methods carry their receiver (`self`/`cls`) as params[0]
    while call sites pass no receiver, so their arguments start at
    params[1]. Go receivers are already stripped by _FUNC_DECL and
    JS methods have none, so both use 0 (issue #387).
    """
    if lang == "py":
        return 1 if params and params[0] in ("self", "cls") else 0
    if lang == "rs":
        args = call_args(lines[start], _FUNC_HEAD["rs"] + re.escape(name))
        if args:
            first = _split_top_level_args(args)[0].strip()
            if re.match(r"^&?\s*(?:mut\s+)?self\b", first):
                return 1
        return 0
    return 0


def _interproc_facts(lines, lang):
    """(scoped, returners) for helpers defined and called in this file.

    scoped: [(param, start, end, source)] for a parameter that every call
    site passes tainted data (a tainted variable, a direct source, or a
    call to a tainted-return helper); the taint holds only inside that
    function's lines. returners: {func_name: source} for a helper that
    returns tainted data on some path. Functions with no call sites keep
    clean parameters, and so does a parameter passed clean on any call,
    to avoid false positives. Iterated to a fixpoint, bounded.

    Methods are matched by name to `obj.method(...)` call sites, with
    the receiver skipped when mapping arguments to parameters, and a
    method that returns tainted data is recorded under "method:name"
    so it only taints `obj.name(` calls (issue #387).
    """
    returners = {}
    if lang not in _FUNC_DECL:
        return [], returners
    funcs = _function_spans(lines, lang)
    if not funcs:
        return [], returners
    seeded = {}  # (function index, param index) -> source
    if lang == "rs":
        # Framework-registered handlers have no call sites, so their
        # extractor parameters (axum Query/Json/Form/Path, actix-web
        # web::Query/...) are never seeded by the call-site walk —
        # seed them directly (issue #43).
        for fi, (name, start, _end, params) in enumerate(funcs):
            decl_args = call_args(lines[start], _FUNC_HEAD["rs"]
                                  + re.escape(name))
            if not decl_args:
                continue
            for k, part in enumerate(_split_top_level_args(decl_args)):
                if k >= len(params) or not params[k]:
                    continue
                hit = _rs_extractor_param(part)
                if hit:
                    seeded[(fi, k)] = "%s extractor parameter" % hit[0]
    # Per-function facts that do not depend on taint — method-ness,
    # return expressions and call sites — are collected once, before
    # the fixpoint (issue #393). Re-collecting every function's call
    # sites by rescanning the whole file on every round made scan
    # time super-linear in the function count.
    func_info = []
    for name, start, end, params in funcs:
        is_method = _span_is_method(lines, lang, start, name, params)
        # Method returners are keyed "method:name" so _returner_desc
        # only matches them as `obj.name(` calls (issue #387).
        key = "method:" + name if is_method else name
        # Method call sites pass no receiver: their arguments start
        # at params[offset] (issue #387).
        offset = (_method_arg_offset(lines, lang, start, name, params)
                  if is_method else 0)
        returns = []
        for idx in range(start, end + 1):
            m = re.search(r"\breturn\b(.*)", _code_line(lines[idx], lang))
            if m:
                returns.append(m.group(1))
        sites = _call_sites(lines, lang, name, method=is_method)
        func_info.append((key, offset, returns, sites))
    for _ in range(len(funcs) + 1):
        flat = {funcs[fi][3][k]: desc for (fi, k), desc in seeded.items()}
        tainted = find_tainted_vars(lines, lang, returners, flat)
        new_rets = dict(returners)
        for key, _offset, returns, _sites in func_info:
            if key in new_rets:
                continue
            for expr in returns:
                desc = _flow_desc(expr, tainted, lang, returners)
                if desc:
                    new_rets[key] = desc
                    break
        new_seeded = dict(seeded)
        for fi, (name, start, _end, params) in enumerate(funcs):
            _key, offset, _returns, sites = func_info[fi]
            if not sites:
                continue
            for k, pname in enumerate(params):
                if not pname or (fi, k) in new_seeded or k < offset:
                    continue
                descs = [_flow_desc(args[k - offset], tainted, lang,
                                    returners)
                         if k - offset < len(args) else None
                         for args in sites]
                if all(descs):
                    new_seeded[(fi, k)] = descs[0]
        if new_rets == returners and new_seeded == seeded:
            break
        returners, seeded = new_rets, new_seeded
    scoped = [(funcs[fi][3][k], funcs[fi][1], funcs[fi][2], desc)
              for (fi, k), desc in seeded.items()]
    return scoped, returners

LOOP_HEAD_RE = re.compile(r"^\s*(for|while|foreach)\b")


def _indent(line):
    return len(line) - len(line.lstrip())


def _taint_step(tainted, origin, line, lang, clear=True, indent=None,
                returners=None):
    """Apply one source line to a running taint map, in place.

    A source assignment taints its target and records the line's indent in
    `origin`. A plain reassignment to a value that uses no tainted variable
    clears the name only when it sits at the same or an outer indent as the
    source: a clean reassignment nested deeper (in an if/else or other
    block) may not run, so the flow is kept. Anything else (e.g. a call that
    still receives a tainted argument) leaves the map unchanged. With
    clear=False only source assignments are applied. A Ruby line holding
    several `;`-separated statements is replayed statement by statement,
    in order, at the line's indent — so `a = params[:x]; a = "clean"`
    ends clean. `||=`/`&&=` never clear: they assign only conditionally,
    so a tainted value already held survives them.
    """
    code = _code_line(line, lang)
    if lang == "rb":
        stmts = _rb_statements(code)
        if len(stmts) > 1:
            ind = indent if indent is not None else _indent(line)
            for stmt in stmts:
                _taint_step(tainted, origin, stmt, lang, clear, indent=ind,
                            returners=returners)
            return
    ind = indent if indent is not None else _indent(line)
    single = find_tainted_vars([line], lang, returners)
    if single:
        tainted.update(single)
        for name in single:
            origin[name] = ind
        return
    copy = _copy_assign(code, lang)
    if copy and copy[1] in tainted:
        tainted[copy[0]] = tainted[copy[1]]
        origin[copy[0]] = ind
        return
    am = None
    if lang in ("py", "js", "go", "php") and tainted and "=" in code:
        # Taint flows through derived expressions (issue #222). The
        # first real assignment match is kept in `am` so the clear
        # branch below can reuse it instead of re-matching the line.
        for pat in ASSIGN_PATTERNS[lang]:
            m = _assign_match(code, pat, lang)
            if not m:
                continue
            if lang == "js" and "{" in _as_compiled(pat).pattern:
                break  # destructuring: handled by find_tainted_vars
            # avoid `==`, `!=`, `<=`, `>=` false matches: a comparison
            # is not an assignment.
            if re.match(r"[@$]{0,2}[A-Za-z_$\w]*\s*[=!<>]=\s*",
                        code[m.start():]):
                continue
            am = m
            lhs, rhs = m.group(1), m.group(2)
            src = _derived_taint(rhs, tainted, lang)
            if src:
                tainted[lhs] = tainted[src]
                origin[lhs] = ind
                return
            break
        # Augmented assignment: `p += u` / PHP `$p .= $u`.
        aug = _augassign_match(code, lang)
        if aug:
            src = _derived_taint(aug[1], tainted, lang)
            if src:
                tainted[aug[0]] = tainted[src]
                origin[aug[0]] = ind
                return
    if lang == "rs":
        # taint flows through a format!/concat build of a tainted value
        # (issue #43): `let u = format!("...{}", x)`.
        for pat in ASSIGN_PATTERNS["rs"]:
            m = _assign_match(code, pat, "rs")
            if not m:
                continue
            lhs, rhs = m.group(1), m.group(2)
            src_var = _rs_format_taint(rhs, tainted)
            if src_var:
                tainted[lhs] = tainted[src_var]
                origin[lhs] = ind
                return
            break
    if not clear:
        return
    if am is not None:
        # Reuse the assignment match the derived block already found
        # (it is a real assignment: comparisons were skipped there).
        lhs, rhs = am.group(1), am.group(2)
        op = code[am.end(1):am.start(2)]
        if "||" not in op and "&&" not in op:
            # A tainted name that merely appears inside a string literal
            # (`bson.M{"username": "fixed"}`, issue #222) is inert text,
            # not a reference — so a mention that survives only inside a
            # literal must not block clearing. The blanker runs only when
            # the raw check blocks, keeping the common clean-reassignment
            # path fast.
            if lhs in tainted and ind <= origin.get(lhs, 0):
                if tainted_in_call(rhs, tainted) is None:
                    del tainted[lhs]
                    origin.pop(lhs, None)
                elif tainted_in_call(
                        _blank_strings_keep_interp(rhs, lang),
                        tainted) is None:
                    del tainted[lhs]
                    origin.pop(lhs, None)
        return
    for pat in ASSIGN_PATTERNS[lang]:
        m = _assign_match(code, pat, lang)
        if not m or (lang == "js" and "{" in _as_compiled(pat).pattern):
            # JS destructuring only: group(1) is a name list, not a
            # single variable. The Ruby sigil pattern's `{1,2}`
            # quantifier must not trigger this skip — it would match
            # the bare `q` inside `@q` and clear the wrong variable.
            continue
        lhs, rhs = m.group(1), m.group(2)
        if re.match(r"[@$]{0,2}[A-Za-z_$\w]*\s*[=!<>]=\s*", code[m.start():]):
            continue
        op = code[m.end(1):m.start(2)]
        if "||" in op or "&&" in op:
            continue  # conditional assignment: never clears
        # A tainted name that merely appears inside a string literal
        # (`bson.M{"username": "fixed"}`, issue #222) is inert text, not
        # a reference — so a mention that survives only inside a literal
        # must not block clearing. The blanker runs only when the raw
        # check blocks, keeping the common clean-reassignment path fast.
        if lhs in tainted and ind <= origin.get(lhs, 0):
            if tainted_in_call(rhs, tainted) is None:
                del tainted[lhs]
                origin.pop(lhs, None)
            elif tainted_in_call(
                    _blank_strings_keep_interp(rhs, lang),
                    tainted) is None:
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
            if LOOP_HEAD_RE.match(lines[j]):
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


# Last prefix computed by _php_tainted_asof: the function is pure in
# (lines, upto_line), so a later call on the same file replays only the
# lines since the last call instead of the whole file. The strong
# reference to lines keeps the identity check exact. Callers only read
# the returned dict, but a copy is returned so a caller can never
# corrupt the cached state.
_php_asof_cache = {"lines": None, "upto": 0, "tainted": {}}


def _php_tainted_asof(lines, upto_line):
    """Tainted PHP vars as of a given call line (1-based, inclusive).

    DESER001-only view of taint: assignments are replayed in order, so
    a reassignment to trusted data — or an assignment that only happens
    after the call — does not count. Taint propagates through plain
    copies ($b = $a) but not through function calls, which may validate
    or sanitize (e.g. path.resolve). Line comments are stripped first
    so a source named only in a comment cannot taint a variable.
    """
    cache = _php_asof_cache
    if cache["lines"] is not lines or upto_line < cache["upto"]:
        tainted = {}
        start = 0
    else:
        tainted = cache["tainted"]
        start = cache["upto"]
    pat = ASSIGN_PATTERNS["php"][0]
    for line in lines[start:upto_line]:
        code = _strip_line_comment(line, ("//", "#"))
        m = re.search(pat, code)
        if not m:
            continue
        if m.start() > 0 and code[m.start() - 1] == "$":
            # $$var = ... writes through a variable variable, not to
            # $var itself (issue #360): it must not untaint $var.
            continue
        lhs, rhs = m.group(1), m.group(2)
        # avoid `==`, `!=`, `<=`, `>=` false matches
        before = code[m.start():]
        if re.match(r"[@$]{0,2}[A-Za-z_$\w]*\s*[=!<>]=\s*", before):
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
    cache["lines"] = lines
    cache["upto"] = upto_line
    cache["tainted"] = tainted
    return dict(tainted)


_IDENT_RE = re.compile(r"[@$]?[A-Za-z_$][\w$]*")


def tainted_in_call(arg_text, tainted):
    """Return the tainted var name flowing into this call, or None.

    The identifiers present in the text are collected once and only
    tainted names among them get the whole-word regex check (issue
    #393): with hundreds of tainted variables, running a freshly
    compiled per-variable regex for each one on every call made the
    interprocedural fixpoint super-linear. Iteration stays in
    tainted-map order, and a name that is not identifier-shaped
    still goes through word_in, so results are unchanged.
    """
    if not tainted:
        return None
    present = set(_IDENT_RE.findall(arg_text))
    for var in tainted:
        if var not in present and _IDENT_RE.fullmatch(var):
            continue
        if word_in(arg_text, var):
            return var
    return None


def _source_call_text(args, m):
    r"""The full source call, not the pattern's prefix (issue #573).

    TAINT_SOURCES patterns stop where the shape ends — ``input\s*\(`` ends at
    the opening paren, and ``os\.environ\.get\s*\(\s*['"]HTTP_`` ends inside
    the key string — so `m.group(0)` is a stub like `input(`. Left as-is it
    reached the console and the JSON/SARIF `taint_flow` field as
    `taint: input( -> system`. Extend to the balanced closing paren, tracking
    quotes so a `)` inside the argument does not end the call early.

    The scan starts at the match, not after it, so a pattern that ends inside a
    string (`...HTTP_`) is recognised as already being inside one. Patterns
    with no unbalanced paren (`request.args`, `sys.argv`) are returned
    unchanged.
    """
    text = m.group(0)
    if "(" not in args[m.start():m.end()]:
        return text
    depth = 0
    quote = None
    escaped = False
    for j in range(m.start(), len(args)):
        ch = args[j]
        if escaped:
            escaped = False
            continue
        if quote:
            if ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0 and j >= m.end() - 1:
                return args[m.start():j + 1]
    return text


def _flow_in(args, tainted, lang):
    """Taint flow into call arguments against an explicit tainted map.

    Returns (var_name_or_None, source_text_or_None). Detects variables
    assigned from tainted sources AND direct source usage such as
    query($_GET['id']) (1-hop).
    """
    if args is None:
        return None, None
    if lang == "rs":
        # A tainted name that merely appears inside a string literal
        # (a column named like the variable, `format!("... id ...")`)
        # is inert text, not a variable reference. Blank literal
        # contents first; `format!` `{...}` interpolations are live
        # code and are kept by _rs_strip_strings.
        args = _rs_strip_strings(args)
    var = tainted_in_call(args, tainted)
    if var:
        return var, tainted[var]
    for pat in TAINT_SOURCES[lang]:
        m = re.search(pat, args)
        if m:
            return None, _source_call_text(args, m)
    return None, None


def _py_comment_at(line):
    """Index where a `#` comment starts on a Python line, or None.

    The `#` must lie outside a string literal: a `#` inside quotes
    (``"#tag"``, ``f"{x}#y"``) is text, not a comment. No other
    language is handled here — `_in_string` already treats `//`
    comments as non-code for js/go/php/cs/rs.
    """
    in_str = None
    i = 0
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
        elif ch == "#":
            return i
        i += 1
    return None


# Characters that can change paren/string state while scanning a call's
# arguments. _call_args_at jumps between them instead of walking every
# character (issue #141).
_PAREN_SCAN_RE = re.compile(r"""["'`\\()]""")


def _call_args_at(line, func_pat, pos=0, lang=None):
    """Argument text of the first func_pat( ... ) call at or after pos.

    Returns (args, next_pos), where next_pos is the index just past
    the call's closing paren, or (None, None) if no call is found.
    Handles nested parens and skips quoted strings, so a `)` inside a
    string literal does not end the call. An unterminated call returns
    the rest of the line with next_pos at its end, as call_args did.

    A match that starts inside a string literal or a comment is not
    a call at all — sink-shaped text that does not run (``# os.system(b)``,
    ``x = "os.system(b)"``) must not be reported (issue #386). When
    `lang` is given, `_in_string` also treats `//` comments as
    non-code for js/go/php/cs/rs, and a `#` comment ends the code
    for py; without it only string literals are skipped.
    """
    comment_at = _py_comment_at(line) if lang == "py" else None
    dnf, ci = _required_literals(func_pat)
    if dnf is not None:
        # the function name must occur at or after pos, or no call
        # can match here (issue #141: skips a whole-line finditer
        # scan for every sink name the line never mentions)
        hay = line[pos:]
        if not _dnf_matches(hay, dnf, ci,
                            hay.lower() if ci else None):
            return None, None
    for m in re.finditer(func_pat + r"\s*\(", line[pos:]):
        start = pos + m.start()
        if comment_at is not None and start >= comment_at:
            return None, None
        if _in_string(line, start, lang):
            continue
        break
    else:
        return None, None
    i = pos + m.end()
    depth = 1
    start = i
    in_str = None
    n = len(line)
    while i < n:
        m2 = _PAREN_SCAN_RE.search(line, i)
        if m2 is None:
            break
        j = m2.start()
        ch = line[j]
        if in_str:
            if ch == "\\":
                i = j + 2
                continue
            if ch == in_str:
                in_str = None
            i = j + 1
        elif ch in "\"'`":
            in_str = ch
            i = j + 1
        elif ch == "(":
            depth += 1
            i = j + 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return line[start:j], j + 1
            i = j + 1
        else:  # backslash outside a string: plain character
            i = j + 1
    return line[start:], len(line)  # unterminated; return what we have


def call_args(line, func_pat, lang=None):
    """Extract the argument text of the first func_pat( ... ) call on a line.

    Handles one level of nested parens. Returns None if no call found.
    """
    args, _ = _call_args_at(line, func_pat, lang=lang)
    return args


def call_args_all(line, func_pat, lang=None):
    """Extract the argument text of every func_pat( ... ) call on a line.

    Same paren/string handling as call_args, applied to each call in
    turn (issue #386): a second sink on the same line, e.g.
    ``os.system(a); os.system(b)``, must be reported too. Returns []
    when the line holds no call; an unterminated call ends the scan.

    A call nested inside another call's arguments is reported too:
    ``os.popen(shlex.quote(os.popen(cmd).read()))`` hides the inner
    sink from a scan that only advances past the outer call — the
    outer call is sanitised away, so without the nested scan the
    inner sink is missed entirely. Nested calls are found by
    rescanning each call's argument text; matches inside strings
    and comments stay excluded, so quoted sink-shaped text is not
    mistaken for a call.
    """
    out = []
    pos = 0
    while True:
        args, nxt = _call_args_at(line, func_pat, pos, lang=lang)
        if args is None:
            return out
        out.append(args)
        # Nested sink calls inside this call's arguments.
        out.extend(call_args_all(args, func_pat, lang=lang))
        if nxt >= len(line):
            return out
        pos = nxt
    return out


def _first_arg(args):
    """Return the first top-level comma-separated argument."""
    parts = _split_top_level_args(args)
    return parts[0] if parts else args


# Characters that can change nesting/string state while splitting
# arguments. _split_top_level_args jumps between them instead of
# walking every character (issue #141).
_SPLIT_SCAN_RE = re.compile(r"""["'`\\(),\[\]{}]""")


def _split_top_level_args(args):
    """Split argument text on top-level commas (nesting/string aware)."""
    parts = []
    depth = 0
    in_str = None
    start = 0
    i = 0
    n = len(args)
    while i < n:
        m = _SPLIT_SCAN_RE.search(args, i)
        if m is None:
            break
        j = m.start()
        ch = args[j]
        if in_str:
            if ch == "\\":
                i = j + 2
                continue
            if ch == in_str:
                in_str = None
            i = j + 1
        elif ch in "\"'`":
            in_str = ch
            i = j + 1
        elif ch in "([{":
            depth += 1
            i = j + 1
        elif ch in ")]}":
            depth -= 1
            i = j + 1
        elif ch == "," and depth == 0:
            parts.append(args[start:j])
            start = j + 1
            i = j + 1
        else:  # backslash outside a string: plain character
            i = j + 1
    parts.append(args[start:])
    return parts


def _iter_call_args(lines, start_line, func_pat):
    """Yield the argument text of every func_pat(...) call starting on
    start_line (1-based), collecting across physical lines until the
    parens balance. Handles several calls on one line.
    """
    text = "\n".join(lines[start_line - 1:])
    first_line = lines[start_line - 1]
    dnf, ci = _required_literals(func_pat)
    if dnf is not None and not _dnf_matches(
            first_line, dnf, ci,
            first_line.lower() if ci else None):
        return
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


# The (?<!\w) guard on every name (issue #489) keeps the search
# from retrying at each position inside a long run of word
# characters, where \w* backtracks to the end of the line
# looking for `=` -- O(n^2) on a 10 KB comment/string line that
# happens to contain the gate literals. Same guard as
# ASSIGN_PATTERNS; a match can only start where an identifier
# starts, which is also the name group 1 should capture.
_FMT_DQ = r'"(?:[^"\\]|\\.)*"'
_FMT_SQ = r"'(?:[^'\\]|\\.)*'"
_FMT_QSTR = f"(?:{_FMT_DQ}|{_FMT_SQ})"
_FMT_EQ = r"(?<![=!<>])=(?!=)"
_FORMATTED_SITES_PATS = _compile_table({
        "js": [
            rf"(?<![\w$])([A-Za-z_$][\w$]*)\s*{_FMT_EQ}\s*`[^`]*\$\{{",
            rf"(?<![\w$])([A-Za-z_$][\w$]*)\s*{_FMT_EQ}\s*(?:{_FMT_QSTR}|`[^`]*`)\s*\+\s*(?![\s'\"`])",
            rf"(?<![\w$])([A-Za-z_$][\w$]*)\s*{_FMT_EQ}\s*[A-Za-z_$][\w$.\[\]()]*\s*\+\s*['\"`]",
        ],
        "py": [
            rf"(?<!\w)([A-Za-z_]\w*)\s*{_FMT_EQ}\s*f['\"]",
            rf"(?<!\w)([A-Za-z_]\w*)\s*{_FMT_EQ}\s*{_FMT_QSTR}\s*%\s*(?:\(|\w)",
            rf"(?<!\w)([A-Za-z_]\w*)\s*{_FMT_EQ}\s*{_FMT_QSTR}\s*\.format\s*\(",
            rf"(?<!\w)([A-Za-z_]\w*)\s*{_FMT_EQ}\s*{_FMT_QSTR}\s*\+\s*(?![\s'\"])",
            rf"(?<!\w)([A-Za-z_]\w*)\s*{_FMT_EQ}\s*[A-Za-z_][\w.\[\]()]*\s*\+\s*['\"]",
        ],
        "go": [
            rf"(?<!\w)([A-Za-z_]\w*)\s*(?::=|{_FMT_EQ})\s*fmt\.Sprintf\s*\(",
            rf"(?<!\w)([A-Za-z_]\w*)\s*(?::=|{_FMT_EQ})\s*(?:{_FMT_DQ}|`[^`]*`)\s*\+\s*(?![\s\"`])",
            rf"(?<!\w)([A-Za-z_]\w*)\s*(?::=|{_FMT_EQ})\s*[A-Za-z_][\w.\[\]()]*\s*\+\s*[\"`]",
        ],
        "php": [
            rf"(?<!\w)(\$[A-Za-z_]\w*)\s*{_FMT_EQ}\s*\"[^\"]*\$",
            rf"(?<!\w)(\$[A-Za-z_]\w*)\s*{_FMT_EQ}\s*{_FMT_QSTR}\s*\.\s*(?![\s'\"])",
            rf"(?<!\w)(\$[A-Za-z_]\w*)\s*{_FMT_EQ}\s*\$[A-Za-z_]\w*(?:->\w+|\[\s*['\"]?\w+['\"]?\s*\])*\s*\.\s*['\"]",
        ],
        # C#: $"..." interpolation, string.Format(...), and "..." + var
        # concatenation. `var`/`string` prefixes are skipped by the
        # search, which lands on the variable name.
        "cs": [
            rf"(?<!\w)([A-Za-z_]\w*)\s*{_FMT_EQ}\s*\$\"[^\"]*\{{",
            rf"(?<!\w)([A-Za-z_]\w*)\s*{_FMT_EQ}\s*(?:string|String)\.Format\s*\(",
            rf"(?<!\w)([A-Za-z_]\w*)\s*{_FMT_EQ}\s*(?:{_FMT_DQ})\s*\+\s*(?![\s\"])",
            rf"(?<!\w)([A-Za-z_]\w*)\s*{_FMT_EQ}\s*[A-Za-z_][\w.\[\]()]*\s*\+\s*\"",
        ],
        # Rust: format!(...) and string concat with + (String + &str).
        # Also "<lit>".to_string() / String::from("<lit>") + &var, where
        # the owned literal hides the concat from the plain patterns.
        "rs": [
            rf"(?<!\w)([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*format!\s*\(",
            rf"(?<!\w)([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*(?:{_FMT_DQ}|`[^`]*`)\s*\+\s*(?![\s\"`])",
            rf"(?<!\w)([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*[A-Za-z_][\w.\[\]()]*\s*\+\s*[\"`]",
            rf"(?<!\w)([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*(?:{_FMT_DQ}\s*\.\s*(?:to_string|to_owned)\s*\(\s*\)|String::from\s*\(\s*{_FMT_DQ}\s*\))\s*\+\s*(?![\s\"`])",
        ],
    })


def _formatted_sites(lines, lang):
    """[(name, line_idx)] for variables assigned a dynamically-built string.

    q = f"SELECT ...{x}" / q = `...${x}` / q := fmt.Sprintf(...) /
    $q = "...$x..." — string-built before reaching a sink (SQLi-relevant).
    """
    pats = _FORMATTED_SITES_PATS
    if lang == "rb":
        # Ruby: any interpolating string form — "...", `...`, %Q, %x,
        # bare %() — with live #{...}. A line regex cannot see paired
        # %Q delimiters (braces nest), so reuse _rb_interp_present,
        # which already knows %Q (and stays silent for %q, %w, %i).
        # Statements are split from the joined text, so a %Q literal
        # spanning lines — or holding a `;` — stays one statement.
        # `=>` and `==` are not assignments, and a hash literal's
        # values are bound parameters at a where() sink, not SQL text.
        sites = []
        text = _rb_code_text("\n".join(lines))
        line_starts = [0]
        for i, ch in enumerate(text):
            if ch == "\n":
                line_starts.append(i + 1)
        spans = _rb_string_spans(text)
        for off, stmt in _rb_statement_spans(text):
            m = _rb_assign_match(stmt, spans, off)
            if not m:
                continue
            var, op, rhs = m
            if op != "=" or _rb_hash_literal(rhs):
                continue
            if _rb_interp_present(rhs):
                ln = 1
                while ln < len(line_starts) and line_starts[ln] <= off:
                    ln += 1
                sites.append((var, ln - 1))
        return sites
    sites = []
    lang_pats = pats.get(lang)
    if not lang_pats:
        return sites
    # DNF pre-filter per pattern, computed once (issue #141: each
    # pattern scan over a minified line costs ~0.15 s).
    gated = [(_required_literals(p), p) for p in lang_pats]
    need_lower = any(ci for (_dnf, ci), _p in gated)
    for idx, line in enumerate(lines):
        code = _code_line(line, lang)
        if lang == "rs" and re.search(r"(?<![=!<>])=\s*$", code) \
                and idx + 1 < len(lines):
            # rustfmt puts the format! on the next line (`let q =\n
            # format!(...)`); join it so the site is still found.
            code = code + " " + _code_line(lines[idx + 1], lang).strip()
        code_lower = code.lower() if need_lower else None
        for (dnf, ci), pat in gated:
            if dnf is not None \
                    and not _dnf_matches(code, dnf, ci, code_lower):
                continue
            m = pat.search(code)
            if m:
                sites.append((m.group(1), idx))
                break
    return sites


def find_formatted_vars(lines, lang):
    """Names of variables assigned a dynamically-built string anywhere."""
    return {name for name, _idx in _formatted_sites(lines, lang)}


_PHP_FUNC_DECL = re.compile(
    r"^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*"
    r"function\s+&?[A-Za-z_]\w*\s*\(")
_JS_FUNC_EXPR = re.compile(r"(?:\bfunction\b[^{]*|=>\s*)\{\s*$")


def _scope_spans(lines, lang):
    """[(start, end)] 0-based inclusive spans of function bodies.

    Used to keep a formatted-string assignment inside the function that
    made it. py/js/go reuse _function_spans; js also counts function
    expressions and arrow bodies opened at the end of a line; php
    counts `function name(` declarations.
    """
    if lang in _FUNC_DECL:
        spans = [(s, e) for _n, s, e, _p in _function_spans(lines, lang)]
    else:
        spans = []
    if lang == "js":
        for i, line in enumerate(lines):
            code = _code_line(line, lang)
            if not _FUNC_DECL["js"].match(code) and _JS_FUNC_EXPR.search(code):
                spans.append((i, _brace_end(lines, i, lang)))
    elif lang == "php":
        for i, line in enumerate(lines):
            if _PHP_FUNC_DECL.match(_code_line(line, lang)):
                spans.append((i, _brace_end(lines, i, lang)))
    return spans


# Python-only assignment forms that bind a name but are not plain `=`:
# augmented assignment (`x += 1`) and the walrus operator (`(x := ...)`).
_PY_AUG_ASSIGN = re.compile(
    r"(?<![\w.])([A-Za-z_]\w*)\s*(?:\+=|-=|\*=|/=|//=|%=|\*\*=|&=|\|=|\^=|<<=|>>=)")
_PY_WALRUS = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\s*:=")


def _py_bound_names(code):
    """Names one Python code line binds in its own scope (issue #389).

    Plain assignment (mirroring find_tainted_vars, so a comparison
    binds nothing), augmented assignment, walrus, for-loop targets and
    `with` / `except` / `import ... as` targets. A plain `import a, b`
    is not covered: it binds the module names, which essentially never
    collide with a tainted variable. A `for` line only counts when it
    ends in a colon, so a comprehension continuation starting with
    `for` is not mistaken for a binding — comprehension variables are
    scoped to the comprehension, not the function.
    """
    names = set()
    for pat in ASSIGN_PATTERNS["py"]:
        m = _assign_match(code, pat, "py")
        if not m:
            continue
        # avoid `==`, `!=`, `<=`, `>=` false matches
        if re.match(r"[A-Za-z_]\w*\s*[=!<>]=\s*", code[m.start():]):
            continue
        names.add(m.group(1))
        break
    for pat in (_PY_AUG_ASSIGN, _PY_WALRUS):
        m = _assign_match(code, pat, "py")
        if m:
            names.add(m.group(1))
    stripped = code.strip()
    fm = re.match(r"for\s+(.+?)\s+in\s", stripped)
    if fm and re.search(r":\s*(#.*)?$", stripped):
        tgt = fm.group(1).strip()
        if re.fullmatch(r"[A-Za-z_][\w\s,()]*", tgt):
            names.update(re.findall(r"[A-Za-z_]\w*", tgt))
    if (stripped.startswith(("with ", "except "))
            or stripped.startswith("import ")
            or stripped.startswith("from ")):
        names.update(re.findall(r"\bas\s+([A-Za-z_]\w*)", code))
    return names


def _py_function_locals(lines):
    """[(start, end, local_names)] for each Python function in lines.

    local_names are the names bound inside that function body: its
    parameters and the names bound by assignments, for-targets and
    `with` / `except` / `import ... as` targets in its own lines —
    lines of nested functions excluded, so a name assigned only inside
    an inner def is not a local of the outer one. Names declared
    `global` or `nonlocal` in the body are excluded: they bind in the
    enclosing scope instead (issue #389).
    """
    spans = _function_spans(lines, "py")
    out = []
    for _name, start, end, params in spans:
        nested = set()
        for _n2, s2, e2, _p2 in spans:
            if s2 > start and e2 <= end:
                nested.update(range(s2, e2 + 1))
        bound = {p for p in (params or []) if p}
        declared = set()
        for idx in range(start + 1, end + 1):
            if idx in nested:
                continue
            code = _code_line(lines[idx], "py")
            gm = re.match(r"\s*(global|nonlocal)\s+([A-Za-z_][\w\s,]*)",
                          code)
            if gm and not _in_string(code, gm.start(), "py"):
                for nm in gm.group(2).split(","):
                    nm = nm.strip()
                    if re.match(r"^[A-Za-z_]\w*$", nm):
                        declared.add(nm)
                continue
            bound |= _py_bound_names(code)
        out.append((start, end, frozenset(bound - declared)))
    return out


def _py_scope_enter_into(state, origin, saved, entered, scopes, idx):
    """Shadow function-local names in a running taint map (issue #389).

    At a function's first line, save each of its local names' current
    taint (if any) and remove it from `state`, so assignments to the
    local inside the body never touch the module-level map. `saved` /
    `entered` carry the bookkeeping for the matching exit call.
    """
    for start, _end, names in scopes:
        if start == idx and start not in entered:
            saved[start] = {name: (state.get(name), origin.get(name))
                            for name in names}
            for name in names:
                state.pop(name, None)
                origin.pop(name, None)
            entered.add(start)


def _py_scope_exit_from(state, origin, saved, entered, scopes, idx):
    """Restore shadowed module-level taint past a function (issue #389).

    Once replay passes a function's last line, each local name goes
    back to the value saved on entry. Spans exit innermost-first, so
    a nested function's restore cannot clobber its outer function's.
    """
    for start, end, _names in reversed(scopes):
        if end < idx and start in entered:
            for name, (desc, orig) in saved.pop(start).items():
                if desc is None:
                    state.pop(name, None)
                    origin.pop(name, None)
                else:
                    state[name] = desc
                    origin[name] = orig
            entered.discard(start)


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
        scoped, returners = _interproc_facts(lines, lang)
        self.returners = returners
        self.scoped = scoped
        self.tainted = find_tainted_vars(lines, lang, returners)
        fmt_sites = _formatted_sites(lines, lang)
        self.formatted = {name for name, _idx in fmt_sites}
        # Each assignment is visible only inside its innermost enclosing
        # function (the whole file when it sits at top level), so a
        # built string in one function does not taint a same-named
        # constant query in another.
        spans = _scope_spans(lines, lang) if fmt_sites else []
        self._fmt_scoped = []
        for name, idx in fmt_sites:
            inner = (0, len(lines) - 1)
            for start, end in spans:
                if start <= idx <= end and end - start < inner[1] - inner[0]:
                    inner = (start, end)
            self._fmt_scoped.append((name, inner[0], inner[1]))
        self._asof_line = 0      # lines replayed into _asof_state so far
        self._asof_state = {}
        self._asof_origin = {}
        self._seed_saved = {}    # scoped-seed index -> prior taint (or None)
        # Python function scopes (issue #389): (start, end, local names)
        # plus the save/restore bookkeeping for the taint replay, so a
        # same-named local never leaks into module scope.
        self._py_scopes = (_py_function_locals(lines) if lang == "py"
                           else [])
        self._py_scope_saved = {}  # span start -> {name: (desc, origin)}
        self._py_scope_entered = set()  # span starts currently shadowed
        self._fmt_asof_line = 0  # lines replayed into _fmt_asof_state (rs)
        self._fmt_asof_state = set()
        self._fmt_stmts = None  # [(lineno, indent, col, off, stmt)] (rb)
        self._fmt_spans = None  # string spans of the joined code text
        self._fmt_idx = 0       # statements replayed so far (rb)
        self._fmt_pos = (0, 0)  # sink position state is current for (rb)
        self._fmt_state = set()
        self._fmt_hash_state = {}  # var -> indent of its hash assignment
        self._fmt_truthy = {}   # var -> True/False (nil/false is False)
        self._loop_tail_cache = {}  # loop head -> whole-body back-edge taint
        self._rb_code_lines = None  # comment-stripped lines, built once

    def formatted_at(self, lineno):
        """Formatted vars whose assignment's function encloses lineno."""
        idx = lineno - 1
        return {name for name, start, end in self._fmt_scoped
                if start <= idx <= end}

    def _fmt_statements(self):
        """[(lineno, indent, col, off, stmt)] for the file, built once.

        Statements are split from the comment-stripped whole text
        (`_rb_code_text`), so a multi-line `%Q` assignment stays one
        statement and each statement knows where it starts — the
        incremental replay below can stop at a sink position. `indent`
        is the leading whitespace of the statement's physical line:
        a hash assignment nested inside an if/else may not run, so the
        replay records how deep it sits.
        """
        if self._fmt_stmts is None:
            code_text = _rb_code_text("\n".join(self.lines))
            self._fmt_spans = _rb_string_spans(code_text)
            line_starts = [0]
            for i, ch in enumerate(code_text):
                if ch == "\n":
                    line_starts.append(i + 1)
            stmts, ln = [], 1
            for off, stmt in _rb_statement_spans(code_text):
                while ln < len(line_starts) and line_starts[ln] <= off:
                    ln += 1
                start = line_starts[ln - 1]
                line_indent = _indent(code_text[start:line_starts[ln]]
                                      if ln < len(line_starts)
                                      else code_text[start:])
                stmts.append((ln, line_indent,
                              off - line_starts[ln - 1], off, stmt))
            self._fmt_stmts = stmts
        return self._fmt_stmts

    def _ruby_state_asof(self, lineno, col=None):
        """(formatted, {var: indent}) Ruby vars as of a sink position.

        `find_formatted_vars` is file-wide, so a variable interpolated
        later in the file — or reassigned to a constant before the sink
        — would wrongly flag an earlier or cleaned `where(q)`. Replay
        assignments in order instead. A plain `=` assignment to an
        interpolated string adds the name; a plain `=` to anything
        else removes it (and the hash mark). `||=`/`&&=` assign only
        when Ruby's truthiness says so — `nil`/`false` lets `||=`
        assign, a truthy value lets `&&=` assign — so the replay
        tracks each variable's known truthiness and treats an
        unknown prior value conservatively (an interpolated RHS is
        assumed to assign; a clean RHS is assumed not to). A hash
        literal assignment records the name with its indent and does
        NOT clear the formatted flag: a hash assignment nested inside
        an if may not run, so the sink decides the exemption from the
        recorded indent (only a hash at or above the sink's indent
        exempts). A statement counts only when it starts before
        the sink (lineno, col); with col=None the whole sink line
        counts. Incremental like taint_asof (#228): only statements
        since the last call are replayed, restarting when a caller
        moves backwards. Other languages keep the file-wide set.
        """
        if self.lang != "rb":
            return set(self.formatted), {}
        limit = (lineno, col if col is not None else float("inf"))
        if limit < self._fmt_pos:
            self._fmt_idx = 0
            self._fmt_state = set()
            self._fmt_hash_state = {}
            self._fmt_truthy = {}
        stmts = self._fmt_statements()
        spans = self._fmt_spans
        while self._fmt_idx < len(stmts):
            slineno, sindent, scol, soff, stmt = stmts[self._fmt_idx]
            if (slineno, scol) >= limit:
                break
            m = _rb_assign_match(stmt, spans, soff)
            if m:
                var, op, rhs = m
                truthy = self._fmt_truthy.get(var)
                if op == "=":
                    assigns = True
                elif op == "||=":
                    assigns = True if truthy is False \
                        else False if truthy is True else None
                else:  # "&&="
                    assigns = True if truthy is True \
                        else False if truthy is False else None
                if assigns is not False:
                    if _rb_hash_literal(rhs):
                        if assigns is True:
                            self._fmt_hash_state[var] = sindent
                            self._fmt_truthy[var] = True
                    elif _rb_interp_present(rhs):
                        if assigns is True or assigns is None:
                            self._fmt_state.add(var)
                            self._fmt_hash_state.pop(var, None)
                            self._fmt_truthy[var] = True
                    elif assigns is True:
                        self._fmt_state.discard(var)
                        self._fmt_hash_state.pop(var, None)
                        t = _rb_truthiness(rhs, self._fmt_truthy)
                        if t is None:
                            self._fmt_truthy.pop(var, None)
                        else:
                            self._fmt_truthy[var] = t
            self._fmt_idx += 1
        self._fmt_pos = limit
        return set(self._fmt_state), dict(self._fmt_hash_state)

    def formatted_asof(self, lineno, col=None):
        """Formatted (interpolated-string) vars as of a sink line."""
        if self.lang == "rb":
            return self._ruby_state_asof(lineno, col)[0]
        if self.lang == "rs":
            # Same replay for Rust: a format!/concat assignment adds the
            # name, a plain `=` reassignment to a non-built value removes
            # it (a var reassigned to a constant before the sink is no
            # longer a built query), and a copy of a formatted var keeps
            # it. `+=` never matches the assignment patterns, so it
            # leaves the state alone.
            if lineno < self._fmt_asof_line:
                self._fmt_asof_line = 0
                self._fmt_asof_state = set()
            state = self._fmt_asof_state
            while self._fmt_asof_line < lineno \
                    and self._fmt_asof_line < len(self.lines):
                idx = self._fmt_asof_line
                code = _code_line(self.lines[idx], "rs")
                if re.search(r"(?<![=!<>])=\s*$", code) \
                        and idx + 1 < len(self.lines):
                    code = code + " " + _code_line(
                        self.lines[idx + 1], "rs").strip()
                for pat in ASSIGN_PATTERNS["rs"]:
                    m = _assign_match(code, pat, "rs")
                    if not m:
                        continue
                    var, rhs = m.group(1), m.group(2)
                    rhs_clean = rhs.strip().rstrip(";").strip()
                    if _rs_rhs_built(rhs):
                        state.add(var)
                    elif re.fullmatch(r"[A-Za-z_]\w*", rhs_clean):
                        if rhs_clean in state:
                            state.add(var)
                        else:
                            state.discard(var)
                    else:
                        state.discard(var)
                    break
                self._fmt_asof_line += 1
            return set(state)
        return set(self.formatted)

    def hash_vars_asof(self, lineno, col=None):
        """{var: indent} of hash-literal assignments (Ruby)."""
        if self.lang != "rb":
            return {}
        return self._ruby_state_asof(lineno, col)[1]


    def hit(self, rule_id, severity, title, lineno, why, fix, taint=None,
            cwe=None, call=None):
        trace = self._taint_trace(taint, lineno) if taint else None
        return Finding(rule_id, severity, title, self.path, lineno,
                       snippet_of(self.lines, lineno), why, fix, taint,
                       cwe=cwe, trace=trace, call=call)

    def _assignment_line(self, var, before):
        """Last line < `before` (1-based) that assigns to `var`, or None."""
        pats = ASSIGN_PATTERNS.get(self.lang)
        if not pats:
            return None
        for idx in range(min(before - 1, len(self.lines)), 0, -1):
            code = _code_line(self.lines[idx - 1], self.lang)
            for pat in pats:
                m = _assign_match(code, pat, self.lang)
                if m and m.group(1).strip().lstrip("@$") == var:
                    return idx
        return None

    def _taint_trace(self, taint, sink_line):
        """Line-numbered taint hops for a finding (competitor study §1.3).

        The engine's note names the flow ("src -> var -> sink") but not
        where each hop happened. Walk assignments backwards from the
        sink through the tainted variables to give the trace Semgrep's
        --dataflow-traces made standard: input line -> assignment
        line(s) -> sink line. Best-effort by design: when a hop cannot
        be located, the walk stops and the partial trace still helps.
        """
        parts = [p.strip() for p in taint.split(" -> ")]
        if len(parts) < 2:
            return None
        hops = []
        var = parts[1] if len(parts) == 3 else None
        seen = set()
        cur = sink_line
        while var and var not in seen and len(hops) < 4:
            seen.add(var)
            aline = self._assignment_line(var, cur)
            if aline is None:
                break
            hops.append((aline, var))
            code = _code_line(self.lines[aline - 1], self.lang)
            nxt = None
            for name in self.taint_asof(aline):
                if name != var and re.search(r"\b%s\b" % re.escape(name), code):
                    nxt = name
                    break
            var, cur = nxt, aline
        hops.reverse()
        if not hops:
            return None
        trace = [(hops[0][0], "input: %s" % parts[0])]
        trace += [(ln, "via %s" % v) for ln, v in hops[1:]]
        trace.append((sink_line, "sink: %s" % parts[-1]))
        return trace

    def _scope_seeds(self, idx):
        """Enter/leave helper-parameter taint (issue #223) at line idx.

        A parameter seed is tainted from its function's first line and
        restored to its prior value once replay passes the function's last
        line, so it never leaks into other functions that reuse the name.
        The prior value is saved on entry, so a same-named top-level taint
        survives the function body.
        """
        for k, (name, _start, end, _desc) in enumerate(self.scoped):
            if k in self._seed_saved and end < idx:
                prior = self._seed_saved.pop(k)
                if prior is None:
                    self._asof_state.pop(name, None)
                else:
                    self._asof_state[name] = prior
        for k, (name, start, _end, desc) in enumerate(self.scoped):
            if start == idx and k not in self._seed_saved:
                self._seed_saved[k] = self._asof_state.get(name)
                self._asof_state[name] = desc

    def _py_scope_enter(self, idx):
        """Shadow Python function-local names at a def line (issue #389).

        Runs before _scope_seeds, so a seeded parameter still lands on
        top of the shadowed name instead of being popped with it.
        """
        _py_scope_enter_into(self._asof_state, self._asof_origin,
                             self._py_scope_saved, self._py_scope_entered,
                             self._py_scopes, idx)

    def _py_scope_exit(self, idx):
        """Restore shadowed module-level taint past a def (issue #389).

        Runs after _scope_seeds, so a seed's restore (which saved its
        prior after the shadow pop, i.e. None) cannot clobber the
        module value restored here.
        """
        _py_scope_exit_from(self._asof_state, self._asof_origin,
                            self._py_scope_saved, self._py_scope_entered,
                            self._py_scopes, idx)

    def taint_asof(self, lineno):
        """Tainted variables as of a sink line (1-based, inclusive).

        Assignments are replayed in file order, so a source below the sink
        does not taint it. Rules scan lines in order, so the replay is
        incremental; going backwards restarts it. Inside a for/while body
        the next iteration also reaches the sink with whatever taint the
        rest of the body leaves behind (loop back-edge), so that is added.
        For Python, a name assigned inside a function is a local of that
        function (unless declared `global` / `nonlocal`): it is shadowed
        on entry and restored on exit, so it never taints the same-named
        module-level variable (issue #389).
        """
        if lineno < self._asof_line:
            self._asof_line = 0
            self._asof_state = {}
            self._asof_origin = {}
            self._seed_saved = {}
            self._py_scope_saved = {}
            self._py_scope_entered = set()
        while self._asof_line < lineno:
            j = self._asof_line
            self._py_scope_enter(j)
            self._scope_seeds(j)
            self._py_scope_exit(j)
            _taint_step(self._asof_state, self._asof_origin,
                        self.lines[j], self.lang, returners=self.returners)
            self._asof_line += 1
        idx = lineno - 1
        self._py_scope_enter(idx)
        self._scope_seeds(idx)
        self._py_scope_exit(idx)
        result = dict(self._asof_state)
        for j in _enclosing_loops(self.lines, idx):
            # The back-edge taint of a loop is the taint its whole body
            # leaves behind, so it is the same for every sink in that
            # loop: compute it once per loop and reuse it. It is a
            # superset of the old per-sink tail (lines after the sink
            # only) — a copy chain that starts before the sink and
            # lands after it also reaches the sink on the next
            # iteration — so a sink can only gain taint, never lose it.
            tail = self._loop_tail_cache.get(j)
            if tail is None:
                tail, tail_origin = {}, {}
                tail_saved, tail_entered = {}, set()
                for k in range(j + 1, _loop_end(self.lines, j) + 1):
                    _py_scope_enter_into(tail, tail_origin, tail_saved,
                                         tail_entered, self._py_scopes, k)
                    _taint_step(tail, tail_origin, self.lines[k],
                                self.lang, returners=self.returners)
                _py_scope_exit_from(tail, tail_origin, tail_saved,
                                    tail_entered, self._py_scopes,
                                    len(self.lines))
                self._loop_tail_cache[j] = tail
            result.update(tail)
        return result

    def flow(self, args, lineno=None):
        """Taint flow into call arguments.

        Returns (var_name_or_None, source_text_or_None). Detects variables
        assigned from tainted sources AND direct source usage such as
        query($_GET['id']) (1-hop). With lineno, taint is evaluated as of
        that sink line; without it, the file-wide view is used.
        """
        tainted = self.tainted if lineno is None else self.taint_asof(lineno)
        return _flow_in(args, tainted, self.lang)


_LITERAL_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "f": "\f",
                    "v": "\v", "a": "\a"}
_ZERO_WIDTH_ESCAPES = set("bBAZz")
_CLASS_ESCAPES = set("dDwWsS")
# Caps for the DNF pre-filter (issue #141): a pattern with more
# branches than this is left unfiltered rather than slowing every line.
_DNF_MAX_CONJ = 64
_DNF_MAX_PIECES = 8


def _regex_skip_class(src, i):
    """Index just past the [...] starting at src[i] == '['."""
    j = i + 1
    if j < len(src) and src[j] == "^":
        j += 1
    if j < len(src) and src[j] == "]":
        j += 1
    while j < len(src) and src[j] != "]":
        if src[j] == "\\":
            j += 1
        j += 1
    return j + 1


def _regex_matching_paren(src, i):
    """Index just past the ')' matching the '(' at src[i], or None."""
    depth = 0
    j = i
    while j < len(src):
        c = src[j]
        if c == "\\":
            j += 2
            continue
        if c == "[":
            j = _regex_skip_class(src, j)
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return None


def _regex_split_top_alts(src):
    """Split a pattern into top-level alternatives (depth-0 `|`)."""
    alts, depth, start, i = [], 0, 0, 0
    while i < len(src):
        c = src[i]
        if c == "\\":
            i += 2
            continue
        if c == "[":
            i = _regex_skip_class(src, i)
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "|" and depth == 0:
            alts.append(src[start:i])
            start = i + 1
        i += 1
    alts.append(src[start:])
    return alts


def _regex_quant_allows_zero(src, i):
    """(allows_zero, end_index) for the quantifier at src[i], or None
    if src[i] does not start a quantifier."""
    c = src[i]
    if c == "*":
        return True, i + 1
    if c == "?":
        return True, i + 1
    if c == "+":
        return False, i + 1
    if c == "{":
        m = re.match(r"\{(\d+)(?:,(\d*))?\}", src[i:])
        if not m:
            return None
        return int(m.group(1)) == 0, i + m.end()
    return None


def _regex_parse_seq(src, i, stop_at_paren):
    """Parse one alternative's sequence starting at i.

    Returns (dnf, next_i) where dnf is a list of conjunctions (each a
    list of literal pieces that must all occur in any match of this
    sequence), or (None, next_i) if this sequence cannot be
    pre-filtered. Stops at `|`/`(`/`)` per stop_at_paren, or end.

    Soundness rests on two rules: a piece is only ever a run of
    literal characters that must appear consecutively in the match,
    and a quantifier always ends the current piece — the quantified
    character may repeat (ab+c matches "abbbc", not "abc") or vanish
    (ab?c matches "ac") — so text after it is never adjacent to text
    before it. A group contributes its own DNF (cross-product); a
    zero-allowing quantifier after a group drops the group entirely.
    """
    dnf = [[]]          # list of conjunctions; each is a list of pieces
    run = ""            # literal chars not yet flushed into a piece
    last_was_literal = False

    def flush():
        nonlocal run
        if run:
            for conj in dnf:
                conj.append(run)
            run = ""

    while i < len(src):
        c = src[i]
        if c == "|" and not stop_at_paren:
            break
        if c == ")" and stop_at_paren:
            break
        if c in "^$":
            i += 1
            continue
        if c == ".":
            flush()
            last_was_literal = False
            i += 1
            continue
        if c == "[":
            flush()
            last_was_literal = False
            i = _regex_skip_class(src, i)
            continue
        if c == "\\":
            if i + 1 >= len(src):
                break
            e = src[i + 1]
            if e in _ZERO_WIDTH_ESCAPES:
                i += 2
                continue
            if e in _LITERAL_ESCAPES:
                run += _LITERAL_ESCAPES[e]
                last_was_literal = True
                i += 2
                continue
            if e in _CLASS_ESCAPES or e.isdigit() or e in "xuU" \
                    or e.isalnum():
                # a character class, backreference or hex escape:
                # consumes text but fixes no literal
                flush()
                last_was_literal = False
                i += 2
                continue
            run += e
            last_was_literal = True
            i += 2
            continue
        if c == "(":
            end = _regex_matching_paren(src, i)
            if end is None:
                return None, i
            head = src[i:end]
            if head.startswith(("(?=", "(?!", "(?<=", "(?<!")):
                # zero-width lookaround: contributes nothing
                flush()
                last_was_literal = False
                i = end
                continue
            if re.match(r"\(\?[A-Za-z]*\)$", head):
                # inline-flags group (?i) etc.: zero-width
                i = end
                continue
            if head.startswith("(?("):
                return None, i  # conditional group: bail
            # consuming group: parse its contents (after the header)
            inner_start = i + 1
            if head.startswith("(?P<"):
                gt = src.find(">", i)
                if gt == -1 or gt >= end:
                    return None, i
                inner_start = gt + 1
            elif head.startswith("(?"):
                colon = src.find(":", i)
                if colon == -1 or colon >= end:
                    return None, i
                inner_start = colon + 1
            sub_dnf = []
            group_has_literal = True
            for alt in _regex_split_top_alts(src[inner_start:end - 1]):
                alt_dnf, _ = _regex_parse_seq(alt, 0, False)
                if alt_dnf is None:
                    # a branch with no literal: a match can go through
                    # it, so the group as a whole requires nothing
                    group_has_literal = False
                    break
                sub_dnf.extend(alt_dnf)
            if not group_has_literal:
                # the group contributes nothing: skip it (and a
                # following quantifier, which is then meaningless)
                q = _regex_quant_allows_zero(src, end) \
                    if end < len(src) else None
                flush()
                i = q[1] if q is not None else end
                last_was_literal = False
                continue
            if not sub_dnf:
                return None, i
            # a zero-allowing quantifier after the group drops it
            q = _regex_quant_allows_zero(src, end) \
                if end < len(src) else None
            if q is not None and q[0]:
                flush()  # the group's optionality splits the piece
                i = q[1]
                last_was_literal = False
                continue
            if q is not None:
                i = q[1]
            else:
                i = end
            flush()
            if len(dnf) * len(sub_dnf) > _DNF_MAX_CONJ:
                return None, i
            dnf = [conj + list(sub) for conj in dnf for sub in sub_dnf]
            last_was_literal = False
            continue
        if c in "*+?":
            # a quantifier breaks adjacency (see docstring)
            if c in "*?" and last_was_literal and run:
                run = run[:-1]  # the quantified char may be absent
            flush()
            i += 1
            last_was_literal = False
            continue
        if c == "{":
            q = _regex_quant_allows_zero(src, i)
            if q is None:
                run += c  # literal brace, not a quantifier
                last_was_literal = True
                i += 1
                continue
            if q[0] and last_was_literal and run:
                run = run[:-1]
            elif last_was_literal and run:
                # {n,m} with n >= 1: the char repeats n times
                m2 = re.match(r"\{(\d+)", src[i:])
                if m2:
                    run += run[-1] * (int(m2.group(1)) - 1)
            flush()
            i = q[1]
            last_was_literal = False
            continue
        run += c
        last_was_literal = True
        i += 1
    flush()
    out = []
    for conj in dnf:
        pieces = [p for p in conj if p]
        if not pieces:
            return None, i
        pieces.sort(key=len, reverse=True)
        out.append(tuple(pieces[:_DNF_MAX_PIECES]))
    if len(out) > _DNF_MAX_CONJ:
        return None, i
    return out, i


@lru_cache(maxsize=4096)
def _required_literals(pattern):
    """(dnf, ignore_case) a regex must match, or (None, ci).

    dnf is a tuple of conjunctions (each a tuple of literal pieces);
    a line can match the pattern only if at least one conjunction's
    pieces all occur in it. Returns None when the pattern cannot be
    pre-filtered (a branch with no literal, verbose mode, a
    non-ASCII literal under IGNORECASE, or too many branches).

    This is the pre-filter behind issue #141: a 1 MB minified line
    makes every regex search cost ~10-100 ms, and most rules have no
    business running on it at all. A conjunction is only ever built
    from literal runs that must appear in the match, so skipping a
    line that fails every conjunction can never drop a finding.
    """
    if hasattr(pattern, "pattern"):
        src = pattern.pattern
        ci = bool(pattern.flags & re.IGNORECASE)
    else:
        src = pattern
        ci = False
    if re.search(r"\(\?[^):]*i", src):
        ci = True  # an inline (?i) anywhere: check case-insensitively
    # leading inline-flags group, e.g. (?i) / (?im-s) / (?x) (bail on x)
    m = re.match(r"\(\?([A-Za-z]*)(-[A-Za-z]*)?\)", src)
    if m:
        flags = (m.group(1) or "") + (m.group(2) or "")
        if "x" in flags:
            return None, False  # verbose mode: spaces/comments not literal
        src = src[m.end():]
    dnf = []
    for alt in _regex_split_top_alts(src):
        alt_dnf, _ = _regex_parse_seq(alt, 0, False)
        if alt_dnf is None:
            return None, ci
        dnf.extend(alt_dnf)
    if not dnf or len(dnf) > _DNF_MAX_CONJ:
        return None, ci
    if ci:
        for conj in dnf:
            for piece in conj:
                if not piece.isascii():
                    return None, ci
    return tuple(dnf), ci


def _dnf_matches(line, dnf, ci, line_lower=None):
    """True if some conjunction's pieces all occur in the line."""
    hay = line_lower if ci else line
    for conj in dnf:
        ok = True
        for piece in conj:
            if (piece.lower() if ci else piece) not in hay:
                ok = False
                break
        if ok:
            return True
    return False


def _gated_search(pattern, text):
    """re.search with a DNF pre-filter (issue #141).

    `pattern` may be a string or a compiled pattern. Returns the
    match or None, exactly like re.search — the pre-filter only skips
    the scan when no conjunction's literals occur in the text, which
    can never drop a match. Use it for searches over whole files or
    very long lines, where a bare regex scan costs ~10-100 ms.
    """
    dnf, ci = _required_literals(pattern)
    if dnf is not None and not _dnf_matches(
            text, dnf, ci, text.lower() if ci else None):
        return None
    return re.search(pattern, text)


def regex_rule(ctx, rule_id, severity, title, patterns, why, fix,
               exclude=None, cwe_cb=None):
    """Generic regex-per-line rule. patterns: {lang: [regex, ...]}.

    cwe_cb, when given, is called as cwe_cb(ctx, lineno, line) for a
    matched line and may return a per-finding CWE id that overrides
    the rule's CWE (e.g. CRY004: GCM nonce CWE-323 vs CBC IV
    CWE-329); returning None keeps the rule default.

    Each pattern is first checked against the literal text it must
    contain (see _required_literals): a line that fails every
    conjunction cannot match, so the regex never runs on it. On
    ordinary lines this is a no-op substring check; on a minified
    issue #141).

    Patterns are precompiled tables hoisted to module level (issue
    #142); a plain-string pattern is compiled once via _as_compiled,
    so a dynamically built table costs one compile per rule, not one
    per file.
    """
    findings = []
    compiled = []
    pats = [_as_compiled(p) for p in patterns.get(ctx.lang, [])]
    for pat in pats:
        dnf, ci = _required_literals(pat)
        compiled.append((pat, dnf, ci))
    need_lower = any(ci and dnf for _p, dnf, ci in compiled)
    for i, line in enumerate(ctx.lines, 1):
        line_lower = line.lower() if need_lower else None
        for pat, dnf, ci in compiled:
            if dnf is not None \
                    and not _dnf_matches(line, dnf, ci, line_lower):
                continue
            if pat.search(line):
                if exclude and exclude(line):
                    continue
                cwe = cwe_cb(ctx, i, line) if cwe_cb else None
                findings.append(ctx.hit(rule_id, severity, title, i,
                                        why, fix, cwe=cwe))
                break  # one finding per line per rule
    return findings

_CWE_ID_RE = re.compile(r"^CWE-\d+$")


def _dir_identity(path):
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino)


def _exclude_path_match(rel, excludes):
    """True if a directory-form --exclude pattern matches `rel`, a
    '/'-separated path relative to the scanned root. Two spellings
    count, and both match the directory and everything under it:

    - 'generated/': a directory with that name, at any depth (the
      same as the bare name 'generated').
    - 'src/generated' or 'src/generated/': that path from the root
      ('src/gen*' works too).

    A bare name or a glob without a '/' is handled by the name checks
    in iter_source_files, so it is skipped here.
    """
    parts = rel.split("/")
    for pat in excludes or []:
        name = pat.rstrip("/")
        if not name:
            continue
        if "/" not in name:
            if pat.endswith("/") and any(
                    fnmatch.fnmatch(p, name) for p in parts):
                return True
            continue
        if any(fnmatch.fnmatch("/".join(parts[:i]), name)
               for i in range(1, len(parts) + 1)):
            return True
    return False


def _is_excluded_dir(name, path, excluded):
    if name in excluded:
        return True
    # A symlink must not smuggle an excluded directory in under a
    # harmless-looking name.
    return os.path.basename(os.path.realpath(path)) in excluded


def _count_scannable(path):
    """Count scannable source files under a directory (for the
    ignored tally when an ignored directory is pruned from the walk)."""
    n = 0
    root_id = _dir_identity(path)
    stack = [(path, (root_id,) if root_id else ())]
    while stack:
        dirpath, ancestors = stack.pop()
        try:
            entries = list(os.scandir(dirpath))
        except OSError:
            continue
        for entry in entries:
            try:
                is_dir = entry.is_dir(follow_symlinks=True)
            except OSError:
                is_dir = False
            if is_dir:
                identity = _dir_identity(entry.path)
                if identity is not None and identity in ancestors:
                    continue
                stack.append((entry.path,
                              ancestors + ((identity,) if identity else ())))
            elif detect_lang(entry.path):
                n += 1
    return n


def utf16_encoding(sniff):
    """The UTF-16 codec `sniff` is written in, or None for anything else.

    UTF-16 text is NUL-dense — every ASCII character carries a \\x00
    partner — so the plain "a NUL means binary" test threw away
    perfectly ordinary Windows-authored source (issue #227).

    A BOM is decisive. Without one, ASCII-range text still keeps its
    NUL in the same half of every two-byte code unit, which no real
    binary format does across a whole 8 KB window; requiring that half
    to be entirely NUL and the other half to hold none keeps images and
    compiled output on the binary side.
    """
    if sniff.startswith(b"\xff\xfe\x00\x00"):
        return None  # UTF-32LE: a UTF-16 BOM by prefix, but not UTF-16
    if sniff.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"  # the codec reads the BOM and strips it
    pairs = sniff[:len(sniff) - len(sniff) % 2]
    if len(pairs) < 2 or b"\x00" not in pairs:
        return None
    lead, trail = pairs[0::2], pairs[1::2]
    if 0 not in lead and trail.count(0) == len(trail):
        return "utf-16-le"
    if 0 not in trail and lead.count(0) == len(lead):
        return "utf-16-be"
    return None


def read_text(path):
    """A file's text, decoding UTF-16 when that is what it holds.

    Anything else is read as UTF-8 with replacement, as before.
    """
    with open(path, "rb") as fh:
        raw = fh.read()
    return raw.decode(utf16_encoding(raw[:SKIP_SNIFF_BYTES]) or "utf-8",
                      errors="replace")


def skip_reason(path, max_size_kb=None):
    """Why a file must not be scanned, or None when it should be.

    A file is skipped when it is not a regular file, when its first
    8 KB contain a NUL byte that is not UTF-16 text (binary), or when
    it is larger than max_size_kb kilobytes. max_size_kb of None means
    the default (1024 KB); 0 disables the size cap. Binary files are
    always skipped. Unreadable files are not skipped here — scan_file()
    already returns no findings for those.

    A FIFO, a socket or a device node is not a regular file, and open()
    on one of them blocks: a tree holding `fifo.py` used to hang the
    scan for ever (issue #491). A symlink is judged by what it points
    at, so a symlink to a regular file is still scanned.
    """
    if max_size_kb is None:
        max_size_kb = DEFAULT_MAX_SIZE_KB
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return None
    if not stat.S_ISREG(mode):
        return "not a regular file"
    try:
        size = os.path.getsize(path)
    except OSError:
        return None
    if max_size_kb > 0 and size > max_size_kb * 1024:
        return "oversized"
    try:
        with open(path, "rb") as fh:
            sniff = fh.read(SKIP_SNIFF_BYTES)
    except OSError:
        return None
    if b"\x00" in sniff and not utf16_encoding(sniff):
        return "binary"
    return None


_rule_errors = []  # (rule_id, path) for every rule that raised this run


def _warn_rule_errors():
    """Make rule failures visible when the user asks for a normal scan."""
    if not _rule_errors:
        return
    examples = "; ".join(
        f"{rule_id} on {path!r}" for rule_id, path in _rule_errors[:5])
    remaining = len(_rule_errors) - 5
    if remaining > 0:
        examples += f"; and {remaining} more"
    print(f"loophalt: warning: scan incomplete: {len(_rule_errors)} "
          f"rule execution error(s): {examples}", file=sys.stderr)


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
        lines = read_text(path).splitlines()
    except OSError:
        return []
    if _is_sfc(path):
        lines = _sfc_script_lines(lines)
    return scan_lines(path, lang, lines, config)


_SFC_EXTS = frozenset({".vue", ".svelte"})
_SFC_SCRIPT_OPEN = re.compile(r"<script\b[^>]*>", re.IGNORECASE)
_SFC_SCRIPT_CLOSE = re.compile(r"</script\s*>", re.IGNORECASE)


def _is_sfc(path):
    """True for Vue / Svelte single-file components."""
    return os.path.splitext(path)[1].lower() in _SFC_EXTS


def _sfc_script_lines(lines):
    """Keep only the <script> block contents of a .vue/.svelte file.

    Template markup, styles and everything outside a <script> block
    are blanked to spaces, so the returned list has exactly the same
    length and line numbering as the input: findings point at the
    real lines in the component file, snippets come from the original
    lines, and column positions inside kept code stay exact. Several
    <script> blocks (plain and `setup`, `lang="ts"`) are all kept;
    an unclosed block runs to end of file. A `<script>` tag split
    across lines is not recognised — keep such tags on one line.
    """
    out = []
    in_script = False
    for line in lines:
        kept = [" "] * len(line)
        i = 0
        while i < len(line):
            if in_script:
                close = _SFC_SCRIPT_CLOSE.search(line, i)
                if close is None:
                    kept[i:] = line[i:]
                    i = len(line)
                else:
                    kept[i:close.start()] = line[i:close.start()]
                    i = close.end()
                    in_script = False
            else:
                open_m = _SFC_SCRIPT_OPEN.search(line, i)
                if open_m is None:
                    i = len(line)
                else:
                    i = open_m.end()
                    in_script = True
        out.append("".join(kept))
    return out


def scan_lines(path, lang, lines, config=None):
    """Scan already-read `lines` as `lang`, reported under `path`.

    The shared core of scan_file() and the stdin scan (issue #143):
    the same rules, custom rules, config severity overrides and inline
    suppressions run over in-memory lines as over a file's lines, so a
    piped snippet behaves exactly like a file scan.
    """
    from .rules import RULES  # lazy: rules imports engine
    disabled = config.get("disable", ()) if config else ()
    overrides = config.get("severity", {}) if config else {}
    ctx = Ctx(path, lang, lines)
    findings = []
    for rule_id, langs, func in RULES:
        if lang in langs and rule_id not in disabled:
            try:
                findings.extend(func(ctx))
            except Exception as exc:
                # a broken rule must never kill a scan; it is counted
                # in the JSON summary and makes the final scan status
                # incomplete. LOOPHALT_DEBUG adds the exception detail.
                _rule_errors.append((rule_id, path))
                if os.environ.get("LOOPHALT_DEBUG"):
                    print(f"loophalt: rule {rule_id} raised "
                          f"{type(exc).__name__}: {exc} on {path}",
                          file=sys.stderr)
                continue
    # user-defined custom rules from .loophalt.json (issue #25):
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
    # honor inline suppressions:  # loophalt: skip  /  loophalt:ignore ID
    # on the finding's own line, or on the line immediately above it
    # (eslint disable-next-line style, issue #144). The two forms stack
    # (either one suppresses), and a comment above a non-finding line
    # only reaches the next line, so it never leaks two lines down.
    # The above-line form only counts on a comment-only line (issue
    # #578): a trailing suppression on a code line silences that line
    # alone and must not leak onto the next line's findings.
    findings = [f for f in findings
                if not _suppressed(lines[f.line - 1], f.rule_id)
                and not (f.line > 1
                         and _above_line_suppressed(lines[f.line - 2],
                                                    f.rule_id))]
    findings.sort(key=lambda f: (SEV_ORDER[f.severity], f.path, f.line))
    return findings


def iter_source_files(root, excludes, ignore_patterns=None, stats=None):
    """Yield scannable files under root. Directory names in `excludes`
    (plus the built-ins) are pruned; file paths matching an exclude
    glob are skipped. Patterns from .loophaltignore are applied the
    same way — ignored directories are pruned and their scannable
    files counted in stats["ignored"], ignored files are skipped and
    counted too. A file passed directly on the command line follows
    the same policy (issue #155): it is skipped — and counted — when
    it matches .loophaltignore or an exclude glob, instead of
    bypassing them. An ignored directory that may contain a negated
    ('!pattern') descendant is still walked, so the negated files can
    be re-included while the rest stay ignored.
    """
    excluded = set(DEFAULT_EXCLUDES) | set(excludes or [])
    ignore_patterns = ignore_patterns or []
    if os.path.isfile(root):
        # An explicitly passed file follows the same ignore/exclude
        # policy as a directory walk (issue #155): the ignore file is
        # read from the file's own directory (see
        # load_ignore_patterns), so the pattern is matched against the
        # file's name relative to that directory.
        if detect_lang(root):
            base = os.path.dirname(os.path.abspath(root))
            rel = os.path.relpath(root, base)
            if not any(fnmatch.fnmatch(rel, pat)
                       or fnmatch.fnmatch(os.path.basename(root), pat)
                       for pat in (excludes or [])):
                if not (ignore_patterns
                        and ignore_match(rel, ignore_patterns)):
                    yield root
                elif stats is not None:
                    stats["ignored"] += 1
        return
    root_id = _dir_identity(root)
    stack = [(root, (root_id,) if root_id else ())]
    while stack:
        dirpath, ancestors = stack.pop()
        try:
            entries = list(os.scandir(dirpath))
        except OSError:
            continue
        rel_dir = os.path.relpath(dirpath, root)
        child_dirs = []
        filenames = []
        for entry in entries:
            try:
                is_dir = entry.is_dir(follow_symlinks=True)
            except OSError:
                is_dir = False
            if is_dir:
                child_dirs.append(entry)
            else:
                filenames.append(entry.name)
        for entry in reversed(child_dirs):
            d = entry.name
            child = entry.path
            rel = d if rel_dir == "." else rel_dir + "/" + d
            if _is_excluded_dir(d, child, excluded):
                continue
            if _exclude_path_match(rel, excludes):
                continue
            if ignore_patterns and ignore_match(rel, ignore_patterns):
                if not _negation_may_match(rel, ignore_patterns):
                    if stats is not None:
                        stats["ignored"] += _count_scannable(child)
                    continue
                # a negated file may live under this directory:
                # walk it and let the per-file check decide
            identity = _dir_identity(child)
            if identity is not None and identity in ancestors:
                continue
            stack.append((child,
                          ancestors + ((identity,) if identity else ())))
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            if not detect_lang(p):
                continue
            rel = os.path.relpath(p, root)
            if any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(fn, pat)
                   for pat in (excludes or [])):
                continue
            if _exclude_path_match(rel, excludes):
                continue
            if ignore_patterns and ignore_match(rel, ignore_patterns):
                if stats is not None:
                    stats["ignored"] += 1
                continue
            yield p


def _known_rule_ids(plan):
    """Every rule id this run can emit: the built-in catalogue plus the
    custom_rules declared by any config in the plan.

    Replayed cache findings are checked against this set (issue #727):
    a cache must not be able to report a rule the scanner does not
    have, and a custom rule must keep working from cache.
    """
    from .rules import RULES  # lazy: rules imports engine
    ids = {rule[0] for rule in RULES}
    for _root, config, _pats in plan:
        if not config:
            continue
        for rule in config.get("custom_rules") or ():
            if isinstance(rule, dict) and isinstance(rule.get("id"), str):
                ids.add(rule["id"])
    return ids


def _finding_from_dict(d, known_ids=None):
    """Rebuild a Finding from its to_dict() form, or None if malformed.

    With `known_ids` (the rules of this run) the finding is also checked
    against the catalogue: a cache entry carrying an unknown rule id is
    rejected instead of replayed (issue #727).
    """
    if not isinstance(d, dict):
        return None
    rule_id = d.get("rule_id")
    if not isinstance(rule_id, str):
        return None
    if known_ids is not None and rule_id not in known_ids:
        return None
    severity = d.get("severity")
    if severity not in SEV_ORDER:
        return None
    if not isinstance(d.get("path"), str):
        return None
    if not isinstance(d.get("line"), int) or d["line"] < 1:
        return None
    for field in ("title", "snippet", "why", "fix"):
        if not isinstance(d.get(field), str):
            return None
    try:
        # A stored per-finding CWE override (e.g. COOKIE001 CWE-1004)
        # is restored only if well-formed; anything else falls back
        # to the rule's CWE, so a tampered cache cannot inject a
        # bogus CWE into a finding.
        cwe = d.get("cwe")
        if not isinstance(cwe, str) or not _CWE_ID_RE.match(cwe):
            cwe = None
        # Restore the taint trace (wave 2) so parallel/cache-rebuilt
        # findings serialize byte-identically to in-process ones.
        trace = None
        raw_trace = d.get("taint_trace")
        if isinstance(raw_trace, list):
            hops = []
            for hop in raw_trace:
                if isinstance(hop, dict) and isinstance(hop.get("line"), int) \
                        and isinstance(hop.get("step"), str):
                    hops.append((hop["line"], hop["step"]))
            trace = hops or None
        # Restore the sink-call identity (issue #386) so findings
        # rebuilt from a cache entry dedupe exactly like fresh ones;
        # anything but a string falls back to None, so a tampered
        # cache cannot inject a bogus identity.
        call = d.get("call")
        if not isinstance(call, str):
            call = None
        return Finding(rule_id, severity, d["title"], d["path"],
                       d["line"], d["snippet"], d["why"], d["fix"],
                       d.get("taint_flow"), cwe=cwe, trace=trace, call=call)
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
    missing/unreadable/corrupt file, a version mismatch (a Loophalt
    upgrade invalidates old entries automatically) or a config change."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    if (data.get("tool") != "loophalt" or data.get("version") != VERSION
            or data.get("cache_version") != CACHE_VERSION):
        return {}
    if data.get("config") != config_hash:
        return {}
    entries = data.get("entries")
    return entries if isinstance(entries, dict) else {}


def _cache_entry_digest(findings):
    """Digest over a cache entry's findings payload (issue #727).

    The cache file is untrusted input: --cache is commonly pointed at a
    file restored from shared storage or committed to the repository, so
    a cache written elsewhere can be edited between two runs. Replaying
    its findings verbatim let such an edit hide a real finding (empty
    the list) or invent one (rewrite the rule id). The digest turns an
    edited payload into a cache miss, i.e. a full rescan.

    Set LOOPHALT_CACHE_KEY to key the digest with a secret the cache
    file does not carry: anyone who can read the cache can then no
    longer recompute a valid digest for a payload they forged.
    """
    secret = os.environ.get("LOOPHALT_CACHE_KEY", "")
    blob = json.dumps(findings, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(
        (secret + "\0" + blob).encode("utf-8")).hexdigest()


def _cache_entry_digest_ok(entry):
    """True when the entry's findings still match its own digest."""
    digest = entry.get("digest")
    findings = entry.get("findings")
    if not isinstance(digest, str) or not isinstance(findings, list):
        return False
    return hmac.compare_digest(digest, _cache_entry_digest(findings))


def save_cache(path, entries, config_hash):
    """Write the cache atomically (temp file + rename in the same
    directory). A cache that cannot be written is a warning, never a
    failed scan.

    Every entry is signed on the way out, so reading it back can tell a
    payload this scanner wrote from one edited afterwards (issue #727).
    """
    signed = {}
    for file_path, entry in entries.items():
        if not isinstance(entry, dict):
            continue
        findings = entry.get("findings")
        if not isinstance(findings, list):
            continue
        entry = dict(entry)
        entry["digest"] = _cache_entry_digest(findings)
        signed[file_path] = entry
    data = {"tool": "loophalt", "version": VERSION,
            "cache_version": CACHE_VERSION,
            "config": config_hash, "entries": signed}
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        os.replace(tmp, path)
    except OSError as exc:
        print(f"loophalt: cannot write cache {path}: {exc}",
              file=sys.stderr)
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _dedupe_findings(findings):
    """Collapse exact duplicate findings, keeping the first occurrence.

    Two rules — or a pattern check and a taint check inside one rule —
    can flag the same construct, so the same finding may be emitted
    twice. The key is (path, line, rule_id, title, snippet, taint, cwe,
    call): identical findings collapse to one, while two genuinely
    different messages from the same rule on the same line are kept —
    including one rule reporting distinct weaknesses on one line
    (CRY004: a CBC IV is CWE-329, a GCM nonce is CWE-323) and two
    distinct same-line sinks with the same taint note (issue #386:
    ``os.system(a); os.system("echo " + a)`` is two findings, while
    ``os.system(a); os.system(a)`` still collapses to one — the call
    is None for every other rule, so their dedupe is unchanged).
    Baseline keys are (rule_id, path, snippet), so non-duplicate
    findings keep exactly the same keys as before.
    """
    seen = {}
    deduped = []
    for f in findings:
        # Compare resolved paths so "proj/x.py" and "./proj/x.py" match.
        # Compare normalised absolute paths so "proj/x.py", "./proj/x.py"
        # and the absolute path match. Symlinks are not resolved: a file
        # and a symlink to it in one root stay distinct, as before.
        key = (os.path.abspath(f.path), f.line, f.rule_id, f.title,
               f.snippet, f.taint, f.cwe, f.call)
        if key in seen:
            # Issue #198: keep the threshold severity in sync with the
            # displayed severity. The copy kept is the first occurrence,
            # so the exit code must agree with what the report shows
            # instead of firing on a severity hidden in a duplicate.
            continue
        seen[key] = len(deduped)
        deduped.append(f)
    return deduped


def _scan_file_job(job):
    """Scan one file in a worker process (issue #28).

    job is (path, config, max_size_kb). Returns ([finding dicts],
    [(rule_id, path), ...]): dicts, not Finding objects, so nothing
    unpicklable crosses the process boundary, and the rule errors the
    worker recorded — its own _rule_errors is invisible to the parent,
    so the delta is returned explicitly. Findings round-trip through
    to_dict()/_finding_from_dict() exactly like cache entries, so the
    parent rebuilds identical objects (including per-finding CWE
    overrides). The worker's _rule_errors is trimmed back after each
    job so a reused worker does not accumulate entries.
    """
    path, config, max_size_kb = job
    before = len(_rule_errors)
    try:
        findings = scan_file(path, config, max_size_kb)
    finally:
        errors = _rule_errors[before:]
        del _rule_errors[before:]
    return [f.to_dict() for f in findings], errors


def _scan_files_parallel(todo, jobs, max_size_kb):
    """Scan todo [(path, config, eff, key), ...] in a process pool.

    Returns [(finding dicts, rule errors), ...] in todo order, so the
    caller's findings list — and the dedupe that follows — see the
    files in exactly the order a sequential scan would. Returns None
    when no pool could be started (a platform without fork, a
    restricted sandbox), in which case the caller scans sequentially
    and the results are still identical.
    """
    workers = max(1, min(jobs, len(todo)))
    try:
        ctx = multiprocessing.get_context("fork")
        with ctx.Pool(processes=workers) as pool:
            return pool.map(
                _scan_file_job,
                [(p, c, max_size_kb) for p, c, _e, _k in todo])
    except Exception as exc:
        print(f"loophalt: --jobs {jobs} unavailable ({exc}); "
              f"scanning sequentially", file=sys.stderr)
        return None


def _scan_roots(plan, excludes, cache_path=None, stats=None,
                max_size_kb=None, jobs=1):
    """Scan several roots; returns (findings, ignored_count).

    plan is a list of (root, config, ignore_patterns) — one entry per
    scan root, so each root keeps its own .loophalt.json and
    .loophaltignore. --exclude and each config's 'exclude' combine
    with the ignore patterns, as in scan_path.

    Binary files and files larger than max_size_kb kilobytes (see
    skip_reason(); default 1024, 0 disables the cap) are skipped
    before any cache lookup and counted in stats["skipped"], under
    their own counter so the count stays distinguishable from the
    .loophaltignore tally in stats["ignored"].

    A file reachable through two roots is scanned under each root's
    own config and ignore policy, so the result is the union of the
    separate runs regardless of root order; findings are deduplicated
    afterwards, so a shared file is still reported once. The copy
    kept is the one from the first root in argument order, so its
    reported severity (after that root's .loophalt.json overrides) is
    the one shown, and --fail-on is decided from that shown severity,
    so the exit code agrees with the report (issue #198). When two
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

    With jobs > 1 (issue #28), files needing a fresh scan are handed
    to a process pool instead of being scanned in the loop; cache
    restores, skip checks and the cross-root reuse above still happen
    in the main process, and pool results are collected in file
    order, so the findings list the dedupe and final sort see is
    exactly the one a sequential scan produces. jobs of 0 means one
    worker per CPU; report/baseline/JSON assembly stays in the main
    process either way.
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
    known_ids = _known_rule_ids(plan)
    kept = {}  # entries for files seen on this run only (prunes deletions)
    # resolved path -> config fingerprints it was scanned under by
    # earlier roots; a later root with the same config reuses those
    # results, a later root with another config scans it again.
    seen_cfg = {}
    cached = 0
    scanned = 0
    todo = []  # (path, config, eff, key) needing a fresh scan, in order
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
                    and isinstance(entry.get("findings"), list)
                    and _cache_entry_digest_ok(entry)):
                restored = [_finding_from_dict(d, known_ids)
                            for d in entry["findings"]]
                if all(f is not None for f in restored):
                    findings.extend(restored)
                    kept[path] = entry
                    cached += 1
                    continue
            todo.append((path, config, eff, key))
        for resolved in root_seen:
            seen_cfg.setdefault(resolved, set()).add(eff)
    if jobs is None:
        jobs = 1
    if jobs == 0:
        jobs = os.cpu_count() or 1
    parallel = None
    if jobs > 1 and len(todo) > 1:
        parallel = _scan_files_parallel(todo, jobs, max_size_kb)
    if parallel is None:
        for path, config, eff, key in todo:
            fresh = scan_file(path, config, max_size_kb)
            findings.extend(fresh)
            if cache_path and key is not None:
                kept[path] = {"key": key, "cfg": eff,
                              "findings": [f.to_dict() for f in fresh]}
    else:
        # Results arrive in todo order, so findings, _rule_errors and
        # cache entries are assembled exactly as the sequential loop
        # above would have done.
        for (path, _config, eff, key), (dicts, errors) in zip(
                todo, parallel):
            _rule_errors.extend(errors)
            fresh = [f for f in (_finding_from_dict(d, known_ids)
                                 for d in dicts) if f is not None]
            findings.extend(fresh)
            if cache_path and key is not None:
                kept[path] = {"key": key, "cfg": eff, "findings": dicts}
    if cache_path:
        save_cache(cache_path, kept, config_hash)
    stats["cached"] = cached
    stats["scanned"] = scanned
    findings = _dedupe_findings(findings)
    findings.sort(key=lambda f: (SEV_ORDER[f.severity], f.path, f.line))
    return findings, stats["ignored"]


def scan_path(root, excludes, config=None, ignore_patterns=None,
              cache_path=None, stats=None, max_size_kb=None, jobs=1):
    """Scan root; returns (findings, ignored_count). --exclude and
    config 'exclude' combine with .loophaltignore patterns.

    Binary files and files larger than max_size_kb kilobytes (see
    skip_reason(); default 1024, 0 disables the cap) are skipped
    before any cache lookup and counted in stats["skipped"], under
    their own counter so the count stays distinguishable from the
    .loophaltignore tally in stats["ignored"].

    With cache_path, repeat scans reuse stored findings for files whose
    fingerprint (size + mtime + content hash) is unchanged; anything
    else is rescanned. Cached findings are the raw per-file results,
    so baseline and severity filtering — applied by the caller, after
    this returns — behave exactly as for fresh findings. stats, when
    given, gains stats["cached"], the number of files served from the
    cache. Without --cache, behaviour is unchanged.

    jobs > 1 scans files with a process pool (issue #28); 0 means one
    worker per CPU. Results are identical at any job count.
    """
    return _scan_roots([(root, config, ignore_patterns)], excludes,
                       cache_path, stats, max_size_kb=max_size_kb,
                       jobs=jobs)
