"""Loophalt scan engine: language detection, taint tracking,
the rule context, file scanning, caching and parallel execution.
"""

import fnmatch
import hashlib
import json
import math
import multiprocessing
import os
import re
import sys

from .config import ASSIGN_PATTERNS, CACHE_VERSION, DEFAULT_EXCLUDES, DEFAULT_MAX_SIZE_KB, LANG_BY_EXT, LANG_BY_NAME, SEV_ORDER, SHEBANG_SNIFF_BYTES, SKIP_SNIFF_BYTES, TAINT_SOURCES, VERSION, _negation_may_match, _suppressed, ignore_match


class Finding:
    """One detected loophalt."""

    __slots__ = ("rule_id", "severity", "title", "path", "line", "snippet",
                 "why", "fix", "taint", "trace", "cwe", "_threshold_severity")

    def __init__(self, rule_id, severity, title, path, line, snippet,
                 why, fix, taint=None, cwe=None, trace=None):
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
        d = {
            "rule_id": self.rule_id,
            "cwe": self.cwe,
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
        if self.taint:
            d["taint_flow"] = self.taint
        if self.trace:
            d["taint_trace"] = [{"line": ln, "step": label}
                                for ln, label in self.trace]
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


def detect_lang(path):
    """The language to scan a file as, or None to leave it alone.

    The extension decides when there is one. A file without one is
    matched by name (Rakefile, Gemfile, …) and then by its shebang, so
    extensionless scripts are no longer invisible (issue #226).
    """
    base = os.path.basename(path)
    if base.lower().startswith("dockerfile"):
        return "docker"  # Dockerfile, Dockerfile.prod, Dockerfile.dev…
    _, ext = os.path.splitext(base)
    if ext:
        return (LANG_BY_EXT.get(ext.lower()) or
                LANG_BY_NAME.get(base.lower()))
    return LANG_BY_NAME.get(base.lower()) or shebang_lang(path)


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
    """True if an interpolating string span holds an unescaped #{...}."""
    return re.search(r"(?<!\\)#\{", span_text) is not None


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
    return any(re.search(p, rhs) for p in TAINT_SOURCES[lang])


def _rb_code_line(line):
    """Ruby line with comments stripped, string-aware.

    `#` starts a comment only outside a string: a `#` inside
    `"..."`, `'...'` or backticks is literal text (e.g. `"user #1"`),
    and `#{...}` inside `"..."`/backticks is live interpolation that
    must survive. `%x`/`%q`/`%Q`/`%w`/`%i`/`%r`/`%s` literals are
    consumed as strings too, so a `#` inside `%x[echo #tag]` does not
    truncate the command.
    """
    out = []
    i, n = 0, len(line)
    pairs = {"(": ")", "[": "]", "{": "}", "<": ">"}

    def _consume_string(j, quote):
        """Copy a quoted string starting at j; return the end index."""
        out.append(line[j])
        j += 1
        while j < n:
            c = line[j]
            if c == "\\":
                out.append(line[j:j + 2])
                j += 2
                continue
            if quote in "\"`" and c == "#" and j + 1 < n \
                    and line[j + 1] == "{":
                out.append("#{")
                j += 2
                depth = 1
                while j < n and depth:
                    c2 = line[j]
                    if c2 == "\\":
                        out.append(line[j:j + 2])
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

        Returns the end index. The delimiter is line[j+2] after a kind
        letter (%x, %q, ...), or line[j+1] for a bare %() literal.
        """
        if line[j + 1] in "xqQwirs":
            d = line[j + 2]
            out.append(line[j:j + 3])
            j += 3
        else:
            d = line[j + 1]
            out.append(line[j:j + 2])
            j += 2
        if d in pairs:
            depth = 1
            while j < n:
                c = line[j]
                if c == "\\":
                    out.append(line[j:j + 2])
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
            c = line[j]
            if c == "\\":
                out.append(line[j:j + 2])
                j += 2
                continue
            out.append(c)
            j += 1
            if c == d:
                break
        return j

    while i < n:
        ch = line[i]
        if ch in "\"'`":
            i = _consume_string(i, ch)
            continue
        if ch == "%" and i + 1 < n:
            # %x/%q/%w/... or bare %(...) string literal — but only in
            # value position, not `a % b` (modulo): the previous
            # non-space char must not end an expression.
            nxt = line[i + 1]
            if (nxt in "xqQwirs" and i + 2 < n
                    and not line[i + 2].isalnum()
                    and line[i + 2] not in " \t\r\n") \
                    or (nxt not in " \t\r\n" and not nxt.isalnum()
                        and nxt not in "\"'`"):
                k = i - 1
                while k >= 0 and line[k] in " \t":
                    k -= 1
                if k < 0 or line[k] in "=([,{;!&|<>+-*/%?:~^":
                    i = _consume_percent(i)
                    continue
        if ch == "#":
            break
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_line_comment(line, markers):
    """Line up to its first comment marker that lies outside a string.

    Splitting on the marker alone also cuts one inside a literal, which
    threw away the rest of
    ``u := "http://" + r.URL.Query().Get("host")`` — the taint source
    included — so the flow was invisible (issue #151).

    A ``/* */`` block comment is skipped rather than scanned, so a
    quote inside one (``/* don't */``) cannot flip the state and keep a
    real trailing comment alive, which would taint an assignment from
    the comment's own text.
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
            in_str = ch
            i += 1
            continue
        if any(line.startswith(mark, i) for mark in markers):
            return line[:i]
        i += 1
    return line


def _code_line(line, lang):
    """Line with comments stripped (Go //, Ruby # outside strings).

    A comment naming a source (e.g. `# params are validated`) must not
    taint an assignment, and a sink named only in a comment must not
    flag. Ruby `#{...}` interpolation is kept: `#` followed by `{`
    inside a string is code, not a comment.
    """
    if lang == "go":
        return _strip_line_comment(line, ("//",))
    if lang == "rb":
        return _rb_code_line(line)
    return line


def _in_string(line, pos, lang=None):
    """True if pos lies inside a quoted string on this line.

    Tracks quote state with backslash escapes, like call_args does.
    An assignment written inside a string (e.g. SQL text
    "… WHERE id = #{params[:id]}") is not an assignment at all, so
    it must not taint a variable. For js/go/php, a `//` or `/* */`
    comment before pos also counts: an apostrophe inside a comment
    must not flip the quote state and hide a later assignment.
    """
    in_str = None
    in_block_comment = False
    i = 0
    while i < pos:
        if in_block_comment:
            if line.startswith("*/", i):
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        ch = line[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        elif lang in ("js", "go", "php") and line.startswith("//", i):
            return True  # rest of the line is a comment
        elif lang in ("js", "go", "php") and line.startswith("/*", i):
            in_block_comment = True
            i += 2
            continue
        elif ch in "\"'`":
            in_str = ch
        i += 1
    return in_str is not None or in_block_comment


def _assign_match(code, pat, lang=None):
    """First `pat` match not starting inside a string literal, else None."""
    for m in re.finditer(pat, code):
        if not _in_string(code, m.start(), lang):
            return m
    return None


def _rb_statements(code):
    """Split Ruby code on `;` outside string literals.

    One physical line can hold several statements (`a = 1; b =
    params[:x]`); taint must be tracked per statement, in order, or a
    later statement's source taints the wrong variable and the earlier
    statement's clean reassignment is never seen.
    """
    parts, start, i, in_str = [], 0, 0, None
    while i < len(code):
        ch = code[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        elif ch in "\"'`":
            in_str = ch
        elif ch == ";":
            parts.append(code[start:i])
            start = i + 1
        i += 1
    parts.append(code[start:])
    return [p for p in parts if p.strip()]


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
            if "{" in pat:
                continue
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
                    if desc is None:
                        continue
                # destructuring: mark each name
                if lang == "js" and "{" in pat:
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
    changed = True
    while changed:
        changed = False
        for line in lines:
            code = _code_line(line, lang)
            copy = _copy_assign(code, lang)
            if copy and copy[1] in tainted and copy[0] not in tainted:
                tainted[copy[0]] = tainted[copy[1]]
                changed = True
    return tainted


# Inter-procedural taint (issue #223), within one file: py / js / go only.
_FUNC_DECL = {
    "py": re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\("),
    "js": re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\s*\*?\s*"
                     r"([A-Za-z_$][\w$]*)\s*\("),
    "go": re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\("),
}
_FUNC_HEAD = {
    "py": r"\bdef\s+",
    "js": r"\bfunction\s*\*?\s*",
    "go": r"\bfunc\s+(?:\([^)]*\)\s*)?",
}
_PARAM_NAME = {
    "py": r"\s*\*{0,2}([A-Za-z_]\w*)",
    "js": r"\s*(?:\.\.\.)?([A-Za-z_$][\w$]*)",
    "go": r"\s*([A-Za-z_]\w*)",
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
        m = _FUNC_DECL[lang].match(_code_line(line, lang))
        if not m:
            continue
        name = m.group(1)
        args = call_args(line, _FUNC_HEAD[lang] + re.escape(name))
        params = []
        if args and args.strip():
            for part in _split_top_level_args(args):
                pm = re.match(_PARAM_NAME[lang], part)
                params.append(pm.group(1) if pm else None)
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


def _call_sites(lines, lang, name):
    """Argument lists (top-level split) of each plain call `name(...)`.

    Declarations are skipped; `obj.name(...)` is not a call of a
    file-level helper and is ignored.
    """
    pat = r"(?<![\w.$])" + re.escape(name)
    sites = []
    for i, line in enumerate(lines):
        code = _code_line(line, lang)
        if _FUNC_DECL[lang].match(code) or not re.search(pat + r"\s*\(", code):
            continue
        for args in _iter_call_args(lines, i + 1, pat):
            sites.append(_split_top_level_args(args))
    return sites


def _returner_desc(text, returners):
    """Source description if text calls a tainted-return helper, else None."""
    for name, desc in returners.items():
        if re.search(r"(?<![\w.$])" + re.escape(name) + r"\s*\(", text):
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


def _interproc_facts(lines, lang):
    """(scoped, returners) for helpers defined and called in this file.

    scoped: [(param, start, end, source)] for a parameter that every call
    site passes tainted data (a tainted variable, a direct source, or a
    call to a tainted-return helper); the taint holds only inside that
    function's lines. returners: {func_name: source} for a helper that
    returns tainted data on some path. Functions with no call sites keep
    clean parameters, and so does a parameter passed clean on any call,
    to avoid false positives. Iterated to a fixpoint, bounded.
    """
    returners = {}
    if lang not in _FUNC_DECL:
        return [], returners
    funcs = _function_spans(lines, lang)
    if not funcs:
        return [], returners
    seeded = {}  # (function index, param index) -> source
    for _ in range(len(funcs) + 1):
        flat = {funcs[fi][3][k]: desc for (fi, k), desc in seeded.items()}
        tainted = find_tainted_vars(lines, lang, returners, flat)
        new_rets = dict(returners)
        for name, start, end, _params in funcs:
            if name in new_rets:
                continue
            for idx in range(start, end + 1):
                m = re.search(r"\breturn\b(.*)", _code_line(lines[idx], lang))
                if m:
                    desc = _flow_desc(m.group(1), tainted, lang, returners)
                    if desc:
                        new_rets[name] = desc
                        break
        new_seeded = dict(seeded)
        for fi, (name, _start, _end, params) in enumerate(funcs):
            sites = _call_sites(lines, lang, name)
            if not sites:
                continue
            for k, pname in enumerate(params):
                if not pname or (fi, k) in new_seeded:
                    continue
                descs = [_flow_desc(args[k], tainted, lang, returners)
                         if k < len(args) else None for args in sites]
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
    if not clear:
        return
    for pat in ASSIGN_PATTERNS[lang]:
        m = _assign_match(code, pat, lang)
        if not m or "{" in pat:
            continue
        lhs, rhs = m.group(1), m.group(2)
        if re.match(r"[@$]{0,2}[A-Za-z_$\w]*\s*[=!<>]=\s*", code[m.start():]):
            continue
        op = code[m.end(1):m.start(2)]
        if "||" in op or "&&" in op:
            continue  # conditional assignment: never clears
        if (lhs in tainted and tainted_in_call(rhs, tainted) is None
                and ind <= origin.get(lhs, 0)):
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


def _formatted_sites(lines, lang):
    """[(name, line_idx)] for variables assigned a dynamically-built string.

    q = f"SELECT ...{x}" / q = `...${x}` / q := fmt.Sprintf(...) /
    $q = "...$x..." — string-built before reaching a sink (SQLi-relevant).
    """
    dq = r'"(?:[^"\\]|\\.)*"'
    sq = r"'(?:[^'\\]|\\.)*'"
    qstr = f"(?:{dq}|{sq})"
    eq = r"(?<![=!<>])=(?!=)"
    pats = {
        "js": [
            rf"([A-Za-z_$][\w$]*)\s*{eq}\s*`[^`]*\$\{{",
            rf"([A-Za-z_$][\w$]*)\s*{eq}\s*(?:{qstr}|`[^`]*`)\s*\+\s*(?![\s'\"`])",
            rf"([A-Za-z_$][\w$]*)\s*{eq}\s*[A-Za-z_$][\w$.\[\]()]*\s*\+\s*['\"`]",
        ],
        "py": [
            rf"([A-Za-z_]\w*)\s*{eq}\s*f['\"]",
            rf"([A-Za-z_]\w*)\s*{eq}\s*{qstr}\s*%\s*(?:\(|\w)",
            rf"([A-Za-z_]\w*)\s*{eq}\s*{qstr}\s*\.format\s*\(",
            rf"([A-Za-z_]\w*)\s*{eq}\s*{qstr}\s*\+\s*(?![\s'\"])",
            rf"([A-Za-z_]\w*)\s*{eq}\s*[A-Za-z_][\w.\[\]()]*\s*\+\s*['\"]",
        ],
        "go": [
            rf"([A-Za-z_]\w*)\s*(?::=|{eq})\s*fmt\.Sprintf\s*\(",
            rf"([A-Za-z_]\w*)\s*(?::=|{eq})\s*(?:{dq}|`[^`]*`)\s*\+\s*(?![\s\"`])",
            rf"([A-Za-z_]\w*)\s*(?::=|{eq})\s*[A-Za-z_][\w.\[\]()]*\s*\+\s*[\"`]",
        ],
        "php": [
            rf"(\$[A-Za-z_]\w*)\s*{eq}\s*\"[^\"]*\$",
            rf"(\$[A-Za-z_]\w*)\s*{eq}\s*{qstr}\s*\.\s*(?![\s'\"])",
            rf"(\$[A-Za-z_]\w*)\s*{eq}\s*\$[A-Za-z_]\w*(?:->\w+|\[\s*['\"]?\w+['\"]?\s*\])*\s*\.\s*['\"]",
        ],
        # Ruby: double-quoted / backtick string with #{...} interpolation.
        "rb": [r"([A-Za-z_]\w*)\s*=\s*(?:\"[^\"]*#\{|`[^`]*#\{)"],
    }
    sites = []
    lang_pats = pats.get(lang)
    if not lang_pats:
        return sites
    for idx, line in enumerate(lines):
        code = _code_line(line, lang)
        for pat in lang_pats:
            m = re.search(pat, code)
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
        self._fmt_asof_line = 0  # lines replayed into _fmt_asof_state
        self._fmt_asof_state = set()
        self._loop_tail_cache = {}  # loop head -> whole-body back-edge taint
        self._rb_code_lines = None  # comment-stripped lines, built once

    def formatted_at(self, lineno):
        """Formatted vars whose assignment's function encloses lineno."""
        idx = lineno - 1
        return {name for name, start, end in self._fmt_scoped
                if start <= idx <= end}

    def formatted_asof(self, lineno):
        """Formatted (interpolated-string) vars as of a sink line.

        `find_formatted_vars` is file-wide, so a variable interpolated
        later in the file — or reassigned to a constant before the sink
        — would wrongly flag an earlier or cleaned `where(q)`. Replay
        assignments in order instead: an interpolated-string assignment
        adds the name, a plain `=` reassignment to a non-interpolated
        value removes it, and `||=`/`&&=` leave it alone (conditional).
        Other languages return the file-wide set here; their SQLi
        rules use formatted_at() (function-scoped) instead.
        """
        if self.lang != "rb":
            return set(self.formatted)
        # Incremental like taint_asof: replay only the lines since the
        # last call, restarting when a caller moves backwards. Rules
        # scan lines in order, so a sink usually adds a few lines.
        if lineno < self._fmt_asof_line:
            self._fmt_asof_line = 0
            self._fmt_asof_state = set()
        state = self._fmt_asof_state
        while self._fmt_asof_line < lineno \
                and self._fmt_asof_line < len(self.lines):
            code = _code_line(self.lines[self._fmt_asof_line], "rb")
            for stmt in _rb_statements(code):
                m = re.search(
                    r"([A-Za-z_]\w*)\s*(\|\|=|&&=|=)\s*(.+)", stmt)
                if not m:
                    continue
                var, op, rhs = m.group(1), m.group(2), m.group(3)
                if _rb_interp_present(rhs) and ('"' in rhs or "`" in rhs):
                    state.add(var)
                elif op == "=":
                    state.discard(var)
            self._fmt_asof_line += 1
        return set(state)

    def hit(self, rule_id, severity, title, lineno, why, fix, taint=None,
            cwe=None):
        trace = self._taint_trace(taint, lineno) if taint else None
        return Finding(rule_id, severity, title, self.path, lineno,
                       snippet_of(self.lines, lineno), why, fix, taint,
                       cwe=cwe, trace=trace)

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
            self._seed_saved = {}
        while self._asof_line < lineno:
            j = self._asof_line
            self._scope_seeds(j)
            _taint_step(self._asof_state, self._asof_origin,
                        self.lines[j], self.lang, returners=self.returners)
            self._asof_line += 1
        idx = lineno - 1
        self._scope_seeds(idx)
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
                for line in self.lines[j + 1:_loop_end(self.lines, j) + 1]:
                    _taint_step(tail, tail_origin, line, self.lang,
                                returners=self.returners)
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


def regex_rule(ctx, rule_id, severity, title, patterns, why, fix,
               exclude=None, cwe_cb=None):
    """Generic regex-per-line rule. patterns: {lang: [regex, ...]}.

    cwe_cb, when given, is called as cwe_cb(ctx, lineno, line) for a
    matched line and may return a per-finding CWE id that overrides
    the rule's CWE (e.g. CRY004: GCM nonce CWE-323 vs CBC IV
    CWE-329); returning None keeps the rule default.
    """
    findings = []
    for i, line in enumerate(ctx.lines, 1):
        for pat in patterns.get(ctx.lang, []):
            if re.search(pat, line):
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

    A file is skipped when its first 8 KB contain a NUL byte that is
    not UTF-16 text (binary) or when it is larger than max_size_kb
    kilobytes. max_size_kb of None means the default (1024 KB); 0
    disables the size cap. Binary files are always skipped. Unreadable
    files are not skipped here — scan_file() already returns no
    findings for those.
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
            sniff = fh.read(SKIP_SNIFF_BYTES)
    except OSError:
        return None
    if b"\x00" in sniff and not utf16_encoding(sniff):
        return "binary"
    return None


_rule_errors = []  # (rule_id, path) for every rule that raised this run


def scan_file(path, config=None, max_size_kb=None):
    """Scan one file. Returns a list of Findings.

    Binary files and files larger than max_size_kb kilobytes are
    skipped and return no findings; see skip_reason(). max_size_kb
    defaults to 1024; 0 disables the size cap.
    """
    from .rules import RULES  # lazy: rules imports engine
    if skip_reason(path, max_size_kb):
        return []
    lang = detect_lang(path)
    if not lang:
        return []
    try:
        lines = read_text(path).splitlines()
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
                # counted in the JSON summary and, with LOOPHALT_DEBUG
                # set, reported on stderr (issue #103)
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
    findings = [f for f in findings
                if not _suppressed(lines[f.line - 1], f.rule_id)
                and not (f.line > 1
                         and _suppressed(lines[f.line - 2], f.rule_id))]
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
        return Finding(d["rule_id"], d["severity"], d["title"], d["path"],
                       d["line"], d["snippet"], d["why"], d["fix"],
                       d.get("taint_flow"), cwe=cwe, trace=trace)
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


def save_cache(path, entries, config_hash):
    """Write the cache atomically (temp file + rename in the same
    directory). A cache that cannot be written is a warning, never a
    failed scan."""
    data = {"tool": "loophalt", "version": VERSION,
            "cache_version": CACHE_VERSION,
            "config": config_hash, "entries": entries}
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
        except OSError:  # loophalt: skip=EXC001
            pass


def _dedupe_findings(findings):
    """Collapse exact duplicate findings, keeping the first occurrence.

    Two rules — or a pattern check and a taint check inside one rule —
    can flag the same construct, so the same finding may be emitted
    twice. The key is (path, line, rule_id, title, snippet, taint, cwe):
    identical findings collapse to one, while two genuinely different
    messages from the same rule on the same line are kept — including
    one rule reporting distinct weaknesses on one line (CRY004: a CBC
    IV is CWE-329, a GCM nonce is CWE-323). Baseline
    keys are (rule_id, path, snippet), so non-duplicate findings keep
    exactly the same keys as before.
    """
    seen = {}
    deduped = []
    for f in findings:
        # Compare resolved paths so "proj/x.py" and "./proj/x.py" match.
        # Compare normalised absolute paths so "proj/x.py", "./proj/x.py"
        # and the absolute path match. Symlinks are not resolved: a file
        # and a symlink to it in one root stay distinct, as before.
        key = (os.path.abspath(f.path), f.line, f.rule_id, f.title,
               f.snippet, f.taint, f.cwe)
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
                    and isinstance(entry.get("findings"), list)):
                restored = [_finding_from_dict(d)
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
            fresh = [f for f in (_finding_from_dict(d) for d in dicts)
                     if f is not None]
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
