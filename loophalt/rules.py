"""Loophalt rule implementations and the RULES registry.

Every rule is a rule_<ID>(ctx) function; RULES maps each id to its
languages and function. Rule metadata for --explain / SARIF is re-read
from this file's AST, so the rule functions stay the single source of
truth for their own title, severity, why and fix.
"""

import ast
import bisect
import difflib
import json
import os
import re
import sys
from urllib.parse import quote

from .config import (
    ASSIGN_PATTERNS,
    TAINT_SOURCES,
    rule_help_uri,
)

from .engine import (
    _AUGASSIGN_PATTERNS,
    _FUNC_DECL,
    _STR_LIT,
    _assign_match,
    _blank_strings_keep_interp,
    _call_args_at,
    _code_line,
    _first_arg,
    _fixed_string_expression,
    _flow_in,
    _function_spans,
    _gated_search,
    _in_string,
    _indent,
    _is_constant_payload,
    _iter_call_args,
    _php_tainted_asof,
    _py_comment_at,
    _rb_code_line,
    _rb_has_live_interp,
    _rb_interp_present,
    _rb_mask_heredoc_bodies,
    _rb_mask_regex_literals,
    _rb_mask_string_contents,
    _rb_statements,
    _rb_string_spans,
    _rb_strip_literals,
    _rs_char_literal,
    _rs_rhs_built,
    _rs_strip_strings,
    _source_call_text,
    _split_top_level_args,
    _strip_line_comment,
    _taint_note,
    _var_ref,
    call_args,
    call_args_all,
    is_single_string_literal,
    is_string_literal,
    regex_rule,
    shannon_entropy,
    tainted_in_call,
    word_in,
)


# Lines that are clearly test/example placeholders, not real secrets.
PLACEHOLDER_RE = re.compile(
    r"(?i)(your[_-]?|test[_-]?|example[_-]?|sample[_-]?|xxx+|changeme|"
    r"placeholder|dummy|fake|redacted|<[^>]+>|\{[^}]*\}|\$\{|\bpassword123\b|"
    r"\b123456\b|\bqwerty\b)")


def _secret_value_ok(value):
    v = value.strip()
    if PLACEHOLDER_RE.search(v):
        return False
    if len(set(v)) < 4:          # "aaaaaaa", "xxxxxxxx"
        return False
    return True


# Ruby reads of an environment variable name: ENV["NAME"], ENV.fetch("NAME".
# Only the variable name is removed before matching, so a hardcoded
# fallback on the same line (ENV["K"] || "secret", ENV.fetch("K", "secret"))
# is still checked.
_RB_ENV_NAME = re.compile(
    r"\bENV\s*\[\s*['\"][^'\"]*['\"]\s*\]|\bENV\.fetch\(\s*['\"][^'\"]*['\"]")


def _rb_without_env_names(line):
    return _RB_ENV_NAME.sub("ENV", line)


def _rb_secret_value_ok(pattern, line):
    """For a Ruby line, judge the value the pattern captured (its last
    group), not whatever quoted text ends the line, so a placeholder
    followed by a comment or a comma is still recognised."""
    m = re.search(pattern, _rb_without_env_names(line))
    return m is None or _secret_value_ok(m.group(m.lastindex))


# Ruby secret assignments: `key = "..."`, `KEY = "..."`, `key ||= "..."`,
# `key: "..."`, `:key => "..."`, `"key" => "..."` and `config[:key] = "..."`.
_RB_SEC001 = (
    r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophalt: skip=SEC005,REDOS002
    r"access[_-]?token|secret[_-]?key|secret[_-]?token|client[_-]?secret)(?:_\d+|\d+)?['\"]?\]?\s*"
    r"(?:=>|\|\|=|=|:)\s*['\"]([^'\"\s]{12,})['\"]")

_RB_SEC002 = (
    r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?:_\d+|\d+)?(?![A-Za-z])['\"]?\]?\s*"  # loophalt: skip=SEC005,REDOS002
    r"(?:=>|\|\|=|=|:)\s*['\"]([^'\"\s]{4,})['\"]")


# ---------------------------------------------------------------------------
# SEC — hardcoded secrets
# ---------------------------------------------------------------------------


_SEC001_PATS = {
    "js": [re.compile(r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophalt: skip=SEC005,REDOS002
           r"access[_-]?token|secret[_-]?key|secret[_-]?token|client[_-]?secret)(?:_\d+|\d+)?\s*[:=]\s*"
           r"['\"]([^'\"\s]{12,})['\"]")],
    "py": [re.compile(r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophalt: skip=SEC005,REDOS002
           r"access[_-]?token|secret[_-]?key|secret[_-]?token|client[_-]?secret)(?:_\d+|\d+)?\s*=\s*"
           r"['\"]([^'\"\s]{12,})['\"]")],
    "go": [re.compile(r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophalt: skip=SEC005,REDOS002
           r"access[_-]?token|secret[_-]?key|secret[_-]?token|client[_-]?secret)(?:_\d+|\d+)?\s*[:=]\s*"
           r"\"([^\"]{12,})\"")],
    "php": [re.compile(r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophalt: skip=SEC005,REDOS002
            r"access[_-]?token|secret[_-]?key|secret[_-]?token|client[_-]?secret)(?:_\d+|\d+)?\s*=>?\s*"
            r"['\"]([^'\"\s]{12,})['\"]")],
    "cs": [re.compile(r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophalt: skip=SEC005,REDOS002
           r"access[_-]?token|secret[_-]?key|secret[_-]?token|client[_-]?secret)(?:_\d+|\d+)?\s*[:=]\s*"
           r"\"([^\"]{12,})\"")],
    "rs": [re.compile(r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophalt: skip=SEC005,REDOS002
           r"access[_-]?token|secret[_-]?key|secret[_-]?token|client[_-]?secret)(?:_\d+|\d+)?\s*(?::[^=]+)?=\s*"
           r"\"([^\"]{12,})\"")],
    "rb": [re.compile(_RB_SEC001)],
    # IaC (issue #485): HCL `key = "value"`, YAML `key: value` (quotes
    # optional), Dockerfile `ENV KEY=value` / `ARG KEY=value`.
    "tf": [re.compile(r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|access[_-]?token|secret[_-]?key|secret[_-]?token|client[_-]?secret)(?:_\d+|\d+)?\s*=\s*\"([^\"\s]{12,})\"")],
    "yaml": [re.compile(r"(?i)^\s*(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|access[_-]?token|secret[_-]?key|secret[_-]?token|client[_-]?secret)(?:_\d+|\d+)?\s*:\s*['\"]?([^'\"\s]{12,})['\"]?\s*$")],
    "docker": [re.compile(r"(?i)(?<![A-Za-z0-9])(API[_-]?KEY|API[_-]?SECRET|AUTH[_-]?TOKEN|ACCESS[_-]?TOKEN|SECRET[_-]?KEY|SECRET[_-]?TOKEN|CLIENT[_-]?SECRET)(?:_\d+|\d+)?\s*[=\s]\s*['\"]?([^'\"\s]{12,})['\"]?")],
}


def rule_SEC001(ctx):
    """Hardcoded API key / token / secret."""
    pats = _SEC001_PATS

    def exclude(line):
        if ctx.lang == "rb":
            return not _rb_secret_value_ok(_RB_SEC001, line)
        if re.search(r"(?i)(process\.env|os\.environ|getenv)", line):
            return True
        if ctx.lang in ("tf", "yaml", "docker"):
            # IaC values are frequently unquoted (`password: changeme`,
            # `ENV KEY=changeme`) and HCL/YAML interpolate `${...}`, so the
            # placeholder filter has to read the bare trailing token. A value
            # that starts with `$` is a shell/variable reference
            # (`ENV DB_PASSWORD=$DB_PASSWORD`) and never a literal secret.
            m = re.search(r"[=:]\s*['\"]?([^'\"\s]+)['\"]?\s*$", line)
            if m is None or m.group(1).startswith("$"):
                return True
            return not _secret_value_ok(m.group(1))
        # the secret value is the last quoted string on the line; a
        # trailing `;` (Rust) must not hide it from the placeholder
        # check.
        m = re.search(r"['\"]([^'\"]+)['\"]\s*;?\s*$", line)
        return m is not None and not _secret_value_ok(m.group(1))

    return regex_rule(
        ctx, "SEC001", "high", "Hardcoded API key / token / secret", pats,
        "Secrets baked into source leak through version control, logs and "
        "build artifacts. Anyone with read access owns the credential.",
        "Load secrets from environment variables or a secrets manager "
        "(e.g. process.env.API_KEY, os.environ[\"API_KEY\"]). Rotate any "
        "exposed key immediately.",
        exclude=exclude)


_SEC002_PATS = {
    "js": [re.compile(r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?:_\d+|\d+)?(?![A-Za-z])\s*[:=]\s*['\"]([^'\"\s]{4,})['\"]")],
    "py": [re.compile(r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?:_\d+|\d+)?(?![A-Za-z])\s*=\s*['\"]([^'\"\s]{4,})['\"]")],
    "go": [re.compile(r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?:_\d+|\d+)?(?![A-Za-z])\s*[:=]\s*\"([^\"]{4,})\"")],
    "php": [re.compile(r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?:_\d+|\d+)?(?![A-Za-z])\s*=>?\s*['\"]([^'\"\s]{4,})['\"]")],
    "cs": [re.compile(r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?:_\d+|\d+)?(?![A-Za-z])\s*[:=]\s*\"([^\"]{4,})\"")],
    "rs": [re.compile(r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?:_\d+|\d+)?(?![A-Za-z])\s*(?::[^=]+)?=\s*\"([^\"]{4,})\"")],
    "rb": [re.compile(_RB_SEC002)],
    # IaC (issue #485): the same three assignment shapes as SEC001.
    "tf": [re.compile(r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?:_\d+|\d+)?(?![A-Za-z])\s*=\s*\"([^\"\s]{4,})\"")],
    "yaml": [re.compile(r"(?i)^\s*(passw(or)?d|passwd|pwd)(?:_\d+|\d+)?(?![A-Za-z])\s*:\s*['\"]?([^'\"\s]{4,})['\"]?\s*$")],
    "docker": [re.compile(r"(?i)(?<![A-Za-z0-9])(PASSW(or)?D|PASSWD|PWD)(?:_\d+|\d+)?(?![A-Za-z])\s*[=\s]\s*['\"]?([^'\"\s]{4,})['\"]?")],
}


def rule_SEC002(ctx):
    """Hardcoded password."""
    pats = _SEC002_PATS

    def exclude(line):
        if ctx.lang == "rb":
            return not _rb_secret_value_ok(_RB_SEC002, line)
        if re.search(r"(?i)(process\.env|os\.environ|getenv|getpass|prompt\s*\()", line):
            return True
        if ctx.lang in ("tf", "yaml", "docker"):
            m = re.search(r"[=:]\s*['\"]?([^'\"\s]+)['\"]?\s*$", line)
            if m is None or m.group(1).startswith("$"):
                return True
            return not _secret_value_ok(m.group(1))
        m = re.search(r"['\"]([^'\"]+)['\"]", line)
        return m is not None and not _secret_value_ok(m.group(1))

    return regex_rule(
        ctx, "SEC002", "high", "Hardcoded password", pats,
        "Passwords in source are visible to everyone with repo access and "
        "persist in git history forever.",
        "Read credentials from env vars or a vault at runtime. Rotate any "
        "exposed password.",
        exclude=exclude)


_SEC003_PATS = {lang: [re.compile(r"-----BEGIN (?:RSA )?PRIVATE KEY-----")]
        for lang in ("js", "py", "go", "php", "cs", "rs", "rb",
                     # IaC files hold credentials as often as code does
                     # (issue #485): .tf, Kubernetes YAML and Dockerfiles.
                     "tf", "yaml", "docker")}


def rule_SEC003(ctx):
    """Private key material committed to source."""
    pats = _SEC003_PATS
    return regex_rule(
        ctx, "SEC003", "critical", "Private key in source code", pats,
        "A committed private key is a fully compromised identity. Cloning "
        "the repo (or any leak of it) hands attackers the key.",
        "Delete the key from the repo AND from git history (e.g. git filter-"
        "repo), revoke/replace the keypair, load keys from a secrets manager.",
        exclude=lambda line: "BEGIN PUBLIC KEY" in line)


_SEC004_PATS = {lang: [re.compile(r"\bAKIA[0-9A-Z]{16}\b")]
        for lang in ("js", "py", "go", "php", "cs", "rs", "rb",
                     "tf", "yaml", "docker")}


def rule_SEC004(ctx):
    """AWS access key ID."""
    pats = _SEC004_PATS
    return regex_rule(
        ctx, "SEC004", "high", "Hardcoded AWS access key ID", pats,
        "AWS keys in code get harvested by scanners within minutes of a "
        "public push and abused for cryptomining / data theft.",
        "Use IAM roles / instance profiles or env vars. Deactivate the "
        "exposed key in the AWS console immediately.")


_SEC005_NAME_RE = re.compile(
    r"(?i)(token|secret|api[_-]?key|password|passwd|private[_-]?key)")


_SEC005_STR_PAT = {
    "js": re.compile(r"['\"`]([^'\"`\s]{20,})['\"`]"),
    "py": re.compile(r"['\"]([^'\"\s]{20,})['\"]"),
    "go": re.compile(r"\"([^\"]{20,})\""),
    "php": re.compile(r"['\"]([^'\"\s]{20,})['\"]"),
    "cs": re.compile(r"\"([^\"]{20,})\""),
    "rs": re.compile(r"\"([^\"]{20,})\""),
    "rb": re.compile(r"['\"]([^'\"\s]{20,})['\"]"),
    # IaC (issue #485): HCL and YAML quote the value; a Dockerfile ENV line
    # may leave it bare, so the closing quote is optional there.
    "tf": re.compile(r"\"([^\"\s]{20,})\""),
    "yaml": re.compile(r"['\"]?([^'\"\s]{20,})['\"]?"),
    "docker": re.compile(r"=([^\s'\"]{20,})"),
}


def rule_SEC005(ctx):
    """High-entropy string assigned to a secret-looking variable."""
    name_pat = _SEC005_NAME_RE
    str_pat = _SEC005_STR_PAT
    # don't double-report lines already caught by SEC001/SEC002
    findings = []
    lit = str_pat[ctx.lang]
    for i, line in enumerate(ctx.lines, 1):
        if not _gated_search(name_pat, line):
            continue
        if _gated_search(r"(?i)(process\.env|os\.environ|getenv|getpass)", line):
            continue
        if ctx.lang == "rb":
            line = _rb_without_env_names(line)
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
        # A sink call may wrap across lines (Prettier style), so collect
        # each call's full argument list with _iter_call_args instead of
        # matching line-by-line (issue #262). The guard keeps lines with
        # no sink from paying for joining the rest of the file.
        if not re.search(r"\.(query|execute)\s*\(", line):
            continue
        for args in _iter_call_args(ctx.lines, i, r"\.(query|execute)"):
            first = _first_arg(args).strip()
            taint_var, taint_src = ctx.flow(args, i)
            if _sqli_scalar_only(ctx, args, i, "js"):
                continue
            if ("${" in first
                    or re.search(r"['\"`]\s*\+\s*|\+\s*['\"`]", first)
                    or first in ctx.formatted_at(i)):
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


def _py_imports_module(lines, module):
    for line in lines:
        statement = line.split("#", 1)[0].split(";", 1)[0]
        parts = statement.split(None, 1)
        if len(parts) != 2 or parts[0] != "import":
            continue
        for item in parts[1].split(","):
            names = item.split()
            if names and names[0].split(".", 1)[0] == module:
                return True
    return False


def _sqli_py(ctx):
    # SQLAlchemy text() is a sink only when the file imports it — a bare
    # text() elsewhere (e.g. an lxml element) is not SQL at all. The
    # qualified sqlalchemy.text() form needs `import sqlalchemy`.
    sa_text_imported = any(
        re.search(r"^\s*from\s+sqlalchemy[\w.]*\s+import\b[^\n#]*\btext\b",
                  line)
        for line in ctx.lines)
    sa_module = sa_text_imported or _py_imports_module(ctx.lines, "sqlalchemy")
    out = []
    for i, line in enumerate(ctx.lines, 1):
        sink = None
        args = call_args(line, r"\.(execute|executemany|executescript)")
        if args is not None:
            sink = "execute"
        else:
            # Django .raw()/.extra() escape hatches. .raw() only counts
            # when the receiver looks like a Django manager/queryset (a
            # .objects. chain or a model class); .extra() is
            # Django-specific on its own.
            # Gate the unbounded receiver match on a cheap literal-anchored
            # search, and bound the receiver itself: the unanchored
            # ([\w.]+) pattern is quadratic on long lines (a 50 KB line
            # took ~8 s) because the engine retries at every position.
            # The gate fails in ~0.1 ms when .raw/.extra is absent; the
            # {1,200} bound caps the cost when one is present (a real
            # Django manager/queryset chain is far shorter) and the
            # engine can still start the match later in the line, so
            # captures are preserved (#522).
            m = (re.search(r"([\w.]{1,200})\.(raw|extra)\s*\(", line)
                 if re.search(r"\.(?:raw|extra)\s*\(", line) else None)
            if m:
                receiver, method = m.group(1), m.group(2)
                if (method == "extra" or ".objects" in receiver
                        or re.search(r"[A-Z]\w*$", receiver)):
                    args = call_args(line, r"\.(raw|extra)")
                    sink = method
            elif sa_text_imported or sa_module:
                if sa_module:
                    args = call_args(line, r"sqlalchemy\.text")
                if args is None and sa_text_imported:
                    args = call_args(line, r"(?<![\w.])text")
                if args is not None:
                    sink = "text"
        if args is None:
            continue
        first = _first_arg(args).strip()
        taint_var, taint_src = ctx.flow(args, i)
        dynamic = (re.match(r"""f['"]""", first) is not None
                   or re.search(r"""['"]\s*%\s*(\(|\w)""", first) is not None
                   or ".format(" in first
                   or re.search(r"""['"]\s*\+\s*|\+\s*['"]""", first)
                   is not None
                   or first in ctx.formatted_at(i))
        has_placeholder = ("?" in first or "%s" in first
                           or re.search(r":\w|%\(", first) is not None)
        if _sqli_scalar_only(ctx, args, i, "py"):
            continue
        if dynamic:
            out.append(ctx.hit("SQLI002", "high",
                               "SQL injection via string formatting (Python)",
                               i, SQLI_WHY, SQLI_FIX,
                               taint=_taint_note(taint_var, taint_src,
                                                 sink)))
        elif taint_var and not has_placeholder:
            out.append(ctx.hit(
                "SQLI002", "high",
                f"Tainted input into SQL {sink} (Python)",
                i, SQLI_WHY, SQLI_FIX,
                taint=_taint_note(taint_var, taint_src, sink)))
    return out


def _sqli_go(ctx):
    out = []
    for i, line in enumerate(ctx.lines, 1):
        args = call_args(line, r"\.(Query|QueryRow|Exec)\b")
        if args is None:
            continue
        first = _first_arg(args).strip()
        taint_var, taint_src = ctx.flow(args, i)
        if _sqli_scalar_only(ctx, args, i, "go"):
            continue
        if ("fmt.Sprintf" in first
                or re.search(r'"\s*\+\s*|\+\s*"', first) is not None
                or first in ctx.formatted_at(i)):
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
    # DOMXPath::query() is XPath, not SQL — rule_XPATH001 owns it, so a
    # ->query() on a DOMXPath variable must not fire SQLI004 (issue #161).
    # The exclusion is scoped to that sink call only: a database sink on
    # the same line (mysqli_query, a non-DOMXPath ->query()) still counts.
    domxpath = _php_domxpath_vars(ctx.lines)
    out = []
    for i, line in enumerate(ctx.lines, 1):
        sink_args = []
        for m in re.finditer(r"(mysql_query|mysqli_query)\s*\(", line):
            args = call_args(line[m.start():],
                             r"(mysql_query|mysqli_query)")
            if args is not None:
                sink_args.append(args)
        sink_args += _php_query_sink_args(line, domxpath, False)
        for args in sink_args:
            # mysqli_query($conn, $sql): the query may be the 2nd arg
            taint_var, taint_src = ctx.flow(args, i)
            if _sqli_scalar_only(ctx, args, i, "php"):
                continue
            formatted_hit = any(word_in(args, v) for v in ctx.formatted_at(i))
            if (re.search(r"""\$\w+\s*\.\s*['"]|['"]\s*\.\s*\$\w+""", args)  # loophalt: skip=REDOS002
                    or formatted_hit):
                out.append(ctx.hit("SQLI004", "high",
                                   "SQL injection via string concat (PHP)", i,
                                   SQLI_WHY, SQLI_FIX,
                                   taint=_taint_note(taint_var, taint_src,
                                                     "query")))
                break
            if taint_var and "?" not in args:
                out.append(ctx.hit(
                    "SQLI004", "high", "Tainted input into SQL query (PHP)", i,
                    SQLI_WHY, SQLI_FIX,
                    taint=_taint_note(taint_var, taint_src, "query")))
                break
    return out


def _rb_call_args(ctx, start_line, func_pat, code_lines=None):
    """Yield (match, args) for every func_pat call starting on start_line.

    Parenthesized calls are collected across physical lines until the
    parens balance (via _iter_call_args) on comment-stripped lines, so
    a commented-out call never yields. Ruby command-style calls without
    parens (`system "ls #{x}"`, `eval code`) yield the rest of the line
    as their args. Several calls on one line each yield separately.
    The current line is checked for a call start first, so lines with
    no sink do not pay for joining the rest of the file.
    """
    if code_lines is None:
        # Stripping every line is the expensive part, and callers ask
        # once per line — rebuild the file only on the first call and
        # reuse it for the rest of the scan. Callers only read the
        # list, so sharing it is safe. An explicitly passed code_lines
        # (e.g. _rb_hash_code output) still wins.
        if ctx._rb_code_lines is None:
            ctx._rb_code_lines = [_code_line(l, "rb") for l in ctx.lines]
        code_lines = ctx._rb_code_lines
    first_line = code_lines[start_line - 1]
    if not re.search(func_pat, first_line):
        return
    text = "\n".join(code_lines[start_line - 1:])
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
                    yield m, text[start:i]
                    break
            i += 1
        else:
            yield m, text[start:]  # unterminated; return what we have
    # command-style: `name arg` with no paren after the name
    for m in re.finditer(func_pat + r"(?!\s*\()", first_line):
        rest = first_line[m.end():].strip()
        if rest and not rest.startswith("("):
            yield m, rest


def _rb_hash_condition(args):
    """True if args look like a parameterized ActiveRecord hash condition.

    `where(name: x)` and `where({name: x})` bind the value — the
    interpolated/tainted value inside is a bound parameter, not SQL.
    """
    return re.match(r"\s*\{?\s*[A-Za-z_]\w*\s*:", args) is not None


def _rb_percent_x(code):
    """Inner text of a %x literal on this code line, or None.

    Accepts paired delimiters (%x(...), %x[...], %x{...}, %x<...>) and
    any other non-alphanumeric delimiter (%x!...!, %x|...|, %x/.../),
    depth-aware for paired forms, backslash-aware throughout.
    """
    m = re.search(r"(?<![\w\]\)}])%x(.)", code)
    if not m:
        return None
    d = m.group(1)
    if d.isalnum() or d in " \t":
        return None
    pairs = {"(": ")", "[": "]", "{": "}", "<": ">"}
    if d in pairs:
        depth = 1
        j = m.end()
        while j < len(code):
            if code[j] == "\\":
                j += 2
                continue
            if code[j] == d:
                depth += 1
            elif code[j] == pairs[d]:
                depth -= 1
                if depth == 0:
                    return code[m.end():j]
            j += 1
        return None
    j = m.end()
    while j < len(code):
        if code[j] == "\\":
            j += 2
            continue
        if code[j] == d:
            return code[m.end():j]
        j += 1
    return None


def _rb_interp_flow(ctx, text, lineno):
    """Taint flow through Ruby #{...} spans only.

    A tainted variable name can also appear as an ordinary word in the
    surrounding string (a SQL column, a shell word), which would
    mislabel the flow — so check each interpolated expression on its
    own instead of the whole string. `#{...}` inside a single-quoted
    literal is plain text, so those literals are stripped first.
    """
    # Blank out non-interpolating string spans so '#{...}' inside a
    # single-quoted literal is not mistaken for live interpolation;
    # interpolating spans are kept, so '#{...}' nested in single quotes
    # inside "..." (where the quotes are literal) still flows.
    parts, pos = [], 0
    for s, e, interp in _rb_string_spans(text):
        parts.append(text[pos:s])
        parts.append(text[s:e] if interp else "''")
        pos = e
    parts.append(text[pos:])
    text = "".join(parts)
    for expr in re.findall(r"#\{([^}]*)\}", text):
        # Mask string literals inside the expression: "#{ 'params' }"
        # interpolates a constant word, not the params source.
        var, src = ctx.flow(_rb_mask_string_contents(expr), lineno)
        if var or src:
            return var, src
    # Shorthand interpolation: "#@path", "#@@count", "#$home" inside
    # a double-quoted (or %Q / backtick) string interpolate the
    # variable directly, with no #{...} wrapper. Only interpolating
    # spans survive the blanking above, so '#@...' in a single-quoted
    # literal or a comment never reaches here.
    for m in re.finditer(r"(?<!\\)#(@@?[A-Za-z_]\w*|\$[A-Za-z_]\w*)",
                         text):
        var, src = ctx.flow(m.group(1), lineno)
        if var or src:
            return var, src
    return None, None


def _sqli_rb(ctx):
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "rb")
        seen = set()
        for _m, args in _rb_call_args(
                ctx, i, r"(?:\.(where|find_by_sql)|(?<![\w.])(where|find_by_sql))\b"):
            if (_m.start(), args) in seen:
                continue  # same call found twice (paren + command-style)
            seen.add((_m.start(), args))
            first = _first_arg(args).strip()
            taint_var, taint_src = ctx.flow(args, i)
            # State as of the sink call itself: statements after it on
            # the same line must not leak in (a later %Q assignment
            # cannot taint this call, a later clean reassignment
            # cannot hide it). A variable holding a hash literal is
            # a bound condition, not SQL text, in either branch — but
            # only when the hash assignment sits at or above this
            # sink's indent: a hash assigned inside an if may not
            # have run, so the variable may still hold a string.
            formatted, hash_vars = ctx._ruby_state_asof(i, _m.start())
            sink_indent = _indent(line)
            hash_held = lambda v: v is not None and v in hash_vars \
                and hash_vars[v] <= sink_indent
            if _rb_interp_present(first):
                # "name = '#{name}'" / "id = #{params[:id]}": interpolation
                # builds SQL from code — the variable may be user input.
                # Interpolation inside a hash condition or a bound array
                # value is a parameter, not SQL text, so it stays silent.
                if _rb_hash_condition(args):
                    continue
                out.append(ctx.hit("SQLI005", "high",
                                   "SQL injection via string interpolation (Ruby)",
                                   i, SQLI_WHY, SQLI_FIX,
                                   taint=_taint_note(
                                       *_rb_interp_flow(ctx, first, i),
                                       "where")))
            elif first in formatted and not hash_held(first):
                out.append(ctx.hit("SQLI005", "high",
                                   "SQL injection via interpolated string (Ruby)",
                                   i, SQLI_WHY, SQLI_FIX,
                                   taint=_taint_note(taint_var, taint_src,
                                                     "where")))
            elif (taint_var or taint_src) and "?" not in args \
                    and not _rb_hash_condition(args) \
                    and not hash_held(taint_var):
                # hash conditions (where(name: x)) are parameterized and
                # safe; a bare tainted variable — or a direct source such
                # as params[:query] with no variable — as the query is not.
                out.append(ctx.hit(
                    "SQLI005", "high", "Tainted input into SQL query (Ruby)", i,
                    SQLI_WHY, SQLI_FIX,
                    taint=_taint_note(taint_var, taint_src, "where")))
    return out


def _cs_interp_present(text):
    """True when text holds a live C# `$"..."` interpolation."""
    return re.search(r'\$@?"[^"]*\{(?!\{)', text) is not None


def _cs_efcore_placeholder_free(query: str) -> bool:
    """True when a raw-SQL argument carries no EF Core parameter placeholder.

    `FromSqlRaw("... = {0}", name)` and `ExecuteSqlRaw("... = @p0", name)` pass
    their values as parameters; a query with neither `{n}` nor `@name` has to
    interpolate them into the text instead.
    """
    return not re.search(r"\{\d+\}|@[A-Za-z_]", query)


def _sqli_cs(ctx):
    """C# SqlCommand / SqlDataAdapter / CommandText built from user input."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "cs")
        for name in ("SqlCommand", "SqlDataAdapter"):
            args = call_args(code, r"new\s+" + name)
            if args is None:
                continue
            first = _first_arg(args).strip()
            taint_var, taint_src = ctx.flow(args, i)
            dynamic = (_cs_interp_present(first)
                       or re.search(r'"\s*\+\s*|\+\s*"', first) is not None
                       or "String.Format(" in first
                       or "string.Format(" in first
                       or first in ctx.formatted_at(i))
            if dynamic:
                out.append(ctx.hit(
                    "SQLI006", "high",
                    "SQL injection via string building (C#)", i,
                    SQLI_WHY, SQLI_FIX,
                    taint=_taint_note(taint_var, taint_src, name)))
            elif taint_var and "@" not in first:
                # A bare tainted variable as the query text is not a
                # parameter: only a literal with @placeholders is safe.
                out.append(ctx.hit(
                    "SQLI006", "high", "Tainted input into SQL query (C#)", i,
                    SQLI_WHY, SQLI_FIX,
                    taint=_taint_note(taint_var, taint_src, name)))
        # EF Core's raw-SQL escape hatches (issue #481). FromSqlRaw and
        # ExecuteSqlRaw are the modern path to raw SQL, and plain SqlCommand is
        # the legacy one, so leaving these out missed how most current C#
        # reaches the database. The parameterised forms must stay silent:
        # `FromSqlRaw("... WHERE Name = {0}", name)` passes `name` through a
        # placeholder, and `FromSqlInterpolated($"...{name}")` is parameterised
        # by EF Core itself.
        for ef in (r"\.FromSqlRaw", r"\.FromSqlInterpolated",
                   r"\.FromSql", r"\.ExecuteSqlRaw",
                   r"\.ExecuteSqlInterpolated"):
            args = call_args(code, ef)
            if args is None:
                continue
            first = _first_arg(args).strip()
            taint_var, taint_src = ctx.flow(args, i)
            dynamic = (_cs_interp_present(first)
                       or re.search(r'"\s*\+\s*|\+\s*"', first) is not None
                       or "String.Format(" in first
                       or "string.Format(" in first
                       or first in ctx.formatted_at(i))
            if ef == r"\.FromSqlInterpolated" or ef == r"\.ExecuteSqlInterpolated":
                # The interpolated form is parameterised unless the argument is
                # a string built some other way.
                if _cs_interp_present(first):
                    continue
            if dynamic:
                out.append(ctx.hit(
                    "SQLI006", "high",
                    "SQL injection via string building (C#)", i,
                    SQLI_WHY, SQLI_FIX,
                    taint=_taint_note(taint_var, taint_src, "EF Core raw SQL")))
            elif taint_var and _cs_efcore_placeholder_free(first):
                out.append(ctx.hit(
                    "SQLI006", "high", "Tainted input into SQL query (C#)", i,
                    SQLI_WHY, SQLI_FIX,
                    taint=_taint_note(taint_var, taint_src, "EF Core raw SQL")))
        # cmd.CommandText = <query> — the query can be set after the
        # parameterless constructor, so the assignment is a sink too.
        m = re.search(r"\.CommandText\s*=\s*(.+?);?\s*$", code)
        if m:
            first = m.group(1).strip()
            taint_var, taint_src = ctx.flow(first, i)
            dynamic = (_cs_interp_present(first)
                       or re.search(r'"\s*\+\s*|\+\s*"', first) is not None
                       or "String.Format(" in first
                       or "string.Format(" in first
                       or first in ctx.formatted_at(i))
            if dynamic:
                out.append(ctx.hit(
                    "SQLI006", "high",
                    "SQL injection via string building (C#)", i,
                    SQLI_WHY, SQLI_FIX,
                    taint=_taint_note(taint_var, taint_src, "CommandText")))
            elif taint_var and "@" not in first:
                out.append(ctx.hit(
                    "SQLI006", "high", "Tainted input into SQL query (C#)", i,
                    SQLI_WHY, SQLI_FIX,
                    taint=_taint_note(taint_var, taint_src, "CommandText")))
    return out


def _sqli_rs(ctx):
    """Rust SQL injection (issue #43).

    Sinks are the query/execute methods (sqlx `query`/`query_as`,
    rusqlite `Connection::execute`, `client.query`) — a SQL string
    built with `format!` or `+` concat, a `format!`-assigned variable,
    or a tainted variable with no `?`/`$1` placeholder fires. A
    parameterized call (`?` / `$1` placeholders, or a plain literal)
    stays silent. Mirrors _sqli_go, including the literal guard: a
    bare literal cannot carry taint, so a tainted variable name that
    merely appears inside a literal (e.g. a column named like the
    variable) must not flag. Taint is judged on the query argument
    alone (a tainted bound value does not implicate a fixed query),
    and a direct source (`query(&env::args()...)`) counts without an
    intervening variable. A `format!` with no `{}` placeholder is a
    fixed query, and a variable reassigned to a constant before the
    sink is no longer a built query.
    """
    out = []
    # `query_as::<_, User>(...)` (turbofish) is a sink too.
    sink = (r"(?:\.query(?:_as)?|\.execute|sqlx::query(?:_as)?)"
            r"(?:\s*::\s*<[^>]*>)?")
    for i, line in enumerate(ctx.lines, 1):
        if not re.search(sink + r"\s*\(", line):
            continue
        for args in _iter_call_args(ctx.lines, i, sink):
            first = _first_arg(args).strip()
            # Taint is judged on the query argument alone: a tainted
            # bound value (`query(q, &[id])` with a fixed q) is not SQL
            # injection, and a direct source needs no intervening var.
            taint_var, taint_src = ctx.flow(first, i)
            first_bare = first.lstrip("&").strip()
            # content-preserving views of a formatted variable: q.as_str()
            m_view = re.match(
                r"^([A-Za-z_]\w*)\s*\.\s*(?:as_str|as_ref)\s*\(\s*\)$",
                first_bare)
            if m_view:
                first_bare = m_view.group(1)
            # A direct format! counts only when it interpolates or takes
            # tainted input; `format!("...")` with no `{}` is a fixed
            # query, not a build.
            fmt_direct = False
            if "format!" in first:
                m_fmt = re.search(
                    r'format!\s*\(\s*"([^"\\]*(?:\\.[^"\\]*)*)"', first)
                fmt_direct = (bool(m_fmt and "{" in m_fmt.group(1))
                              or taint_var is not None
                              or taint_src is not None)
            if (fmt_direct
                    or re.search(
                        r'"\s*\+\s*|\+\s*"|'
                        r'\.(?:to_string|to_owned)\s*\(\s*\)\s*\+',
                        first) is not None
                    or first_bare in ctx.formatted_asof(i)):
                out.append(ctx.hit("SQLI007", "high",
                                   "SQL injection via string building (Rust)", i,
                                   SQLI_WHY, SQLI_FIX,
                                   taint=_taint_note(taint_var, taint_src,
                                                     "query")))
            elif (taint_var or taint_src) and "?" not in first \
                    and "$1" not in first \
                    and not is_string_literal(first):
                out.append(ctx.hit(
                    "SQLI007", "high", "Tainted input into SQL query (Rust)", i,
                    SQLI_WHY, SQLI_FIX,
                    taint=_taint_note(taint_var, taint_src, "query")))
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
    super_pat = r"(?:\$_(?:GET|POST|REQUEST|COOKIE)\b|" + server + r")"
    esc_call = r"\b(?:htmlspecialchars|htmlentities)\s*\("
    findings = []
    for i, line in enumerate(ctx.lines, 1):
        matched = False
        for pat in pats["php"]:
            m = re.search(pat, line)
            if not m:
                continue
            matched = True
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
        if matched:
            continue
        code = _code_line(line, "php")
        if re.search(esc_call, code):
            continue
        m = re.search(r"(?:<\?=|\b(?:echo|print))\s*(?:\(\s*)?([^;?\s][^;?]*)",
                      code)
        if not m:
            continue
        expr = m.group(1)
        taint_var, taint_src = ctx.flow(expr, i)
        if not taint_var or not taint_src:
            continue
        if not re.search(re.escape(taint_var) + r"(?!\w)(?!\s*(?:->|::))",
                         expr):
            continue
        src_code = _code_line(taint_src, "php").strip()
        # super_pat is a fixed pattern, not user input.
        direct_src = re.match(r"^\(?\s*" + super_pat,  # loophalt: skip=REDOS002
                              src_code) is not None
        str_built = (re.match(r"""^['"]""", src_code) is not None
                     and re.search(super_pat, src_code) is not None
                     and re.search(esc_call, src_code) is None)
        if direct_src or str_built:
            findings.append(ctx.hit(
                "XSS004", "high", "Unescaped echo of user input (PHP)", i,
                "Printing a variable holding user input directly reflects "
                "attacker input into the page: reflected XSS.",
                "Escape with htmlspecialchars($v, ENT_QUOTES, 'UTF-8').",
                taint=_taint_note(taint_var, taint_src, "echo")))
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
    if _fixed_string_expression(args, "py"):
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
            # Every call on the line, not just the first (issue #386):
            # exec(a); exec(b) is two sinks, not one — the same
            # all-calls loop CMD002 uses, so the JavaScript half of
            # the issue is covered too.
            fired = False
            for args in call_args_all(line, func, ctx.lang):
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
                        taint=_taint_note(taint_var, taint_src, "exec"),
                        call=args))
                    fired = True
            if fired:
                break
    return out


def _py_call_end(expr, open_paren):
    """Index of the `)` closing the `(` at open_paren, or None when the
    parenthesis is never closed. Quoted strings are skipped, so a `)`
    inside a string literal does not end the call."""
    depth = 0
    in_str = None
    k = open_paren
    n = len(expr)
    while k < n:
        ch = expr[k]
        if in_str:
            if ch == "\\":
                k += 1
            elif ch == in_str:
                in_str = None
        elif ch in "\"'":
            in_str = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return k
        k += 1
    return None


def _strip_py_calls(expr, pat):
    """Remove every `pat(...)` call, argument list included.

    The match is only taken outside string literals and the call's
    parentheses are balanced, so a `)` inside a string literal or a
    nested call does not cut the removal short.
    """
    out = []
    i = 0
    n = len(expr)
    while i < n:
        # Find the next match outside string literals.
        j = i
        in_str = None
        m = None
        while j < n:
            ch = expr[j]
            if in_str:
                if ch == "\\":
                    j += 1
                elif ch == in_str:
                    in_str = None
            elif ch in "\"'":
                in_str = ch
            else:
                m = pat.match(expr, j)
                if m:
                    break
            j += 1
        if not m:
            out.append(expr[i:])
            break
        out.append(expr[i:m.start()])
        close = _py_call_end(expr, m.end() - 1)
        if close is None:
            out.append(expr[m.start():])
            break
        i = close + 1
    return "".join(out)


def _strip_py_shell_sanitizers(expr):
    """Remove shlex.quote(...) calls from an expression.

    shlex.quote() quotes a value so it cannot break out of its shell
    argument, so whatever it wraps is safe for the CMD rule family
    (issue #385) — mirroring _strip_php_shell_sanitizers() for
    escapeshellarg()/escapeshellcmd() (issue #263). Matches only
    outside string literals; parentheses are balanced and quoted
    strings are skipped, so a `)` inside a string literal does not
    end the call.
    """
    return _strip_py_calls(expr, re.compile(r"\bshlex\.quote\s*\("))


def _py_args_literal_only(expr):
    """True when an expression holds only string literals, numbers and
    the shell=True keyword — i.e. nothing dynamic remains once the
    shlex.quote() calls were stripped (issue #385)."""
    code = re.sub(r'"(?:\\.|[^"\\])*"', '""', expr)
    code = re.sub(r"'(?:\\.|[^'\\])*'", "''", code)
    code = re.sub(r"\b\d+(?:\.\d+)?\b", "", code)
    code = re.sub(r"\b(shell|True|False|None)\b", "", code)
    code = re.sub(r"[\s+,=()\"']", "", code)
    return code == ""


def _last_assignment_rhs(ctx, var, upto):
    """RHS of a variable's last plain assignment before line `upto`
    (``x = ...`` in Python, ``x = ...`` / ``x := ...`` in Go), or
    None when there is none — or when a later augmented assignment
    (``x += ...``) leaves the value unknown (issue #391): the
    literal assignment no longer describes what the variable holds.

    Assignments are matched anywhere on the line — a Go one-liner
    like ``func main() { cmd := "ls"`` counts — but not inside a
    string literal, and not in call-argument position
    (``f(x = "safe")`` binds a parameter, it does not assign the
    variable). Mirrors _assign_match(), which the taint engine uses
    for the same scan.
    """
    rhs = None
    plain = re.compile(re.escape(var) + r"\s*(?::=|=)\s*(.+?)\s*$")
    aug = re.compile(re.escape(var) + r"\s*(?:<<|>>|[+\-*/%&|^])=\s*.+")
    for line in ctx.lines[:upto - 1]:
        events = []
        for m in plain.finditer(line):
            if _in_string(line, m.start(), ctx.lang):
                continue
            if line[:m.start()].rstrip().endswith(("(", ",")):
                continue  # call argument, not an assignment
            events.append((m.start(), "plain", m.group(1)))
        for m in aug.finditer(line):
            if _in_string(line, m.start(), ctx.lang):
                continue
            if line[:m.start()].rstrip().endswith(("(", ",")):
                continue
            events.append((m.start(), "aug", None))
        for _pos, kind, value in sorted(events):
            rhs = value if kind == "plain" else None
    return rhs


def _var_string_literal(ctx, var, upto):
    """True when a variable's last assignment before line `upto`
    gives it a plain string literal — e.g. ``x = "safe"`` (Python)
    or ``cmd := "ls"`` (Go) — so a CMD sink fed only that variable
    runs a fixed command, not user input (issue #391).

    Only the last plain assignment counts: ``x = "ls"`` followed by
    ``x = sys.argv[1]`` stays dynamic. Anything that is not a plain
    assignment of exactly one string literal — a source, a
    concatenation, a call — is not a literal.
    """
    rhs = _last_assignment_rhs(ctx, var, upto)
    return rhs is not None and is_single_string_literal(rhs)


def _py_last_assignment(ctx, var, upto):
    """Right-hand side of var's last assignment before line `upto`, or
    None when the variable is never assigned in the file — or when a
    later augmented assignment (``x += ...``) leaves the value unknown
    (issue #391): the literal assignment no longer describes what the
    variable holds, so the numeric-only check in _py_numeric_only_expr
    must not treat it as a known literal."""
    rhs = None
    pat = re.compile(r"\s*" + re.escape(var) + r"\s*=\s*(.+?)\s*$")
    aug = re.compile(r"\s*" + re.escape(var) +
                     r"\s*(?:<<|>>|[+\-*/%&|^])=\s*.+")
    for line in ctx.lines[:upto - 1]:
        m = pat.match(line)
        if m:
            rhs = m.group(1)
        elif aug.match(line):
            rhs = None
    return rhs


def _py_var_shell_safe(ctx, var, upto):
    """True when a Python variable's last assignment before line `upto`
    builds its value only from string literals, numbers and
    shlex.quote() calls — e.g.
    cmd = "ls " + shlex.quote(user)
    Mirrors _php_var_shell_safe() for escapeshellarg() (issue #263).
    """
    rhs = _last_assignment_rhs(ctx, var, upto)
    if rhs is None:
        return False
    cleaned = _strip_py_shell_sanitizers(rhs)
    return _py_args_literal_only(cleaned)


def _shell_local_assignment(ctx, var, upto):
    """A prior assignment in this straight-line block, never another scope.

    An intervening write, uncertain use, or control-flow boundary makes
    the proof uncertain. This is deliberately stricter than global taint:
    the exemption must not borrow a same-named variable from another function
    or a conditional assignment that might not execute.
    """
    def py_binds(line):
        try:
            tree = ast.parse(line.strip())
        except SyntaxError:
            return True  # e.g. a multiline statement we cannot prove
        for node in ast.walk(tree):
            if (isinstance(node, ast.Name) and node.id == var
                    and isinstance(node.ctx, (ast.Store, ast.Del))):
                return True
            if isinstance(node, ast.arg) and node.arg == var:
                return True
            if (isinstance(node, (ast.Global, ast.Nonlocal))
                    and var in node.names):
                return True
            if (isinstance(node, ast.alias)
                    and (node.asname or node.name.split(".")[0]) == var):
                return True
            if isinstance(node, ast.ExceptHandler) and node.name == var:
                return True
        return False

    current = ctx.lines[upto - 1]
    if ctx.lang == "py":
        if py_binds(current):
            return None
    else:
        code = _STR_LIT.sub('""', current)
        if (any(ch in code for ch in "{}") or code.count(";") != 1
                or not re.match(
                    r"\s*(?:return\s+|\$[A-Za-z_]\w*\s*=\s*)?"
                    r"(?:exec|system|shell_exec|passthru|popen|proc_open)\s*\(",
                    code)):
            return None  # no earlier same-line write/call may alter the value
    level = _indent(current)
    name = re.compile(r"(?<![\w$])" + re.escape(var) + r"(?!\w)")
    assignment = re.compile(r"\s*" + re.escape(var)
                            + r"\s*=(?!=)\s*(.+?)\s*$")
    for idx in range(upto - 2, -1, -1):
        line = ctx.lines[idx]
        if not line.strip() or line.lstrip().startswith(("#", "//")):
            continue
        code = _STR_LIT.sub('""', line)
        if ctx.lang == "py":
            if _indent(line) != level or re.match(
                    r"\s*(?:async\s+)?(?:def|class|if|elif|else|for|while|"
                    r"try|except|finally|with|match|case)\b", code):
                return None
        elif "{" in code or "}" in code:
            return None
        match = assignment.fullmatch(line)
        if match:
            if ctx.lang == "py":
                try:
                    ast.parse(line.strip())
                except SyntaxError:
                    return None
            # PHP also allows an unbraced control header on the prior line.
            if ctx.lang == "php":
                plain = _STR_LIT.sub("", match.group(1))
                if (not plain.rstrip().endswith(";")
                        or re.search(r"[\"'`]", plain)
                        or any(plain.count(a) != plain.count(b)
                               for a, b in (("(", ")"), ("[", "]"), ("{", "}")))):
                    return None  # an incomplete RHS is not a sanitizer proof
                prior = idx - 1
                while prior >= 0 and (not ctx.lines[prior].strip()
                                      or ctx.lines[prior].lstrip().startswith(
                                          ("#", "//"))):
                    prior -= 1
                if prior >= 0:
                    prior_code = _strip_line_comment(
                        ctx.lines[prior], ("//", "#"), "php")
                    if not prior_code.rstrip().endswith((";", "{", "}", "<?php")):
                        return None
            return match.group(1)
        if ctx.lang == "py":
            if py_binds(line):
                return None
        elif name.search(code) and not re.fullmatch(
                r"\s*(?:system|exec|shell_exec|passthru)\s*"
                r"\([^(),;=&]*\)\s*;\s*", code):
            # Unknown PHP calls may take the variable by reference;
            # a simple shell sink with one input argument does not.
            return None
    return None


def _strip_shell_safe_vars(ctx, expr, upto):
    """Mask locally quoted variables only while judging a shell command.

    Leave quoted text intact. In particular, a shell-quoted value inserted
    inside additional shell quotes is not necessarily safe, so do not extend
    the exemption to such concatenations.
    """
    def quoted_context(value):
        return any(any(ch in m.group()[1:-1] for ch in "\"'\\`$")
                   for m in _STR_LIT.finditer(value))

    if quoted_context(expr):
        return expr
    ident = r"\$[A-Za-z_]\w*" if ctx.lang == "php" else r"[A-Za-z_]\w*"
    tokens = re.compile(_STR_LIT.pattern + "|(?P<var>" + ident + ")")
    proof = _php_var_shell_safe if ctx.lang == "php" else _py_var_shell_safe
    strip_calls = (_strip_php_shell_sanitizers if ctx.lang == "php"
                   else _strip_py_shell_sanitizers)

    def replace(match):
        var = match.group("var")
        rhs = _shell_local_assignment(ctx, var, upto) if var else None
        if (rhs is not None and not quoted_context(strip_calls(rhs))
                and proof(ctx, var, upto)):
            return "''"
        return match.group()

    return tokens.sub(replace, expr)


# Numeric casts (issue #726). int() and float() can only produce a
# number, so a value built from them — plus str() around that number —
# cannot carry a shell metacharacter, no matter what was passed in.
# CMD002 used to flag `os.system("ls " + str(int(user)))` and
# `n = int(user); os.system(n)`, because the sink-side taint check still
# saw the source mention and _cmd_dynamic() treats any identifier as
# dynamic. These helpers answer the narrower question the rule needs:
# is there anything left in the argument that *could* be a command?
_PY_NUMERIC_CAST_RE = re.compile(r"\b(?:int|float)\s*\(")
_PY_STR_CALL_RE = re.compile(r"\bstr\s*\(")
_PY_IDENTIFIER_RE = re.compile(r"\b([A-Za-z_]\w*)\b")
_PY_NOT_VARS = frozenset(("str", "int", "float", "shell",
                          "True", "False", "None"))


def _strip_py_numeric_str(expr):
    """Remove str(...) wrappers whose argument is only literals/numbers.

    str(int(x)) / str(float(x)) stringify a number, which adds no shell
    metacharacters (issue #726). A str(...) around anything else, e.g.
    str(user), is left alone: the caller decides whether what it wraps
    is numeric-only.
    """
    out = []
    i = 0
    n = len(expr)
    while i < n:
        j = i
        in_str = None
        m = None
        while j < n:
            ch = expr[j]
            if in_str:
                if ch == "\\":
                    j += 1
                elif ch == in_str:
                    in_str = None
            elif ch in "\"'":
                in_str = ch
            else:
                m = _PY_STR_CALL_RE.match(expr, j)
                if m:
                    break
            j += 1
        if not m:
            out.append(expr[i:])
            break
        close = _py_call_end(expr, m.end() - 1)
        if close is not None and _py_args_literal_only(
                expr[m.end():close]):
            out.append(expr[i:m.start()])
            i = close + 1
        else:
            out.append(expr[i:m.end()])
            i = m.end()
    return "".join(out)


def _py_numeric_only_expr(expr, ctx, upto, seen=None):
    """True when `expr` cannot carry a shell metacharacter.

    Removes int()/float() casts, str() wrappers around the resulting
    numbers, and substitutes every variable whose own value is
    numeric-only; whatever is left must be string literals, numbers and
    keywords. Variables are resolved through their last assignment
    before line `upto`, recursively, with `seen` guarding cycles
    (issue #726).
    """
    if seen is None:
        seen = set()
    cleaned = _strip_py_calls(expr, _PY_NUMERIC_CAST_RE)

    def repl(match):
        name = match.group(1)
        if name in _PY_NOT_VARS or name in seen:
            return name
        seen.add(name)
        rhs = _py_last_assignment(ctx, name, upto)
        if rhs is not None and _py_numeric_only_expr(rhs, ctx, upto, seen):
            return "0"
        return name

    cleaned = _PY_IDENTIFIER_RE.sub(repl, cleaned)
    # After substitution, str() wraps a number again: str(int(user))
    # became str(0) once the cast was stripped, and n = float(user)
    # became 0 inside str(n).
    cleaned = _strip_py_numeric_str(cleaned)
    return _py_args_literal_only(cleaned)


def rule_CMD002(ctx):
    """Python os.system / shell=True with dynamic command."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        for func in (r"os\.system", r"os\.popen",
                     r"subprocess\.(call|run|Popen|check_output)"):
            # Every call on the line, not just the first (issue #386):
            # os.system(a); os.system(b) is two sinks, not one.
            for args in call_args_all(line, func, ctx.lang):
                if "subprocess" in func and not re.search(
                        r"shell\s*=\s*True", args):
                    continue  # list-form subprocess without shell: safe
                # shlex.quote() sanitises what it wraps, so strip those
                # calls before judging the arguments (issue #385),
                # mirroring the escapeshellarg() handling in rule_CMD004
                # (issue #263). Judge taint on the cleaned arguments so a
                # partially sanitised command still names the tainted part.
                clean_args = _strip_py_shell_sanitizers(args)
                clean_args = _strip_shell_safe_vars(ctx, clean_args, i)
                if _py_args_literal_only(clean_args):
                    continue  # fully sanitised: nothing dynamic left
                # int()/float() can only produce digits, so a command
                # assembled from them — and from variables holding them —
                # cannot carry a shell metacharacter, even though the
                # taint engine still sees the source mention (issue #726).
                if _py_numeric_only_expr(clean_args, ctx, i):
                    continue
                first = _first_arg(clean_args).strip()
                bare = re.fullmatch(r"([A-Za-z_]\w*)", first)
                if bare and _py_var_shell_safe(ctx, bare.group(1), i):
                    continue  # built only from literals + shlex.quote()
                args = clean_args
                asof = ctx.taint_asof(i)
                dyn, taint_var = _cmd_dynamic(args, asof)
                if dyn:
                    if taint_var:
                        taint = (f"{ctx.tainted[taint_var] if taint_var in ctx.tainted else asof[taint_var]}"
                                 f" -> {func.split('.')[-1]}")
                    else:
                        # Direct source, e.g. os.system(sys.argv[1]): no
                        # tainted variable, so _cmd_dynamic gives no note
                        # and the finding ranks P2. Consult ctx.flow(),
                        # as CMD001/CMD003 do, to surface the source.
                        _flow_var, flow_src = ctx.flow(args, i)
                        taint = _taint_note(_flow_var, flow_src,
                                            func.split('.')[-1])
                    out.append(ctx.hit(
                        "CMD002", "critical",
                        "Command injection via shell (Python)", i,
                        CMD_WHY,
                        "Use subprocess.run([...]) with an argument list and "
                        "shell=False (the default).",
                        taint=taint, call=args))
    return out


# Literal patterns for Go allowlist guards (issue #264). The identifier
# is never interpolated into a pattern: each regex captures a generic
# identifier and the code compares it in Python, so this module no
# longer trips its own REDOS002 rule the way the old
# `re.search(... + esc + tail ...)` lines did.
_GO_ALLOW_MAP_RE = re.compile(r"!\s*(\w+)\s*\[\s*(\w+)\s*\]")
_GO_ALLOW_COMMA_OK_RE = re.compile(
    r",\s*ok\s*:?=\s*(\w+)\s*\[\s*(\w+)\s*\]\s*;\s*!ok\b")
_GO_ALLOW_CONTAINS_RE = re.compile(
    r"!\s*slices\.Contains\s*\(\s*(\w+)\s*,\s*(\w+)\s*\)")
_GO_ALLOW_SWITCH_RE = re.compile(r"^\s*switch\s+(\w+)\s*\{")
_GO_EXIT_RE = re.compile(
    r"\breturn\b|\bpanic\s*\(|\bos\.Exit\s*\(|\blog\.Fatal\w*\s*\("
    r"|\blog\.Panic\w*\s*\(")
_GO_STRING_RE = re.compile(
    r'"(?:[^"\\]|\\.)*"|`[^`]*`|\'(?:[^\'\\]|\\.)*\'')
_GO_FUNC_RE = re.compile(r"\bfunc\s*(\(|[A-Za-z_])")
_GO_CASE_RE = re.compile(r"\bcase\s")
_GO_DEFAULT_RE = re.compile(r"\bdefault\s*:")
_GO_ASSIGN_OP_RE = re.compile(r":=|(?<![=!<>])=(?!=)")


def _strip_go_strings(line):
    """Go line with string and rune literals blanked, so a guard (or an
    exit) mentioned inside a literal is not mistaken for code."""
    return _GO_STRING_RE.sub('""', line)


def _go_func_end(lines, start):
    """Last line index of the function whose `func` keyword is on
    lines[start] (the line where its brace depth returns to zero),
    or the last line of the file when the braces never close. Block
    scans stop here instead of running to end-of-file on malformed
    input, which kept guard checks quadratic on crafted files."""
    depth = 0
    started = False
    for j in range(start, len(lines)):
        code = _strip_go_strings(_code_line(lines[j], "go"))
        for ch in code:
            if ch == "{":
                depth += 1
                started = True
            elif ch == "}":
                depth -= 1
                if started and depth == 0:
                    return j
    return len(lines) - 1


def _go_block_end_and_exits(lines, start, open_col, limit=None):
    """(end_line, exits) for the { ... } block opening at
    lines[start][open_col].

    end_line is the 0-based index of the line holding the matching `}`.
    exits is True when a top-level statement of the block exits
    (return / panic / os.Exit / log.Fatal* / log.Panic*); an exit
    nested inside an inner if/for/switch does not count, since it may
    not run.
    """
    depth = 0
    exits = False
    started = False
    last = len(lines) - 1 if limit is None else min(limit, len(lines) - 1)
    for j in range(start, last + 1):
        code = _strip_go_strings(_code_line(lines[j], "go"))
        k = open_col if j == start else 0
        while k < len(code):
            ch = code[k]
            if ch == "{":
                depth += 1
                started = True
            elif ch == "}":
                depth -= 1
                if started and depth == 0:
                    return j, exits
            elif started and depth == 1 and _GO_EXIT_RE.match(code, k):
                exits = True
            k += 1
    return last, exits


def _go_switch_has_exiting_default(lines, start, open_col, limit=None):
    """True if the switch opening at lines[start][open_col] has a
    `default:` clause whose body exits at its top level AND every
    `case` clause lists only string literals — an unmatched value can
    then never reach a sink after the switch (issue #264). A switch
    with no default, a default that only logs, or a non-literal case
    (a value the switch does not constrain) does not count: any other
    value falls through to the sink unvalidated."""
    depth = 0
    in_default = False
    default_exits = False
    all_literal = True
    last = len(lines) - 1 if limit is None else min(limit, len(lines) - 1)
    for j in range(start, last + 1):
        code = _strip_go_strings(_code_line(lines[j], "go"))
        k = open_col if j == start else 0
        while k < len(code):
            ch = code[k]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return default_exits and all_literal
            elif depth == 1:
                m = _GO_DEFAULT_RE.match(code, k)
                if m:
                    in_default = True
                    k += len(m.group(0))
                    continue
                m = _GO_CASE_RE.match(code, k)
                if m:
                    in_default = False
                    colon = code.find(":", m.end())
                    if colon < 0:
                        all_literal = False
                        k = len(code)
                    else:
                        rest = code[m.end():colon].replace(
                            '""', "").replace(",", "").strip()
                        if rest:
                            all_literal = False
                        k = colon + 1
                    continue
                if in_default and _GO_EXIT_RE.match(code, k):
                    default_exits = True
            k += 1
    return default_exits and all_literal


def _go_reassigned(line, name):
    """True if this line assigns to `name` (`:=`, `=`, `+=`, `++`, ...).

    A guard validated the old value; after a reassignment the sink
    sees a new, unvalidated one (issue #264). Comparisons (`==`,
    `!=`) are not assignments."""
    code = _strip_go_strings(_code_line(line, "go"))
    for stmt in code.split(";"):
        m = _GO_ASSIGN_OP_RE.search(stmt)
        if m and word_in(stmt[:m.start()], name):
            return True
        # `++` / `--` are statements, not expressions, in Go: a plain
        # substring search is enough (and avoids a regex Sonar flags
        # for super-linear backtracking).
        for op in ("++", "--"):
            idx = stmt.find(op)
            if idx >= 0 and word_in(stmt[:idx], name):
                return True
    return False


def _go_collection_tainted(lines, start, upto, collection, name):
    """True if the allowlist `collection` is built from `name` before
    line `upto` — e.g. `allowed := []string{mode}` or
    `allowed[mode] = true` — so membership in it proves nothing about
    the value (issue #264)."""
    for j in range(start, upto):
        code = _strip_go_strings(_code_line(lines[j], "go"))
        for stmt in code.split(";"):
            m = _GO_ASSIGN_OP_RE.search(stmt)
            if (m and word_in(stmt[:m.start()], collection)
                    and word_in(stmt, name)):
                return True
    return False


def _go_allowlist_hit(code, name):
    """(shape, brace, collection) of the allowlist guard on this line
    for `name`, or (None, -1, None). `brace` is the index of the guard
    block's opening `{` in `code`; `collection` is the allowlist
    variable for the map / comma-ok / slices.Contains shapes (None for
    a switch). `code` must already be comment- and string-stripped;
    the identifier must match exactly, so a guard for `mode` never
    validates `mode2` (issue #264).

    Recognised shapes:
    - map-membership check: `if !allowed[name] { ... }`
    - comma-ok form: `if _, ok := allowed[name]; !ok { ... }`
    - slice membership: `if !slices.Contains(allowed, name) { ... }`
    - switch over the value: `switch name {`
    A positive check (`if allowed[name] {`) does not count: execution
    reaches a sink after the block whether or not the check passed.
    Whether the guard actually validates is decided by the caller:
    the rejection branch (or the switch's default) must exit, the
    guard must be in the same function as the sink, and the value
    must not be reassigned before the sink.
    """
    m = _GO_ALLOW_MAP_RE.search(code)
    if m and m.group(2) == name:
        return "map", code.find("{", m.end()), m.group(1)
    m = _GO_ALLOW_COMMA_OK_RE.search(code)
    if m and m.group(2) == name:
        return "comma-ok", code.find("{", m.end()), m.group(1)
    m = _GO_ALLOW_CONTAINS_RE.search(code)
    if m and m.group(2) == name:
        return "contains", code.find("{", m.end()), m.group(1)
    m = _GO_ALLOW_SWITCH_RE.search(code)
    if m and m.group(1) == name:
        return "switch", m.end() - 1, None  # the `{` is the last char matched
    return None, -1, None


def _go_allowlisted(ctx, expr, var, lineno):
    """True if `var` was checked against an allowlist before the sink
    at lineno (issue #264).

    The guard must be in the same function as the sink — a guard in
    an earlier, unrelated function does not count. A map / comma-ok /
    slices.Contains guard counts only when its rejection branch exits
    (return / panic / os.Exit / log.Fatal*), its `if` carries no extra
    `&&` conjunct, and the allowlist collection was not itself built
    from the value. A switch counts only when it has a `default:`
    whose body exits and every `case` lists string literals. A guard
    stops counting once the value is reassigned. A check after the sink
    never counts.
    """
    names = []
    for n in (var, expr.strip()):
        if n and n not in names:
            names.append(n)
    start = 0
    for j in range(lineno - 2, -1, -1):
        if _GO_FUNC_RE.search(
                _strip_go_strings(_code_line(ctx.lines[j], "go"))):
            start = j
            break
    func_end = _go_func_end(ctx.lines, start)
    for j in range(start, lineno - 1):  # lines strictly before the sink
        code = _strip_go_strings(_code_line(ctx.lines[j], "go"))
        for name in names:
            shape, brace, collection = _go_allowlist_hit(code, name)
            if shape is None or brace < 0:
                continue
            hdr = code[:brace]
            m_if = re.search(r"\bif\b", hdr)
            if m_if and "&&" in hdr[m_if.start():]:
                # Extra conjunct: the exit needs more than the
                # allowlist check (e.g. `if !allowed[mode] && enforce`),
                # so an unallowlisted value can still reach the sink.
                continue
            if shape == "switch":
                if not _go_switch_has_exiting_default(
                        ctx.lines, j, brace, func_end):
                    continue
            elif not _go_block_end_and_exits(
                    ctx.lines, j, brace, func_end)[1]:
                continue
            if (collection is not None and _go_collection_tainted(
                    ctx.lines, start, j, collection, name)):
                continue
            if any(_go_reassigned(ctx.lines[k], name)
                   for k in range(j + 1, lineno - 1)):
                continue
            return True
    return False


def rule_CMD003(ctx):
    """Go exec.Command with dynamic args / sh -c."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        args = call_args(line, r"exec\.Command")
        if args is None:
            continue
        taint_var, taint_src = ctx.flow(args, i)
        # A trailing variable whose last assignment is a string
        # literal is a fixed command, not user input (issue #391):
        # `cmd := "ls"; exec.Command("sh", "-c", cmd)` stays silent.
        # A tainted variable still fires even when its last plain
        # assignment was a literal — e.g. `cmd += os.Args[1]` keeps
        # the taint — and _var_string_literal() already treats a
        # later augmented assignment as unknown.
        trail = re.search(r",\s*([a-zA-Z_]\w*)\s*\)?\s*$", args)
        trail_literal = bool(trail) and not taint_var and not taint_src \
            and _var_string_literal(ctx, trail.group(1), i)
        # Direct sources count too: ctx.flow() returns a bare source
        # (e.g. os.Args[1]) as taint_src with no tainted variable, and
        # using it straight in exec.Command is just as injectable as
        # routing it through a variable first (issue #384).
        if re.search(r'"sh"\s*,\s*"-c"', args) and (
                taint_var or taint_src
                or (trail and not trail_literal)):
            out.append(ctx.hit(
                "CMD003", "critical", "Shell invocation via exec.Command (Go)",
                i, CMD_WHY,
                "Call the binary directly with exec.Command(name, args...) "
                "and never route user input through sh -c.",
                taint=_taint_note(taint_var, taint_src, "exec.Command")))
        elif taint_var or taint_src:
            tainted_vars = [v for v in ctx.taint_asof(i)
                            if word_in(args, v)]
            direct = any(re.search(p, _strip_go_strings(args))
                         for p in TAINT_SOURCES["go"])
            if (not direct and tainted_vars
                    and all(_go_allowlisted(ctx, args, v, i)
                            for v in tainted_vars)):
                # Every tainted argument was validated against an
                # explicit allowlist before the sink (issue #264): each
                # value can only be one of the listed literals, so it
                # cannot inject an argument. One unvalidated argument —
                # or a taint source written inline in the call — keeps
                # the finding. (A bare source such as os.Args[1] is
                # caught by `direct` above, issue #384; taint_src is
                # the source description and is set whenever any taint
                # flows, so it must not gate the silence.)
                continue
            out.append(ctx.hit(
                "CMD003", "high", "Tainted arg to exec.Command (Go)", i,
                "User input reaches a process argument. Lower risk than "
                "sh -c, but argument injection is still possible.",
                "Validate/allowlist the argument; avoid sh -c entirely.",
                taint=_taint_note(taint_var, taint_src, "exec.Command")))
    return out


def _strip_php_shell_sanitizers(expr):
    """Remove escapeshellarg()/escapeshellcmd() calls from an expression.

    Both functions quote a value so it cannot break out of its shell
    argument, so whatever they wrap is safe for the CMD rule family
    (issue #263). Parentheses are balanced and quoted strings are
    skipped, so a `)` inside a string literal does not end the call.
    """
    pat = re.compile(r"(?i)\bescapeshell(?:arg|cmd)\s*\(")
    out = []
    i = 0
    while True:
        m = pat.search(expr, i)
        if not m:
            out.append(expr[i:])
            break
        out.append(expr[i:m.start()])
        depth = 0
        in_str = None
        j = m.end() - 1
        while j < len(expr):
            ch = expr[j]
            if in_str:
                if ch == "\\":
                    j += 1
                elif ch == in_str:
                    in_str = None
            elif ch in "\"'":
                in_str = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        i = j + 1
    return "".join(out)


def _php_var_shell_safe(ctx, var, upto):
    """True when a PHP variable's last assignment before line `upto`
    builds its value only from string literals, numbers and
    escapeshellarg()/escapeshellcmd() calls — e.g.
    $cmd = "convert " . escapeshellarg($_GET["f"]) . " out.png";
    """
    rhs = None
    for line in ctx.lines[:upto - 1]:
        m = re.match(r"\s*" + re.escape(var) + r"\s*=\s*(.+?)\s*$", line)
        if m:
            rhs = m.group(1)
    if rhs is None:
        return False
    cleaned = _strip_php_shell_sanitizers(rhs)
    if any(m.group().startswith('"') and "$" in m.group()
           for m in _STR_LIT.finditer(cleaned)):
        return False  # PHP interpolates variables inside double quotes.
    cleaned = re.sub(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"", "", cleaned)
    cleaned = cleaned.replace(".", " ").strip().rstrip(";").strip()
    return cleaned == "" or cleaned.isdigit()


def _php_backtick_spans(line):
    """Backtick shell-exec spans on one PHP line, as (start, end, content).

    A backtick outside a string literal or comment opens a shell-exec
    span (PHP's backtick operator, equivalent to shell_exec()); the
    span closes at the next unescaped backtick. Backticks inside '...'
    / "..." strings or //, # and /* */ comments are literal text, not
    execution (issue #482). A span left open at end of line is read to
    end of line: like the named-function branch of rule_CMD004,
    detection is per line, and the opening line is the right one to
    report.
    """
    spans = []
    i, n = 0, len(line)
    in_str = None
    in_block = False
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
            if ch == "\\":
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
        if line.startswith("//", i) or ch == "#":
            break  # rest of the line is a comment
        if ch in "\"'":
            in_str = ch
            i += 1
            continue
        if ch == "`":
            j = i + 1
            content = []
            while j < n:
                if line[j] == "\\" and j + 1 < n:
                    content.append(line[j:j + 2])
                    j += 2
                    continue
                if line[j] == "`":
                    break
                content.append(line[j])
                j += 1
            spans.append((i, j, "".join(content)))
            i = j + 1
            continue
        i += 1
    return spans


def _php_backtick_judge(content):
    """Backtick span content with escape sequences neutralised.

    Inside a backtick span, ``\\$`` is a literal dollar (no
    interpolation) while ``\\\\$`` is a literal backslash followed by
    a live ``$`` — so blank each escape pair (keeping positions) and
    let the callers judge the result: a ``$`` that survives is a real
    interpolation, and taint flow sees only real variables.
    """
    out = []
    i, n = 0, len(content)
    while i < n:
        if content[i] == "\\" and i + 1 < n:
            out.append("  ")
            i += 2
            continue
        out.append(content[i])
        i += 1
    return "".join(out)


_CMD004_PATS = {"php": [re.compile(r"(?i)\b(exec|system|shell_exec|passthru|popen|"
                r"proc_open)\s*\(")]}


def rule_CMD004(ctx):
    """PHP exec/system/shell_exec/passthru/backtick with dynamic command."""
    pats = _CMD004_PATS
    out = []
    for i, line in enumerate(ctx.lines, 1):
        m = re.search(pats["php"][0], line)
        if not m:
            continue
        args = call_args(line, r"(?i)\b" + m.group(1))
        if args is None or _fixed_string_expression(args, "php"):
            continue
        # escapeshellarg()/escapeshellcmd() sanitise what they wrap, so
        # strip those calls before judging the arguments (issue #263).
        clean_args = _strip_php_shell_sanitizers(args)
        masked = _strip_shell_safe_vars(ctx, clean_args, i)
        if _fixed_string_expression(masked, "php"):
            continue
        # Preserve unknown transformations; prefer an unsanitized variable
        # for the trace when a partially sanitized command still has one.
        if "$" in masked:
            clean_args = masked
        bare = re.fullmatch(r"\s*(\$[A-Za-z_]\w*)\s*", clean_args)
        if bare and _php_var_shell_safe(ctx, bare.group(1), i):
            continue
        args = clean_args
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
    # PHP backtick operator: `cmd` is exactly shell_exec(cmd), so a
    # span built from user input is command injection (issue #482).
    # A span holding only a constant literal stays silent, matching
    # the is_string_literal exemption above; a span whose value is
    # built only from escapeshellarg() stays silent too (issue #263).
    for i, line in enumerate(ctx.lines, 1):
        for _start, _end, content in _php_backtick_spans(line):
            if not content.strip():
                continue
            clean = _strip_php_shell_sanitizers(content)
            judge = _php_backtick_judge(clean)
            # Unlike a named call, a backtick span is a whole command:
            # the variable is one argument among literal words, so the
            # bare-variable exemption above does not apply. Instead the
            # span stays silent when every $var it interpolates is
            # shell-safe (built only from literals / escapeshellarg(),
            # issue #263) — e.g. `ls $safe` with $safe escaped.
            span_vars = re.findall(r"\$\{?([A-Za-z_]\w*)\}?", judge)
            if span_vars and all(
                    _php_var_shell_safe(ctx, "$" + v, i)
                    for v in span_vars):
                continue
            taint_var, taint_src = ctx.flow(judge, i)
            if "$" in judge or taint_var:
                out.append(ctx.hit(
                    "CMD004", "critical",
                    "Command injection via backtick operator (PHP)", i,
                    CMD_WHY,
                    "Use escapeshellarg() on every argument, or avoid "
                    "shell execution entirely.",
                    taint=_taint_note(taint_var, taint_src,
                                         "backtick operator")))
    return out


def rule_CMD005(ctx):
    """Ruby system/backticks/exec/Open3 with interpolated or tainted command."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "rb")
        # backtick / %x() shell execution: `cmd #{x}`, %x[cmd #{x}]
        for m in re.finditer(r"`([^`]*)`", code):
            inner = m.group(1)
            if _rb_interp_present(inner, shell=True):
                taint_var, taint_src = _rb_interp_flow(ctx, inner, i)
            else:
                # No interpolation: Ruby never substitutes a variable
                # into the literal text, so a tainted name appearing as
                # an ordinary shell word (e.g. `ls name`) is not a flow.
                taint_var, taint_src = None, None
            if _rb_interp_present(inner, shell=True) or taint_var or taint_src:
                out.append(ctx.hit(
                    "CMD005", "critical",
                    "Command injection via backticks (Ruby)", i,
                    CMD_WHY,
                    "Avoid shell execution with dynamic input; call the "
                    "binary directly with an argument array, or "
                    "shellescape every argument.",
                    taint=_taint_note(taint_var, taint_src, "``")))
                break
        else:
            # %x(...) / %x[...] / %x!...! — delimiter-aware scan: the
            # content may hold brackets itself (params[:msg]), so a plain
            # character class would stop at the first ].
            inner = _rb_percent_x(code)
            if inner is not None:
                if _rb_interp_present(inner, shell=True):
                    taint_var, taint_src = _rb_interp_flow(ctx, inner, i)
                else:
                    taint_var, taint_src = None, None
                if _rb_interp_present(inner, shell=True) or taint_var or taint_src:
                    out.append(ctx.hit(
                        "CMD005", "critical",
                        "Command injection via %x() (Ruby)", i,
                        CMD_WHY,
                        "Avoid shell execution with dynamic input; call "
                        "the binary directly with an argument array, or "
                        "shellescape every argument.",
                        taint=_taint_note(taint_var, taint_src, "%x()")))
                    continue
            # system / exec / spawn / Open3.* — only a dynamic FIRST
            # argument runs a shell: system("ls", dir) is the safe
            # array form (no shell), system(cmd) is not.
            pat = (r"(?:(?:Kernel\.)?\b(system|exec|spawn)"
                   r"|Open3\.(capture2|capture3|capture2e|popen2|popen2e|"
                   r"popen3|pipeline|pipeline_r|pipeline_rw|pipeline_start|"
                   r"pipeline_w))")
            for m, args in _rb_call_args(ctx, i, pat):
                name = m.group(1) or m.group(2)
                # is_string_literal() does not know Ruby #{...}
                # interpolation, so check it first: "ls #{dir}" is
                # dynamic, not a literal.
                first = _first_arg(args).strip()
                if _rb_interp_present(first):
                    taint_var, taint_src = _rb_interp_flow(ctx, first, i)
                else:
                    taint_var, taint_src = ctx.flow(args, i)
                first_tainted = (
                    (taint_var is not None and word_in(first, taint_var))
                    or (taint_src is not None and word_in(first, taint_src)))
                shell_c = re.search(r"['\"]-c['\"]", args) is not None
                if _rb_interp_present(first) or first_tainted or (
                        shell_c and (taint_var or taint_src
                                     or _rb_interp_present(args))):
                    out.append(ctx.hit(
                        "CMD005", "critical",
                        f"Command injection via {name}() (Ruby)", i,
                        CMD_WHY,
                        "Use the array form (system(\"ls\", dir)) with no "
                        "shell, or shellescape every argument.",
                        taint=_taint_note(taint_var, taint_src, name + "()")))
                elif re.search(r"[A-Za-z_]\w*", first) \
                        and not is_single_string_literal(first):
                    # bare variable / non-literal first arg of unknown
                    # origin, e.g. system(cmd): still a shell invocation.
                    # A single string literal (even concatenated with
                    # nothing else) is constant and stays silent.
                    out.append(ctx.hit(
                        "CMD005", "high",
                        f"Dynamic command via {name}() (Ruby)", i,
                        CMD_WHY,
                        "Use the array form (system(\"ls\", dir)) with no "
                        "shell, or shellescape every argument.",
                        taint=_taint_note(taint_var, taint_src, name + "()")))
    return out


def rule_CMD006(ctx):
    """C# Process.Start / ProcessStartInfo with user-controlled input."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "cs")
        for pat, sink in ((r"Process\.Start", "Process.Start"),
                          (r"new\s+ProcessStartInfo", "ProcessStartInfo")):
            args = call_args(code, pat)
            if args is None:
                continue
            taint_var, taint_src = ctx.flow(args, i)
            dynamic = (_cs_interp_present(args)
                       or re.search(r'"\s*\+\s*|\+\s*"', args) is not None
                       or _first_arg(args).strip() in ctx.formatted_at(i))
            # cmd.exe / powershell with a /c / -Command flag routes the
            # rest through a shell: only a dynamic argument makes it
            # injection, like Go's sh -c (CMD003).
            shell = (re.search(r'(?i)"(cmd(\.exe)?|powershell(\.exe)?)"',
                               args) is not None
                     and re.search(r'"(-c|/c|-Command)\b', args) is not None)
            if shell and (taint_var or taint_src or dynamic
                         or re.search(r"[A-Za-z_]\w*\s*\)?\s*$", args)):
                out.append(ctx.hit(
                    "CMD006", "critical",
                    f"Shell invocation via {sink} (C#)", i,
                    CMD_WHY,
                    "Call the binary directly with an argument array and "
                    "never route user input through cmd.exe /c or "
                    "powershell -Command.",
                    taint=_taint_note(taint_var, taint_src, sink)))
            elif taint_var or taint_src:
                out.append(ctx.hit(
                    "CMD006", "high",
                    f"Tainted arg to {sink} (C#)", i,
                    "User input reaches a process argument. Lower risk than "
                    "a shell, but argument injection is still possible.",
                    "Validate/allowlist the argument; avoid cmd.exe /c and "
                    "powershell -Command entirely.",
                    taint=_taint_note(taint_var, taint_src, sink)))
            elif dynamic:
                out.append(ctx.hit(
                    "CMD006", "high",
                    f"Dynamic command via {sink} (C#)", i,
                    CMD_WHY,
                    "Call the binary directly with an argument array and "
                    "never build the command from dynamic strings.",
                    taint=_taint_note(taint_var, taint_src, sink)))
        # psi.Arguments = <value> — the arguments can be set after the
        # ProcessStartInfo constructor, so the assignment is a sink too.
        m = re.search(r"\.Arguments\s*=\s*(.+?);?\s*$", code)
        if m:
            rhs = m.group(1).strip()
            taint_var, taint_src = ctx.flow(rhs, i)
            dynamic = (_cs_interp_present(rhs)
                       or re.search(r'"\s*\+\s*|\+\s*"', rhs) is not None
                       or rhs in ctx.formatted_at(i))
            if taint_var or taint_src or dynamic:
                out.append(ctx.hit(
                    "CMD006", "high",
                    "Tainted/dynamic Arguments on ProcessStartInfo (C#)", i,
                    "User input reaches a process argument. Lower risk than "
                    "a shell, but argument injection is still possible.",
                    "Validate/allowlist the argument; avoid cmd.exe /c and "
                    "powershell -Command entirely.",
                    taint=_taint_note(taint_var, taint_src, "Arguments")))
    return out


def rule_CMD007(ctx):
    """Rust Command::new with sh -c / tainted args (issue #43).

    `Command::new("sh").arg("-c").arg(cmd)` hands the shell a string
    the attacker controls (critical); a tainted program or argument
    without a shell is argument injection (high). A literal program
    with literal args — including a literal `-c` argument — stays
    silent. Builder chains split across lines are read as a whole.
    The `-c` flag is shell severity only for a shell program (or an
    unknown, variable program); `cmd` with `/C` is the Windows shell
    form. String-literal contents are inert: a tainted name that
    merely appears inside a literal ("echo cmd") is not a reference.
    """
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if "Command::new" not in line:
            continue
        args = call_args(line, r"Command::new")
        if args is None:
            continue
        # Join builder-chain continuations (.arg/.args/.output on later
        # lines) so a chain split across lines is judged as a whole.
        chain = _code_line(line, "rs")
        j = i
        while j < len(ctx.lines):
            nxt = _code_line(ctx.lines[j], "rs").strip()
            if nxt.startswith("."):
                chain += " " + nxt
                j += 1
            else:
                break
        first = _first_arg(args).strip()
        prog = first[1:-1] if is_string_literal(first) else None
        # String contents are inert: blank them (keeping format! {…})
        # before flow checks, so a literal word cannot pose as a
        # tainted variable. The shell-flag checks below run on the
        # unblanked chain: they match the literal flags themselves.
        taint_var, taint_src = ctx.flow(_rs_strip_strings(chain), i)
        # .arg("-c") / .args(&["-c", ...]) / .args(["-c", ...]) turns
        # the command into a shell; the whitespace sits inside the
        # optional group, so a long whitespace run cannot make the
        # match quadratic.
        has_dash_c = re.search(
            r"\.args?\s*\(\s*(?:&?\[\s*)?\"-c\"", chain) is not None
        has_slash_c = re.search(
            r"\.args?\s*\(\s*(?:&?\[\s*)?\"/[Cc]\"", chain) is not None
        if prog is None:
            is_shell = has_dash_c or has_slash_c
        elif prog in ("cmd", "cmd.exe"):
            is_shell = has_slash_c
        else:
            is_shell = prog in ("sh", "bash", "zsh", "dash", "ash",
                                "ksh") and has_dash_c
        # a variable passed right after the shell flag (or inside the
        # same .args array) counts as shell input even if the taint
        # map does not know it.
        flag_var = re.search(
            r'(?:"-c"|"/[Cc]")\s*(?:\)\s*)?\.args?\s*\(\s*[A-Za-z_]\w*'
            r'|(?:"-c"|"/[Cc]")\s*,\s*[A-Za-z_]\w*', chain) is not None
        if is_shell and (taint_var or taint_src or flag_var):
            out.append(ctx.hit(
                "CMD007", "critical",
                "Shell invocation via Command::new (Rust)", i,
                CMD_WHY,
                "Call the binary directly with Command::new(name).arg(...) "
                "and never route user input through sh -c.",
                taint=_taint_note(taint_var, taint_src, "Command::new")))
        elif taint_var or taint_src:
            out.append(ctx.hit(
                "CMD007", "high", "Tainted arg to Command::new (Rust)", i,
                "User input reaches a process argument. Lower risk than "
                "sh -c, but argument injection is still possible.",
                "Validate/allowlist the argument; avoid sh -c entirely.",
                taint=_taint_note(taint_var, taint_src, "Command::new")))
    return out


def rule_CMD008(ctx):
    """Ruby Kernel#open / bare open() with leading '|' pipe executes a shell command."""
    out = []
    pat = r"(?<![.\w])(?:Kernel\.)?open"
    for i, _line in enumerate(ctx.lines, 1):
        for m, args in _rb_call_args(ctx, i, pat):
            first = _first_arg(args).strip()
            if not re.match(r"^['\"]\|", first):
                continue
            if _rb_interp_present(first):
                taint_var, taint_src = _rb_interp_flow(ctx, first, i)
            else:
                taint_var, taint_src = ctx.flow(first, i)
            out.append(ctx.hit(
                "CMD008", "critical",
                "Command execution via Ruby open() pipe (CWE-78)", i,
                CMD_WHY,
                "Use File.open() for files, URI.open() for URLs, or "
                "IO.popen([cmd, *args]) with an argument array instead of "
                "Kernel#open with a leading '|'.",
                taint=_taint_note(taint_var, taint_src, m.group(0) + "()")))
    return out


# ---------------------------------------------------------------------------
# PATH — path traversal / local file inclusion
# ---------------------------------------------------------------------------

def _py_uses_flask(ctx):
    """True when the file imports Flask (issue #487).

    send_file / send_from_directory are Flask helpers; a bare call in a
    file that never imports Flask is some other function of the same
    name and must stay silent. Mirrors the sqlalchemy.text gate in
    _sqli_py: `import flask` counts, as does
    `from flask import ... send_file` / `... send_from_directory`.
    """
    if _py_imports_module(ctx.lines, "flask"):
        return True
    return any(
        re.search(
            r"^\s*from\s+flask[\w.]*\s+import\b[^#]*"
            r"\b(send_file|send_from_directory)\b",
            line)
        for line in ctx.lines)


FILE_SINKS = {
    "js": [r"(?:fs\.)?(readFile|readFileSync|writeFile|writeFileSync|"
           r"createReadStream|createWriteStream)\s*\("],
    # Python (issue #487): Flask's send_file(path) and
    # send_from_directory(directory, filename) serve a file chosen by
    # the caller — the standard way a Flask app serves user-chosen
    # files. The Flask gate in rule_PATH001 / rule_PATH002 keeps an
    # unrelated local helper of the same name silent.
    "py": [r"(?<![\w.])open\s*\(",
           r"(?<![\w.])send_file\s*\(",
           r"(?<![\w.])send_from_directory\s*\("],
    "go": [r"(?:os|ioutil)\.(Open|OpenFile|ReadFile|WriteFile|Create)\s*\("],
    "php": [r"(?i)\b(file_get_contents|file_put_contents|fopen|readfile|"
            r"include|include_once|require|require_once)\s*\(?"],
    # Ruby (issue #206): File.read/open/write/foreach, IO.read and
    # send_file take the path as their first argument. No trailing
    # r"\s*\(" here: _rb_call_args adds it for parenthesised calls and
    # matches command-style `send_file path` without it. send_data is
    # deliberately absent — its first argument is file *contents*,
    # not a path.
    "rb": [r"\bFile\.(?:read|open|write|foreach)\b",
           r"\bIO\.read\b",
           r"(?<![\w.])send_file\b"],
    # Rust (issue #43): std::fs free functions and File methods take
    # the path as their first argument (also matches std::fs:: / tokio::fs::).
    "rs": [r"\bfs::(?:read|read_to_string|write)\s*\(",
           r"\bFile::(?:open|create)\s*\("],
    # C# (issue #591): System.IO.File.* and FileStream sinks taking path as first arg.
    "cs": [r"\bFile\.(?:ReadAllText|ReadAllBytes|ReadAllLines|WriteAllText|"
           r"WriteAllBytes|WriteAllLines|Open|OpenRead|OpenWrite|Create|"
           r"Delete|Copy|Move|AppendAllText)(?:Async)?\s*\(",
           r"\bnew\s+FileStream\s*\("],
}


def _path001_rb(ctx, lineno, stripped):
    """PATH001 on one Ruby line; None when the line is clean.

    Only the first (path) argument is checked — `File.write`'s second
    argument is file contents, not a path. _rb_call_args handles
    parenthesised, command-style (`send_file path`) and multi-line
    calls, on literal-stripped lines so a sink named inside a string
    or a comment stays silent while live #{...} interpolation is kept.
    """
    for pat in FILE_SINKS["rb"]:
        calls = list(_rb_call_args(ctx, lineno, pat, stripped))
        raw_calls = list(_rb_call_args(ctx, lineno, pat))
        # Stripping only removes matches, so equal counts mean the two
        # lists are the same calls in the same order.
        aligned = len(calls) == len(raw_calls)
        for idx, (m, args) in enumerate(calls):
            first = _first_arg(args).strip()
            if not first:
                continue
            # A fixed literal path stays silent; a double-quoted string
            # only counts as a literal when it has no live #{...}.
            if is_string_literal(first) and not _rb_interp_present(first):
                continue
            taint_var, taint_src = ctx.flow(first, lineno)
            dynamic = (taint_var is not None or taint_src is not None
                       or "+" in first or _rb_interp_present(first))
            # ".." is PATH002's territory — check the raw first
            # argument, since stripping blanks the literal that
            # carries the traversal sequence. When the lists do not
            # align (a sink named inside a string literal), do not
            # suppress: fire rather than risk missing the finding.
            raw_first = _first_arg(raw_calls[idx][1]) if aligned else None
            if dynamic and (raw_first is None or ".." not in raw_first):
                return ctx.hit(
                    "PATH001", "high",
                    "File access with user-influenced path", lineno,
                    "An attacker-controlled path reaches a file operation: "
                    "read arbitrary files (/etc/passwd), overwrite code, or "
                    "include remote/local payloads.",
                    "Resolve against an allowlisted base directory "
                    "(realpath + startswith check), reject '..' and absolute "
                    "paths, map input through an allowlist.",
                    taint=_taint_note(taint_var, taint_src,
                                     re.sub(r"\s*\($", "",
                                            m.group(0)).strip() + "()"))
    return None


def rule_PATH001(ctx):
    """File operation on user-influenced path."""
    out = []
    if ctx.lang == "rb":
        # String-literal contents are inert: a call mentioned only
        # inside one ("File.read(params[:x])") must not fire, while
        # live #{...} interpolation inside a string is code and is
        # kept. Comment stripping comes first, so a commented-out
        # call stays silent.
        stripped = [_rb_strip_literals(_code_line(l, "rb"))
                    for l in ctx.lines]
        for i, _line in enumerate(ctx.lines, 1):
            hit = _path001_rb(ctx, i, stripped)
            if hit is not None:
                out.append(hit)
        return out
    flask = _py_uses_flask(ctx) if ctx.lang == "py" else False
    for i, line in enumerate(ctx.lines, 1):
        for pat in FILE_SINKS[ctx.lang]:
            m = re.search(pat, line)
            if not m:
                continue
            func = m.group(0)
            fname = re.sub(r"\s*\($", "", func)
            if ctx.lang == "rs":
                # a Rust call may split across lines; collect its
                # arguments the same way _sqli_rs does (issue #43).
                args = next(
                    _iter_call_args(ctx.lines, i, re.escape(fname)), None)
            else:
                args = call_args(line, re.escape(fname))
            if args is None:
                # PHP allows paren-less: include $file; / require "x.php";
                rest = line[m.end():].strip().rstrip(";").strip()
                args = rest if rest else None
            if ctx.lang == "py" and fname in ("send_file",
                                               "send_from_directory"):
                # Flask-only sinks (issue #487). Only the second
                # argument of send_from_directory is the
                # user-controlled filename — the first is the trusted
                # base directory and must not by itself trigger.
                if not flask:
                    continue
                if fname == "send_from_directory":
                    parts = _split_top_level_args(args) if args else []
                    args = (parts[1].strip()
                            if len(parts) > 1 else None)
            if args is None or _fixed_string_expression(
                    _first_arg(args), ctx.lang):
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
    flask = _py_uses_flask(ctx) if ctx.lang == "py" else False
    for i, line in enumerate(ctx.lines, 1):
        if ctx.lang == "cs":
            line = _code_line(line, "cs")
        for pat in FILE_SINKS[ctx.lang]:
            m = re.search(pat, line)
            if not m:
                continue
            func = m.group(0)
            fname = re.sub(r"\s*\($", "", func)
            if ctx.lang == "rs":
                # a Rust call may split across lines; collect its
                # arguments the same way _sqli_rs does (issue #43).
                args = next(
                    _iter_call_args(ctx.lines, i, re.escape(fname)), None)
            else:
                args = call_args(line, re.escape(fname))
            if args is None:
                # PHP allows paren-less: include $file;
                rest = line[m.end():].strip().rstrip(";").strip()
                args = rest if rest else None
            if ctx.lang == "py" and fname in ("send_file",
                                               "send_from_directory"):
                # Flask-only sinks (issue #487). Only the second
                # argument of send_from_directory is the
                # user-controlled filename — the first is the trusted
                # base directory and must not by itself trigger.
                if not flask:
                    continue
                if fname == "send_from_directory":
                    parts = _split_top_level_args(args) if args else []
                    args = (parts[1].strip()
                            if len(parts) > 1 else None)
            if args is None or ".." not in args:
                continue
            taint_var, taint_src = ctx.flow(args, i)
            if taint_var or taint_src or re.search(
                    r"\+\s*|\.\s*\$|\$\{|(?:\$@?|@\$)\"", args):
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


def _js_code_lines(lines):
    """JS lines with // and /* */ comments blanked, strings preserved.

    One output line per input line, so finding line numbers stay
    stable. A /* that opens on one line and closes on a later line
    blanks everything in between; a // or /* inside a string literal
    is code, not a comment — including ${...} interpolation inside a
    template literal, where the interpolated expression is code again
    (so `/tmp/${Date.now()}` stays visible while a commented-out
    build stays silent).
    """
    text = "\n".join(lines)
    out = list(text)
    n = len(text)
    # Frames: "'" | '"' | "`" (string / template raw text) | "interp"
    # (inside a ${...} of a template literal; a } at brace depth 0
    # ends it and returns to the template's raw text).
    stack = []
    interp_depth = []
    i = 0
    while i < n:
        frame = stack[-1] if stack else None
        ch = text[i]
        if frame in ("'", '"'):
            if ch == "\\":
                i += 2
                continue
            if ch == frame:
                stack.pop()
            i += 1
            continue
        if frame == "`":
            if ch == "\\":
                i += 2
                continue
            if ch == "`":
                stack.pop()
                i += 1
                continue
            if text.startswith("${", i):
                stack.append("interp")
                interp_depth.append(0)
                i += 2
                continue
            i += 1
            continue
        # Code frame: top level, or inside a ${...} interpolation.
        if ch in "'\"":
            stack.append(ch)
            i += 1
            continue
        if ch == "`":
            stack.append("`")
            i += 1
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j == -1 else j
            for k in range(i, j):
                out[k] = " "
            i = j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j == -1 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
            continue
        if frame == "interp":
            if ch == "{":
                interp_depth[-1] += 1
            elif ch == "}":
                if interp_depth[-1] == 0:
                    stack.pop()
                    interp_depth.pop()
                else:
                    interp_depth[-1] -= 1
        i += 1
    return "".join(out).split("\n")


# PATH003 — JavaScript (issue #923): a /tmp/ (or os.tmpdir()) path built
# from Math.random()/Date.now()/process.pid is guessable, so a local
# attacker can pre-create a symlink at that path and redirect the
# write. fs.mkdtempSync() creates the file atomically with O_EXCL and
# stays silent, as do literal /tmp/ names, paths built from crypto
# randomness, and commented-out code.
_PATH003_JS_PREDICTABLE = re.compile(
    r"Math\.random\s*\(\)|Date\.now\s*\(\)|process\.pid\b")
_PATH003_JS_TMPDIR = re.compile(
    r"os\.tmpdir\s*\(\)|/tmp(?=/|['\"`])")
_PATH003_JS_SINK_PATS = (
    re.compile(r"(?<![\w$.])(?:(?:fs\.promises|fs)\.)?"
               r"(?:writeFile|writeFileSync|createWriteStream)\b"),
    re.compile(r"(?<![\w$.])(?:(?:fs\.promises|fs)\.)?(?:open|openSync)\b"),
)


def _path003_js_track(name, rhs, tmp_vars, pred_vars):
    """(Re)compute whether `name` holds a /tmp/ path and/or a
    predictable part, from an assignment RHS.

    A variable counts as a temp path when the RHS names /tmp/ or
    os.tmpdir() directly or builds on a variable that does, and as
    predictable when the RHS calls Math.random()/Date.now(), reads
    process.pid, or builds on a predictable variable. Reassignment to
    a value with neither part clears both flags.
    """
    tmp = bool(_PATH003_JS_TMPDIR.search(rhs))
    pred = bool(_PATH003_JS_PREDICTABLE.search(rhs))
    if not tmp:
        tmp = any(re.search(r"\b" + re.escape(v) + r"\b", rhs)
                  for v in tmp_vars)
    if not pred:
        pred = any(re.search(r"\b" + re.escape(v) + r"\b", rhs)
                   for v in pred_vars)
    if tmp:
        tmp_vars.add(name)
    else:
        tmp_vars.discard(name)
    if pred:
        pred_vars.add(name)
    else:
        pred_vars.discard(name)


def _path003_js(ctx):
    """Predictable temp path written with fs (JS, issue #923).

    A /tmp/ (or os.tmpdir()) path built from Math.random(),
    Date.now() or process.pid is guessable: a local attacker can
    pre-create a symlink at that path and redirect the write. The
    build may sit in a variable (tracked forward in file order, so a
    reassignment to a safe value clears it) or inline in the sink's
    first argument. fs.mkdtempSync() creates the file atomically with
    O_EXCL, a literal /tmp/ name and a crypto-random name carry no
    predictable part, and commented-out code is stripped first — all
    stay silent.
    """
    code_lines = _js_code_lines(ctx.lines)
    tmp_vars = set()
    pred_vars = set()
    out = []
    for i, code in enumerate(code_lines, 1):
        # Assignments on this line first, so a build and its write on
        # the same line still connect.
        seen = set()
        for pat in (ASSIGN_PATTERNS["js"][0], ASSIGN_PATTERNS["js"][2]):
            for m in pat.finditer(code):
                if m.group(1) in seen or _in_string(code, m.start(), "js"):
                    continue
                seen.add(m.group(1))
                _path003_js_track(m.group(1), m.group(2),
                                  tmp_vars, pred_vars)
        # `p += <predictable>` after `p = '/tmp/...'`: the pieces of
        # the name may arrive in separate statements, and += never
        # clears a flag the variable already has.
        m = _AUGASSIGN_PATTERNS["js"].search(code)
        if m and not _in_string(code, m.start(), "js"):
            name, rhs = m.group(1), m.group(2)
            if name in tmp_vars or _PATH003_JS_TMPDIR.search(rhs):
                tmp_vars.add(name)
            if name in pred_vars or _PATH003_JS_PREDICTABLE.search(rhs):
                pred_vars.add(name)
        for pat in _PATH003_JS_SINK_PATS:
            matches = list(re.finditer(pat.pattern + r"\s*\(", code))
            # _iter_call_args yields one argument string per match in
            # order, including matches inside strings — keep only the
            # yields of matches that are real code (issue #151).
            real = [j for j, m in enumerate(matches)
                    if not _in_string(code, m.start(), "js")]
            if not real:
                continue
            yields = list(_iter_call_args(code_lines, i, pat.pattern))
            for j in real:
                if j >= len(yields):
                    continue
                first = _first_arg(yields[j]).strip()
                if not first:
                    continue
                sink = re.sub(r"\s*\($", "", matches[j].group(0))
                marker = _PATH003_JS_PREDICTABLE.search(first)
                if (_PATH003_JS_TMPDIR.search(first) and marker):
                    taint = _taint_note(None, marker.group(0),
                                        sink + "()")
                else:
                    var = next((v for v in sorted(tmp_vars & pred_vars)
                                if re.search(r"\b" + re.escape(v) + r"\b",
                                             first)), None)
                    if var is None:
                        continue
                    taint = _taint_note(var, "predictable /tmp/ path",
                                        sink + "()")
                out.append(ctx.hit(
                    "PATH003", "high",
                    "Predictable temporary file name "
                    "(predictable /tmp/ path written with fs)",
                    i,
                    "A /tmp/ path built from Math.random(), Date.now() "
                    "or process.pid is guessable, so a local attacker "
                    "can pre-create a symlink at that path and redirect "
                    "the write through it.",
                    "Create the file atomically with "
                    "fs.mkdtempSync(path.join(os.tmpdir(), 'up-')), "
                    "which opens with O_EXCL.",
                    taint=taint))
    return out


# PATH003 — PHP (issue #966): a sys_get_temp_dir() (or /tmp/) path
# built from uniqid()/rand()/mt_rand()/time()/getmypid() — or a fixed
# name, which is fully predictable too — is guessable, so a local
# attacker can pre-create a symlink at that path and redirect the
# write. tempnam()/tmpfile() create the file atomically with O_EXCL
# and stay silent, as do fopen() with the 'x'/'r' mode, crypto-random
# names, and commented-out code.
_PATH003_PHP_PREDICTABLE = re.compile(
    r"(?<![\w$.])(?:uniqid|rand|mt_rand|time|getmypid)\s*\(")
_PATH003_PHP_TMPDIR = re.compile(
    r"sys_get_temp_dir\s*\(|/tmp(?=/|['\"])")
_PATH003_PHP_SINK_PATS = (
    re.compile(r"(?<![\w$.])\\?file_put_contents\b"),
    re.compile(r"(?<![\w$.])\\?fopen\b"),
    re.compile(r"(?<![\w$.])\\?(?:fwrite|fputs)\b"),
)
_PATH003_PHP_CALL = re.compile(r"(?<![\w$.\\])[A-Za-z_]\w*\s*\(")
_PATH003_PHP_SAFE_MAKER = re.compile(
    r"(?<![\w$.])(?:tempnam|tmpfile)\s*\(")


def _path003_php_var_used(code, var):
    """True if $var is used live in code: outside strings, or inside a
    double-quoted string, where $var interpolates. A use inside a
    single-quoted string is literal text, not a use.
    """
    spans = _php_string_spans(code)
    for m in re.finditer(r"(?<![\w$])" + re.escape(var) + r"(?!\w)",
                         code):
        live = True
        for s, e in spans:
            if s <= m.start() < e:
                live = code[s] == '"'
                break
        if live:
            return True
    return False


def _path003_php_is_fixed(expr):
    """True if expr is a constant tmp path: no live $variable and no
    function call other than sys_get_temp_dir(). A fixed name is fully
    predictable, so it counts the same as a uniqid()/rand() build.
    """
    spans = _php_string_spans(expr)
    for m in re.finditer(r"(?<![\w$])\$[A-Za-z_]\w*", expr):
        live = True
        for s, e in spans:
            if s <= m.start() < e:
                live = expr[s] == '"'
                break
        if live:
            return False
    for m in _PATH003_PHP_CALL.finditer(expr):
        if _php_in_string(spans, m.start()):
            continue
        if m.group(0).startswith("sys_get_temp_dir"):
            continue
        return False
    return True


def _path003_php_expr_flags(expr, tmp_vars, pred_vars):
    """(is_tmp, is_predictable) for a PHP path expression fragment.

    A fragment counts as a temp path when it names sys_get_temp_dir()
    or /tmp/ directly or builds on a variable that does, and as
    predictable when it calls uniqid()/rand()/mt_rand()/time()/
    getmypid() outside a string, builds on a predictable variable, or
    is a fixed name. tempnam()/tmpfile() create the file atomically,
    so a fragment built on one is never predictable.
    """
    tmp = bool(_PATH003_PHP_TMPDIR.search(expr))
    pred = any(not _in_string(expr, m.start(), "php")
               for m in _PATH003_PHP_PREDICTABLE.finditer(expr))
    if not tmp:
        tmp = any(_path003_php_var_used(expr, v) for v in tmp_vars)
    if not pred:
        pred = any(_path003_php_var_used(expr, v) for v in pred_vars)
    if tmp and not pred:
        pred = _path003_php_is_fixed(expr)
    if _PATH003_PHP_SAFE_MAKER.search(expr):
        pred = False
    return tmp, pred


def _path003_php_fopen_args(rhs):
    """(path_arg, mode_arg) for the first fopen() call in rhs, else None."""
    m = re.search(r"(?<![\w$.])\\?fopen\s*\(", rhs)
    if not m:
        return None
    inner, _ = _php_span(rhs, m.end() - 1)
    parts = _split_top_level_args(inner)
    if not parts:
        return None
    return parts[0].strip(), parts[1].strip() if len(parts) > 1 else ""


def _path003_php_write_mode(mode):
    """True if a fopen() mode argument opens for writing without O_EXCL.

    'x'/'x+' fail when the file exists and 'r' only reads, so both stay
    silent; a variable mode cannot be proven safe, so it counts as a
    write.
    """
    m = re.match(r"""^['"]([A-Za-z])""", mode.strip())
    return not (m and m.group(1).lower() in ("x", "r"))


def _path003_php(ctx):
    """Predictable temp path written with file_put_contents/fopen/
    fwrite (PHP, issue #966).

    A sys_get_temp_dir() (or /tmp/) path built from uniqid(), rand(),
    mt_rand(), time() or getmypid() — or a fixed name — is guessable:
    a local attacker can pre-create a symlink at that path and
    redirect the write. The build may sit in a variable (tracked
    forward in file order, so a reassignment to a safe value clears
    it), arrive across `.=` statements, or sit inline in the sink's
    first argument, including double-quoted interpolation.
    tempnam()/tmpfile() create the file atomically with O_EXCL, a
    fopen() with the 'x' mode fails when the file exists, and
    commented-out code is stripped first — all stay silent. A
    fwrite()/fputs() on a handle opened with fopen() on such a path
    fires too.
    """
    code_lines = _php_mask_comments("\n".join(ctx.lines)).split("\n")
    tmp_vars = set()
    pred_vars = set()
    handle_vars = set()
    out = []
    for i, code in enumerate(code_lines, 1):
        # Assignments on this line first, so a build and its write on
        # the same line still connect.
        seen = set()
        for m in ASSIGN_PATTERNS["php"][0].finditer(code):
            if m.group(1) in seen or _in_string(code, m.start(), "php"):
                continue
            seen.add(m.group(1))
            name, rhs = m.group(1), m.group(2)
            # avoid `==`, `!=`, `<=`, `>=` false matches
            if re.match(r"\$[A-Za-z_]\w*\s*[=!<>]=\s*",
                        code[m.start():]):
                continue
            if m.start() > 0 and code[m.start() - 1] == "$":
                # $$var = ... writes through a variable variable, not
                # to $var itself (issue #360).
                continue
            fopen_args = _path003_php_fopen_args(rhs)
            if fopen_args is not None:
                # A handle, not a path: never a tmp/pred variable.
                tmp_vars.discard(name)
                pred_vars.discard(name)
                path_arg, mode_arg = fopen_args
                tmp, pred = _path003_php_expr_flags(
                    path_arg, tmp_vars, pred_vars)
                if (tmp and pred
                        and _path003_php_write_mode(mode_arg)):
                    handle_vars.add(name)
                else:
                    handle_vars.discard(name)
                continue
            if _PATH003_PHP_SAFE_MAKER.search(rhs):
                # tempnam()/tmpfile() create the file atomically, so
                # the name is safe whatever it is built from.
                tmp_vars.discard(name)
                pred_vars.discard(name)
                handle_vars.discard(name)
                continue
            handle_vars.discard(name)
            tmp, pred = _path003_php_expr_flags(rhs, tmp_vars, pred_vars)
            if tmp:
                tmp_vars.add(name)
            else:
                tmp_vars.discard(name)
            if pred:
                pred_vars.add(name)
            else:
                pred_vars.discard(name)
        # `$p .= <predictable>` after `$p = '/tmp/...'`: the pieces of
        # the name may arrive in separate statements, and `.=` never
        # clears a flag the variable already has.
        m = _AUGASSIGN_PATTERNS["php"].search(code)
        if m and not _in_string(code, m.start(), "php"):
            name, rhs = m.group(1), m.group(2)
            tmp, pred = _path003_php_expr_flags(rhs, tmp_vars, pred_vars)
            if name in tmp_vars or tmp:
                tmp_vars.add(name)
            if name in pred_vars or pred:
                pred_vars.add(name)
        for pat in _PATH003_PHP_SINK_PATS:
            matches = list(re.finditer(pat.pattern + r"\s*\(", code))
            # _iter_call_args yields one argument string per match in
            # order, including matches inside strings — keep only the
            # yields of matches that are real code (issue #151).
            real = [j for j, m in enumerate(matches)
                    if not _in_string(code, m.start(), "php")]
            if not real:
                continue
            yields = list(_iter_call_args(code_lines, i, pat.pattern))
            for j in real:
                if j >= len(yields):
                    continue
                first = _first_arg(yields[j]).strip()
                if not first:
                    continue
                sink = re.sub(r"\s*\($", "", matches[j].group(0))
                name = sink.lstrip("\\")
                if name in ("fwrite", "fputs"):
                    if first not in handle_vars:
                        continue
                    taint = _taint_note(first, "predictable /tmp/ path",
                                        sink + "()")
                    out.append(ctx.hit(
                        "PATH003", "high",
                        "Predictable temporary file name "
                        "(predictable /tmp/ path written in PHP)",
                        i,
                        "A sys_get_temp_dir() (or /tmp/) path built from "
                        "uniqid(), rand(), mt_rand(), time() or "
                        "getmypid() — or a fixed name — is guessable, so "
                        "a local attacker can pre-create a symlink at "
                        "that path and redirect the write through it.",
                        "Create the file atomically with "
                        "tempnam(sys_get_temp_dir(), 'up-') or tmpfile(), "
                        "which open with O_EXCL, or open with "
                        "fopen($path, 'x').",
                        taint=taint))
                    continue
                if name == "fopen":
                    parts = _split_top_level_args(yields[j])
                    mode = parts[1].strip() if len(parts) > 1 else ""
                    if not _path003_php_write_mode(mode):
                        continue
                tmp, pred = _path003_php_expr_flags(
                    first, tmp_vars, pred_vars)
                if not (tmp and pred):
                    continue
                marker = next(
                    (m.group(0) for m in
                     _PATH003_PHP_PREDICTABLE.finditer(first)
                     if not _in_string(first, m.start(), "php")),
                    None)
                if marker is None:
                    var = next(
                        (v for v in sorted(tmp_vars & pred_vars)
                         if _path003_php_var_used(first, v)), None)
                    taint = _taint_note(var, "predictable /tmp/ path",
                                        sink + "()")
                else:
                    taint = _taint_note(None, marker, sink + "()")
                out.append(ctx.hit(
                    "PATH003", "high",
                    "Predictable temporary file name "
                    "(predictable /tmp/ path written in PHP)",
                    i,
                    "A sys_get_temp_dir() (or /tmp/) path built from "
                    "uniqid(), rand(), mt_rand(), time() or getmypid() "
                    "— or a fixed name — is guessable, so a local "
                    "attacker can pre-create a symlink at that path "
                    "and redirect the write through it.",
                    "Create the file atomically with "
                    "tempnam(sys_get_temp_dir(), 'up-') or tmpfile(), "
                    "which open with O_EXCL, or open with "
                    "fopen($path, 'x').",
                    taint=taint))
    return out


# PATH003 — Rust (issue #968): a temp-dir path (env::temp_dir() or a
# /tmp/ literal) built from process::id()/rand/time or a fixed name
# is guessable, so a local attacker can pre-create a symlink at that
# path and redirect the write. tempfile::NamedTempFile/tempdir()
# create the file atomically and stay silent, as does
# OpenOptions::new().create_new(true), names built from an unknown
# (e.g. crypto-random) suffix, and commented-out code.
_PATH003_RS_PREDICTABLE = re.compile(
    r"\bprocess::id\s*\(|\bthread_rng\s*\(|\brand::|"
    r"\bSystemTime::now\s*\(|\bInstant::now\s*\(")
_PATH003_RS_TMPDIR = re.compile(
    r"\btemp_dir\s*\(|/tmp(?=/|['\"])")
_PATH003_RS_SINK_PATS = (
    re.compile(r"(?<![\w:])(?:std::)?(?:fs::write|File::create|"
               r"fs::File::create)\b"),
    re.compile(r"\bOpenOptions\b[^;]*\.open\b"),
)
_PATH003_RS_SAFE = re.compile(
    r"\b(?:NamedTempFile|tempdir)\s*(?:::|\()|"
    r"\.create_new\s*\(\s*true\s*\)")
_PATH003_RS_AUGASSIGN = re.compile(
    r"(?<!\w)([A-Za-z_]\w*)\s*\+=\s*(.+)")


def _path003_rs_fixed(expr, fixed_vars=()):
    """True when `expr` is a fixed temp name: only string literals,
    temp_dir()/join()/format!() scaffolding and already-fixed
    variables — no dynamic part an attacker could not guess. A
    variable suffix of unknown origin is not fixed (it may be
    crypto-random), so it stays silent."""
    code = _strip_strings(expr)
    idents = set(re.findall(r"[A-Za-z_]\w*", code))
    scaffolding = {"std", "env", "temp_dir", "join", "format", "Path",
                   "PathBuf", "new", "from", "to_string", "to_owned",
                   "as_path", "clone"}
    return idents <= scaffolding | set(fixed_vars)


def _path003_rs_track(name, rhs, tmp_vars, pred_vars, fixed_vars):
    """(Re)compute whether `name` holds a temp-dir path, a predictable
    part and/or a fixed name, from an assignment RHS. Mirrors the JS
    tracking: reassignment to a safe value clears the flags, and a
    NamedTempFile/tempdir() result is never a predictable path.
    """
    if _PATH003_RS_SAFE.search(rhs):
        tmp_vars.discard(name)
        pred_vars.discard(name)
        fixed_vars.discard(name)
        return
    code = _strip_strings(rhs)
    tmp = bool(_PATH003_RS_TMPDIR.search(rhs))
    pred = bool(_PATH003_RS_PREDICTABLE.search(code))
    if not tmp:
        tmp = any(re.search(r"\b" + re.escape(v) + r"\b", code)
                  for v in tmp_vars)
    if not pred:
        pred = any(re.search(r"\b" + re.escape(v) + r"\b", code)
                   for v in pred_vars)
    fixed = tmp and not pred and _path003_rs_fixed(rhs, fixed_vars)
    for flag, varset in ((tmp, tmp_vars), (pred, pred_vars),
                         (fixed, fixed_vars)):
        if flag:
            varset.add(name)
        else:
            varset.discard(name)


def _path003_rs(ctx):
    """Predictable temp path written without atomic creation (Rust,
    issue #968).

    A path under env::temp_dir() (or a /tmp/ literal) built from
    process::id(), rand, time or a fixed name is guessable: a local
    attacker can pre-create a symlink at that path and redirect the
    write. The build may sit in a variable (tracked forward in file
    order, so a reassignment to a safe value clears it), arrive
    across `+=` statements, or sit inline in the sink's first
    argument. tempfile::NamedTempFile/tempdir() create the file
    atomically, OpenOptions with create_new(true) fails if the file
    exists, a name built from an unknown suffix may be
    crypto-random, and commented-out code is stripped first — all
    stay silent.
    """
    code_lines = [_code_line(line, "rs") for line in ctx.lines]
    tmp_vars = set()
    pred_vars = set()
    fixed_vars = set()
    out = []
    for i, code in enumerate(code_lines, 1):
        seen = set()
        for pat in ASSIGN_PATTERNS["rs"]:
            for m in pat.finditer(code):
                if m.group(1) in seen or _in_string(code, m.start(), "rs"):
                    continue
                seen.add(m.group(1))
                _path003_rs_track(m.group(1), m.group(2),
                                  tmp_vars, pred_vars, fixed_vars)
        m = _PATH003_RS_AUGASSIGN.search(code)
        if m and not _in_string(code, m.start(), "rs"):
            name, rhs = m.group(1), m.group(2)
            if name in tmp_vars or _PATH003_RS_TMPDIR.search(rhs):
                tmp_vars.add(name)
            if name in pred_vars or _PATH003_RS_PREDICTABLE.search(
                    _strip_strings(rhs)):
                pred_vars.add(name)
                fixed_vars.discard(name)
            elif name in fixed_vars and not _path003_rs_fixed(
                    rhs, fixed_vars):
                fixed_vars.discard(name)
        for pat in _PATH003_RS_SINK_PATS:
            matches = list(re.finditer(pat.pattern + r"\s*\(", code))
            real = [j for j, m in enumerate(matches)
                    if not _in_string(code, m.start(), "rs")]
            if not real:
                continue
            yields = list(_iter_call_args(code_lines, i, pat.pattern))
            for j in real:
                if j >= len(yields):
                    continue
                if _PATH003_RS_SAFE.search(code):
                    continue
                first = _first_arg(yields[j]).strip()
                if not first:
                    continue
                sink = re.sub(r"\s*\($", "", matches[j].group(0))
                sink = "OpenOptions::open" if "OpenOptions" in sink \
                    else sink
                marker = _PATH003_RS_PREDICTABLE.search(
                    _strip_strings(first))
                if _PATH003_RS_TMPDIR.search(first) and (
                        marker or _path003_rs_fixed(first, fixed_vars)):
                    taint = _taint_note(
                        None,
                        marker.group(0) if marker else "fixed temp name",
                        sink + "()")
                else:
                    var = next(
                        (v for v in sorted(
                            tmp_vars & (pred_vars | fixed_vars))
                         if re.search(r"\b" + re.escape(v) + r"\b",
                                      _strip_strings(first))), None)
                    if var is None:
                        continue
                    taint = _taint_note(var, "predictable temp path",
                                        sink + "()")
                out.append(ctx.hit(
                    "PATH003", "high",
                    "Predictable temporary file name "
                    "(predictable temp path written without atomic "
                    "creation)",
                    i,
                    "A temp path built from process::id(), rand, "
                    "time or a fixed name is guessable, so a local "
                    "attacker can pre-create a symlink at that path "
                    "and redirect the write through it.",
                    "Create the file atomically with "
                    "tempfile::NamedTempFile::new(), or open it "
                    "with OpenOptions::new().create_new(true) so an "
                    "existing file fails the open.",
                    taint=taint))
    return out


def rule_PATH003(ctx):
    """tempfile.mktemp() returns a predictable name (race/symlink attack).

    Python: tempfile.mktemp(). JavaScript (issue #923): a /tmp/ (or
    os.tmpdir()) path built from Math.random()/Date.now()/process.pid
    and written with fs. PHP (issue #966): a sys_get_temp_dir() (or
    /tmp/) path built from uniqid()/rand()/mt_rand()/time()/getmypid()
    — or a fixed name — and written with file_put_contents/fopen/
    fwrite. Rust (issue #968): an env::temp_dir() (or /tmp/) path
    built from process::id()/rand/time or a fixed name and written
    without atomic creation.
    """
    if ctx.lang == "py":
        imported = _py_imports_module(ctx.lines, "tempfile") or any(
            re.search(r"^\s*from\s+tempfile\s+import\b", line)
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
    if ctx.lang == "js":
        return _path003_js(ctx)
    if ctx.lang == "php":
        return _path003_php(ctx)
    if ctx.lang == "rs":
        return _path003_rs(ctx)
    return []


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


# ---------------------------------------------------------------------------
# CRY — weak crypto
# ---------------------------------------------------------------------------

def _rb_hash_code(lines):
    """Join Ruby lines after removing line and block comments.

    `_rb_code_line` preserves string contents while stripping `#` comments.
    Ruby's `=begin`/`=end` block comments are removed here too, preserving
    one output line per input line so finding locations remain stable.
    """
    source = "\n".join(lines)
    spans = _rb_string_spans(source)
    code = []
    in_block_comment = False
    offset = 0
    for line in lines:
        stripped = line.lstrip()
        first = offset + len(line) - len(stripped)
        in_string = any(start <= first < end for start, end, _ in spans)
        if in_block_comment:
            if re.match(r"=end(?:\s|$)", stripped):
                in_block_comment = False
            code.append(" " * len(line))
        elif not in_string and re.match(r"=begin(?:\s|$)", stripped):
            in_block_comment = True
            code.append(" " * len(line))
        else:
            for match in re.finditer("#", line):
                if not any(start <= offset + match.start() < end
                           for start, end, _ in spans):
                    line = line[:match.start()] + " " * (len(line) - match.start())
                    break
            code.append(line)
        offset += len(line) + 1
    return "\n".join(code)


def _rb_password_digest_findings(ctx, rule_id, digest, title, why, fix):
    """Find weak Ruby password digests across lines, excluding comments."""
    code_lines = _rb_hash_code(ctx.lines).split("\n")
    call_pattern = (r"Digest::" + re.escape(digest)
                    + r"\s*\.\s*hexdigest\b")
    findings = []
    seen_lines = set()
    for line in range(1, len(code_lines) + 1):
        for _, args in _rb_call_args(ctx, line, call_pattern, code_lines):
            if re.search(r"password", args, re.IGNORECASE) and line not in seen_lines:
                seen_lines.add(line)
                findings.append(ctx.hit(rule_id, "high", title, line, why, fix))
    return findings


_CRY001_PATS = {
    "js": [re.compile(r"(?i)(md5|createHash\s*\(\s*['\"]md5['\"]).{0,60}password|"
           r"password.{0,60}(md5|createHash\s*\(\s*['\"]md5['\"])")],
    "py": [re.compile(r"(?i)(hashlib\.md5|md5\s*\().{0,60}password|"
           r"password.{0,60}(hashlib\.md5|\bmd5\s*\()")],
    "go": [re.compile(r"(?i)(md5\.New|md5\.Sum).{0,60}password|"
           r"password.{0,60}(md5\.New|md5\.Sum)")],
    "php": [re.compile(r"(?i)(md5\s*\().{0,60}password|"
           r"password.{0,60}\bmd5\s*\(")],
    "cs": [re.compile(r"(?i)(MD5\.Create).{0,60}password|"
           r"password.{0,60}(MD5\.Create)")],
    "rs": [re.compile(r"(?i)(Md5::new|Md5::digest|md5::compute|md5::Md5).{0,60}(?:password|token)|"
           r"(?:password|token).{0,60}(Md5::new|Md5::digest|md5::compute|md5::Md5)")],
}


def rule_CRY001(ctx):
    """MD5 used with passwords."""
    pats = _CRY001_PATS
    findings = regex_rule(
        ctx, "CRY001", "high", "MD5 used for password hashing", pats,
        "MD5 is broken (collisions in seconds) and far too fast — password "
        "hashes fall to brute force almost instantly.",
        "Use bcrypt, scrypt or Argon2id (never fast hashes) for passwords.")
    if ctx.lang == "rb":
        findings.extend(_rb_password_digest_findings(
            ctx, "CRY001", "MD5", "MD5 used for password hashing",
            "MD5 is broken (collisions in seconds) and far too fast — password "
            "hashes fall to brute force almost instantly.",
            "Use bcrypt, scrypt or Argon2id (never fast hashes) for passwords."))
    return findings


_CRY002_PATS = {
    "js": [re.compile(r"(?i)(sha1|createHash\s*\(\s*['\"]sha1['\"]).{0,60}password|"
           r"password.{0,60}(sha1|createHash\s*\(\s*['\"]sha1['\"])")],
    "py": [re.compile(r"(?i)(hashlib\.sha1|\bsha1\s*\().{0,60}password|"
           r"password.{0,60}(hashlib\.sha1|\bsha1\s*\()")],
    "go": [re.compile(r"(?i)(sha1\.New|sha1\.Sum).{0,60}password|"
           r"password.{0,60}(sha1\.New|sha1\.Sum)")],
    "php": [re.compile(r"(?i)(sha1\s*\().{0,60}password|"
           r"password.{0,60}\bsha1\s*\(")],
    "cs": [re.compile(r"(?i)(SHA1\.Create).{0,60}password|"
           r"password.{0,60}(SHA1\.Create)")],
    "rs": [re.compile(r"(?i)(Sha1::new|Sha1::digest|sha1::compute|sha1::Sha1).{0,60}(?:password|token)|"
           r"(?:password|token).{0,60}(Sha1::new|Sha1::digest|sha1::compute|sha1::Sha1)")],
}


def rule_CRY002(ctx):
    """SHA-1 used with passwords."""
    pats = _CRY002_PATS
    findings = regex_rule(
        ctx, "CRY002", "high", "SHA-1 used for password hashing", pats,
        "SHA-1 is shattered (practical collisions) and too fast for password "
        "storage.",
        "Use bcrypt, scrypt or Argon2id for passwords.")
    if ctx.lang == "rb":
        findings.extend(_rb_password_digest_findings(
            ctx, "CRY002", "SHA1", "SHA-1 used for password hashing",
            "SHA-1 is shattered (practical collisions) and too fast for password "
            "storage.",
            "Use bcrypt, scrypt or Argon2id for passwords."))
    return findings


def rule_CRY006(ctx):
    """SHA-256/SHA-512 used with passwords (fixes #162)."""
    pats = {
        "js": [r"(?i)(\bsha256|\bsha512|createHash\s*\(\s*['\"](sha256|sha512)['\"]).{0,60}password|"
               r"password.{0,60}(\bsha256|\bsha512|createHash\s*\(\s*['\"](sha256|sha512)['\"])"],
        "py": [r"(?i)(hashlib\.sha256|hashlib\.sha512|\bsha256\s*\(|\bsha512\s*\().{0,60}password|"
               r"password.{0,60}(hashlib\.sha256|hashlib\.sha512|\bsha256\s*\(|\bsha512\s*\()"],
        "go": [r"(?i)(sha256\.New|sha256\.Sum256|sha512\.New|sha512\.Sum512).{0,60}password|"
               r"password.{0,60}(sha256\.New|sha256\.Sum256|sha512\.New|sha512\.Sum512)"],
        "php": [r"(?i)(hash\s*\(\s*['\"](sha256|sha512)['\"]).{0,60}password|"
                r"password.{0,60}(hash\s*\(\s*['\"](sha256|sha512)['\"])"],
        "cs": [r"(?i)(SHA256\.Create|SHA512\.Create).{0,60}password|"
               r"password.{0,60}(SHA256\.Create|SHA512\.Create)"],
        "rs": [r"(?i)(Sha256::new|Sha256::digest|sha2::Sha256|Sha512::new|Sha512::digest|sha2::Sha512).{0,60}password|"
               r"password.{0,60}(Sha256::new|Sha256::digest|sha2::Sha256|Sha512::new|Sha512::digest|sha2::Sha512)"],
    }
    findings = regex_rule(
        ctx, "CRY006", "high", "SHA-256/SHA-512 used for password hashing", pats,
        "SHA-256/SHA-512 are fast, unsalted hashes — GPU-friendly, so "
        "password hashes fall to brute force. (Same flaw as MD5/SHA-1, "
        "just with a longer digest.)",
        "Use bcrypt, scrypt or Argon2id (never fast hashes) for passwords.")
    if ctx.lang == "rb":
        for digest in ("SHA256", "SHA512"):
            findings.extend(_rb_password_digest_findings(
                ctx, "CRY006", digest, "SHA-256/SHA-512 used for password hashing",
                "SHA-256/SHA-512 are fast, unsalted hashes — GPU-friendly, so "
                "password hashes fall to brute force.",
                "Use bcrypt, scrypt or Argon2id (never fast hashes) for passwords."))
    return findings


def rule_CRY007(ctx):
    """Weak bcrypt/argon2 cost factor (fixes #484)."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if ctx.lang == "py":
            m = re.search(
                r"\bbcrypt\.gensalt\s*\(\s*(?:rounds\s*=\s*)?(\d+)", line)
            if m:
                n = int(m.group(1))
                if n < 10:
                    if n <= 4:
                        out.append(ctx.hit(
                            "CRY007", "high",
                            f"bcrypt cost factor {n} (below the recommended "
                            f"minimum of 10)", i,
                            "A bcrypt hash with a trivial cost factor is "
                            "barely better than a fast hash — 2^4 iterations "
                            "fall to brute force on modern hardware.",
                            "Raise the cost: bcrypt.gensalt(rounds=12) or "
                            "higher (OWASP recommends at least 10)."))
                    else:
                        out.append(ctx.hit(
                            "CRY007", "medium",
                            f"bcrypt cost factor {n} (below the recommended "
                            f"minimum of 10)", i,
                            "A bcrypt hash with a low cost factor is cheaper "
                            "to brute-force than the recommended minimum.",
                            "Raise the cost: bcrypt.gensalt(rounds=12) or "
                            "higher (OWASP recommends at least 10)."))
                continue
            if re.search(r"\bargon2\.PasswordHasher\s*\(", line):
                tm = re.search(r"time_cost\s*=\s*(\d+)", line)
                mm = re.search(r"memory_cost\s*=\s*(\d+)", line)
                if tm and int(tm.group(1)) < 2:
                    out.append(ctx.hit(
                        "CRY007", "medium",
                        f"argon2 time cost {tm.group(1)} (below the "
                        f"recommended minimum of 2)", i,
                        "An Argon2 hasher with time_cost below 2 does too "
                        "little work — password hashes fall to brute force.",
                        "Raise argon2 to at least time_cost=2 and "
                        "memory_cost=19456 (OWASP minimums)."))
                elif mm and int(mm.group(1)) < 19456:
                    out.append(ctx.hit(
                        "CRY007", "medium",
                        f"argon2 memory cost {mm.group(1)} KiB (below the "
                        f"recommended minimum of 19456 KiB)", i,
                        "An Argon2 hasher with memory_cost below 19456 KiB "
                        "does too little work — password hashes fall to "
                        "brute force.",
                        "Raise argon2 to at least time_cost=2 and "
                        "memory_cost=19456 (OWASP minimums)."))
        elif ctx.lang == "js":
            m = re.search(
                r"\bbcrypt(?:js)?\.(?:hash|genSalt)(?:Sync)?\s*\(\s*"
                r"[^,]+,\s*(\d+)", line)
            if not m:
                m = re.search(
                    r"\bbcrypt(?:js)?\.genSalt(?:Sync)?\s*\(\s*(\d+)", line)
            if m:
                n = int(m.group(1))
                if n < 10:
                    if n <= 4:
                        out.append(ctx.hit(
                            "CRY007", "high",
                            f"bcrypt cost factor {n} (below the recommended "
                            f"minimum of 10)", i,
                            "A bcrypt hash with a trivial cost factor is "
                            "barely better than a fast hash — 2^4 iterations "
                            "fall to brute force on modern hardware.",
                            "Raise the cost: bcrypt.hash(pw, 12) or higher "
                            "(OWASP recommends at least 10)."))
                    else:
                        out.append(ctx.hit(
                            "CRY007", "medium",
                            f"bcrypt cost factor {n} (below the recommended "
                            f"minimum of 10)", i,
                            "A bcrypt hash with a low cost factor is cheaper "
                            "to brute-force than the recommended minimum.",
                            "Raise the cost: bcrypt.hash(pw, 12) or higher "
                            "(OWASP recommends at least 10)."))
        elif ctx.lang == "php":
            # PHP's password_hash() with an explicit low cost. The option array
            # may sit on the same line as the call or on the next line of the
            # same statement, so the cost is looked for on this line and the
            # following one.
            if re.search(r"\bpassword_hash\s*\(", line):
                # Collect the whole statement: the option array is often on a
                # later line of the same call. Stop at the first closing
                # `);`, capped so a malformed file cannot pull in a later,
                # unrelated call.
                window_lines = [line]
                if ");" not in line:
                    for nxt in ctx.lines[i:i + 5]:
                        window_lines.append(nxt)
                        if ");" in nxt:
                            break
                window = " ".join(window_lines)
                if "PASSWORD_BCRYPT" in window:
                    cm = re.search(r"['\"]cost['\"]\s*=>\s*(\d+)", window)
                    if cm:
                        n = int(cm.group(1))
                        if n < 10:
                            severity = "high" if n <= 4 else "medium"
                            reason = (
                                "A bcrypt hash with a trivial cost factor is "
                                "barely better than a fast hash — 2^4 "
                                "iterations fall to brute force on modern "
                                "hardware." if n <= 4 else
                                "A bcrypt hash with a low cost factor is "
                                "cheaper to brute-force than the recommended "
                                "minimum.")
                            out.append(ctx.hit(
                                "CRY007", severity,
                                f"bcrypt cost factor {n} (below the "
                                f"recommended minimum of 10)", i, reason,
                                "Raise the cost: password_hash($pw, "
                                "PASSWORD_BCRYPT, ['cost' => 12])."))
        elif ctx.lang == "cs":
            m = re.search(
                r"\bBCrypt\.HashPassword\s*\(\s*[^,]+,\s*"
                r"(?:workFactor\s*[:=]\s*)?(\d+)", line)
            if m:
                n = int(m.group(1))
                if n < 10:
                    if n <= 4:
                        out.append(ctx.hit(
                            "CRY007", "high",
                            f"bcrypt work factor {n} (below the recommended "
                            f"minimum of 10)", i,
                            "A bcrypt hash with a trivial work factor is "
                            "barely better than a fast hash — 2^4 iterations "
                            "fall to brute force on modern hardware.",
                            "Raise the work factor: "
                            "BCrypt.HashPassword(pw, 12) or higher (OWASP "
                            "recommends at least 10)."))
                    else:
                        out.append(ctx.hit(
                            "CRY007", "medium",
                            f"bcrypt work factor {n} (below the recommended "
                            f"minimum of 10)", i,
                            "A bcrypt hash with a low work factor is cheaper "
                            "to brute-force than the recommended minimum.",
                            "Raise the work factor: "
                            "BCrypt.HashPassword(pw, 12) or higher (OWASP "
                            "recommends at least 10)."))
        elif ctx.lang == "go":
            m = re.search(
                r"\bbcrypt\.GenerateFromPassword\s*\(\s*[^,]+,\s*(\d+)", line)
            if m:
                n = int(m.group(1))
                if n < 10:
                    severity = "high" if n <= 4 else "medium"
                    why = (
                        "A bcrypt hash with a trivial cost factor is "
                        "barely better than a fast hash — 2^4 iterations "
                        "fall to brute force on modern hardware."
                        if n <= 4
                        else "A bcrypt hash with a low cost factor is cheaper "
                        "to brute-force than the recommended minimum."
                    )
                    out.append(ctx.hit(
                        "CRY007", severity,
                        f"bcrypt cost factor {n} (below the recommended "
                        f"minimum of 10)", i, why,
                        "Raise the cost: bcrypt.GenerateFromPassword(pw, 12) "
                        "or higher (OWASP recommends at least 10)."))
        elif ctx.lang == "rb":
            # Ruby's bcrypt gem: BCrypt::Password.create(secret, cost: N).
            # No cost: argument means the gem default (12) and stays
            # silent; a non-numeric cost cannot be judged statically.
            m = re.search(
                r"\bBCrypt::Password\.create\s*\(\s*[^,]+,\s*"
                r"(?:cost\s*:\s*|:cost\s*=>\s*)(\d+)", line)
            if m:
                n = int(m.group(1))
                if n < 10:
                    severity = "high" if n <= 4 else "medium"
                    why = (
                        "A bcrypt hash with a trivial cost factor is "
                        "barely better than a fast hash — 2^4 iterations "
                        "fall to brute force on modern hardware."
                        if n <= 4
                        else "A bcrypt hash with a low cost factor is cheaper "
                        "to brute-force than the recommended minimum."
                    )
                    out.append(ctx.hit(
                        "CRY007", severity,
                        f"bcrypt cost factor {n} (below the recommended "
                        f"minimum of 10)", i, why,
                        "Raise the cost: BCrypt::Password.create(pw, "
                        "cost: 12) or higher (OWASP recommends at least 10)."))
        elif ctx.lang == "rs":
            m = re.search(
                r"\bbcrypt::(?:hash|hash_with_result)\s*\(\s*[^,]+,\s*(\d+)",
                line)
            if m:
                n = int(m.group(1))
                if n < 10:
                    severity = "high" if n <= 4 else "medium"
                    why = (
                        "A bcrypt hash with a trivial cost factor is "
                        "barely better than a fast hash — 2^4 iterations "
                        "fall to brute force on modern hardware."
                        if n <= 4
                        else "A bcrypt hash with a low cost factor is cheaper "
                        "to brute-force than the recommended minimum."
                    )
                    out.append(ctx.hit(
                        "CRY007", severity,
                        f"bcrypt cost factor {n} (below the recommended "
                        f"minimum of 10)", i, why,
                        "Raise the cost: bcrypt::hash(pw, 12) "
                        "or higher (OWASP recommends at least 10)."))
    return out


# --- Post-quantum cryptography (PQC) migration warnings -----------------
# RSA, elliptic-curve, Diffie-Hellman and DSA are broken by Shor's
# algorithm on a cryptographically relevant quantum computer, and
# AES-128 loses half its strength to Grover's algorithm. Data captured
# today can be decrypted later ("harvest now, decrypt later"), so new
# code should plan migration to the NIST post-quantum standards:
# ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205), ideally
# in hybrid form (e.g. X25519 + ML-KEM) during the transition.

_CRY008_PATS = {
    "js": [re.compile(r"generateKeyPair(?:Sync)?\s*\(\s*['\"]rsa['\"]"),
           re.compile(r"\bRSA-(?:OAEP|PSS)\b|\bRSASSA\b")],
    "py": [re.compile(r"\brsa\.generate_private_key\s*\("),
           re.compile(r"\bRSA\.generate\s*\("),
           re.compile(r"\brsa\.newkeys\s*\("),
           re.compile(r"\bPKCS1_(?:v1_5|OAEP)\b")],
    "go": [re.compile(r"\brsa\.(?:GenerateKey|EncryptOAEP|EncryptPKCS1v15|SignPSS|SignPKCS1v15)\b")],
    "php": [re.compile(r"\bOPENSSL_KEYTYPE_RSA\b")],
    "cs": [re.compile(r"\bRSA\.Create\s*\("),
           re.compile(r"\bRSACryptoServiceProvider\b"),
           re.compile(r"\bRSAEncryptionPadding\b")],
    "rb": [re.compile(r"OpenSSL::PKey::RSA\b")],
    "rs": [re.compile(r"\bRsa(?:Private|Public)Key\b"),
           re.compile(r"\brsa::Pkcs1v15")],
}


def rule_CRY008(ctx):
    """RSA key generation/encryption/signing (quantum-vulnerable)."""
    return regex_rule(
        ctx, "CRY008", "medium",
        "RSA is quantum-vulnerable (post-quantum migration)", _CRY008_PATS,
        "Shor's algorithm breaks RSA on a cryptographically relevant "
        "quantum computer; traffic captured today can be decrypted "
        "later (harvest now, decrypt later).",
        "Plan migration to ML-KEM (FIPS 203) for key establishment and "
        "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures, "
        "preferably hybrid (e.g. X25519 + ML-KEM) during transition.")


_CRY009_PATS = {
    "js": [re.compile(r"generateKeyPair(?:Sync)?\s*\(\s*['\"]ec['\"]"),
           re.compile(r"\bcreateECDH\s*\("),
           re.compile(r"['\"]ECDSA['\"]|['\"]ECDH['\"]")],
    "py": [re.compile(r"\bec\.generate_private_key\s*\("),
           re.compile(r"\bECDSA\s*\(|\bECDH\s*\("),
           re.compile(r"\bec\.(?:SECP256R1|SECP384R1|SECP521R1|SECP256K1)\b")],
    "go": [re.compile(r"\becdsa\.GenerateKey\b|\becdh\.(?:P256|P384|P521|X25519)\b"),
           re.compile(r"\belliptic\.(?:P224|P256|P384|P521)\b")],
    "php": [re.compile(r"\bOPENSSL_KEYTYPE_EC\b")],
    "cs": [re.compile(r"\bECDsa\.Create\s*\("),
           re.compile(r"\bECDiffieHellman\.Create\s*\(")],
    "rb": [re.compile(r"OpenSSL::PKey::EC\b")],
    "rs": [re.compile(r"\becdsa::|\bp256::|\bk256::|\bp384::")],
}


def rule_CRY009(ctx):
    """Elliptic-curve crypto ECDH/ECDSA (quantum-vulnerable)."""
    return regex_rule(
        ctx, "CRY009", "medium",
        "Elliptic-curve crypto is quantum-vulnerable (post-quantum "
        "migration)", _CRY009_PATS,
        "Shor's algorithm breaks ECDH and ECDSA on a cryptographically "
        "relevant quantum computer; captured traffic can be decrypted "
        "later (harvest now, decrypt later).",
        "Plan migration to ML-KEM (FIPS 203) for key establishment and "
        "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures, "
        "preferably hybrid (e.g. X25519 + ML-KEM) during transition.")


_CRY010_PATS = {
    "js": [re.compile(r"\bcreateDiffieHellman\s*\("),
           re.compile(r"generateKeyPair(?:Sync)?\s*\(\s*['\"](?:dsa|dh)['\"]")],
    "py": [re.compile(r"\bdh\.generate_parameters\s*\("),
           re.compile(r"\bdsa\.generate_private_key\s*\(")],
    "go": [re.compile(r"\bdsa\.(?:GenerateParameters|GenerateKey)\b")],
    "php": [re.compile(r"\bOPENSSL_KEYTYPE_(?:DH|DSA)\b")],
    "cs": [re.compile(r"\bDSA\.Create\s*\("),
           re.compile(r"\bDSACryptoServiceProvider\b")],
    "rb": [re.compile(r"OpenSSL::PKey::(?:DH|DSA)\b")],
    "rs": [re.compile(r"\bdsa::SigningKey\b|\bDiffieHellman\b")],
}


def rule_CRY010(ctx):
    """Diffie-Hellman / DSA (quantum-vulnerable)."""
    return regex_rule(
        ctx, "CRY010", "medium",
        "Diffie-Hellman/DSA is quantum-vulnerable (post-quantum "
        "migration)", _CRY010_PATS,
        "Shor's algorithm breaks finite-field Diffie-Hellman and DSA "
        "on a cryptographically relevant quantum computer; captured "
        "traffic can be decrypted later (harvest now, decrypt later).",
        "Plan migration to ML-KEM (FIPS 203) for key establishment and "
        "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures, "
        "preferably hybrid (e.g. X25519 + ML-KEM) during transition.")


_CRY011_PATS = {
    lang: [re.compile(r"(?i)\baes[-_ ]?128\b|\bAes128\b")]
    for lang in ("js", "py", "go", "php", "cs", "rb", "rs")
}


def rule_CRY011(ctx):
    """AES-128 (Grover halves its strength; prefer AES-256)."""
    return regex_rule(
        ctx, "CRY011", "medium",
        "AES-128 is quantum-weakened (prefer AES-256)", _CRY011_PATS,
        "Grover's algorithm halves symmetric key strength, so AES-128 "
        "offers only about 64 bits of post-quantum security.",
        "Use AES-256-GCM (or ChaCha20-Poly1305 with a 256-bit key) for "
        "data that must stay confidential in the quantum era.")


_CRY003_PATS = {
    "js": [re.compile(r"createCipher\s*\("), re.compile(r"(?i)['\"]des(-ede3?)?['\"]"),  # loophalt: skip=CRY003
           re.compile(r"(?i)['\"]rc4['\"]")],
    "py": [re.compile(r"(?i)\bDES(\.new|_new)?\s*\("), re.compile(r"(?i)\bARC4\s*\(")],
    "go": [re.compile(r"\bdes\.NewCipher\b"), re.compile(r"\bdes\.NewTripleDESCipher\b"),
           re.compile(r"\brc4\.NewCipher\b")],
    "php": [re.compile(r"(?i)['\"]des(-ede3?)?['\"]"), re.compile(r"MCRYPT_DES\b")],  # loophalt: skip=CRY003
    "cs": [re.compile(r"\bDES\.Create\s*\("), re.compile(r"\bTripleDES\.Create\s*\("),
           re.compile(r"\bDESCryptoServiceProvider\b"),
           re.compile(r"\bTripleDESCryptoServiceProvider\b")],
    "rs": [re.compile(r"\bdes::Des\b"), re.compile(r"\bDes::new\s*\("),
           re.compile(r"\bTdesEde[23]\b"), re.compile(r"\brc4::Rc4\b"),
           re.compile(r"\bRc4::new\s*\(")],
}


def rule_CRY003(ctx):
    """DES / 3DES / RC4 / deprecated ciphers."""
    pats = _CRY003_PATS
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


# Tokens the CRY004 JS lexer can act on. _js_hardcoded_cipher_ivs jumps
# between them instead of walking every character (issue #141: the old
# loop visited each character of a minified line even when the file
# never mentions createCipheriv).
_JS_CIPHER_TOKEN_RE = re.compile(
    r"//|/\*|['\"`]|createCipheriv|[A-Za-z_$][A-Za-z0-9_$]*")


def _js_hardcoded_cipher_ivs(source):
    """Yield (offset, algorithm) for static third arguments to
    createCipheriv calls; algorithm is the call's static first
    argument, or None when it is not a static string."""
    if "createCipheriv" not in source:
        return
    end = len(source)
    i = 0
    while i < end:
        m = _JS_CIPHER_TOKEN_RE.search(source, i)
        if m is None:
            break
        j = m.start()
        tok = m.group(0)
        if tok == "//":
            newline = source.find("\n", j + 2)
            i = end if newline < 0 else newline + 1
            continue
        if tok == "/*":
            close = source.find("*/", j + 2)
            i = end if close < 0 else close + 2
            continue
        if tok in "'\"":
            i = _js_string_end(source, j, end) or end
            continue
        if tok == "`":
            i = _js_template_end(source, j, end) or end
            continue
        if tok == "createCipheriv":
            # a longer identifier (xcreateCipheriv / createCipherivx)
            # is a different token, not a call
            if (j and (source[j - 1].isalnum() or source[j - 1] in "_$")) \
                    or (m.end() < end and (source[m.end()].isalnum()
                                           or source[m.end()] in "_$")):
                i = m.end()
                continue
            open_paren = _js_skip_space_comments(source, m.end(), end)
            if open_paren >= end or source[open_paren] != "(":
                i = m.end()
                continue
            args = _js_call_args(source, open_paren)
            if args and len(args) >= 3:
                arg_start, arg_end = args[2]
                value = _js_static_string(source, arg_start, arg_end)
                if value is not None and len(value) >= 8:
                    algorithm = _js_static_string(source, *args[0])
                    yield j, algorithm
            i = m.end()
            continue
        i = m.end()

# Sentinel for _cry004_cwe: no algorithm was supplied, so the call is
# not a createCipheriv finding and the nearby-lines heuristic applies.
_CRY004_NO_ALGORITHM = object()


def _cry004_cwe(ctx, lineno, line, algorithm=_CRY004_NO_ALGORITHM):
    """Per-finding CWE for CRY004: a hardcoded IV used with GCM is a
    reused nonce (CWE-323), not a predictable CBC IV (CWE-329).
    For a createCipheriv finding, `algorithm` is that call's own
    first argument, so an adjacent call can never override its mode;
    CWE-329 for CBC, CWE-323 for GCM, None (keep the rule default
    CWE-329) when the mode is unknown. Otherwise the mode is read
    from the matched line and its neighbours, since the cipher name
    usually sits on a nearby line; None when no mode is visible."""
    if algorithm is not _CRY004_NO_ALGORITHM:
        if isinstance(algorithm, str):
            mode = algorithm.lower()
            if "gcm" in mode:
                return "CWE-323"
            if "cbc" in mode:
                return "CWE-329"
        return None
    window = ctx.lines[max(0, lineno - 3):lineno + 2]
    if any(re.search(r"(?i)\bgcm\b", ln) for ln in window):
        return "CWE-323"
    return None


# Rust: the RustCrypto `cbc` crate takes the IV as an explicit
# constructor argument — `Encryptor` / `Decryptor::new` (or
# `new_from_slices`), optionally `cbc::`-qualified and with a
# turbofish (`::<Aes128>`). The IV is the second argument, so the
# patterns require a comma before the literal: a byte-string /
# array literal in the FIRST argument is the key, not the IV.
# Fixed-byte forms are `GenericArray::from_slice(b"...")`,
# `b"...".into()`, `[0u8; 16]` repeats and `[1u8, 2u8, ...]`
# element lists. A variable IV, an OsRng / rand IV and a short
# (< 8 byte) literal stay silent, as does a multi-line call (the
# table is per-line, like the other branches). The segment between
# the comma and the literal excludes `)` and `/`, so a literal in
# a trailing comment cannot match.
_CRY004_RS_NEW = (r"(?:cbc::)?(?:Encryptor|Decryptor)"
               r"(?:::<[^>]*>)?::new(?:_from_slices)?\s*\(")


_CRY004_PATS = {
    "js": [re.compile(r"(?i)\biv\s*=\s*['\"][0-9a-fA-F]{16,}['\"]")],
    "py": [re.compile(r"(?i)\biv\s*=\s*[b]?['\"][^'\"]{8,}['\"]")],
    "go": [re.compile(r"(?i)\biv\s*:?=\s*\[\]byte\s*\(\s*\"[^\"]{8,}\"")],
    "php": [re.compile(r"(?i)\$iv\s*=\s*['\"][^'\"]{8,}['\"]")],
    # Ruby: OpenSSL::Cipher#iv= with a fixed string. The setter
    # form (`.iv =`) is required — a bare `iv =` local may never
    # reach a cipher. Double-quoted strings containing `#{...}`
    # interpolation are built at runtime, not hardcoded, so the
    # lookahead excludes them; single-quoted strings never
    # interpolate. `==` comparisons cannot match: after the
    # first `=` the pattern needs a quote, not a second `=`.
    "rb": [re.compile(r"\.iv\s*=\s*'(?:[^'\\]|\\.){8,}'"),
           re.compile(r'\.iv\s*=\s*"(?![^"]*#\{)(?:[^"\\]|\\.){8,}"'),
           re.compile(r"\.iv\s*=\s*%[qQ]\{(?:[^}\\]|\\.){8,}\}")],
    # C#: SymmetricAlgorithm.IV is a settable byte[] property, so
    # a fixed IV arrives as bytes built from a string literal
    # (Encoding.*.GetBytes / Convert.FromBase64String /
    # FromHexString) or as a byte-array / collection-expression
    # literal with fixed elements. The assignment may be a plain
    # `.IV =` or an object-initializer `IV =` after `{` or `,`.
    # Interpolated $"..." strings are built at runtime and
    # cannot match (the quote must follow GetBytes(, optionally
    # verbatim @"), a variable argument cannot match, and `==`
    # comparisons cannot match. An all-zero array is CRY005's
    # case, so the array arms require a non-zero element; a
    # non-zero fixed array is reported by both rules, the same
    # overlap the Python branches already have.
    "cs": [re.compile(r"(?:\.|\{\s*|,\s*)IV\s*=(?!=)\s*[^;]*\.GetBytes\s*\(\s*@?\"(?:[^\"\\]|\\.){8,}\""),
           re.compile(r"(?:\.|\{\s*|,\s*)IV\s*=(?!=)\s*(?:System\.)?Convert\.From(?:Base64|Hex)String\s*\(\s*@?\"(?:[^\"\\]|\\.){8,}\""),
           re.compile(r"(?:\.|\{\s*|,\s*)IV\s*=(?!=)\s*new\s+byte\s*\[\s*\d*\s*\]\s*\{(?=[^}]*\b(?:0[xX]0*[1-9a-fA-F]|0[bB][01]*1|[1-9]\d*)\b)(?:\s*(?:0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)\s*,){7,}\s*(?:0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)\s*,?\s*\}"),  # loophalt: skip=REDOS001
           re.compile(r"(?:\.|\{\s*|,\s*)IV\s*=(?!=)\s*\[(?=[^\]]*\b(?:0[xX]0*[1-9a-fA-F]|0[bB][01]*1|[1-9]\d*)\b)(?:\s*(?:0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)\s*,){7,}\s*(?:0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)\s*,?\s*\]")],  # loophalt: skip=REDOS001
    "rs": [re.compile(_CRY004_RS_NEW + r"[^;]*,[^;)/]*\bb\"(?:[^\"\\]|\\.){8,}\""),  # loophalt: skip=REDOS002
           re.compile(_CRY004_RS_NEW + r"[^;]*,[^;)/]*\[\s*(?:0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)\s*(?:u8\s*)?;\s*\d+\s*\]"),  # loophalt: skip=REDOS002
           re.compile(_CRY004_RS_NEW + r"[^;]*,[^;)/]*\[\s*(?:\s*(?:0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)\s*(?:u8)?\s*,){7,}\s*(?:0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)\s*(?:u8)?\s*\]")],  # loophalt: skip=REDOS001,REDOS002
}


def rule_CRY004(ctx):
    """Hardcoded initialization vector."""
    pats = _CRY004_PATS
    findings = regex_rule(
        ctx, "CRY004", "medium", "Hardcoded IV", pats,
        "Reusing a fixed IV with CBC/GCM leaks plaintext patterns and, for "
        "GCM, can destroy confidentiality entirely.",
        "Generate a fresh random IV per encryption (crypto.randomBytes / "
        "os.urandom / crypto/rand / SecureRandom.random_bytes / "
        "RandomNumberGenerator.GetBytes or aes.GenerateIV()) and store "
        "it with the ciphertext.",
        cwe_cb=_cry004_cwe)
    if ctx.lang == "js":
        source = "\n".join(ctx.lines)
        for offset, algorithm in _js_hardcoded_cipher_ivs(source):
            line = source.count("\n", 0, offset) + 1
            findings.append(ctx.hit(
                "CRY004", "medium", "Hardcoded IV", line,
                "Reusing a fixed IV with CBC/GCM leaks plaintext patterns and, for GCM, can destroy confidentiality entirely.",
                "Generate a fresh random IV per encryption (crypto.randomBytes / os.urandom / crypto/rand / SecureRandom.random_bytes / RandomNumberGenerator.GetBytes or aes.GenerateIV()) and store it with the ciphertext.",
                cwe=_cry004_cwe(ctx, line, ctx.lines[line - 1],
                                algorithm=algorithm)))
    return findings


# ---------------------------------------------------------------------------
# EVAL — dynamic code execution
# ---------------------------------------------------------------------------

def rule_EVAL001(ctx):
    """eval() / exec() / compile() with dynamic input (exec/compile: Python only)."""
    out = []
    # eval() everywhere; exec()/compile() are Python builtins — in JS exec
    # means child_process (CMD001's territory) and PHP has no such builtins.
    sinks = [("eval", r"(?<![\w.])eval")]
    if ctx.lang == "py":
        sinks += [("exec", r"(?<![\w.])exec"),
                  ("compile", r"(?<![\w.])compile")]
    for i, line in enumerate(ctx.lines, 1):
        for name, pat in sinks:
            if not _gated_search(pat + r"\s*\(", line):
                continue
            args = call_args(line, pat)
            if args is None:
                continue
            # compile() executes its FIRST argument; the filename/mode
            # arguments are inert, and a constant pattern string stays clean.
            check = _first_arg(args) if name == "compile" else args
            if is_string_literal(check):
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
    return out


def rule_EVAL006(ctx):
    """Python dynamic import of a user-controlled module name (issue #366)."""
    out = []
    sinks = [
        ("importlib.import_module", r"importlib\s*\.\s*import_module"),
        ("__import__", r"(?<![\w.])__import__"),
    ]
    for i, line in enumerate(ctx.lines, 1):
        for name, pat in sinks:
            if not _gated_search(pat + r"\s*\(", line):
                continue
            args = call_args(line, pat)
            if args is None:
                continue
            first = _first_arg(args)
            if first is None:
                continue
            first = first.strip()
            if not first:
                continue
            if is_string_literal(first) or is_single_string_literal(first):
                continue
            taint_var, taint_src = ctx.flow(first, i)
            dynamic = (
                re.match(r"""f['"]""", first) is not None
                or re.search(r"""['"]\s*%\s*(\(|\w)""", first) is not None
                or ".format(" in first
                or re.search(r"""['"]\s*\+\s*|\+\s*['"]""", first) is not None
                or first in ctx.formatted_at(i)
            )
            if not (dynamic or taint_var or taint_src):
                continue
            out.append(ctx.hit(
                "EVAL006", "critical",
                "Dynamic import of user-controlled module",
                i,
                "importlib.import_module() and __import__() load and execute "
                "an arbitrary module — a user-controlled module name gives "
                "arbitrary code execution.",
                "Never import a user-controlled module name. Use an "
                "allowlist of permitted modules and import only those.",
                taint=_taint_note(taint_var, taint_src, name)))
    return out


def rule_EVAL008(ctx):
    """JS dynamic require / import of a user-controlled module name (issue #370)."""
    out = []
    sinks = [
        ("require", r"(?<![\w.])require"),
        ("import", r"(?<![\w.])import"),
    ]
    for i, line in enumerate(ctx.lines, 1):
        for name, pat in sinks:
            if not re.search(pat + r"\s*\(", line):
                continue
            args = call_args(line, pat)
            if args is None:
                continue
            first = _first_arg(args)
            if first is None:
                continue
            first = first.strip()
            if not first:
                continue
            if is_string_literal(first):
                continue
            # is_single_string_literal() treats a template literal as one
            # literal even when it interpolates ${...}, so an interpolated
            # template must not be skipped here.
            if is_single_string_literal(first) and "${" not in first:
                continue
            taint_var, taint_src = ctx.flow(first, i)
            dynamic = (
                re.search(r"\$\{", first) is not None
                or re.search(r"""['"`]\s*\+\s*|\+\s*['"`]""", first) is not None
                or first in ctx.formatted_at(i)
            )
            if not (dynamic or taint_var or taint_src):
                continue
            out.append(ctx.hit(
                "EVAL008", "critical",
                "Dynamic require / import of user-controlled module",
                i,
                "require() and dynamic import() load and execute an "
                "arbitrary module — a user-controlled module name gives "
                "arbitrary code execution.",
                "Never require or import a user-controlled module name. "
                "Use an allowlist of permitted modules and load only those.",
                taint=_taint_note(taint_var, taint_src, name)))
    return out


# ctypes loads a shared library and runs its initialisers, so a
# user-controlled path is native code execution (issue #723). The
# dynamic-argument test mirrors EVAL006: a bare literal path is fine,
# anything interpolated, concatenated or tainted fires.
_LIB001_SINKS = [
    ("ctypes.CDLL", r"ctypes\s*\.\s*CDLL"),
    ("ctypes.WinDLL", r"ctypes\s*\.\s*WinDLL"),
    ("ctypes.cdll.LoadLibrary",
     r"ctypes\s*\.\s*(?:cdll|windll|oledll)\s*\.\s*LoadLibrary"),
    ("cdll.LoadLibrary", r"(?<![\w.])cdll\s*\.\s*LoadLibrary"),
]


def _lib001_dynamic(first, ctx, lineno):
    """(taint_var, taint_src) for a run-time-chosen library path, else
    (None, None).

    A bare string literal is a fixed path; f-strings, %-formatting,
    .format(), concatenation and a tainted value all mean the path is
    chosen at run time (issue #723).
    """
    if is_string_literal(first) or is_single_string_literal(first):
        return None, None
    taint_var, taint_src = ctx.flow(first, lineno)
    dynamic = (
        re.match(r"""f['"]""", first) is not None
        or re.search(r"""['"]\s*%\s*(\(|\w)""", first) is not None
        or ".format(" in first
        or re.search(r"""['"]\s*\+\s*|\+\s*['"]""", first) is not None
        or first in ctx.formatted_at(lineno)
    )
    if not (dynamic or taint_var or taint_src):
        return None, None
    return taint_var, taint_src



_LIB001_PHP_SINK = re.compile(r"(?<![\w$>:])dl\s*\(")


def _lib001_php(ctx):
    """PHP dl() with a user-controlled extension path (issue #924).

    dl() loads a shared extension at runtime and runs its initialisers,
    so dl($_GET['ext']) is arbitrary native code execution — the PHP
    counterpart of the ctypes shape above. Flags a tainted argument
    (superglobal, or a variable assigned from one) and a dynamically
    built one (concatenation or double-quoted interpolation involving a
    variable), mirroring the Python dynamic-argument test. A literal
    path (dl('gd.so')), a bare variable of unknown origin with no
    taint visible in this file, and method/static/variable-function
    calls ($obj->dl(), Foo::dl(), $dl(...)) stay silent, as do sinks
    named only in a comment or a string.
    """
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _strip_line_comment(line, ("//", "#"))
        matches = list(_LIB001_PHP_SINK.finditer(code))
        if not matches:
            continue
        real_idx = [j for j, m in enumerate(matches)
                    if not _in_string(code, m.start(), "php")]
        if not real_idx:
            continue
        yields = list(_iter_call_args(ctx.lines, i,
                                      r"(?<![\w$>:])dl"))
        for j in real_idx:
            if j >= len(yields):
                continue
            first = _first_arg(yields[j]).strip()
            if not first or _is_constant_payload(first):
                continue
            tainted_here = _php_tainted_asof(ctx.lines, i)
            taint_var, taint_src = _flow_in(first, tainted_here, "php")
            dynamic = (
                # concatenation with a variable: '/usr/lib/' . $name
                re.search(r"\$[A-Za-z_]\w*\s*\.|\.\s*\$[A-Za-z_]",
                          first) is not None
                # double-quoted interpolation: "{$name}.so" / "$name.so"
                or (first.startswith('"')
                    and re.search(r"\$[A-Za-z_{]", first) is not None)
            )
            if not (dynamic or taint_var or taint_src):
                continue
            out.append(ctx.hit(
                "LIB001", "high",
                "Native library loaded from a user-controlled path (PHP)",
                i,
                "dl() loads a shared extension at runtime and runs its "
                "initialisers with the process's privileges — a path "
                "the user controls is arbitrary native code execution, "
                "the same risk class as an unsafe deserializer.",
                "Load only extensions from a fixed, allowlisted set: "
                "resolve the requested name against a hardcoded list "
                "and reject anything else, or load extensions via "
                "php.ini instead of dl().",
                taint=_taint_note(taint_var, taint_src, "dl")))
    return out

# Node counterparts of the ctypes sinks (issue #970): ffi-napi's
# ffi.Library(path, {...}), koffi.load(path) and
# process.dlopen(module, path) load and initialise arbitrary native
# code from the given path. The path is the first argument except for
# process.dlopen, where the module object comes first and the path is
# second. The inline require(...) forms are the same sinks without a
# named binding.
_LIB001_JS_SINKS = [
    ("ffi.Library", r"(?<![\w$.])ffi\s*\.\s*Library", 0),
    ("ffi.Library",
     r"require\s*\(\s*['\"]ffi-napi['\"]\s*\)\s*\.\s*Library", 0),
    ("koffi.load", r"(?<![\w$.])koffi\s*\.\s*load", 0),
    ("koffi.load",
     r"require\s*\(\s*['\"]koffi['\"]\s*\)\s*\.\s*load", 0),
    ("process.dlopen", r"(?<![\w$.])process\s*\.\s*dlopen", 1),
]


def _lib001_js_dynamic(first, ctx, lineno):
    """(taint_var, taint_src) for a run-time-chosen JS library path,
    else (None, None), mirroring _lib001_dynamic for Python.

    A bare string literal (or a concatenation of literals) is a fixed
    path, and a name resolved through an allowlist map
    (ALLOWED_LIBS[req.query.name]) can only yield a hardcoded value,
    so both stay silent. Template interpolation, concatenation with a
    non-literal, a formatted variable and a tainted value all mean
    the path is chosen at run time (issue #970).
    """
    if _fixed_string_expression(first, "js"):
        return None, None
    if is_single_string_literal(first) and "${" not in first:
        return None, None
    if re.fullmatch(r"[A-Za-z_$][\w$]*\s*\[.*\]", first, re.S):
        return None, None  # allowlist-resolved name
    taint_var, taint_src = ctx.flow(first, lineno)
    dynamic = (
        "${" in first
        or re.search(r"""['"`]\s*\+\s*|\+\s*['"`]""", first) is not None
        or first in ctx.formatted_at(lineno)
    )
    if not (dynamic or taint_var or taint_src):
        return None, None
    return taint_var, taint_src


def _lib001_js(ctx):
    out = []
    for i, line in enumerate(ctx.lines, 1):
        for name, pat, arg_index in _LIB001_JS_SINKS:
            if not _gated_search(pat + r"\s*\(", line):
                continue
            for args in call_args_all(line, pat, lang="js"):
                parts = _split_top_level_args(args)
                if len(parts) <= arg_index:
                    continue
                first = parts[arg_index].strip()
                if not first:
                    continue
                taint_var, taint_src = _lib001_js_dynamic(first, ctx, i)
                if taint_var is None and taint_src is None:
                    continue
                out.append(ctx.hit(
                    "LIB001", "high",
                    "Native library loaded from a user-controlled path "
                    "(JavaScript)",
                    i,
                    "ffi.Library() / koffi.load() / process.dlopen() "
                    "load a shared library and run its initialisers "
                    "with the process's privileges — a path the user "
                    "controls is arbitrary native code execution, the "
                    "same risk class as an unsafe deserializer.",
                    "Load only libraries from a fixed, allowlisted "
                    "directory: resolve the requested name against a "
                    "hardcoded list and reject anything else.",
                    taint=_taint_note(taint_var, taint_src, name)))
    return out


def rule_LIB001(ctx):
    """Native library loaded from a user-controlled path (Python/PHP/JS)."""
    if ctx.lang == "php":
        return _lib001_php(ctx)
    if ctx.lang == "js":
        return _lib001_js(ctx)
    out = []
    sinks = list(_LIB001_SINKS)
    # `from ctypes import CDLL` puts the sink in the module namespace,
    # where the qualified patterns above never see it. The bare forms
    # are only added when that import exists, so an unrelated CDLL(...)
    # call in some other code base stays silent.
    if any(re.search(r"from\s+ctypes\s+import\b", line)
           for line in ctx.lines):
        sinks.append(("CDLL", r"(?<![\w.])CDLL"))
        sinks.append(("LoadLibrary", r"(?<![\w.])LoadLibrary"))
    for i, line in enumerate(ctx.lines, 1):
        for name, pat in sinks:
            if not _gated_search(pat + r"\s*\(", line):
                continue
            args = call_args(line, pat)
            if args is None:
                continue
            first = _first_arg(args)
            if first is None:
                continue
            first = first.strip()
            if not first:
                continue
            taint_var, taint_src = _lib001_dynamic(first, ctx, i)
            if taint_var is None and taint_src is None:
                continue
            out.append(ctx.hit(
                "LIB001", "high",
                "Native library loaded from a user-controlled path (Python)",
                i,
                "ctypes.CDLL() / CDLL.LoadLibrary() load a shared library "
                "and run its initialisers with the process's privileges — a "
                "path the user controls is arbitrary native code execution, "
                "the same risk class as an unsafe deserializer.",
                "Load only libraries from a fixed, allowlisted directory: "
                "resolve the requested name against a hardcoded list and "
                "reject anything else.",
                taint=_taint_note(taint_var, taint_src, name)))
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
                m = re.search(r"\b" + name + r"\s*\(", line)  # loophalt: skip=REDOS002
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
# EVAL005 — Node vm module executes user-controlled code (issue #365)
# ---------------------------------------------------------------------------

def rule_EVAL005(ctx):
    """Node vm module executes user-controlled code (JS)."""
    out = []
    sinks = [
        ("runInNewContext", r"\bvm\s*\.\s*runInNewContext"),
        ("runInThisContext", r"\bvm\s*\.\s*runInThisContext"),
        ("runInContext", r"\bvm\s*\.\s*runInContext"),
        ("compileFunction", r"\bvm\s*\.\s*compileFunction"),
    ]
    for i, line in enumerate(ctx.lines, 1):
        for name, pat in sinks:
            if not _gated_search(pat + r"\s*\(", line):
                continue
            args = call_args(line, pat)
            if args is None or not _dynamic_arg(ctx, args, i):
                continue
            first = _first_arg(args)
            taint_var, taint_src = ctx.flow(first, i)
            out.append(ctx.hit(
                "EVAL005", "high", "Node vm module executes user-controlled code", i,
                f"vm.{name}() compiles a string to code and executes "
                "it — the same arbitrary-code-execution risk class "
                "as eval(). A vm context is not a sandbox.",
                "Never pass user-controlled code to the vm module. "
                "Refactor to static functions or a lookup table.",
                taint=_taint_note(taint_var, taint_src, f"vm.{name}()")))
    return out


# ---------------------------------------------------------------------------
# EVAL004 — Ruby eval / instance_eval on dynamic input
# ---------------------------------------------------------------------------

def rule_EVAL004(ctx):
    """Ruby eval() / instance_eval() with dynamic input."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "rb")
        pat = (r"(?:\b[\w]+\.|(?<![\w.]))"
               r"(eval|instance_eval|class_eval|module_eval)\b")
        for m, args in _rb_call_args(ctx, i, pat):
            name = m.group(1)
            # is_string_literal() does not know Ruby #{...}
            # interpolation, so check it first: eval("x + #{y}") is
            # dynamic, not a literal. A single-quoted '#{...}' is
            # literal text, not interpolation. is_single_string_literal
            # (not is_string_literal) is needed here: "a" + x + "b"
            # starts and ends with a quote but is still dynamic.
            if not _rb_interp_present(args) and is_single_string_literal(args):
                continue  # eval("1+1") — smelly but not exploitable
            taint_var, taint_src = ctx.flow(args, i)
            out.append(ctx.hit(
                "EVAL004", "critical", f"{name}() with dynamic input", i,
                f"{name}() runs attacker-controlled strings as code in "
                "the app's context — arbitrary code execution.",
                f"Never {name}() dynamic input. Parse the data instead "
                "of evaluating it.",
                taint=_taint_note(taint_var, taint_src, f"{name}()")))
    return out

# EVAL007 — Ruby require / require_relative / load with user-controlled path
# ---------------------------------------------------------------------------

def rule_EVAL007(ctx):
    """Ruby require() / require_relative() / load() with a user-controlled path."""
    out = []
    # String-literal contents are inert: a call mentioned only inside
    # one ("require plugin") must not fire, while live #{...}
    # interpolation inside a string is code and is kept. Comment
    # stripping comes first, so a commented-out call stays silent.
    stripped = [_rb_strip_literals(_code_line(l, "rb")) for l in ctx.lines]
    for i, line in enumerate(ctx.lines, 1):
        pat = (r"(?:\bKernel\.|(?<![\w.]))"
               r"(require_relative|require|load)\b")
        for m, args in _rb_call_args(ctx, i, pat, stripped):
            name = m.group(1)
            first = _first_arg(args).strip()
            if not first:
                continue
            # is_string_literal() does not know Ruby #{...}
            # interpolation, so check it first: require "lib/#{x}" is
            # dynamic, not a literal. A single-quoted '#{...}' is
            # literal text, not interpolation.
            if _rb_interp_present(first):
                taint_var, taint_src = _rb_interp_flow(ctx, first, i)
                if not (taint_var or taint_src):
                    continue
            elif is_single_string_literal(first):
                continue  # require "json" — a literal path is not a flow
            else:
                taint_var, taint_src = ctx.flow(first, i)
                if not (taint_var or taint_src):
                    continue
            out.append(ctx.hit(
                "EVAL007", "critical", f"{name}() with user-controlled path", i,
                f"{name}() loads and executes the file it is given — a "
                "user-controlled path is arbitrary code execution.",
                f"Never {name}() a user-controlled path. Resolve it "
                "against an allowlist of known files instead.",
                taint=_taint_note(taint_var, taint_src, f"{name}()")))
    return out

# ---------------------------------------------------------------------------
# DISP001 — dynamic dispatch on user-controlled input: Ruby send /
# public_send / __send__ / constantize, PHP call_user_func and variable
# method calls / variables, Python getattr / setattr / __getattribute__ /
# __setattr__ / operator.attrgetter, Go reflect MethodByName, C#
# Type.GetMethod / GetProperty / GetField on a user-controlled name
# ---------------------------------------------------------------------------

def _rb_allowlist_hit(code, name):
    """True if code checks name against an allowlist: `ALLOWED.include?(name)`,
    `name.in?(ALLOWED)` or `case name` (with or without call parens)."""
    tail = r"\b" if re.search(r"\w$", name) else ""
    if re.search(r"include\?\s*\(?\s*" + re.escape(name) + tail, code):
        return True
    if re.search(re.escape(name) + r"\s*\.\s*in\?\s*\(?\s*", code):
        return True
    if re.search(r"^\s*case\s+" + re.escape(name) + tail, code):
        return True
    return False


def _rb_allowlisted(ctx, expr, var, lineno):
    """True if expr (or its tainted variable var) was checked against an
    allowlist before the sink at lineno.

    A guard on an earlier comment-stripped line counts, as does a
    trailing `if`/`unless` modifier on the sink line itself
    (`obj.send(m) if ALLOWED.include?(m)`). A check after the call
    does not count: the name must be validated before it reaches
    the sink.
    """
    names = []
    for n in (var, expr.strip()):
        if n and n not in names:
            names.append(n)
    for j in range(lineno - 1):  # lines strictly before the sink
        code = _code_line(ctx.lines[j], "rb")
        if any(_rb_allowlist_hit(code, name) for name in names):
            return True
    code = _code_line(ctx.lines[lineno - 1], "rb")
    m = re.search(r"\b(?:if|unless)\b(.*)$", code)
    if m and any(_rb_allowlist_hit(m.group(1), name) for name in names):
        return True
    return False


def _disp_flow(ctx, expr, lineno):
    """Taint flow into a DISP001 argument or constantize receiver.

    A direct source in the expression itself (params[:x] in the
    argument) is reported as such, before consulting the tainted
    variables: the sink line's own assignment target
    (`klass = params[:klass].constantize`) shares its name with the
    hash key, and ctx.flow would otherwise report the target as a
    variable flowing into its own assignment. A tainted variable
    with no direct source in the expression falls through to
    ctx.flow as usual.
    """
    stripped = _rb_strip_literals(expr)
    for pat in TAINT_SOURCES["rb"]:
        m = re.search(pat, stripped)
        if m:
            return None, m.group(0)
    return ctx.flow(expr, lineno)


# Go allowlist shapes for DISP001 (issue #716). As with the _GO_ALLOW_*
# patterns, each regex captures generic identifiers and the code
# compares them in Python, so this module does not trip its own
# REDOS002 rule on interpolated patterns.
_GO_DISP_POS_MAP_RE = re.compile(
    r"\bif\b[^{;]{0,80}?(?<![!\w])(\w+)\s*\[\s*(\w+)\s*\]\s*\{")
_GO_DISP_COMMA_OK_RE = re.compile(
    r"(\w+)\s*,\s*ok\s*:?=\s*(\w+)\s*\[\s*(\w+)\s*\]\s*;\s*(!?ok)\b")
_GO_DISP_POS_CONTAINS_RE = re.compile(
    r"\bif\b[^{;]{0,80}?slices\.Contains\s*\(\s*(\w+)\s*,\s*(\w+)\s*\)\s*\{")
_GO_DISP_SWITCH_RE = re.compile(r"^\s*switch\s+(?:[^;{]*;\s*)?(\w+)\s*\{")
_GO_FALLTHROUGH_RE = re.compile(r"\bfallthrough\b")
_GO_DISP_LOOKUP_RE = re.compile(
    r"(?<![\w.])(\w+)\s*(?:,\s*\w+\s*)?:?=\s*(\w+)\s*\[")


def _go_disp_block_end(lines, start, open_col, limit=None):
    """(end_line, end_col, exits) for the { ... } block opening at
    lines[start][open_col] in stripped space — _go_block_end_and_exits
    plus the column of the matching `}`, so a sink on the block's
    closing line can be placed inside or after the block."""
    depth = 0
    exits = False
    started = False
    last = len(lines) - 1 if limit is None else min(limit, len(lines) - 1)
    for j in range(start, last + 1):
        code = _strip_go_strings(_code_line(lines[j], "go"))
        k = open_col if j == start else 0
        while k < len(code):
            ch = code[k]
            if ch == "{":
                depth += 1
                started = True
            elif ch == "}":
                depth -= 1
                if started and depth == 0:
                    return j, k, exits
            elif started and depth == 1 and _GO_EXIT_RE.match(code, k):
                exits = True
            k += 1
    return last, 0, exits


def _go_disp_switch_case_ok(ctx, j, brace, sink_idx, sink_col):
    """True if the switch clause governing the sink is a `case`
    listing only string literals. A sink in `default:`, in a case
    with a non-literal expression, or before any case is not
    constrained by the switch."""
    depth = 0
    clause = None
    fell_through = False
    for jj in range(j, sink_idx + 1):
        code = _strip_go_strings(_code_line(ctx.lines[jj], "go"))
        k = brace if jj == j else 0
        limit = sink_col if jj == sink_idx else len(code)
        while k < limit:
            ch = code[k]
            if ch == "{":
                depth += 1
                k += 1
                continue
            if ch == "}":
                depth -= 1
                k += 1
                continue
            if depth == 1:
                m = _GO_FALLTHROUGH_RE.match(code, k)
                if m:
                    # The next clause also runs for this clause's
                    # values, so its literal header proves nothing.
                    fell_through = True
                    k += len(m.group(0))
                    continue
                m = _GO_CASE_RE.match(code, k)
                if m:
                    colon = code.find(":", m.end())
                    if colon < 0:
                        clause = "other"
                        k = limit
                        continue
                    rest = code[m.end():colon].replace(
                        '""', "").replace(",", "").strip()
                    clause = ("literal" if not rest and not fell_through
                              else "other")
                    fell_through = False
                    k = colon + 1
                    continue
                m = _GO_DEFAULT_RE.match(code, k)
                if m:
                    clause = "default"
                    fell_through = False
                    k += len(m.group(0))
                    continue
            k += 1
    return clause == "literal"


def _go_disp_map_literal_valued(ctx, start, upto, collection):
    """True if `collection` is a map[string]string literal whose keys
    and values are all string literals, with no non-literal entry
    assignment or wholesale reassignment before line `upto` — a name
    read from it can then only be one of the listed literals.

    Only definitions in scope count: package level (brace depth 0)
    or the sink's own function (from `start`). A same-named map in
    an unrelated function proves nothing, and a collection that
    arrives as a function parameter is caller-controlled unless the
    function itself redefines it as a literal map."""
    # Signature text of the sink's function (up to its opening brace).
    sig = []
    for j in range(start, upto):
        code = _strip_go_strings(_code_line(ctx.lines[j], "go"))
        sig.append(code)
        if "{" in code:
            break
    is_param = word_in(" ".join(sig), collection)
    defined = False
    depth = 0
    j = 0
    while j < upto:
        code = _strip_go_strings(_code_line(ctx.lines[j], "go"))
        in_scope = depth == 0 or j >= start
        if in_scope:
            m = re.search(r"(?<![\w.])" + re.escape(collection) +
                          r"\s*:?=\s*map\[string\]string\s*\{", code)
            if m:
                # Collect the literal body up to its matching `}`.
                d = 1
                body = []
                k = m.end()
                jj = j
                while jj < upto and d > 0:
                    seg = code[k:] if jj == j else _strip_go_strings(
                        _code_line(ctx.lines[jj], "go"))
                    for ch in seg:
                        if ch == "{":
                            d += 1
                        elif ch == "}":
                            d -= 1
                            if d == 0:
                                break
                        body.append(ch)
                    jj += 1
                    k = 0
                rest = "".join(body).replace('""', "").replace(
                    ",", "").replace(":", "").strip()
                if rest:
                    return False
                defined = True
                for t in range(j, jj):
                    depth += _strip_go_strings(
                        _code_line(ctx.lines[t], "go")).count("{")
                    depth -= _strip_go_strings(
                        _code_line(ctx.lines[t], "go")).count("}")
                j = jj
                continue
            # Entry assignment: the stored value must itself be a literal.
            m = re.search(r"(?<![\w.])" + re.escape(collection) +
                          r"\s*\[[^\]]*\]\s*=(?!=)\s*(.+)$", code)
            if m:
                if m.group(1).strip().rstrip(";").strip() != '""':
                    return False
                depth += code.count("{") - code.count("}")
                j += 1
                continue
            # Wholesale reassignment from anything but a literal map.
            if re.search(r"(?<![\w.])" + re.escape(collection) +
                         r"\s*:?=(?!=)", code):
                return False
        depth += code.count("{") - code.count("}")
        j += 1
    if is_param and not defined:
        return False
    return defined


def _go_disp_collection_user_built(ctx, start, upto, collection,
                                   tainted_vars):
    """True if `collection` is populated from user input before line
    `upto` — an entry write or wholesale build whose key or value
    carries a taint source or a tainted variable. Such a collection
    is no allowlist: the attacker picks its keys (issue #716)."""
    sources = TAINT_SOURCES["go"]
    for j in range(start, upto):
        code = _strip_go_strings(_code_line(ctx.lines[j], "go"))
        if collection not in code:
            continue
        for stmt in code.split(";"):
            m = re.search(r"(?<![\w.])" + re.escape(collection) +
                          r"\s*\[([^\]]*)\]\s*=(?!=)\s*(.+)$", stmt)
            exprs = []
            if m:
                exprs = [m.group(1), m.group(2)]
            else:
                m = re.search(r"(?<![\w.])" + re.escape(collection) +
                              r"\s*:?=(?!=)\s*(.+)$", stmt)
                if m:
                    exprs = [m.group(1)]
                else:
                    m = re.search(r"\bappend\s*\(\s*" +
                                  re.escape(collection) +
                                  r"\s*,\s*(.+)\)\s*$", stmt)
                    if m:
                        exprs = [m.group(1)]
            for expr in exprs:
                if any(re.search(p, expr) for p in sources):
                    return True
                if any(word_in(expr, v) for v in tainted_vars):
                    return True
    return False


def _go_disp_allowlisted(ctx, var, lineno, sink_col):
    """True if `var` was checked against an allowlist before the
    MethodByName sink at lineno (issue #716).

    Recognised validations, all in the sink's own function and all
    voided by a reassignment of `var` between the check and the sink
    (including one on the sink's own line before the call):
    - exit guards at the function's top level (a guard nested in
      another conditional may never run, so it proves nothing):
      `if !allowed[var] { return }`, the comma-ok
      `if _, ok := allowed[var]; !ok { return }` (including the
      value-variable form `name, ok := allowed[key]` when the sink
      dispatches `name`), and `if !slices.Contains(allowed, var)`;
    - enclosing positive guards: the sink inside
      `if allowed[var] { ... }`, `if _, ok := allowed[var]; ok`,
      or `if slices.Contains(allowed, var) { ... }`;
    - a switch over `var` whose default exits (sink after the
      switch, switch at the function's top level) or whose
      governing case lists only string literals and is not reached
      by fallthrough (sink inside the case);
    - `var` read from a map[string]string literal with only literal
      values, so it can only be one of the listed names.
    A sink inside a rejection branch, a guard after the sink, an
    `||` conjunct on a positive guard, or an allowlist collection
    built from user input never counts."""
    sink_idx = lineno - 1
    start = 0
    for j in range(sink_idx - 1, -1, -1):
        if _GO_FUNC_RE.search(
                _strip_go_strings(_code_line(ctx.lines[j], "go"))):
            start = j
            break
    func_end = _go_func_end(ctx.lines, start)
    tainted_vars = ctx.taint_asof(lineno)

    codes = {}

    def code_at(j):
        if j not in codes:
            codes[j] = _strip_go_strings(_code_line(ctx.lines[j], "go"))
        return codes[j]

    # Brace depth before each line of the function, so a guard's
    # nesting level is known: depth 1 is the function body itself.
    depth_before = {}
    depth = 0
    for j in range(start, sink_idx + 1):
        depth_before[j] = depth
        code = code_at(j)
        depth += code.count("{") - code.count("}")

    def guard_depth(j, col):
        code = code_at(j)
        return (depth_before[j] + code[:col].count("{")
                - code[:col].count("}"))

    def stmt_reassigns(text, name):
        for stmt in text.split(";"):
            m = _GO_ASSIGN_OP_RE.search(stmt)
            if m and word_in(stmt[:m.start()], name):
                return True
            for op in ("++", "--"):
                idx = stmt.find(op)
                if idx >= 0 and word_in(stmt[:idx], name):
                    return True
        return False

    reassigned_lines = {k for k in range(start, sink_idx)
                        if _go_reassigned(ctx.lines[k], var)}

    def reassigned_between(a, guard_col):
        if stmt_reassigns(code_at(a)[guard_col:], var):
            return True
        if any(k in reassigned_lines for k in range(a + 1, sink_idx)):
            return True
        return stmt_reassigns(code_at(sink_idx)[:sink_col], var)

    block_cache = {}

    def block_end(j, brace):
        if (j, brace) not in block_cache:
            block_cache[(j, brace)] = _go_disp_block_end(
                ctx.lines, j, brace, func_end)
        return block_cache[(j, brace)]

    def after_block(j, brace):
        end_line, end_col, exits = block_end(j, brace)
        return exits and (sink_idx > end_line or
                          (sink_idx == end_line and sink_col > end_col))

    def inside_block(j, brace):
        end_line, end_col, _exits = block_end(j, brace)
        return (sink_idx > j or sink_col > brace) and (
            sink_idx < end_line or
            (sink_idx == end_line and sink_col <= end_col))

    def collection_bad(j, collection, key):
        return (_go_collection_tainted(ctx.lines, start, j, collection,
                                       key)
                or _go_disp_collection_user_built(
                    ctx, start, j, collection, tainted_vars))

    for j in range(start, sink_idx + 1):
        code = code_at(j)
        # Exit guard: if !allowed[var] { ... exits ... }
        m = _GO_ALLOW_MAP_RE.search(code)
        if m and m.group(2) == var:
            brace = code.find("{", m.end())
            hdr = code[:brace] if brace >= 0 else ""
            m_if = re.search(r"\bif\b", hdr)
            if (brace >= 0 and guard_depth(j, m.start()) == 1
                    and after_block(j, brace)
                    and not (m_if and "&&" in hdr[m_if.start():])
                    and not collection_bad(j, m.group(1), var)
                    and not reassigned_between(j, brace)):
                return True
        # Comma-ok: name, ok := allowed[key]; !ok { exits } validates
        # both the key and the looked-up name; ; ok { sink } validates
        # both inside the block.
        m = _GO_DISP_COMMA_OK_RE.search(code)
        if m and re.search(r"\bif\b", code[:m.start()]):
            value_var, collection, key, ok_form = m.groups()
            if var in (value_var, key):
                brace = code.find("{", m.end())
                if brace >= 0 and not collection_bad(j, collection, key) \
                        and not reassigned_between(j, brace):
                    if ok_form == "!ok" and after_block(j, brace):
                        hdr = code[:brace]
                        m_if = re.search(r"\bif\b", hdr)
                        if (guard_depth(j, m.start()) == 1
                                and not (m_if
                                         and "&&" in hdr[m_if.start():])):
                            return True
                    if ok_form == "ok" and inside_block(j, brace):
                        if "||" not in code[m.start():brace]:
                            return True
        # Exit guard: if !slices.Contains(allowed, var) { exits }
        m = _GO_ALLOW_CONTAINS_RE.search(code)
        if m and m.group(2) == var:
            brace = code.find("{", m.end())
            hdr = code[:brace] if brace >= 0 else ""
            m_if = re.search(r"\bif\b", hdr)
            if (brace >= 0 and guard_depth(j, m.start()) == 1
                    and after_block(j, brace)
                    and not (m_if and "&&" in hdr[m_if.start():])
                    and not collection_bad(j, m.group(1), var)
                    and not reassigned_between(j, brace)):
                return True
        # Enclosing positive guard: if allowed[var] { sink }
        m = _GO_DISP_POS_MAP_RE.search(code)
        if m and m.group(2) == var:
            segment = code[m.start():m.start(1)]
            brace = m.end() - 1
            if ("!" not in segment and "||" not in code[m.start():brace]
                    and inside_block(j, brace)
                    and not collection_bad(j, m.group(1), var)
                    and not reassigned_between(j, brace)):
                return True
        # Enclosing positive guard: if slices.Contains(allowed, var)
        m = _GO_DISP_POS_CONTAINS_RE.search(code)
        if m and m.group(2) == var:
            segment = code[m.start():m.start(1)]
            brace = m.end() - 1
            if ("!" not in segment and "||" not in code[m.start():brace]
                    and inside_block(j, brace)
                    and not collection_bad(j, m.group(1), var)
                    and not reassigned_between(j, brace)):
                return True
        # Switch over var.
        m = _GO_DISP_SWITCH_RE.search(code)
        if m and m.group(1) == var:
            brace = m.end() - 1
            if not reassigned_between(j, brace):
                if inside_block(j, brace):
                    if _go_disp_switch_case_ok(
                            ctx, j, brace, sink_idx, sink_col):
                        return True
                elif (guard_depth(j, m.start()) == 1
                        and _go_switch_has_exiting_default(
                            ctx.lines, j, brace, func_end)):
                    return True
    # Name read from a literal-valued map: var := allowed[key].
    for j in range(start, sink_idx):
        code = code_at(j)
        m = _GO_DISP_LOOKUP_RE.search(code)
        if m and m.group(1) == var:
            if (not reassigned_between(j, m.end())
                    and _go_disp_map_literal_valued(
                        ctx, start, sink_idx, m.group(2))):
                return True
    return False


def _cs_paren_text(code, open_pos):
    """(text, end) for the (...) starting at code[open_pos] == '('.

    end is the index just after the matching ')', or None when the
    parens never balance on this line — a condition split over lines
    is not recognised as a guard, so the sink then fires, as with the
    Go branch's single-line guards."""
    depth = 0
    j = open_pos
    while j < len(code):
        ch = code[j]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return code[open_pos + 1:j], j + 1
        j += 1
    return None, None


def _cs_disp_negated(cond, m):
    """True if the guard match m in cond is negated: `!`-prefixed
    (allowing an opening paren, as in `!(allowed.Contains(name))`)
    or compared `== false` / `!= true`."""
    if re.search(r"!\s*\(?\s*$", cond[:m.start()]):
        return True
    return re.match(r"\s*(?:==\s*false|!=\s*true)\b",
                    cond[m.end():]) is not None


def _cs_disp_condition_guards(cond, lineno, ctx):
    """[(var, negated)] validated by an `if` condition (C# DISP001).

    Recognised validations, all on the condition line itself:
    `collection.Contains(var)` / `.ContainsKey(var)` /
    `.TryGetValue(var, ...)` and `Array.IndexOf(collection, var)`,
    plus `var == "literal"` / `"literal" == var` / `var is "literal"`
    (literals are blanked to `""` by _strip_strings before this runs).
    A collection built from user input is no allowlist, so a tainted
    collection voids the guard. `||` between positive checks weakens
    them (either may hold) and `&&` between negated checks weakens
    those (either may fail), so such guards do not count — mirroring
    the Go branch's `||` / `&&` rules (issue #716).
    """
    found = []  # (var, negated, collection or None)
    for m in re.finditer(
            r"(\w+)\s*\.\s*(?:Contains|ContainsKey|TryGetValue)\s*\(\s*"
            r"([A-Za-z_]\w*)", cond):
        found.append((m.group(2), _cs_disp_negated(cond, m), m.group(1)))
    for m in re.finditer(
            r"Array\s*\.\s*IndexOf\s*\(\s*(\w+)\s*,\s*([A-Za-z_]\w*)",
            cond):
        found.append((m.group(2), _cs_disp_negated(cond, m), m.group(1)))
    for m in re.finditer(r"([A-Za-z_]\w*)\s*==\s*\"\"", cond):
        found.append((m.group(1), _cs_disp_negated(cond, m), None))
    for m in re.finditer(r"\"\"\s*==\s*([A-Za-z_]\w*)", cond):
        found.append((m.group(1), _cs_disp_negated(cond, m), None))
    for m in re.finditer(r"([A-Za-z_]\w*)\s+is\s+\"\"", cond):
        found.append((m.group(1), _cs_disp_negated(cond, m), None))
    if not found:
        return []
    has_or = "||" in cond
    has_and = "&&" in cond
    tainted = ctx.taint_asof(lineno)
    out = []
    for var, negated, collection in found:
        if not negated and has_or:
            continue
        if negated and has_and:
            continue
        if collection is not None and collection in tainted:
            continue
        out.append((var, negated))
    return out


# Tokens the C# guard scan walks, in the same single-pass style as
# _dbg001_cs: if/else/switch, case/default clauses, braces, statement
# ends, exits, and assignments (a reassignment voids a guard on the
# old value). The assignment alternatives also match `+=` / `-=` /
# `++` / `--`; `==` and `=>` are excluded by the lookahead.
_CS_DISP_TOKEN = re.compile(
    r"\bif\s*\(|\belse\b|\bswitch\s*\(|\bcase\b[^:]*:|\bdefault\s*:"
    r"|[{};]|\b(?:return|throw|continue|break)\b"
    r"|(?<![\w.])([A-Za-z_]\w*)\s*(?:=(?![=>])|\+=|-=)"
    r"|(?<![\w.])([A-Za-z_]\w*)\s*(?:\+\+|--)"
    r"|(?:\+\+|--)\s*([A-Za-z_]\w*)")


def _cs_disp_guard_snapshots(ctx):
    """Per-line guard snapshots for DISP001's C# branch.

    Returns [(guarded, switch_var, switch_literal)] per line index:
    guarded is the set of variable names validated against an
    allowlist at the start of the line (enclosing positive guards and
    exit guards already passed in the current block); switch_var is
    the variable of the innermost enclosing `switch` statement and
    switch_literal is True when the sink would run under a `case`
    listing only string literals.

    One forward pass with a brace stack, as in _dbg001_cs: an
    `if (guard) { ... }` block guards its body, an `if (!guard)` block
    that exits at its top level guards the rest of the enclosing
    block (brace-less `if (!guard) return;` too), and the `else` of a
    negated guard is guarded for that variable. A reassignment of a
    variable voids its guards from that point on. A brace-less
    positive guard on the previous line is covered by the sink check;
    a brace-less `else` body is not tracked.
    """
    n = len(ctx.lines)
    snaps = [None] * n
    # One frame per open `{` block. guarded: vars validated for the
    # rest of this block. switch_var / switch_clause: the switch this
    # block belongs to and its current case clause ("literal" /
    # "other" / None). if_neg: vars whose negated check guards the
    # code after this if-block, when if_exits.
    stack = [{"guarded": set(), "switch_var": None,
              "switch_clause": None, "if_neg": [], "if_exits": False,
              "is_if": False}]
    pending = []          # [(var, negated)] of an if awaiting its body
    pending_is_if = False
    pending_switch = None  # var of a switch awaiting its body
    pending_else = []     # vars guarded by an else of a negated if
    last_if_neg = []      # negated vars of the if-block just closed
    for i, raw in enumerate(ctx.lines):
        code = _strip_strings(_code_line(raw, "cs"))
        guarded = set()
        for fr in stack:
            guarded |= fr["guarded"]
        sw_var, sw_lit = None, False
        for fr in reversed(stack):
            if fr["switch_var"] is not None:
                sw_var = fr["switch_var"]
                sw_lit = fr["switch_clause"] == "literal"
                break
        snaps[i] = (guarded, sw_var, sw_lit)
        pos = 0
        paren_depth = 0
        prev_end = 0
        while True:
            m = _CS_DISP_TOKEN.search(code, pos)
            if not m:
                break
            seg = code[prev_end:m.end()]
            paren_depth += seg.count("(") - seg.count(")")
            tok = m.group(0)
            pos = m.end()
            prev_end = m.end()
            if tok.startswith("if") and tok[2:3] in (" ", "\t", "("):
                cond, _end = _cs_paren_text(code, m.end() - 1)
                guards = (_cs_disp_condition_guards(cond, i + 1, ctx)
                          if cond is not None else [])
                if pending_is_if:
                    # Nested brace-less if: both conditions must hold
                    # for the body to run, so both guard it.
                    pending = pending + guards
                else:
                    pending = guards
                pending_is_if = True
                if pending_else:
                    pending = pending + [(v, False)
                                         for v in pending_else]
                    pending_else = []
                pending_switch = None
            elif tok == "else":
                pending_else = list(last_if_neg)
                last_if_neg = []
                pending = []
                pending_is_if = False
            elif tok.startswith("switch") and tok[6:7] in (" ", "\t", "("):
                cond, _end = _cs_paren_text(code, m.end() - 1)
                pending_switch = None
                if cond is not None:
                    c = cond.strip()
                    if re.fullmatch(r"[A-Za-z_]\w*", c):
                        pending_switch = c
                pending = []
                pending_is_if = False
            elif tok == "{":
                frame = {"guarded": set(), "switch_var": None,
                         "switch_clause": None, "if_neg": [],
                         "if_exits": False, "is_if": False}
                if pending_is_if:
                    frame["is_if"] = True
                    for var, neg in pending:
                        if neg:
                            frame["if_neg"].append(var)
                        else:
                            frame["guarded"].add(var)
                if pending_else:
                    frame["guarded"] |= set(pending_else)
                if pending_switch is not None:
                    frame["switch_var"] = pending_switch
                stack.append(frame)
                pending = []
                pending_is_if = False
                pending_switch = None
                pending_else = []
            elif tok == "}":
                if len(stack) > 1:
                    frame = stack.pop()
                    if frame["is_if"]:
                        last_if_neg = list(frame["if_neg"])
                        if frame["if_neg"] and frame["if_exits"]:
                            stack[-1]["guarded"] |= set(frame["if_neg"])
                pending = []
                pending_is_if = False
                pending_switch = None
                pending_else = []
            elif tok == ";":
                if paren_depth == 0:
                    # A brace-less statement ended (a `;` inside a
                    # for-header does not end the guarded statement).
                    pending = []
                    pending_is_if = False
                    pending_switch = None
                    pending_else = []
            elif tok.startswith("case") and (
                    len(tok) == 4 or not (tok[4].isalnum()
                                          or tok[4] == "_")):
                frame = stack[-1]
                if frame["switch_var"] is not None:
                    header = tok[len("case"):].rstrip(":").strip()
                    header = re.split(r"\bwhen\b", header)[0]
                    rest = header.replace('""', "").replace(",", "")
                    frame["switch_clause"] = (
                        "literal" if not rest.strip() else "other")
            elif tok.startswith("default") and (
                    len(tok) == 7 or not (tok[7].isalnum()
                                          or tok[7] == "_")):
                frame = stack[-1]
                if frame["switch_var"] is not None:
                    frame["switch_clause"] = "other"
            elif tok in ("return", "throw", "continue", "break"):
                if pending_is_if:
                    # Brace-less exit guard: `if (!guard) return;`
                    # guards the rest of the enclosing block.
                    for var, neg in pending:
                        if neg:
                            stack[-1]["guarded"].add(var)
                    pending = []
                    pending_is_if = False
                elif stack[-1]["is_if"]:
                    stack[-1]["if_exits"] = True
            else:  # an assignment (or ++ / --) to a variable
                var = next(g for g in m.groups() if g)
                for fr in stack:
                    fr["guarded"].discard(var)
                    if fr["switch_var"] == var:
                        fr["switch_clause"] = "other"
    return snaps


def _cs_last_reassign(text, var):
    """Start index of the last reassignment of var in text, or -1."""
    last = -1
    pat = re.compile(
        r"(?<![\w.])" + re.escape(var) +
        r"\s*(?:=(?![=>])|\+=|-=|\+\+|--)"
        r"|(?:\+\+|--)\s*" + re.escape(var) + r"(?![\w])")
    for m in pat.finditer(text):
        last = m.start()
    return last


def _cs_disp_prefix_guarded(ctx, prefix, var, lineno):
    """Start index of the last same-line guard validating var, or -1.

    An `if (...)` before the sink whose condition checks var against
    an allowlist, or a `switch (var)` with a literal `case` before
    the sink — the brace-less / same-line counterparts of the
    snapshot guards."""
    last = -1
    for m in re.finditer(r"\bif\s*\(", prefix):
        cond, _end = _cs_paren_text(prefix, m.end() - 1)
        if cond is None:
            continue
        guards = _cs_disp_condition_guards(cond, lineno, ctx)
        if any(v == var and not neg for v, neg in guards):
            last = m.start()
    for m in re.finditer(r"\bswitch\s*\(", prefix):
        cond, _end = _cs_paren_text(prefix, m.end() - 1)
        if cond is None or cond.strip() != var:
            continue
        rest = prefix[m.end():]
        cases = list(re.finditer(r"\bcase\b([^:]*):|\bdefault\s*:",
                                 rest))
        if not cases:
            continue
        last_case = cases[-1]
        if last_case.group(0).startswith("default"):
            continue
        header = re.split(r"\bwhen\b", last_case.group(1))[0]
        if not header.replace('""', "").replace(",", "").strip():
            last = m.end() + last_case.start()
    return last


def _cs_disp_allowlisted(ctx, snapshots, var, lineno, sink_col):
    """True if var was checked against an allowlist before the
    GetMethod / GetProperty / GetField sink at lineno (issue #846).

    The snapshot guards (enclosing positive guards, exit guards, the
    else of a negated guard, literal switch cases) cover guards on
    earlier lines; same-line guards and a brace-less guard on the
    previous line are checked here. A reassignment of var between
    the guard and the sink voids the guard, including one on the
    sink's own line before the call."""
    guarded, sw_var, sw_lit = snapshots[lineno - 1]
    line = _strip_strings(_code_line(ctx.lines[lineno - 1], "cs"))
    prefix = line[:sink_col]
    reassign = _cs_last_reassign(prefix, var)
    guard_pos = _cs_disp_prefix_guarded(ctx, prefix, var, lineno)
    if guard_pos > reassign:
        return True
    if reassign >= 0:
        return False
    if var in guarded:
        return True
    if sw_var == var and sw_lit:
        return True
    # Brace-less guard on the previous line: `if (guard)` with no
    # `{` or statement after it guards the next statement, which is
    # this sink when it is the first statement on its line.
    if lineno >= 2 and ";" not in prefix:
        prev = _strip_strings(_code_line(ctx.lines[lineno - 2], "cs"))
        m = re.search(r"\bif\s*\(", prev)
        if m:
            cond, end = _cs_paren_text(prev, m.end() - 1)
            if cond is not None and end is not None \
                    and not prev[end:].strip():
                guards = _cs_disp_condition_guards(cond, lineno - 1, ctx)
                if any(v == var and not neg for v, neg in guards):
                    return True
    return False


def _cs_disp_set_after(ctx, i, sink_m):
    """True if a GetProperty/GetField result is used for a set.

    A chained `.SetValue(` right after the call counts, as does a
    `.SetValue(` on the variable the call's result was assigned to,
    on a later line in the same block. A read (GetValue) or an unused
    result is inert metadata, not a dispatch write."""
    stripped = [_strip_strings(_code_line(l, "cs")) for l in ctx.lines]
    text = "\n".join(stripped[i - 1:])
    # The sink match ends just after its opening paren, at the same
    # offset in the joined text: find the matching close paren.
    depth = 1
    j = sink_m.end()
    end = None
    while j < len(text):
        ch = text[j]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                end = j
                break
        j += 1
    if end is not None and re.match(r"\s*\.\s*SetValue\s*\(",
                                    text[end + 1:]):
        return True
    # Assigned variable: the last `var =` before the sink on its line.
    prefix = stripped[i - 1][:sink_m.start()]
    assigns = list(re.finditer(
        r"(?<![\w.])([A-Za-z_]\w*)\s*=(?![=>])", prefix))
    if not assigns:
        return False
    var = assigns[-1].group(1)
    set_re = re.compile(r"(?<![\w.])" + re.escape(var) +
                        r"\s*\.\s*SetValue\s*\(")
    reassign_re = re.compile(r"(?<![\w.])" + re.escape(var) +
                             r"\s*=(?![=>])")
    # Later lines in the same block: stop when the block closes. On a
    # line holding both, a reassignment before the SetValue wins — the
    # SetValue then acts on the new value, not the call's result.
    depth = 0
    for k in range(i, len(stripped)):
        code = stripped[k]
        set_m = set_re.search(code)
        reassign_m = reassign_re.search(code)
        if set_m and (reassign_m is None
                      or set_m.start() < reassign_m.start()):
            return True
        if reassign_m:
            return False
        depth += code.count("{") - code.count("}")
        if depth < 0:
            return False
    return False


def rule_DISP001(ctx):
    """Dynamic dispatch on user-controlled input. Ruby: send /
    public_send / __send__ with a tainted method name, and
    String#constantize on a tainted class name. PHP: call_user_func /
    call_user_func_array with a tainted callable, variable method calls
    ($obj->$method()), and variable variables ($$var / ${$var}).
    Python: getattr / setattr with a tainted attribute name, plus
    obj.__getattribute__ / obj.__setattr__ and operator.attrgetter.
    Go: reflect MethodByName with a tainted method name. C#:
    Type.GetMethod with a tainted method name, and GetProperty /
    GetField with a tainted name used for a set."""
    if ctx.lang == "py":
        out = []
        # getattr(obj, name[, default]) / setattr(obj, name, value): the
        # attribute NAME is the second argument; the object and the value
        # are inert. obj.__getattribute__(name) /
        # obj.__setattr__(name, value) take the name first, and
        # operator.attrgetter(name, ...) takes one name per argument.
        # call_args_all skips matches inside strings and # comments
        # (issue #386), so a sink named only in either stays silent.
        sinks = [
            ("getattr", r"(?<![\w.])getattr", 1, False),
            ("setattr", r"(?<![\w.])setattr", 1, False),
            ("__getattribute__", r"\.__getattribute__", 0, False),
            ("__setattr__", r"\.__setattr__", 0, False),
        ]
        if _py_imports_module(ctx.lines, "operator"):
            sinks.append(
                ("operator.attrgetter",
                 r"(?<![\w.])operator\s*\.\s*attrgetter", 0, True))
        for name, pat, name_idx, all_args in sinks:
            for i, line in enumerate(ctx.lines, 1):
                for args in call_args_all(line, pat, lang="py"):
                    parts = _split_top_level_args(args)
                    names = parts if all_args else (
                        [parts[name_idx]] if len(parts) > name_idx else [])
                    for first in names:
                        first = first.strip()
                        if not first:
                            continue
                        # Literal attribute names are safe, as literal
                        # method names are in the Ruby branch — and the
                        # check must come first, since a literal naming a
                        # tainted variable ("method") is inert text, not a
                        # reference to that variable. A dynamically built
                        # name (f-string, %, .format, concatenation) is
                        # caught by ctx.flow whenever user input flows
                        # into it, tainted variable or direct source
                        # alike — the taint engine tracks formatted
                        # assignments, so no separate dynamic check is
                        # needed, and a name built only from constants
                        # stays silent.
                        if (is_string_literal(first)
                                or is_single_string_literal(first)):
                            continue
                        taint_var, taint_src = ctx.flow(first, i)
                        if taint_var is None and taint_src is None:
                            continue
                        out.append(ctx.hit(
                            "DISP001", "high",
                            f"{name}() with user-controlled attribute name",
                            i,
                            f"{name}() turns a string into an attribute "
                            "lookup, so a user-controlled attribute name "
                            "hands the attacker every attribute on the "
                            "object — including private and dunder ones.",
                            "Only dispatch attribute names from an "
                            "allowlist, or map the input to a fixed set "
                            "of attributes.",
                            taint=_taint_note(taint_var, taint_src,
                                             f"{name}()")))
        return out
    if ctx.lang == "go":
        out = []
        for i, line in enumerate(ctx.lines, 1):
            code = _code_line(line, "go")
            stripped = _strip_go_strings(code)
            sink_matches = list(re.finditer(r"\.MethodByName\s*\(",
                                            stripped))
            if not sink_matches:
                continue
            # Pair each real (not in a string or comment) call with
            # its argument text: _iter_call_args yields arguments for
            # every raw match on the line in order, so keep the
            # indices whose match is code.
            raw_matches = list(re.finditer(r"\.MethodByName\s*\(", line))
            real_idx = [k for k, m in enumerate(raw_matches)
                        if m.start() < len(code)
                        and not _in_string(code, m.start(), "go")]
            args_list = list(_iter_call_args(ctx.lines, i,
                                             r"\.MethodByName"))
            for sink_m, k in zip(sink_matches, real_idx):
                if k >= len(args_list):
                    continue
                first = _first_arg(args_list[k]).strip()
                if not first or is_single_string_literal(first):
                    continue
                taint_var, taint_src = ctx.flow(first, i)
                if taint_var is None and taint_src is None:
                    continue
                tainted_vars = [v for v in ctx.taint_asof(i)
                                if word_in(first, v)]
                direct = any(re.search(p, _strip_go_strings(first))
                             for p in TAINT_SOURCES["go"])
                if (not direct and tainted_vars and all(
                        _go_disp_allowlisted(ctx, v, i, sink_m.start())
                        for v in tainted_vars)):
                    # Every tainted name in the argument was checked
                    # against an allowlist before the sink, so it can
                    # only be one of the listed method names. A taint
                    # source written inline in the call was never
                    # checked and keeps the finding.
                    continue
                out.append(ctx.hit(
                    "DISP001", "high",
                    "MethodByName() with user-controlled method name", i,
                    "reflect MethodByName turns a string into a method "
                    "call, so a user-controlled method name hands the "
                    "attacker every exported method on the value — "
                    "including destructive ones.",
                    "Only dispatch method names from an allowlist, or "
                    "map the input to a fixed set of methods with a "
                    "switch or a map lookup.",
                    taint=_taint_note(taint_var, taint_src,
                                     "MethodByName()")))
        return out
    if ctx.lang == "php":
        out = []
        for i, line in enumerate(ctx.lines, 1):
            # Comment stripping comes first, so a sink named only in a
            # comment stays silent.
            code = _strip_line_comment(line, ("//", "#"))
            # call_user_func / call_user_func_array with a tainted
            # callable. A literal callable ('strtolower',
            # "Class::method") is safe; a tainted variable, a direct
            # superglobal, a concatenation with user input, or an array
            # callable holding a tainted method name is not.
            # Method/static calls ($obj->call_user_func(),
            # Foo::call_user_func()) are not the global function and
            # are skipped by the lookbehind, as in EVAL003.
            cuf = [m for m in re.finditer(
                r"(?<![\w>:])call_user_func(?:_array)?\s*\(", code)
                if not _in_string(code, m.start(), "php")]
            if cuf:
                for args in _iter_call_args(
                        ctx.lines, i,
                        r"(?<![\w>:])call_user_func(?:_array)?"):
                    parts = _split_top_level_args(args)
                    first = parts[0].strip() if parts else ""
                    if not first or _is_constant_payload(first):
                        continue
                    tainted_here = _php_tainted_asof(ctx.lines, i)
                    taint_var, taint_src = _flow_in(
                        first, tainted_here, "php")
                    if taint_var is None and taint_src is None:
                        continue
                    out.append(ctx.hit(
                        "DISP001", "high",
                        "call_user_func() with user-controlled callable", i,
                        "call_user_func() turns a string into a function "
                        "call, so a user-controlled callable hands the "
                        "attacker every function in scope.",
                        "Only dispatch callables from an allowlist, or map "
                        "the input to a fixed set of callables.",
                        taint=_taint_note(taint_var, taint_src,
                                         "call_user_func()")))
            # Variable method calls: $obj->$method() / $obj->{$method}()
            # with a tainted method name. A fixed name ($obj->save())
            # never matches: the pattern requires $ after ->.
            for m in re.finditer(
                    r"->\s*(?:\$([A-Za-z_]\w*)"
                    r"|\{\s*([^}]+?)\s*\})\s*\(",
                    code):
                if _in_string(code, m.start(), "php"):
                    continue
                expr = ("$" + m.group(1)) if m.group(1) else m.group(2)
                tainted_here = _php_tainted_asof(ctx.lines, i)
                taint_var, taint_src = _flow_in(
                    expr, tainted_here, "php")
                if taint_var is None and taint_src is None:
                    continue
                out.append(ctx.hit(
                    "DISP001", "high",
                    "variable method call with user-controlled name", i,
                    "$obj->$method() turns a string into a method call, "
                    "so a user-controlled method name hands the attacker "
                    "every method on the object.",
                    "Only dispatch method names from an allowlist, or map "
                    "the input to a fixed set of methods.",
                    taint=_taint_note(taint_var, taint_src,
                                     "variable method call")))
            # Variable variables: $$var / ${$var} on tainted input —
            # the attacker picks which variable is read or overwritten.
            for m in re.finditer(
                    r"\$\{\s*([^}]+?)\s*\}|\$\$([A-Za-z_]\w*)",
                    code):
                if _in_string(code, m.start(), "php"):
                    continue
                inner = m.group(1) or ("$" + m.group(2))
                tainted_here = _php_tainted_asof(ctx.lines, i)
                taint_var, taint_src = _flow_in(
                    inner, tainted_here, "php")
                if taint_var is None and taint_src is None:
                    continue
                out.append(ctx.hit(
                    "DISP001", "high",
                    "variable variable with user-controlled name", i,
                    "$$var turns a string into a variable name, so a "
                    "user-controlled name hands the attacker any "
                    "variable in scope.",
                    "Never build variable names from user input; read "
                    "named keys explicitly.",
                    taint=_taint_note(taint_var, taint_src,
                                     "variable variable")))
        return out
    if ctx.lang == "cs":
        out = []
        # Reflection dispatch: Type.GetMethod with a tainted method
        # name — the lookup is the dispatch, mirroring Go's
        # MethodByName (Invoke only executes it) — and GetProperty /
        # GetField with a tainted name used for a set (a read is inert
        # metadata). A literal name, or a name checked against an
        # allowlist before the call, stays silent.
        if not any(re.search(r"\.(GetMethod|GetProperty|GetField)\s*\(",
                             l) for l in ctx.lines):
            return out
        snapshots = _cs_disp_guard_snapshots(ctx)
        for i, line in enumerate(ctx.lines, 1):
            code = _code_line(line, "cs")
            stripped = _strip_strings(code)
            sink_matches = list(re.finditer(
                r"\.(GetMethod|GetProperty|GetField)\s*\(", stripped))
            if not sink_matches:
                continue
            # Pair each real (not in a string or comment) call with
            # its argument text: _iter_call_args yields arguments for
            # every raw match on the line in order, so keep the
            # indices whose match is code.
            raw_matches = list(re.finditer(
                r"\.(GetMethod|GetProperty|GetField)\s*\(", line))
            real_idx = [k for k, m in enumerate(raw_matches)
                        if m.start() < len(code)
                        and not _in_string(code, m.start(), "cs")]
            args_list = list(_iter_call_args(
                ctx.lines, i, r"\.(GetMethod|GetProperty|GetField)"))
            for sink_m, k in zip(sink_matches, real_idx):
                if k >= len(args_list):
                    continue
                kind = sink_m.group(1)
                first = _first_arg(args_list[k]).strip()
                if not first or is_single_string_literal(first) \
                        or _fixed_string_expression(first, "cs"):
                    continue
                taint_var, taint_src = ctx.flow(first, i)
                if taint_var is None and taint_src is None:
                    continue
                if kind in ("GetProperty", "GetField") \
                        and not _cs_disp_set_after(ctx, i, sink_m):
                    continue
                tainted_vars = [v for v in ctx.taint_asof(i)
                                if word_in(first, v)]
                direct = any(re.search(p, _strip_strings(first))
                             for p in TAINT_SOURCES["cs"])
                if (not direct and tainted_vars and all(
                        _cs_disp_allowlisted(ctx, snapshots, v, i,
                                             sink_m.start())
                        for v in tainted_vars)):
                    continue
                if kind == "GetMethod":
                    title = "GetMethod() with user-controlled method name"
                    why = ("GetMethod() turns a string into a method "
                           "call, so a user-controlled method name hands "
                           "the attacker every public method on the "
                           "type — including destructive ones.")
                    fix = ("Only dispatch method names from an "
                           "allowlist, or map the input to a fixed set "
                           "of methods.")
                elif kind == "GetProperty":
                    title = ("GetProperty() with user-controlled "
                             "property name (SetValue)")
                    why = ("GetProperty() turns a string into a "
                           "property lookup, and SetValue() writes to "
                           "it, so a user-controlled property name "
                           "hands the attacker every settable property "
                           "on the object.")
                    fix = ("Only dispatch property names from an "
                           "allowlist, or map the input to a fixed set "
                           "of properties.")
                else:
                    title = ("GetField() with user-controlled field "
                             "name (SetValue)")
                    why = ("GetField() turns a string into a field "
                           "lookup, and SetValue() writes to it, so a "
                           "user-controlled field name hands the "
                           "attacker every field on the object.")
                    fix = ("Only dispatch field names from an "
                           "allowlist, or map the input to a fixed set "
                           "of fields.")
                out.append(ctx.hit(
                    "DISP001", "high", title, i, why, fix,
                    taint=_taint_note(taint_var, taint_src, kind + "()")))
        return out
    if ctx.lang != "rb":
        return []
    out = []
    # String-literal contents are inert: a call mentioned only inside
    # one ("obj.send(params[:x])") must not fire, while live #{...}
    # interpolation inside a string is code and is kept. Comment
    # stripping comes first, so a commented-out call stays silent.
    stripped = [_rb_strip_literals(_code_line(l, "rb")) for l in ctx.lines]
    send_pat = (r"(?:\b[\w]+\.|(?<![\w.]))"
                r"(send|public_send|__send__)\b")
    for i, line in enumerate(ctx.lines, 1):
        for m, args in _rb_call_args(ctx, i, send_pat, stripped):
            name = m.group(1)
            first = _first_arg(args).strip() if args.strip() else ""
            if not first or first.startswith("="):
                # send() with no argument, or `send = x` — an
                # assignment to a variable named send, not a call.
                continue
            # Literal method names are safe: send(:name),
            # send("name"). is_single_string_literal() does not know
            # Ruby #{...} interpolation, so check it first: a dynamic
            # symbol (:"del_#{x}") is not a literal.
            if not _rb_interp_present(first) and (
                    first.startswith(":") or is_single_string_literal(first)):
                continue
            taint_var, taint_src = _disp_flow(ctx, first, i)
            if taint_var is None and taint_src is None:
                continue
            if _rb_allowlisted(ctx, first, taint_var, i):
                continue
            out.append(ctx.hit(
                "DISP001", "high",
                f"{name}() with user-controlled method name", i,
                f"{name}() turns a string into a method call, so a "
                "user-controlled method name hands the attacker every "
                "method on the object — including destructive ones.",
                "Only dispatch method names from an allowlist, or map "
                "the input to a fixed set of methods with a case "
                "statement.",
                taint=_taint_note(taint_var, taint_src, f"{name}()")))
    for i, code in enumerate(stripped, 1):
        for m in re.finditer(r"\.constantize\b", code):
            # Receiver: the expression feeding .constantize — text
            # after the last statement separator / assignment.
            receiver = re.split(r"[;=]", code[:m.start()])[-1].strip()
            if not receiver:
                continue
            taint_var, taint_src = _disp_flow(ctx, receiver, i)
            if taint_var is None and taint_src is None:
                continue
            if _rb_allowlisted(ctx, receiver, taint_var, i):
                continue
            out.append(ctx.hit(
                "DISP001", "high",
                "constantize() with user-controlled class name", i,
                "constantize() turns a string into a class, so a "
                "user-controlled class name hands the attacker "
                "arbitrary class instantiation.",
                "Only constantize class names from an allowlist, or "
                "map the input to a fixed set of classes.",
                taint=_taint_note(taint_var, taint_src, "constantize()")))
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
            if re.search(r"(->|::)\s*" + name + r"\s*\(", line):  # loophalt: skip=REDOS002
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
                            code = _strip_line_comment(prev, ("//", "#"))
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
# EVAL009 — PHP create_function() with user-controlled code (issue #371)
# ---------------------------------------------------------------------------

def rule_EVAL009(ctx):
    """create_function() compiling user-controlled code (PHP)."""
    if ctx.lang != "php":
        return []
    out = []
    for i, line in enumerate(ctx.lines, 1):
        # Skip method/static calls ($obj->create_function(),
        # Foo::create_function()): only the global function compiles
        # code at runtime.
        if re.search(r"(->|::)\s*create_function\s*\(", line):  # loophalt: skip=REDOS002
            continue
        # Every create_function() call starting on this line, with its
        # full argument list even when the call spans lines.
        for args in _iter_call_args(ctx.lines, i,
                                   r"(?<![\w>:])create_function"):
            parts = _split_top_level_args(args)
            if len(parts) < 2:
                continue
            # The second argument is the code body; the first (the
            # parameter list) is inert.
            second = parts[1].strip()
            if not second:
                continue
            if _is_constant_payload(second):
                continue  # literal body — smelly but not exploitable
            # Taint as of this call only: assignments after it, and
            # reassignments to trusted data before it, do not count.
            tainted_here = _php_tainted_asof(ctx.lines, i)
            taint_var, taint_src = _flow_in(second, tainted_here,
                                            ctx.lang)
            dynamic = (
                # concatenation: '...' . $x / $x . '...' / $a . $b
                re.search(r"""['"]\s*\.\s*|\.\s*['"]|\.\s*\$""", second)
                is not None
                # double-quoted interpolation: "...$x..." / "...{$x}..."
                or re.search(r'"[^"]*\$[A-Za-z_{]', second) is not None
            )
            if not (dynamic or taint_var or taint_src):
                continue
            out.append(ctx.hit(
                "EVAL009", "critical",
                "create_function() with user-controlled code",
                i,
                "create_function() compiles its second argument into a "
                "function at runtime — it is eval() in disguise. A "
                "user-controlled body gives arbitrary code execution.",
                "Never pass user-controlled code to create_function(). "
                "Use a closure or a named function instead.",
                taint=_taint_note(taint_var, taint_src,
                                 "create_function()")))
    return out


# ---------------------------------------------------------------------------
# SSRF — server-side request forgery
# ---------------------------------------------------------------------------


_SSRF001_SINKS = {
    "js": [re.compile(r"(?<![\w.])fetch\s*\("), re.compile(r"axios\.(get|post|request)\s*\("),
           re.compile(r"request\s*\(\s*['\"]?https?"),
           re.compile(r"(?<![\w.])https?\.(get|request)\s*\(")],
    "py": [re.compile(r"requests\.(get|post|put|delete|request)\s*\("),
           re.compile(r"httpx\.(get|post|put|delete|request|stream)\s*\("),
           re.compile(r"urllib\.request\.urlopen\s*\(")],
    "go": [re.compile(r"http\.Get\s*\("), re.compile(r"http\.Post\s*\("),
           re.compile(r"http\.NewRequest\s*\(")],
    "php": [re.compile(r"curl_init\s*\("),
            re.compile(r"file_get_contents\s*\(\s*['\"]https?://")],
    "rb": [re.compile(r"Net::HTTP\.(get|post|put|delete|head|request)\s*\("),
           re.compile(r"URI\.open\s*\("),
           re.compile(r"URI\.parse\s*\("),
           re.compile(r"HTTParty\.(get|post|put|delete|patch|head)\s*\("),
           re.compile(r"RestClient\.(get|post|put|delete|patch)\s*\("),
           re.compile(r"Faraday\.(get|post|put|delete|patch)\s*\(")],
    # Rust free functions are self-gating on the `reqwest::`
    # prefix; a file with no reqwest use cannot match them.
    # C# has no ungated sink: every HttpClient call needs a
    # proven receiver (see the gate below).
    "rs": [re.compile(r"reqwest::(get|post|put|delete|head|patch)\s*\(")],
    "cs": [],
}


_SSRF001_AIOHTTP_RE = re.compile(
    r"\bsession\.(get|post|put|delete|request|ws_connect)\s*\(")
_SSRF001_GO_CLIENT_RE = re.compile(
    r"\b(client|http)\.(Get|Post|Do)\s*\(")
_SSRF001_AIOHTTP_IMPORT_RE = re.compile(
    r"^\s*(import\s+aiohttp\b|from\s+aiohttp\b)")
_SSRF001_REQ_SESSION_RE = re.compile(
    r"\brequests\.[Ss]ession\s*\(")
_SSRF001_DYNAMIC_RE = re.compile(
    r"\+\s*['\"]|['\"]\s*\+|\.\s*\$|\$\{|%\s*\(|f['\"]")


def rule_SSRF001(ctx):
    """Outbound request to a user-influenced URL."""
    pats = list(_SSRF001_SINKS[ctx.lang])
    # Client-object sinks, gated on the client library being imported so a
    # generic `session.get(...)` / `client.Get(...)` elsewhere is not matched.
    # The Python gate needs a real import line (not a comment or docstring),
    # and is skipped when the file also uses requests.Session, since a bare
    # `session.get(` is then ambiguous.
    if ctx.lang == "py":
        imports_aio = any(_SSRF001_AIOHTTP_IMPORT_RE.search(l)
                          for l in ctx.lines)
        uses_requests_session = any(_SSRF001_REQ_SESSION_RE.search(l)
                                    for l in ctx.lines)
        if imports_aio and not uses_requests_session:
            pats.append(_SSRF001_AIOHTTP_RE)
    if ctx.lang == "go" and any('"net/http"' in l for l in ctx.lines):
        # \b (not a lookbehind on '.') so selector receivers such as
        # `s.client.Get(...)` or `c.http.Do(...)` are matched too. A receiver
        # named `http` is an http.Client field; the package-level `http.Get`
        # is already a sink, and the loop reports one finding per line.
        pats.append(_SSRF001_GO_CLIENT_RE)
    if ctx.lang == "rb" and any(
            re.search(r"require\s+['\"]open-uri['\"]", l)
            for l in ctx.lines):
        # Kernel#open fetches a URL only with open-uri loaded; without it
        # a bare open() is a plain file open (PATH001's territory), so the
        # bare form is gated on the require like the Python aiohttp gate
        # above. The lookbehind keeps File.open / URI.open out (they have
        # their own patterns or are file opens).
        pats.append(r"(?<![\w.])open\s*\(")
    if ctx.lang == "cs":
        # An HttpClient call is only a sink on a receiver the file
        # actually constructs as an HttpClient: a bare
        # `client.GetAsync(...)` on some other object takes an id, not
        # a URL, so the receiver must be proven. `var c = new
        # HttpClient();`, `HttpClient c = new HttpClient();` and the
        # target-typed `HttpClient c = new();` all count, as does a
        # `new HttpClient().GetAsync(...)` chain (issue #476).
        methods = (r"(GetAsync|PostAsync|PutAsync|DeleteAsync|"
                   r"SendAsync|GetStringAsync|GetStreamAsync)")
        receivers = set()
        for line in ctx.lines:
            m = re.search(r"([A-Za-z_]\w*)\s*=\s*new\s+HttpClient\s*\(",
                          line)
            if m:
                receivers.add(m.group(1))
            m = re.search(r"HttpClient\s+([A-Za-z_]\w*)\s*=\s*new\s*\(\s*\)",
                          line)
            if m:
                receivers.add(m.group(1))
        for recv in sorted(receivers):
            pats.append(r"\b" + re.escape(recv) + r"\." + methods + r"\s*\(")
        if any(re.search(r"new\s+HttpClient\s*\(", l) for l in ctx.lines):
            pats.append(r"new\s+HttpClient\s*\(\s*\)\s*\.\s*"
                        + methods + r"\s*\(")
    if ctx.lang == "rs" and any("reqwest" in l for l in ctx.lines):
        # Client chains need the receiver to be a reqwest client:
        # `Client::new().get(...)` inline, or a variable bound from
        # `Client::new()` (bare or `reqwest::`-qualified). The gate is
        # the same file-local `reqwest` mention as the Go `net/http`
        # import gate above (issue #476).
        methods = r"(get|post|put|delete|head|patch)"
        pats.append(r"reqwest::Client::new\s*\(\s*\)\s*\.\s*"
                    + methods + r"\s*\(")
        pats.append(r"(?<![\w:])Client::new\s*\(\s*\)\s*\.\s*"
                    + methods + r"\s*\(")
        for line in ctx.lines:
            m = re.search(
                r"(?<![A-Za-z0-9_:])([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*"
                r"(?:reqwest::)?Client::new\s*\(", line)
            if m:
                pats.append(r"\b" + re.escape(m.group(1)) + r"\."
                            + methods + r"\s*\(")
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if ctx.lang in ("rb", "cs", "rs"):
            line = _code_line(line, ctx.lang)  # a sink named in a comment is silent
        for pat in pats:
            m = re.search(pat, line)
            if not m:
                continue
            fname = re.sub(r"\s*\($", "", m.group(0))
            if fname == "URI.parse" and not re.search(
                    r"\)\s*\.open\b", line[m.end():]):
                # URI.parse alone fetches nothing; only parse(...).open does.
                continue
            args = call_args(line, re.escape(fname))
            if args is None:
                continue
            if _fixed_string_expression(_first_arg(args), ctx.lang):
                # A double-quoted string only counts as a fixed literal
                # when it has no live #{...}: "https://x/#{params[:id]}"
                # is dynamic, not fixed.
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


# Laravel route-registration methods whose first argument is the path
# (``match`` takes the method list first, the path second).
_LARAVEL_ROUTE_METHODS = (
    "get", "post", "put", "patch", "delete", "any", "view",
    "resource", "apiResource")

# Middleware names that look like authentication in Laravel: 'auth',
# 'auth:sanctum', 'auth.basic', Authenticate::class, ...
_PHP_AUTH_MIDDLEWARE = re.compile(
    r"(?i)\bauth\b|authenticat|\blogin\b|\bjwt\b|\bpassport\b|\bsanctum\b")

_PHP_STRING_RE = re.compile(r"\s*(['\"])((?:\\.|(?!\1).)*)\1", re.DOTALL)


def _php_mask_comments(text):
    """``text`` with PHP comments blanked out, offsets preserved.

    ``//``, ``#`` and ``/* */`` comments become spaces (newlines kept),
    so a route named only in a comment cannot fire and a trailing
    ``// AUTH001`` fixture note cannot masquerade as middleware.
    Strings are kept — route paths and middleware names live in them —
    and ``#[`` opens a PHP 8 attribute, not a comment.
    """
    out = list(text)
    i, n = 0, len(text)
    in_str = None
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in "'\"":
            in_str = ch
            i += 1
            continue
        if text.startswith("//", i) or (
                ch == "#" and not text.startswith("#[", i)):
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end == -1 else end + 2
            for j in range(i, end):
                if out[j] != "\n":
                    out[j] = " "
            i = end
            continue
        i += 1
    return "".join(out)


def _php_string_spans(code):
    """[(start, end)] of quoted strings in comment-masked PHP code."""
    spans = []
    i, n = 0, len(code)
    in_str = None
    start = 0
    while i < n:
        ch = code[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                spans.append((start, i + 1))
                in_str = None
            i += 1
            continue
        if ch in "'\"":
            in_str = ch
            start = i
        i += 1
    if in_str:
        spans.append((start, n))
    return spans


def _php_in_string(spans, pos):
    """True if pos lies inside one of the string spans."""
    lo, hi = 0, len(spans)
    while lo < hi:
        mid = (lo + hi) // 2
        if spans[mid][1] <= pos:
            lo = mid + 1
        elif spans[mid][0] > pos:
            hi = mid
        else:
            return True
    return False


def _php_span(text, open_idx, opener="(", closer=")"):
    """(inner_text, end_idx) for the bracket at open_idx, string-aware.

    end_idx is just past the matching closer, or len(text) if the
    bracket never closes.
    """
    depth = 0
    in_str = None
    i = open_idx
    while i < len(text):
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        elif ch in "'\"":
            in_str = ch
        elif ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:i], i + 1
        i += 1
    return text[open_idx + 1:], len(text)


def _php_string_arg(arg):
    """The string literal at the start of a PHP argument, or None.

    A concatenated path (``'/admin/' . $id``) yields its literal head,
    which is enough to judge sensitivity; a bare variable yields None.
    """
    m = _PHP_STRING_RE.match(arg or "")
    return m.group(2) if m else None


def _php_join_path(prefixes, path):
    """Join route prefixes and a path into one normalised path."""
    parts = []
    for part in list(prefixes) + [path]:
        part = (part or "").strip("/")
        if part:
            parts.append(part)
    return "/" + "/".join(parts)


def _auth001_laravel(ctx, code, spans):
    """Laravel branch of AUTH001: ``Route::`` registrations.

    Each ``Route::`` chain is parsed into its segments (verb, prefix,
    middleware, group, ...). A route's effective path joins its chain
    prefix and any enclosing ``->group(...)`` prefixes; it is covered
    when auth-shaped middleware appears anywhere in its chain or on an
    enclosing group, in either the fluent form
    (``->middleware('auth')``) or the group-array form
    (``['middleware' => 'auth']``).
    """
    out = []
    groups = []   # (body_start, body_end, prefix, auth)
    routes = []   # (offset, path, chain_prefix, chain_auth)
    for m in re.finditer(r"\bRoute::", code):
        if _php_in_string(spans, m.start()):
            continue
        pos = m.end()
        segments = []   # (name, args, args_start)
        first = True
        while True:
            if first:
                sm = re.match(r"\s*(\w+)\s*\(", code[pos:])
            else:
                sm = re.match(r"\s*->\s*(\w+)\s*\(", code[pos:])
            if not sm:
                break
            paren = pos + sm.end() - 1
            args, pos = _php_span(code, paren)
            segments.append((sm.group(1), args, paren + 1))
            first = False
        if not segments:
            continue
        prefix = ""
        auth = False
        for name, args, _start in segments:
            if name == "prefix":
                prefix = _php_string_arg(_first_arg(args)) or prefix
            elif name == "middleware":
                auth = auth or bool(_PHP_AUTH_MIDDLEWARE.search(args))
        for name, args, args_start in segments:
            if name == "group":
                gprefix, gauth = prefix, auth
                pm = re.search(
                    r"['\"]prefix['\"]\s*=>\s*(['\"])((?:\\.|(?!\1).)*)\1",
                    args)
                if pm:
                    gprefix = pm.group(2)
                mm = re.search(
                    r"['\"]middleware['\"]\s*=>\s*(\[[^\]]*\]|"
                    r"(['\"])(?:\\.|(?!\2).)*\2)", args)
                if mm and _PHP_AUTH_MIDDLEWARE.search(mm.group(1)):
                    gauth = True
                fm = re.search(r"\bfunction\s*\(", args)
                if fm:
                    brace = args.find("{", fm.end())
                    if brace != -1:
                        _body, body_end = _php_span(
                            code, args_start + brace, "{", "}")
                        groups.append((args_start + brace, body_end,
                                       gprefix, gauth))
                break
            if name in _LARAVEL_ROUTE_METHODS or name == "match":
                parts = _split_top_level_args(args)
                if name == "match":
                    arg = parts[1] if len(parts) > 1 else ""
                else:
                    arg = parts[0] if parts else ""
                path = _php_string_arg(arg)
                if path is not None:
                    routes.append((m.start(), path, prefix, auth))
                break
    for offset, path, prefix, auth in routes:
        enclosing = sorted(
            (g for g in groups if g[0] < offset < g[1]),
            key=lambda g: g[0])
        full = _php_join_path([g[2] for g in enclosing] + [prefix], path)
        if _SENSITIVE_PATH.search(full) and not (
                auth or any(g[3] for g in enclosing)):
            out.append(ctx.hit(
                "AUTH001", "medium",
                "Sensitive Laravel route without auth middleware?",
                code.count("\n", 0, offset) + 1,
                "A Laravel route under /admin (or similar) shows no auth "
                "middleware on the route or its group — it may be exposed "
                "to anonymous users. (Heuristic: verify manually.)",
                "Add authentication middleware (e.g. ->middleware('auth')) "
                "to the route or its group."))
    return out


def _php_attr_attaches(code, attr_end, decl_start):
    """True if an attribute directly precedes a declaration.

    The gap between the attribute's closing ``]`` and the declaration
    may hold further attributes and visibility keywords, but no ``;``
    or braces — those would mean the attribute belonged to an earlier
    declaration (a property, say) instead.
    """
    gap = re.sub(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"",
                 "''", code[attr_end:decl_start])
    return not re.search(r"[;{}]", gap)


def _auth001_symfony(ctx, code, spans):
    """Symfony branch of AUTH001: ``#[Route]`` attributes.

    A method's effective path joins its class-level ``#[Route]``
    prefix; it is covered by ``#[IsGranted]`` / ``#[Security]`` on the
    method or its class. An invokable controller routed by its
    class-level attribute alone is checked the same way.
    """
    out = []
    attrs = []   # (start, end, kind, path)
    for am in re.finditer(r"#\[\s*(Route|IsGranted|Security)\s*\(", code):
        if _php_in_string(spans, am.start()):
            continue
        args, end = _php_span(code, am.end() - 1)
        if end < len(code) and code[end] == "]":
            end += 1
        if am.group(1) == "Route":
            pm = re.search(r"\bpath\s*:\s*(['\"])((?:\\.|(?!\1).)*)\1", args)
            path = pm.group(2) if pm else _php_string_arg(_first_arg(args))
            attrs.append((am.start(), end, "route", path))
        else:
            attrs.append((am.start(), end, "auth", None))
    if not any(kind == "route" for _s, _e, kind, _p in attrs):
        return out
    classes = []   # (body_start, body_end, prefix, auth, route_offset)
    for cm in re.finditer(r"(?<![\w:])class\s+(\w+)", code):
        if cm.group(1) in ("extends", "implements") or \
                _php_in_string(spans, cm.start()):
            continue
        brace = code.find("{", cm.end())
        if brace == -1:
            continue
        _body, body_end = _php_span(code, brace, "{", "}")
        prefix, auth, route_off = "", False, None
        for start, end, kind, path in attrs:
            if end <= cm.start() and _php_attr_attaches(code, end,
                                                        cm.start()):
                if kind == "route" and path is not None:
                    prefix, route_off = path, start
                elif kind == "auth":
                    auth = True
        classes.append((brace, body_end, prefix, auth, route_off))
    for fm in re.finditer(r"\bfunction\s+(\w+)\s*\(", code):
        if _php_in_string(spans, fm.start()):
            continue
        enclosing = None
        for cls in classes:
            if cls[0] < fm.start() < cls[1] and (
                    enclosing is None or cls[0] > enclosing[0]):
                enclosing = cls
        prefix = enclosing[2] if enclosing else ""
        auth = enclosing[3] if enclosing else False
        routes = []
        for start, end, kind, path in attrs:
            if end <= fm.start() and _php_attr_attaches(code, end,
                                                        fm.start()):
                if kind == "route":
                    routes.append((start, path))
                elif kind == "auth":
                    auth = True
        if routes:
            for start, path in routes:
                if path is None:
                    continue
                full = _php_join_path([prefix], path)
                if _SENSITIVE_PATH.search(full) and not auth:
                    out.append(ctx.hit(
                        "AUTH001", "medium",
                        "Sensitive Symfony route without IsGranted?",
                        code.count("\n", 0, start) + 1,
                        "A Symfony route under /admin (or similar) has no "
                        "#[IsGranted] (or #[Security]) on the method or "
                        "its class. (Heuristic: verify manually.)",
                        "Add #[IsGranted('ROLE_ADMIN')] (or the fitting "
                        "role) to the method or class, or protect the "
                        "path in security.yaml access_control."))
        elif fm.group(1) == "__invoke" and enclosing and \
                enclosing[4] is not None:
            full = _php_join_path([], prefix)
            if _SENSITIVE_PATH.search(full) and not auth:
                out.append(ctx.hit(
                    "AUTH001", "medium",
                    "Sensitive Symfony route without IsGranted?",
                    code.count("\n", 0, enclosing[4]) + 1,
                    "A Symfony route under /admin (or similar) has no "
                    "#[IsGranted] (or #[Security]) on the method or "
                    "its class. (Heuristic: verify manually.)",
                    "Add #[IsGranted('ROLE_ADMIN')] (or the fitting "
                    "role) to the method or class, or protect the "
                    "path in security.yaml access_control."))
    return out


def _auth001_php(ctx):
    """PHP branch of AUTH001: Laravel routes and Symfony attributes."""
    code = _php_mask_comments("\n".join(ctx.lines))
    spans = _php_string_spans(code)
    out = []
    if re.search(r"\bRoute::", code):
        out.extend(_auth001_laravel(ctx, code, spans))
    if re.search(r"#\[\s*Route\b", code):
        out.extend(_auth001_symfony(ctx, code, spans))
    return out


# C# branch of AUTH001 (ASP.NET Core controllers).
_AUTH001_CS_ACTION = re.compile(
    r"\[(HttpGet|HttpPost|HttpPut|HttpPatch|HttpDelete|HttpHead|"
    r"HttpOptions|Route)\s*(?:\(\s*\"([^\"]*)\"[^)]*\))?\s*\]")
_AUTH001_CS_ROUTE = re.compile(r"\[Route\s*\(\s*\"([^\"]*)\"")
_AUTH001_CS_AUTHORIZE = re.compile(r"\[Authorize\b")
_AUTH001_CS_ALLOW_ANON = re.compile(r"\[AllowAnonymous\b")
_AUTH001_CS_CLASS = re.compile(
    r"^\s*(?:(?:public|internal|private|protected|sealed|abstract|"
    r"partial|static)\s+)*class\s+(\w+)")
_AUTH001_CS_METHOD = re.compile(
    r"^\s*(?:(?:public|private|protected|internal)\s+)"
    r"(?:(?:static|async|virtual|override|sealed)\s+)*"
    r"[\w<>\[\],\s\?]+\s+(\w+)\s*\([^;{}]*\)\s*(?:\{|=>|;|where\b)?")


def _auth001_cs(ctx):
    """C# branch of AUTH001: ASP.NET Core controllers.

    Attributes sit on the lines directly above a class or action, so
    collect them as pending attributes and consume them at the next
    class/method declaration. A controller-level ``[Route("admin/...")]``
    makes every bare action inside it sensitive; an action-level route
    template (``[HttpGet("admin/users")]``) is sensitive on its own.
    Flag when neither the controller class nor the action carries
    ``[Authorize]`` — and flag an action carrying ``[AllowAnonymous]``
    even when the class is authorized, since that is an explicitly
    public sensitive route.
    """
    out = []
    classes = []  # [route_template, authorized, name, body_depth|None]
    pending = []  # attribute lines directly above the next declaration
    depth = 0
    for i, raw in enumerate(ctx.lines, 1):
        line = raw.split("//")[0]
        stripped = line.strip()
        while classes and classes[-1][3] is not None and classes[-1][3] > depth:
            classes.pop()
        if re.match(r"^\[.*\]\s*$", stripped):
            pending.append(stripped)
        elif not stripped:
            pass  # blank lines do not clear pending attributes
        else:
            m = _AUTH001_CS_CLASS.match(line)
            if m:
                route = None
                auth = False
                for attr in pending:
                    rm = _AUTH001_CS_ROUTE.search(attr)
                    if rm:
                        route = rm.group(1)
                    if _AUTH001_CS_AUTHORIZE.search(attr):
                        auth = True
                pending = []
                classes.append([route, auth, m.group(1), None])
                if "{" in line:
                    classes[-1][3] = depth + line.count("{") - line.count("}")
            else:
                mm = _AUTH001_CS_METHOD.match(line)
                if mm and classes:
                    route = None
                    auth = False
                    anon = False
                    for attr in pending:
                        am = _AUTH001_CS_ACTION.search(attr)
                        if am and am.group(2):
                            route = am.group(2)
                        if _AUTH001_CS_AUTHORIZE.search(attr):
                            auth = True
                        if _AUTH001_CS_ALLOW_ANON.search(attr):
                            anon = True
                    pending = []
                    cls_route, cls_auth, cls_name, _ = classes[-1]
                    # constructors share the class name — not actions
                    if mm.group(1) != cls_name:
                        effective = route if route is not None else cls_route
                        if effective is not None and _SENSITIVE_PATH.search("/" + effective):
                            if anon:
                                out.append(ctx.hit(
                                    "AUTH001", "medium",
                                    "Sensitive route marked [AllowAnonymous]?",
                                    i,
                                    "An action under /admin (or similar) is "
                                    "explicitly marked [AllowAnonymous], so "
                                    "it is public by design. (Heuristic: "
                                    "verify manually.)",
                                    "Remove [AllowAnonymous] from the "
                                    "sensitive action or add [Authorize]."))
                            elif not cls_auth and not auth:
                                out.append(ctx.hit(
                                    "AUTH001", "medium",
                                    "Sensitive route without [Authorize]?",
                                    i,
                                    "A controller action under /admin (or "
                                    "similar) shows no [Authorize] on the "
                                    "action or its controller — it may be "
                                    "exposed to anonymous users. "
                                    "(Heuristic: verify manually.)",
                                    "Add [Authorize] (plus a role/policy "
                                    "check) to the controller or action."))
                else:
                    pending = []
        delta = line.count("{") - line.count("}")
        depth += delta
        for cls in classes:
            if cls[3] is None and delta > 0:
                cls[3] = depth
    return out


# Ruby branch of AUTH001 (Rails controllers).
_AUTH001_RB_CLASS = re.compile(
    r"^\s*class\s+([\w:]+)(?:\s*<\s*([\w:]+))?")
_AUTH001_RB_MODULE = re.compile(r"^(\s*)module\s+([\w:]+)")
_AUTH001_RB_DEF = re.compile(
    r"^\s*def\s+(?!self\.)([A-Za-z_]\w*[?!]?)(?![\w=])")
_AUTH001_RB_AUTH = re.compile(
    r"(?<!skip_)before_action\s*\(?\s*:"
    r"(authenticate_user!|require_login|authenticate_admin!)"
    r"(?![A-Za-z0-9_])|"
    r"\bhttp_basic_authenticate_with\b|"
    r"\bauthenticate_or_request_with_http_token\b")
_AUTH001_RB_PRIVATE = re.compile(r"^\s*(?:private|protected)\s*$")
_AUTH001_RB_PUBLIC = re.compile(r"^\s*public\s*$")


def _auth001_rb_class_path(name):
    """"/admin/users/controller" pseudo-path for a Ruby class name."""
    words = []
    for part in name.split("::"):
        words += re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", part)
    return "/" + "/".join(w.lower() for w in words)


def _auth001_rb_modules(lines, lineno, indent):
    """Enclosing module names (outermost first) for a class line.

    Mirrors `_rb_class_body`'s indentation rule: a `module` encloses
    the class when its body — up to the first `end` at the module's
    own indentation — contains the class line.
    """
    mods = []
    for i in range(lineno - 1, -1, -1):
        code = _code_line(lines[i], "rb")
        m = _AUTH001_RB_MODULE.match(code)
        if m and len(m.group(1)) < indent:
            mind = len(m.group(1))
            end = None
            for j in range(i + 1, len(lines)):
                mm = re.match(r"(\s*)end\b", _code_line(lines[j], "rb"))
                if mm and len(mm.group(1)) == mind:
                    end = j
                    break
            if end is None or lineno - 1 < end:
                mods.append((mind, m.group(2)))
                indent = mind
    mods.sort()
    return [name for _, name in mods]


def _auth001_rb(ctx):
    """Ruby branch of AUTH001: Rails admin controllers without auth.

    A controller class counts as sensitive when its (module-qualified)
    name maps onto `_SENSITIVE_PATH` — e.g. `Admin::UsersController`
    or a `UsersController` nested in `module Admin`. Flag each public
    action (`def`) in a sensitive controller whose class body shows no
    authentication: a `before_action` naming `:authenticate_user!`,
    `:require_login` or `:authenticate_admin!`,
    `http_basic_authenticate_with`, or
    `authenticate_or_request_with_http_token`. A `skip_before_action`
    naming an auth callback is not authentication — the lookbehind in
    `_AUTH001_RB_AUTH` keeps it from counting — and neither is auth
    inherited from a parent controller defined elsewhere (known
    limitation: only the class's own body is checked). Actions after a
    bare `private`/`protected` line are helpers, not routes, and stay
    silent, as do `initialize` and class methods.
    """
    out = []
    classes = []  # (body_start, body_end, sensitive)
    for i, raw in enumerate(ctx.lines, 1):
        code = _code_line(raw, "rb")
        m = _AUTH001_RB_CLASS.match(code)
        if m:
            name = m.group(1)
            base = m.group(2)
            indent = len(code) - len(code.lstrip())
            mods = _auth001_rb_modules(ctx.lines, i, indent)
            full = "::".join(mods + [name]) if mods else name
            is_controller = (
                name.split("::")[-1].endswith("Controller")
                or base in ("ApplicationController",
                            "ActionController::Base"))
            sensitive = (is_controller and _SENSITIVE_PATH.search(
                _auth001_rb_class_path(full)) is not None)
            lo, hi = _rb_class_body(ctx.lines, i)
            classes.append((lo, hi, sensitive))
    for lo, hi, sensitive in classes:
        if not sensitive:
            continue
        body = "\n".join(_code_line(l, "rb") for l in ctx.lines[lo:hi])
        if _AUTH001_RB_AUTH.search(body):
            continue
        # No auth in the class body: flag each public action, skipping
        # actions that belong to a nested class (they are that class's
        # own, checked separately).
        nested = [(a, b) for a, b, _ in classes
                  if (a, b) != (lo, hi) and lo <= a and b <= hi]
        private = False
        for j in range(lo, hi):
            if any(a <= j < b for a, b in nested):
                continue
            code = _code_line(ctx.lines[j], "rb")
            if _AUTH001_RB_PRIVATE.match(code):
                private = True
                continue
            if _AUTH001_RB_PUBLIC.match(code):
                private = False
                continue
            if private:
                continue
            dm = _AUTH001_RB_DEF.match(code)
            if dm and dm.group(1) != "initialize":
                out.append(ctx.hit(
                    "AUTH001", "medium",
                    "Sensitive Rails controller action without "
                    "authentication?", j + 1,
                    "A controller action under /admin (or similar) shows "
                    "no before_action authentication (or equivalent) in "
                    "its controller — it may be exposed to anonymous "
                    "users. (Heuristic: verify manually.)",
                    "Add before_action :authenticate_user! (plus a role "
                    "check) to the controller."))
    return out


# Rust branch of AUTH001 (axum / actix-web).
_AUTH001_RS_AUTH = re.compile(
    r"(?i)(auth|jwt|session|login|oauth|oidc|verify_?token|"
    r"ensure_?auth|check_?auth|require_?auth|is_?authenticated|passport)")
_AUTH001_RS_ROUTE = re.compile(r"\.route\s*\(\s*\"([^\"]*)\"")
_AUTH001_RS_STATIC_ROUTE = re.compile(r"Router::route\s*\(\s*\"([^\"]*)\"")
_AUTH001_RS_RESOURCE = re.compile(r"web::resource\s*\(\s*\"([^\"]*)\"")
_AUTH001_RS_SCOPE = re.compile(r"web::scope\s*\(\s*\"([^\"]*)\"")
_AUTH001_RS_NEST = re.compile(r"\.nest\s*\(\s*\"([^\"]*)\"\s*,\s*(\w+)")
_AUTH001_RS_LAYER_ARGS = re.compile(r"\.(?:layer|route_layer|wrap)\s*\(([^)]*)\)")
_AUTH001_RS_LET = re.compile(
    r"^\s*let\s+(?:mut\s+)?(\w+)\s*(?::[^=]+)?=\s*(.*)$")
_AUTH001_RS_METHOD_ROUTER = re.compile(
    r"\b(?:get|post|put|patch|delete|head|options)\s*\(")


def _auth001_rs_blank_strings(text):
    """`text` with double-quoted string contents replaced by spaces.

    Same length as the input, so offsets stay aligned — unlike
    ``_strip_strings``. Escapes and ``r\"...\"`` / ``r#\"...\"#`` raw
    strings are handled; a path like ``"/admin/authors"`` must not
    read as auth middleware.
    """
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "r" and i + 1 < n and text[i + 1] in '"#':
            j = i + 1
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                close = '"' + "#" * hashes
                k = text.find(close, j + 1)
                if k < 0:
                    for t in range(j + 1, n):
                        out[t] = " "
                    break
                for t in range(j + 1, k):
                    out[t] = " "
                i = k + len(close)
                continue
            i += 1
            continue
        if ch == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    break
                j += 1
            for t in range(i + 1, j):
                out[t] = " "
            i = j + 1 if j < n else n
            continue
        i += 1
    return "".join(out)


def _auth001_rs_call_span(text, open_idx):
    """Index just past the ')' matching the '(' at open_idx, or None."""
    depth = 0
    for j in range(open_idx, len(text)):
        ch = text[j]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return j + 1
    return None


def _auth001_rs_local_spans(text):
    """Paren spans of route registrations and method-router calls.

    A layer chained directly onto a method router (``get(h).layer(..)``)
    extends that method router's span: it applies to that route only,
    while a layer chained onto the router itself applies to every route
    in the chain.
    """
    spans = []
    for pat in (_AUTH001_RS_ROUTE, _AUTH001_RS_STATIC_ROUTE,
                _AUTH001_RS_RESOURCE):
        for m in pat.finditer(text):
            op = text.find("(", m.start())
            if op < 0:
                continue
            close = _auth001_rs_call_span(text, op)
            spans.append((op, close if close is not None else len(text)))
    for m in _AUTH001_RS_METHOD_ROUTER.finditer(text):
        op = text.find("(", m.start())
        close = _auth001_rs_call_span(text, op)
        end = close if close is not None else len(text)
        while True:
            lm = re.match(r"\s*\.(?:layer|route_layer)\s*\(", text[end:])
            if not lm:
                break
            op2 = text.find("(", end + lm.start())
            close2 = _auth001_rs_call_span(text, op2)
            end = close2 if close2 is not None else len(text)
        spans.append((op, end))
    return spans


def _auth001_rs_chain(ctx, i):
    """Chain text around line i (1-based) plus its first line number.

    A route registration may span lines (``Router::new()`` on one line,
    ``.route(...)`` and ``.layer(...)`` on the next), so join the chained
    lines before and after the route line: backwards while the first
    line is a chained call, forwards while parens stay open or the next
    line is a chained call. A line ending in ``;`` ends the chain.
    """
    lines = [_code_line(l, "rs") for l in ctx.lines]
    start = i - 1
    while start > 0:
        if not lines[start].strip().startswith("."):
            break
        prev = lines[start - 1].strip()
        if not prev or prev.endswith((";", "{", "}")):
            break
        start -= 1
    end = i - 1
    while True:
        text = "\n".join(lines[start:end + 1])
        stripped = _auth001_rs_blank_strings(text)
        if stripped.rstrip().endswith(";"):
            break
        if end + 1 >= len(lines):
            break
        nxt = lines[end + 1].strip()
        if not nxt:
            break
        depth = (stripped.count("(") + stripped.count("[")
                 + stripped.count("{") - stripped.count(")")
                 - stripped.count("]") - stripped.count("}"))
        if depth > 0 or nxt.startswith("."):
            end += 1
            continue
        break
    return "\n".join(lines[start:end + 1]), start + 1


def _auth001_rs(ctx):
    """Rust branch of AUTH001: axum / actix-web routes.

    Two passes: first collect router/scope variables — a ``let`` binding
    (or a later ``.layer`` / ``.wrap`` / ``.nest`` / ``.merge`` call)
    that puts auth middleware on a router, or mounts a router under a
    sensitive prefix; then scan ``.route(...)`` / ``Router::route(...)``
    / ``web::resource(...)`` registrations, resolving each route's full
    path through an inline ``web::scope`` / ``.nest`` prefix or its
    receiver variable, and flag sensitive paths with no auth-shaped
    middleware on the route, in its chain, or on its router.
    """
    out = []
    authed = set()
    prefix_of = {}
    for raw in ctx.lines:
        code = _code_line(raw, "rs")
        stripped = _auth001_rs_blank_strings(code)
        lm = _AUTH001_RS_LET.match(code)
        var = lm.group(1) if lm else None
        rest = lm.group(2) if lm else code
        if var:
            sm = _AUTH001_RS_SCOPE.search(rest)
            if sm:
                prefix_of[var] = sm.group(1)
            am = re.match(r"^\s*(\w+)\s*;?\s*$",
                          _auth001_rs_blank_strings(rest))
            if am:
                if am.group(1) in prefix_of:
                    prefix_of[var] = prefix_of[am.group(1)]
                if am.group(1) in authed:
                    authed.add(var)
        # a layer counts as router-level only outside a route / method
        # router call: ``get(h).layer(AuthLayer)`` protects one route
        spans = _auth001_rs_local_spans(_auth001_rs_blank_strings(rest))
        for lmatch in _AUTH001_RS_LAYER_ARGS.finditer(
                _auth001_rs_blank_strings(rest)):
            if not _AUTH001_RS_AUTH.search(lmatch.group(1)):
                continue
            if any(a <= lmatch.start() < b for a, b in spans):
                continue
            if var:
                authed.add(var)
                # ``let layered = app.layer(AuthLayer)`` layers the
                # router the call was made on, so its earlier routes
                # are covered too — and the new binding carries the
                # layered router forward
                rm = re.search(r"(\w+)\.(?:layer|route_layer|wrap)\s*\(",
                               rest)
                if rm:
                    authed.add(rm.group(1))
            else:
                rm = re.search(r"(\w+)\.(?:layer|route_layer|wrap)\s*\(",
                               rest)
                if rm:
                    authed.add(rm.group(1))
        nm = _AUTH001_RS_NEST.search(rest)
        if nm:
            prefix_of[nm.group(2)] = (nm.group(1)
                                      + prefix_of.get(nm.group(2), ""))
        mm = re.search(r"(\w+)\.merge\s*\(\s*(\w+)\s*\)", rest)
        if mm:
            prefix_of[mm.group(2)] = (prefix_of.get(mm.group(1), "")
                                      + prefix_of.get(mm.group(2), ""))
    seen = set()
    for i, raw in enumerate(ctx.lines, 1):
        code = _code_line(raw, "rs")
        if not (_AUTH001_RS_ROUTE.search(code)
                or _AUTH001_RS_STATIC_ROUTE.search(code)
                or _AUTH001_RS_RESOURCE.search(code)):
            continue
        chain, chain_start = _auth001_rs_chain(ctx, i)
        stripped = _auth001_rs_blank_strings(chain)
        lm = _AUTH001_RS_LET.match(chain)
        chain_var = lm.group(1) if lm else None
        spans = _auth001_rs_local_spans(stripped)
        # a layer/wrap with auth outside every route / method-router
        # call applies to the whole router, so it covers every route
        # in this chain (``Router::new().layer(AuthLayer).route(..)``
        # and a trailing ``.layer(AuthLayer)`` alike)
        router_auth = False
        for lmatch in _AUTH001_RS_LAYER_ARGS.finditer(stripped):
            if (_AUTH001_RS_AUTH.search(lmatch.group(1))
                    and not any(a <= lmatch.start() < b
                                for a, b in spans)):
                router_auth = True
                break
        matches = []  # (start, path, receiver-var-or-None)
        for pat, static in ((_AUTH001_RS_ROUTE, False),
                            (_AUTH001_RS_STATIC_ROUTE, True),
                            (_AUTH001_RS_RESOURCE, True)):
            for m in pat.finditer(chain):
                recv = chain_var if static else None
                if not static:
                    before = chain[:m.start()]
                    rm = re.search(r"(\w+)$", before)
                    if rm:
                        # ``Router::new().route(..)`` chains off the
                        # constructor, so the let-bound var owns the
                        # router; a plain receiver names it directly
                        recv = (chain_var if rm.group(1) == "new"
                                else rm.group(1))
                    elif before.rstrip().endswith(")"):
                        # chained off a constructor or a previous call
                        # (``Router::new().route(..)`` / ``.route(..)
                        # .route(..)``) — the chain's var owns it
                        recv = chain_var
                matches.append((m.start(), m.group(1), recv))
        matches.sort()
        for idx, (start, path, recv) in enumerate(matches):
            prefix = ""
            sm = None
            for cand in _AUTH001_RS_SCOPE.finditer(chain):
                if cand.start() < start:
                    sm = cand
            nm = None
            for cand in _AUTH001_RS_NEST.finditer(chain):
                if cand.start() < start:
                    nm = cand
            if sm:
                prefix = sm.group(1)
            elif nm:
                prefix = nm.group(1)
            elif recv in prefix_of:
                prefix = prefix_of[recv]
            full = prefix + path
            if not full.startswith("/"):
                full = "/" + full
            if not _SENSITIVE_PATH.search(full):
                continue
            hit_line = chain_start + chain[:start].count("\n")
            if (hit_line, path) in seen:
                continue
            seen.add((hit_line, path))
            if router_auth or recv in authed:
                continue
            # auth inside this route's own call (a layer on its method
            # router, or an auth-shaped handler) covers this route only
            op = stripped.find("(", start)
            close = (_auth001_rs_call_span(stripped, op)
                     if op >= 0 else None)
            seg_end = (matches[idx + 1][0] if idx + 1 < len(matches)
                       else len(stripped))
            inner = stripped[start:close if close is not None else seg_end]
            if _AUTH001_RS_AUTH.search(inner):
                continue
            out.append(ctx.hit(
                "AUTH001", "medium",
                "Sensitive Rust route without auth middleware?", hit_line,
                "A Rust route under /admin (or similar) shows no auth "
                "middleware in its handler chain or on its router — it "
                "may be exposed to anonymous users. (Heuristic: verify "
                "manually.)",
                "Add authentication middleware (e.g. an AuthLayer / "
                "RequireAuthorizationLayer, or tower::ServiceBuilder) to "
                "the route or its router."))
    return out


def rule_AUTH001(ctx):
    """Sensitive route without visible auth middleware (heuristic)."""
    out = []
    if ctx.lang == "go":
        return _auth001_go(ctx)
    if ctx.lang == "php":
        return _auth001_php(ctx)
    if ctx.lang == "cs":
        return _auth001_cs(ctx)
    if ctx.lang == "rb":
        return _auth001_rb(ctx)
    if ctx.lang == "rs":
        return _auth001_rs(ctx)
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
        # Flask-style: @app.route('/admin/...') — check decorator above  # loophalt: skip=AUTH001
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


_CORS001_PATS = {
    "js": [re.compile(r"(?i)Access-Control-Allow-Origin['\"]?\s*\]?\s*[,=:]\s*['\"]\*['\"]"),
           re.compile(r"origin\s*:\s*['\"]\*['\"]")],
    "py": [re.compile(r"(?i)Access-Control-Allow-Origin['\"]?\s*\]?\s*[,=:]\s*['\"]\*['\"]"),
           re.compile(r"allow_origins\s*=\s*\[[^\]]*\*[^\]]*\]"),
           re.compile(r"CORS\s*\([^)]*origins\s*=\s*['\"]\*['\"]")],
    "go": [re.compile(r"Access-Control-Allow-Origin[\"']?\s*[:=]\s*[\"']\*"),
           re.compile(r"AllowedOrigins\s*:\s*\[\]string\{\s*\"\*\"")],
    "php": [re.compile(r"Access-Control-Allow-Origin:\s*\*"),
            re.compile(r"header\s*\(\s*['\"]Access-Control-Allow-Origin:\s*\*")],
    "rs": [re.compile(r"\bCors::permissive\s*\("),
           re.compile(r"\.allow_any_origin\s*\("),
           re.compile(r"\.allow_origin\s*\(\s*Any\b"),
           re.compile(r"\bAllowOrigin::any\s*\(")],
}


def rule_CORS001(ctx):
    """Wildcard CORS origin."""
    pats = _CORS001_PATS
    return regex_rule(
        ctx, "CORS001", "medium", "Wildcard CORS origin (*)", pats,
        "Any website can read responses from this API, enabling CSRF-style "
        "data theft when credentials are involved.",
        "Allowlist explicit origins instead of '*'.")


_JWT_GO_UNVERIFIED = re.compile(r"\bParseUnverified\s*\(")
_JWT_GO_PARSE = re.compile(r"(?:[A-Za-z_]\w*\.)?(Parse(?:WithClaims)?)\s*\(")
_JWT_CS_PARSE = re.compile(
    r"\bnew\s+JwtSecurityToken\s*\(|\bRead(?:Jwt)?Token\s*\(")
_JWT_CS_NO_VERIFY = re.compile(
    r"\bValidateIssuerSigningKey\s*=\s*false\b")


def _jwt_go_call_args(text, open_idx):
    """Top-level comma-split of the call starting at open_idx ('(').

    Returns the argument strings ([] when the parens never close).
    Strings and comments are already blanked by the caller, so only
    bracket depth matters.
    """
    depth = 0
    args = []
    start = open_idx + 1
    for pos in range(open_idx, len(text)):
        ch = text[pos]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                args.append(text[start:pos].strip())
                return args
        elif ch == "," and depth == 1:
            args.append(text[start:pos].strip())
            start = pos + 1
    return []


def _go_blank_multiline(text):
    """Blank /* */ block comments and multi-line raw strings.

    _code_line strips // comments and _strip_strings blanks string
    contents, but both work per line: a block comment or a backtick
    raw string spanning lines leaks its middle lines through as code,
    so a call named only inside one would false-positive. Blank the
    contents (newlines kept, so line numbers stay aligned); regular
    "..." strings cannot span lines in Go, so per-line handling is
    enough for them.
    """
    out = []
    i, n = 0, len(text)
    in_block = False
    in_raw = False
    in_line = False
    in_str = None
    while i < n:
        ch = text[i]
        if in_block:
            if text.startswith("*/", i):
                out.append("  ")
                in_block = False
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if in_raw:
            if ch == "`":
                out.append(ch)
                in_raw = False
            else:
                out.append("\n" if ch == "\n" else " ")
            i += 1
            continue
        if in_line:
            out.append(ch)
            if ch == "\n":
                in_line = False
            i += 1
            continue
        if in_str:
            out.append(ch)
            if ch == "\\":
                if i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                i += 1
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if text.startswith("/*", i):
            out.append("  ")
            in_block = True
            i += 2
            continue
        if text.startswith("//", i):
            out.append("//")
            in_line = True
            i += 2
            continue
        if ch == "`":
            out.append(ch)
            in_raw = True
            i += 1
            continue
        if ch in "\"'":
            out.append(ch)
            in_str = ch
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _jwt001_go(ctx):
    """Go (golang-jwt/jwt): ParseUnverified always skips verification,
    and jwt.Parse / ParseWithClaims with a nil key function verifies
    nothing either. A real key function stays silent."""
    blanked = _go_blank_multiline("\n".join(ctx.lines))
    code = [_strip_strings(_code_line(line, "go"))
            for line in blanked.split("\n")]
    text = "\n".join(code)
    out = []
    for m in _JWT_GO_UNVERIFIED.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        out.append(ctx.hit(
            "JWT001", "high", "JWT parsed without verification", line,
            "ParseUnverified() decodes the token without checking its "
            "signature at all, so anyone can forge claims (e.g. "
            "admin=true) and be trusted as that user.",
            "Use jwt.ParseWithClaims with a key function that returns "
            "the verification key and checks the signing method "
            "(token.Method.(*jwt.SigningMethodHMAC))."))
    for m in _JWT_GO_PARSE.finditer(text):
        name = m.group(1)
        args = _jwt_go_call_args(text, m.end() - 1)
        key_idx = 1 if name == "Parse" else 2
        if len(args) <= key_idx or args[key_idx] != "nil":
            continue
        line = text.count("\n", 0, m.start()) + 1
        out.append(ctx.hit(
            "JWT001", "high", "JWT parsed without verification", line,
            f"{name}() called with a nil key function verifies "
            "nothing — any forged token is accepted as genuine.",
            "Pass a key function that returns the verification key and "
            "checks the signing method "
            "(token.Method.(*jwt.SigningMethodHMAC)), and pin the "
            "allowed algorithms with jwt.WithValidMethods."))
    return out


def _jwt001_cs(ctx):
    """C# (System.IdentityModel.Tokens.Jwt): new JwtSecurityToken /
    JwtSecurityTokenHandler.ReadJwtToken / ReadToken parse the token
    without checking its signature, and a TokenValidationParameters
    with ValidateIssuerSigningKey = false verifies nothing either.
    A real ValidateToken() call with verification enabled stays
    silent."""
    code = [_strip_strings(_code_line(line, "cs")) for line in ctx.lines]
    text = "\n".join(code)
    out = []
    for m in _JWT_CS_PARSE.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        out.append(ctx.hit(
            "JWT001", "high", "JWT decoded without verification", line,
            "JwtSecurityToken / ReadJwtToken() parses the token without "
            "checking its signature at all, so anyone can forge claims "
            "(e.g. admin=true) and be trusted as that user.",
            "Always use JwtSecurityTokenHandler.ValidateToken() with "
            "TokenValidationParameters that verify the issuer signing "
            "key and pin the allowed algorithms."))
    for m in _JWT_CS_NO_VERIFY.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        out.append(ctx.hit(
            "JWT001", "high", "JWT decoded without verification", line,
            "TokenValidationParameters with ValidateIssuerSigningKey = "
            "false verifies nothing — any forged token is accepted as "
            "genuine.",
            "Set ValidateIssuerSigningKey = true with an IssuerSigningKey "
            "and pin the allowed algorithms."))
    return out


_JWT001_PATS = {
    "js": [re.compile(r"(?i)\bjwt\.decode\s*\(")],
    "py": [re.compile(r"(?i)\bjwt\.decode\s*\(")],
    "go": [],
    "php": [re.compile(r"(?i)JWT::decode\s*\(")],
    # Rust (jsonwebtoken): dangerous_insecure_decode never verifies
    # the signature, and Validation with Algorithm::None disables
    # signature checking. A verified decode with an explicit
    # algorithm (e.g. HS256), or decode_header for header peeking,
    # stays silent (issue #471).
    "rs": [re.compile(r"\bdangerous_insecure_decode\s*(?:::<[^>]*>)?\s*\("),
           re.compile(r"\bValidation::new\s*\(\s*Algorithm::None\s*\)")],
}


def rule_JWT001(ctx):
    """JWT decoded without verification."""
    if ctx.lang == "go":
        return _jwt001_go(ctx)
    if ctx.lang == "cs":
        return _jwt001_cs(ctx)
    pats = _JWT001_PATS
    if ctx.lang == "rs":
        why = ("dangerous_insecure_decode() / Validation::new("  # loophalt: skip=JWT001
               "Algorithm::None) decodes the token without checking "
               "its signature. Trusting its claims for auth lets "
               "attackers forge tokens (alg=none / key confusion).")
        fix = ("Always use decode() with Validation::new("
               "Algorithm::HS256) (or your RS256) and an explicit "
               "algorithms allowlist.")
    else:
        why = ("jwt.decode() does NOT verify the signature. Trusting "  # loophalt: skip=JWT001
               "its claims for auth lets attackers forge tokens "
               "(alg=none / key confusion).")
        fix = ("Always use jwt.verify() (or equivalent) with an "
               "explicit algorithms allowlist.")
    out = []
    for i, line in enumerate(ctx.lines, 1):
        for pat in pats[ctx.lang]:
            if re.search(pat, line):
                # jwt.decode(..., {complete:true}) style is fine for header  # loophalt: skip=JWT001
                # peeking; flag the risky verify-less trust pattern
                out.append(ctx.hit(
                    "JWT001", "high", "JWT decoded without verification", i,
                    why, fix))
                break
    return out


_TLS001_PATS = {
    "js": [re.compile(r"rejectUnauthorized\s*:\s*false")],
    "py": [re.compile(r"\bverify\s*=\s*False\b")],
    "php": [re.compile(r"CURLOPT_SSL_VERIFYPEER\s*,\s*false")],
    "rb": [re.compile(r"\.\s*verify_mode\s*=(?:\s|\\\r?\n)*OpenSSL::SSL::VERIFY_NONE\b")],
    "rs": [re.compile(r"danger_accept_invalid_certs\s*\(\s*true\s*\)")],
}


def rule_TLS001(ctx):
    """TLS certificate verification disabled."""
    pats = _TLS001_PATS
    why = ("Disabling certificate verification opens every HTTPS call to "
           "man-in-the-middle interception and credential theft.")
    fix = ("Keep verification enabled; pin or properly provision CA certs "
           "instead of disabling the check.")
    if ctx.lang == "rb":
        findings = []
        source = _rb_hash_code(ctx.lines)
        spans = _rb_string_spans(source)
        seen_lines = set()
        for match in re.finditer(pats["rb"][0], source):
            if any(start <= match.start() < end
                   for start, end, _interp in spans):
                continue
            line = source.count("\n", 0, match.start()) + 1
            if line not in seen_lines:
                findings.append(ctx.hit(
                    "TLS001", "high", "TLS verification disabled", line, why, fix))
                seen_lines.add(line)
        return findings
    return regex_rule(
        ctx, "TLS001", "high", "TLS verification disabled", pats, why, fix)


# ---------------------------------------------------------------------------
# DBG — debug mode / error leaks
# ---------------------------------------------------------------------------

def _dbg001_rb_test_file(path):
    """True when a Ruby path looks like a test/spec file.

    Debugger calls in tests are ordinary development practice, not
    debug code shipped to production. Rails/Minitest uses test/ and
    RSpec uses spec/; *_test.rb / *_spec.rb / test_*.rb cover the
    filename conventions. The plural tests/ segment is deliberately
    not matched: it is not a Rails convention, and this repo's own
    fixtures live under tests/fixtures.
    """
    parts = [p.lower() for p in re.split(r"[/\\]", path or "") if p]
    if not parts:
        return False
    base = parts[-1]
    if base.endswith(("_test.rb", "_spec.rb")) \
            or base.startswith("test_"):
        return True
    return any(p in ("test", "spec", "specs") for p in parts[:-1])


def _dbg001_rb_nonprod_env(path):
    """True for a Rails development/test environment config file.

    config/environments/development.rb and test.rb set
    consider_all_requests_local = true by default; detailed error
    pages there never reach production users.
    """
    parts = [p.lower() for p in re.split(r"[/\\]", path or "") if p]
    return len(parts) >= 2 and parts[-2] == "environments" \
        and parts[-1] in ("development.rb", "test.rb")


_RB_DBG_CONFIG = re.compile(
    r"\bconsider_all_requests_local\s*=\s*true\b")
_RB_DBG_CALL = re.compile(
    r"\bbinding\.(?:pry|irb)\b"
    r"|(?:^|;|\bthen\b|\bdo\b)\s*(?:byebug|debugger)\b(?!\s*[=:])")


def _dbg001_rb(ctx, why, fix):
    """Ruby DBG001 on comment- and literal-stripped lines.

    Flags Rails' debug-mode switch set to a literal true and debugger
    entry points (binding.pry / binding.irb / byebug / debugger) left
    in shipped code. Comments and inert string contents are stripped
    first, so a commented-out or quoted debugger call stays silent,
    while live #{...} interpolation is kept and still detected. An
    env-gated setting (`= Rails.env.development?`, `= ENV[...]`, or a
    trailing if/unless modifier) is not a literal true and stays
    silent, as do debugger calls in test/spec files.
    """
    test_file = _dbg001_rb_test_file(ctx.path)
    nonprod_env = _dbg001_rb_nonprod_env(ctx.path)
    out = []
    for i, raw in enumerate(ctx.lines, 1):
        code = _rb_strip_literals(_code_line(raw, "rb"))
        m = _RB_DBG_CONFIG.search(code)
        if m and not nonprod_env:
            tail = code[m.end():].split(";")[0]
            gated = re.search(r"\b(?:if|unless)\b", tail) \
                or re.search(r"\bRails\.env\b|\bENV\s*(?:\[|\.fetch)",
                             code)
            if not gated:
                out.append(ctx.hit("DBG001", "medium",
                                   "Debug mode enabled", i, why, fix))
                continue
        if not test_file and _RB_DBG_CALL.search(code):
            out.append(ctx.hit("DBG001", "medium",
                               "Debug mode enabled", i, why, fix))
    return out


_CS_DBG_CALL = re.compile(r"\.UseDeveloperExceptionPage\s*\(")
_CS_DBG_DEV = re.compile(
    r"\.IsDevelopment\s*\(\s*\)"
    r"|\.IsEnvironment\s*\(\s*\"Development\"\s*\)"
    r"|\bEnvironmentName\s*==\s*\"Development\"")
_CS_DBG_TOKEN = re.compile(
    r"\bif\s*\(|\belse\b|[{};]|\.UseDeveloperExceptionPage\s*\(")


def _cs_dbg_condition_gate(cond):
    """True/False if an if-condition gates on the Development
    environment, else None (not an environment check)."""
    m = _CS_DBG_DEV.search(cond)
    if not m:
        return None
    before = cond[:m.start()].rstrip()
    after = cond[m.end():].lstrip()
    negated = bool(re.search(r"!\s*[\w.]*$", before)) \
        or after.startswith("== false") or after.startswith("!= true")
    return not negated


def _dbg001_cs(ctx, why, fix):
    """C# DBG001: UseDeveloperExceptionPage() wired unconditionally.

    ASP.NET Core's developer exception page ships stack traces and
    request details to anyone who triggers an error, so it must be
    gated behind an environment check. A call inside an
    `if (...IsDevelopment())` block (braced, brace-less, or the else
    branch of a negated check), or after an early return for
    non-Development environments, stays silent; every other call
    fires. Calls named only in a comment or a string stay silent.
    """
    out = []
    stack = []            # (gated, if_gate or None) per open brace
    pending = None        # gate of an if/else awaiting its body
    pending_is_if = False
    last_if_gate = None   # gate of the if-block most recently closed
    early_gate_depth = None
    for i, raw in enumerate(ctx.lines, 1):
        code = _code_line(raw, "cs")
        pos = 0
        while True:
            m = _CS_DBG_TOKEN.search(code, pos)
            if not m:
                break
            tok = m.group(0)
            pos = m.end()
            if _in_string(code, m.start(), "cs"):
                continue
            if tok.startswith("if"):
                depth = 1
                j = m.end()
                while j < len(code) and depth:
                    if code[j] == "(":
                        depth += 1
                    elif code[j] == ")":
                        depth -= 1
                    j += 1
                gate = _cs_dbg_condition_gate(code[m.end():j - 1])
                if pending is not None and not pending_is_if:
                    # else-if: both conditions must hold to be gated.
                    gate = pending if gate is None \
                        else bool(pending and gate)
                pending = gate
                pending_is_if = True
                pos = j
            elif tok == "else":
                pending = (not last_if_gate) if last_if_gate is not None \
                    else False
                pending_is_if = False
            elif tok == "{":
                stack.append((bool(pending),
                              pending if pending_is_if else None))
                pending = None
                pending_is_if = False
            elif tok == "}":
                if stack:
                    _gated, if_gate = stack.pop()
                    if if_gate is not None:
                        last_if_gate = if_gate
                if early_gate_depth is not None \
                        and len(stack) < early_gate_depth:
                    early_gate_depth = None
                pending = None
                pending_is_if = False
            elif tok == ";":
                if pending is False and pending_is_if and re.search(
                        r"\b(?:return|throw)\b", code[:m.start()]):
                    # if (!IsDevelopment()) return; — what follows in
                    # this block only runs in Development.
                    early_gate_depth = len(stack)
                pending = None
                pending_is_if = False
            else:  # the UseDeveloperExceptionPage( call itself
                gated = bool(pending) or any(g for g, _ in stack) \
                    or (early_gate_depth is not None
                        and len(stack) >= early_gate_depth)
                if not gated:
                    out.append(ctx.hit("DBG001", "medium",
                                       "Debug mode enabled", i,
                                       why, fix))
    return out


_RS_DBG_CALL = re.compile(
    r"(?<![\w:.])(?:(?:std|core)::)?dbg\s*!\s*[(\[{]")


def _dbg001_rs_test_file(path):
    """True when a Rust path looks like a test target.

    Cargo compiles every .rs file directly under a tests/ directory as
    an integration test, and *_test.rs / *_tests.rs are test-name
    conventions; debug calls there are ordinary development practice.
    A file nested below tests/ (this repo's fixtures, for instance) is
    not a Cargo test target, so it still counts as shipped code.
    """
    parts = [p.lower() for p in re.split(r"[/\\]", path or "") if p]
    if not parts:
        return False
    if parts[-1].endswith(("_test.rs", "_tests.rs")):
        return True
    return len(parts) >= 2 and parts[-2] == "tests"


def _rs_blank_test_fns(code):
    """Masked Rust code with test-only function bodies blanked, so a
    debugging aid kept in a #[test] / #[cfg(test)] function is not
    read as shipped code."""
    out = list(code)
    for m in re.finditer(
            r"#\[\s*(?:test|cfg\s*\(\s*test\s*\))\s*\]\s*"
            r"(?:#\[[^\]]*\]\s*)*"
            r"(?:pub\s+)?(?:async\s+)?fn\s+\w+\s*\([^)]*\)[^{;]*\{",
            code):
        depth, i = 1, m.end()
        while i < len(code) and depth:
            depth += {"{": 1, "}": -1}.get(code[i], 0)
            if code[i] != "\n":
                out[i] = " "
            i += 1
    return "".join(out)


def _dbg001_rs(ctx, why, fix):
    """Rust DBG001 on comment-, literal- and test-only-code-stripped code.

    The std dbg! macro prints the expression, source file and line to
    stderr, so a call left in shipped code writes runtime values
    (often user-controlled) into the logs. Comments, strings and char
    literals are blanked first, and #[cfg(test)] module bodies and
    #[test] function bodies are blanked too, so a commented-out or
    quoted call and a debugging aid kept in unit tests stay silent.
    Debug calls in test targets (tests/foo.rs, *_test.rs, *_tests.rs)
    are silent as well. A macro named by a longer identifier (my_dbg!)
    or reached through a dot or another path (x.dbg!, foo::dbg!) is
    not std's dbg! and stays silent.
    """
    if _dbg001_rs_test_file(ctx.path):
        return []
    code = _rs_mask_strings_and_comments("\n".join(ctx.lines))
    code = _rs_blank_test_modules(code)
    code = _rs_blank_test_fns(code)
    out = []
    seen_line = 0
    for m in _RS_DBG_CALL.finditer(code):
        line = code.count("\n", 0, m.start()) + 1
        if line == seen_line:
            continue        # one finding per line
        seen_line = line
        out.append(ctx.hit("DBG001", "medium", "Debug mode enabled",
                           line, why, fix))
    return out


_DBG001_PATS = {
    "js": [re.compile(r"(?i)\bdebug\s*:\s*true\b")],
    "py": [re.compile(r"\bapp\.run\s*\([^)]*debug\s*=\s*True"),
           re.compile(r"(?i)^DEBUG\s*=\s*True")],
    "go": [re.compile(r"_\s+\"net/http/pprof\""),
           re.compile(r"\bpprof\.(?:Handler|Index|Cmdline|Profile|Symbol|Trace)\b"),
           re.compile(r"_\s+\"expvar\""),
           re.compile(r"\bexpvar\.Handler\s*\(")],
    "php": [re.compile(r"ini_set\s*\(\s*['\"]display_errors['\"]\s*,\s*['\"]?1"),
            re.compile(r"(?i)\bdisplay_errors\s*=\s*On")],
}


def rule_DBG001(ctx):
    """Debug mode enabled."""
    why = ("Debug mode exposes stack traces, the interactive debugger "
           "and config values to anyone who triggers an error.")
    if ctx.lang == "cs":
        return _dbg001_cs(
            ctx, why,
            "Gate UseDeveloperExceptionPage() behind "
            "app.Environment.IsDevelopment() so the developer "
            "exception page never ships to production.")
    if ctx.lang == "rb":
        return _dbg001_rb(
            ctx, why,
            "Set config.consider_all_requests_local = false in "
            "production (env-gated config) and remove binding.pry / "
            "byebug / debugger calls before shipping.")
    if ctx.lang == "rs":
        return _dbg001_rs(
            ctx, why,
            "Remove dbg! calls before shipping and log through "
            "tracing/log at an appropriate level when diagnostics "
            "are needed.")
    pats = _DBG001_PATS
    return regex_rule(
        ctx, "DBG001", "medium", "Debug mode enabled", pats, why,
        "Disable debug in production (env-gated config, DEBUG=False; "
        "in Go, build-tag or flag-gate the pprof/expvar debug server, "
        "or serve it on a separate localhost-only listener).")


def _err001_rb_stmt(text):
    """Text up to the first ';' at bracket depth 0 (end of statement).

    A ';' inside a render/halt argument list (e.g. inside #{...} or a
    hash) is not a statement end, so bracket depth is tracked.
    """
    depth = 0
    for k, ch in enumerate(text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == ";" and depth == 0:
            return text[:k]
    return text


def _err001_rb_args_leak(args, needs_form):
    """True if render/halt args leak exception details to the client.

    A render leaks only through a response body form (json/plain/status/
    body); a halt body is the response itself, so any exception detail
    in its args leaks. Rescue variables are usually `e`, but `error`,
    `exception` and `err` are common too; `$!` is the implicit exception.
    """
    if needs_form and not re.search(r"\b(?:json|plain|status|body)\s*:", args):
        return False
    return re.search(
        r"(?:\b(?:e|error|exception|err)\.(?:message|full_message|backtrace|to_s)"
        r"|\$!\.(?:message|full_message|backtrace|to_s))\b", args) is not None


def _err001_rb_hit(code, start):
    """True if a render/halt call starting on code[start - 1] leaks."""
    line = code[start - 1]
    if not re.search(r"\b(?:render|halt)\b", line):
        return False
    for func_pat, needs_form in ((r"\brender\b", True), (r"\bhalt\b", False)):
        # Parenthesised calls: args may span lines until parens balance.
        for args in _iter_call_args(code, start, func_pat):
            if _err001_rb_args_leak(args, needs_form):
                return True
        # Command-style calls: rest of the line, joined across lines
        # while a hash/array stays open (multiline render json: {...}).
        for m in re.finditer(func_pat + r"(?!\s*\()", line):
            args = _err001_rb_stmt(line[m.end():])
            depth = sum(args.count(c) for c in "([{") - sum(
                args.count(c) for c in ")]}")
            j = start
            while depth > 0 and j < len(code) and j - start < 8:
                args += "\n" + _err001_rb_stmt(code[j])
                depth = sum(args.count(c) for c in "([{") - sum(
                    args.count(c) for c in ")]}")
                j += 1
            if _err001_rb_args_leak(args, needs_form):
                return True
    return False


def _err001_rb(ctx, why, fix):
    """Ruby ERR001 on comment- and literal-stripped lines.

    Comments and inert string contents are stripped first (via the same
    helpers PATH001 uses), so a commented-out render or a quoted example
    stays silent, while live #{...} interpolation is kept and still
    detected.
    """
    code = [_rb_strip_literals(_code_line(l, "rb")) for l in ctx.lines]
    return [ctx.hit("ERR001", "medium", "Exception details leaked to client",
                    i, why, fix)
            for i in range(1, len(code) + 1) if _err001_rb_hit(code, i)]


def rule_ERR001(ctx):
    """Stack traces / exception details sent to the client."""
    why = ("Stack traces and raw exception messages disclose paths, library "
           "versions and internals that help attackers aim exploits.")
    fix = ("Log the full error server-side; return a generic message and "
           "correlation ID to the client.")
    if ctx.lang == "rb":
        return _err001_rb(ctx, why, fix)
    pats = {
        "js": [r"\.(send|json)\s*\([^)]*err\.stack",
               r"\.(send|json)\s*\([^)]*\.stack\b"],
        "py": [r"(return|send)[^;\n]*traceback\.format_exc\s*\("],
        "go": [r"(?i)(http\.Error|WriteHeader)[^;\n]*err\.Error\(\)"],
        "php": [r"\b(die|echo|print)\s*\(\s*\$e->getMessage\s*\(\s*\)",
                r"\becho\s+\$e->getMessage\s*\(\s*\)"],
        # C# (issue #709): ASP.NET Core handlers commonly return the
        # exception straight to the caller — `return StatusCode(500,
        # ex.Message)`, minimal-API `Results.Problem(ex.ToString())` /
        # `Results.BadRequest(ex.Message)` and `Content(ex.StackTrace)`.
        # The first two patterns cover any `return` carrying the
        # exception's Message / StackTrace / ToString(); the last two
        # cover the same response helpers when the result is assigned
        # instead of returned. A generic message or server-side-only
        # logging (Console.Error.WriteLine(ex.Message)) stays silent.
        "cs": [r"\breturn\b[^;\n]*\b(?:ex|e|error|exception|err)\.(?:InnerException\.)?(?:Message|StackTrace)\b",
               r"\breturn\b[^;\n]*\b(?:ex|e|error|exception|err)\.ToString\s*\(\s*\)",
               r"\b(?:Results\.(?:Problem|BadRequest|Json|Content)|Problem|StatusCode|Ok|BadRequest|Json|Content|Response\.Write)\s*\([^;\n]*\b(?:ex|e|error|exception|err)\.(?:InnerException\.)?(?:Message|StackTrace)\b",
               r"\b(?:Results\.(?:Problem|BadRequest|Json|Content)|Problem|StatusCode|Ok|BadRequest|Json|Content|Response\.Write)\s*\([^;\n]*\b(?:ex|e|error|exception|err)\.ToString\s*\(\s*\)"],
    }
    return regex_rule(
        ctx, "ERR001", "medium", "Exception details leaked to client", pats,
        why, fix)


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
    elif ctx.lang == "cs":
        # Json.NET with type-name handling switched on: a
        # JsonConvert.DeserializeObject / PopulateObject call is a sink
        # only when it runs under dangerous settings — a settings
        # variable assigned TypeNameHandling.All / Auto / Arrays /
        # Objects (at declaration or later), or an inline settings
        # object carrying one of those values. A plain call with
        # default settings (or TypeNameHandling.None) stays silent,
        # as does a constant payload.
        code_lines = [_code_line(l, "cs") for l in ctx.lines]
        code_text = "\n".join(code_lines)
        tnh = (r"TypeNameHandling\s*=\s*(?:[A-Za-z_][\w.]*\s*\.\s*)?"
               r"(All|Auto|Arrays|Objects)\b")
        if not re.search(tnh, code_text):
            return out
        dangerous = set()
        for m in re.finditer(
                r"(?:var\s+|JsonSerializerSettings\s+)?([A-Za-z_]\w*)"
                r"\s*=\s*new\s+JsonSerializerSettings\s*\{([^}]*)\}",
                code_text):
            if re.search(tnh, m.group(2)):
                dangerous.add(m.group(1))
        for m in re.finditer(
                r"([A-Za-z_]\w*)\s*\.\s*TypeNameHandling\s*=\s*"
                r"(?:[A-Za-z_][\w.]*\s*\.\s*)?(All|Auto|Arrays|Objects)\b",
                code_text):
            dangerous.add(m.group(1))
        for i, line in enumerate(ctx.lines, 1):
            code = code_lines[i - 1]
            if "JsonConvert" not in code:
                continue
            for pat, sink in (
                    (r"JsonConvert\.DeserializeObject(?:<[^>]*>)?",
                     "DeserializeObject"),
                    (r"JsonConvert\.PopulateObject", "PopulateObject")):
                for args in _iter_call_args(ctx.lines, i, pat):
                    # The call must run under dangerous settings: a
                    # tracked settings variable, or an inline settings
                    # object with a dangerous TypeNameHandling value.
                    under = re.search(tnh, args) is not None
                    if not under:
                        for arg in _split_top_level_args(args):
                            if arg.strip() in dangerous:
                                under = True
                                break
                    if not under:
                        continue
                    first = _first_arg(args).strip()
                    if _is_constant_payload(first):
                        continue  # constant payload: inert
                    taint_var, taint_src = ctx.flow(first, i)
                    if taint_var or taint_src:
                        out.append(ctx.hit(
                            "DESER001", "high",
                            "JsonConvert.%s on user-controlled input" % sink,
                            i,
                            "JsonConvert.%s with TypeNameHandling enabled "
                            "deserializes attacker-controlled JSON — the "
                            "$type field instantiates arbitrary types, "
                            "turning untrusted JSON into code execution."
                            % sink,
                            "Never deserialize untrusted JSON with "
                            "TypeNameHandling switched on. Use the default "
                            "settings (or TypeNameHandling.None), or "
                            "System.Text.Json instead.",
                            taint=_taint_note(taint_var, taint_src, sink)))
                    else:
                        out.append(ctx.hit(
                            "DESER001", "medium",
                            "JsonConvert.%s on dynamic data" % sink, i,
                            "JsonConvert.%s with TypeNameHandling enabled "
                            "on data of unknown origin is arbitrary code "
                            "execution if the data is ever "
                            "attacker-controlled — the $type field "
                            "instantiates arbitrary types." % sink,
                            "Use the default settings (or "
                            "TypeNameHandling.None) for untrusted JSON, or "
                            "System.Text.Json instead."))
    return out


# ---------------------------------------------------------------------------
# NOSQL — NoSQL injection
# ---------------------------------------------------------------------------

_NOSQL_SINKS = {
    "js": re.compile(r"\.(find|findOne|findById|updateOne|updateMany|deleteOne|"
          r"deleteMany|replaceOne|aggregate|countDocuments)\s*\("),
    "py": re.compile(r"\.(find|find_one|update_one|update_many|delete_one|"
          r"delete_many|aggregate|count_documents)\s*\("),
    "php": re.compile(r"->(find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|"
           r"updateMany|deleteOne|deleteMany|replaceOne|aggregate|"
           r"countDocuments)\s*\("),
    # Go (mongo-driver): same method set, capitalised as the driver spells
    # them. FindById has no Go counterpart; the driver has FindOne.
    # FindOneAndUpdate/Delete/Replace are the driver's find-and-modify
    # methods — a request-derived filter passed to them is NOSQL001 too.
    "go": re.compile(r"\.(Find|FindOne|FindOneAndUpdate|FindOneAndDelete|"
          r"FindOneAndReplace|UpdateOne|UpdateMany|DeleteOne|DeleteMany|"
          r"ReplaceOne|Aggregate|CountDocuments)\s*\("),
    # C# (MongoDB.Driver, issue #473): same method set as Go, plus
    # BsonDocument.Parse, which turns a raw string straight into the
    # query document — user input there is injection by construction.
    "cs": re.compile(r"\.(Find|FindOne|FindOneAndUpdate|FindOneAndDelete|"
          r"FindOneAndReplace|UpdateOne|UpdateMany|DeleteOne|DeleteMany|"
          r"ReplaceOne|Aggregate|CountDocuments)\s*\(|"
          r"BsonDocument\.Parse\s*\("),
    # Rust (mongodb driver, issue #596): snake_case collection methods.
    "rs": re.compile(r"\.(find|find_one|find_one_and_update|find_one_and_delete|"
          r"find_one_and_replace|update_one|update_many|delete_one|"
          r"delete_many|replace_one|aggregate|count_documents)\s*\("),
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


# Go scalar conversions of a request read (strconv.Atoi(r.FormValue("id")),
# strconv.Itoa(id), int64(q)): the value is a scalar, so it cannot smuggle
# an operator array or $where — same idea as the PHP scalar handling above.
_GO_SCALAR_CALL_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:strconv\.(?:Atoi|Itoa|ParseInt|ParseUint|ParseFloat"
    r"|ParseBool)|(?:int|int8|int16|int32|int64|uint|uint8|uint16|uint32"
    r"|uint64|float32|float64|bool))\s*\(")
_GO_SCALAR_ONLY_RE = re.compile(
    r"\s*(?:strconv\.(?:Atoi|Itoa|ParseInt|ParseUint|ParseFloat|ParseBool)"
    r"|(?:int|int8|int16|int32|int64|uint|uint8|uint16|uint32|uint64"
    r"|float32|float64|bool))\s*\(.*\)\s*;?\s*")


# Python scalar conversions of a request read (int(request.args.get('n'))):
# the value is a scalar, so it cannot carry SQL syntax — same idea as
# the PHP/Go scalar handling above (issue #903).
_PY_SCALAR_ONLY_RE = re.compile(
    r"\s*(?:int|float)\s*\(.*\)\s*;?\s*")

# JS scalar conversions of a request read (Number(req.query.n)):
# same idea (issue #903).
_JS_SCALAR_ONLY_RE = re.compile(
    r"\s*(?:Number|parseInt|parseFloat)\s*\(.*\)\s*;?\s*")


def _go_strip_scalar(text):
    """Text with Go scalar conversions replaced by "0".

    Paren-aware: strconv.Atoi(r.FormValue("id")) nests a call, so a
    flat [^)]* cannot span it. A scalar result cannot carry a document
    or an operator, so it is inert for NOSQL001 either way.
    """
    out = []
    i = 0
    while True:
        m = _GO_SCALAR_CALL_RE.search(text, i)
        if not m:
            out.append(text[i:])
            break
        out.append(text[i:m.start()])
        depth = 0
        j = m.end() - 1  # at the opening paren
        in_str = None
        while j < len(text):
            ch = text[j]
            if in_str:
                if ch == "\\":
                    j += 2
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
                    break
            j += 1
        out.append("0")
        i = j + 1
    return "".join(out)


_SCALAR_CALL_RES = {
    "py": re.compile(r"(?<![A-Za-z0-9_])(?:int|float)\s*\("),
    "js": re.compile(r"(?<![A-Za-z0-9_$])(?:Number|parseInt|parseFloat)\s*\("),
}


def _strip_scalar_calls(text, lang):
    """Text with scalar-conversion calls replaced by "0" (issue #903).

    Paren-aware: int(request.args.get('n')) nests a call, so a flat
    [^)]* cannot span it. A scalar result cannot carry SQL syntax, so
    it is inert for the SQL rules. PHP reuses the existing
    superglobal-cast pattern; Go reuses _go_strip_scalar.
    """
    if lang == "php":
        return _PHP_SCALAR_SRC_RE.sub("0", text)
    if lang == "go":
        return _go_strip_scalar(text)
    call_re = _SCALAR_CALL_RES.get(lang)
    if call_re is None:
        return text
    out = []
    i = 0
    while True:
        m = call_re.search(text, i)
        if not m:
            out.append(text[i:])
            break
        out.append(text[i:m.start()])
        depth = 0
        j = m.end() - 1  # at the opening paren
        in_str = None
        while j < len(text):
            ch = text[j]
            if in_str:
                if ch == "\\":
                    j += 2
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
                    break
            j += 1
        out.append("0")
        i = j + 1
    return "".join(out)


_SQLI_SCALAR_ONLY = {
    "php": _PHP_SCALAR_ONLY_RE,
    "go": _GO_SCALAR_ONLY_RE,
    "py": _PY_SCALAR_ONLY_RE,
    "js": _JS_SCALAR_ONLY_RE,
}


def _sqli_scalar_only(ctx, text, lineno, lang):
    """True when every dynamic part of a SQL sink argument is a scalar
    cast (issue #903): a numeric cast cannot carry SQL syntax, so the
    value is inert for the SQL rules.

    Mirrors the NOSQL001 scalar guard: a tainted variable counts only
    when its last assignment is exactly a scalar conversion, and raw
    request data reaching the sink outside a cast (inline, or via
    another variable) keeps the hit. A sink with no scalar part at
    all returns False, so untainted string building keeps its
    existing behaviour.
    """
    stripped = _strip_scalar_calls(text, lang)
    if any(re.search(p, stripped) for p in TAINT_SOURCES[lang]):
        return False
    asof = ctx.taint_asof(lineno)
    mentioned = [v for v in asof if word_in(text, v)]
    if lang == "go":
        # The file-wide taint map does not track function scope, so a
        # same-named variable tainted in another function must not
        # block the guard — NOSQL001 drops such taint the same way
        # (_go_var_in_scope). A tuple assignment (id, _ := Atoi(...))
        # taints only `_`, so the sink's id is out of scope here and
        # the stripped strconv.Itoa call is what proves it scalar.
        mentioned = [v for v in mentioned
                     if _go_var_in_scope(ctx, v, lineno)]
    if not mentioned:
        return stripped != text
    pat = _SQLI_SCALAR_ONLY.get(lang)
    return pat is not None and all(
        pat.fullmatch(asof[v] or "") for v in mentioned)


def _go_balance(text):
    """Net open-delimiter depth of string-stripped text (0 = balanced)."""
    depth = 0
    for ch in _strip_strings(text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
    return depth


_GO_FUNC_START_RE = re.compile(r"^\s*func\s")
_GO_MAP_WRITE_RE = re.compile(
    r"([A-Za-z_]\w*)\s*\[[^\]]*\]\s*=(?!=)\s*(.+)")


def _go_collect_rhs(ctx, rhs, lineno):
    """RHS text with continuation lines appended until balanced.

    A composite literal formatted across lines (bson.M{...} with the
    request value on a later line) is one assignment: the first line
    alone (bson.M{) carries no taint. Continuation lines are taken
    comment-stripped; depth is counted on string-stripped text so a
    brace inside a literal does not close the literal early.
    """
    text = rhs
    j = lineno  # 0-based index of the line after the assignment
    while _go_balance(text) > 0 and j < len(ctx.lines):
        nxt = _code_line(ctx.lines[j], "go")
        text += "\n" + nxt
        j += 1
    return text


def _go_var_rhs(ctx, var, upto, _depth=0, _seen=()):
    """(RHS, lineno) of the effective `var := ...` / `var = ...`
    assignment before line `upto` (1-based, exclusive), else (None, None).

    Only the latest assignment counts, so a filter rebuilt from
    literals after a tainted one stays clean — mirrors
    _php_var_shell_safe and _taint_step's indent rule. Used by
    NOSQL001: taint does not propagate through composite literals
    (issue #222), so a filter variable built with bson.M{...tainted...}
    is invisible to ctx.flow and its assignment has to be resolved here.

    Effective assignment: the last one, except a tainted assignment
    survives a later clean one that sits nested deeper (inside an
    if/else or other block) — the nested reassignment may not run, so
    the tainted path stays live. A clean reassignment at the same or
    an outer indent shadows it, as in _taint_step. Assignments are
    looked up only inside the enclosing function, so a same-named
    variable in another function cannot leak in (issue #157 review).

    Aliases are resolved recursively (f2 := f1 checks f1's filter),
    multiline composite literals are collected whole, and indexed map
    writes (filter["k"] = v) after the assignment are appended, since
    they populate the filter the query actually sees.
    """
    # Enclosing function: assignments before it belong to another scope.
    start = 0
    for idx in range(upto - 2, -1, -1):
        if _GO_FUNC_START_RE.match(_code_line(ctx.lines[idx], "go")):
            start = idx + 1
            break
    assigns = []
    for idx in range(start, upto - 1):
        code = _code_line(ctx.lines[idx], "go")
        m = _assign_match(code, ASSIGN_PATTERNS["go"][0], "go")
        if not m or m.group(1) != var:
            continue
        # avoid `==`, `!=`, `<=`, `>=` false matches
        before = code[m.start():]
        if re.match(r"[@$]{0,2}[A-Za-z_$\w]*\s*[=!<>]=\s*", before):
            continue
        assigns.append((m.group(2), idx + 1, _indent(ctx.lines[idx])))
    if not assigns:
        return None, None
    rhs, lineno, ind = assigns[-1]
    # A tainted assignment survives a later clean one nested deeper:
    # walk back for the latest tainted assignment that no assignment
    # between it and the last one shadows (a same-or-outer-indent
    # assignment in between always runs, so it shadows).
    for k in range(len(assigns) - 2, -1, -1):
        e_rhs, e_lineno, e_ind = assigns[k]
        if e_ind >= ind:
            continue
        if any(assigns[j][2] <= e_ind
               for j in range(k + 1, len(assigns) - 1)):
            continue
        full = _go_collect_rhs(ctx, e_rhs, e_lineno)
        tv, ts = ctx.flow(_strip_strings(full), e_lineno)
        if tv or ts:
            rhs, lineno, ind = e_rhs, e_lineno, e_ind
            break
    # Aliases: f2 := f1 resolves to f1's filter (depth-limited, and a
    # cycle such as f1 := f2; f2 := f1 stops at the first repeat).
    alias_target = None
    alias_lineno = None
    bare = re.fullmatch(r"\s*([A-Za-z_]\w*)\s*;?\s*", rhs)
    if bare and _depth < 4 and var not in _seen:
        alias_target = bare.group(1)
        alias_lineno = lineno
        r2, l2 = _go_var_rhs(ctx, alias_target, lineno, _depth + 1,
                             _seen + (var,))
        if r2 is not None:
            rhs, lineno = r2, l2
    rhs = _go_collect_rhs(ctx, rhs, lineno)
    # Indexed map writes populate the filter after its assignment
    # (and, for an alias, after the alias — both names share the map).
    write_from = alias_lineno if alias_target else lineno
    writes = []
    for idx in range(write_from, upto - 1):
        code = _code_line(ctx.lines[idx], "go")
        m = re.search(_GO_MAP_WRITE_RE, code)
        if m and (m.group(1) == var or m.group(1) == alias_target):
            writes.append(code)
    if writes:
        rhs = rhs + "\n" + "\n".join(writes)
    return rhs, lineno


def _go_var_in_scope(ctx, var, upto):
    """True if `var`'s taint at line `upto` comes from this function.

    A same-named variable tainted in another function (or an unseeded
    parameter) must not flag this sink: the file-wide taint map does
    not track function scope, so a `filter` tainted in func a would
    otherwise flag a clean `filter` parameter in func b. A parameter
    the inter-procedural pass seeded as tainted (every call site passes
    tainted data) is in scope for its own function's lines.
    """
    rhs, _lineno = _go_var_rhs(ctx, var, upto)
    if rhs is not None:
        return True
    for (name, start, end, _desc) in ctx.scoped:
        if name == var and start < upto <= end + 1:
            return True
    return False


def _go_call_text(ctx, i, m):
    """Full text of the sink call starting at match `m` on line `i`.

    A Mongo call split across lines (filter on a continuation line)
    is one call: collect lines until the delimiters balance. The
    finding is still reported on the sink line.
    """
    text = _code_line(ctx.lines[i - 1][m.start():], "go")
    depth = _go_balance(text)
    j = i  # 0-based index of the next line
    while depth > 0 and j < len(ctx.lines):
        nxt = _code_line(ctx.lines[j], "go")
        text += "\n" + nxt
        depth += _go_balance(nxt)
        j += 1
    return text


def _go_filter_arg(call_text):
    """Filter argument of a mongo-driver call.

    The filter is the argument after the context (Find(ctx, filter,
    ...)); when no context is passed it is the first argument. The
    update document and options are not the filter, so a tainted
    update with a literal filter stays silent. Returns the whole call
    text when it cannot be parsed, so a malformed call is still
    checked in full.
    """
    open_idx = call_text.find("(")
    if open_idx < 0:
        return call_text
    depth = 0
    in_str = None
    close_idx = -1
    j = open_idx
    while j < len(call_text):
        ch = call_text[j]
        if in_str:
            if ch == "\\":
                j += 2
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
                close_idx = j
                break
        j += 1
    if close_idx < 0:
        return call_text
    parts = _split_top_level_args(call_text[open_idx + 1:close_idx])
    if not parts:
        return call_text
    if len(parts) > 1 and re.match(
            r"\s*(?:context\.|ctx|c)\b", parts[0]):
        return parts[1]
    return parts[0]


def rule_NOSQL001(ctx):
    """User input flowing into a MongoDB-style query.

    Precision limit: Rust checks mongodb-driver sinks via a file-wide
    import/Collection/doc! gate and treats any tainted filter argument
    (including doc! variable bindings) as unsafe even for typed scalars.
    """
    out = []
    sink = _NOSQL_SINKS.get(ctx.lang)
    if not sink:
        return out
    # The PHP sink pattern is a bare method-name match, so it only applies
    # to files that use the MongoDB library (not e.g. Doctrine ORM repos).
    if ctx.lang == "php" and not any("MongoDB" in l for l in ctx.lines):
        return out
    # Same gate for Go: .Find/.FindOne/... exist on other types too, so
    # only files importing the mongo-driver are in scope. NOTE: the gate
    # is file-wide — a .Find on a non-Mongo receiver still fires when
    # the file imports mongo-driver (issue #157 review #10). Checking
    # the receiver's type is a separate design decision, not done here.
    if ctx.lang == "go" and not any("mongo-driver" in l for l in ctx.lines):
        return out
    # Same gate for C#: .Find/.FindOne/... exist on other types too, so
    # only files using the MongoDB driver are in scope (issue #473).
    if ctx.lang == "cs" and not any(
            s in l for l in ctx.lines
            for s in ("MongoDB.Driver", "IMongoCollection<", "MongoClient")):
        return out
    # Same gate for Rust: .find/.find_one/... exist on other types too, so
    # only files using the mongodb driver are in scope (issue #596).
    if ctx.lang == "rs" and not any(
            s in l for l in ctx.lines
            for s in ("mongodb::", "Collection<", "doc!")):
        return out
    for i, line in enumerate(ctx.lines, 1):
        scan_line = _code_line(line, "rs") if ctx.lang == "rs" else line
        m = sink.search(scan_line)
        if not m:
            continue
        args = scan_line[m.start():]
        if ctx.lang == "php":
            args = _PHP_SCALAR_SRC_RE.sub("0", args)
        checked = args
        taint_lineno = i
        if ctx.lang == "go":
            # The call may span lines and the filter may sit in a
            # variable: collect the whole call, then check only its
            # filter argument — a tainted update document or option
            # must not flag a literal filter. Scalar casts stay silent.
            args = _go_filter_arg(_go_call_text(ctx, i, m))
            args = _go_strip_scalar(args)
            checked = args
        elif ctx.lang == "rs":
            call_arg, _ = _call_args_at(scan_line[m.start():], r"\.[A-Za-z_]\w*")
            if call_arg is not None:
                parts = _split_top_level_args(call_arg)
                if parts:
                    args = parts[0]
                    checked = args
        taint_var, taint_src = ctx.flow(args, i)
        if ctx.lang == "go" and taint_var and not _go_var_in_scope(
                ctx, taint_var, i):
            # Taint from a same-named variable in another function (or
            # an unseeded parameter) is not this sink's data.
            taint_var = taint_src = None
        where_hit = "$where" in args
        if ctx.lang == "rs" and not (taint_var or taint_src):
            # A filter held in a variable (`let filter = doc! { ... };`)
            # may not carry direct assignment taint on `filter`. Resolve
            # identifiers against their most recent `let` binding.
            for name in re.findall(r"\b([A-Za-z_]\w*)\b", _strip_strings(args)):
                pat_let = re.compile(
                    r"^\s*let\s+(?:mut\s+)?" + re.escape(name)
                    + r"\b(?:\s*:[^=]+)?\s*=\s*(.+)")
                for j in range(i - 1, 0, -1):
                    lm = pat_let.match(_code_line(ctx.lines[j - 1], "rs"))
                    if lm:
                        rhs = lm.group(1)
                        if "$where" in rhs:
                            where_hit = True
                        taint_var, taint_src = ctx.flow(
                            _strip_strings(rhs), j)
                        if taint_var or taint_src:
                            taint_lineno = j
                        break
                if taint_var or taint_src:
                    break
        if ctx.lang == "go" and not (taint_var or taint_src):
            # A filter held in a variable (filter := bson.M{...}) is not
            # tainted: composite literals do not propagate taint (issue
            # #222). Resolve each identifier in the filter against its
            # last assignment and check that instead; string literals
            # are stripped first so a variable name quoted in the
            # filter cannot match itself. Taint is read as of the
            # assignment line, not the sink: a variable reassigned to
            # clean data between the filter build and the sink was
            # still tainted when the filter was built.
            for name in re.findall(r"[A-Za-z_]\w*",
                                   _strip_strings(args)):
                rhs, assign_lineno = _go_var_rhs(ctx, name, i)
                if rhs is None:
                    continue
                if "$where" in rhs:
                    where_hit = True
                checked = _go_strip_scalar(_strip_strings(rhs))
                taint_var, taint_src = ctx.flow(checked, assign_lineno)
                if taint_var and not _go_var_in_scope(
                        ctx, taint_var, assign_lineno):
                    taint_var = taint_src = None
                    continue
                if taint_var or taint_src:
                    taint_lineno = assign_lineno
                    break
        if (ctx.lang == "php" and taint_var
                and _PHP_SCALAR_ONLY_RE.fullmatch(
                    ctx.taint_asof(i).get(taint_var, ""))):
            # $uid = (int)$_GET['id'] carries a scalar, not a structure
            taint_var = taint_src = None
        if ctx.lang == "go" and taint_var:
            # n := strconv.Atoi(r.FormValue("n")) carries a scalar, not
            # a structure — same idea as the PHP check above. Only
            # suppress when every tainted variable in the checked text
            # is a scalar cast; a genuinely tainted one keeps the hit.
            tainted_here = ctx.taint_asof(taint_lineno)
            mentioned = [v for v in tainted_here if word_in(checked, v)]
            if mentioned and all(
                    _GO_SCALAR_ONLY_RE.fullmatch(tainted_here[v] or "")
                    for v in mentioned):
                taint_var = taint_src = None
        if taint_var or taint_src or where_hit:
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
    elif ctx.lang == "cs":
        cs_code = [_code_line(l, "cs") for l in ctx.lines]
        cs_text = "\n".join(cs_code)
        if not re.search(
                r"\b(?:System\.Xml|XmlDocument|XmlReader|"
                r"XmlReaderSettings|XDocument)\b", cs_text):
            return out
        xml_doc_vars = set(re.findall(
            r"\bXmlDocument\s+([A-Za-z_]\w*)\b", cs_text))
        for m in re.finditer(
                r"\b(?:var|[\w.]+)\s+([A-Za-z_]\w*)\s*=\s*new\s+"
                r"XmlDocument\b", cs_text):
            xml_doc_vars.add(m.group(1))
        hardened_docs = set(re.findall(
            r"\b([A-Za-z_]\w*)\s*\.\s*XmlResolver\s*=\s*null\b", cs_text))
        for m in re.finditer(
                r"\b([A-Za-z_]\w*)\s*=\s*new\s+XmlDocument\s*\{"
                r"[^}]*\bXmlResolver\s*=\s*null", cs_text, re.DOTALL):
            hardened_docs.add(m.group(1))
        parse_settings = set(re.findall(
            r"\b([A-Za-z_]\w*)\s*\.\s*DtdProcessing\s*=\s*"
            r"DtdProcessing\.Parse\b", cs_text))
        for m in re.finditer(
                r"\b([A-Za-z_]\w*)\s*=\s*new\s+XmlReaderSettings\s*\{"
                r"[^}]*\bDtdProcessing\s*=\s*DtdProcessing\.Parse\b",
                cs_text, re.DOTALL):
            parse_settings.add(m.group(1))
        for m in re.finditer(
                r"\b([A-Za-z_]\w*)\s*\.\s*DtdProcessing\s*=\s*"
                r"DtdProcessing\.(?:Prohibit|Ignore)\b", cs_text):
            parse_settings.discard(m.group(1))
        has_unhardened_parse = (
            "DtdProcessing.Parse" in cs_text
            and "DtdProcessing.Prohibit" not in cs_text
            and "DtdProcessing.Ignore" not in cs_text)
        unsafe_readers = set()
        for i, code in enumerate(cs_code, 1):
            m_doc = re.search(
                r"\b([A-Za-z_]\w*)\s*\.\s*(LoadXml|Load)\s*\(", code)
            if m_doc:
                recv = m_doc.group(1)
                args = call_args(code[m_doc.start():],
                                 r"\.\s*(?:LoadXml|Load)", lang="cs")
                if recv in xml_doc_vars and recv not in hardened_docs \
                        and args is not None:
                    first = _first_arg(args).strip()
                    verbatim = (not _cs_interp_present(first)
                                and re.fullmatch(r'@"([^"]|"")*"', first))
                    static = verbatim or (
                        not _cs_interp_present(first)
                        and is_string_literal(first)
                        and is_single_string_literal(first))
                    if not static:
                        out.append(ctx.hit(
                            "XXE001", "high",
                            "XML load without XXE hardening", i,
                            "Loading untrusted XML without disabling "
                            "XmlResolver or DTD processing lets a crafted "
                            "document read local files or call internal URLs "
                            "(XXE / SSRF).",
                            "Set doc.XmlResolver = null on XmlDocument, or "
                            "use XmlReader with DtdProcessing.Prohibit."))
                        continue
            m_rdr = re.search(r"\bXmlReader\s*\.\s*Create\s*\(", code)
            if m_rdr:
                args = call_args(code[m_rdr.start():],
                                 r"\bXmlReader\s*\.\s*Create", lang="cs") or ""
                arg_parts = [p.strip() for p in _split_top_level_args(args)]
                uses_parse = (
                    "DtdProcessing.Parse" in args
                    or any(s in arg_parts for s in parse_settings)
                    or (has_unhardened_parse and len(arg_parts) >= 2))
                if uses_parse:
                    m_assign = re.search(
                        r"\b([A-Za-z_]\w*)\s*=\s*XmlReader\s*\.\s*Create\b",
                        code)
                    if m_assign:
                        unsafe_readers.add(m_assign.group(1))
                    out.append(ctx.hit(
                        "XXE001", "high",
                        "XML reader with DtdProcessing.Parse enabled", i,
                        "Enabling DtdProcessing.Parse on XmlReaderSettings "
                        "allows external entity expansion (XXE) and DTD "
                        "billion-laughs DoS on untrusted XML.",
                        "Keep the default DtdProcessing.Prohibit on "
                        "XmlReaderSettings and set XmlResolver = null."))
                    continue
            m_xd = re.search(
                r"\bXDocument\s*\.\s*(Load|Parse)\s*\(", code)
            if m_xd:
                args = call_args(code[m_xd.start():],
                                 r"\bXDocument\s*\.\s*(?:Load|Parse)",
                                 lang="cs") or ""
                arg_parts = [p.strip() for p in _split_top_level_args(args)]
                if any(r in arg_parts for r in unsafe_readers):
                    out.append(ctx.hit(
                        "XXE001", "high",
                        "XDocument load with DTD-enabled XmlReader", i,
                        "Passing an XmlReader with DtdProcessing.Parse to "
                        "XDocument allows external entity expansion (XXE).",
                        "Use DtdProcessing.Prohibit and XmlResolver = null "
                        "on XmlReaderSettings."))
    return out


# ---------------------------------------------------------------------------
# REDIR — open redirect
# ---------------------------------------------------------------------------

_REDIR_SINKS = {
    "js": [re.compile(r"\.redirect\s*\(")],
    "py": [re.compile(r"(?<![\w.])redirect\s*\("), re.compile(r"HttpResponseRedirect\s*\("),
           re.compile(r"RedirectResponse\s*\(")],
    "php": [re.compile(r"\bheader\s*\(")],
    "go": [re.compile(r"http\.Redirect\s*\(")],
    "rb": [re.compile(r"(?<![\w.])redirect_to\b")],
    "cs": [re.compile(r"\bResponse\.Redirect\s*\("),
           re.compile(r"(?<![\w.])Redirect(?:Permanent)?\s*\(")],
}


def rule_REDIR001(ctx):
    """Redirect target taken from user input."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if ctx.lang in ("rb", "cs"):
            line = _code_line(line, ctx.lang)  # a sink named in a comment is silent
        for pat in _REDIR_SINKS[ctx.lang]:
            m = pat.search(line)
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
                                    r"|%\s*\(|f['\"]|\.\s*\$|(?:\$@?|@\$)\"",
                                    args))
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
    r"beginPath|canonical|filepath\.Clean|HasPrefix\s*\()")


def _zip001_go(ctx):
    """Go (archive/zip, archive/tar): os.Create / os.OpenFile /
    os.WriteFile whose path is built from a zip/tar member name
    (f.Name, hdr.Name, or a variable assigned from one). A guarded
    extraction (filepath.Clean + destination-prefix check) stays
    silent — the file-level _ZIP_GUARD check covers it."""
    raw = "\n".join(ctx.lines)
    if "archive/zip" not in raw and "archive/tar" not in raw:
        return []
    blanked = _go_blank_multiline(raw)
    code = [_strip_strings(_code_line(line, "go"))
            for line in blanked.split("\n")]
    text = "\n".join(code)
    if _gated_search(_ZIP_GUARD, text):
        return []
    # Member loop variables: zip `for _, f := range zr.File`, tar
    # `hdr, err := tr.Next()`.
    members = set()
    for m in re.finditer(
            r"\bfor\s+(?:\w+\s*,\s*)?(\w+)\s*:?=\s*range\s+[\w.]+\.File\b",
            text):
        members.add(m.group(1))
    for m in re.finditer(
            r"\b(\w+)\s*,\s*\w+\s*:?=\s*\w+\.Next\s*\(", text):
        members.add(m.group(1))
    if not members:
        return []
    member_pat = re.compile(
        r"\b(?:" + "|".join(map(re.escape, sorted(members))) + r")\.Name\b")
    # Variables assigned from a member name, directly or via
    # filepath.Join (e.g. name := f.Name).
    tainted = set()
    for m in re.finditer(r"\b(\w+)\s*:?=\s*([^\n]*)", text):
        if m.group(1) != "_" and member_pat.search(m.group(2)):
            tainted.add(m.group(1))
    sink_pat = re.compile(r"\bos\.(?:Create|OpenFile|WriteFile)\s*\(")
    out = []
    for m in sink_pat.finditer(text):
        args = _jwt_go_call_args(text, m.end() - 1)
        if not args:
            continue
        first = args[0]
        if member_pat.search(first):
            hit = True
        elif tainted and re.search(
                r"\b(?:" + "|".join(map(re.escape, sorted(tainted)))
                + r")\b", first):
            hit = True
        else:
            hit = False
        if hit:
            line = text.count("\n", 0, m.start()) + 1
            out.append(ctx.hit(
                "ZIP001", "high",
                "Archive extraction without path validation (Zip Slip)",
                line,
                "os.Create/os.OpenFile/os.WriteFile writes a zip/tar "
                "member name verbatim — a crafted entry named "
                "'../../evil' escapes the destination folder "
                "(Zip Slip).",
                "Validate each member: resolve its absolute target "
                "path with filepath.Clean and require it to stay "
                "inside the destination directory (strings.HasPrefix "
                "check) before writing."))
    return out


def _rb_zip001_guarded(text):
    """True when the file carries a Ruby destination-containment
    guard: the resolved target path is verified to stay inside the
    destination (expand_path/realpath/cleanpath plus a start_with?
    check), or the entry name itself is rejected when it carries a
    traversal ('..')."""
    if re.search(r"include\?\s*\(?\s*['\"]\.\.", text):
        return True
    return "start_with?" in text and re.search(
        r"expand_path|realpath|cleanpath", text) is not None


def _zip001_rb(ctx):
    """Ruby (rubyzip): entry.extract / zip.extract inside a
    Zip::File.open block whose target path is built from the entry
    name without validation. A guarded extraction (resolved path
    verified to stay inside the destination) stays silent — the
    file-level Ruby guard check covers it."""
    code_lines = [_code_line(line, "rb") for line in ctx.lines]
    text = "\n".join(code_lines)
    if "Zip::File" not in text and not re.search(
            r"require\s+['\"]zip['\"]", text):
        return []
    # String-literal contents are inert: a sink named only inside
    # one ("entry.extract(...)") must not fire, while live #{...}
    # interpolation inside a string is code and is kept.
    stripped = [_rb_strip_literals(line) for line in code_lines]
    stext = "\n".join(stripped)
    # The guard check runs on code text (strings intact): a guard
    # names its literal ('..') inside a string, which stripping
    # would blank.
    if _rb_zip001_guarded(text):
        return []
    # Zip::File objects: block vars of Zip::File.open/new, or vars
    # assigned from one.
    zip_vars = set()
    for m in re.finditer(
            r"Zip::File\.(?:open|new)\b[^\n]*?"
            r"(?:do\s*\|\s*(\w+)\s*\||\{\s*\|\s*(\w+)\s*\|)",
            stext):
        zip_vars.add(m.group(1) or m.group(2))
    for m in re.finditer(
            r"\b(\w+)\s*=\s*Zip::File\.(?:open|new)\b", stext):
        zip_vars.add(m.group(1))
    if not zip_vars:
        return []
    zip_alt = "|".join(map(re.escape, sorted(zip_vars)))
    # Entry loop variables: block params of .each / .each_with_index
    # on a Zip::File object, on a collection pulled out of one
    # (.entries / .glob), or on Zip::File.open(...) directly; plus
    # entries pulled out of one directly (find_entry / .first).
    collections = set()
    entry_vars = set()
    for m in re.finditer(
            r"\b(\w+)\s*=(?![=>~])\s*([^\n;]*)", stext):
        rhs = m.group(2).strip()
        if re.match(r"(?:" + zip_alt + r")\.(?:entries|glob)\b", rhs):  # loophalt: skip=REDOS002
            if re.search(r"\.(?:first|find|detect)\b", rhs):
                entry_vars.add(m.group(1))
            else:
                collections.add(m.group(1))
        elif re.match(
                r"(?:" + zip_alt + r")\.(?:find_entry|get_entry)\b",
                rhs):
            entry_vars.add(m.group(1))
    for m in re.finditer(
            r"([\w.]+(?:\([^)]*\))?)\s*\.\s*(?:each|each_with_index)\s*"
            r"(?:do\s*\|\s*([^|]+?)\s*\||\{\s*\|\s*([^|]+?)\s*\|)",
            stext):
        recv = m.group(1)
        root = re.split(r"[.(]", recv, 1)[0]
        if root in zip_vars or root in collections \
                or "Zip::File" in recv:
            params = m.group(2) or m.group(3)
            entry_vars.add(params.split(",")[0].strip())
    if not entry_vars:
        return []
    entry_alt = "|".join(map(re.escape, sorted(entry_vars)))
    name_pat = re.compile(
        r"\b(?:" + entry_alt + r")\.name\b")
    # Variables assigned from an entry name, directly or through a
    # variable already built from one (e.g. name = entry.name;
    # target = File.join(dest, name)).
    tainted = set()
    assign_pat = re.compile(
        r"(?<![=!<>])\b(\w+)\s*=(?![=>~])\s*([^\n;]*)")
    for _ in range(3):
        grew = False
        for m in assign_pat.finditer(stext):
            name, rhs = m.group(1), m.group(2)
            if name in tainted:
                continue
            if name_pat.search(rhs) or (tainted and re.search(
                    r"\b(?:" + "|".join(map(re.escape, sorted(tainted)))
                    + r")\b", rhs)):
                tainted.add(name)
                grew = True
        if not grew:
            break
    var_pat = None
    if tainted:
        var_pat = re.compile(
            r"\b(?:" + "|".join(map(re.escape, sorted(tainted))) + r")\b")

    def _uses_entry_name(args):
        return bool(name_pat.search(args)
                    or (var_pat and var_pat.search(args)))

    why = ("entry.extract() writes the archive member name verbatim "
           "— a crafted entry named '../../evil' escapes the "
           "destination folder (Zip Slip).")
    fix = ("Validate each entry: resolve its absolute target path "
           "and require it to stay inside the destination directory "
           "(File.expand_path + start_with? check) before extracting.")
    out = []
    entry_pat = (r"(?<![\w.@$])(?:" + entry_alt
                 + r")\s*\.\s*extract")
    zip_pat = (r"(?<![\w.@$])(?:" + zip_alt
               + r")\s*\.\s*extract")
    bare_pat = re.compile(
        entry_pat + r"(?:\s*(?:;|if\b|unless\b|$))")
    for i, _line in enumerate(stripped, 1):
        for _m, args in _rb_call_args(ctx, i, entry_pat, stripped):
            args = args.strip()
            if not args or args.startswith(("do", "{")):
                # Bare entry.extract: the destination defaults to
                # the entry name.
                out.append(ctx.hit(
                    "ZIP001", "high",
                    "Archive extraction without path validation (Zip Slip)",
                    i, why, fix))
            elif _uses_entry_name(args):
                out.append(ctx.hit(
                    "ZIP001", "high",
                    "Archive extraction without path validation (Zip Slip)",
                    i, why, fix))
        if bare_pat.search(stripped[i - 1]):
            out.append(ctx.hit(
                "ZIP001", "high",
                "Archive extraction without path validation (Zip Slip)",
                i, why, fix))
        for _m, args in _rb_call_args(ctx, i, zip_pat, stripped):
            if _uses_entry_name(args.strip()):
                out.append(ctx.hit(
                    "ZIP001", "high",
                    "Archive extraction without path validation (Zip Slip)",
                    i, why, fix))
    return out


def _zip001_cs_guarded(text):
    """True when the file carries a C# destination-containment
    guard: each entry's resolved path is verified to stay inside
    the destination (Path.GetFullPath + StartsWith check), or the
    entry name itself is rejected when it carries a traversal
    ('..')."""
    if re.search(r"\.(?:FullName|Name)\s*\.\s*Contains\s*\(\s*[\"']\.\.",
                 text):
        return True
    return "GetFullPath" in text and re.search(
        r"\.StartsWith\s*\(", text) is not None


def _zip001_cs(ctx):
    """C# (System.IO.Compression): ZipFile.ExtractToDirectory bulk
    extraction, and ZipArchiveEntry.ExtractToFile whose target path
    is built from the entry name (entry.FullName, directly or
    through a variable). A guarded extraction (resolved path
    verified to stay inside the destination) stays silent — the
    file-level C# guard check covers it."""
    code_lines = [_code_line(line, "cs") for line in ctx.lines]
    text = "\n".join(code_lines)
    if "ZipFile" not in text and "ZipArchive" not in text \
            and "System.IO.Compression" not in text:
        return []
    if _zip001_cs_guarded(text):
        return []
    why_dir = ("ExtractToDirectory() writes archive member names "
               "verbatim — entries with '../' escape the target "
               "directory and can overwrite application files.")
    fix = ("Extract entry-by-entry, resolve each target path with "
           "Path.GetFullPath, and require it to stay inside the "
           "destination directory (StartsWith check) before "
           "writing.")
    out = []
    for i, line in enumerate(code_lines, 1):
        if re.search(r"\bZipFile\s*\.\s*ExtractToDirectory\s*\(", line):
            out.append(ctx.hit(
                "ZIP001", "high",
                "Archive extraction without path validation (Zip Slip)",
                i, why_dir, fix))
    # Entry variables: ZipArchiveEntry parameters, foreach loop
    # variables over an archive's .Entries, and single entries
    # pulled out of an archive (GetEntry / Entries.First / index).
    zip_vars = set()
    for m in re.finditer(
            r"\b(\w+)\s*=\s*ZipFile\.(?:OpenRead|Open)\s*\(", text):
        zip_vars.add(m.group(1))
    collections = set()
    for m in re.finditer(
            r"(?<![=!<>])\b(\w+)\s*=(?![=>~])\s*([^\n;]*)", text):
        if re.search(r"\.Entries\b", m.group(2)):
            collections.add(m.group(1))
    entry_vars = set()
    for m in re.finditer(r"\bZipArchiveEntry\s+(\w+)\b", text):
        entry_vars.add(m.group(1))
    for line in code_lines:
        m = re.search(
            r"\bforeach\s*\(\s*(?:var|[\w.<>\[\], ]+?)\s+(\w+)\s+in\s+(.+)$",
            line)
        if m:
            iterated = m.group(2)
            root = re.split(r"[.(]", iterated.strip(), 1)[0]
            if ".Entries" in iterated or root in zip_vars \
                    or root in collections:
                entry_vars.add(m.group(1))
    for m in re.finditer(
            r"(?<![=!<>])\b(\w+)\s*=(?![=>~])\s*[^\n;]*\.(?:GetEntry\s*\(|"
            r"Entries\s*\.\s*(?:First|FirstOrDefault|Single|"
            r"SingleOrDefault|Last|LastOrDefault)\s*\(|Entries\s*\[)",
            text):
        entry_vars.add(m.group(1))
    if not entry_vars:
        return out
    entry_alt = "|".join(map(re.escape, sorted(entry_vars)))
    name_pat = re.compile(
        r"\b(?:" + entry_alt + r")\.FullName\b")
    # Variables assigned from an entry name, directly or through a
    # variable already built from one (e.g. target =
    # Path.Combine(dest, entry.FullName)).
    tainted = set()
    assign_pat = re.compile(
        r"(?<![=!<>])\b(\w+)\s*=(?![=>~])\s*([^\n;]*)")
    for _ in range(3):
        grew = False
        for m in assign_pat.finditer(text):
            name, rhs = m.group(1), m.group(2)
            if name in tainted:
                continue
            if name_pat.search(rhs) or (tainted and re.search(
                    r"\b(?:" + "|".join(map(re.escape, sorted(tainted)))
                    + r")\b", rhs)):
                tainted.add(name)
                grew = True
        if not grew:
            break
    var_pat = None
    if tainted:
        var_pat = re.compile(
            r"\b(?:" + "|".join(map(re.escape, sorted(tainted))) + r")\b")

    def _uses_entry_name(args, receiver_root):
        if name_pat.search(args):
            return True
        if var_pat and var_pat.search(args):
            return True
        return re.search(r"\b" + re.escape(receiver_root)
                         + r"\.FullName\b", args) is not None

    why = ("ExtractToFile() writes the archive member name verbatim "
           "— a crafted entry named '../../evil' escapes the "
           "destination folder (Zip Slip).")
    for i, line in enumerate(code_lines, 1):
        receivers = [m.group(1) for m in re.finditer(
            r"([\w.\[\]]+)\s*\.\s*ExtractToFile\s*\(", line)]
        if not receivers:
            continue
        for receiver, args in zip(
                receivers,
                _iter_call_args(code_lines, i, r"\.\s*ExtractToFile")):
            receiver_root = re.split(r"[.[]", receiver, 1)[0]
            if _uses_entry_name(args, receiver_root):
                out.append(ctx.hit(
                    "ZIP001", "high",
                    "Archive extraction without path validation "
                    "(Zip Slip)",
                    i, why, fix))
    return out


_ZIP001_JS_PATS = [re.compile(r"\.extractAllTo\s*\("), re.compile(r"extract-zip"),
            re.compile(r"createReadStream\s*\([^)]*\)\s*\.pipe\s*\(\s*unzip")]


def rule_ZIP001(ctx):
    """Archive extraction without validating member paths."""
    text = "\n".join(ctx.lines)
    guarded = _gated_search(_ZIP_GUARD, text) is not None
    out = []
    if ctx.lang == "go":
        return _zip001_go(ctx)
    if ctx.lang == "rb":
        return _zip001_rb(ctx)
    if ctx.lang == "cs":
        return _zip001_cs(ctx)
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
        out = regex_rule(
            ctx, "ZIP001", "high",
            "Archive extraction without path validation (Zip Slip)",
            {"js": _ZIP001_JS_PATS},
            "Bulk-extract helpers write member names verbatim — a "
            "crafted archive entry ('../../evil.js') escapes the target "
            "folder and overwrites files.",
            "Extract entry-by-entry, resolve each output path, and "
            "reject anything outside the destination directory.")
    return out


# ---------------------------------------------------------------------------
# CSRF — cross-site request forgery protection missing (app-level)
# ---------------------------------------------------------------------------

# App-config heuristics (HDR001/CSRF001) assess a whole served
# application, so they only run on files that look like an app
# entrypoint: the app is actually started (.listen() / app.run()), or
# the file carries a conventional entrypoint name (app/server/index/
# main/wsgi). A bare Express/Flask snippet or routes file that only
# creates the app and defines routes is not a served app — firing on
# it is noise (issue #265: the same findings fired identically on
# vulnerable and clean Express samples in the benchmark corpus).
_ENTRYPOINT_STEMS = {"app", "server", "index", "main", "wsgi",
                     "application", "run"}


def _is_app_entrypoint(ctx, start_pat):
    """True when the file looks like a served app entrypoint."""
    text = "\n".join(ctx.lines)
    if _gated_search(start_pat, text):
        return True
    stem = os.path.splitext(os.path.basename(ctx.path or ""))[0].lower()
    return stem in _ENTRYPOINT_STEMS


_CSRF_MARKERS = re.compile(
    r"(?i)(csurf|csrf|xsrf|flask_wtf|validate_on_submit|FlaskForm|"
    r"csrf_exempt_check|authenticity_token|SameSiteStrictMode|"
    r"SameSite\s*=\s*Strict|SameSite\s*::\s*Strict)")


def _go_state_changing_registration(code):
    """True when a comment-stripped Go line registers a handler that can
    accept a state-changing request.

    Counts gin/chi method registrations (.POST/.Post/…), chi
    .Method("POST", …), and bare registrations with no method
    restriction (http.HandleFunc, mux .HandleFunc/.Handle) — a bare
    registration accepts POST as well as GET. A registration that is
    explicitly restricted to a safe method stays silent: a Go 1.22
    method pattern ("GET /ok") or a mux .Methods("GET") chain.
    """
    if re.search(r"\.(POST|PUT|PATCH|DELETE|Post|Put|Patch|Delete)\s*\(",
                 code):
        return True
    m = re.search(
        r"\.Method(?:Func)?\s*\(\s*\"(POST|PUT|PATCH|DELETE|GET|HEAD|"
        r"OPTIONS)\"", code)
    if m:
        return m.group(1) in ("POST", "PUT", "PATCH", "DELETE")
    if not re.search(r"\.(?:HandleFunc|Handle)\s*\(", code):
        return False
    m = re.search(r"\.Methods\s*\(([^)]*)\)", code)
    if m:
        return bool(re.search(r"\"(?:POST|PUT|PATCH|DELETE)\"", m.group(1)))
    m = re.search(
        r"\.(?:HandleFunc|Handle)\s*\(\s*\"(GET|POST|PUT|PATCH|DELETE|"
        r"HEAD|OPTIONS)\b", code)
    if m:
        return m.group(1) in ("POST", "PUT", "PATCH", "DELETE")
    return True


_RS_STATE_CHANGING_METHOD = re.compile(
    r"(?:\bweb\s*::\s*)?(?:post|put|patch|delete)\s*\(")
_RS_SAFE_METHOD = re.compile(
    r"(?:\bweb\s*::\s*)?(?:get|head|options|trace)\s*\(")


def _rs_state_changing_registration(code_lines, i):
    """True when the Rust statement on 1-based line `i` registers a
    handler that can accept a state-changing request.

    axum: `.route(path, post(h))` / `.route(path, get(h).post(h))` /
    `.route(path, handler)` — a bare handler accepts every method;
    actix-web: `.route(path, web::post().to(h))` and friends, plus
    `web::route()` (any method). A registration restricted to a safe
    method (get/head/options/trace only) stays silent. Each `.route(`
    on the line is judged on its own call span (arguments may span
    lines), so a chained GET route before a POST route does not mask
    it; the hit lands on the `.route(` line. A statement that merely
    calls an HTTP client (reqwest `.post(url)`) has no `.route(` and
    stays silent. A method router held in a variable reads as a bare
    handler, as in the Go branch.
    """
    line = code_lines[i - 1]
    if ".route(" not in line and "web::route(" not in line:
        return False
    text = "\n".join(code_lines[i - 1:i + 11])
    for m in re.finditer(r"(?:\.route|web\s*::\s*route)\s*\(", line):
        open_idx = text.find("(", m.start())
        depth = 0
        end = None
        for pos in range(open_idx, len(text)):
            ch = text[pos]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    end = pos
                    break
        call = text[open_idx:end + 1] if end is not None \
            else text[open_idx:]
        if _RS_STATE_CHANGING_METHOD.search(call):
            return True
        if _RS_SAFE_METHOD.search(call):
            continue
        return True
    return False


def rule_CSRF001(ctx):
    """State-changing routes with no CSRF defence anywhere in the file."""
    text = "\n".join(ctx.lines)
    if _gated_search(_CSRF_MARKERS, text):
        return []
    out = []
    if ctx.lang == "js":
        if not _gated_search(r"express\s*\(|require\s*\(\s*['\"]express", text):
            return out
        if not _is_app_entrypoint(ctx, r"\.\s*listen\s*\("):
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
                    "ride a logged-in victim's session. (Heuristic; "
                    "only reported for app entrypoints.)",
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
        if not _is_app_entrypoint(ctx, r"(?<!subprocess)\.\s*run\s*\("):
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
                    "(Heuristic; only reported for app entrypoints.)",
                    "Enable Flask-WTF's CSRFProtect(app) or validate a "
                    "per-session CSRF token on every mutating route."))
                break
    elif ctx.lang == "go":
        if not _is_app_entrypoint(
                ctx, r"ListenAndServe(TLS)?\s*\(|ServeTLS\s*\(|"
                r"http\.Server\s*\{"):
            return out
        for i, line in enumerate(ctx.lines, 1):
            if _go_state_changing_registration(_code_line(line, "go")):
                out.append(ctx.hit(
                    "CSRF001", "medium",
                    "State-changing routes, no CSRF protection (Go)",
                    i,
                    "This Go service registers state-changing handlers "
                    "(POST/PUT/DELETE routes, or handlers with no "
                    "method restriction) but no CSRF defence "
                    "(gorilla/csrf, a CSRF token check, or "
                    "SameSite=Strict session cookies) appears anywhere "
                    "in the file — a malicious page can ride a "
                    "logged-in victim's session. net/http has no "
                    "built-in CSRF defence. (Heuristic; only reported "
                    "for app entrypoints.)",
                    "Add CSRF token middleware (e.g. gorilla/csrf's "
                    "csrf.Protect) for cookie-authenticated routes, or "
                    "use SameSite=Lax/Strict cookies plus origin "
                    "checks."))
                break
    elif ctx.lang == "rs":
        # Rust (issue #773): same heuristic style as the Go branch —
        # a served axum/actix-web app whose first state-changing
        # registration has no CSRF defence anywhere in the file fires
        # once, at that registration. The entrypoint gate is the
        # server-start patterns HDR001 already uses for Rust (plus a
        # conventional entrypoint filename, as in the Go branch).
        if not _is_app_entrypoint(
                ctx, r"axum\s*::\s*serve\s*\(|axum\s*::\s*Server\s*::\s*"
                r"(?:bind|from_tcp)\s*\(|axum_server\s*::\s*(?:bind\w*|"
                r"from_tcp\w*)\s*\(|HttpServer\s*::\s*new\s*\("):
            return out
        code_lines = [_code_line(line, "rs") for line in ctx.lines]
        for i in range(1, len(code_lines) + 1):
            if _rs_state_changing_registration(code_lines, i):
                out.append(ctx.hit(
                    "CSRF001", "medium",
                    "State-changing routes, no CSRF protection (Rust)",
                    i,
                    "This Rust service registers state-changing handlers "
                    "(axum POST/PUT/DELETE routes, or handlers with no "
                    "method restriction; actix-web web::post/put/delete "
                    "routes) but no CSRF defence (a csrf middleware "
                    "crate, a token check, or SameSite=Strict session "
                    "cookies) appears anywhere in the file — a malicious "
                    "page can ride a logged-in victim's session. axum "
                    "and actix-web have no built-in CSRF defence. "
                    "(Heuristic; only reported for app entrypoints.)",
                    "Add CSRF token middleware (e.g. the axum-csrf "
                    "crate's CsrfConfig, or a token-validation "
                    "middleware) for cookie-authenticated routes, or "
                    "use SameSite=Lax/Strict cookies plus origin "
                    "checks."))
                break
    elif ctx.lang == "php":
        # First $_POST use is the handler line; fall back to the
        # REQUEST_METHOD POST check when the file never touches $_POST.
        target = None
        method_line = None
        for i, line in enumerate(ctx.lines, 1):
            if target is None and re.search(r"\$_POST\b", line):
                target = i
            if method_line is None and re.search(
                    r"REQUEST_METHOD", line) and re.search(
                        r"['\"]POST['\"]", line):
                method_line = i
            if target is not None and method_line is not None:
                break
        if target is None:
            target = method_line
        if target is not None:
            out.append(ctx.hit(
                "CSRF001", "medium",
                "State-changing POST handling, no CSRF protection (PHP)",
                target,
                "This PHP file handles POST data but no CSRF token "
                "check (csrf_token, hash_equals with a session token, "
                "VerifyCsrfToken, @csrf, …) appears anywhere in the "
                "file — a malicious page can ride a logged-in "
                "victim's session. (Heuristic.)",
                "Validate a per-session CSRF token (e.g. "
                "hash_equals($_SESSION['csrf_token'], "
                "$_POST['csrf_token'])) on every state-changing "
                "request."))
    return out


# ---------------------------------------------------------------------------
# CSRF002 — Rails CSRF protection disabled
# ---------------------------------------------------------------------------

# Rails ships CSRF protection on by default (protect_from_forgery), and
# apps lose it only by an explicit opt-out in a controller (issue #309):
# skipping authenticity-token verification, or asking for a null
# session. The null-session opt-out is legitimate for API-only
# controllers, so it only fires in a controller that renders HTML.
_CSRF002_SKIP_TOKEN = re.compile(
    r"skip_before_action\s+[^#\n]*:verify_authenticity_token\b")
_CSRF002_SKIP_FORGERY = re.compile(r"\bskip_forgery_protection\b")
_CSRF002_NULL_SESSION = re.compile(
    r"protect_from_forgery\b[^#\n]*\bwith\s*(?::|=>)\s*:null_session\b")
# A controller renders HTML when its class body renders a template
# (`render :new`, `render "users/show"`, `render html:` / `inline:` …)
# or a form helper — `render json:` / `render plain:` / `head …` are
# API responses, not HTML.
_CSRF002_HTML_RENDER = re.compile(
    r"\brender\s+(?:\(\s*)?(?::\w+|['\"][^'\"]+['\"]|html\s*:|inline\s*:|"
    r"template\s*:|file\s*:|action\s*:|partial\s*:|layout\s*:)|"
    r"\brender\s*(?:$|\))|"
    r"\bform_(?:with|for|tag)\b")
_CSRF002_WHY = ("Rails protects every form POST with an authenticity "
                "token by default — skipping that check (or answering "
                "with a null session in a controller that renders HTML "
                "forms) lets a malicious page ride a logged-in victim's "
                "session for any state-changing action.")
_CSRF002_FIX = ("Restore the default: remove the skip / "
                "skip_forgery_protection call, or switch the controller "
                "back to `protect_from_forgery with: :exception`. Keep "
                "`:null_session` only for API-only controllers that "
                "never render HTML forms.")

# Django's @csrf_exempt is the same opt-out shape as Rails'
# skip_before_action (issue #971): CsrfViewMiddleware stops checking the
# anti-CSRF token for the decorated view. Only a decorator on a view
# counts — the name in an import, a comment or a string is inert.
_CSRF002_PY_EXEMPT = re.compile(r"^\s*@csrf_exempt\b")
_CSRF002_PY_DEF = re.compile(r"^\s*(?:async\s+)?def\s+\w+\s*\(")
_CSRF002_PY_WHY = ("Django's CsrfViewMiddleware checks an anti-CSRF token "
                   "on state-changing requests; @csrf_exempt switches that "
                   "check off for the decorated view, so a malicious page "
                   "can make a logged-in victim's browser POST to it — a "
                   "transfer, a settings change, an account-takeover step.")
_CSRF002_PY_FIX = ("Remove @csrf_exempt and let CsrfViewMiddleware validate "
                   "the token (or keep csrf_protect on the view). It is "
                   "only safe on endpoints that authenticate the request "
                   "some other way — a signature-verified webhook, a token "
                   "header — never on cookie-authenticated forms.")


def _csrf002_py(ctx):
    """1-based line numbers of Django views decorated with @csrf_exempt.

    The decorator must sit on a view: blank lines, comments and further
    decorators are skipped, and a `def`/`async def` has to follow. A
    `@csrf_exempt` written in a comment or a string never matches, and
    `csrf_protect` / an undecorated view stay silent.
    """
    lines = []
    for i, line in enumerate(ctx.lines):
        cut = _py_comment_at(line)
        if not _CSRF002_PY_EXEMPT.match(line if cut is None else line[:cut]):
            continue
        for j in range(i + 1, len(ctx.lines)):
            nxt = ctx.lines[j]
            cut = _py_comment_at(nxt)
            if cut is not None:
                nxt = nxt[:cut]
            stripped = nxt.strip()
            if not stripped or stripped.startswith("@"):
                continue
            if _CSRF002_PY_DEF.match(nxt):
                lines.append(i + 1)
            break
    return lines


def _rb_class_body(lines, lineno):
    """0-based (start, end) slice of the `class` body enclosing a 1-based
    line number, or the whole file when the line sits outside any class.

    The body ends at the first `end` at the same indentation as the
    `class` line — standard Ruby layout, and the shape every Rails
    controller file uses.
    """
    start = None
    indent = None
    for i in range(lineno - 1, -1, -1):
        code = _code_line(lines[i], "rb")
        if re.match(r"\s*class\s+[\w:]+", code):
            start = i
            indent = len(code) - len(code.lstrip())
            break
    if start is None:
        return 0, len(lines)
    for j in range(start + 1, len(lines)):
        code = _code_line(lines[j], "rb")
        m = re.match(r"(\s*)end\b", code)
        if m and len(m.group(1)) == indent:
            return start + 1, j
    return start + 1, len(lines)


def rule_CSRF002(ctx):
    """Rails controller / Django view with CSRF protection explicitly
    disabled (Ruby: skip_before_action / skip_forgery_protection;
    Python: @csrf_exempt on a view)."""
    if ctx.lang == "py":
        return [ctx.hit(
            "CSRF002", "medium",
            "Django CSRF protection disabled (@csrf_exempt)",
            lineno, _CSRF002_PY_WHY, _CSRF002_PY_FIX)
            for lineno in _csrf002_py(ctx)]
    if ctx.lang != "rb":
        return []
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "rb")
        if _CSRF002_SKIP_TOKEN.search(code):
            out.append(ctx.hit(
                "CSRF002", "medium",
                "Rails CSRF protection disabled "
                "(skip_before_action :verify_authenticity_token)", i,
                _CSRF002_WHY, _CSRF002_FIX))
            continue
        if _CSRF002_SKIP_FORGERY.search(code):
            out.append(ctx.hit(
                "CSRF002", "medium",
                "Rails CSRF protection disabled "
                "(skip_forgery_protection)", i,
                _CSRF002_WHY, _CSRF002_FIX))
            continue
        if _CSRF002_NULL_SESSION.search(code):
            # :null_session is the legitimate posture for an API-only
            # controller — only flag it when this controller renders
            # HTML forms (issue #309).
            lo, hi = _rb_class_body(ctx.lines, i)
            body = "\n".join(
                _code_line(l, "rb") for l in ctx.lines[lo:hi])
            if _CSRF002_HTML_RENDER.search(body):
                out.append(ctx.hit(
                    "CSRF002", "medium",
                    "Rails CSRF protection disabled "
                    "(protect_from_forgery with: :null_session)", i,
                    _CSRF002_WHY, _CSRF002_FIX))
    return out


# ---------------------------------------------------------------------------
# UPL — file upload without type validation
# ---------------------------------------------------------------------------

_UPL_MARKERS = re.compile(
    r"(?i)(allowed_file|ALLOWED_EXTENSIONS|fileFilter|mimetype|"
    r"content_type|ContentType|Path\.GetExtension\s*\(|"
    r"magic|finfo|getimagesize|pathinfo\s*\([^)]*PATHINFO_EXTENSION"
    r"|extension\s+in|allowedExtensions|DetectContentType|mime\.|Marcel|File\.extname)")


def rule_UPL001(ctx):
    """Uploads accepted/saved with no file-type validation in the file."""
    text = "\n".join(ctx.lines)
    if _gated_search(_UPL_MARKERS, text):
        return []
    out = []
    if ctx.lang == "js":
        for i, line in enumerate(ctx.lines, 1):
            if _gated_search(r"\bmulter\s*\(", line) \
                    or _gated_search(r"\.single\s*\(|\.array\s*\(", line):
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
    elif ctx.lang == "go":
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"\.FormFile\s*\(", line) \
                    or re.search(r"ParseMultipartForm\s*\(", line):
                out.append(ctx.hit(
                    "UPL001", "high",
                    "File upload (FormFile) without type validation", i,
                    "FormFile/ParseMultipartForm accepts an upload with "
                    "no extension/MIME allowlist anywhere in the file — "
                    "attackers can upload executable scripts.",
                    "Check the extension against an allowlist and sniff "
                    "the content type with http.DetectContentType, store "
                    "uploads outside the served tree, and save under a "
                    "randomised name."))
                break
    elif ctx.lang == "rb":
        # Uploads arrive as params[:file] (or another file-ish key) and
        # are saved with File.binwrite / File.open("w") / File.write, or
        # attached via ActiveStorage. Locals assigned from an upload
        # param count too, so the save can happen on a later line.
        # Comment-stripped lines: a commented-out upload stays silent.
        if ctx._rb_code_lines is None:
            ctx._rb_code_lines = [_code_line(l, "rb") for l in ctx.lines]
        code_lines = ctx._rb_code_lines
        upload_key = (r"(?:file|avatar|upload|document|attachment|"
                      r"image|photo)")
        upload_src = re.compile(
            r"(?:params|request\.params)\s*\[\s*(?::" + upload_key +
            r"|['\"]" + upload_key + r"['\"])\s*\]")
        upload_vars = set()
        for line in code_lines:
            m = re.search(r"(\w+)\s*=\s*" + upload_src.pattern, line)
            if m:
                upload_vars.add(m.group(1))
        sink = re.compile(
            r"(?<![A-Za-z0-9_.:])File\.binwrite\s*\(|"
            r"(?<![A-Za-z0-9_.:])File\.open\s*\([^)]*[\"'][wa]b?[\"']|"
            r"(?<![A-Za-z0-9_.:])File\.write\s*\(|"
            r"(?<![A-Za-z0-9_.:])IO\.(?:bin)?write\s*\(|"
            r"(?<![A-Za-z0-9_.:])FileUtils\.(?:cp|mv)\s*\(")
        for i, line in enumerate(code_lines, 1):
            has_upload = (upload_src.search(line) is not None
                          or any(re.search(r"\b" + re.escape(v) + r"\b",
                                          line)
                                 for v in upload_vars))
            if has_upload and (sink.search(line)
                               or re.search(r"\.\s*attach\s*\(", line)):
                out.append(ctx.hit(
                    "UPL001", "high",
                    "File upload saved without type validation", i,
                    "params[:file] is saved with no extension/MIME "
                    "allowlist anywhere in the file — a visitor can "
                    "upload a script or malicious payload.",
                    "Validate the extension against an allowlist and "
                    "check content_type (or sniff it with "
                    "Marcel::MimeType), cap size, and save with a "
                    "generated name outside the web root."))
                break
    elif ctx.lang == "cs":
        code_lines = [_code_line(l, "cs") for l in ctx.lines]
        cs_text = "\n".join(code_lines)
        if not re.search(
                r"\bIFormFile\b|(?:HttpContext\.)?Request\.Form\.Files\b",
                cs_text):
            return out
        sink = re.compile(
            r"\bFile\.Create\s*\(|\.(?:CopyTo|CopyToAsync)\s*\("
            r"|\bnew\s+FileStream\s*\(")
        for i, line in enumerate(code_lines, 1):
            if sink.search(line):
                out.append(ctx.hit(
                    "UPL001", "high",
                    "File upload (IFormFile) without type validation", i,
                    "IFormFile / Request.Form.Files upload is saved with no "
                    "extension allowlist or content-type validation anywhere "
                    "in the file — attackers can upload executable files.",
                    "Check Path.GetExtension against an allowlist and sniff "
                    "content type, store uploads outside the served tree, "
                    "and randomise stored names."))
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
    "rb": re.compile(r"Regexp\s*\.\s*(?:new|compile)\s*\(|%r\s*[\{\(\[]|"
                     r"(?:=~|!~|===?|\bwhen\b|\breturn\b|[=(:,;{]|\.\s*"
                     r"(?:match\??|gsub!?|sub!?|scan|split)\b)\s*\(?\s*/"),
    "rs": re.compile(r"(?:Regex|RegexBuilder)::new\s*\("),
    "cs": re.compile(r"new\s+Regex\s*\(|"
                     r"\bRegex\s*\.\s*(?:IsMatch|Match|Matches|Replace|"
                     r"Split)\s*\("),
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


def _cs_literal_spans(line):
    """(start, end, interpolated, is_char) spans of C# literals on a line.

    start/end index the text between the delimiters. Regular "..." uses
    backslash escapes; a verbatim @"..." (also $@"..." / @$"...") escapes
    a quote by doubling it and treats a backslash as ordinary text, so a
    regex like `@"\\d+"` is the pattern `\\d+`. `interpolated` is True for
    `$`-prefixed strings; whether the string actually has a live `{...}`
    hole is left to the caller, which knows whether holes matter.
    """
    spans = []
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if ch == "'":
            # Char literal: `'"'` must not open a string.
            j, closed = i + 1, False
            while j < n:
                if line[j] == "\\":
                    j += 2
                    continue
                if line[j] == "'":
                    spans.append((i + 1, j, False, True))
                    j += 1
                    closed = True
                    break
                j += 1
            if not closed:
                break
            i = j
            continue
        interp = verbatim = False
        if ch == '"':
            start = i + 1
        elif ch == "@" and line.startswith('"', i + 1):
            verbatim, start = True, i + 2
        elif ch == "$" and line.startswith('"', i + 1):
            interp, start = True, i + 2
        elif ch == "$" and line.startswith('@"', i + 1):
            interp = verbatim = True
            start = i + 3
        elif ch == "@" and line.startswith('$"', i + 1):
            interp = verbatim = True
            start = i + 3
        else:
            i += 1
            continue
        j, closed = start, False
        while j < n:
            c = line[j]
            if verbatim:
                if c == '"':
                    if j + 1 < n and line[j + 1] == '"':
                        j += 2
                        continue
                    closed = True
                    break
                j += 1
            else:
                if c == "\\":
                    j += 2
                    continue
                if c == '"':
                    closed = True
                    break
                j += 1
        if not closed:
            break  # unterminated literal: nothing more can be read
        spans.append((start, j, interp, False))
        i = j + 1
    return spans


def _cs_string_literals(line):
    """Contents of the C# string literals on a line.

    Understands regular "..." (backslash escapes) and verbatim @"..."
    ("" is an escaped quote, a backslash is ordinary text). A `$"..."`
    string is skipped when it carries a live `{...}` interpolation — its
    text is not a single literal pattern — while `$@"..."` with only
    escaped braces is read like a verbatim literal.
    """
    lits = []
    for start, end, interp, is_char in _cs_literal_spans(line):
        if is_char:
            continue
        body = line[start:end]
        if interp and re.search(r"(?<!\{)\{(?!\{)", body):
            continue
        lits.append(body)
    return lits


def _cs_blank_strings(line):
    """C# line with literal text blanked, so a `;` or option name inside
    a string is not read as code."""
    chars = list(line)
    for start, end, _interp, _is_char in _cs_literal_spans(line):
        for pos in range(start, end):
            chars[pos] = " "
    return "".join(chars)


_CS_REDOS_NEW_CALL = re.compile(r"new\s+Regex\s*\(")
_CS_REDOS_STATIC_CALL = re.compile(
    r"\bRegex\s*\.\s*(?:IsMatch|Match|Matches|Replace|Split)\s*\(")


def _cs_call_paren_text(lines, start_idx, call, max_lines=5):
    """Argument text of the call whose `(` ends `call`, reading at most
    max_lines physical lines from `start_idx` until the parens balance."""
    text = "\n".join(lines[start_idx:start_idx + max_lines])
    spans = _cs_literal_spans(text)
    si = 0
    depth = 1
    start = i = call.end()  # just past '('
    while i < len(text):
        while si < len(spans) and spans[si][1] <= i:
            si += 1
        if si < len(spans) and spans[si][0] <= i < spans[si][1]:
            i = spans[si][1]
            continue
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[start:i]
        i += 1
    return text[start:]  # unterminated; return what we have


def _cs_regex_calls(line):
    """(match, pattern_arg_index) for the C# Regex calls starting on line.

    A call shape quoted inside a string literal is text, not code.
    """
    calls = [(m, 0) for m in _CS_REDOS_NEW_CALL.finditer(line)
             if not _in_string(line, m.start(), "cs")]
    calls.extend((m, 1) for m in _CS_REDOS_STATIC_CALL.finditer(line)
                 if not _in_string(line, m.start(), "cs"))
    calls.sort(key=lambda item: item[0].start())
    return calls


def _cs_call_candidates(calls, lines, start_idx):
    """Literal pattern arguments of the Regex calls in `calls`."""
    cands = []
    for call, arg_index in calls:
        args = _cs_call_paren_text(lines, start_idx, call)
        parts = _split_top_level_args(args)
        if len(parts) > arg_index:
            cands.extend(_cs_string_literals(parts[arg_index]))
    return cands


def _cs_nonbacktracking_statement(lines, start_idx, call_start=0,
                                  max_lines=5):
    """True when the statement the call starts in uses
    RegexOptions.NonBacktracking before its terminating ';'.

    The statement may span several physical lines; string text is
    blanked first so a pattern cannot fake the option name.
    """
    text = []
    for idx in range(start_idx, min(start_idx + max_lines, len(lines))):
        code = _cs_blank_strings(_code_line(lines[idx], "cs"))
        if idx == start_idx:
            code = code[call_start:]
        semi = code.find(";")
        if semi != -1:
            text.append(code[:semi])
            break
        text.append(code)
    return re.search(r"\bNonBacktracking\b", "\n".join(text)) is not None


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


def _rb_regex_candidates(line):
    """Pattern text of the Ruby regex literals on a line: /.../ in a
    position where a regex can start (mirroring the prefix test in
    _rb_mask_regex_literals), plus the %r{...} / %r(...) / %r[...]
    and %r<delim> forms. Regexp.new("...") arguments are already
    covered by _string_literals."""
    cands = []
    pairs = {"{": "}", "(": ")", "[": "]", "<": ">"}
    for m in re.finditer(r"%r\s*(\S)", line):
        open_ch = m.group(1)
        start = m.end()
        if open_ch in pairs:
            close_ch = pairs[open_ch]
            depth = 1
            j = start
            while j < len(line) and depth:
                if line[j] == "\\":
                    j += 2
                    continue
                if line[j] == open_ch:
                    depth += 1
                elif line[j] == close_ch:
                    depth -= 1
                j += 1
            if not depth:
                cands.append(line[start:j - 1])
        elif not open_ch.isalnum():
            j = start
            while j < len(line):
                if line[j] == "\\":
                    j += 2
                    continue
                if line[j] == open_ch:
                    cands.append(line[start:j])
                    break
                j += 1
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
            i += 1
            continue
        if ch in "\"'`":
            in_str = ch
            i += 1
            continue
        if ch != "/":
            i += 1
            continue
        prefix = line[:i].rstrip()
        can_start = (
            not prefix
            or re.search(r"(?:=~|!~|=>|[=(:,;!&|?{\[])\s*$", prefix)
            or re.search(r"\b(?:if|unless|while|until|when|return|yield|"
                         r"then|not|and|or)\s*$", prefix)
            or re.search(r"(?:^|\s)(?:match\??|gsub!?|sub!?|scan|split)"
                         r"\s*$", prefix))
        if not can_start:
            i += 1
            continue
        j = i + 1
        in_class = False
        while j < len(line):
            c = line[j]
            if c == "\\":
                j += 2
                continue
            if c == "[":
                in_class = True
            elif c == "]":
                in_class = False
            elif c == "/" and not in_class:
                break
            j += 1
        if j < len(line):
            cands.append(line[i + 1:j])
            i = j + 1
        else:
            i += 1
    return cands


def rule_REDOS001(ctx):
    """Regex with nested quantifiers (ReDoS)."""
    out = []
    pat = _REDOS_CONTEXT[ctx.lang]
    for i, line in enumerate(ctx.lines, 1):
        if ctx.lang == "rb":
            line = _rb_code_line(line)
        elif ctx.lang == "cs":
            line = _code_line(line, "cs")
        if not pat.search(line):
            continue
        if ctx.lang == "cs":
            calls = _cs_regex_calls(line)
            if not calls:
                continue
            # RegexOptions.NonBacktracking disables backtracking
            # entirely, so the nested-quantifier shape is inert.
            if _cs_nonbacktracking_statement(
                    ctx.lines, i - 1, calls[0][0].start()):
                continue
            candidates = _cs_call_candidates(calls, ctx.lines, i - 1)
        else:
            candidates = _string_literals(line)
            m = re.search(r"=+\s*/(.+?)/[gimsuy]*", line)
            if m:
                candidates.append(m.group(1))
            if ctx.lang == "rb":
                candidates.extend(_rb_regex_candidates(line))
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
    """new RegExp() constructed from user input (JS/TS); re.compile() etc. (Python); regexp.Compile/MustCompile (Go); preg_*() (PHP); Regexp.new/compile (Ruby)."""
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
    if ctx.lang == "go":
        # regexp.Compile / regexp.MustCompile built from user input
        # (issue #299): mirror the Python branch — a literal pattern is
        # clean, and regexp.QuoteMeta() is the safe idiom (the Go
        # analogue of re.escape()).
        for i, line in enumerate(ctx.lines, 1):
            m = re.search(r"\bregexp\.(Compile|MustCompile)\s*\(", line)
            if not m:
                continue
            args = call_args(line, r"regexp\." + m.group(1))
            if args is None:
                continue
            first = _first_arg(args)
            if first is None:
                continue
            f = first.strip()
            if not f:
                continue
            if is_single_string_literal(f):
                continue
            if re.search(r"\bregexp\.QuoteMeta\s*\(", f):
                continue  # QuoteMeta-wrapped: the safe idiom
            taint_var, taint_src = ctx.flow(f)
            dynamic = (
                taint_var is not None or taint_src is not None
                or re.search(r"\+\s*['\"`]|['\"`]\s*\+|fmt\.Sprintf\s*\(",
                             f) is not None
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
                "regexp.QuoteMeta() before passing it to regexp.Compile() / "
                "regexp.MustCompile().",
                taint=_taint_note(taint_var, taint_src,
                                 f"regexp.{m.group(1)}()")))
        return out
    if ctx.lang == "php":
        # preg_match / preg_replace / preg_split / preg_grep with a
        # user-built pattern (issue #301): mirror the Python branch —
        # a literal pattern is clean, and preg_quote() is the safe
        # idiom (the PHP analogue of re.escape()).
        for i, line in enumerate(ctx.lines, 1):
            m = re.search(r"\bpreg_(match|replace|split|grep)\s*\(", line)
            if not m:
                continue
            args = call_args(line, r"preg_" + m.group(1))
            if args is None:
                continue
            first = _first_arg(args)
            if first is None:
                continue
            f = first.strip()
            if not f:
                continue
            if re.search(r"\bpreg_quote\s*\(", f):
                continue  # preg_quote-wrapped: the safe idiom
            # PHP double-quoted strings interpolate $vars, so a
            # "...$user..." literal is dynamic even though the literal
            # checks say otherwise (same idiom as rule_XPATH001).
            php_interp = (f.startswith('"')
                          and re.search(r"\$[A-Za-z_{]", f) is not None)
            if not php_interp and is_single_string_literal(f):
                continue
            taint_var, taint_src = ctx.flow(f)
            dynamic = (
                taint_var is not None or taint_src is not None
                or php_interp
                or _PHP_CONCAT_RE.search(f) is not None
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
                "preg_quote() before passing it to preg_match() / "
                "preg_replace() and friends.",
                taint=_taint_note(taint_var, taint_src,
                                 f"preg_{m.group(1)}()")))
        return out
    if ctx.lang == "rb":
        # Regexp.new / Regexp.compile built from user input (issue
        # #294): mirror the Go/PHP branches — a literal pattern is
        # clean, and Regexp.escape() is the safe idiom (the Ruby
        # analogue of re.escape()).
        for i, line in enumerate(ctx.lines, 1):
            code = _code_line(line, "rb")
            m = re.search(r"\bRegexp\.(new|compile)\s*\(", code)
            if not m:
                continue
            args = call_args(code, r"Regexp\." + m.group(1))
            if args is None:
                continue
            first = _first_arg(args)
            if first is None:
                continue
            f = first.strip()
            if not f:
                continue
            if re.search(r"\bRegexp\.escape\s*\(", f):
                continue  # Regexp.escape-wrapped: the safe idiom
            # Ruby double-quoted strings interpolate #{...}, so a
            # "...#{user}..." literal is dynamic even though the
            # literal checks say otherwise (same idiom as
            # rule_XPATH001).
            rb_interp = _rb_interp_present(f)
            if not rb_interp and is_single_string_literal(f):
                continue
            if rb_interp:
                taint_var, taint_src = _rb_interp_flow(ctx, f, i)
            else:
                taint_var, taint_src = ctx.flow(f)
            dynamic = (
                taint_var is not None or taint_src is not None
                or rb_interp
                or re.search(r"\+\s*['\"`]|['\"`]\s*\+", f) is not None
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
                "Regexp.escape() before passing it to Regexp.new() / "
                "Regexp.compile().",
                taint=_taint_note(taint_var, taint_src,
                                 f"Regexp.{m.group(1)}()")))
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


_JWT002_NONE_RE = re.compile(
    r"(?i)algorithms?\s*[:=]\s*\[[^\]]*['\"]none['\"]")
_JWT002_WEAK_RE = re.compile(
    r"(?i)\bjwt(?:\.|::)(verify|decode|sign|encode)\b[^\n]*"
    r"['\"](secret|changeme|password|123456|key)['\"]")
_JWT002_VERIFY_OFF_RE = re.compile(
    r"['\"]verify_signature['\"]\s*:\s*False")
_JWT002_GO_NONE_RE = re.compile(
    r"(?i)WithValidMethods\s*\([^)]*['\"]none['\"]")
_JWT002_GO_NO_VALIDATION_RE = re.compile(
    r"\bWithoutClaimsValidation\s*\(")
_JWT002_RB_CALL_RE = re.compile(
    r"\bJWT\s*\.\s*(decode|encode)(?:\s*(\()|[ \t]+)")
_JWT002_RB_LITERAL_NONE_RE = re.compile(r"(?i)^\s*['\"]none['\"]\s*$")
_JWT002_RB_WEAK_VALUE_RE = re.compile(
    r"(?i)^\s*(['\"])(?:secret|changeme|password|123456|key)\1\s*$")


def rule_JWT002(ctx):
    """JWT verification weakened: alg=none allowed or a trivial secret."""
    out = []
    none_pat = _JWT002_NONE_RE
    weak_pat = _JWT002_WEAK_RE
    verify_off = _JWT002_VERIFY_OFF_RE
    # Go (golang-jwt/jwt): 'none' explicitly allowed via
    # WithValidMethods, or claims validation switched off entirely
    # via WithoutClaimsValidation.
    go_none_pat = _JWT002_GO_NONE_RE
    go_no_validation_pat = _JWT002_GO_NO_VALIDATION_RE
    # Rust (jsonwebtoken): Validation with expiry/nbf/aud checks disabled,
    # required_spec_claims cleared, or signature validation disabled.
    rs_validation_off_pat = re.compile(
        r"\b(?:validate_exp|validate_nbf|validate_aud)\s*(?:=|:)\s*false\b"
        r"|\.required_spec_claims\s*(?:\.\s*clear\s*\("
        r"|=\s*(?:HashSet::new|Default::default)\s*\()"
        r"|\.set_required_spec_claims\s*(?:::<[^>]*>)?\s*\(\s*&\s*\[\s*\]"
        r"|\.insecure_disable_signature_validation\s*\("
        r"|\bdangerous_insecure_decode(?:_with_validation)?\s*(?:::<[^>]*>)?\s*\(")
    cs_validation_off_pat = re.compile(
        r"\bValidateIssuerSigningKey\s*=\s*(?i:false)\b"
        r"|\bValidAlgorithms\s*=\s*(?:new\s*(?:[\w.<>]+\s*)?\[\s*\]\s*\{[^;\n]*"
        r"|new\s+List<\s*string\s*>\s*\{[^;\n]*|\[)"
        r"[^\n;]*(?:\bSecurityAlgorithms\.None\b|(?i:['\"]none['\"]))"
        r"|\bSignatureValidator\s*=\s*[^;\n]*=>\s*new\s+JwtSecurityToken\b"
        r"|\bnew\s+SymmetricSecurityKey\s*\([^\n;]*['\"]"
        r"(?i:secret|changeme|password|123456|key)['\"]")
    if ctx.lang == "rb":
        # Recognize heredoc bodies before stripping comments: plain body
        # text is inert, but interpolation in an unquoted heredoc executes.
        code = _rb_mask_heredoc_bodies("\n".join(ctx.lines))
        code = _rb_mask_regex_literals(code)
        masked = _rb_mask_string_contents(code)
        call = _JWT002_RB_CALL_RE
        literal_none = _JWT002_RB_LITERAL_NONE_RE

        def split_args(start, parenthesized):
            args, masked_args, arg_start = [], [], start
            stack = []
            pairs = {"(": ")", "[": "]", "{": "}"}
            for pos in range(start, len(masked)):
                ch = masked[pos]
                if ch in pairs:
                    stack.append(pairs[ch])
                elif ch in ")]}":
                    if parenthesized and ch == ")" and not stack:
                        args.append(code[arg_start:pos].strip())
                        masked_args.append(masked[arg_start:pos].strip())
                        return args, masked_args, pos
                    if stack and stack[-1] == ch:
                        stack.pop()
                elif ch == "," and not stack:
                    args.append(code[arg_start:pos].strip())
                    masked_args.append(masked[arg_start:pos].strip())
                    arg_start = pos + 1
                elif (not parenthesized and ch in "\n;" and not stack
                      and not (ch == "\n"
                               and masked[start:pos].rstrip().endswith(","))):
                    args.append(code[arg_start:pos].strip())
                    masked_args.append(masked[arg_start:pos].strip())
                    return args, masked_args, pos
            if not parenthesized:
                args.append(code[arg_start:].strip())
                masked_args.append(masked[arg_start:].strip())
                return args, masked_args, len(masked)
            return [], [], len(masked)

        def algorithm_is_none(options, masked_options):
            # Only inspect each algorithms option's value, never neighboring
            # keyword metadata such as aud: 'none'.
            for option, masked_option in zip(options, masked_options):
                for m in re.finditer(
                        r"(?i)\balgorithms?\s*(?::|=>|=)\s*", option):
                    value = option[m.end():].lstrip()
                    shape = masked_option[m.end():].lstrip()
                    if value.startswith("%w") and len(value) > 2:
                        closing = {"[": "]", "(": ")", "{": "}",
                                   "<": ">"}.get(value[2])
                        if closing:
                            close = value.find(closing, 3)
                            words = value[3:close if close >= 0 else None]
                            if any(word.lower() == "none"
                                   for word in words.split()):
                                return True
                    elif value.startswith("["):
                        depth = 0
                        close = -1
                        for pos, ch in enumerate(shape):
                            if ch == "[":
                                depth += 1
                            elif ch == "]":
                                depth -= 1
                                if depth == 0:
                                    close = pos
                                    break
                        items = value[:close + 1] if close >= 0 else value
                        if re.search(r"(?i)['\"]none['\"]", items):
                            return True
                    else:
                        scalar = re.match(
                            r"(?is)^(['\"])(.*?)\1(?:\s*[,}]|$)", value)
                        if scalar and scalar.group(2).lower() == "none":
                            return True
            return False

        out = []
        weak = _JWT002_RB_WEAK_VALUE_RE
        for match in call.finditer(masked):
            parenthesized = match.group(2) == "("
            args, masked_args, _end = split_args(match.end(), parenthesized)
            if not args:
                continue
            if not parenthesized:
                modifier = re.search(
                    r"\s+(?:if|unless|while|until|rescue)\b", masked_args[-1]
                )
                if modifier:
                    depth = []
                    closing = {")": "(", "]": "[", "}": "{"}
                    for char in masked_args[-1][:modifier.start()]:
                        if char in "([{":
                            depth.append(char)
                        elif char in closing and depth and depth[-1] == closing[char]:
                            depth.pop()
                    if not depth:
                        args[-1] = args[-1][:modifier.start()].strip()
                        masked_args[-1] = masked_args[-1][:modifier.start()].strip()
            kind = match.group(1).lower()
            disabled = kind == "decode" and len(args) >= 3 and re.fullmatch(
                r"(?i)\s*false\s*", args[2]) is not None
            none_alg = (kind == "encode" and len(args) >= 3
                        and literal_none.fullmatch(args[2]) is not None)
            none_alg = none_alg or algorithm_is_none(args[3:], masked_args[3:])
            weak_secret = len(args) > 1 and weak.fullmatch(args[1]) is not None
            if disabled or none_alg or weak_secret:
                line = masked.count("\n", 0, match.start()) + 1
                out.append(ctx.hit(
                    "JWT002", "high",
                    "JWT 'none' algorithm or weak secret accepted", line,
                    "Allowing the 'none' algorithm, disabling signature "
                    "verification, or signing with a guessable secret "
                    "('secret', 'changeme') lets anyone forge tokens for any "
                    "user — full authentication bypass.",
                    "Pin algorithms to ['HS256'] (or your RS256), remove "
                    "'none', keep verification on, and use a long random "
                    "secret from the environment / a KMS."))
        return out
    in_cs_valid_algs = False
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, ctx.lang) if ctx.lang in ("rs", "cs") else line
        cs_hit = False
        if ctx.lang == "cs":
            cs_hit = bool(cs_validation_off_pat.search(code))
            if not cs_hit and in_cs_valid_algs:
                cs_hit = bool(
                    re.search(r"\bSecurityAlgorithms\.None\b|(?i:['\"]none['\"])",
                              code))
            if re.search(r"\bValidAlgorithms\s*=", code):
                in_cs_valid_algs = ";" not in code.split("ValidAlgorithms", 1)[1]
            elif in_cs_valid_algs and (";" in code or "}" in code or "]" in code):
                in_cs_valid_algs = False
        if none_pat.search(code) or weak_pat.search(code) \
                or verify_off.search(code) \
                or (ctx.lang == "go" and (
                    go_none_pat.search(code)
                    or go_no_validation_pat.search(code))) \
                or (ctx.lang == "rs" and rs_validation_off_pat.search(code)) \
                or cs_hit:
            fix = (
                "Keep ValidateIssuerSigningKey = true on "
                "TokenValidationParameters, pin ValidAlgorithms to e.g. "
                "SecurityAlgorithms.HmacSha256 (never SecurityAlgorithms.None), "
                "and load a strong signing key from configuration / a KMS."
                if ctx.lang == "cs" else
                "Pin algorithms to ['HS256'] (or your RS256), remove "
                "'none', keep verification on, and use a long random "
                "secret from the environment / a KMS."
            )
            out.append(ctx.hit(
                "JWT002", "high",
                "JWT 'none' algorithm or weak secret accepted", i,
                "Allowing the 'none' algorithm, disabling signature "
                "verification, or signing with a guessable secret "
                "('secret', 'changeme') lets anyone forge tokens for any "
                "user — full authentication bypass.",
                fix))
    return out


# ---------------------------------------------------------------------------
# TLS002 — weak / outdated TLS protocol versions
# ---------------------------------------------------------------------------


_TLS002_PATS = {
    "js": [re.compile(r"minVersion\s*:\s*['\"](TLSv1|TLSv1\.1|SSLv3)['\"]"),
           re.compile(r"secureProtocol\s*:\s*['\"](SSLv3|TLSv1)(_method)?['\"]")],
    "py": [re.compile(r"PROTOCOL_(SSLv2|SSLv3|TLSv1|TLSv1_1)\b"),
           re.compile(r"ssl\.wrap_socket\s*\("),
           re.compile(r"minimum_version\s*=\s*ssl\.TLSVersion\.TLSv1\b")],
    "go": [re.compile(r"MinVersion\s*:\s*tls\.VersionTLS1[01]\b"),
           re.compile(r"MaxVersion\s*:\s*tls\.VersionTLS1[01]\b")],
    "php": [re.compile(r"(?i)\bsslv3\b"), re.compile(r"(?i)\btlsv1\.0\b"),
            re.compile(r"STREAM_CRYPTO_METHOD_(SSLv|TLSv1_0)")],
    "rb": [re.compile(r"ssl_version\s*[:=]\s*:?(?:TLSv1_1|TLSv1|SSLv3|SSLv23)\b"),
           re.compile(r"ssl_version\s*[:=]\s*['\"](?:TLSv1_1|TLSv1|SSLv3|SSLv23)['\"]")],
    # C# (issue #701): SslProtocols.Tls is TLS 1.0; Tls10/Tls11 are
    # the explicit old versions. The trailing \b keeps Tls12/Tls13
    # silent (a digit is a word char, so no boundary follows Tls).
    "cs": [re.compile(r"SslProtocols\.Tls(?:10|11)?\b"),
           re.compile(r"SecurityProtocolType\.Tls(?:11)?\b")],
    # Rust (issue #841): the openssl crate pins the protocol with
    # set_min/max_proto_version(Some(SslVersion::TLS1_0 | TLS1_1)).
    # rustls cannot negotiate TLS 1.0/1.1 at all, so there is no
    # rustls pattern to add. TLS1_2/TLS1_3 stay silent: [01] only.
    "rs": [re.compile(r"set_(?:min|max)_proto_version\s*\(\s*Some\s*\(\s*"
           r"(?:[A-Za-z_]\w*::)*SslVersion::TLS1_[01]\b")],
}


def rule_TLS002(ctx):
    """Outdated TLS protocol versions pinned or negotiated."""
    pats = _TLS002_PATS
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


_CRY005_PATS = {
    "js": [re.compile(r"(?i)createCipheriv\s*\(\s*['\"][^'\"]*-ecb['\"]"),
           re.compile(r"createCipheriv\s*\([^;)]*Buffer\.alloc\s*\("),
           re.compile(r"(?i)\biv\s*[:=]\s*Buffer\.alloc\s*\(")],
    "py": [re.compile(r"MODE_ECB\b"),  # loophalt: skip=CRY005
           re.compile(r"(?i)\biv\s*=\s*bytes\s*\(\s*\d+\s*\)"),
           re.compile(r"(?i)\biv\s*=\s*b['\"]0+['\"]")],
    "php": [re.compile(r"(?i)['\"][a-z0-9-]*-ecb['\"]"),
            re.compile(r"(?i)openssl_encrypt\s*\([^)]*['\"][^'\"]*ecb['\"]"),
            re.compile(r"(?i)\$iv\s*=\s*str_repeat\s*\(")],
    # .NET: CipherMode.ECB is explicit; `new byte[n]` as an IV is an
    # all-zero IV, which defeats CBC the same way a hardcoded one does.
    # AES-GCM (AesGcm) and CBC with a random IV match none of these.
    "cs": [re.compile(r"CipherMode\.ECB\b"),
           re.compile(r"(?i)\.IV\s*=\s*new\s+byte\s*\[\s*\d*\s*\]"),
           re.compile(r"(?i)\.IV\s*=\s*new\s+byte\s*\[\s*\]\s*\{")],
}


# Rust zero-IV shapes: an all-zero array repeat used as the IV, and the
# ECB mode selector. A zero IV may be built in a `let` binding
# (GenericArray::from_slice(&[0u8; N]), &[0; N], vec![0; N]) and passed
# to the cbc constructor later, so zero-IV variables are tracked like
# the Go branch tracks zero_iv_vars — minus any variable filled from a
# random source (OsRng.fill_bytes(&mut iv)), which is a fresh IV.
_CRY005_RS_ZERO_REPEAT = re.compile(
    r"\[\s*(?:0[xX]0+|0)\s*(?:u8)?\s*;\s*\d+\s*\]")
_CRY005_RS_RAND_FILL = re.compile(
    r"\.(?:fill_bytes|fill)\s*\(\s*&mut\s+([A-Za-z_]\w*)")
_CRY005_RS_CBC_NEW = (
    r"(?:cbc\s*::\s*)?(?:Encryptor|Decryptor|Cbc)\s*"
    r"(?:::<[^>]*>)?::\s*new(?:_from_slices)?")
_CRY005_RS_ECB = re.compile(
    r"\becb\s*::\s*(?:Encryptor|Decryptor)\s*(?:::<|::\s*new\b)"
    r"|\bEcb\s*(?:::<|<)")


def _cry005_rs_zero_iv_var(ctx, name, use_line):
    """True when the nearest preceding binding of `name` (a `let` or a
    plain assignment) gives it a zero IV and nothing fills it from a
    random source between the binding and the use at use_line.

    Resolved at the use site, like the LDAP001 Rust branch resolves a
    filter variable — so an `iv` filled from OsRng in one function does
    not hide a zero `iv` in another, and a reassignment to a fresh
    value clears the zero status.
    """
    pat_let = re.compile(
        r"^\s*(?:let\s+(?:mut\s+)?)?" + re.escape(name)
        + r"\b\s*(?::[^=]+)?=(?!=)\s*(.*)$")
    for j in range(use_line - 1, 0, -1):
        m = pat_let.match(_code_line(ctx.lines[j - 1], "rs"))
        if not m:
            continue
        if not _CRY005_RS_ZERO_REPEAT.search(m.group(1)):
            return False
        for k in range(j + 1, use_line):
            fm = _CRY005_RS_RAND_FILL.search(
                _code_line(ctx.lines[k - 1], "rs"))
            if fm and fm.group(1) == name:
                return False
        return True
    return False


def _rule_CRY005_rs(ctx):
    """Rust: a zero IV passed to cbc::Encryptor / Decryptor
    construction, or ECB mode via the ecb crate (issue #835).

    The IV is the second argument of new / new_from_slices, so a call
    may span lines and its arguments are collected with
    _iter_call_args like the LDAP001 Rust branch. A variable holding a
    zero repeat counts only when it reaches the IV position — a zero
    array used as the key stays silent. An inline zero repeat is
    CRY004's case too (its repeat arm matches [0u8; N]), so this
    branch flags it as well — the same overlap the Python branches
    already have. GCM constructions (Aes256Gcm) have no cbc call and
    stay silent.
    """
    why = ("ECB encrypts identical plaintext blocks identically (the famous "
           "ECB penguin), and a zero or fixed IV destroys CBC/GCM "
           "confidentiality the same way a hardcoded one does.")
    fix = ("Generate a fresh random IV per message with OsRng "
           "(rand::RngCore::fill_bytes), or use AES-GCM "
           "(aes_gcm::Aes256Gcm) which handles nonces for you. "
           "Never encrypt with ECB.")
    if not _gated_search(r"Encryptor|Decryptor|\bCbc\b|\bEcb\b|\becb\s*::",
                         "\n".join(ctx.lines)):
        return []
    findings = []
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "rs")
        # ECB mode: an ecb::Encryptor / Decryptor construction, or an
        # Ecb<...> type in a construction. A `use ecb::...` import has
        # no `<` or `::new` after the name and stays silent, as does a
        # sink named only in a comment or a string.
        ecb = False
        for m in _CRY005_RS_ECB.finditer(code):
            if not _in_string(line, m.start(), "rs"):
                ecb = True
                break
        if ecb:
            findings.append(ctx.hit(
                "CRY005", "medium", "ECB mode or zero/static IV", i, why, fix))
            continue
        if not re.search(_CRY005_RS_CBC_NEW + r"\s*\(", code):
            continue
        # _iter_call_args yields one arg string per constructor call on
        # the raw line, in order — keep only the ones outside a string
        # literal, so a sink named in a string stays silent.
        keep = {k for k, m in enumerate(
            re.finditer(_CRY005_RS_CBC_NEW + r"\s*\(", line))
            if not _in_string(line, m.start(), "rs")}
        for k, args in enumerate(
                _iter_call_args(ctx.lines, i, _CRY005_RS_CBC_NEW)):
            if k not in keep:
                continue
            parts = _split_top_level_args(args)
            if len(parts) < 2:
                continue
            iv_arg = parts[1].strip()
            if _CRY005_RS_ZERO_REPEAT.search(iv_arg):
                findings.append(ctx.hit(
                    "CRY005", "medium", "ECB mode or zero/static IV", i,
                    why, fix))
                break
            m = re.match(r"&?\s*([A-Za-z_]\w*)", iv_arg)
            if m and _cry005_rs_zero_iv_var(ctx, m.group(1), i):
                findings.append(ctx.hit(
                    "CRY005", "medium", "ECB mode or zero/static IV", i,
                    why, fix))
                break
    return findings


def rule_CRY005(ctx):
    """ECB mode, or a zero/derived-static IV feeding a cipher."""
    if ctx.lang == "go":
        return _rule_CRY005_go(ctx)
    if ctx.lang == "rs":
        return _rule_CRY005_rs(ctx)
    pats = _CRY005_PATS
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
    # Ruby: Rails.logger / bare logger calls (parens optional in Ruby),
    # STDOUT puts, and plain puts (Kernel#puts writes to $stdout).
    "rb": re.compile(r"\bRails\.logger\.(info|debug|warn|error|fatal)\b|"
                     r"(?<![\w.])logger\.(info|debug|warn|error|fatal)\b|"
                     r"\b(?:STDOUT|\$stdout)\.puts\b|"
                     r"(?<![\w.])puts\b"),
    # C#: ILogger extension methods on any receiver (_logger, logger,
    # this.Logger, ...) plus the static Serilog Log.* shape.
    "cs": re.compile(
        r"\.(LogTrace|LogDebug|LogInformation|LogWarning|LogError"
        r"|LogCritical)\s*\(|"
        r"\bLog\.(Verbose|Debug|Information|Warning|Error|Fatal)\s*\("),
    # Rust (issue #838): log / tracing level macros plus the std
    # print macros. The `!` is part of the macro name; bare `info!`
    # etc. are not matched — a bare macro name is too generic
    # outside log/tracing.
    "rs": re.compile(
        r"\b(?:log|tracing)::(trace|debug|info|warn|error)\s*!|"
        r"\b(?:println|eprintln|print|eprint)\s*!"),
}
_LOG_SENSITIVE = re.compile(
    r"(?i)(?<![\w])(password|passwd|pwd|token|secret|api[_-]?key|"
    r"apikey|authorization|credential|private[_-]?key)(?![\w])")  # loophalt: skip=SEC005,REDOS002


# Complete and unterminated string literals, for _strip_strings.
# `\\[\s\S]` lets an escape swallow any character (including a
# newline, as in a Go line continuation); `[^"\\]` matches newlines
# too, so a literal spanning lines is one match, like the old
# character walk. The unterminated arm ends at \Z (end of text) with
# an optional trailing backslash, which the old walk skipped past.
_STRIP_STR_RE = re.compile(
    r"""(?P<complete>"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|`(?:\\[\s\S]|[^`\\])*`)|(?P<unterminated>"(?:\\[\s\S]|[^"\\])*(?:\\)?\Z|'(?:\\[\s\S]|[^'\\])*(?:\\)?\Z|`(?:\\[\s\S]|[^`\\])*(?:\\)?\Z)""")


def _strip_strings(line):
    """Line with quoted-literal contents removed (code left behind).

    One regex pass instead of a per-character walk (issue #141: a
    minified line costs O(length) either way, but the regex runs in C
    with one Python call per literal instead of one per character).
    A complete literal keeps only its quotes; an unterminated one
    keeps only its opening quote and drops the rest of the text.
    """
    def repl(m):
        quote = m.group(0)[0]
        return quote * 2 if m.group("complete") is not None else quote

    return _STRIP_STR_RE.sub(repl, line)


def _interpolated(line):
    """Names interpolated into template/f-strings on the line."""
    names = re.findall(r"\$\{\s*([A-Za-z_$][\w$.]*)", line)
    names += re.findall(r"\{\s*([A-Za-z_][\w.]*)\s*\}", line)
    # Ruby #{...} interpolation: capture the expression head so a
    # sensitive name inside it (params[:password], token) is visible
    # even though _strip_strings blanks the string literal. The
    # shorthand #@var / #$var forms interpolate a single name.
    names += re.findall(r"#\{\s*([A-Za-z_][\w.\[\]:]*)", line)
    names += re.findall(r"#[@$]([A-Za-z_]\w*)", line)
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


_LOG002_WHY = ("A newline (or carriage return) inside user input written "
               "verbatim into a log line lets an attacker forge fake log "
               "entries — classic log injection (CWE-117). Forged lines "
               "can hide real attacks, frame other users, or corrupt "
               "log-based alerting.")
_LOG002_FIX = ("Strip CR/LF from user input before logging it (e.g. "
               "value.replace('\\n', '')), or pass it as a structured "
               "field (logger.info('login', extra={'user': value})) "
               "instead of concatenating it into the message.")

# Calls that make a value safe to log: the newline is gone (a
# newline-stripping replace/gsub, a newline-pattern re.sub /
# preg_replace) or the value is encoded so a newline cannot reach
# the log line (quoting, JSON encoding, repr, HTML escaping).
_LOG002_WRAP_SANITIZERS = (
    r"(?:urllib\.parse\.)?quote", r"json\.dumps", r"repr",
    r"html\.escape", r"escape", r"encodeURIComponent", r"encodeURI",
    r"QueryEscape", r"strconv\.Quote", r"CGI\.escape",
    r"encode_www_form_component",
    r"(?:Uri|HttpUtility|WebUtility)\.(?:EscapeDataString|UrlEncode|HtmlEncode)",
)

# Function-name pattern for _iter_call_args, per language (the sink
# regexes already carry the trailing paren, which _iter_call_args
# adds itself). The alternation is grouped: an ungrouped `a|b` would
# take the appended `\s*\(` on the last branch only, and the call
# arguments would start at the `(` and swallow the rest of the file.
# Ruby uses _rb_call_args with the sink regex, which also covers
# paren-less `puts "..."` calls.
_LOG002_CALL = {
    "py": r"(?:\bprint|\blogging\.\w+|\blogger\.\w+)",
    "js": r"(?:console\.(?:log|info|debug|warn|error)|\blogger\.\w+)",
    "go": r"(?:\blog\.(?:Print|Printf|Println|Fatal|Fatalf)|"
          r"\bfmt\.(?:Print|Printf|Println))",
    "php": r"(?:\berror_log|\bvar_dump|\bprint_r)",
    "rb": r"(?:\bRails\.logger\.(?:info|debug|warn|error|fatal)\b|"
          r"(?<![\w.])logger\.(?:info|debug|warn|error|fatal)\b|"
          r"\b(?:STDOUT|\$stdout)\.puts\b|(?<![\w.])puts\b)",
    # C# (issue #703): same ILogger / Serilog shapes as _LOG_SINKS.
    "cs": r"(?:\.(?:LogTrace|LogDebug|LogInformation|LogWarning"
          r"|LogError|LogCritical)"
          r"|\bLog\.(?:Verbose|Debug|Information|Warning|Error|Fatal))",
}


def _log002_name_pat(name):
    """Regex matching `name` as a value reference (issue #572).

    `name` is a variable or a source expression, regex-escaped by the
    caller. The lookbehind keeps `myusername` and `obj.username` from
    matching `username`; `$`-prefixed PHP names skip the `.` in it
    (`. $var` is the concatenation operator there, not a property).
    """
    if name.startswith("$"):
        return r"(?<![\w])" + re.escape(name) + r"(?![\w])"
    return r"(?<![\w$.@])" + re.escape(name) + r"(?![\w])"


def _log002_sanitised_text(text, name):
    """True when `name` is sanitised inside `text`: a newline-stripping
    replace/gsub on it, a newline-pattern re.sub/preg_replace with it
    as the subject, or a quoting/encoding call wrapping it."""
    pat = _log002_name_pat(name)
    if re.search(pat + r"\s*\.\s*(?:replace|Replace|gsub)\s*\([^)]*\\[nr]",
                 text):
        return True
    if re.search(r"(?:re\.sub|preg_replace)\s*\([^)]*\\[nr][^)]*"
                 + pat, text):
        return True
    wrap = "|".join(_LOG002_WRAP_SANITIZERS)
    return re.search(r"(?:%s)\s*\([^)]*%s" % (wrap, pat), text) \
        is not None


def _log002_sanitised(ctx, var, lineno):
    """True when `var` was sanitised on a line before `lineno` and not
    re-tainted since (issue #572): a newline-stripping reassignment,
    or an allowlist/validation guard naming the variable. The walk is
    in file order, so a later assignment from a tainted source clears
    an earlier sanitisation. A reassignment counts as sanitising
    only when every tainted input of its right-hand side is
    sanitised inside that right-hand side (clean =
    username.replace("\\n", "") sanitises username, not clean)."""
    pat = _log002_name_pat(var)
    sanitised = False
    assign = re.compile(pat + r"\s*(?::=|=(?!=))")
    guard = re.compile(
        r"(?:in_array|array_key_exists)\s*\([^)]*" + pat
        + r"|\.(?:includes|include\?|contains|has)\s*\(\s*" + pat
        + r"|" + pat + r"\s+(?:not\s+)?in\b"
        + r"|(?:slices\.)?Contains\s*\([^)]*" + pat
        + r"|(?:re\.fullmatch|re\.match|preg_match)\s*\([^)]*" + pat)
    for j, line in enumerate(ctx.lines[:lineno - 1], 1):
        stripped = line.strip()
        m = assign.search(line)
        if m:
            rhs = line[m.end():]
            inputs = [v for v in ctx.taint_asof(j)
                      if _var_ref(rhs, v)]
            for src_pat in TAINT_SOURCES[ctx.lang]:
                src = re.search(src_pat, rhs)
                if src:
                    inputs.append(_source_call_text(rhs, src))
            if inputs:
                if all(_log002_sanitised_text(rhs, n) for n in inputs):
                    sanitised = True
                else:
                    sanitised = False
        elif stripped.startswith(("if ", "elif ", "assert ", "unless ",
                                  "when ")) and guard.search(line):
            sanitised = True
    return sanitised


def _log002_built(first, lang, name):
    """True when the tainted value `name` (a variable or a source
    expression) is concatenated or interpolated into the message
    argument `first` (issue #572): a string literal joined to it with
    + (py/js/go/rb) or . (php), an f-string / template / #{} /
    double-quoted interpolation naming it, a %-format or .format()
    build, or a Sprintf() build (go). A bare variable, a %-args call
    (logging.info("...%s", value)) and a structured extra={...}
    argument have no such shape and stay silent."""
    pat = _log002_name_pat(name)
    joiner = r"\." if lang == "php" else r"\+"
    if re.search(r"""['"`]\s*""" + joiner + r"""\s*""" + pat, first) or \
            re.search(pat + r"\s*" + joiner + r"""\s*['"`]""", first):
        return True
    if lang == "py":
        if re.search(r"""f['"][^'"]*\{\s*""" + pat, first):
            return True
        if re.search(r"\.format\s*\([^)]*" + pat, first):
            return True
        if re.search(r"""['"]\s*%\s*\(?\s*""" + pat, first):
            return True
    elif lang == "js":
        if re.search(r"`[^`]*\$\{\s*" + pat, first):
            return True
    elif lang == "go":
        if "Sprintf(" in first:
            return True
    elif lang == "php":
        if re.search(r'"[^"]*' + pat, first):
            return True
    elif lang == "rb":
        if re.search(r"#\{\s*" + pat, first) or \
                re.search(r"#@" + re.escape(name) + r"(?![\w])", first):
            return True
    elif lang == "cs":
        # $"...{name}..." / $@"...{name}..." / @$"...{name}..."
        # interpolation, or a string.Format build naming it. A
        # structured template ("... {Username}", username) has no
        # $ prefix and the value is a later argument, so it stays
        # silent.
        if re.search(r'\$@?"[^"]*\{\s*' + pat, first) or \
                re.search(r'@\$"[^"]*\{\s*' + pat, first):
            return True
        if re.search(r"\bstring\.Format\s*\([^)]*" + pat, first):
            return True
    return False


def _log002_from_args(ctx, args, i):
    """(taint_var, taint_src) for a log call's argument text that
    fires LOG002, or None (issue #572).

    Only the message argument (the first) is examined, so a tainted
    value passed as a %-args value or a structured extra={...} field
    stays silent, as does a bare tainted variable with no string
    building at the sink. A message built before the call
    (msg = "x" + tainted; log(msg)) still counts: formatted_at()
    names exactly those variables. The finding itself is built by
    rule_LOG002, so the rule catalogue can read it (the metadata
    reader only sees ctx.hit() calls in the rule function)."""
    first = _first_arg(args).strip()
    if not first:
        return None
    taint_var, taint_src = ctx.flow(first, i)
    if taint_var is None and taint_src is None:
        return None
    if taint_var is not None:
        if _log002_sanitised_text(first, taint_var) or \
                _log002_sanitised(ctx, taint_var, i):
            return None
        name = taint_var
    else:
        if _log002_sanitised_text(first, taint_src):
            return None
        name = taint_src
    if not _log002_built(first, ctx.lang, name):
        # No string building at the sink itself: only a message built
        # before the call (msg = "x" + tainted; log(msg)) still counts
        # — formatted_at() names exactly those variables, so a bare
        # tainted variable on its own stays silent.
        if taint_var is None or taint_var not in ctx.formatted_at(i):
            return None
    return taint_var, taint_src


def rule_LOG002(ctx):
    """User input concatenated or interpolated into a log message —
    log injection (CWE-117).

    Flags only when the tainted value is built into the message
    string (concatenation, f-string/template/#{} interpolation,
    %-format, .format(), Sprintf); a bare tainted variable, a %-args
    call and a structured extra={...} field stay silent, as does a
    value sanitised on a nearby line (.replace("\\n", ...), re.sub,
    allowlist validation) or inline. Precision rules are documented
    in _log002_built / _log002_sanitised.
    """
    out = []
    sink = _LOG_SINKS[ctx.lang]
    if ctx.lang == "rb":
        for i, line in enumerate(ctx.lines, 1):
            for _m, args in _rb_call_args(ctx, i, _LOG002_CALL["rb"]):
                found = _log002_from_args(ctx, args, i)
                if found is not None:
                    taint_var, taint_src = found
                    out.append(ctx.hit(
                        "LOG002", "medium",
                        "Log injection via unsanitised user input", i,
                        _LOG002_WHY, _LOG002_FIX,
                        taint=_taint_note(taint_var, taint_src,
                                          "log message")))
        return out
    call_pat = _LOG002_CALL[ctx.lang]
    for i, line in enumerate(ctx.lines, 1):
        # A sink named only in a string or a comment does not run
        # (issue #386): only lines with a real code occurrence pay
        # for the multi-line argument collection. _in_string covers
        # // comments (js/go/php) but not Python # comments.
        comment_at = _py_comment_at(line) if ctx.lang == "py" else None
        if not any((comment_at is None or m.start() < comment_at)
                   and not _in_string(line, m.start(), ctx.lang)
                   for m in sink.finditer(line)):
            continue
        for args in _iter_call_args(ctx.lines, i, call_pat):
            found = _log002_from_args(ctx, args, i)
            if found is not None:
                taint_var, taint_src = found
                out.append(ctx.hit(
                    "LOG002", "medium",
                    "Log injection via unsanitised user input", i,
                    _LOG002_WHY, _LOG002_FIX,
                    taint=_taint_note(taint_var, taint_src,
                                      "log message")))
    return out


# ---------------------------------------------------------------------------
# LDAP — LDAP injection
# ---------------------------------------------------------------------------

_LDAP_SINKS = {
    "js": re.compile(r"\.search\s*\("),
    "py": re.compile(r"\.(search_s|search_ext_s|search|search_ext)\s*\("),
    "php": re.compile(r"\bldap_search\s*\(|\bldap_list\s*\(|\bldap_read\s*\("),
    "rb": re.compile(r"\.search\s*\("),
}

# A bare ".search(" only counts as an LDAP sink when the file actually
# uses an LDAP library (otherwise it matches re.search() and friends).
_LDAP_GATE = re.compile(
    r"(^\s*import\s+ldap|^\s*from\s+ldap|ldap\.initialize|import\s+ldap3|"
    r"require\s*\(\s*['\"][^'\"]*ldap|from\s+['\"][^'\"]*ldap|"
    r"require\s+['\"]net/ldap['\"])",
    re.MULTILINE)


def _ldap_rb_filter(args):
    """Value of the `filter:` keyword argument in a Ruby call's args."""
    for part in _split_top_level_args(args):
        m = re.match(r"\s*filter\s*:\s*(.+)$", part, re.S)
        if m:
            return m.group(1).strip()
    return None


def _ldap001_rb(ctx, gated):
    """Ruby branch: Net::LDAP#search with a tainted `filter:` argument."""
    out = []
    if not gated:
        return out
    for i, line in enumerate(ctx.lines, 1):
        for _m, args in _rb_call_args(ctx, i, r"\.search\b"):
            fval = _ldap_rb_filter(args)
            if fval is None:
                continue  # no filter: kwarg — not an LDAP filter sink
            if re.search(r"\bNet::LDAP::Filter\.", fval):
                continue  # library-escaped filter construction: safe
            taint_var, taint_src = ctx.flow(fval, i)
            dynamic = (taint_var or taint_src
                       or _rb_interp_present(fval)
                       or re.search(r"['\"]\s*\+|\+\s*['\"]", fval))
            if not dynamic:
                continue  # fully static filter string: safe
            out.append(ctx.hit(
                "LDAP001", "high", "LDAP injection via unescaped input",
                i,
                "Building LDAP filters from raw input lets attackers "
                "inject wildcards and boolean clauses ((|(uid=*))) to "
                "enumerate the directory or bypass authentication.",
                "Escape filter values with Net::LDAP::Filter.eq "
                "(RFC 4515 escaping); never concat raw input into "
                "a filter.",
                taint=_taint_note(taint_var, taint_src, "ldap_search")))
    return out


# C# (System.DirectoryServices): a `.Filter =` assignment only counts
# when the file actually uses DirectoryServices — .Filter exists on
# other types too (same gate shape as the js/py _LDAP_GATE).
_LDAP_CS_GATE = re.compile(
    r"System\.DirectoryServices|DirectorySearcher|DirectoryEntry")


def _ldap001_cs_dynamic(ctx, value, i):
    """(taint_var, taint_src) when a C# filter value is built from input,
    else None.

    A tainted variable, a `$"..."` interpolation, a concatenation or
    a String.Format / string.Format call counts as dynamic; a static
    literal or an untainted variable / constant stays silent.
    """
    if is_single_string_literal(value):
        return None  # static filter: safe
    taint_var, taint_src = ctx.flow(value, i)
    dynamic = (taint_var or taint_src
               or _cs_interp_present(value)
               or re.search(r'"\s*\+\s*|\+\\s*"', value)
               or "String.Format(" in value
               or "string.Format(" in value
               or value in ctx.formatted_at(i))
    if not dynamic:
        return None  # untainted variable / constant: not provably input
    return taint_var, taint_src


def _ldap001_cs(ctx):
    """C# branch: DirectorySearcher.Filter built from user input."""
    out = []
    if not _gated_search(_LDAP_CS_GATE, "\n".join(ctx.lines)):
        return out
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "cs")
        m = _assign_match(code, r"\.Filter\s*=\s*(.+?);?\s*$", "cs")
        if m:
            value = m.group(1).strip()
            flow = _ldap001_cs_dynamic(ctx, value, i)
            if flow is not None:
                taint_var, taint_src = flow
                out.append(ctx.hit(
                    "LDAP001", "high",
                    "LDAP injection via unescaped input",
                    i,
                    "Building LDAP filters from raw input lets "
                    "attackers inject wildcards and boolean clauses "
                    "((|(uid=*))) to enumerate the directory or bypass "
                    "authentication.",
                    "Escape filter values per RFC 4515 (* ( ) \\ NUL -> "
                    "\\2a \\28 \\29 \\5c \\00); .NET ships no built-in "
                    "LDAP filter escaper, so escape by hand or use a "
                    "library helper — never concat raw input into a "
                    "filter.",
                    taint=_taint_note(taint_var, taint_src,
                                     "DirectorySearcher")))
                continue
        # System.DirectoryServices.Protocols: the filter is the 2nd
        # argument of new SearchRequest(dn, filter, scope, attrs).
        # The gate already covers this namespace (it contains
        # "System.DirectoryServices"), so no second gate is needed.
        args = call_args(code, r"new\s+SearchRequest")
        if args is None:
            continue
        parts = _split_top_level_args(args)
        if len(parts) < 2:
            continue
        value = parts[1].strip()
        flow = _ldap001_cs_dynamic(ctx, value, i)
        if flow is not None:
            taint_var, taint_src = flow
            out.append(ctx.hit(
                "LDAP001", "high",
                "LDAP injection via unescaped input",
                i,
                "Building LDAP filters from raw input lets attackers "
                "inject wildcards and boolean clauses ((|(uid=*))) to "
                "enumerate the directory or bypass authentication.",
                "Escape filter values per RFC 4515 (* ( ) \\ NUL -> "
                "\\2a \\28 \\29 \\5c \\00); .NET ships no built-in "
                "LDAP filter escaper, so escape by hand or use a "
                "library helper — never concat raw input into a "
                "filter.",
                taint=_taint_note(taint_var, taint_src,
                                 "SearchRequest")))
    return out


# Rust (ldap3 crate): a `.search(` / `.search_ext(` call only counts
# when the file actually uses ldap3 — .search exists on other types
# too (same gate shape as the js/py _LDAP_GATE).
_LDAP_RS_GATE = re.compile(r"ldap3::|use\s+ldap3\b|LdapConn")
_LDAP_RS_SINK = r"\.search(?:_ext)?"


def _ldap001_rs_dynamic(ctx, value, i):
    """(taint_var, taint_src) when a Rust filter value is built from
    input, else None.

    A tainted variable, a format! interpolation, a concatenation or a
    filter held in a variable whose `let` binding is built that way
    counts as dynamic; a static literal or an untainted variable /
    constant stays silent.
    """
    value = value.strip()
    if value.startswith("&"):
        value = value[1:].strip()
    if is_single_string_literal(value):
        return None  # static filter: safe
    taint_var, taint_src = ctx.flow(value, i)
    dynamic = (taint_var or taint_src
               or re.search(r"format!\s*\(\s*\"[^\"]*\{[^}]*\}", value)
               or re.search(r"\"\s*\+\s*|\+\s*\"", value))
    if dynamic:
        return taint_var, taint_src
    # A filter held in a variable: resolve its `let` binding (same shape
    # as the NOSQL001 Rust branch) and judge the binding instead.
    for name in re.findall(r"\b([A-Za-z_]\w*)\b", _strip_strings(value)):
        pat_let = re.compile(
            r"^\s*let\s+(?:mut\s+)?" + re.escape(name)
            + r"\b(?:\s*:[^=]+)?\s*=\s*(.+)")
        for j in range(i - 1, 0, -1):
            lm = pat_let.match(_code_line(ctx.lines[j - 1], "rs"))
            if lm:
                rhs = lm.group(1).strip()
                if rhs.startswith("&"):
                    rhs = rhs[1:].strip()
                if is_single_string_literal(rhs):
                    return None
                t2, s2 = ctx.flow(rhs, j)
                if (t2 or s2
                        or re.search(r"format!\s*\(\s*\"[^\"]*\{[^}]*\}",
                                    rhs)
                        or re.search(r"\"\s*\+\s*|\+\s*\"", rhs)):
                    return t2, s2
                break
    return None


def _ldap001_rs(ctx):
    """Rust branch: ldap3 .search / .search_ext with a dynamic filter.

    The filter is the 3rd argument of search(base, scope, filter,
    attrs); a call may span lines, so arguments are collected with
    _iter_call_args like LOG002 does.
    """
    out = []
    if not _gated_search(_LDAP_RS_GATE, "\n".join(ctx.lines)):
        return out
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "rs")
        if not re.search(_LDAP_RS_SINK + r"\s*\(", code):
            continue  # no sink on this line, or only inside a comment
        # _iter_call_args yields one arg string per `.search(` on the
        # raw line, in order — keep only the ones outside a string
        # literal, so a sink named in a string stays silent.
        keep = {k for k, m in enumerate(
            re.finditer(_LDAP_RS_SINK + r"\s*\(", line))
            if not _in_string(line, m.start(), "rs")}
        for k, args in enumerate(
                _iter_call_args(ctx.lines, i, _LDAP_RS_SINK)):
            if k not in keep:
                continue
            parts = _split_top_level_args(args)
            if len(parts) < 3:
                continue
            flow = _ldap001_rs_dynamic(ctx, parts[2], i)
            if flow is not None:
                taint_var, taint_src = flow
                out.append(ctx.hit(
                    "LDAP001", "high",
                    "LDAP injection via unescaped input", i,
                    "Building LDAP filters from raw input lets attackers "
                    "inject wildcards and boolean clauses ((|(uid=*))) to "
                    "enumerate the directory or bypass authentication.",
                    "Escape filter values per RFC 4515 (* ( ) \\ NUL -> "
                    "\\2a \\28 \\29 \\5c \\00) — ldap3 takes the filter as a "
                    "plain string, so escape by hand or build it with an "
                    "escaping helper; never concat raw input into a "
                    "filter.",
                    taint=_taint_note(taint_var, taint_src, "ldap_search")))
    return out


def rule_LDAP001(ctx):
    """LDAP filter/DN built from unescaped user input."""
    out = []
    if ctx.lang == "cs":
        return _ldap001_cs(ctx)
    if ctx.lang == "rs":
        return _ldap001_rs(ctx)
    sink = _LDAP_SINKS.get(ctx.lang)
    if not sink:
        return out
    gated = _gated_search(_LDAP_GATE, "\n".join(ctx.lines)) is not None
    if ctx.lang == "rb":
        return _ldap001_rb(ctx, gated)
    for i, line in enumerate(ctx.lines, 1):
        m = sink.search(line)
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
        args = call_args(line, sink.pattern) or region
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
# XPATH — XPath injection
# ---------------------------------------------------------------------------

# A Python .xpath( call only counts when the file imports lxml — other
# libraries (e.g. a test helper) can have an xpath method too.
_LXML_IMPORT_RE = re.compile(
    r"^\s*(from\s+lxml\b|import\s+lxml\b)")

# A Ruby .xpath( call only counts when the file uses Nokogiri — other
# libraries can have xpath/search methods too (same gate shape as lxml).
_NOKOGIRI_RE = re.compile(
    r"""require\s+['"]nokogiri['"]|Nokogiri::""")


def _php_domxpath_vars(lines):
    """Variables assigned `new DOMXPath(...)`.

    Their ->query() is XPath, not SQL — _sqli_php must not claim it,
    and rule_XPATH001 owns it.
    """
    out = set()
    for line in lines:
        m = re.search(r"(\$\w+)\s*=\s*new\s+\\?DOMXPath\s*\(", line)
        if m:
            out.add(m.group(1))
    return out


def _rb_nokogiri_vars(lines):
    """Variables holding a Nokogiri document or node set.

    Assigned from `Nokogiri::XML` / `Nokogiri::HTML` / `Nokogiri.parse`
    (or from another Nokogiri query, which returns a node set). Used
    by rule_XPATH001 to tell a Nokogiri `.search(` / `.at(` apart from
    the same-named methods on other objects (notably Net::LDAP#search).
    """
    out = set()
    for line in lines:
        code = _code_line(line, "rb")
        m = re.search(r"(\w+)\s*=\s*Nokogiri(?:::|\.)", code)
        if m:
            out.add(m.group(1))
            continue
        m = re.search(
            r"(\w+)\s*=\s*([\w\]]+)\s*\.\s*"
            r"(?:xpath|search|at_xpath|at)\s*\(", code)
        if m and m.group(2) in out:
            out.add(m.group(1))
    return out


def _rb_nokogiri_receiver(prefix, nokogiri_vars):
    """True when a call at the end of prefix is on a Nokogiri receiver.

    The direct receiver (`doc.search(`), a `Nokogiri::...` chain, or a
    chain rooted at a Nokogiri variable (`doc.xpath(...).at(`).
    """
    if "Nokogiri::" in prefix:
        return True
    # The match starts at the `.`, so the prefix ends with the bare
    # receiver name (`results = doc`).
    m = re.search(r"([A-Za-z_]\w*)\s*$", prefix)
    if m:
        return m.group(1) in nokogiri_vars
    m = re.search(
        r"([A-Za-z_]\w*)\s*\.\s*(?:xpath|search|at_xpath|at)\s*\(", prefix)
    if m:
        return m.group(1) in nokogiri_vars
    return False


def _php_query_sink_args(line, domxpath, domxpath_only):
    """Argument texts of the ->query( calls on a line, split by receiver.

    domxpath_only=True keeps DOMXPath receivers (XPATH001's sinks);
    False keeps every other receiver (SQLI004's sinks). Filtering per
    sink call — never per line — keeps a database query that shares a
    line with a DOMXPath query visible to SQLI004, and vice versa.
    """
    out = []
    for m in re.finditer(r"(\$\w+)\s*->\s*query\s*\(", line):
        if (m.group(1) in domxpath) is not domxpath_only:
            continue
        args = call_args(line[m.start():], r"->\s*query")
        if args is not None:
            out.append(args)
    return out


# `$var . "..."` / `"..." . $var` — PHP string concatenation of a variable
# into an expression. The static pattern trips REDOS002's concatenation
# heuristic (the `\w+` before the closing quotes), hence the suppression —
# same as _sqli_php's identical pattern.
_PHP_CONCAT_RE = re.compile(r"""\$\w+\s*\.\s*['"]|['"]\s*\.\s*\$\w+""")  # loophalt: skip=REDOS002


_CS_XPATH_RE = re.compile(
    r"\b(?:System\.Xml(?:\.XPath)?|XmlDocument|XmlNode|"
    r"XPathNavigator|XPathExpression|CreateNavigator)\b")
_CS_XPATH_NAV_VAR = re.compile(
    r"\b(?:XPathNavigator|var)\s+([A-Za-z_]\w*)\s*=\s*[^\n;]*"
    r"(?:CreateNavigator\s*\(|XPathNavigator)")
_CS_XPATH_CALL_RE = re.compile(
    r"(\b[A-Za-z_]\w*(?:\s*\(\s*\))?)\s*\.\s*"
    r"(SelectSingleNode|SelectNodes|Select|Evaluate)\s*\(")


_RS_XPATH_GATE_RE = re.compile(r"\bsxd_(?:xpath|document)\b")
_RS_XPATH_FACTORY_VAR_RE = re.compile(
    r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=;]+)?=\s*"
    r"(?:sxd_xpath\s*::\s*)?Factory\s*::\s*new\s*\(")
_RS_XPATH_RAW_STR_RE = re.compile(r'r(#*)"(?:[^"]|"(?!#))*"#*\Z', re.S)


def _xpath_rs(ctx):
    """Rust XPath injection via sxd-xpath (issue #837).

    Sinks are `evaluate_xpath(doc, expr)` (the expression is the
    second argument) and `Factory` builds — `Factory::build(expr)`,
    `Factory::new().build(expr)`, or `.build(expr)` on a variable
    assigned from `Factory::new()` (or a plainly named factory).
    The file must use sxd-xpath / sxd-document first, mirroring the
    Python branch's lxml gate, so an unrelated `.build(` elsewhere
    never counts. The judgement mirrors the Rust SSTI branch: a
    literal (or literal-only concatenation) stays silent; a tainted
    variable, a direct `format!` that interpolates, a `+`
    concatenation, or a variable built that way before the sink
    fires. A `format!` with no `{}` placeholder is a fixed
    expression, and a variable reassigned to a constant before the
    sink is no longer a built expression.
    """
    out = []
    rs_code = [_code_line(l, "rs") for l in ctx.lines]
    if not any(_RS_XPATH_GATE_RE.search(l) for l in rs_code):
        return out
    factory_vars = set()
    for cl in rs_code:
        for m in _RS_XPATH_FACTORY_VAR_RE.finditer(cl):
            factory_vars.add(m.group(1))
    build_pats = [r"(?:\bFactory\s*::\s*build"
                  r"|\bFactory\s*::\s*new\s*\(\s*\)\s*\.\s*build"
                  r"|\b(?:xpath_)?factory\s*\.\s*build)"]
    if factory_vars:
        build_pats.append(
            r"\b(?:" + "|".join(re.escape(v)
                                 for v in sorted(factory_vars))
            + r")\s*\.\s*build")
    sinks = [(r"\bevaluate_xpath", 1, "evaluate_xpath")]
    sinks += [(p, 0, "build") for p in build_pats]

    def literal_expr(text, literal_vars):
        """True if text is a fixed string: a literal, a literal-only
        concatenation, or a variable holding one."""
        t = text.strip().rstrip(";").strip().lstrip("&").strip()
        m_view = re.match(
            r"^([A-Za-z_]\w*)\s*\.\s*(?:as_str|as_ref)\s*\(\s*\)$", t)
        if m_view:
            t = m_view.group(1)
        if re.fullmatch(r"[A-Za-z_]\w*", t):
            return t in literal_vars
        if re.fullmatch(r"'(?:\\.|[^'\\])'", t):
            return True
        fixed = re.sub(r"\.(?:to_string|to_owned)\s*\(\s*\)", "", t)
        return ((is_string_literal(t) and is_single_string_literal(t))
                or _RS_XPATH_RAW_STR_RE.match(t) is not None
                or _fixed_string_expression(fixed, "rs"))

    def built_vars_asof(lineno, sink_start):
        """Vars holding a dynamically built string at the sink.

        Replays assignments and string mutations in order:
        a format!/concat assignment (or a copy of a built var)
        marks the var built, a plain reassignment clears it, and
        push_str / push / += / write! with a non-literal argument
        builds it (appending a literal changes nothing). The
        sink line itself counts only up to the sink, so a
        same-line reassignment before the sink is honoured.
        """
        built = set()
        literal_vars = set()
        upto = rs_code[:lineno - 1] + [rs_code[lineno - 1][:sink_start]]
        for code in upto:
            for pat in ASSIGN_PATTERNS["rs"]:
                m = _assign_match(code, pat, "rs")
                if not m:
                    continue
                var, rhs = m.group(1), m.group(2)
                rhs_bare = rhs.strip().rstrip(";").strip().lstrip("&")
                if _rs_rhs_built(rhs) or (
                        re.fullmatch(r"[A-Za-z_]\w*", rhs_bare)
                        and rhs_bare in built):
                    built.add(var)
                    literal_vars.discard(var)
                elif literal_expr(rhs, literal_vars):
                    literal_vars.add(var)
                    built.discard(var)
                else:
                    built.discard(var)
                    literal_vars.discard(var)
                break
            for m in re.finditer(
                    r"\b([A-Za-z_]\w*)\s*\.\s*push(?:_str)?\s*\(", code):
                args = call_args(code[m.start():], r"\bpush(?:_str)?",
                                 lang="rs")
                if args is not None and not literal_expr(
                        _first_arg(args), literal_vars):
                    built.add(m.group(1))
                    literal_vars.discard(m.group(1))
            for m in re.finditer(
                    r"\b([A-Za-z_]\w*)\s*\+=\s*([^;]+);", code):
                if not literal_expr(m.group(2), literal_vars):
                    built.add(m.group(1))
                    literal_vars.discard(m.group(1))
            for m in re.finditer(r"\bwrite(?:ln)?!\s*\(", code):
                args = call_args(code[m.start():], r"\bwrite(?:ln)?!",
                                 lang="rs")
                if args is None:
                    continue
                parts = _split_top_level_args(args)
                if len(parts) < 2:
                    continue
                target = parts[0].strip().lstrip("&").strip()
                target = target.removeprefix("mut ").strip()
                fmt = parts[1]
                if re.fullmatch(r"[A-Za-z_]\w*", target) and (
                        "{" in fmt or not literal_expr(fmt, literal_vars)):
                    built.add(target)
                    literal_vars.discard(target)
        return built
    hit_lines = set()
    for i, code in enumerate(rs_code, 1):
        for pat, arg_idx, sink in sinks:
            if i in hit_lines:
                break
            sink_starts = [m.start() for m in re.finditer(pat, code)
                           if not _in_string(code, m.start(), "rs")]
            if not sink_starts:
                continue
            for args in _iter_call_args(ctx.lines, i, pat):
                parts = _split_top_level_args(args)
                if arg_idx >= len(parts):
                    continue
                expr = parts[arg_idx].strip()
                bare = expr.lstrip("&").strip()
                if bare.startswith("*"):
                    bare = bare[1:].strip()
                # Parentheses around the whole expression (&(expr),
                # &("//user".to_string() + "[active]")) hide both the
                # variable and the literal-only shape; unwrap them
                # (depth counted on string-stripped text).
                while bare.startswith("(") and bare.endswith(")"):
                    depth = 0
                    wraps = True
                    stripped = _strip_strings(bare)
                    for pos, ch in enumerate(stripped):
                        if ch == "(":
                            depth += 1
                        elif ch == ")":
                            depth -= 1
                            if depth == 0 and pos < len(stripped) - 1:
                                wraps = False
                                break
                    if not wraps or depth != 0:
                        break
                    bare = bare[1:-1].strip().lstrip("&").strip()
                # content-preserving views of a built variable:
                # expr.as_str() / expr.as_ref()
                m_view = re.match(
                    r"^([A-Za-z_]\w*)\s*\.\s*(?:as_str|as_ref)\s*\(\s*\)$",
                    bare)
                if m_view:
                    bare = m_view.group(1)
                # A literal expression (plain, raw, or a concatenation
                # of literals only) cannot carry input.
                fixed_src = re.sub(
                    r"\.(?:to_string|to_owned)\s*\(\s*\)", "", bare)
                if (is_string_literal(bare)
                        and is_single_string_literal(bare)) \
                        or _RS_XPATH_RAW_STR_RE.match(bare) \
                        or _fixed_string_expression(fixed_src, "rs"):
                    continue
                taint_var, taint_src = ctx.flow(expr, i)
                # A direct format! counts only when it interpolates
                # or takes tainted input; format!("...") with no {}
                # is a fixed expression, not a build. A format! over
                # a variable template stays a build — its contents
                # are unknown (same call as _rs_rhs_built).
                fmt_direct = False
                if "format!" in expr:
                    m_fmt = re.search(
                        r'format!\s*\(\s*r?(#*)"((?:[^"\\]|\\.)*)"',
                        expr)
                    fmt_direct = (m_fmt is None
                                  or "{" in m_fmt.group(2)
                                  or taint_var is not None
                                  or taint_src is not None)
                formatted = bare in ctx.formatted_asof(i)
                if formatted and not (taint_var or taint_src) \
                        and re.fullmatch(r"[A-Za-z_]\w*", bare):
                    # formatted_asof replays whole lines, so a
                    # reassignment to a constant earlier on the
                    # sink's own line is invisible to it; the last
                    # assignment before the sink decides.
                    assigns = list(re.finditer(
                        r"\b" + re.escape(bare)
                        + r"\s*(?::[^=;]+)?=(?!=)\s*([^;]+);",
                        code[:sink_starts[0]]))
                    if assigns and not _rs_rhs_built(assigns[-1].group(1)):
                        formatted = False
                dynamic = (fmt_direct
                           or re.search(
                               r'"\s*\+\s*|\+\s*"|'
                               r'\.(?:to_string|to_owned)\s*\(\s*\)\s*\+',
                               expr) is not None
                           or formatted
                           or bare in built_vars_asof(i, sink_starts[0]))
                if dynamic or taint_var or taint_src:
                    out.append(ctx.hit(
                        "XPATH001", "high",
                        "XPath injection via user input", i,
                        "Building an XPath expression from raw input "
                        "lets attackers break out of a string literal "
                        "(' or '1'='1) and read arbitrary nodes — the "
                        "same injection shape as SQLi, against an XML "
                        "document.",
                        "Use a fixed XPath expression and pass values "
                        "as bound variables through the XPath context "
                        "instead of formatting input into the "
                        "expression; validate values against an "
                        "allowlist.",
                        taint=_taint_note(taint_var, taint_src, sink)))
                    hit_lines.add(i)
                    break
    return out


def rule_XPATH001(ctx):
    """XPath expression built from user input (fixes #161)."""
    out = []
    xpath_nav_vars = set()
    if ctx.lang == "py":
        if not any(_LXML_IMPORT_RE.search(l) for l in ctx.lines):
            return out
        sink_pat = r"\.xpath"
    elif ctx.lang == "js":
        sink_pat = r"document\.evaluate"
    elif ctx.lang == "php":
        domxpath = _php_domxpath_vars(ctx.lines)
        if not domxpath:
            return out
        sink_pat = None
    elif ctx.lang == "rb":
        if not any(_NOKOGIRI_RE.search(l) for l in ctx.lines):
            return out
        sink_pat = r"\.(xpath|search|at_xpath|at)\b"
    elif ctx.lang == "cs":
        cs_code = [_code_line(l, "cs") for l in ctx.lines]
        if not any(_CS_XPATH_RE.search(l) for l in cs_code):
            return out
        for cl in cs_code:
            for m in _CS_XPATH_NAV_VAR.finditer(cl):
                xpath_nav_vars.add(m.group(1))
        sink_pat = None
    elif ctx.lang == "rs":
        return _xpath_rs(ctx)
    else:
        return out
    for i, line in enumerate(ctx.lines, 1):
        if ctx.lang == "php":
            # Per-sink, like _sqli_php: a database ->query() earlier on
            # the line must not hide a DOMXPath ->query() after it.
            sink_args = _php_query_sink_args(line, domxpath, True)
            sink = "query"
        elif ctx.lang == "rb":
            # Nokogiri sinks: .xpath( / .search( / .at_xpath( / .at( —
            # _rb_call_args collects parenthesised calls across lines
            # (and command-style calls) on comment-stripped lines, so
            # a commented-out call never yields. .xpath / .at_xpath are
            # Nokogiri-specific, but .search / .at are generic names
            # (Net::LDAP#search takes them too) — those only count on
            # a known Nokogiri receiver.
            nokogiri_vars = _rb_nokogiri_vars(ctx.lines)
            sink_args = []
            for m, args in _rb_call_args(ctx, i, sink_pat):
                if m.group(1) in ("search", "at") and not \
                        _rb_nokogiri_receiver(
                            _code_line(line, "rb")[:m.start()],
                            nokogiri_vars):
                    continue
                sink_args.append(args)
            sink = "xpath"
        elif ctx.lang == "cs":
            code = cs_code[i - 1]
            sink_args = []
            sink = "SelectSingleNode"
            for m in _CS_XPATH_CALL_RE.finditer(code):
                recv, method = m.group(1), m.group(2)
                if method in ("Select", "Evaluate"):
                    recv_name = recv.split("(")[0].strip()
                    if not (recv_name == "CreateNavigator"
                            or recv_name in xpath_nav_vars
                            or re.match(r"(?i)^(?:nav|navigator|xpath)",
                                        recv_name)):
                        continue
                extracted = call_args(
                    code[m.start():], r"\.\s*" + method, lang="cs")
                if extracted is not None:
                    if method in ("Select", "Evaluate") and "=>" in extracted:
                        continue
                    sink_args.append(extracted)
                    sink = method
        else:
            args = call_args(line, sink_pat)
            sink_args = [args] if args is not None else []
            sink = "xpath" if ctx.lang == "py" else "evaluate"
        for args in sink_args:
            first = _first_arg(args).strip()
            # PHP double-quoted strings interpolate $vars, so a
            # "...$user..." literal is dynamic even though the literal
            # checks say otherwise. Ruby "#{...}" interpolation is the
            # same shape — _rb_interp_present knows single-quoted
            # '#{...}' is plain text, not interpolation.
            php_interp = (ctx.lang == "php" and first.startswith('"')
                          and re.search(r"\$[A-Za-z_{]", first) is not None)
            rb_interp = (ctx.lang == "rb"
                         and _rb_interp_present(first))
            cs_interp = (ctx.lang == "cs" and _cs_interp_present(first))
            cs_verbatim = (ctx.lang == "cs"
                           and not cs_interp
                           and re.fullmatch(r'@"([^"]|"")*"', first) is not None)
            # is_string_literal alone is fooled by concatenation ('"a" + x'
            # starts and ends with a quote) and is_single_string_literal
            # alone is fooled by JS template interpolation, so both must
            # agree.
            if cs_verbatim or (
                    not php_interp and not rb_interp and not cs_interp
                    and is_string_literal(first)
                    and is_single_string_literal(first)):
                continue  # static expression; also the lxml $var binding
            if rb_interp:
                # Check each interpolated expression on its own, so a
                # tainted name inside #{...} flows but a literal word
                # does not (same as rule_CMD005).
                taint_var, taint_src = _rb_interp_flow(ctx, first, i)
            else:
                taint_var, taint_src = ctx.flow(first, i)
            dynamic = (taint_var or taint_src or php_interp or rb_interp
                       or cs_interp
                       or re.match(r"""f['"]""", first) is not None
                       or re.search(r"""['"`]\s*%\s*(\(|\w)""", first)
                       is not None
                       or ".format(" in first
                       or re.search(r"""['"`]\s*\+\s*|\+\s*['"`]""", first)
                       is not None
                       or _PHP_CONCAT_RE.search(first) is not None
                       or "${" in first
                       or first in ctx.formatted_at(i))
            if dynamic:
                if ctx.lang == "rb":
                    fix = ("Bind variables instead of interpolating "
                           "input (Nokogiri xpath() supports bound "
                           "variables) and validate values against an "
                           "allowlist; never concat raw input into the "
                           "expression.")
                elif ctx.lang == "cs":
                    fix = ("Compile XPath expressions with "
                           "XPathExpression.Compile and pass parameters "
                           "via XsltArgumentList / CustomContext instead "
                           "of concatenating or interpolating user input.")
                else:
                    fix = ("Bind variables instead of interpolating input "
                           "(lxml xpath() with $variables, or a "
                           "parameterised query) and validate values "
                           "against an allowlist; never concat raw input "
                           "into the expression.")
                out.append(ctx.hit(
                    "XPATH001", "high",
                    "XPath injection via user input", i,
                    "Building an XPath expression from raw input lets "
                    "attackers break out of a string literal (' or "
                    "'1'='1) and read arbitrary nodes — the same "
                    "injection shape as SQLi, against an XML document.",
                    fix,
                    taint=_taint_note(taint_var, taint_src, sink)))
                break
    return out


# ---------------------------------------------------------------------------
# HDR — missing security headers (app-level heuristic)
# ---------------------------------------------------------------------------

_HDR_MARKERS = re.compile(
    r"(?i)(helmet|Content-Security-Policy|X-Frame-Options|"
    r"X-Content-Type-Options|Strict-Transport-Security|talisman|"
    r"(?<![A-Za-z0-9_])secure\.New\s*\()")


# A Rust server being started: axum (axum::serve, 0.6 axum::Server,
# axum-server) or actix-web (HttpServer::new). A Router with routes but
# no server start is a routes module, not a served app.
_HDR_RS_AXUM = re.compile(
    r"\baxum\s*::\s*serve\s*\(|"
    r"\baxum\s*::\s*Server\s*::\s*(?:bind|from_tcp)\s*\(|"
    r"\baxum_server\s*::\s*(?:bind\w*|from_tcp\w*)\s*\(")
_HDR_RS_ACTIX = re.compile(r"\bHttpServer\s*::\s*new\s*\(")
# Header protection the shared marker regex cannot see: the middleware
# types, and the http crate's constants (underscores, not hyphens).
_HDR_RS_MARKERS = re.compile(
    r"SetResponseHeader|\bDefaultHeaders\b|(?i:security_?headers)|"
    r"\b(?:CONTENT_SECURITY_POLICY|X_FRAME_OPTIONS|"
    r"X_CONTENT_TYPE_OPTIONS|STRICT_TRANSPORT_SECURITY)\b")


def _rs_mask_strings_and_comments(text):
    """Replace Rust comments, strings and char literals with spaces,
    preserving offsets. Block comments nest; strings may span lines;
    a lifetime apostrophe is not a literal."""
    masked = list(text)
    i, n = 0, len(text)

    def blank(start, end):
        for pos in range(start, end):
            if text[pos] not in "\r\n":
                masked[pos] = " "

    while i < n:
        start = i
        raw = None
        if text[i] in "rb" and (i == 0 or not (text[i - 1].isalnum()
                                              or text[i - 1] == "_")):
            raw = re.compile(r'b?r(#*)"').match(text, i)
        if text.startswith("//", i):
            newline = text.find("\n", i + 2)
            i = n if newline < 0 else newline
        elif text.startswith("/*", i):
            depth, i = 1, i + 2
            while i < n and depth:
                if text.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif text.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
        elif raw:
            closer = '"' + raw.group(1)
            close = text.find(closer, raw.end())
            i = n if close < 0 else close + len(closer)
        elif text[i] == '"' or (text[i] == "'" and _rs_char_literal(text, i)):
            quote = text[i]
            i += 1
            while i < n and text[i] != quote:
                i += 2 if text[i] == "\\" else 1
            i = min(i + 1, n)
        else:
            i += 1
            continue
        blank(start, i)
    return "".join(masked)


def _rs_blank_test_modules(code):
    """Masked Rust code with #[cfg(test)] module bodies blanked, so a
    throwaway server started by a unit test is not read as the app."""
    out = list(code)
    for m in re.finditer(
            r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*(?:#\[[^\]]*\]\s*)*"
            r"(?:pub\s+)?mod\s+\w+\s*\{", code):
        depth, i = 1, m.end()
        while i < len(code) and depth:
            depth += {"{": 1, "}": -1}.get(code[i], 0)
            if code[i] != "\n":
                out[i] = " "
            i += 1
    return "".join(out)


def rule_HDR001(ctx):
    """Web app with no security-header protection anywhere in the file."""
    text = "\n".join(ctx.lines)
    if _gated_search(_HDR_MARKERS, text):
        return []
    out = []
    if ctx.lang == "js":
        if not _gated_search(r"express\s*\(|require\s*\(\s*['\"]express", text):
            return out
        if not _is_app_entrypoint(ctx, r"\.\s*listen\s*\("):
            return out
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"\bexpress\s*\(\s*\)", line):
                out.append(ctx.hit(
                    "HDR001", "medium",
                    "No security headers configured (Express)", i,
                    "No helmet and no manual Content-Security-Policy / "
                    "X-Frame-Options / HSTS headers anywhere in the file "
                    "— the app misses the baseline browser protections "
                    "against clickjacking and MIME sniffing. (Heuristic; "
                    "only reported for app entrypoints.)",
                    "Add helmet (app.use(helmet())) or set CSP, "
                    "X-Frame-Options, X-Content-Type-Options and HSTS "
                    "headers in middleware."))
                break
    elif ctx.lang == "py":
        if not re.search(r"Flask\s*\(", text):
            return out
        if not _is_app_entrypoint(ctx, r"(?<!subprocess)\.\s*run\s*\("):
            return out
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"Flask\s*\(", line):
                out.append(ctx.hit(
                    "HDR001", "medium",
                    "No security headers configured (Flask)", i,
                    "No Content-Security-Policy / X-Frame-Options (or "
                    "flask-talisman) anywhere in the file — the app "
                    "misses the baseline browser protections against "
                    "clickjacking and MIME sniffing. (Heuristic; only "
                    "reported for app entrypoints.)",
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
    elif ctx.lang == "php":
        # PHP sets none of the baseline headers by default either: a
        # file that handles requests (superglobal use, a redirect, or
        # output) with no header-setting call anywhere in the file is
        # missing the same protections. Report once, at the first
        # request-handling line (issue #300).
        req_re = re.compile(
            r"\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES|SESSION)\b|"
            r"header\s*\(\s*['\"]Location:|"
            r"(?<![A-Za-z0-9_])(echo|print)\b")
        if not req_re.search(text):
            return out
        for i, line in enumerate(ctx.lines, 1):
            if req_re.search(line):
                out.append(ctx.hit(
                    "HDR001", "medium",
                    "No security headers configured (PHP)", i,
                    "No Content-Security-Policy / X-Frame-Options / "
                    "X-Content-Type-Options / HSTS headers (or a headers "
                    "middleware) anywhere in the file — the PHP app "
                    "misses the baseline browser protections against "
                    "clickjacking and MIME sniffing. PHP sets none of "
                    "these by default. (Heuristic.)",
                    "Send the baseline headers on every response — e.g. "
                    "a shared bootstrap that calls header() with "
                    "Content-Security-Policy, X-Frame-Options, "
                    "X-Content-Type-Options and Strict-Transport-Security "
                    "before any output."))
                break
    elif ctx.lang == "cs":
        # ASP.NET Core sets none of the baseline headers by default
        # either: a minimal-API Program.cs that builds the app
        # (WebApplication.CreateBuilder / Create / new
        # WebApplicationBuilder) and starts it (app.Run / RunAsync)
        # with no header protection anywhere fires once, at the builder
        # line (issue #467). app.UseHsts(), NWebsec's
        # UseSecurityHeaders, or middleware setting a baseline header
        # name counts as protection — the shared marker regex already
        # sees the header names, while UseHsts / UseSecurityHeaders
        # carry no header name, so they are checked here.
        if not re.search(
                r"WebApplication\s*\.\s*Create(?:Builder)?\s*\(|"
                r"new\s+WebApplicationBuilder\b", text):
            return out
        if not _is_app_entrypoint(ctx, r"\.\s*Run(?:Async)?\s*\("):
            return out
        if _gated_search(
                r"(?i)(UseHsts\s*\(|UseSecurityHeaders\s*\(|NWebsec)",
                text):
            return out
        builder_re = re.compile(
            r"WebApplication\s*\.\s*Create(?:Builder)?\s*\(|"
            r"new\s+WebApplicationBuilder\b")
        for i, line in enumerate(ctx.lines, 1):
            if builder_re.search(line):
                out.append(ctx.hit(
                    "HDR001", "medium",
                    "No security headers configured (ASP.NET Core)", i,
                    "No app.UseHsts(), NWebsec UseSecurityHeaders, or "
                    "middleware setting Content-Security-Policy / "
                    "X-Frame-Options / X-Content-Type-Options / HSTS "
                    "anywhere in the file — the ASP.NET Core app misses "
                    "the baseline browser protections against "
                    "clickjacking and MIME sniffing. ASP.NET Core sets "
                    "none of these by default. (Heuristic; only "
                    "reported for app entrypoints.)",
                    "Add app.UseHsts() plus middleware setting CSP, "
                    "X-Frame-Options and X-Content-Type-Options — or "
                    "use the NWebsec.AspNetCore.Middleware package."))
                break
    elif ctx.lang == "rs":
        # axum and actix-web set none of the baseline headers by
        # default either: a file that starts a server with no header
        # protection anywhere fires once, at the server setup line
        # (issue #598). SetResponseHeader(Layer), actix DefaultHeaders,
        # or the http crate's baseline header constants count as
        # protection on top of the shared marker regex. Server starts
        # are matched in code only, outside #[cfg(test)] modules.
        if not (_HDR_RS_AXUM.search(text) or _HDR_RS_ACTIX.search(text)):
            return out
        code = _rs_mask_strings_and_comments(text)
        if _HDR_RS_MARKERS.search(code):
            return out
        served = _rs_blank_test_modules(code)
        hit = _HDR_RS_AXUM.search(served)
        framework = "axum"
        if hit is None and re.search(r"\bactix_web\b", code):
            hit = _HDR_RS_ACTIX.search(served)
            framework = "actix-web"
        if hit is not None:
            out.append(ctx.hit(
                "HDR001", "medium",
                "No security headers configured (%s)" % framework,
                served.count("\n", 0, hit.start()) + 1,
                "No Content-Security-Policy / X-Frame-Options / "
                "X-Content-Type-Options / HSTS headers (or a headers "
                "middleware) anywhere in the file — the Rust service "
                "misses the baseline browser protections against "
                "clickjacking and MIME sniffing. axum and actix-web "
                "set none of these by default. (Heuristic.)",
                "Add middleware setting CSP, X-Frame-Options, "
                "X-Content-Type-Options and HSTS — tower-http's "
                "SetResponseHeaderLayer for axum, or "
                "middleware::DefaultHeaders for actix-web."))
    return out

# ---------------------------------------------------------------------------
# HDR002 — security headers present but with weak values
# ---------------------------------------------------------------------------

# A header-setting call or assignment: setHeader/.set/.append, a
# headers dict/attribute, a Go Header().Set call, or a header() call.
# The header name alone is not enough — a bare mention (a constant,
# a read, a comment) is not setting the header, and a value held in a
# variable cannot be judged from the line, so those stay silent.
_HDR002_SET = re.compile(
    r"(?i)(setHeader\s*\(|Header\s*\(\s*\)\s*\.\s*Set\s*\(|"
    r"\.set\s*\(|\.append\s*\(|headers\s*[\[.(=:]|header\s*\()")
_HDR002_HSTS = re.compile(r"(?i)Strict-Transport-Security")
_HDR002_CSP = re.compile(r"(?i)Content-Security-Policy")
_HDR002_XFO = re.compile(r"(?i)X-Frame-Options")
_HDR002_MAX_AGE = re.compile(r"(?i)max-age\s*=\s*(\d+)")
_HDR002_UNSAFE = re.compile(r"(?i)unsafe-(?:inline|eval)")
_HDR002_XFO_STRONG = re.compile(r"(?i)\b(DENY|SAMEORIGIN)\b")

# One year in seconds: the HSTS max-age floor. RFC 6797 recommends at
# least a year; a short max-age is barely better than no HSTS at all.
_HDR002_HSTS_MIN = 31536000


def _hdr002_value(code, m):
    """Value text for a header named by match `m` on one code line.

    The header name sits in a quoted string; the value is the rest of
    that same string after the name (``header("HSTS: max-age=60")``)
    plus the contents of every quoted string later on the line
    (``headers["HSTS"] = "max-age=60"``). A value held in a variable
    yields "": nothing literal to judge.
    """
    parts = []
    q = code[m.start() - 1] if m.start() > 0 else ""
    if q in ("'", '"'):
        end = code.find(q, m.end())
        if end != -1:
            parts.append(code[m.end():end])
            rest = code[end + 1:]
        else:
            rest = code[m.end():]
    else:
        rest = code[m.end():]
    for dbl, sgl in re.findall("\"([^\"]*)\"|'([^']*)'", rest):
        parts.append(dbl or sgl)
    return " ".join(parts)


def rule_HDR002(ctx):
    """Security header set with a weak value (issue #478).

    HDR001 is presence-only, so a header that is set but
    misconfigured scans clean. This rule checks the values of the
    three headers it can judge from one line: an HSTS max-age below
    one year (or missing entirely), a CSP containing 'unsafe-inline'
    / 'unsafe-eval', and an X-Frame-Options value other than DENY /
    SAMEORIGIN. Same languages and entrypoint gating as HDR001
    (js/py/go); PHP (issue #853) has no framework entrypoint to
    gate on, so a file counts when it sends one of the three headers
    with a header() call — a Location: redirect alone is not a
    security header. Ruby (issue #854) gates on a Rails controller
    file: a class inheriting ApplicationController /
    ActionController::Base / ActionController::API setting
    response.headers["Name"] = "value"
    (or the headers["Name"] shorthand). A bare mention in a comment
    stays silent.
    """
    text = "\n".join(ctx.lines)
    if ctx.lang == "js":
        if not _gated_search(r"express\s*\(|require\s*\(\s*['\"]express", text):
            return []
        if not _is_app_entrypoint(ctx, r"\.\s*listen\s*\("):
            return []
    elif ctx.lang == "py":
        if not re.search(r"Flask\s*\(", text):
            return []
        if not _is_app_entrypoint(ctx, r"(?<!subprocess)\.\s*run\s*\("):
            return []
    elif ctx.lang == "go":
        if not re.search(r"ListenAndServe(TLS)?\s*\(|ServeTLS\s*\(|http\.Server\s*\{|"
                         r"http\.HandleFunc\s*\(|(?:http|mux)\.Handle\s*\(|"
                         r"mux\.NewRouter\s*\(|http\.NewServeMux\s*\(", text):
            return []
    elif ctx.lang == "php":
        # PHP has no framework entrypoint to gate on: a file that sends
        # headers is itself the response. Require a header() call naming
        # one of the three judged headers — a Location: redirect, a
        # header name held in a variable, or a bare mention in a comment
        # does not count, and the per-line loop below only judges HSTS /
        # CSP / X-Frame-Options lines anyway.
        if not re.search(
                r"(?i)\bheader\s*\(\s*['\"](?:Strict-Transport-Security|"
                r"Content-Security-Policy|X-Frame-Options)\b", text):
            return []
    elif ctx.lang == "rb":
        # Rails controller file: a class inheriting
        # ApplicationController / ActionController::Base /
        # ActionController::API that sets
        # response headers. The per-line loop below only judges HSTS /
        # CSP / X-Frame-Options lines, so a controller that sets other
        # headers (or none) stays silent, as does a headers[...]
        # assignment in a non-controller file (a Rack middleware, a
        # test helper) — that is not a served Rails response.
        if not re.search(
                r"(?m)^\s*class\s+[\w:]+\s*<\s*"
                r"(?:ApplicationController|"
                r"ActionController::(?:Base|API))\b",
                text):
            return []
    else:
        return []
    out = []
    for i, line in enumerate(ctx.lines, 1):
        # Comments stripped, literals kept: the header values live in
        # string literals, but a weak value named only in a comment
        # must stay silent.
        code = _strip_line_comment(line, ("//", "#"))
        if not _HDR002_SET.search(code):
            continue
        m = _HDR002_HSTS.search(code)
        if m:
            value = _hdr002_value(code, m)
            age = _HDR002_MAX_AGE.search(value)
            if age is not None:
                if int(age.group(1)) < _HDR002_HSTS_MIN:
                    out.append(ctx.hit(
                        "HDR002", "medium",
                        "Weak Strict-Transport-Security max-age", i,
                        "Strict-Transport-Security is set with "
                        f"max-age={age.group(1)}, below one year — "
                        "browsers drop the HSTS policy soon after the "
                        "user's last visit, so a later downgrade attack "
                        "is not blocked.",
                        "Set max-age=31536000 (one year) or more, with "
                        "includeSubDomains — e.g. \"max-age=31536000; "
                        "includeSubDomains\"."))
            elif re.search(r"(?i)max-age", value):
                # max-age is present but dynamic (a variable or an
                # expression): its value cannot be judged from the line.
                pass
            elif value:
                # A literal value with no max-age at all: HSTS without
                # max-age is not honoured by browsers.
                out.append(ctx.hit(
                    "HDR002", "medium",
                    "Strict-Transport-Security without max-age", i,
                    "Strict-Transport-Security is set with no max-age "
                    "directive, so browsers do not honour the policy "
                    "at all — the header is present but protects "
                    "nothing.",
                    "Add max-age=31536000 (one year) or more, with "
                    "includeSubDomains — e.g. \"max-age=31536000; "
                    "includeSubDomains\"."))
            continue
        m = _HDR002_CSP.search(code)
        if m:
            unsafe = _HDR002_UNSAFE.search(_hdr002_value(code, m))
            if unsafe:
                out.append(ctx.hit(
                    "HDR002", "medium",
                    "Content-Security-Policy allows unsafe-inline / "
                    "unsafe-eval", i,
                    "The Content-Security-Policy value contains "
                    f"'{unsafe.group(0)}', which re-allows the inline "
                    "scripts and eval() the policy exists to block — "
                    "an XSS hole survives the header.",
                    "Remove 'unsafe-inline' and 'unsafe-eval' from the "
                    "policy; use nonces or hashes for the inline "
                    "scripts the app needs instead."))
            continue
        m = _HDR002_XFO.search(code)
        if m:
            value = _hdr002_value(code, m)
            if value and not _HDR002_XFO_STRONG.search(value):
                out.append(ctx.hit(
                    "HDR002", "medium",
                    "Weak X-Frame-Options value", i,
                    "X-Frame-Options is set to a value other than "
                    "DENY or SAMEORIGIN, so browsers do not block "
                    "framing — the app stays open to clickjacking.",
                    "Set X-Frame-Options to DENY (or SAMEORIGIN when "
                    "the app must frame itself)."))
            continue
    return out


# ---------------------------------------------------------------------------
# TMO — Go HTTP server started with no timeouts (Slowloris)
# ---------------------------------------------------------------------------

# A timeout field on an http.Server literal: ReadHeaderTimeout is the
# one that stops Slowloris (slow request headers), and ReadTimeout
# bounds the whole request read, headers included. WriteTimeout only
# bounds the response write, so on its own it does NOT stop slow
# request headers — a WriteTimeout-only server still fires. IdleTimeout
# alone does not help either — it only bounds idle keep-alive
# connections. A field set to zero (ReadTimeout: 0) means no timeout
# at all, and a negative value (ReadHeaderTimeout: -1) falls back to
# ReadTimeout in Go, so it only counts when ReadTimeout is set too.
_TMO_TIMEOUT_FIELD = re.compile(r"\b(?:ReadHeaderTimeout|ReadTimeout)\s*:")
_TMO_TIMEOUT_ZERO = re.compile(r"0+(?:\.0+)?(?![0-9.])")
# A net/http import line (plain, aliased, or dot-imported): an
# unqualified ListenAndServe is only http's when one is present.
_TMO_HTTP_IMPORT = re.compile(r'(?m)^\s*(?:import\s+)?(?:[\w.]+\s+)?"net/http"')
_TMO_LISTEN = re.compile(r"(?<![A-Za-z0-9_])ListenAndServe(TLS)?\s*\(")
_TMO_SERVE = re.compile(r"(?<![A-Za-z0-9_])Serve(TLS)?\s*\(")
_TMO_FUNC_DECL = re.compile(
    r"^\s*func\s+(?:\([^)]*\)\s*)?(?:ListenAndServe|Serve)(?:TLS)?\s*\(")
_TMO_ASSIGN_TIMEOUT = re.compile(
    r"(\w+)\.(ReadHeaderTimeout|ReadTimeout)\s*(?<![=!<>])=(?!=)\s*(.*)$")
_TMO_IMPORT_ALIAS = re.compile(
    r"(?m)^\s*(?:import\s+)?(?!import\b)(\w+)\s+\"net/http\"")


def _tmo_value_counts(value):
    """True when a timeout value actually sets a deadline.

    Zero (0, 0 * time.Second) means no timeout at all, and a
    negative value (ReadHeaderTimeout: -1) falls back to ReadTimeout
    in Go — so neither counts on its own. Anything else (a positive
    duration, a variable) is treated as a timeout.
    """
    value = value.strip()
    if not value or value.startswith("-"):
        return False
    return not _TMO_TIMEOUT_ZERO.match(value)


def _tmo_has_timeout(body):
    """True when the Server literal body sets a non-zero timeout field.

    A field set to zero (ReadTimeout: 0, or 0 * time.Second) means no
    timeout at all — the same exposure as no field — so it must not
    silence the rule. A negative field falls back to ReadTimeout,
    so it only counts when another field sets a real timeout.
    """
    for m in _TMO_TIMEOUT_FIELD.finditer(body):
        if _tmo_value_counts(body[m.end():]):
            return True
    return False


def _tmo_top_level(inner):
    """Text of a struct literal with nested { ... } blocks removed.

    A timeout field on a nested struct (e.g. a Handler value) is not
    the Server's timeout — it must not silence the outer server.
    """
    out = []
    depth = 0
    for ch in inner:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        elif depth == 0:
            out.append(ch)
    return "".join(out)


# Node http/https server shapes (issue #857). Node's server.timeout
# defaults to 0 (no socket timeout), so a plain createServer(...).listen(...)
# with no timeout configured is the JS counterpart of Go's http.Server{}
# without ReadTimeout / ReadHeaderTimeout. The timeout signals are the
# three Node offers, documented here rather than picked silently:
# server.timeout (property assignment), server.setTimeout(...) (method
# call), and headersTimeout / requestTimeout (createServer options or
# property assignments). keepAliveTimeout alone does NOT count — like
# Go's IdleTimeout it only bounds idle keep-alive connections, not
# slow request headers.
_TMO_JS_REQUIRE = re.compile(
    r"(?:const|let|var)\s+(\w+)\s*=\s*require\s*\(\s*['\"]"
    r"(?:node:)?https?['\"]\s*\)")
_TMO_JS_REQUIRE_DESTRUCT = re.compile(
    r"(?:const|let|var)\s*\{\s*([^}]*)\}\s*=\s*require\s*\(\s*['\"]"
    r"(?:node:)?https?['\"]\s*\)")
_TMO_JS_IMPORT_DEFAULT = re.compile(
    r"import\s+(\w+)\s+from\s*['\"](?:node:)?https?['\"]")
_TMO_JS_IMPORT_NAMESPACE = re.compile(
    r"import\s*\*\s*as\s+(\w+)\s+from\s*['\"](?:node:)?https?['\"]")
_TMO_JS_IMPORT_NAMED = re.compile(
    r"import\s*\{\s*([^}]*)\}\s*from\s*['\"](?:node:)?https?['\"]")


def _tmo001_js(ctx):
    """Node http.Server started with no timeout (Slowloris).

    One finding per file, at the first .listen(...) on a server the
    file created with no timeout signal anywhere in the file — the
    file-level absence check the issue prescribes, mirroring the Go
    branch. A server with any timeout set stays silent, as does a
    server that is created but never started, and any other
    framework's .listen(...) (Express app.listen, ...).
    """
    raw = "\n".join(ctx.lines)
    # Blank multi-line /* */ comments and backtick template literals
    # first (shared with the Go branch): the per-line // strip and
    # string blanking below cannot see across lines, so a
    # createServer named only inside one would otherwise
    # false-positive. Template-literal ${...} interpolation is
    # blanked too — a server created inside one is not a realistic
    # shape, and the loss is a false negative, never a false
    # positive.
    blanked = _go_blank_multiline(raw)
    stripped = [_strip_line_comment(line, ("//",), "js")
                for line in blanked.split("\n")]
    code = [_strip_strings(line) for line in stripped]
    text = "\n".join(code)
    # The http/https module may be bound to any name (const h =
    # require('http'), import srv from 'node:https', ...): the
    # qualifier for createServer follows the binding, as with the Go
    # branch's aliased net/http import. A bare http/https qualifier
    # counts too. Bindings are read off the comment-stripped lines
    # with strings intact — string blanking above erases the module
    # name inside require('http') — and a match starting inside a
    # string is not a binding.
    quals = {"http", "https"}
    creators = set()
    for line in stripped:
        for pat in (_TMO_JS_REQUIRE, _TMO_JS_IMPORT_DEFAULT,
                    _TMO_JS_IMPORT_NAMESPACE):
            for m in pat.finditer(line):
                if not _in_string(line, m.start(), "js"):
                    quals.add(m.group(1))
        for pat in (_TMO_JS_REQUIRE_DESTRUCT, _TMO_JS_IMPORT_NAMED):
            for m in pat.finditer(line):
                if _in_string(line, m.start(), "js"):
                    continue
                # A destructured createServer (const { createServer }
                # = require('http'), import { createServer } from
                # 'http') creates servers under its own name, or
                # under an alias (createServer: makeServer).
                for part in m.group(1).split(","):
                    part = part.strip()
                    cm = re.match(r"createServer\s*(?::\s*(\w+))?$",
                                  part)
                    if cm:
                        creators.add(cm.group(1) or "createServer")
    q = "(?:" + "|".join(re.escape(x) for x in sorted(quals)) + ")"
    create_alts = [
        q + r"\s*\.\s*createServer\s*\(",
        r"new\s+" + q + r"\s*\.\s*Server\s*\(",
    ]
    if creators:
        create_alts.append(
            r"(?<![\w$.])(?:" + "|".join(
                re.escape(c) for c in sorted(creators)) + r")\s*\(")
    create_pat = re.compile("|".join(create_alts))
    # Server variables: bound from a createServer / new Server call.
    server_vars = set()
    var_pat = re.compile(
        r"(?:(?:const|let|var)\s+)?(\w+)\s*=\s*(?:" +
        "|".join(create_alts) + r")")
    for m in var_pat.finditer(text):
        server_vars.add(m.group(1))
    # Timeout signals, anywhere in the file (the issue's file-level
    # absence check): server.timeout = <non-zero>, server.setTimeout(
    # <non-zero>[, ...]), and headersTimeout / requestTimeout as a
    # property assignment or a createServer option. A zero value
    # means no timeout at all and does not silence the rule.
    configured = False
    for m in re.finditer(r"\.\s*timeout\s*=\s*(?!=)([^\n;,)]+)", text):
        if _tmo_value_counts(m.group(1)):
            configured = True
            break
    if not configured:
        for m in re.finditer(r"\.\s*setTimeout\s*\(\s*([^,)]*)", text):
            if _tmo_value_counts(m.group(1)):
                configured = True
                break
    if not configured:
        for m in re.finditer(
                r"(?:\.\s*)?(?:headersTimeout|requestTimeout)\s*(?:=|:)"
                r"\s*(?!=)([^\n;,}]+)", text):
            if _tmo_value_counts(m.group(1)):
                configured = True
                break
    if configured:
        return []
    # One finding per file, at the first bare start call: a .listen(...)
    # on a known server variable, or a chained
    # createServer(...).listen(...) — the matching close paren of the
    # creation call is followed by .listen, even across lines.
    target = None
    for m in re.finditer(r"(\w+)\s*\.\s*listen\s*\(", text):
        if m.group(1) in server_vars:
            target = text.count("\n", 0, m.start()) + 1
            break
    if target is None:
        for m in create_pat.finditer(text):
            depth = 0
            j = m.end() - 1  # the creation call's opening paren
            end = None
            while j < len(text):
                ch = text[j]
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        end = j
                        break
                j += 1
            if end is None:
                continue
            lm = re.match(r"\s*\.\s*listen\s*\(", text[end + 1:])
            if lm:
                dot = text.index(".", end + 1, end + 1 + lm.end())
                target = text.count("\n", 0, dot) + 1
                break
    if target is None:
        return []
    return [ctx.hit(
        "TMO001", "medium",
        "Node http.Server with no timeout (Slowloris)", target,
        "http.createServer(...) with no timeout leaves server.timeout "
        "at its 0 default, so a client that dribbles request headers "
        "holds a connection forever (Slowloris): a handful of slow "
        "clients exhausts the server. (Heuristic.)",
        "Set a timeout on the server, e.g. server.timeout = 5000, "
        "server.setTimeout(5000), or headersTimeout / requestTimeout "
        "in the createServer options, sized to the slowest legitimate "
        "request.")]


def rule_TMO001(ctx):
    """HTTP server started with no timeouts (Slowloris) — Go
    http.ListenAndServe / http.Server, and Node http.Server."""
    if ctx.lang == "js":
        return _tmo001_js(ctx)
    raw = "\n".join(ctx.lines)
    # Blank multi-line /* */ comments and backtick raw strings first:
    # the per-line // strip and string blanking below cannot see
    # across lines, so a ListenAndServe named only inside one would
    # otherwise false-positive.
    blanked = _go_blank_multiline(raw)  # shared with JWT001 Go
    code = [_strip_strings(_code_line(line, "go"))
            for line in blanked.split("\n")]
    text = "\n".join(code)
    # The net/http import may be aliased (h "net/http"): the package
    # qualifier for Server literals follows the alias.
    alias = "http"
    am = _TMO_IMPORT_ALIAS.search(blanked)
    if am:
        alias = am.group(1)
    pkg_names = {"http", alias}
    server_lit = re.compile(r"\b" + re.escape(alias) + r"\.Server\s*\{")
    server_var = re.compile(
        r"(\w+)\s*(?::=|=)\s*&?\s*" + re.escape(alias) + r"\.Server\s*\{")
    # Per-server, not per-file: each http.Server{...} literal is judged
    # on its own timeout fields, and each ListenAndServe call on its own
    # server — a configured Server silences only itself, never a
    # separate bare server in the same file. Only top-level timeout
    # fields count: one on a nested struct is not the Server's.
    literals = []
    for m in server_lit.finditer(text):
        depth = 0
        end = None
        for j in range(m.end() - 1, len(text)):
            ch = text[j]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = j
                    break
        inner = text[m.end():end] if end is not None else text[m.end():]
        top = _tmo_top_level(inner)
        lineno = text.count("\n", 0, m.start()) + 1
        # The assignment for THIS literal is the one whose `{` is the
        # literal's own brace: searching from the line start binds a
        # second literal on the same line to the first assignment.
        vm = None
        for cand in server_var.finditer(text[:m.end()]):
            if cand.end() == m.end():
                vm = cand
                break
        var = vm.group(1) if vm else None
        literals.append((lineno, var, _tmo_has_timeout(top)))
    # A zero-value declaration (var srv http.Server) has no literal
    # braces, so it is not in `literals` — record it as a bare
    # server variable so Serve on it (or no start call at all)
    # fires. Skip vars that already have a literal, and skip
    # declarations with an initializer (var srv http.Server = ...),
    # which the literal itself covers.
    lit_vars = {var for _, var, _ in literals if var}
    var_decl = re.compile(
        r"\bvar\s+(\w+)\s+\*?\s*" + re.escape(alias)
        + r"\.Server\b(?!\s*=)")
    for vm in var_decl.finditer(text):
        var = vm.group(1)
        if var in lit_vars:
            continue
        literals.append(
            (text.count("\n", 0, vm.start()) + 1, var, False))
    literals.sort(key=lambda item: item[0])
    # A timeout set after the literal (srv.ReadHeaderTimeout = ...)
    # configures the server too, as long as it precedes the start call
    # and the value is non-zero. Offsets, not line numbers: an
    # assignment and the start call can share one line, and only the
    # assignment's position relative to the call decides.
    line_offsets = []
    _pos = 0
    for _line in code:
        line_offsets.append(_pos)
        _pos += len(_line) + 1
    assign_lines = {}
    for i, line in enumerate(code, 1):
        am = _TMO_ASSIGN_TIMEOUT.search(line)
        if am and _tmo_value_counts(am.group(3)):
            assign_lines.setdefault(
                am.group(1), line_offsets[i - 1] + am.start())
    configured_vars = {var for _, var, ht in literals if ht and var}
    bare_vars = {var for _, var, ht in literals if not ht and var}
    # A bare literal with no start call still fires at the literal —
    # unless its variable got a timeout assignment (it is configured,
    # just not started in this file).
    bare_literal_line = next(
        (lineno for lineno, var, ht in literals
         if not ht and var not in assign_lines),
        None)

    def recv_configured(recv, off):
        if recv in configured_vars:
            return True
        first_assign = assign_lines.get(recv)
        return first_assign is not None and first_assign < off

    def recv_of(line, match):
        """Receiver word before a call match (None when unqualified)."""
        rm = re.search(r"(\w+)\.\s*$", line[:match.start()])
        return rm.group(1) if rm else None

    # An unqualified ListenAndServe is only http's when the file
    # imports net/http without an alias (a dot-import counts); with
    # no import — or an aliased import — it is a local helper.
    plain_http_import = alias == "http" and bool(
        _TMO_HTTP_IMPORT.search(blanked))
    # One finding per file, at the server-start line: prefer a bare
    # ListenAndServe / Serve call, fall back to the bare Server
    # literal. A call on a configured server's variable stays silent;
    # a bare `Serve` on an unknown receiver is too generic to blame
    # (any type can have a Serve method), so only a known bare Server
    # variable or the net/http package call counts there.
    target = bare_literal_line
    for i, line in enumerate(code, 1):
        # Blank a ListenAndServe/Serve declaration on this line, but
        # keep scanning the rest of it: a real call after the
        # declaration (same line, body or semicolon) must still fire.
        line = _TMO_FUNC_DECL.sub("", line)
        found = False
        for lm in _TMO_LISTEN.finditer(line):
            recv = recv_of(line, lm)
            if recv is None:
                if plain_http_import:
                    found = True
                    break
                continue
            if recv in pkg_names or not recv_configured(
                    recv, line_offsets[i - 1] + lm.start()):
                found = True
                break
        if not found:
            for sm in _TMO_SERVE.finditer(line):
                recv = recv_of(line, sm)
                if recv is not None and (recv in pkg_names
                                         or recv in bare_vars):
                    found = True
                    break
        if found:
            target = i
            break
    if target is None:
        return []
    return [ctx.hit(
        "TMO001", "medium",
        "Go HTTP server with no timeouts (Slowloris)", target,
        "http.ListenAndServe runs with zero read/write timeouts, so a "
        "client that dribbles request headers holds a connection "
        "forever (Slowloris): a handful of slow clients exhausts the "
        "server. (Heuristic.)",
        "Serve with an http.Server that sets ReadHeaderTimeout (or "
        "ReadTimeout), e.g. &http.Server{Addr: addr, "
        "Handler: h, ReadHeaderTimeout: 5 * time.Second}.")]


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

# C# template engines (issue #705): (sink pattern, index of the
# template argument). RazorLight takes the template as its 2nd
# argument (key, template, model); Scriban and RazorEngine take it
# first. CompileRenderAsync's key selects a pre-registered template,
# so a dynamic key is the template argument there.
_SSTI_CS_SINKS = [
    (r"CompileRenderStringAsync", 1),
    (r"CompileRenderAsync", 0),
    (r"Template\.Parse", 0),
    (r"RunCompile", 0),
    (r"Razor\.Parse", 0),
]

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
    elif ctx.lang == "rb":
        text = "\n".join(ctx.lines)
        if "ERB" not in text and "render" not in text:
            return out
        # _rb_call_args on comment-stripped lines (the EVAL004/SQLI005
        # pattern), so <%= ... %> sinks in .erb templates are seen too.
        # A sink named inside a string literal is skipped via _in_string
        # (the _assign_match pattern), so a quoted example stays silent.
        # Note: literal-stripping is NOT used here — _rb_string_spans
        # misreads an ERB <%= tag as a %-literal and would blank the
        # whole sink.
        for i in range(1, len(ctx.lines) + 1):
            code = _code_line(ctx.lines[i - 1], "rb")
            hit = False
            # ERB.new(<dynamic>).result — the template itself is the
            # first argument; _dynamic_arg judges it. A literal template
            # that merely interpolates a value stays silent: the
            # template is fixed, only the data varies.
            for _m, args in _rb_call_args(ctx, i, r"\bERB\.new"):
                if _in_string(code, _m.start(), "rb"):
                    continue
                if _dynamic_arg(ctx, args, i):
                    hit = True
                    break
            if not hit:
                # render inline: <dynamic> — paren or command style.
                # Only the inline: value is the template; other render
                # forms (:show, "name", json:, plain:) name fixed
                # templates and are not sinks.
                for _m, args in _rb_call_args(ctx, i, r"\brender\b"):
                    if _in_string(code, _m.start(), "rb"):
                        continue
                    m_inline = re.search(r"\binline\s*:\s*(.+)", args)
                    if not m_inline:
                        continue
                    value = _first_arg(m_inline.group(1)).strip()
                    if _dynamic_arg(ctx, value, i):
                        hit = True
                        break
            if hit:
                out.append(ctx.hit(
                    "SSTI001", "high",
                    "Server-side template injection (input used as "
                    "template)", i, _SSTI_WHY, _SSTI_FIX))
        return out
    elif ctx.lang == "rs":
        text = "\n".join(ctx.lines)
        low = text.lower()
        if "tera" not in low and "handlebars" not in low:
            return out
        # Tera::one_off(tpl, ...) / tera.render_str(tpl, ...) /
        # handlebars.render_template(tpl, ...) — the template itself
        # is the first argument. render("name", ...) names a fixed
        # template on disk and is not a sink. The judgement mirrors
        # _sqli_rs: a literal template stays silent; a tainted
        # variable, a format!-built template, a +-concatenated one,
        # or a variable built that way before the sink fires.
        sink = (r"(?:\bTera\s*::\s*one_off|\.\s*render_str"
                r"|\brender_template)")
        for i, line in enumerate(ctx.lines, 1):
            code = _code_line(line, "rs")
            if not any(not _in_string(code, m.start(), "rs")
                       for m in re.finditer(sink, code)):
                continue
            for args in _iter_call_args(ctx.lines, i, sink):
                first = _first_arg(args).strip()
                if is_string_literal(first):
                    continue
                taint_var, taint_src = ctx.flow(first, i)
                first_bare = first.lstrip("&").strip()
                # content-preserving views of a formatted variable:
                # q.as_str()
                m_view = re.match(
                    r"^([A-Za-z_]\w*)\s*\.\s*(?:as_str|as_ref)\s*\(\s*\)$",
                    first_bare)
                if m_view:
                    first_bare = m_view.group(1)
                # A direct format! counts only when it interpolates:
                # format!("...") with no {} is a fixed template.
                fmt_direct = False
                if "format!" in first:
                    m_fmt = re.search(
                        r'format!\s*\(\s*"([^"\\]*(?:\\.[^"\\]*)*)"', first)
                    fmt_direct = (bool(m_fmt and "{" in m_fmt.group(1))
                                  or taint_var is not None
                                  or taint_src is not None)
                dynamic = (fmt_direct
                           or re.search(
                               r'"\s*\+\s*|\+\s*"|'
                               r'\.(?:to_string|to_owned)\s*\(\s*\)\s*\+',
                               first) is not None
                           or first_bare in ctx.formatted_asof(i))
                if dynamic or taint_var or taint_src:
                    out.append(ctx.hit(
                        "SSTI001", "high",
                        "Server-side template injection (input used as "
                        "template)", i, _SSTI_WHY, _SSTI_FIX))
                    break
        return out
    elif ctx.lang == "cs":
        text = "\n".join(ctx.lines)
        if ("CompileRenderStringAsync" not in text
                and "CompileRenderAsync" not in text
                and "Template.Parse" not in text
                and "RunCompile" not in text
                and "Razor.Parse" not in text):
            return out
        cs_code = [_code_line(l, "cs") for l in ctx.lines]
        for i, code in enumerate(cs_code, 1):
            template_arg = None
            for pat, idx in _SSTI_CS_SINKS:
                args = call_args(code, pat, lang="cs")
                if args is None:
                    continue
                parts = _split_top_level_args(args)
                if len(parts) > idx:
                    template_arg = parts[idx].strip()
                break
            if template_arg is None:
                continue
            # Same literal-vs-dynamic logic as the other branches: a
            # fixed template string stays silent; a tainted,
            # concatenated or $""-interpolated template fires.
            if is_string_literal(template_arg):
                continue
            taint_var, taint_src = ctx.flow(template_arg, i)
            if not (taint_var or taint_src
                    or _cs_interp_present(template_arg)
                    or re.search(r"\+\s*['\"]|['\"]\s*\+|\$\{|%\s*\(|\.\s*\$",
                                template_arg)
                    or re.match(r"f['\"]", template_arg)):
                continue
            out.append(ctx.hit(
                "SSTI001", "high",
                "Server-side template injection (input used as "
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
               "'samesite' => 'Lax']) / Rails cookies[...] = "
               "{ value:, httponly: true, secure: true, "
               "same_site: :lax } / http.SetCookie(w, &http.Cookie{"
               "..., HttpOnly: true, Secure: true, "
               "SameSite: http.SameSiteLaxMode}).")
_COOKIE_SAMESITE_WHY = ("Without a SameSite flag the cookie is sent on "
                        "cross-site requests, so a CSRF attack can ride "
                        "the victim's session; SameSite=None additionally "
                        "requires Secure, or the cookie also travels over "
                        "plain HTTP.")


def rule_COOKIE001(ctx):
    """Cookies set without HttpOnly / Secure / SameSite (explicit off,
    or not mentioned)."""
    out = []
    if ctx.lang == "go":
        # Go (issue #77): an http.Cookie literal with no HttpOnly
        # field, or HttpOnly: false, is readable from JavaScript.
        # The literal is collected across lines until its braces
        # balance (capped at 15 lines), so HttpOnly on a following
        # line of a multi-line literal stays silent. A literal
        # inside http.SetCookie(...) is judged once, at the literal;
        # SetCookie itself is not a second trigger. Only HttpOnly is
        # judged here — a missing Secure/SameSite does not fire for
        # Go, so HttpOnly: true is clean. A .HttpOnly = false
        # assignment fires on its own line; when the literal is bound
        # to a variable, an assignment to that variable before it is
        # sent with SetCookie decides instead of the literal, so
        # `c := &http.Cookie{...}; c.HttpOnly = true` stays silent
        # and the pair is never reported twice.
        blanked = _go_blank_multiline("\n".join(ctx.lines))
        go_code = [_strip_strings(_code_line(line, "go"))
                   for line in blanked.split("\n")]
        alias = "http"
        am = _TMO_IMPORT_ALIAS.search(blanked)
        if am:
            alias = am.group(1)
        quals = sorted({"http", alias})
        lit_pat = re.compile(
            r"&?\s*\b(?:" + "|".join(re.escape(q) for q in quals) +
            r")\s*\.\s*Cookie\s*\{")
        if re.search(r'(?m)^\s*(?:import\s+)?\.\s*"net/http"', blanked):
            lit_pat = re.compile(
                lit_pat.pattern + r"|(?<![\w.])Cookie\s*\{")
        assign_pat = re.compile(
            r"\b(\w+)\s*\.\s*HttpOnly\s*=(?!=)\s*([^\s;,}]+)")
        setcookie_pat = re.compile(
            r"\b(?:" + "|".join(re.escape(q) for q in quals) +
            r")\s*\.\s*SetCookie\s*\(")
        assignments = []  # (line, var, value, col)
        for j, code in enumerate(go_code, 1):
            for m in assign_pat.finditer(code):
                assignments.append((j, m.group(1), m.group(2), m.start()))
        consumed = set()  # assignment indexes judged via their literal
        for i, code in enumerate(go_code, 1):
            for m in lit_pat.finditer(code):
                # Collect the literal body from its opening brace
                # until the braces balance, at most 15 lines.
                depth = 0
                parts = []
                closed = False
                for j in range(i - 1, min(len(go_code), i + 14)):
                    seg = go_code[j][m.end() - 1:] if j == i - 1 \
                        else go_code[j]
                    for ch in seg:
                        parts.append(ch)
                        if ch == "{":
                            depth += 1
                        elif ch == "}":
                            depth -= 1
                            if depth == 0:
                                closed = True
                                break
                    if closed:
                        break
                    parts.append("\n")
                inner = "".join(parts)
                if closed:
                    inner = inner[1:-1]
                else:
                    inner = inner[1:]
                top = _tmo_top_level(inner)
                # Variable this literal is bound to, if any:
                # `c := &http.Cookie{...}` / `var c = http.Cookie{...}`.
                vm = re.search(r"(\w+)\s*(?::=|=)\s*&?\s*$",
                               code[:m.start()])
                var = vm.group(1) if vm else None
                if var:
                    # Assignments to the variable before it is sent
                    # (the first SetCookie naming it) override the
                    # literal's own field; the last one decides.
                    send_line = None
                    for k in range(i, len(go_code)):
                        if setcookie_pat.search(go_code[k]) and \
                                re.search(r"\b" + re.escape(var) + r"\b",
                                          go_code[k]):
                            send_line = k + 1
                            break
                    later = [(n, a) for n, a in enumerate(assignments)
                             if a[1] == var and
                             (a[0], a[3]) > (i, m.end()) and
                             (send_line is None or a[0] < send_line)]
                    if later:
                        last = later[-1][1]
                        consumed.update(n for n, _a in later)
                        if last[2] == "false":
                            out.append(ctx.hit(
                                "COOKIE001", "medium",
                                "Cookie HttpOnly explicitly off",
                                last[0], _COOKIE_WHY, _COOKIE_FIX,
                                cwe="CWE-1004"))
                        continue
                if re.search(r"\bHttpOnly\s*:\s*false\b", top):
                    out.append(ctx.hit(
                        "COOKIE001", "medium",
                        "Cookie HttpOnly explicitly off", i,
                        _COOKIE_WHY, _COOKIE_FIX, cwe="CWE-1004"))
                elif not re.search(r"\bHttpOnly\s*:", top):
                    out.append(ctx.hit(
                        "COOKIE001", "medium",
                        "Cookie set without HttpOnly flag", i,
                        _COOKIE_WHY + " (Heuristic: flags configured "
                        "elsewhere are not seen by this check.)",
                        _COOKIE_FIX, cwe="CWE-1004"))
        # A zero-value declaration (var c http.Cookie) has no literal
        # to judge: it fires at the declaration only when the file
        # actually sends it with SetCookie and no assignment before
        # the send turns HttpOnly on. A .HttpOnly = false before the
        # send is left to the assignment loop below.
        var_decl_pat = re.compile(
            r"\bvar\s+(\w+)\s+\*?\s*(?:" +
            "|".join(re.escape(q) for q in quals) +
            r")\s*\.\s*Cookie\b(?!\s*=)")
        for i, code in enumerate(go_code, 1):
            vm = var_decl_pat.search(code)
            if not vm:
                continue
            var = vm.group(1)
            send_line = None
            for k in range(i, len(go_code)):
                if setcookie_pat.search(go_code[k]) and \
                        re.search(r"\b" + re.escape(var) + r"\b",
                                  go_code[k]):
                    send_line = k + 1
                    break
            if send_line is None:
                continue
            later = [a for a in assignments
                     if a[1] == var and a[0] > i and a[0] < send_line]
            if later and later[-1][2] == "false":
                continue  # assignment loop reports the explicit off
            if not later:
                out.append(ctx.hit(
                    "COOKIE001", "medium",
                    "Cookie set without HttpOnly flag", i,
                    _COOKIE_WHY + " (Heuristic: flags configured "
                    "elsewhere are not seen by this check.)",
                    _COOKIE_FIX, cwe="CWE-1004"))
        for n, (line_no, _var, value, _col) in enumerate(assignments):
            if value == "false" and n not in consumed:
                out.append(ctx.hit(
                    "COOKIE001", "medium",
                    "Cookie HttpOnly explicitly off", line_no,
                    _COOKIE_WHY, _COOKIE_FIX, cwe="CWE-1004"))
        out.sort(key=lambda f: f.line)
        return out
    if ctx.lang == "rs":
        rs_code = [_code_line(l, "rs") for l in ctx.lines]
        for i, code in enumerate(rs_code, 1):
            if re.search(r"\.\s*http_only\s*\(\s*false\s*\)", code):
                out.append(ctx.hit(
                    "COOKIE001", "medium", "Cookie HttpOnly explicitly off",
                    i, _COOKIE_WHY, _COOKIE_FIX, cwe="CWE-1004"))
                continue
            if re.search(r"\.\s*secure\s*\(\s*false\s*\)", code):
                out.append(ctx.hit(
                    "COOKIE001", "medium", "Cookie Secure explicitly off",
                    i, _COOKIE_WHY, _COOKIE_FIX, cwe="CWE-614"))
                continue
            is_cookie_build = bool(
                re.search(r"\bCookie\s*::\s*(?:build|new)\s*\(", code))
            is_set_cookie_hdr = bool(re.search(
                r"\.\s*header\s*\(\s*(?:(?i:['\"]set-cookie['\"])|"
                r"(?:\w+::)*SET_COOKIE\b)", code))
            if not (is_cookie_build or is_set_cookie_hdr):
                continue
            stmt_parts = []
            for j in range(i - 1, min(len(rs_code), i + 7)):
                stmt_parts.append(rs_code[j])
                if (";" in rs_code[j] or ".finish(" in rs_code[j]
                        or ".build(" in rs_code[j]):
                    break
            stmt = "\n".join(stmt_parts)
            if re.search(
                    r"\.\s*(?:http_only|secure)\s*\(\s*false\s*\)", stmt):
                continue  # explicit-off line in chain reports on its own line
            if is_cookie_build:
                has_http_only = bool(
                    re.search(r"\.\s*http_only\s*\(\s*true\s*\)", stmt))
            else:
                has_http_only = "httponly" in stmt.lower()
            if not has_http_only:
                out.append(ctx.hit(
                    "COOKIE001", "medium",
                    "Cookie set without HttpOnly flag", i,
                    _COOKIE_WHY + " (Heuristic: flags configured elsewhere "
                    "are not seen by this check.)", _COOKIE_FIX,
                    cwe="CWE-1004"))
        return out
    for i, line in enumerate(ctx.lines, 1):
        low = line.lower()
        if ctx.lang == "py":
            m = re.search(
                r"\b(SESSION|CSRF)_COOKIE_(HTTPONLY|SECURE)\s*=\s*False",
                line)
            if m:
                # One rule, two weaknesses: a disabled Secure flag is
                # CWE-614, a disabled HttpOnly flag is CWE-1004.
                flag_cwe = ("CWE-614" if m.group(2) == "SECURE"
                            else "CWE-1004")
                out.append(ctx.hit(
                    "COOKIE001", "medium",
                    "Session cookie flag disabled in settings", i,
                    _COOKIE_WHY, _COOKIE_FIX, cwe=flag_cwe))
                continue
        if re.search(r"(?i)httponly['\"]?\s*(?::|=>|=)\s*false", line):
            out.append(ctx.hit(
                "COOKIE001", "medium", "Cookie HttpOnly explicitly off",
                i, _COOKIE_WHY, _COOKIE_FIX, cwe="CWE-1004"))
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
        elif ctx.lang == "rb":
            # Rails: cookies[:name] = ..., cookies.signed[...] = ...,
            # cookies.encrypted[...] = ..., cookies.permanent[...] = ...
            # (jar chains may combine, e.g. cookies.permanent.signed[...]).
            # Only an assignment is a write: plain reads such as
            # `token = cookies[:session]`, `if cookies[:remember]` or
            # `session_id = cookies.encrypted[:token]` must not flag.
            # The `=` must be a plain assignment, not ==, => or =~.
            heuristic = bool(re.search(
                r"\bcookies(?:\.(?:permanent|signed|encrypted))*\s*"
                r"\[[^\]]*\]\s*=(?![=>~])", line))
        if heuristic and re.search(
                r"(?i)secure['\"]?\s*(?::|=>|=)\s*false", line):
            out.append(ctx.hit(
                "COOKIE001", "medium", "Cookie Secure explicitly off",
                i, _COOKIE_WHY, _COOKIE_FIX, cwe="CWE-614"))
            continue
        if heuristic and "httponly" not in low:
            out.append(ctx.hit(
                "COOKIE001", "medium",
                "Cookie set without HttpOnly flag", i,
                _COOKIE_WHY + " (Heuristic: options set on a following "
                "line are not seen by this check.)", _COOKIE_FIX,
                cwe="CWE-1004"))
        if heuristic:
            # SameSite (issue #477): a cookie with HttpOnly and Secure
            # but no SameSite is still sent on cross-site requests.
            # SameSite=None without Secure is worse still — the cookie
            # then travels over plain HTTP too.
            if re.search(
                    r"(?i)same_?site['\"]?\s*(?::|=>|=)\s*['\"]?:?none\b",
                    line) and not (
                    re.search(
                        r"(?i)secure['\"]?\s*(?::|=>|=)\s*true", line)
                    or re.search(r"(?i);\s*secure\b", line)):
                out.append(ctx.hit(
                    "COOKIE001", "medium",
                    "Cookie set with SameSite=None without Secure flag",
                    i, _COOKIE_SAMESITE_WHY, _COOKIE_FIX, cwe="CWE-352"))
            elif "samesite" not in low and "same_site" not in low:
                out.append(ctx.hit(
                    "COOKIE001", "medium",
                    "Cookie set without SameSite flag", i,
                    _COOKIE_SAMESITE_WHY + " (Heuristic: options set on "
                    "a following line are not seen by this check.)",
                    _COOKIE_FIX, cwe="CWE-352"))
    return out


# ---------------------------------------------------------------------------
# SES — PHP session fixation (issue #720)
# ---------------------------------------------------------------------------

_SES001_WHY = ("Calling session_id() with an attacker-controlled value "
               "before session_start() forces that session ID on the "
               "current session — an attacker who can set the victim's "
               "session ID (e.g. via a link carrying ?PHPSESSID=...) and "
               "then gets the victim to log in owns the victim's "
               "authenticated session (CWE-384).")
_SES001_FIX = ("Never accept a client-supplied session ID: enable "
               "session.use_strict_mode=1 so uninitialised IDs are "
               "rejected, and call session_regenerate_id(true) after "
               "login to rotate the ID.")

_SES001_SINK = re.compile(r"(?<![\w$>:])session_id\s*\(")

# SES001, Python half (issue #927). Django's auth.login() rotates the
# session key, but a hand-rolled login that writes the identity into
# request.session[...] after authenticate() keeps the pre-login session ID
# valid — the same fixation hole the PHP branch reports (CWE-384).
_SES001_PY_AUTHENTICATE = re.compile(r"\bauthenticate\s*\(")
_SES001_PY_SESSION_WRITE = re.compile(
    r"(?<![\w$])session\s*\[[^\]\n]+\]\s*=(?!=)")
_SES001_PY_ROTATE = re.compile(
    r"(?<![\w$])session\s*\.\s*(?:cycle_key|flush)\s*\(")
_SES001_PY_LOGIN = re.compile(r"\blogin\s*\(\s*request\b")

_SES001_PY_WHY = ("django.contrib.auth.login() rotates the session key, "
                  "but a hand-rolled login that stores the identity in "
                  "request.session[...] without calling cycle_key() (or "
                  "flush()) first keeps the pre-login session ID valid. An "
                  "attacker who plants a session ID and then gets the victim "
                  "to log in owns the authenticated session (CWE-384).")
_SES001_PY_FIX = ("Call django.contrib.auth.login(request, user), or call "
                  "request.session.cycle_key() before writing the identity, "
                  "so the session key changes at login.")


def _ses001_py(ctx):
    """Line numbers (1-based) of Python logins that never rotate the key.

    Fires on the request.session[...] identity write when the enclosing
    function calls authenticate() and never calls cycle_key(), flush() or
    auth.login(request, ...). Any of those anywhere in the function makes
    the shape safe, so a login that rotates the key before or after the
    write stays silent, as does a commented-out write. An authenticate()
    call outside a def is not a login view and is skipped.

    The ctx.hit() call lives in rule_SES001 so the rule metadata reader
    sees both variants; this helper only finds the lines.
    """
    # Most files never call authenticate(); the span scan is only worth it
    # when one does.
    has_authenticate = False
    for line in ctx.lines:
        cut = _py_comment_at(line)
        if _SES001_PY_AUTHENTICATE.search(
                line if cut is None else line[:cut]):
            has_authenticate = True
            break
    if not has_authenticate:
        return []
    spans = _function_spans(ctx.lines, "py")
    if not spans:
        return []
    lines = []
    seen = set()
    for idx, raw in enumerate(ctx.lines):
        cut = _py_comment_at(raw)
        if cut is not None:
            raw = raw[:cut]
        if not _SES001_PY_AUTHENTICATE.search(raw):
            continue
        # Innermost enclosing def: a nested helper is judged by its own body.
        span = None
        for _name, start, end, _params in spans:
            if start <= idx <= end and (
                    span is None or end - start < span[1] - span[0]):
                span = (start, end)
        if span is None:
            continue
        start, end = span
        rotated = False
        write_at = None
        for j in range(start, end + 1):
            code = ctx.lines[j]
            cut = _py_comment_at(code)
            if cut is not None:
                code = code[:cut]
            if not code.strip():
                continue
            if (_SES001_PY_ROTATE.search(code)
                    or _SES001_PY_LOGIN.search(code)):
                rotated = True
            elif (write_at is None and j > idx
                    and _SES001_PY_SESSION_WRITE.search(code)):
                write_at = j
        if rotated or write_at is None or write_at in seen:
            continue
        seen.add(write_at)
        lines.append(write_at + 1)
    return lines


def rule_SES001(ctx):
    """PHP session fixation: session_id() with user-controlled input;
    Python: a manual Django login (authenticate() then request.session[...])
    that never rotates the session key."""
    if ctx.lang == "py":
        return [ctx.hit(
            "SES001", "medium",
            "Manual session login without session-key rotation (Python)",
            lineno, _SES001_PY_WHY, _SES001_PY_FIX)
            for lineno in _ses001_py(ctx)]
    if ctx.lang != "php":
        return []
    # PHP half: session_id(<tainted>) — a superglobal, or a variable assigned
    # from one, passed as the session ID — fires at medium (CWE-384). A
    # literal argument, a bare session_id() getter call, and
    # session_regenerate_id() stay silent, as does a variable of unknown
    # origin with no taint visible in this file (a v1 precision choice: it
    # may be server-generated, so it is not flagged without evidence).
    # Method/static calls ($obj->session_id(), Foo::session_id()) and
    # variable-function calls ($session_id(...)) are not the global
    # function and stay silent, as are sinks named only in a comment or
    # a string.
    out = []
    for i, line in enumerate(ctx.lines, 1):
        # Comment stripping comes first, so a sink named only in a
        # comment stays silent.
        code = _strip_line_comment(line, ("//", "#"))
        matches = list(_SES001_SINK.finditer(code))
        if not matches:
            continue
        # _iter_call_args yields one argument string per session_id(
        # match on the raw line, in order — including matches inside
        # strings — so only process the yields of matches that are
        # real code.
        real_idx = [j for j, m in enumerate(matches)
                    if not _in_string(code, m.start(), "php")]
        if not real_idx:
            continue
        yields = list(_iter_call_args(ctx.lines, i,
                                      r"(?<![\w$>:])session_id"))
        for j in real_idx:
            if j >= len(yields):
                continue
            first = _first_arg(yields[j]).strip()
            if not first:
                continue  # getter form: session_id() returns the ID
            if _is_constant_payload(first):
                continue  # fixed server-side ID: not attacker-controlled
            # Taint as of this call only: assignments after it, and
            # reassignments to trusted data before it, do not count.
            tainted_here = _php_tainted_asof(ctx.lines, i)
            taint_var, taint_src = _flow_in(first, tainted_here,
                                            ctx.lang)
            if not (taint_var or taint_src):
                continue
            out.append(ctx.hit(
                "SES001", "medium",
                "session_id() with user-controlled session ID", i,
                _SES001_WHY, _SES001_FIX,
                taint=_taint_note(taint_var, taint_src, "session_id")))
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


def rule_RAND005(ctx):
    """rand() used for security-sensitive values (Ruby)."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "rb")
        m = re.search(r"\brand\s*\(", code)
        if not m:
            continue
        # Only a SecureRandom receiver on THIS rand call suppresses it:
        # an unrelated SecureRandom call elsewhere on the line must not
        # hide a weak rand() used for a token.
        if code[:m.start()].rstrip().endswith("SecureRandom."):
            continue
        context = code if i == 1 else ctx.lines[i - 2] + "\n" + code
        if not re.search(r"(?i)(token|secret|password|passwd|key|nonce|"
                         r"otp|session|uuid|captcha|salt)", context):
            continue
        out.append(ctx.hit(
            "RAND005", "medium",
            "Weak Ruby randomness for security-sensitive value", i,
            "Kernel#rand is a seeded PRNG — tokens, OTPs and reset "
            "codes built on it can be predicted or brute-forced.",
            "Use the CSPRNG: SecureRandom.random_number / "
            "SecureRandom.hex — e.g. SecureRandom.hex(32) for tokens."))
    return out


# ---------------------------------------------------------------------------
# TLS003 — certificate validation off via CERT_NONE & friends
# ---------------------------------------------------------------------------

def _is_lone_ok_expr(body):
    """True when `body` is a single `Ok(...)` expression (issue #702).

    String literals are blanked first so a `;` inside one cannot hide a
    second statement. The paren opened by `Ok(` must close on the last
    character: `Ok(a) + Ok(b)` and `Ok(x); Err(y)` are not a lone `Ok`.
    """
    body = _STR_LIT.sub('""', body).strip()
    if body.endswith(";"):
        body = body[:-1].strip()
    if not body.startswith("Ok(") or ";" in body:
        return False
    depth = 0
    for idx, ch in enumerate(body):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return idx == len(body) - 1
    return False


def _rs_accept_all_verifier_lines(lines):
    """1-based lines of `verify_server_cert` fns whose body is a lone
    `Ok(...)` — a rustls accept-anything verifier (issue #702).

    `_function_spans` is comment-stripped, so a commented-out fn never
    matches, and a verifier that does real work (a check, an `Err`, a
    second statement) stays silent.
    """
    out = []
    for name, start, end, _params in _function_spans(lines, "rs"):
        if name != "verify_server_cert":
            continue
        joined = "\n".join(lines[start:end + 1])
        brace = joined.find("{")
        if brace < 0:
            continue
        body = joined[brace + 1:joined.rfind("}")]
        body = "\n".join(
            _strip_line_comment(ln, ("//",), "rs")
            for ln in body.split("\n"))
        if _is_lone_ok_expr(body):
            out.append(start + 1)
    return out


_TLS003_PATS = {
    "js": [re.compile(r"process\.env\.NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*"
           r"['\"]?0['\"]?"),
           re.compile(r"strictSSL\s*:\s*false")],
    "py": [re.compile(r"ssl\.CERT_NONE\b"), re.compile(r"_create_unverified_context\s*\("),
           re.compile(r"check_hostname\s*=\s*False")],
    "php": [re.compile(r"(?i)CURLOPT_SSL_VERIFYHOST\s*,\s*(0|false)\b"),
            re.compile(r"['\"]verify['\"]\s*=>\s*false")],
    # Ruby (issue #358): HTTParty/RestClient `verify: false`, Faraday
    # `ssl: { verify: false }` / `ssl: { verify_mode: VERIFY_NONE }`
    # and `URI.open` / OpenURI `ssl_verify_mode: VERIFY_NONE`. The
    # `.verify_mode = VERIFY_NONE` assignment stays TLS001's finding.
    "rb": [re.compile(r"verify\s*:\s*false"),
           re.compile(r"verify_mode\s*:\s*OpenSSL::SSL::VERIFY_NONE\b"),
           re.compile(r"ssl_verify_mode\s*:\s*OpenSSL::SSL::VERIFY_NONE\b")],
    # Rust (issue #702): the openssl crate's explicit "accept
    # anything" switch. The rustls half is a body check below, not a
    # pattern: a `dangerous()` + custom-verifier install stays silent
    # on its own, because a verifier that actually validates is
    # legitimate — only the accept-all body is flagged.
    "rs": [re.compile(r"set_verify\s*\(\s*SslVerifyMode::NONE\b")],
}


def rule_TLS003(ctx):
    """Cert validation disabled via CERT_NONE / unverified context /
    VERIFYHOST=0 / NODE_TLS_REJECT_UNAUTHORIZED=0 (TLS001's siblings),
    plus Rust: openssl `set_verify(SslVerifyMode::NONE)` and a rustls
    custom verifier whose `verify_server_cert` body is a lone `Ok(...)`."""
    pats = _TLS003_PATS
    why = ("CERT_NONE, unverified SSL contexts, VERIFYHOST=0 and friends "
           "switch off the check that proves you are talking to the real "
           "server — every HTTPS call becomes interceptable (MITM), the "
           "same hole as verify=False.")  # loophalt: skip=TLS001
    fix = ("Validate certificates: use the default SSL context "
           "(CERT_REQUIRED + hostname checking), keep VERIFYPEER on and "
           "VERIFYHOST=2, and never ship NODE_TLS_REJECT_UNAUTHORIZED=0.")
    if ctx.lang == "rb":
        # Like TLS001's Ruby branch: match against comment-stripped code
        # and skip matches inside string literals, so a commented-out or
        # quoted `verify: false` stays silent.
        findings = []
        source = _rb_hash_code(ctx.lines)
        spans = _rb_string_spans(source)
        seen_lines = set()
        for pat in pats["rb"]:
            for match in re.finditer(pat, source):
                if any(start <= match.start() < end
                       for start, end, _interp in spans):
                    continue
                line = source.count("\n", 0, match.start()) + 1
                if line not in seen_lines:
                    findings.append(ctx.hit(
                        "TLS003", "high",
                        "TLS certificate validation disabled (CERT_NONE / unverified)",
                        line, why, fix))
                    seen_lines.add(line)
        return findings
    if ctx.lang == "rs":
        findings = regex_rule(
            ctx, "TLS003", "high",
            "TLS certificate validation disabled (CERT_NONE / unverified)",
            {"rs": pats["rs"]}, why, fix)
        for lineno in _rs_accept_all_verifier_lines(ctx.lines):
            findings.append(ctx.hit(
                "TLS003", "high",
                "TLS certificate validation disabled (CERT_NONE / unverified)",
                lineno, why, fix))
        return findings
    return regex_rule(
        ctx, "TLS003", "high",
        "TLS certificate validation disabled (CERT_NONE / unverified)",
        pats, why, fix)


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


def rule_TLS005(ctx):
    """C# TLS certificate validation disabled."""
    # Comment-stripped lines, so a callback named only in a comment
    # stays silent (issue #42).
    pats = [
        # handler.ServerCertificateCustomValidationCallback = (...) => true;
        # ServicePointManager.ServerCertificateValidationCallback += (...) => true;
        r"ServerCertificateCustomValidationCallback[^;\n]{0,200}=>\s*true\b",
        r"ServerCertificateValidationCallback[^;\n]{0,200}=>\s*true\b",
        # ... = delegate { return true; } — the pre-lambda spelling.
        r"ServerCertificateCustomValidationCallback\s*=\s*delegate\s*\{[^}]{0,200}return\s+true\b",
        # HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
        # accepts any certificate by construction.
        r"DangerousAcceptAnyServerCertificateValidator\b",
    ]
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "cs")
        for pat in pats:
            if re.search(pat, code):
                out.append(ctx.hit(
                    "TLS005", "high",
                    "C# TLS certificate validation disabled", i,
                    "Disabling certificate validation opens every HTTPS "
                    "call to man-in-the-middle interception and credential "
                    "theft.",
                    "Keep verification enabled; pin or properly provision "
                    "CA certs instead of disabling the check."))
                break  # one finding per line per rule
    return out


# ---------------------------------------------------------------------------
# CORS002 — reflected Origin / credentials combined with wildcard
# ---------------------------------------------------------------------------

_CORS_REFLECT = {
    "js": re.compile(r"Access-Control-Allow-Origin['\"]?\s*\]?\s*[,=:]\s*[^;\n]*"
          r"req\.(headers\.origin|get\s*\(|header\s*\()"),
    "py": re.compile(r"Access-Control-Allow-Origin['\"]?\s*\]?\s*[,=:]\s*[^;\n]*"
          r"request\.(headers|get_header)"),
    "go": re.compile(r"Access-Control-Allow-Origin[\"']?\s*[,;:=]\s*[^;\n]*"
          r"\.Header\.Get\(\"Origin\"\)"),
    "php": re.compile(r"Access-Control-Allow-Origin[^;\n]*"
           r"\$_SERVER\[['\"]HTTP_ORIGIN['\"]\]"),
    "rb": re.compile(r"Access-Control-Allow-Origin['\"]?\s*\]?\s*[,=:]\s*[^;\n]*"
          r"(request\.headers\[['\"]Origin['\"]\]|"
          r"(?:request\.)?env\[['\"]HTTP_ORIGIN['\"]\])"),
    # tower-http: AllowOrigin::mirror() echoes the request Origin back,
    # allow_origin(Any) / AllowOrigin::any() allow any origin, and
    # CorsLayer::permissive() is the same wildcard-origin setup.
    "rs": re.compile(r"(AllowOrigin::mirror\s*\(|allow_origin\s*\(\s*Any\b|"
          r"AllowOrigin::any\s*\(|CorsLayer::permissive\s*\()"),
    # ASP.NET Core: SetIsOriginAllowed(_ => true) / SetIsOriginAllowed(origin => true)
    # reflects any Origin.
    "cs": re.compile(r"\.SetIsOriginAllowed\s*\(\s*(?:_|\w+)\s*=>\s*true\s*\)"),
}

_CORS_CRED = {
    "js": re.compile(r"credentials\s*:\s*true"),
    "py": re.compile(r"(?i)(supports_credentials\s*=\s*True|allow_credentials\s*=\s*"
          r"True|CORS_ALLOW_CREDENTIALS\s*=\s*True)"),
    "go": re.compile(r"AllowCredentials\s*:\s*true"),
    "php": re.compile(r"(?i)Access-Control-Allow-Credentials['\"]?\s*:\s*true"),
    "rb": re.compile(r"(?i)(Access-Control-Allow-Credentials['\"]?\s*\]?\s*=\s*"
          r"['\"]true['\"]|credentials\s*:\s*true)"),
    "rs": re.compile(r"\.allow_credentials\s*\(\s*true\s*\)"),
    "cs": re.compile(r"\.AllowCredentials\s*\(\s*\)"),
}

_CORS_WILD = {
    "js": re.compile(r"(origin\s*:\s*['\"]\*['\"]|Access-Control-Allow-Origin"
          r"['\"]?\s*\]?\s*[,=:]\s*['\"]\*['\"])"),
    "py": re.compile(r"(allow_origins\s*=\s*\[[^\]]*\*|origins\s*=\s*['\"]\*['\"]|"
          r"CORS_ALLOW_ALL_ORIGINS\s*=\s*True)"),
    "go": re.compile(r"(AllowedOrigins\s*:\s*\[\]string\{\s*\"\*\"|"
          r"Access-Control-Allow-Origin[\"']?\s*[:=]\s*[\"']\*)"),
    "php": re.compile(r"Access-Control-Allow-Origin:\s*\*"),
    "rb": re.compile(r"(Access-Control-Allow-Origin['\"]?\s*\]?\s*[,=:]\s*['\"]\*['\"]|"
          r"origins\s+['\"]\*['\"])"),
    "rs": re.compile(r"(CorsLayer::permissive\s*\(|allow_origin\s*\(\s*Any\b|"
          r"AllowOrigin::any\s*\()"),
    "cs": re.compile(r"\.AllowAnyOrigin\s*\(\s*\)"),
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

_RB_HEREDOC_OPEN = re.compile(
    r"(?<![\w)\]}])<<(?P<indent>[-~]?)(?P<quote>['\"]?)"
    r"(?P<marker>[A-Za-z_]\w*)(?P=quote)")

_RB_SHORTHAND_INTERP = re.compile(
    r"(?<!\\)#(@@?[A-Za-z_]\w*|\$[A-Za-z_]\w*)")


def _rb_has_shorthand_interp(text):
    """True if text holds live Ruby shorthand interpolation (#@var/#$var)."""
    return _RB_SHORTHAND_INTERP.search(text) is not None


def _rb_single_static_string(args):
    """True if args is exactly one Ruby string/percent literal, static.

    A double-quoted (or bare %() / backtick) literal with no live
    #{...} or #@... interpolation is a fixed value, as is any
    single-quoted / %q literal. Concatenation ("a" + x) is not one
    literal, so it is not static — is_string_literal() is fooled by
    it (it starts and ends with a quote).
    """
    a = args.strip().rstrip(";").strip()
    spans = _rb_string_spans(a)
    if len(spans) != 1:
        return False
    s, e, interp = spans[0]
    if s != 0 or e != len(a):
        return False
    if not interp:
        return True
    inner = a[s:e]
    return not _rb_has_live_interp(inner) \
        and not _rb_has_shorthand_interp(inner)


def _rb_static_scalar(expr):
    """True if expr is a fixed Ruby value: static string, number,
    nil/true/false, or a constant-result ternary (possibly parenthesised)."""
    e = expr.strip()
    if not e:
        return False
    if _rb_single_static_string(e):
        return True
    if re.fullmatch(r"[0-9][0-9_]*(\.[0-9_]+)?", e):
        return True
    if e in ("nil", "true", "false"):
        return True
    if e.startswith("(") and e.endswith(")"):
        return _rb_static_scalar(e[1:-1])
    return _rb_constant_result(e)


def _rb_constant_result(args):
    """True if args is a ternary picking between two fixed values.

    `%w[inline attachment].include?(params[:mode]) ? 'inline'
    : 'attachment'` always yields a literal, whatever the user sent,
    so it stays silent — the validation, not the value, is tainted.
    """
    a = args.strip().rstrip(";").strip()
    spans = _rb_string_spans(a)
    in_span = [False] * len(a)
    for s, e, _i in spans:
        for p in range(s, e):
            in_span[p] = True
    depth = 0
    q = None
    for p, ch in enumerate(a):
        if in_span[p]:
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "?" and depth == 0 and q is None:
            # Method names end in '?' too (include?); a ternary '?'
            # is followed by a value, not '(' or '.' or '::'.
            nxt = a[p + 1:p + 2]
            if nxt and nxt not in "(.:":
                q = p
        elif ch == ":" and depth == 0 and q is not None \
                and a[p + 1:p + 2] != ":" and a[p - 1:p] != ":":
            return _rb_static_scalar(a[q + 1:p]) \
                and _rb_static_scalar(a[p + 1:])
    return False


def _rb_collect_rhs(code_lines, masked_lines, orig_lines, line_idx, col):
    """Collect a Ruby assignment RHS starting at (line_idx, col).

    code_lines/masked_lines are parallel (same line count and lengths):
    code has comments stripped and heredoc bodies masked, masked also
    blanks string contents but keeps live #{...} code. The RHS runs
    across continuation lines and heredoc bodies until the expression
    is complete. Returns (rhs_code, rhs_masked, end_idx).
    """
    parts_code = [code_lines[line_idx][col:]]
    parts_masked = [masked_lines[line_idx][col:]]
    idx = line_idx
    while _rb_rhs_incomplete(parts_code, parts_masked, orig_lines,
                             line_idx):
        idx += 1
        if idx >= len(code_lines):
            break
        parts_code.append(code_lines[idx])
        parts_masked.append(masked_lines[idx])
    return "\n".join(parts_code), "\n".join(parts_masked), idx


def _rb_rhs_incomplete(parts_code, parts_masked, orig_lines, start_idx):
    """True if a collected RHS still runs on (continuation/heredoc).

    parts_code/parts_masked are the RHS lines collected so far, in
    order, starting at start_idx (0-based) in orig_lines.
    """
    text_code = "\n".join(parts_code)
    if not text_code.strip():
        return True  # value starts on the next line
    text_masked = "\n".join(parts_masked)
    # An open heredoc keeps the value running until its terminator
    # line (checked against the original lines: the terminator is
    # blanked in the masked text).
    pending = []
    for off, line in enumerate(text_masked.split("\n")):
        if pending:
            marker, allow_indent = pending[0]
            raw = orig_lines[start_idx + off].rstrip("\r\n")
            term = raw.lstrip(" \t") if allow_indent else raw
            if term == marker:
                pending.pop(0)
            continue
        for m in _RB_HEREDOC_OPEN.finditer(line):
            pending.append((m.group("marker"), bool(m.group("indent"))))
    if pending:
        return True
    # Unbalanced brackets (counted on masked text, where string
    # contents cannot fake one), or a trailing operator/comma, mean
    # the expression continues on the next line.
    depth = 0
    for ch in text_masked:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
    if depth > 0:
        return True
    return text_code.strip()[-1] in ",+-*/%&|^?:.\\="


def _crlf001_rb(ctx, why, fix):
    """Ruby response-header assignments (CRLF001).

    Works on masked text — string contents blanked, live #{...} code
    kept — so a sink named inside a string or a comment is silent and
    literal text can never taint. The RHS is collected across
    continuation lines and heredoc bodies before taint is checked, and
    compound writes (||=, &&=, +=) count as writes.
    """
    out = []
    code = _rb_mask_regex_literals(
        _rb_mask_heredoc_bodies("\n".join(ctx.lines)))
    masked = _rb_mask_string_contents(code)
    code_lines = code.split("\n")
    masked_lines = masked.split("\n")
    sink = re.compile(
        r"(?<![\w.])(?:(?:response|self)\s*\.\s*)?headers\s*\[[^\]]*\]"
        r"\s*(?:\|\|=|&&=|\+=|=(?![=>~]))")
    # NOTE: no trailing \s* — in masked text a blanked string is all
    # spaces, so trailing whitespace would swallow the RHS itself.
    skip_until = 0
    for i, mline in enumerate(masked_lines, 1):
        if i <= skip_until:
            continue
        m = sink.search(mline)
        if not m:
            continue
        rhs_code, rhs_masked, end_i = _rb_collect_rhs(
            code_lines, masked_lines, ctx.lines, i - 1, m.end())
        skip_until = end_i
        if _rb_single_static_string(rhs_code) \
                or _rb_constant_result(rhs_code):
            continue  # fixed value, or a validated pick of fixed values
        taint_var, taint_src = ctx.flow(rhs_masked, i)
        if not (taint_var or taint_src):
            # "#@path": shorthand interpolation is blanked with the
            # string it sits in, so check the raw RHS for it.
            taint_var, taint_src = _rb_interp_flow(ctx, rhs_code, i)
        if taint_var or taint_src:
            out.append(ctx.hit(
                "CRLF001", "medium",
                "HTTP header injection (value from user input)", i,
                why, fix,
                taint=_taint_note(taint_var, taint_src, "header")))
    return out


_CRLF001_CS_SINK = (r"(?:HttpContext\s*\.\s*)?Response\s*\.\s*Headers"
                   r"\s*\.\s*(?:Add|Append)")
_CRLF001_CS_INDEXER = re.compile(
    r"(?:HttpContext\s*\.\s*)?Response\s*\.\s*Headers\s*\[\s*"
    r"(?:\"[^\"]*\"|'[^']*')\s*\]\s*=\s*(.+)$")


def _crlf001_cs(ctx, why, fix):
    """C# response-header writes (CRLF001, issue #777).

    ASP.NET Core sinks: ``Response.Headers.Add(name, value)`` /
    ``Append(name, value)`` (also via ``HttpContext.Response``) and the
    indexer form ``Response.Headers["X-..."] = value``. The value is
    the second argument of Add/Append, or the indexer RHS. A fixed
    literal value stays silent; a tainted value — direct from the
    request, via a tainted variable, or built by concatenation /
    interpolation — is flagged, reusing ``ctx.flow()`` like the other
    languages. Comment text is stripped first, so a sink named only
    in a comment stays silent.
    """
    out = []
    for i, raw in enumerate(ctx.lines, 1):
        line = _code_line(raw, "cs")
        values = []
        for args in call_args_all(line, _CRLF001_CS_SINK, lang="cs"):
            parts = _split_top_level_args(args)
            if len(parts) >= 2:
                values.append(parts[1])
        m = _CRLF001_CS_INDEXER.search(line)
        if m:
            values.append(m.group(1))
        for value in values:
            value = value.strip().rstrip(";")
            if not value or is_string_literal(value):
                continue  # fixed header value: safe
            taint_var, taint_src = ctx.flow(value, i)
            dynamic = (taint_var or taint_src
                       or re.search(r"\+\s*[\"']|[\"']\s*\+|\$\"", value))
            if dynamic:
                out.append(ctx.hit(
                    "CRLF001", "medium",
                    "HTTP header injection (value from user input)", i,
                    why, fix,
                    taint=_taint_note(taint_var, taint_src, "header")))
    return out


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
    if ctx.lang == "rb":
        return _crlf001_rb(ctx, why, fix)
    if ctx.lang == "cs":
        return _crlf001_cs(ctx, why, fix)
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
# CRLF002 — PHP mail() header injection
# ---------------------------------------------------------------------------

_MAIL_SINK = re.compile(r"(?<![\w>:])mail\s*\(")


def _php_mail_dynamic(arg):
    """True when a mail() argument is built from a variable.

    Concatenation with a variable (`"From: " . $from`, `$from . "\r\n"`)
    or interpolation of a variable inside a double-quoted string
    (`"From: $from"` — single-quoted strings never interpolate in PHP).
    A concatenation of two literals (`"a" . "b"`) is not dynamic, and
    neither is a `$` that cannot start a variable (`"Price: $5"`).
    """
    if re.search(r"\.\s*\$[A-Za-z_{]|\$[A-Za-z_]\w*\s*\.", arg):
        return True
    return re.search(r'"[^"\n]*\$[A-Za-z_{]', arg) is not None


def rule_CRLF002(ctx):
    """PHP mail() header injection via a user-controlled argument.

    mail()'s 4th argument ($additional_headers) is written verbatim
    into the SMTP message headers, and CR/LF in $to/$subject splits
    headers too — so a tainted or variable-built headers string, or a
    CR/LF escape concatenated into $to/$subject, lets an attacker
    inject Bcc: / Content-Type: headers (CWE-113). A fixed literal
    headers string stays silent, as do calls with fewer than four
    arguments and no CR/LF in $to/$subject.
    """
    if ctx.lang != "php":
        return []
    out = []
    why = ("mail()'s $additional_headers argument is written verbatim "
           "into the SMTP message headers, and CR/LF in $to or $subject "
           "splits headers too — an attacker who controls any of them "
           "injects whole new headers (Bcc:, Content-Type:) and turns "
           "the application into a spam relay or a phishing sender.")
    fix = ("Never build mail() headers from user input: use a fixed "
           "From:/Reply-To: or an allowlist, and strip or reject CR and "
           "LF in $to, $subject and any header value before calling "
           "mail().")
    for i, line in enumerate(ctx.lines, 1):
        # Comment stripping comes first, so a sink named only in a
        # comment stays silent.
        code = _strip_line_comment(line, ("//", "#"))
        matches = list(_MAIL_SINK.finditer(code))
        if not matches:
            continue
        # _iter_call_args yields one argument string per mail( match on
        # the raw line, in order — including matches inside strings —
        # so only process the yields of matches that are real code.
        real_idx = [j for j, m in enumerate(matches)
                    if not _in_string(code, m.start(), "php")]
        if not real_idx:
            continue
        yields = list(_iter_call_args(ctx.lines, i, r"(?<![\w>:])mail"))
        for j in real_idx:
            if j >= len(yields):
                continue
            args = yields[j]
            parts = _split_top_level_args(args)
            if not parts:
                continue
            hit_taint = None
            # 4th argument: $additional_headers.
            if len(parts) >= 4:
                headers = parts[3].strip()
                # is_string_literal() treats "From: $from" as a
                # literal (it only rejects ${...}), so interpolation
                # must be excluded explicitly.
                if not (is_string_literal(headers)
                        and "$" not in headers):
                    taint_var, taint_src = ctx.flow(headers, i)
                    if (taint_var or taint_src
                            or _php_mail_dynamic(headers)):
                        hit_taint = (taint_var, taint_src)
            # 1st/2nd arguments: $to/$subject — only when a CR/LF
            # escape (inside a double-quoted string; single quotes do
            # not interpret \r\n) is concatenated into them.
            if hit_taint is None:
                for idx in (0, 1):
                    if idx >= len(parts):
                        continue
                    arg = parts[idx]
                    if not re.search(r'"[^"\n]*\\[rn]', arg):
                        continue
                    taint_var, taint_src = ctx.flow(arg, i)
                    if (taint_var or taint_src
                            or _php_mail_dynamic(arg)):
                        hit_taint = (taint_var, taint_src)
                        break
            if hit_taint is not None:
                taint_var, taint_src = hit_taint
                out.append(ctx.hit(
                    "CRLF002", "high",
                    "PHP mail() header injection (user-controlled "
                    "mail argument)", i,
                    why, fix,
                    taint=_taint_note(taint_var, taint_src, "mail()")))
    return out


# ---------------------------------------------------------------------------
# CMP — secrets compared with == / === (timing side channel)
# ---------------------------------------------------------------------------

_CMP_SAFE = re.compile(
    r"(?i)(compare_digest|timingSafeEqual|hash_equals|"
    r"ConstantTimeCompare|secure_compare|FixedTimeEquals)")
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
        if _gated_search(_CMP_SAFE, line):
            continue
        if ctx.lang == "cs":
            # C# string comparison via .Equals(...) has the same hole:
            # receiver.Equals(arg), or string.Equals(a, b) / object.Equals(a, b).
            for em in re.finditer(r"\.\s*Equals\s*\(", line):
                args = call_args(line[em.start():], r"\.\s*Equals",
                                 lang="cs")
                if args is None:
                    continue
                parts = [p.strip() for p in _split_top_level_args(args)]
                if not parts:
                    continue
                recv = _operand_left(line[:em.start()])
                if re.search(r"(?i)^(?:string|object)$", recv):
                    left, right = (parts + ["", ""])[:2]
                else:
                    left, right = recv, parts[0]
                if _is_literal_operand(left) or _is_literal_operand(right):
                    continue  # constant check (Equals(""), Equals(null))
                if not (_CMP_NAME.search(left) or _CMP_NAME.search(right)):
                    continue
                out.append(ctx.hit(
                    "CMP001", "medium",
                    "Secret compared with .Equals (timing side channel)", i,
                    ".Equals returns on the first differing byte, leaking how "
                    "much of a guess was right — over many requests an attacker "
                    "recovers tokens and HMACs byte by byte.",
                    "Compare in constant time: hmac.compare_digest (Python), "
                    "crypto.timingSafeEqual (JS), hash_equals (PHP), "
                    "subtle.ConstantTimeCompare (Go), "
                    "CryptographicOperations.FixedTimeEquals (C#)."))
        m = _gated_search(r"(?<![=!<>])={2,3}(?![=])", line)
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
            "subtle.ConstantTimeCompare (Go), "
            "CryptographicOperations.FixedTimeEquals (C#), "
            "ActiveSupport::SecurityUtils.secure_compare (Ruby)."))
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
# rendered into HTTP responses (no escaping at all), plus C# / Razor
# Html.Raw() escaping bypass (issue #848), and Blade `{!! ... !!}` raw
# output (issue #913)
# ---------------------------------------------------------------------------

# User-input shapes Blade's unescaped output must be checked against.
# Laravel's request object is not in TAINT_SOURCES["php"] (that table
# feeds every PHP rule), so the Blade-specific sources live here: the
# request accessors/helpers, the facades, and the superglobals XSS004
# already treats as input (including $_SERVER, whose attacker-influenced
# keys XSS004 names).
_BLADE_SOURCE_PATTERNS = (
    r"\$_(?:GET|POST|REQUEST|COOKIE)\b",
    r"\$_SERVER\b",
    # $request->input('x'), ->query/get/post/cookie/header/all/only/...,
    # and bare property reads such as $request->name.
    r"\$request\s*->",
    # request('x') and request()->input('x') helpers.
    r"(?<![\w$>])request\s*\(",
    # Facades: Request::input(...), Input::get(...), Route::input(...).
    r"\b(?:Request|Input|Route)\s*::",
)


def _blade_escape_wrapped(expr):
    """True when expr is exactly one e()/htmlspecialchars()/htmlentities() call.

    strip_tags() is deliberately absent: stripping tags does not make a
    value safe to echo raw. Only a call that wraps the whole expression
    counts, so `e($x) . $request->input('y')` still fires.
    """
    e = expr.strip()
    m = re.match(r"\\?(?:e|htmlspecialchars|htmlentities)\s*\(", e)
    if not m:
        return False
    i = e.index("(", m.start())
    depth = 0
    quote = None
    while i < len(e):
        ch = e[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return not e[i + 1:].strip()
        i += 1
    return False


def _xss005_php_blade(ctx):
    """Unescaped Blade output `{!! ... !!}` of user input (PHP).

    Blade escapes `{{ ... }}` automatically, but `{!! ... !!}` compiles
    to a raw echo, so any Laravel request data, superglobal, or variable
    tainted from one lands in the page unescaped. Literal HTML strings,
    the escaped `{{ ... }}` form, e()/htmlspecialchars()/htmlentities()
    wrappers, Blade comments, PHP comments, and @-escaped directives
    stay silent. A directive may span several lines; the finding is
    reported at the line where `{!!` opens.
    """
    out = []
    text = "\n".join(ctx.lines)
    # Regions where `{!!` is not a live Blade directive: PHP code spans
    # (which also cover PHP comments and strings), Blade comments, and
    # line-leading PHP-style comments.
    skip = []
    for m in re.finditer(r"<\?(?:php\b|=)(?:.*?\?>|.*\Z)", text,
                          re.S | re.I):
        skip.append((m.start(), m.end()))
    comment_start = None
    for m in re.finditer(r"\{\{--|--\}\}", text):
        if m.group() == "{{--":
            if comment_start is None:
                comment_start = m.start()
        elif comment_start is not None:
            skip.append((comment_start, m.end()))
            comment_start = None
    if comment_start is not None:
        skip.append((comment_start, len(text)))
    off = 0
    for line in ctx.lines:
        m = re.match(r"\s*(?://|#)", line)
        if m:
            skip.append((off + m.start(), off + len(line)))
        off += len(line) + 1
    for m in re.finditer(r"/\*.*?\*/", text, re.S):
        skip.append((m.start(), m.end()))

    blade_why = ("Blade escapes {{ ... }} automatically, but {!! ... !!} "
                 "compiles to a raw PHP echo, so user input written this "
                 "way reaches the browser unescaped: reflected/stored "
                 "XSS — the same hole as echo (XSS004) through the "
                 "template engine.")
    blade_fix = ("Use the escaped {{ ... }} form, or pass the value "
                 "through e() / htmlspecialchars() / htmlentities() "
                 "before echoing it raw.")
    for m in re.finditer(r"\{!!(.*?)!!\}", text, re.S):
        start = m.start()
        if start > 0 and text[start - 1] == "@":
            continue  # @{!! ... !!}: escaped literal for JS frameworks
        if any(s <= start < e for s, e in skip):
            continue
        expr = m.group(1).strip()
        if not expr:
            continue
        if _fixed_string_expression(expr, "php"):
            continue  # static HTML string: safe
        if _blade_escape_wrapped(expr):
            continue  # escaped first: safe
        lineno = text.count("\n", 0, start) + 1
        taint_var, taint_src = ctx.flow(expr, lineno)
        if not taint_var and not taint_src:
            src_match = None
            for pat in _BLADE_SOURCE_PATTERNS:
                src_match = re.search(pat, expr)
                if src_match:
                    break
            if src_match is None:
                continue
            taint_src = _source_call_text(expr, src_match)
        out.append(ctx.hit(
            "XSS005", "high",
            "Unescaped Blade output of user input ({!! !!})", lineno,
            blade_why, blade_fix,
            taint=_taint_note(taint_var, taint_src, "{!! !!}")))
    return out


def rule_XSS005(ctx):
    """Unescaped Blade output {!! ... !!} of user input (php);
    insertAdjacentHTML, Vue v-html, Angular bypassSecurityTrust* (js);
    template.HTML() on dynamic values, and text/template executed into
    an http.ResponseWriter (go); Markup() marking dynamic values as
    trusted HTML (py); raw() / .html_safe marking dynamic values as
    trusted HTML (rb); Html.Raw() rendering dynamic values without
    HTML encoding (cs, including .cshtml / .razor views); Blade {!! !!} unescaped
    output of user input (php)."""
    if ctx.lang == "php":
        return _xss005_php_blade(ctx)
    out = []
    if ctx.lang == "cs":
        cs_why = ("@Html.Raw(...) renders the value without HTML "
                  "encoding, switching off Razor's automatic escaping. "
                  "Anything user-controlled flowing into it is "
                  "stored/reflected XSS — the same hole as "
                  "template.HTML() in Go (XSS005) through a C# door.")
        cs_fix = ("Render the value with plain Razor interpolation "
                  "(@Model.Name) and let Razor escape it; only pass "
                  "strings you fully control to Html.Raw(), or encode "
                  "with HtmlEncoder.Default.Encode() first.")
        for i, line in enumerate(ctx.lines, 1):
            code = _code_line(line, "cs")
            for args in call_args_all(code, r"\bHtml\.Raw", lang="cs"):
                first = _first_arg(args).strip()
                if not first:
                    continue
                if is_single_string_literal(first):
                    continue  # static HTML string: safe
                if re.search(
                        r"\b(HtmlEncode|HtmlEncoder|Sanitize|"
                        r"GetSafeHtmlFragment)\b", first):
                    continue  # encoded / sanitized first: safe
                taint_var, taint_src = ctx.flow(first, i)
                out.append(ctx.hit(
                    "XSS005", "high",
                    "Dynamic content via Html.Raw (escaping bypass)", i,
                    cs_why, cs_fix,
                    taint=_taint_note(taint_var, taint_src, "Html.Raw")))
                break
        return out
    if ctx.lang == "py":
        py_why = ("Markup() marks a string as trusted HTML, switching "
                  "off Jinja2/MarkupSafe automatic escaping. Anything "
                  "user-controlled flowing into it is stored/reflected "
                  "XSS — the same hole as template.HTML() in Go "
                  "(XSS005) through a Python door.")
        py_fix = ("Pass the value to the template as plain data and "
                  "let Jinja2 escape it; only wrap strings you fully "
                  "control in Markup(), or escape() the value first.")
        for i, line in enumerate(ctx.lines, 1):
            cut = _py_comment_at(line)
            if cut is not None:
                line = line[:cut]  # a sink named only in a comment is inert
            fired = False
            for args in call_args_all(line, r"\bMarkup"):
                first = _first_arg(args).strip()
                if is_single_string_literal(first):
                    continue  # static HTML string: safe
                if re.match(r"(?:\w+\.)?escape\s*\(", first):
                    continue  # escaped first: safe
                taint_var, taint_src = ctx.flow(first, i)
                out.append(ctx.hit(
                    "XSS005", "high",
                    "Dynamic content via Markup (escaping bypass)", i,
                    py_why, py_fix,
                    taint=_taint_note(taint_var, taint_src, "Markup")))
                fired = True
                break
            if fired:
                continue
            # Markup("<b>{}</b>").format(user_input) — and the %-form:
            # a literal marked safe, then formatted/interpolated with
            # dynamic data. Only checked when a Markup( call is on the
            # line, so plain str.format / %-formatting stays silent.
            if not re.search(r"\bMarkup\s*\(", line):
                continue
            dyn = None
            for fmt_args in call_args_all(line, r"\.format"):
                for part in _split_top_level_args(fmt_args):
                    p = part.strip()
                    if p and not is_single_string_literal(p) \
                            and not re.match(r"(?:\w+\.)?escape\s*\(", p):
                        dyn = p
                        break
                if dyn is not None:
                    break
            if dyn is None and re.search(r"\bMarkup\s*\([^)]*\)\s*%",
                                         line):
                dyn = "% args"
            if dyn is not None:
                taint_var, taint_src = ctx.flow(dyn, i)
                out.append(ctx.hit(
                    "XSS005", "high",
                    "Markup string formatted with dynamic data "
                    "(escaping bypass)", i, py_why, py_fix,
                    taint=_taint_note(taint_var, taint_src,
                                      "Markup.format")))
        return out
    if ctx.lang == "rb":
        rb_why = ("raw() and .html_safe mark a string as trusted HTML, "
                  "switching off Rails' automatic escaping. Anything "
                  "user-controlled flowing into it is stored/reflected "
                  "XSS \u2014 the same hole as template.HTML() in Go "
                  "(XSS005) through a Rails door.")
        rb_fix = ("Render the value as plain data and let Rails escape "
                  "it; only mark strings you fully control as safe, "
                  "or sanitize() / escape() the value first.")

        def _rb_safe(expr):
            e = expr.strip()
            if _xss007_safe(e):
                return True
            return re.match(r"(?:\w+\.)?sanitize\s*\(", e) is not None

        def _rb_fire(i, expr, sink):
            taint_var, taint_src = ctx.flow(expr, i)
            out.append(ctx.hit(
                "XSS005", "high",
                f"Dynamic content via {sink} (escaping bypass)", i,
                rb_why, rb_fix,
                taint=_taint_note(taint_var, taint_src, sink)))

        # Masked lines keep executable interpolation visible but blank
        # plain string contents, so a sink named inside a string
        # literal stays silent (ERB segments are handled below).
        masked_lines = [_rb_mask_string_contents(_code_line(l, "rb"))
                        for l in ctx.lines]
        for i, line in enumerate(ctx.lines, 1):
            code = _code_line(line, "rb")
            fired = False
            for _m, args in _rb_call_args(ctx, i, r"\braw",
                                          masked_lines):
                first = _first_arg(args).strip()
                if not first or _rb_safe(first):
                    continue
                _rb_fire(i, first, "raw()")
                fired = True
                break
            if not fired:
                for m in re.finditer(r"\.html_safe\b", code):
                    recv = _xss007_receiver(code[:m.start()])
                    if not recv or _rb_safe(recv):
                        continue
                    _rb_fire(i, recv, "html_safe")
                    fired = True
                    break
            if fired:
                continue
            # ERB inside a Ruby string (render inline: "<%= raw(x) %>"):
            # the code line masks string contents, so check each ERB
            # output segment in the original line on its own.
            for seg in re.findall(r"<%[-=]?\s*(.*?)\s*-?%>", line):
                seg = seg.strip()
                if not seg or seg.startswith("#"):
                    continue
                hit = None
                mraw = re.search(r"\braw\s*(?:\((.*)\))?$", seg)
                if mraw and (mraw.group(1) is not None
                             or seg.startswith("raw ")):
                    expr = _first_arg(mraw.group(1) or seg[3:]).strip()
                    if expr and not _rb_safe(expr):
                        hit = (expr, "raw()")
                if hit is None and ".html_safe" in seg:
                    recv = _xss007_receiver(
                        seg[:seg.index(".html_safe")])
                    if recv and not _rb_safe(recv):
                        hit = (recv, "html_safe")
                if hit is not None:
                    _rb_fire(i, hit[0], hit[1])
                    break
        return out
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
    """jsonpickle.decode (py) / v8.deserialize (js) on dynamic data."""  # loophalt: skip=DESER002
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


def rule_DESER003(ctx):
    """Ruby Marshal.load / YAML.load / Oj.load on dynamic data."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        # Marshal.load / Marshal.restore: taint-aware, like the DESER001
        # PHP branch. Calls are collected on comment-stripped lines, so
        # a commented-out call never flags.
        for m, args in _rb_call_args(ctx, i, r"\bMarshal\.(load|restore)"):
            name = "Marshal." + m.group(1)
            first = _first_arg(args)
            # _is_constant_payload() does not know Ruby #{...}
            # interpolation, so check it first: "x#{y}" is dynamic.
            if not _rb_interp_present(first) \
                    and _is_constant_payload(first):
                continue  # Marshal.load on a constant string: inert
            taint_var, taint_src = ctx.flow(first, i)
            if taint_var or taint_src:
                out.append(ctx.hit(
                    "DESER003", "high",
                    f"{name} on user-controlled input", i,
                    f"{name} on attacker-controlled bytes is "
                    "arbitrary code execution — crafted marshal data "
                    "revives objects whose initialization runs code.",
                    "Never Marshal.load user input; use JSON, or sign "
                    "the payload (HMAC) and verify before loading.",
                    taint=_taint_note(taint_var, taint_src, name)))
            else:
                out.append(ctx.hit(
                    "DESER003", "medium",
                    f"{name} on dynamic data", i,
                    f"{name} on data of unknown origin is arbitrary "
                    "code execution if the data is ever attacker-"
                    "controlled.",
                    "Use JSON for untrusted data; never Marshal.load "
                    "anything you did not produce yourself."))
        # YAML.load without safe_load constructs arbitrary Ruby objects
        # from YAML tags — same hole as Python's YAML loader (DESER001).
        # Each call is checked on its own: a YAML.safe_load elsewhere
        # on the line must not hide an unsafe YAML.load.
        for m, args in _rb_call_args(ctx, i, r"\bYAML\.(safe_load|load)"):
            if m.group(1) == "safe_load":
                continue
            taint_var, taint_src = ctx.flow(args, i)
            out.append(ctx.hit(
                "DESER003", "high", "YAML.load without safe_load", i,
                "YAML.load with the default loader constructs arbitrary "
                "Ruby objects from YAML tags — code execution from a "
                "crafted document.",
                "Use YAML.safe_load(), or pass permitted_classes "
                "explicitly.",
                taint=_taint_note(taint_var, taint_src, "YAML.load")))
        # Oj.load / Oj.object_load in :auto / :object mode reconstructs
        # arbitrary Ruby objects from JSON ^# class tags — the same hole
        # as Marshal.load. :strict / :compat modes never instantiate
        # objects, and Oj.strict_load is always safe, so those stay
        # silent; a literal JSON string is inert.
        for m, args in _rb_call_args(
                ctx, i, r"\bOj\.(load|object_load|strict_load)"):
            name = "Oj." + m.group(1)
            if m.group(1) == "strict_load":
                continue
            if re.search(r"\bmode\s*:\s*:(strict|compat)\b", args):
                continue  # JSON-compatible modes never revive objects
            first = _first_arg(args)
            if not _rb_interp_present(first) \
                    and _is_constant_payload(first):
                continue  # Oj.load on a constant string: inert
            taint_var, taint_src = ctx.flow(first, i)
            if taint_var or taint_src:
                out.append(ctx.hit(
                    "DESER003", "high",
                    f"{name} on user-controlled input", i,
                    f"{name} in :auto / :object mode reconstructs "
                    "arbitrary Ruby objects from JSON ^# class tags — "
                    "crafted JSON becomes object instantiation.",
                    "Parse untrusted JSON with Oj.strict_load, or "
                    "Oj.load with mode: :strict / :compat.",
                    taint=_taint_note(taint_var, taint_src, name)))
            else:
                out.append(ctx.hit(
                    "DESER003", "medium",
                    f"{name} on dynamic data", i,
                    f"{name} in :auto / :object mode reconstructs "
                    "arbitrary Ruby objects from JSON ^# class tags — "
                    "code execution if the data is ever attacker-"
                    "controlled.",
                    "Parse untrusted JSON with Oj.strict_load, or "
                    "Oj.load with mode: :strict / :compat."))
    return out


def rule_DESER004(ctx):
    """C# unsafe deserializers on dynamic data (issue #505).

    BinaryFormatter, LosFormatter and SoapFormatter expose
    .Deserialize(); NetDataContractSerializer exposes .ReadObject().
    All four reconstruct arbitrary object graphs from untrusted
    input, so all four are DESER004 sinks.
    """
    out = []
    # Like DESER001's Java branch: the formatter type must be in the
    # file, then every sink call on it is a sink — the receiver
    # variable itself carries no type information here.
    sinks = {}  # method -> [types present in the file exposing it]
    for type_name, method in (("BinaryFormatter", "Deserialize"),
                              ("LosFormatter", "Deserialize"),
                              ("SoapFormatter", "Deserialize"),
                              ("NetDataContractSerializer", "ReadObject")):
        if any(type_name in l for l in ctx.lines):
            sinks.setdefault(method, []).append(type_name)
    if not sinks:
        return out
    # Receiver variables assigned one of the unsafe types, so a
    # finding can name the actual deserializer (`var soap = new
    # SoapFormatter(); soap.Deserialize(...)`) even when several
    # Deserialize types share the file.
    receivers = {}
    for l in ctx.lines:
        m = re.search(
            r"([A-Za-z_]\w*)\s*=\s*new\s+"
            r"(BinaryFormatter|LosFormatter|SoapFormatter"
            r"|NetDataContractSerializer)\s*\(", l)
        if m:
            receivers[m.group(1)] = m.group(2)
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "cs")
        for method, types in sinks.items():
            args = call_args(code, r"\." + method)
            if args is None:
                continue
            first = _first_arg(args).strip()
            if _is_constant_payload(first):
                continue  # constant payload: inert
            # Name the type spelled out on the line
            # (`new LosFormatter().Deserialize(...)`); otherwise fall
            # back to the only candidate, or a generic label when
            # several Deserialize types share the file and the
            # receiver variable carries no type.
            named = [t for t in types if t in code]
            recv = re.search(r"([A-Za-z_]\w*)\s*\.\s*" + method
                             + r"\s*\(", code)
            if named:
                label = named[0]
            elif recv and receivers.get(recv.group(1)) in types:
                label = receivers[recv.group(1)]
            elif len(types) == 1:
                label = types[0]
            else:
                label = "Unsafe deserializer"
            taint_var, taint_src = ctx.flow(first, i)
            if taint_var or taint_src:
                out.append(ctx.hit(
                    "DESER004", "high",
                    f"{label}.{method} on user-controlled input", i,
                    f"{label} deserialization of attacker-controlled "
                    "data is arbitrary code execution — a crafted "
                    "payload runs code during deserialization, before "
                    "validation can happen.",
                    f"Never deserialize untrusted data with {label}. "
                    "Use System.Text.Json or another safe format "
                    "instead.",
                    taint=_taint_note(taint_var, taint_src, method)))
            else:
                out.append(ctx.hit(
                    "DESER004", "medium",
                    f"{label}.{method} on dynamic data", i,
                    f"{label} deserialization of data of unknown "
                    "origin is arbitrary code execution if the data is "
                    "ever attacker-controlled.",
                    f"Never deserialize untrusted data with {label}. "
                    "Use System.Text.Json or another safe format "
                    "instead."))
    return out


def _rb_var_permitted(ctx, var, lineno, _depth=0):
    """True if `var` held a .permit(...) result at the sink line.

    Strong Parameters sanitize: a variable assigned from
    params.require(...).permit(...) — or a plain copy of one — is safe
    to pass to a model, even though the generic taint model marks it
    tainted (its origin mentions `params`). The most recent assignment
    before the sink decides; comparisons (==, !=, =~, =>) are not
    assignments and are skipped.
    """
    name = var.lstrip("@$")
    if _depth > 4:
        return False
    for j in range(lineno - 2, -1, -1):
        code = _code_line(ctx.lines[j], "rb")
        for stmt in _rb_statements(code):
            m = re.search(
                r"([@$]{0,2}[A-Za-z_]\w*)\s*(?:\|\|=|&&=|=)\s*(.+)", stmt)
            if not m or m.group(1).lstrip("@$") != name:
                continue
            before = stmt[m.start():]
            if re.match(r"[@$]{0,2}[A-Za-z_$\w]*\s*[=!<>]=\s*", before):
                continue  # ==, !=, <=, >= are comparisons, not assignments
            if re.match(r"[@$]{0,2}[A-Za-z_$\w]*\s*=\s*[~>]", before):
                continue  # =~ and => do not assign
            rhs = m.group(2)
            if ".permit(" in rhs:
                return True
            bare = re.fullmatch(
                r"\s*([@$]{0,2}[A-Za-z_]\w*)\s*;?\s*", rhs)
            if bare:
                return _rb_var_permitted(ctx, bare.group(1), j + 1,
                                         _depth + 1)
            return False
    return False


def _py_call_args_guarded(ctx, start_line, func_pat):
    """Yield (callee, args) for func_pat(...) calls starting on
    start_line, skipping matches inside string literals or comments.

    _iter_call_args collects a call across physical lines but scans
    the raw line, so a sink named only in a comment or a string would
    yield too; the comment-stripped line decides which matches are
    real, and the two finditer passes run in the same order, so the
    yielded argument lists zip onto the real matches.
    """
    line = ctx.lines[start_line - 1]
    code = _strip_line_comment(line, ("#",), "py")
    good = {m.start(): m.group(0)
            for m in re.finditer(func_pat + r"\s*\(", code)
            if not _in_string(code, m.start(), "py")}
    if not good:
        return
    raw = list(re.finditer(func_pat + r"\s*\(", line))
    args_list = list(_iter_call_args(ctx.lines, start_line, func_pat))
    for m, args in zip(raw, args_list):
        if m.start() in good:
            yield good[m.start()], args


def _go_call_args_guarded(ctx, start_line, func_pat):
    """Yield (callee, args) for func_pat(...) calls starting on
    start_line, skipping matches inside string literals or comments.

    The Go twin of _py_call_args_guarded: _code_line strips // comments
    (positions before the comment are unchanged, so the two finditer
    passes zip onto the same offsets) and _in_string covers string
    literals (and // comments) for the match start.
    """
    line = ctx.lines[start_line - 1]
    code = _code_line(line, "go")
    good = {m.start(): m.group(0)
            for m in re.finditer(func_pat + r"\s*\(", code)
            if not _in_string(code, m.start(), "go")}
    if not good:
        return
    raw = list(re.finditer(func_pat + r"\s*\(", line))
    args_list = list(_iter_call_args(ctx.lines, start_line, func_pat))
    for m, args in zip(raw, args_list):
        if m.start() in good:
            yield good[m.start()], args


# Go mass assignment (issue #714): a variable or declared type whose name
# marks a dedicated input struct — the DTO only carries the permitted
# fields, so binding into it is the safe shape.
_MASS001_GO_DTO_RE = re.compile(r"(?i)(?:request|dto|input|form|payload)")
# A request body as a json.NewDecoder argument (mirrors the Go taint
# source at TAINT_SOURCES["go"]).
_MASS001_GO_BODY_RE = r"(?:(?:r|req)\.Body|(?:c|ctx)\.Request\.Body)"


def _mass001_go_declared_type(ctx, var, upto):
    """Declared struct type of `var` from a `var x T` / `x := T{...}` /
    `x := new(T)` line before `upto` in the enclosing function, else
    None. A `var xs []T` slice has no single type and returns None."""
    start = 0
    for idx in range(upto - 2, -1, -1):
        if _GO_FUNC_START_RE.match(_code_line(ctx.lines[idx], "go")):
            start = idx + 1
            break
    found = None
    name = re.escape(var)
    for idx in range(start, upto - 1):
        code = _code_line(ctx.lines[idx], "go")
        m = re.search(r"\bvar\s+" + name + r"\s+\*?\s*([A-Za-z_][\w.]*)",  # loophalt: skip=REDOS002
                      code)
        if m:
            found = m.group(1)
            continue
        m = re.search(r"\b" + name + r"\s*:=\s*&?\s*([A-Za-z_][\w.]*)\s*\{",  # loophalt: skip=REDOS002
                      code)
        if m:
            found = m.group(1)
            continue
        m = re.search(r"\b" + name + r"\s*:=\s*new\s*\(\s*([A-Za-z_][\w.]*)",  # loophalt: skip=REDOS002
                      code)
        if m:
            found = m.group(1)
    return found


def _mass001_go_body_bytes(ctx, expr, lineno):
    """True if `expr` is request-body bytes: tainted via ctx.flow, or a
    variable assigned from a request-body read. ctx.flow does not
    resolve multi-value assignments (body, _ := io.ReadAll(r.Body)),
    so the enclosing function is scanned directly for an assignment of
    the variable from a `.Body` read as a fallback."""
    taint_var, taint_src = ctx.flow(expr, lineno)
    if taint_var or taint_src:
        return True
    bare = re.fullmatch(r"\s*([A-Za-z_]\w*)\s*", expr)
    if not bare:
        return False
    var = bare.group(1)
    start = 0
    for idx in range(lineno - 2, -1, -1):
        if _GO_FUNC_START_RE.match(_code_line(ctx.lines[idx], "go")):
            start = idx + 1
            break
    for idx in range(start, lineno - 1):
        code = _code_line(ctx.lines[idx], "go")
        if (re.search(r"\b" + re.escape(var) + r"\s*[,=:]", code)
                and ".Body" in code):
            return True
    return False



# Rust mass assignment (issue #915): same DTO naming bar as the Go
# port — a dedicated request/DTO/input/form/payload type only carries
# the permitted fields, so binding into it is the safe shape.
_MASS001_RS_DTO_RE = re.compile(r"(?i)(?:request|dto|input|form|payload)")
# Persistence sinks for a bound model: repository/collection calls
# taking the value, a method on the value itself (SeaORM
# `model.insert(&db)`), and diesel's `.values(&model)`.
_MASS001_RS_PERSIST = (
    r"(?:insert_one|insert_many|insert|save|update_one|update_many|"
    r"update|replace_one|create|upsert|persist|store|add|values)")


def _mass001_rs_deny_unknown(ctx, typename):
    """True if `struct <typename>` in this file carries
    #[serde(deny_unknown_fields)] — unknown JSON fields are then
    rejected instead of filling model attributes."""
    pat = re.compile(r"\bstruct\s+" + re.escape(typename) + r"\b")
    for idx, line in enumerate(ctx.lines):
        if pat.search(_code_line(line, "rs")):
            window = "\n".join(ctx.lines[max(0, idx - 5):idx + 1])
            if "deny_unknown_fields" in window:
                return True
    return False


def _mass001_rs_persisted(ctx, var, start_line):
    """True if `var` (or a plain alias of it) is persisted in the
    enclosing function: passed to an insert/save/update-style call,
    or such a method is called on it. Scanning stops at the next
    function declaration so a same-named variable elsewhere in the
    file cannot incriminate this binding."""
    end = len(ctx.lines)
    for idx in range(start_line, len(ctx.lines)):
        if _FUNC_DECL["rs"].match(_code_line(ctx.lines[idx], "rs")):
            end = idx
            break
    text = "\n".join(_code_line(ctx.lines[idx], "rs")
                      for idx in range(start_line - 1, end))
    names = {var}
    # Plain aliases only: `let u = user;`, `let u = &user;`,
    # `let u = user.clone();`, `let u = payload.0;`,
    # `let u = payload.into_inner();`, struct-update `..user`.
    # An explicit field-by-field rebuild is the safe shape and does
    # not alias.
    for m in re.finditer(
            r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=;]+)?=\s*"
            r"(?:&\s*)?(" + "|".join(sorted(names)) + r")"
            r"(?:\s*\.\s*(?:0|clone\s*\(\s*\)|into_inner\s*\(\s*\)))?"
            r"\s*;", text):
        names.add(m.group(1))
    for m in re.finditer(
            r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=;]+)?="
            r"[^;]*\.\.\s*(" + "|".join(sorted(names)) + r")\b", text):
        names.add(m.group(1))
    for name in names:
        esc = re.escape(name)
        if re.search(r"\b" + esc + r"\s*\.\s*"  # loophalt: skip=REDOS002
                     + _MASS001_RS_PERSIST + r"\s*\(", text):
            return True
        if re.search(r"\." + _MASS001_RS_PERSIST  # loophalt: skip=REDOS002
                     + r"\s*\([^;]{0,300}?\b" + esc + r"\b", text,
                     re.S):
            return True
        if re.search(r"::" + _MASS001_RS_PERSIST  # loophalt: skip=REDOS002
                     + r"\s*\([^;]{0,300}?\b" + esc + r"\b", text,
                     re.S):
            return True
    return False


def rule_MASS001(ctx):
    """Rails mass assignment — model construction/update with raw params."""
    out = []
    if ctx.lang == "rs":
        # Rust (issue #915): axum `Json(user): Json<User>` / actix
        # `web::Json<User>` binds the whole request body into the
        # type — if that type is the DB model and the value is then
        # persisted (insert/save/update/...), serde has filled every
        # field present in the JSON, including ones the form never
        # offered (`is_admin`, `balance`). The same holds for
        # `serde_json::from_str/from_value/...` of the body into a
        # model type. Heuristic, matching the Go port's precision
        # bar: the bound type must not be DTO-named
        # (request/dto/input/form/payload — a dedicated
        # `CreateUserRequest` mapped field-by-field stays silent),
        # a `#[serde(deny_unknown_fields)]` struct definition in
        # the file stays silent, and the bound value must actually
        # reach a persistence call in the same function — merely
        # reading fields off it is not mass assignment. A binding
        # named only in a comment or a string stays silent.
        code_lines = [_code_line(line, "rs") for line in ctx.lines]
        text = "\n".join(code_lines)
        starts = []
        pos = 0
        for line in code_lines:
            starts.append(pos)
            pos += len(line) + 1

        def line_of(offset):
            lo, hi = 0, len(starts) - 1
            while lo < hi:
                mid = (lo + hi + 1) // 2
                if starts[mid] <= offset:
                    lo = mid
                else:
                    hi = mid - 1
            return lo + 1

        bindings = []  # (line, var, typename, sink)
        # Destructured extractor parameter — this shape only occurs
        # as a handler parameter pattern.
        for m in re.finditer(
                r"(?:web::|axum::)?Json\s*\(\s*(?:mut\s+)?"
                r"([A-Za-z_]\w*)\s*\)\s*:\s*"
                r"(?:web::|axum::)?Json\s*<\s*([\w:]+)\s*>", text):
            bindings.append((m.start(), m.group(1), m.group(2), "Json"))
        # Named extractor parameter, only inside a fn parameter list
        # (a `let x: Json<User>` annotation or a `-> Json<User>`
        # return type is not a body binding).
        for fm in re.finditer(r"\bfn\s+[A-Za-z_]\w*\s*(?:<[^>]*>)?\s*\(",
                              text):
            depth, j = 1, fm.end()
            while j < len(text) and depth:
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    depth -= 1
                j += 1
            params = text[fm.end():j - 1]
            for m in re.finditer(
                    r"\b([A-Za-z_]\w*)\s*:\s*"
                    r"(?:web::|axum::)?Json\s*<\s*([\w:]+)\s*>",
                    params):
                bindings.append((fm.end() + m.start(), m.group(1),
                                 m.group(2), "Json"))
        # serde_json::from_* of the body into a named model type,
        # via a let annotation or a turbofish.
        for m in re.finditer(
                r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)"
                r"(?:\s*:\s*([\w:]+))?\s*=\s*"
                r"(?:serde_json::)?from_(?:str|value|slice|reader)"
                r"(?:\s*::<\s*([\w:]+)\s*>)?\s*\(([^;]*?)\)",
                text, re.S):
            typename = m.group(3) or m.group(2)
            if not typename:
                continue
            # A body-ish word inside a string literal
            # (include_str!("config.json")) is not the request body.
            arg = re.sub(r'"(?:\\.|[^"\\])*"', '""', m.group(4))
            if not re.search(
                    r"\b(?:body|payload|request|req|input|data|value|"
                    r"json|bytes)\b", arg):
                taint_var, taint_src = ctx.flow(
                    arg.strip().lstrip("&"), line_of(m.start()))
                if not (taint_var or taint_src):
                    continue
            bindings.append((m.start(), m.group(1), typename,
                             "serde_json::from_*"))
        seen = set()
        for offset, var, typename, sink in bindings:
            typename = typename.split("::")[-1]
            i = line_of(offset)
            if (i, var) in seen:
                continue
            seen.add((i, var))
            if _in_string(code_lines[i - 1],
                          offset - starts[i - 1], "rs"):
                continue
            if _MASS001_RS_DTO_RE.search(typename):
                continue
            if _mass001_rs_deny_unknown(ctx, typename):
                continue
            if not _mass001_rs_persisted(ctx, var, i):
                continue
            out.append(ctx.hit(
                "MASS001", "high",
                "Request body bound straight into a DB model", i,
                "Json<T> / serde_json deserialization fills every "
                "field present in the request body — if T is the DB "
                "model and the value is persisted as-is, an attacker "
                "sets any attribute the model accepts, including "
                "admin flags, by adding it to the JSON.",
                "Bind into a dedicated request DTO carrying only "
                "the permitted fields — Json<CreateUserRequest> — "
                "then copy those fields onto the model explicitly, "
                "never persist the bound model directly.",
                taint=_taint_note(None, "request body", sink)))
        return out
    if ctx.lang == "py":
        # Python (issue #364): Django / Flask / SQLAlchemy mass
        # assignment — Model(**request.<source>),
        # Model.objects.create(**request.<source>) and
        # model.update(request.<source>). Only a **-spread of raw
        # request data (or a tainted variable holding it) is mass
        # assignment: explicit-field construction
        # (User(name=request.form["name"])) picks the attributes
        # itself, and validated forms (form.save()) never reach a
        # model constructor. A mapping literal with explicit keys is
        # the same safe shape, so **{...} and .update({...}) stay
        # silent, as do a sink-shaped call in a comment or a string.
        for i, line in enumerate(ctx.lines, 1):
            for callee, args in _py_call_args_guarded(
                    ctx, i, r"(?:\b[A-Z][A-Za-z0-9_]*|\.create)"):
                for part in _split_top_level_args(args):
                    part = part.strip()
                    if not part.startswith("**"):
                        continue
                    spread = part[2:].strip()
                    if spread.startswith("{"):
                        continue  # **{...}: explicit keys
                    taint_var, taint_src = ctx.flow(spread, i)
                    if not (taint_var or taint_src):
                        continue
                    out.append(ctx.hit(
                        "MASS001", "high",
                        "Mass assignment with raw request data", i,
                        "Passing raw request data straight to a model "
                        "lets an attacker set any attribute the model "
                        "accepts — including admin flags — by adding it "
                        "to the request. Django and Flask have no "
                        "Strong Parameters equivalent, so the model "
                        "takes every submitted field.",
                        "Build the model from an explicit allowlist of "
                        "fields — User(name=request.POST['name']) — or "
                        "pass a Django form's cleaned_data / a DRF "
                        "serializer's validated_data, never "
                        "request.POST / request.form / request.data / "
                        "request.json wholesale.",
                        taint=_taint_note(
                            taint_var, taint_src,
                            callee.rstrip("(").strip().lstrip("."))))
                    break  # one finding per call
            for _callee, args in _py_call_args_guarded(
                    ctx, i, r"\.update"):
                first = _first_arg(args).strip()
                if first.startswith("{"):
                    continue  # .update({...}): explicit keys
                if first.startswith("**"):
                    spread = first[2:].strip()
                    if spread.startswith("{"):
                        continue
                    taint_var, taint_src = ctx.flow(spread, i)
                else:
                    taint_var, taint_src = ctx.flow(first, i)
                if not (taint_var or taint_src):
                    continue
                out.append(ctx.hit(
                    "MASS001", "high",
                    "Mass assignment with raw request data", i,
                    "Passing raw request data straight to a model "
                    "lets an attacker set any attribute the model "
                    "accepts — including admin flags — by adding it "
                    "to the request. Django and Flask have no "
                    "Strong Parameters equivalent, so the model "
                    "takes every submitted field.",
                    "Build the model from an explicit allowlist of "
                    "fields — User(name=request.POST['name']) — or "
                    "pass a Django form's cleaned_data / a DRF "
                    "serializer's validated_data, never "
                    "request.POST / request.form / request.data / "
                    "request.json wholesale.",
                    taint=_taint_note(taint_var, taint_src, "update")))
        return out
    if ctx.lang == "go":
        # Go (issue #714): gin ShouldBindJSON / Bind / ShouldBind and
        # json.NewDecoder(...).Decode / json.Unmarshal bind the whole
        # request body into a struct — if that struct is the GORM/DB
        # model, an attacker sets any field (e.g. "is_admin": true) by
        # adding it to the JSON. Go has no Strong Parameters equivalent,
        # so the model takes every submitted field. Binding into a
        # dedicated DTO/request struct (CreateUserRequest, ...Input,
        # ...Form, ...Payload — by variable or declared-type name)
        # stays silent: the DTO only carries the permitted fields and
        # the handler copies those onto the model. A decoder held in a
        # variable (dec := json.NewDecoder(r.Body)) counts the same as
        # the inline chain, and a sink named only in a comment or a
        # string stays silent.
        dec_vars = set()
        for line in ctx.lines:
            code = _code_line(line, "go")
            for m in re.finditer(
                    r"(?<![A-Za-z0-9_])(\w+)\s*(?::=|=)\s*json\.NewDecoder\s*\(\s*"
                    + _MASS001_GO_BODY_RE + r"\s*\)", code):
                if not _in_string(code, m.start(), "go"):
                    dec_vars.add(m.group(1))
        call_pat = (
            r"(?<![A-Za-z0-9_])(?:c|ctx)\.(?:ShouldBindJSON|ShouldBind|Bind)"
            r"|json\.NewDecoder\s*\(\s*" + _MASS001_GO_BODY_RE + r"\s*\)\s*\.Decode"
            r"|(?<![A-Za-z0-9_:])json\.Unmarshal")
        if dec_vars:
            call_pat += (r"|(?<![A-Za-z0-9_])(?:"
                         + "|".join(sorted(dec_vars)) + r")\.Decode")
        call_pat = "(?:" + call_pat + ")"
        for i, line in enumerate(ctx.lines, 1):
            for callee, args in _go_call_args_guarded(ctx, i, call_pat):
                is_unmarshal = "Unmarshal" in callee
                parts = _split_top_level_args(args)
                if is_unmarshal and len(parts) < 2:
                    continue
                if not parts:
                    continue
                data_arg = parts[0].strip() if is_unmarshal else None
                target_arg = (parts[1].strip() if is_unmarshal
                              else parts[0].strip())
                m = re.match(r"&\s*([A-Za-z_]\w*)", target_arg)
                if not m:
                    continue  # binding needs a pointer target
                var = m.group(1)
                if _MASS001_GO_DTO_RE.search(var):
                    continue
                dtype = _mass001_go_declared_type(ctx, var, i)
                if dtype and _MASS001_GO_DTO_RE.search(dtype):
                    continue
                if is_unmarshal and not _mass001_go_body_bytes(
                        ctx, data_arg, i):
                    continue
                sink_m = re.search(r"\.(\w+)\s*\($", callee)
                sink = sink_m.group(1) if sink_m else callee
                out.append(ctx.hit(
                    "MASS001", "high",
                    "Request body bound straight into a DB model", i,
                    "ShouldBindJSON / Bind / json.Decode / json.Unmarshal "
                    "decodes every JSON field of the request into the "
                    "struct — if that struct is the GORM/DB model, an "
                    "attacker sets any attribute the model accepts, "
                    "including admin flags, by adding it to the request. "
                    "Go has no Strong Parameters equivalent, so the model "
                    "takes every submitted field.",
                    "Bind into a dedicated input struct carrying only the "
                    "permitted fields — var req CreateUserRequest; "
                    "c.ShouldBindJSON(&req) — then copy those fields onto "
                    "the model, never bind the request body straight into "
                    "the model.",
                    taint=_taint_note(None, "request body", sink)))
        return out
    for i, line in enumerate(ctx.lines, 1):
        for m, args in _rb_call_args(
                ctx, i,
                r"\.(?:new|create|update|assign_attributes|"
                r"update_attributes)!?(?![\w])"):
            first = _first_arg(args).strip()
            if not first:
                continue
            # Strong Parameters inline: params[:user].permit(...) stays silent.
            if ".permit(" in args:
                continue
            # The argument must BE raw params (or a tainted variable
            # derived from it): a hash literal with explicit keys
            # (User.new(name: params[:name])) chooses the attributes
            # itself and is not mass assignment.
            bare = re.fullmatch(r"[@$]{0,2}[A-Za-z_]\w*", first)
            if bare:
                taint_var, taint_src = ctx.flow(first, i)
                if not (taint_var or taint_src):
                    continue
                if taint_var and _rb_var_permitted(ctx, taint_var, i):
                    continue
            elif re.match(r"(?:\bparams\b|request\.(?:params|body)\b|"
                          r"\bcookies\b)", first):
                taint_var, taint_src = ctx.flow(first, i)
                if not (taint_var or taint_src):
                    continue
            else:
                continue
            out.append(ctx.hit(
                "MASS001", "high",
                "Rails mass assignment with unpermitted params", i,
                "Passing raw request params straight to a model lets an "
                "attacker set any attribute the model accepts — including "
                "admin flags — by adding it to the request (CVE-2012-2660 "
                "was this bug in Rails itself).",
                "Use Strong Parameters: pass only "
                "params.require(:user).permit(:name, :email) to the model — "
                "never raw params or a params sub-hash.",
                taint=_taint_note(
                    taint_var, taint_src,
                    re.search(r"\.(\w+)", m.group(0)).group(1))))
    return out


# ---------------------------------------------------------------------------
# XSS006 — Python template escaping bypasses (mark_safe / Markup / |safe /
# autoescape off)
# ---------------------------------------------------------------------------

_XSS006_WHY = ("mark_safe() / Markup() mark a string as trusted HTML, "
               "switching off Django / Jinja2 / Flask automatic escaping. "
               "Anything user-controlled flowing into them is "
               "stored/reflected XSS — the same hole as innerHTML (XSS001) "
               "through a Python door.")
_XSS006_FIX = ("Pass the value to the template as plain data and let the "
               "engine escape it; only wrap strings you fully control in "
               "mark_safe() / Markup(), or escape first with escape() / "
               "html.escape().")
_XSS006_SAFE_WHY = ("The |safe filter tells Jinja2 / Django to skip "
                    "escaping for this value, so anything user-controlled "
                    "in the filtered expression reaches the page raw: "
                    "stored/reflected XSS.")
_XSS006_SAFE_FIX = ("Drop the |safe filter and let the template engine "
                    "escape the value; if HTML is unavoidable, sanitize "
                    "it first (e.g. bleach) and only then mark it safe.")
_XSS006_AUTO_WHY = ("autoescape=False turns off Jinja2's automatic HTML "  # loophalt: skip=XSS006
                    "escaping for the whole environment, so every value "
                    "rendered through it reaches the page raw — one "
                    "forgotten escape anywhere is stored/reflected XSS.")
_XSS006_AUTO_FIX = ("Leave autoescaping on (the default); only disable it "
                    "for templates that render plain text, never HTML.")


def rule_XSS006(ctx):
    """mark_safe() / Markup() on dynamic values, Jinja |safe on dynamic
    expressions, and Jinja autoescape disabled (py)."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        # mark_safe(...) / Markup(...): flag anything that is not a  # loophalt: skip=XSS006
        # static string literal. A tainted argument is the clearest
        # case, but the bypass itself is the hole — a non-literal
        # variable, concatenation, %-formatting or f-string is just
        # as injectable, mirroring how XSS005 treats Go template.HTML.
        # escape()-wrapped values are the safe idiom and stay silent.
        for func in (r"\bmark_safe", r"\bMarkup"):
            args = call_args(line, func)
            if args is None:
                continue
            first = _first_arg(args).strip()
            if not first:
                continue
            lit = re.sub(r"^[rRbBuU]{1,2}(?=[\"'])", "", first)
            if is_single_string_literal(lit):
                continue  # static HTML string: safe
            if re.search(r"\bescape\s*\(", first):
                continue  # escape()-wrapped: the safe idiom
            taint_var, taint_src = ctx.flow(first, i)
            out.append(ctx.hit(
                "XSS006", "high",
                "Template escaping bypass via mark_safe() / Markup()", i,
                _XSS006_WHY, _XSS006_FIX,
                taint=_taint_note(taint_var, taint_src, "mark_safe")))
            break
        # Jinja/Django |safe inside a template string: flag when the
        # filtered expression is not a literal — {{ name|safe }} renders  # loophalt: skip=XSS006
        # the value raw. (Only template expressions are matched, so a
        # stray "|safe" in other code stays silent.)
        for m in re.finditer(r"\{\{([^{}]*?)\|\s*safe\b", line):
            expr = m.group(1).strip()
            if is_single_string_literal(expr):
                continue  # literal filtered value: safe
            taint_var, taint_src = ctx.flow(expr, i)
            out.append(ctx.hit(
                "XSS006", "high",
                "Jinja |safe filter disables escaping", i,
                _XSS006_SAFE_WHY, _XSS006_SAFE_FIX,
                taint=_taint_note(taint_var, taint_src, "|safe")))
        # autoescape=False in a Jinja Environment: a medium heuristic  # loophalt: skip=XSS006
        # even without visible data flow — the whole environment stops
        # escaping.
        if re.search(r"\bautoescape\s*=\s*False\b", line):
            out.append(ctx.hit(
                "XSS006", "medium", "Jinja autoescape disabled", i,
                _XSS006_AUTO_WHY, _XSS006_AUTO_FIX))
    return out


# ---------------------------------------------------------------------------
# Competitor-study wave (2026-11-30): provider token formats, placeholder
# filtering and five Bandit/Gosec idiom rules the top scanners ship and
# Loophalt lacked. See loophalt-bench/competitor-study-2026-11-30.md.
# ---------------------------------------------------------------------------

# Well-known provider token formats (Gitleaks-style). A string matching
# one of these shapes IS a credential regardless of the variable name,
# which is exactly the gap SEC001 (name-based) cannot cover.
_PROVIDER_TOKEN_RES = [
    r"ghp_[A-Za-z0-9]{36}",                      # GitHub personal token
    r"gho_[A-Za-z0-9]{36}",                      # GitHub OAuth token
    r"ghu_[A-Za-z0-9]{36}",                      # GitHub user-to-server
    r"ghs_[A-Za-z0-9]{36}",                      # GitHub server-to-server
    r"ghr_[A-Za-z0-9]{36}",                      # GitHub refresh token
    r"github_pat_[A-Za-z0-9_]{22,}",             # GitHub fine-grained PAT
    r"glpat-[A-Za-z0-9_-]{20}",                  # GitLab PAT
    r"sk_live_[A-Za-z0-9]{16,}",                 # Stripe live secret
    r"rk_live_[A-Za-z0-9]{16,}",                 # Stripe restricted key
    r"xox[baprs]-[A-Za-z0-9-]{10,}",             # Slack tokens
    r"AIza[A-Za-z0-9_-]{35}",                    # Google API key
    r"(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://"  # DB URI
    r"[^\s:'\"@]+:[^\s:'\"@]+@[^\s/'\"]+",       #   with embedded password
]


_PROVIDER_TOKEN_PATTERN = r"(?:%s)" % "|".join(_PROVIDER_TOKEN_RES)
_PROVIDER_TOKEN_RE = re.compile(_PROVIDER_TOKEN_PATTERN)
_SEC006_PATS = {lang: [_PROVIDER_TOKEN_RE]
        for lang in ("js", "py", "go", "php", "rb", "cs", "rs",
                     "tf", "yaml", "docker")}


def rule_SEC006(ctx):
    """Provider token / credential in a known leaked format."""
    pat = _PROVIDER_TOKEN_PATTERN
    pats = _SEC006_PATS

    def exclude(line):
        # Documentation placeholders are the top false-positive source
        # for format-based secret rules (Gitleaks' best-known weakness);
        # reuse the shared placeholder filter on the matched token.
        for m in re.finditer(pat, line):
            if not PLACEHOLDER_RE.search(m.group(0)):
                return False
        return True

    return regex_rule(
        ctx, "SEC006", "critical",
        "Credential in a known provider token format", pats,
        "This string matches the exact format of a live provider "
        "credential (GitHub, GitLab, Stripe, Slack, Google or a database "
        "URI with an embedded password). Format alone is enough: anyone "
        "who can read this file can use the credential.",
        "Revoke the credential at the provider NOW (deleting the line "
        "does not un-leak it), then load it from an environment variable "
        "or a secrets manager.",
        exclude=exclude)


# Query-string parameter names that carry a credential. A URL such as
# https://api.example.com/data?api_key=<value> puts the credential in
# server access logs, browser history, Referer headers and shared links
# (CWE-598). The name set is _LOG_SENSITIVE plus the SEC001 key/token
# variants, anchored to a `?`/`&` and a `=` so `?page=` / `?q=` stay
# silent.
_SEC007_PARAM_NAMES = (
    r"(password|passwd|pwd|token|secret|api[_-]?key|apikey|"
    r"api[_-]?secret|auth[_-]?token|access[_-]?token|secret[_-]?key|"
    r"client[_-]?secret|authorization|credential|private[_-]?key)")
_SEC007_PARAM = re.compile(  # loophalt: skip=SEC005
    r"(?i)[?&]" + _SEC007_PARAM_NAMES + "=")
# A bare query string assigned to req.URL.RawQuery (Go, issue #717)
# carries no leading `?`, so the first parameter is anchored to the
# start of the string / a quote instead.
_SEC007_PARAM_BARE = re.compile(  # loophalt: skip=SEC005
    r"(?i)(?:^|[?&\"'])" + _SEC007_PARAM_NAMES + "=")

# Outbound HTTP client calls (the SSRF001 sink shapes; py + js from
# issue #571, go from issue #717, rb from issue #719 — php/cs/rs are
# follow-ups). Each sink carries the index of its URL argument: Go's
# http.NewRequest(method, url, body) and
# http.NewRequestWithContext(ctx, method, url, body) put the URL
# second / third, everything else first. Ruby mirrors the SSRF001
# Ruby list, minus URI.parse, which only builds a URI; its patterns
# carry no trailing paren: _rb_call_args adds it for parenthesised
# calls and also yields command-style calls. The legacy `request(`
# shape is left out: its SSRF001 pattern only matches when the URL
# literal starts with http, which the param check below does not need.
_SEC007_SINKS = {
    "py": [(r"requests\.(get|post|put|delete|request)\s*\(", 0),
           (r"httpx\.(get|post|put|delete|request|stream)\s*\(", 0),
           (r"urllib\.request\.urlopen\s*\(", 0)],
    "js": [(r"(?<![\w.])fetch\s*\(", 0),
           (r"axios\.(get|post|request)\s*\(", 0),
           (r"(?<![\w.])https?\.(get|request)\s*\(", 0)],
    "go": [(r"http\.(Get|Post|PostForm|Head)\s*\(", 0),
           (r"http\.NewRequest\s*\(", 1),
           (r"http\.NewRequestWithContext\s*\(", 2)],
    "rb": [(r"Net::HTTP\.(get|post|put|delete|head|request)", 0),
           (r"URI\.open", 0),
           (r"HTTParty\.(get|post|put|delete|patch|head)", 0),
           (r"RestClient\.(get|post|put|delete|patch)", 0),
           (r"Faraday\.(get|post|put|delete|patch)", 0)],
    # C# HttpClient methods take the URL first, except
    # new HttpRequestMessage(method, url) (second) and SendAsync,
    # whose message variable resolves via _sec007_url_expr.
    "cs": [(r"\.(GetAsync|PostAsync|SendAsync|GetStringAsync)\s*\(", 0),
           (r"new\s+HttpRequestMessage\s*\(", 1)],
}


def _sec007_url_expr(lines, sink_lineno, sink_prefix, url_arg):
    """URL expression behind a client call's first argument.

    A literal / concatenated / interpolated URL is returned as-is. A
    bare variable is resolved to its most recent assignment before the
    sink line (the sink line's own prefix is checked first, so
    `url = "..."; requests.get(url)` on one line works), so a URL
    built in a variable is still caught. Returns None when the
    argument is not a resolvable URL expression. The backward search
    is capped at 50 lines: the URL is virtually always built just
    above the call, and an unbounded scan would be quadratic on
    files full of client calls.
    """
    expr = url_arg.strip()
    if not expr:
        return None
    # Ruby Net::HTTP takes a URI object: Net::HTTP.get(URI(url)).
    # Unwrap URI(...) / URI.parse(...) so a variable URL behind the
    # wrapper resolves like a bare variable argument.
    m_uri = re.fullmatch(r"URI(?:\.parse)?\s*\((.*)\)", expr, re.S)
    if m_uri:
        expr = m_uri.group(1).strip()
    if _SEC007_PARAM.search(expr):
        return expr
    m = re.fullmatch(r"@{0,2}[A-Za-z_$][\w$.]*", expr)
    if not m:
        return None
    var = m.group(0)
    assign = re.compile(
        r"(?:^|[;{])\s*(?:const\s+|let\s+|var\s+)?"
        + re.escape(var)
        # Go multi-value assignment (``req, err := http.NewRequest``)
        # and the ``:=`` declare-and-assign form (issue #717).
        + r"(?:\s*,\s*[A-Za-z_]\w*)*\s*(?::=|\+?=)(?!=)\s*(.+)$")
    candidates = [sink_prefix]
    candidates.extend(reversed(lines[max(0, sink_lineno - 51):
                                     sink_lineno - 1]))
    for line in candidates:
        am = assign.search(line)
        if am:
            return am.group(1)
    return None


def rule_SEC007(ctx):
    """Credential sent in a URL query string (fixes #571, #717, #719)."""
    if ctx.lang not in _SEC007_SINKS:
        return []
    pats = list(_SEC007_SINKS[ctx.lang])
    if ctx.lang == "go" and any('"net/http"' in l for l in ctx.lines):
        # http.Client method sinks, gated on the net/http import like
        # SSRF001 so a generic client.Get elsewhere is not matched.
        # \b so selector receivers (s.client.Get) match too; the
        # package-level http.Get is already a sink above and the loop
        # reports one finding per line.
        pats.append((r"\b(client|http)\.(Get|Post|Do)\s*\(", 0))
    out = []
    for i, raw_line in enumerate(ctx.lines, 1):
        # A Go sink named only in a comment must stay silent; the
        # stripper is string-aware, so https:// in a URL survives.
        line = _code_line(raw_line, ctx.lang) if ctx.lang == "go" \
            else raw_line
        for pat, url_index in pats:
            if ctx.lang == "rb":
                # Ruby-aware collection: comment-stripped lines (a
                # commented-out call never fires), parenthesised
                # calls across lines, and command-style calls
                # without parens.
                calls = list(_rb_call_args(ctx, i, pat))
                if not calls:
                    continue
                m, args = calls[0]
                fname = m.group(0)
                code_lines = ctx._rb_code_lines
                prefix = code_lines[i - 1][:m.start()]
            else:
                m = re.search(pat, line)
                if not m:
                    continue
                fname = re.sub(r"\s*\($", "", m.group(0))
                args = call_args(line, re.escape(fname), lang=ctx.lang)
                if args is None:
                    continue
                code_lines = ctx.lines
                prefix = line[:m.start()]
            parts = _split_top_level_args(args)
            if len(parts) <= url_index:
                continue
            url_expr = _sec007_url_expr(
                code_lines, i, prefix, parts[url_index])
            pm = _SEC007_PARAM.search(url_expr) if url_expr else None
            if fname.endswith(".Do"):
                # client.Do(req): the credential is in the request
                # the variable was built from. When that construction
                # is a NewRequest call it was already flagged on its
                # own line, so do not report the same credential
                # twice; a RawQuery assigned after construction is
                # only visible here, so check it before giving up.
                if pm and url_expr and "NewRequest" in url_expr:
                    continue
                if not pm:
                    var = parts[url_index].strip()
                    if re.fullmatch(r"[A-Za-z_]\w*", var):
                        raw = re.compile(
                            r"\b" + re.escape(var)
                            + r"\.URL\.RawQuery\s*\+?=\s*(.+)$")
                        for prev in reversed(
                                ctx.lines[max(0, i - 51):i - 1]):
                            rm = raw.search(prev)
                            if rm:
                                pm = _SEC007_PARAM_BARE.search(
                                    rm.group(1))
                                break
            if not pm:
                continue
            taint_var, taint_src = ctx.flow(args, i)
            out.append(ctx.hit(
                "SEC007", "medium",
                f"Credential in URL query string (?{pm.group(1)}=)", i,
                "URLs are copied into server access logs, browser "
                "history, Referer headers and shared links — a "
                "credential in the query string is exposed to anyone "
                "who can read those.",
                "Move the credential out of the URL: send it in an "
                "Authorization header (or a POST body) instead.",
                taint=_taint_note(taint_var, taint_src, fname + "()")))
            break
    return out


_PERM001_PATS = {
    "py": [re.compile(r"\bos\.chmod\s*\([^)]*0o?(?:777|666)\b"),
           re.compile(r"\bchmod\s*\([^)]*0o?(?:777|666)\b")],
    "js": [re.compile(r"\bchmod(?:Sync)?\s*\([^)]*0o?(?:777|666)\b")],
    "go": [re.compile(r"\b(?:os\.Chmod|os\.WriteFile|os\.MkdirAll|ioutil\.WriteFile)"
           r"\s*\([^)]*0?(?:777|666)\b")],
    "php": [re.compile(r"\bchmod\s*\([^)]*0?(?:777|666)\b")],
    "rb": [re.compile(r"\bFile\.chmod\s*\([^)]*0?(?:777|666)\b"),
           re.compile(r"\bchmod\s*\([^)]*0?(?:777|666)\b")],
    "rs": [re.compile(r"\bset_mode\s*\(\s*0o?(?:777|666)\b")],
}


def rule_PERM001(ctx):
    """World-writable file permissions (0777 / 0666)."""
    if ctx.lang == "cs":
        # C# (issue #839): no chmod, but an ACL granting Everyone /
        # World / BUILTIN\Users FullControl (or Modify / Write) with
        # AccessControlType.Allow is the same world-writable hole.
        # A named service account, Read-only access, a Deny rule, and
        # a sink named only in a comment or a string stay silent.
        out = []
        code_lines = [_code_line(line, "cs") for line in ctx.lines]
        for i, line in enumerate(code_lines, 1):
            if "FileSystemAccessRule" not in _strip_strings(line):
                continue
            for args in _iter_call_args(
                    code_lines, i, r"\bFileSystemAccessRule"):
                parts = _split_top_level_args(args)
                if len(parts) < 3:
                    continue
                identity, rights, access = parts[0], parts[1], parts[-1]
                world = re.search(
                    r'"(?:Everyone|World|BUILTIN\\\\Users|'
                    r'NT AUTHORITY\\\\Everyone)"'
                    r"|WellKnownSidType\.(?:WorldSid|BuiltinUsersSid)",
                    identity)
                broad = re.search(
                    r"FileSystemRights\.(?:FullControl|Modify|Write)\b",
                    rights)
                if (world and broad
                        and "AccessControlType.Allow" in access):
                    out.append(ctx.hit(
                        "PERM001", "medium",
                        "World-writable ACL (Everyone granted "
                        "FullControl/Modify/Write)", i,
                        "An ACL granting Everyone full control lets ANY "
                        "local user or process read, modify or execute "
                        "the file — the C# equivalent of chmod 0777, "
                        "including other tenants on a shared host.",
                        "Grant the least privilege that works: a named "
                        "service account with Read (or the narrowest "
                        "rights needed), never Everyone FullControl."))
                    break
        return out
    pats = _PERM001_PATS
    return regex_rule(
        ctx, "PERM001", "medium",
        "World-writable file permissions (0777/0666)", pats,
        "Permissions 0777/0666 let ANY local user or process read, "
        "modify or execute the file — including other tenants on a "
        "shared host. Gosec/Bandit flag this family; only the "
        "world-writable modes are flagged here, not ordinary 0644/0755.",
        "Use the least privilege that works: 0644 for files, 0755 for "
        "directories/executables, 0600 for anything credential-bearing.",
    )


_BIND001_PATS = {
    "py": [re.compile(r"""(?i)\bhost\s*=\s*['"]0\.0\.0\.0['"]"""),  # loophalt: skip=REDOS002
           re.compile(r"""(?i)\.bind\s*\(\s*\(\s*['"]0\.0\.0\.0['"]"""),  # loophalt: skip=REDOS002
           re.compile(r"""(?i)\bHTTPServer\s*\(\s*\(\s*['"]0\.0\.0\.0['"]""")],  # loophalt: skip=REDOS002
    "js": [re.compile(r"""(?i)\.listen\s*\([^)]*['"]0\.0\.0\.0['"]"""),  # loophalt: skip=REDOS002
           re.compile(r"""(?i)\bhost\s*:\s*['"]0\.0\.0\.0['"]""")],  # loophalt: skip=REDOS002
    "go": [re.compile(r"""(?i)\bListen(?:AndServe)?\s*\(\s*["`]0\.0\.0\.0:"""),  # loophalt: skip=REDOS002
           re.compile(r"""(?i)\bnet\.Listen\s*\(\s*["`]tcp["`]\s*,\s*["`]0\.0\.0\.0:""")],  # loophalt: skip=REDOS002
    "php": [re.compile(r"""(?i)\bstream_socket_server\s*\(\s*['"]tcp://0\.0\.0\.0""")],  # loophalt: skip=REDOS002
    "rb": [re.compile(r"""(?i)(?<![\w:]):Host\s*=>\s*['"]0\.0\.0\.0['"]"""),  # loophalt: skip=REDOS002
           re.compile(r"""(?i)\bhost:\s*['"]0\.0\.0\.0['"]""")],  # loophalt: skip=REDOS002
    "rs": [re.compile(r"""(?i)(?:\.|::)bind\s*\(\s*["']0\.0\.0\.0:""")],  # loophalt: skip=REDOS002
    "cs": [re.compile(r"""(?i)["']https?://0\.0\.0\.0"""),  # loophalt: skip=REDOS002
           re.compile(r"""(?i)\b(?:UseUrls|Urls\.Add)\s*\(\s*["']https?://\*"""),  # loophalt: skip=REDOS002
           re.compile(r"""\bListenAnyIP\s*\("""),
           re.compile(r"""\bListen\s*\(\s*(?:IPAddress\.(?:Any|IPv6Any)\b|IPAddress\.Parse\s*\(\s*"(?:0\.0\.0\.0|::)"\s*\))"""),  # loophalt: skip=REDOS002
           re.compile(r"""\bnew\s+TcpListener\s*\(\s*(?:IPAddress\.(?:Any|IPv6Any)\b|IPAddress\.Parse\s*\(\s*"(?:0\.0\.0\.0|::)"\s*\))"""),  # loophalt: skip=REDOS002
           re.compile(r"""\bnew\s+IPEndPoint\s*\(\s*(?:IPAddress\.(?:Any|IPv6Any)\b|IPAddress\.Parse\s*\(\s*"(?:0\.0\.0\.0|::)"\s*\))""")],  # loophalt: skip=REDOS002
}


def rule_BIND001(ctx):
    """Service bound to 0.0.0.0 (all network interfaces)."""
    pats = _BIND001_PATS
    return regex_rule(
        ctx, "BIND001", "medium",
        "Service bound to 0.0.0.0 (all interfaces)", pats,
        "Binding to 0.0.0.0 exposes the service on every network "
        "interface, including public ones the developer may not know "
        "about. Development servers and debug endpoints bound this way "
        "are a recurring breach entry point.",
        "Bind to 127.0.0.1 unless the service must be reachable from "
        "other hosts; when it must, put it behind a firewall or an "
        "authenticated reverse proxy.",
    )


_SSH001_PATS = {
    "py": [re.compile(r"\bAutoAddPolicy\b"),
           re.compile(r"set_missing_host_key_policy\s*\(\s*[^)]*AutoAdd")],
    "go": [re.compile(r"\bInsecureIgnoreHostKey\b")],
    "js": [re.compile(r"""StrictHostKeyChecking\s*[:=]\s*['"]?no\b""")],  # loophalt: skip=REDOS002
    "php": [re.compile(r"""StrictHostKeyChecking\s*[:=]\s*['"]?no\b""")],  # loophalt: skip=REDOS002
    "rb": [re.compile(r"\bverify_host_key\s*:\s*(?:false|:never)\b"),
           re.compile(r"""StrictHostKeyChecking\s*[:=]\s*['"]?no\b""")],  # loophalt: skip=REDOS002
}


def _ssh001_cs_braced(text, open_idx):
    """Text from the '{' at `open_idx` through its matching '}'.

    Braces are counted naively (the DBG001 C# helper does the same);
    a pathological handler cannot run away because the text is capped
    at 4000 characters. Returns None when the braces never balance.
    """
    depth = 0
    for k in range(open_idx, min(len(text), open_idx + 4000)):
        ch = text[k]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx:k + 1]
    return None


def _ssh001_cs_verifies_fingerprint(body):
    """True if the handler body compares e.FingerPrint against a pinned
    key before trusting: a line that mentions FingerPrint together with
    a comparison (==, !=, SequenceEqual, Equals). A handler that merely
    logs the fingerprint and then sets CanTrust = true is not a
    verification — the comparison must be on the same line."""
    for line in body.split("\n"):
        if "FingerPrint" in line and re.search(
                r"==|!=|\.SequenceEqual\s*\(|\.Equals\s*\(", line):
            return True
    return False


def _ssh001_cs_handler_body(code, start, handler):
    """Body text of a HostKeyReceived handler subscribed on code[start - 1]
    (1-based `start`), or None when the handler form is not recognised.

    `handler` is the text after `+=` on the subscribe line; when it is
    empty the handler starts on the next line. Lambda handlers: a braced
    body is brace-balanced across lines; an expression body runs to the
    terminating ';'. `delegate` blocks are handled like braced lambdas.
    Named-method handlers (`+= Name;` or `+= new
    EventHandler<HostKeyEventArgs>(Name);`): the method definition is
    found by name and its braced body is returned.
    """
    text = handler.strip()
    if not text:
        if start >= len(code):
            return None
        text = code[start].strip()
        rest = "\n".join(code[start:])
    else:
        rest = "\n".join(code[start - 1:])
        rest = rest[rest.find("+=") + 2:]
    if not text:
        return None
    if text.startswith("delegate"):
        brace = rest.find("{", rest.find("delegate"))
        if brace < 0:
            return None
        return _ssh001_cs_braced(rest, brace)
    if text.startswith("(") or re.match(r"[A-Za-z_]\w*\s*=>", text):
        arrow = rest.find("=>")
        if arrow < 0:
            return None
        after = rest[arrow + 2:]
        # Braced body if a '{' opens before the first ';' at depth 0;
        # otherwise an expression body ending at that ';'.
        depth = 0
        for k, ch in enumerate(after):
            if ch in "([{":
                if ch == "{" and depth == 0:
                    return _ssh001_cs_braced(after, k)
                depth += 1
            elif ch in ")]}":
                depth = max(0, depth - 1)
            elif ch == ";" and depth == 0:
                return after[:k]
        return after
    m = re.search(r"new\s+\w+(?:<[^>]*>)?\s*\(\s*([A-Za-z_]\w*)\s*\)",
                  text)
    if not m:
        m = re.match(r"([A-Za-z_]\w*)\s*;", text)
    if not m:
        return None
    name = m.group(1)
    joined = "\n".join(code)
    dm = re.search(r"\b" + re.escape(name) + r"\s*\(", joined)
    if not dm:
        return None
    brace = joined.find("{", dm.end())
    if brace < 0:
        return None
    semi = joined.find(";", dm.end())
    if semi >= 0 and semi < brace:
        return None  # a call site, not a method definition
    return _ssh001_cs_braced(joined, brace)


def rule_SSH001(ctx):
    """SSH host-key verification disabled."""
    if ctx.lang == "cs":
        # C# (issue #711): SSH.NET (Renci.SshNet) verifies host keys
        # through the HostKeyReceived event, and the documented "just
        # trust it" shortcut sets e.CanTrust = true unconditionally.
        # Flag a HostKeyReceived handler whose body sets CanTrust =
        # true without first comparing e.FingerPrint against a pinned
        # key. A handler that compares the fingerprint before setting
        # CanTrust stays silent, as does a handler that sets CanTrust
        # from the comparison itself (no literal `true`). The finding
        # lands on the HostKeyReceived += line.
        out = []
        code = [_code_line(line, "cs") for line in ctx.lines]
        if not any("HostKeyReceived" in line for line in code):
            return out
        for i, line in enumerate(code, 1):
            m = re.search(r"\bHostKeyReceived\s*\+=\s*(.*)", line)
            if not m or _in_string(line, m.start(), "cs"):
                continue
            body = _ssh001_cs_handler_body(code, i, m.group(1))
            if body is None:
                continue
            if not re.search(r"\bCanTrust\s*=\s*true\b", body):
                continue
            if _ssh001_cs_verifies_fingerprint(body):
                continue
            out.append(ctx.hit(
                "SSH001", "high",
                "SSH.NET HostKeyReceived handler trusts any host key",
                i,
                "Setting e.CanTrust = true unconditionally in a "
                "HostKeyReceived handler accepts any host key, so a "
                "man-in-the-middle can impersonate the server and "
                "harvest credentials or session content.",
                "Compare e.FingerPrint against a pinned known-host key "
                "and set CanTrust only when it matches."))
        return out
    if ctx.lang == "rs":
        # Rust (issue #784): the ssh2 crate performs no host-key
        # verification by default — Session::handshake succeeds
        # against any server unless the caller checks the key. Flag a
        # file that handshakes with no verification in the same file:
        # no known-hosts check (session.knownhosts() + check /
        # check_port) and no explicit fingerprint comparison of
        # session.host_key(). Mirrors the Go InsecureIgnoreHostKey
        # heuristic: the absence of verification is the finding. The
        # ssh2 gate keeps another crate's handshake() method out.
        out = []
        code_lines = [_code_line(line, "rs") for line in ctx.lines]
        if not any("ssh2" in line or "Session" in line
                   for line in code_lines):
            return out
        known_hosts = (
            any(re.search(r"\.knownhosts\s*\(", line)
                for line in code_lines)
            and any(re.search(r"\.check(?:_port)?\s*\(", line)
                    for line in code_lines)
        )
        fingerprint = (
            any(re.search(r"\.host_key\s*\(\s*\)", line)
                for line in code_lines)
            and any(re.search(r"host_key|fingerprint|\bkey\b", line)
                    and re.search(r"==|!=|assert", line)
                    for line in code_lines)
        )
        if known_hosts or fingerprint:
            return out
        for i, line in enumerate(code_lines, 1):
            if re.search(r"\.handshake\s*\(", line):
                out.append(ctx.hit(
                    "SSH001", "high",
                    "ssh2 Session::handshake with no host-key verification",
                    i,
                    "The ssh2 crate performs no host-key verification by "
                    "default — handshake succeeds against any server, so "
                    "a man-in-the-middle can impersonate it and harvest "
                    "credentials or session content.",
                    "Verify the server's host key before proceeding: check "
                    "it against a known_hosts file (session.knownhosts() "
                    "plus check/check_port) or compare session.host_key() "
                    "against a pinned fingerprint."))
        return out
    pats = _SSH001_PATS
    return regex_rule(
        ctx, "SSH001", "high",
        "SSH host-key verification disabled", pats,
        "Accepting any host key (paramiko AutoAddPolicy, Go's "
        "InsecureIgnoreHostKey, StrictHostKeyChecking=no) removes the "
        "only check that the SSH server is the machine you meant to "
        "reach — a man-in-the-middle can impersonate it and harvest "
        "credentials or session content. The TLS rules do not cover "
        "SSH, so this needs its own check.",
        "Pin the server's host key: use RejectPolicy with a known_hosts "
        "file (paramiko), a real HostKeyCallback (Go), or strict host "
        "key checking with a provisioned known_hosts entry. In C#, "
        "compare e.FingerPrint against a pinned key inside the "
        "HostKeyReceived handler and set CanTrust only on match.",
    )


def _rs_statement_text(code_lines, start):
    """Text of the Rust statement starting on 1-based line `start`:
    that line plus continuation lines until the first ';' outside a
    string literal (cap 12 lines, so a pathological file cannot blow
    up the scan). Used to see a `.timeout(...)` chained on a later
    line than the call that opens the statement."""
    parts = []
    for j in range(start - 1, min(len(code_lines), start + 11)):
        parts.append(code_lines[j])
        # A ';' inside a string literal does not end the statement.
        stripped = re.sub(r'"(?:[^"\\]|\\.)*"', '""', code_lines[j])
        if ";" in stripped:
            break
    return "\n".join(parts)


def rule_TIMEOUT001(ctx):
    """HTTP client call with no timeout (Python requests / Ruby HTTParty / JS fetch + axios / Rust reqwest / C# HttpClient)."""
    out = []
    if ctx.lang == "cs":
        # .NET's HttpClient defaults to 100s (not infinite), so firing at
        # medium only when HttpClient is created and no .Timeout = ...
        # assignment appears anywhere in the file mirrors our heuristic.
        # HttpClientFactory clients needing cross-file analysis are out of scope.
        code_lines = [_code_line(line, "cs") for line in ctx.lines]
        if any(re.search(r"(?:\.|[{,]\s*)Timeout\s*=", l)
               for l in code_lines):
            return out
        for i, line in enumerate(code_lines, 1):
            if re.search(r"\bnew\s+HttpClient\s*\(", line):
                out.append(ctx.hit(
                    "TIMEOUT001", "medium",
                    "HttpClient created without an explicit timeout", i,
                    "new HttpClient() relies on the 100s default with no "
                    "explicit Timeout assignment anywhere in the file, so "
                    "slow or stalled upstreams can exhaust thread-pool or "
                    "socket capacity.",
                    "Set client.Timeout = TimeSpan.FromSeconds(30) (or pass "
                    "a CancellationToken with a timeout) sized to the "
                    "slowest legitimate response."))
                break
        return out
    if ctx.lang == "rs":
        # Rust (issue #692): reqwest sets no default timeout either, so
        # a stalled server hangs the calling task forever, piling up
        # tasks/threads until the service stops responding. Sinks are
        # the reqwest::get/post/... free functions (no timeout can be
        # attached to the global client at all), .get/post/... calls on
        # a variable bound from Client::new() or from a
        # Client::builder() chain, and inline
        # Client::new().<verb>(...) chains. A builder chain with
        # .timeout(...) anywhere on it is the safe idiom and silences
        # both the builder and requests on that client, as does a
        # per-request .timeout(...) on the request chain. A builder
        # chain with no .timeout(...) is flagged at the builder line
        # itself, so a timeout-less client is reported even when it
        # never makes a request. The whole branch is gated on the file
        # mentioning reqwest, so another crate's Client::new() with a
        # .get() method cannot false-positive.
        if not any("reqwest" in line for line in ctx.lines):
            return out
        code_lines = [_code_line(line, "rs") for line in ctx.lines]
        verbs = r"(get|post|put|delete|head|patch)"
        # Client variables: bound from Client::new() (never has a
        # timeout) or from a Client::builder() chain (safe iff the
        # chain calls .timeout(...)). Mirrors the SSRF001 receiver
        # collection, including the `let c: Client = ...` annotation
        # form; the (?<![\w:]) guard keeps another crate's
        # `foo::Client::new()` out.
        safe_clients, unsafe_clients = set(), set()
        for i, line in enumerate(code_lines, 1):
            m = re.search(
                r"(?<![A-Za-z0-9_:])([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*"
                r"(?<![\w:])(?:reqwest::)?Client::new\s*\(", line)
            if m:
                # An inline chain (Client::new().get(...)) binds a
                # response, not a client — the chain itself is the
                # sink, handled below.
                if not re.search(
                        r"Client::new\s*\(\s*\)\s*\.\s*" + verbs,
                        _rs_statement_text(code_lines, i)):
                    unsafe_clients.add(m.group(1))
                continue
            m = re.search(
                r"(?<![A-Za-z0-9_:])([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*"
                r"(?<![\w:])(?:reqwest::)?Client::builder\s*\(", line)
            if m:
                stmt = _rs_statement_text(code_lines, i)
                if re.search(r"\.timeout\s*\(", stmt):
                    safe_clients.add(m.group(1))
                else:
                    unsafe_clients.add(m.group(1))
        for i, line in enumerate(code_lines, 1):
            # A builder chain with no .timeout(...) anywhere on it.
            m = re.search(
                r"(?<![\w:])(?:reqwest::)?Client::builder\s*\(", line)
            if m and not _in_string(line, m.start(), "rs"):
                if not re.search(
                        r"\.timeout\s*\(",
                        _rs_statement_text(code_lines, i)):
                    out.append(ctx.hit(
                        "TIMEOUT001", "medium",
                        "reqwest Client builder without a timeout", i,
                        "A reqwest client built with no timeout hangs "
                        "forever on a stalled connection, piling up "
                        "tasks/threads until the service stops "
                        "responding. reqwest sets no default timeout.",
                        "Configure a timeout on the builder, e.g. "
                        ".timeout(Duration::from_secs(10)), sized to "
                        "the slowest legitimate response."))
            # A reqwest::get/post/... free function: no timeout can be
            # attached to the global client, so every call is a sink.
            for m in re.finditer(r"reqwest::" + verbs + r"\s*\(", line):
                if _in_string(line, m.start(), "rs"):
                    continue
                out.append(ctx.hit(
                    "TIMEOUT001", "medium",
                    "reqwest call without a timeout", i,
                    "A reqwest call with no timeout can hang forever "
                    "on a stalled connection, piling up "
                    "tasks/threads until the service stops responding. "
                    "The reqwest free functions use a client with no "
                    "default timeout.",
                    "Build a client with a timeout instead, e.g. "
                    "Client::builder().timeout(Duration::from_secs(10))"
                    ".build(), and call .get(...) on it."))
            # An inline Client::new().<verb>(...) chain, and a verb
            # call on a client variable — both silent when the request
            # chain itself carries a .timeout(...).
            for m in re.finditer(
                    r"(?<![\w:])(?:reqwest::)?Client::new\s*\(\s*\)"
                    r"\s*\.\s*" + verbs + r"\s*\(", line):
                if _in_string(line, m.start(), "rs"):
                    continue
                if re.search(r"\.timeout\s*\(",
                             _rs_statement_text(code_lines, i)):
                    continue
                out.append(ctx.hit(
                    "TIMEOUT001", "medium",
                    "reqwest client call without a timeout", i,
                    "A reqwest client call with no timeout can hang "
                    "forever on a stalled connection, piling up "
                    "tasks/threads until the service stops responding. "
                    "reqwest sets no default timeout.",
                    "Pass a per-request timeout, e.g. "
                    ".timeout(Duration::from_secs(5)), or build the "
                    "client with one."))
            for m in re.finditer(
                    r"\b([A-Za-z_]\w*)\." + verbs + r"\s*\(", line):
                recv = m.group(1)
                if recv not in unsafe_clients:
                    continue
                if _in_string(line, m.start(), "rs"):
                    continue
                if re.search(r"\.timeout\s*\(",
                             _rs_statement_text(code_lines, i)):
                    continue
                out.append(ctx.hit(
                    "TIMEOUT001", "medium",
                    "reqwest client call without a timeout", i,
                    "A reqwest client call with no timeout can hang "
                    "forever on a stalled connection, piling up "
                    "tasks/threads until the service stops responding. "
                    "reqwest sets no default timeout.",
                    "Pass a per-request timeout, e.g. "
                    ".timeout(Duration::from_secs(5)), or build the "
                    "client with one."))
            # A verb on its own continuation line (rustfmt style):
            # `.get(url)` with the receiver on the previous line.
            m = re.search(r"\.\s*" + verbs + r"\s*\(", line)
            if m and line[:m.start()].strip() == "":
                if _in_string(line, m.start(), "rs"):
                    continue
                recv, inline_new = None, False
                for j in range(i - 2, max(i - 7, -1), -1):
                    prev = code_lines[j]
                    if not prev.strip():
                        continue
                    if re.search(r"[;{}]\s*$", prev):
                        break
                    if re.search(
                            r"(?<![\w:])(?:reqwest::)?Client::new"
                            r"\s*\(\s*\)\s*$", prev):
                        inline_new = True
                        break
                    m2 = re.search(r"([A-Za-z_]\w*)\s*$", prev)
                    if m2:
                        recv = m2.group(1)
                    break
                if recv not in unsafe_clients and not inline_new:
                    continue
                if re.search(r"\.timeout\s*\(",
                             _rs_statement_text(code_lines, i)):
                    continue
                out.append(ctx.hit(
                    "TIMEOUT001", "medium",
                    "reqwest client call without a timeout", i,
                    "A reqwest client call with no timeout can hang "
                    "forever on a stalled connection, piling up "
                    "tasks/threads until the service stops responding. "
                    "reqwest sets no default timeout.",
                    "Pass a per-request timeout, e.g. "
                    ".timeout(Duration::from_secs(5)), or build the "
                    "client with one."))
        return out
    if ctx.lang == "rb":
        # Ruby (issue #362): HTTParty sets no default timeout either, so
        # a stalled server hangs the calling thread/worker indefinitely.
        # Net::HTTP already defaults open_timeout/read_timeout to 60s,
        # so only HTTParty is in scope. `include HTTParty` + bare
        # get/post calls are left out: bare `get(` is also a Sinatra
        # route definition, so flagging it would false-positive.
        # _rb_call_args collects parenthesised calls across physical
        # lines, so a timeout: on a continuation line still counts.
        code_lines = [_code_line(line, "rb") for line in ctx.lines]
        pat = r"\bHTTParty\.(get|post|put|patch|delete|head|options)"
        for i in range(1, len(ctx.lines) + 1):
            for m, args in _rb_call_args(ctx, i, pat, code_lines):
                if not m.group(0).rstrip().endswith("("):
                    continue  # command-style call; only HTTParty.<verb>( is in scope
                if _in_string(code_lines[i - 1], m.start(), "rb"):
                    continue  # sink-shaped text inside a string literal
                if re.search(r"\btimeout\s*(?::|=>)", args):
                    continue
                out.append(ctx.hit(
                    "TIMEOUT001", "medium",
                    "HTTParty call without a timeout", i,
                    "An HTTParty call with no timeout can hang forever on "
                    "a stalled connection, piling up workers/threads "
                    "until the service stops responding. HTTParty sets "
                    "no default timeout.",
                    "Pass an explicit timeout:, e.g. timeout: 10, sized "
                    "to the slowest legitimate response."))
        return out
    for i, line in enumerate(ctx.lines, 1):
        if ctx.lang == "py":
            m = re.search(r"\brequests\.(get|post|put|delete|head|options|"
                          r"patch|request)\s*\(", line)
            if not m:
                continue
            args = call_args(line, r"requests\." + m.group(1))
            if args is None:
                continue  # call spans lines; a line scanner cannot judge it
            if re.search(r"\btimeout\s*=", args):
                continue
            out.append(ctx.hit(
                "TIMEOUT001", "medium",
                "requests call without a timeout", i,
                "A requests call with no timeout can hang forever on a "
                "stalled connection, piling up workers/threads until the "
                "service stops responding (Bandit's B113). The library "
                "default is no timeout at all.",
                "Pass an explicit timeout, e.g. timeout=(3.05, 10) for "
                "connect/read, sized to the slowest legitimate response."))
        elif ctx.lang == "js":
            # fetch(url[, { signal }]) and axios.<verb>(url[, config])
            # / axios(url[, config]) — flag when the call's own
            # arguments carry no timeout signal. fetch() takes its
            # timeout as a signal: AbortSignal.timeout(...) or an
            # AbortController's signal. axios takes timeout: (ms) in
            # its config, or a signal: too. A call spanning lines
            # fires on its opening line, exactly like the Python
            # branch: a line scanner cannot see the timeout on the
            # later lines.
            calls = []
            if re.search(r"(?<![\w.])fetch\s*\(", line):
                calls.append((r"fetch",
                              r"\bsignal\s*:|AbortSignal\.timeout\s*\(",
                              "fetch()"))
            m = re.search(
                r"\baxios\.(get|post|put|delete|head|options|patch|"
                r"request)\s*\(", line)
            if m:
                calls.append((r"axios\." + m.group(1),
                              r"\b(?:timeout|signal)\s*:",
                              "axios.%s()" % m.group(1)))
            if re.search(r"(?<![\w$.])axios\s*\(", line):
                calls.append((r"axios", r"\b(?:timeout|signal)\s*:",
                              "axios()"))
            for pat, silent, label in calls:
                args = call_args(line, pat)
                if args is None:
                    continue  # call spans lines
                if re.search(silent, args):
                    continue
                out.append(ctx.hit(
                    "TIMEOUT001", "medium",
                    "%s call without a timeout" % label, i,
                    "A %s call with no timeout can hang forever on a "
                    "stalled connection, piling up workers/threads "
                    "until the service stops responding. fetch() has "
                    "no timeout by default and axios has none unless "
                    "configured." % label,
                    "Pass an explicit timeout, e.g. "
                    "{ signal: AbortSignal.timeout(5000) } for fetch, "
                    "or timeout: 5000 in the axios config, sized to "
                    "the slowest legitimate response."))
    return out


# DOS001 — unbounded request-body read: Go (issue #368), Python (#916),
# C# (issue #920), JavaScript (#917).
#
# Go receiver shapes mirror the Go taint-source table above
# (io.ReadAll(r.Body) is already a source); the guard spellings are
# the two safe idioms the issue names. A body reassigned to a bounded
# reader earlier in the file (r.Body = http.MaxBytesReader(...)) counts
# as guarded for that receiver too.
#
# The Python shapes are the Flask body reads: request.get_data(),
# request.stream.read() with no length, and the request.data
# property. They stay silent when the file configures a
# MAX_CONTENT_LENGTH cap (Flask then rejects an oversized body
# before the handler buffers it) or the stream read carries an
# explicit length. A cap set to None is Flask's "no limit" default,
# so it does not count as configured.
#
# The C# shapes are the ASP.NET Core body reads: Request.Body
# copied to completion (CopyTo / CopyToAsync) and a StreamReader
# over Request.Body read to the end (ReadToEnd / ReadToEndAsync).
# They stay silent when the file configures a size limit — a
# [RequestSizeLimit(n)] attribute, a MaxRequestBodySize assignment,
# or a Request.ContentLength comparison against a byte cap. A
# MaxRequestBodySize set to null is ASP.NET Core's "no limit", so it
# does not count as configured; [DisableRequestSizeLimit] removes
# the limit, so it does not count either. A ContentLength check
# against 0 is only an emptiness check, not a byte cap.
_DOS001_BODY = re.compile(
    r"(?:(?:r|req)\.Body|(?:c|ctx)\.Request\.Body)\b")
_DOS001_GUARD = re.compile(r"(?:MaxBytesReader|LimitReader)\s*\(")
_DOS001_PY_MAX = re.compile(
    r"(?:\[\s*['\"]MAX_CONTENT_LENGTH['\"]\s*\]\s*="
    r"|['\"]MAX_CONTENT_LENGTH['\"]\s*:"
    r"|\bMAX_CONTENT_LENGTH\b\s*(?::|=))"
    r"(?!=)\s*(?!None\b)\S")
_DOS001_PY_CALLS = (
    ("request.get_data()", r"\brequest\s*\.\s*get_data", True),
    ("request.stream.read()",
     r"\brequest\s*\.\s*stream\s*\.\s*read", False),
)
_DOS001_PY_DATA = re.compile(
    r"\brequest\s*\.\s*data\b(?!\s*(?:\(|=(?!=)))")
_DOS001_CS_ATTR = re.compile(r"\[\s*RequestSizeLimit\s*\(")
_DOS001_CS_MAX = re.compile(
    r"\bMaxRequestBodySize\s*=\s*(?!=)\s*(?!null\b)\S")
_DOS001_CS_LEN = re.compile(
    r"\bContentLength\b\s*(?:is\s+)?(?:>=|<=|>|<)\s*"
    r"(?P<cap>(?:\d[\d_]*(?:\.\d+)?[uUlL]*|[_A-Za-z][\w.]*))")
_DOS001_CS_COPY = re.compile(
    r"(?P<recv>(?:[\w]+\s*\.\s*)+)Body\s*\.\s*CopyTo(?:Async)?\s*\(")
_DOS001_CS_READER = re.compile(r"\bnew\s+StreamReader\s*\(")
_DOS001_CS_READ_END = re.compile(r"\.\s*ReadToEnd(?:Async)?\s*\(")


def _dos001_cs_body_recv(text):
    """Request-body receiver (Request.Body / req.Body /
    context.Request.Body) in text, or None. Response.Body is the
    response stream, not a request body, so it never counts."""
    for m in re.finditer(r"([\w]+(?:\s*\.\s*[\w]+)*)\s*\.\s*Body\b",
                         text):
        seg = m.group(1).split(".")[-1].strip()
        if seg == "req" or seg == "request" or seg.endswith("Request"):
            return m.group(0)
    return None


def _dos001_cs_guarded(code_lines):
    """True when the file configures a request-body size limit: a
    [RequestSizeLimit(n)] attribute, a MaxRequestBodySize assignment,
    or a Request.ContentLength comparison against a byte cap."""
    for code in code_lines:
        m = _DOS001_CS_ATTR.search(code)
        if m and not _in_string(code, m.start(), "cs"):
            return True
        m = _DOS001_CS_MAX.search(code)
        if m and not _in_string(code, m.start(), "cs"):
            return True
        m = _DOS001_CS_LEN.search(code)
        if m and not _in_string(code, m.start(), "cs"):
            if m.group("cap") not in ("0", "0L", "0l", "0U", "0u"):
                return True
    return False


def _dos001_csharp(ctx):
    """ASP.NET Core Request.Body copy/read-to-end with no size limit."""
    code = [_code_line(line, "cs") for line in ctx.lines]
    if _dos001_cs_guarded(code):
        return []  # a size limit is configured for this file
    out = []
    why = ("Request.Body is copied/read to completion with no size "
           "limit — one oversized request can exhaust server memory "
           "(CWE-400, uncontrolled resource consumption).")
    fix = ("Bound the read: add [RequestSizeLimit(n)] to the action, "
           "set MaxRequestBodySize, or check Request.ContentLength "
           "against a byte cap before reading the body.")
    for i, line in enumerate(code, 1):
        shape = None
        for m in _DOS001_CS_COPY.finditer(line):
            if _in_string(line, m.start(), "cs"):
                continue
            seg = m.group("recv").rstrip(".").split(".")[-1].strip()
            if seg == "req" or seg == "request" \
                    or seg.endswith("Request"):
                shape = ("Request.Body.CopyToAsync"
                         if "Async" in m.group(0)
                         else "Request.Body.CopyTo")
                break
        if shape is None:
            for m in _DOS001_CS_READER.finditer(line):
                if _in_string(line, m.start(), "cs"):
                    continue
                args = call_args(line[m.start():],
                                 r"\bnew\s+StreamReader", lang="cs")
                if args is None or _dos001_cs_body_recv(args) is None:
                    continue
                rm = _DOS001_CS_READ_END.search(line, m.end())
                if rm is None:
                    continue
                shape = ("StreamReader(Request.Body).ReadToEndAsync"
                         if "Async" in rm.group(0)
                         else "StreamReader(Request.Body).ReadToEnd")
                break
        if shape is None:
            continue
        out.append(ctx.hit(
            "DOS001", "medium",
            "unbounded request-body read (%s, no size limit)" % shape,
            i, why, fix))
    return out


def _dos001_python(ctx):
    """Flask request-body read with no MAX_CONTENT_LENGTH cap."""
    for line in ctx.lines:
        comment_at = _py_comment_at(line)
        code = line if comment_at is None else line[:comment_at]
        m = _DOS001_PY_MAX.search(code)
        if m and not _in_string(code, m.start(), "py"):
            return []  # a size cap is configured for this app
    out = []
    fix = ("Set app.config['MAX_CONTENT_LENGTH'] to a byte cap sized "
           "to the largest legitimate request, or read a bounded "
           "chunk with request.stream.read(n).")
    for i, line in enumerate(ctx.lines, 1):
        shapes = []
        for shape, pat, always in _DOS001_PY_CALLS:
            for args in call_args_all(line, pat, lang="py"):
                args = args.strip()
                if always:
                    shapes.append(shape)
                elif not args:
                    # read() is unbounded; read( spanning lines may
                    # still carry a length, so only the closed empty
                    # call counts.
                    if re.search(pat + r"\s*\(\s*\)", line):
                        shapes.append(shape)
                elif re.fullmatch(r"(?:size\s*=\s*)?(?:-\s*1|None)",
                                  args):
                    shapes.append(shape)
        comment_at = _py_comment_at(line)
        for m in _DOS001_PY_DATA.finditer(line):
            if comment_at is not None and m.start() >= comment_at:
                continue
            if _in_string(line, m.start(), "py"):
                continue
            shapes.append("request.data")
            break
        for shape in shapes:
            out.append(ctx.hit(
                "DOS001", "medium",
                "unbounded request-body read (%s, no "
                "MAX_CONTENT_LENGTH)" % shape, i,
                "%s buffers the entire request body in memory and "
                "no MAX_CONTENT_LENGTH is configured in this file "
                "— one oversized request can exhaust server memory "
                "(CWE-400, uncontrolled resource consumption)."
                % shape,
                fix))
    return out


# The JavaScript shapes are a hand-rolled body accumulator
# (req.on('data', chunk => body += chunk) / chunks.push(chunk)) with
# no byte-length guard in the handler, and a body-parser middleware
# whose limit is explicitly unbounded (express.json({limit:
# Infinity})). A bare express.json() keeps body-parser's 100kb
# default, so it stays silent, as does a finite limit: option and an
# accumulator guarded by a length check that destroys/aborts the
# request. Commented-out code is blanked by _js_code_lines first and
# sink-shaped text inside a string literal stays silent.
_DOS001_JS_ON_DATA = re.compile(
    r"\b(?P<recv>[\w$]*(?:req|request))\s*\.\s*on\s*\(\s*"
    r"(?P<q>['\"])data(?P=q)\s*,")
_DOS001_JS_LIMIT_INF = re.compile(
    r"\b(?P<mw>express|bodyParser)\s*\.\s*"
    r"(?P<kind>json|urlencoded|raw|text)\s*\(\s*\{[^}]*?"
    r"\blimit\s*:\s*(?:Number\s*\.\s*)?POSITIVE_INFINITY\b"
    r"|\b(?P<mw2>express|bodyParser)\s*\.\s*"
    r"(?P<kind2>json|urlencoded|raw|text)\s*\(\s*\{[^}]*?"
    r"\blimit\s*:\s*Infinity\b")
_DOS001_JS_GUARD_LEN = re.compile(
    r"(?:\.\s*length|byteLength\s*\([^)]*\))\s*(?:>=?|<=?)"
    r"|(?:>=?|<=?)\s*[\w$.]*\.\s*length\b")
_DOS001_JS_GUARD_ACT = re.compile(
    r"\b(?:destroy|abort)\s*\("
    r"|\b(?:res|response)\s*\.\s*(?:end|writeHead|status|sendStatus)"
    r"\s*\(")


def _dos001_js_handler(text, start):
    """(chunk_param, handler_body) for the callback after start.

    start is just past the comma in req.on('data', ...). The callback
    may be an arrow function or a function expression, with a braced
    or expression body; a named handler reference returns (None, "")
    because its body is not here to judge.
    """
    rest = text[start:start + 400]
    m = re.match(
        r"\s*(?:async\s+)?(?:function\s*[\w$]*\s*)?"
        r"\(\s*(?P<chunk>[\w$]+)[^)]*\)\s*(?:=>)?\s*",
        rest)
    if not m:
        m = re.match(r"\s*(?P<chunk>[\w$]+)\s*=>\s*", rest)
    if not m:
        return None, ""
    body_at = start + m.end()
    if body_at < len(text) and text[body_at] == "{":
        depth = 0
        i = body_at
        while i < len(text):
            ch = text[i]
            if ch in "'\"`":
                # skip a string literal as a unit
                i += 1
                while i < len(text) and text[i] != ch:
                    i += 2 if text[i] == "\\" else 1
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return m.group("chunk"), text[body_at:i + 1]
            i += 1
        return m.group("chunk"), text[body_at:]
    # Expression body: up to the closing paren of the .on( call.
    depth = 1
    i = body_at
    while i < len(text):
        ch = text[i]
        if ch in "'\"`":
            i += 1
            while i < len(text) and text[i] != ch:
                i += 2 if text[i] == "\\" else 1
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return m.group("chunk"), text[body_at:i]
        i += 1
    return m.group("chunk"), text[body_at:]


def _dos001_javascript(ctx):
    """Unbounded JS request-body accumulation / infinite limit."""
    code_lines = _js_code_lines(ctx.lines)
    text = "\n".join(code_lines)
    out = []
    fix = ("Cap the body: check the accumulated byte length in the "
           "data handler and req.destroy() past a limit sized to the "
           "largest legitimate request, or use express.json() with "
           "a finite limit: option.")
    for m in _DOS001_JS_ON_DATA.finditer(text):
        lineno = text.count("\n", 0, m.start()) + 1
        line = code_lines[lineno - 1]
        col = m.start() - (text.rfind("\n", 0, m.start()) + 1)
        if _in_string(line, col, "js"):
            continue  # sink-shaped text inside a string literal
        chunk, body = _dos001_js_handler(text, m.end())
        if chunk is None:
            continue  # named handler: body not here to judge
        blanked = _blank_strings_keep_interp(body, "js")
        accumulates = re.search(
            r"[\w$]+\s*\+=\s*[^;]*\b" + re.escape(chunk) + r"\b"
            r"|[\w$]+\s*=\s*[\w$]+\s*\+\s*[^;]*\b"
            + re.escape(chunk) + r"\b"
            r"|[\w$]+\s*\.\s*push\s*\(\s*" + re.escape(chunk)
            + r"\b",
            blanked)
        if not accumulates:
            continue  # streamed onward, not buffered whole
        if (_DOS001_JS_GUARD_LEN.search(blanked)
                and _DOS001_JS_GUARD_ACT.search(blanked)):
            continue  # length check destroys/aborts the request
        out.append(ctx.hit(
            "DOS001", "medium",
            "unbounded request-body read (%s.on('data') accumulation, "
            "no length check)" % m.group("recv"), lineno,
            "The 'data' handler accumulates every chunk into memory "
            "with no byte-length check — one oversized request can "
            "exhaust server memory (CWE-400, uncontrolled resource "
            "consumption).",
            fix))
    for m in _DOS001_JS_LIMIT_INF.finditer(text):
        lineno = text.count("\n", 0, m.start()) + 1
        line = code_lines[lineno - 1]
        col = m.start() - (text.rfind("\n", 0, m.start()) + 1)
        if _in_string(line, col, "js"):
            continue
        mw = m.group("mw") or m.group("mw2")
        kind = m.group("kind") or m.group("kind2")
        out.append(ctx.hit(
            "DOS001", "medium",
            "unbounded request-body read (%s.%s() with limit: "
            "Infinity)" % (mw, kind), lineno,
            "%s.%s() is configured with limit: Infinity, so the "
            "whole request body is buffered in memory with no size "
            "cap — one oversized request can exhaust server memory "
            "(CWE-400, uncontrolled resource consumption)."
            % (mw, kind),
            fix))
    return out


def rule_DOS001(ctx):
    """Unbounded request-body read: Go, Flask, C# and JS bodies."""
    if ctx.lang == "cs":
        return _dos001_csharp(ctx)
    if ctx.lang == "py":
        return _dos001_python(ctx)
    if ctx.lang == "js":
        return _dos001_javascript(ctx)
    out = []
    if ctx.lang != "go":
        return out
    why = ("io.ReadAll(r.Body) reads the entire request body into "
           "memory with no size limit — one oversized request can "
           "exhaust server memory (CWE-400, uncontrolled resource "
           "consumption).")
    fix = ("Bound the read: wrap the body in "
           "http.MaxBytesReader(w, r.Body, n) or "
           "io.LimitReader(r.Body, n) before reading it.")
    # Receivers reassigned to a bounded reader earlier in the file.
    guarded_receivers = set()
    for line in ctx.lines:
        m = re.search(
            r"(?P<recv>(?:(?:r|req)\.Body|(?:c|ctx)\.Request\.Body))"
            r"\s*=\s*(?:http\.MaxBytesReader|io\.LimitReader)\s*\(",
            line)
        if m:
            guarded_receivers.add(m.group("recv"))
    for i, line in enumerate(ctx.lines, 1):
        if not re.search(r"(?<![A-Za-z0-9_])(?:io|ioutil)\.ReadAll\s*\(",
                         line):
            continue
        args = call_args(line, r"(?:io|ioutil)\.ReadAll")
        if not args:
            continue  # call spans lines; a line scanner cannot judge it
        recv = _DOS001_BODY.search(args)
        if not recv:
            continue  # not a request body (e.g. ReadAll of a file)
        if _gated_search(_DOS001_GUARD, args):
            continue  # bounded inline: MaxBytesReader/LimitReader wrap
        if recv.group(0) in guarded_receivers:
            continue  # body reassigned to a bounded reader above
        out.append(ctx.hit(
            "DOS001", "medium",
            "unbounded request-body read (io.ReadAll on r.Body)", i,
            why, fix))
    return out


def rule_PLG001(ctx):
    """Go plugin.Open on a user-controlled path (issue #722).

    plugin.Open() loads a shared object and runs its init() functions
    immediately, so a plugin path that comes from the request — or is
    built from one — is arbitrary native code execution, the Go
    counterpart of a dynamic dlopen. A literal path, or a name resolved
    against a fixed plugin directory, is a normal deployment detail.
    """
    out = []
    for i, line in enumerate(ctx.lines, 1):
        args = call_args(line, r"plugin\s*\.\s*Open")
        if args is None:
            continue
        first = _first_arg(args)
        if first is None:
            continue
        first = first.strip()
        if not first:
            continue
        if is_string_literal(first) or is_single_string_literal(first):
            continue
        taint_var, taint_src = ctx.flow(first, i)
        dynamic = (
            "fmt.Sprintf(" in first
            or re.search(r'"\s*\+|\+\s*"', first) is not None
            or first in ctx.formatted_at(i)
        )
        if not (taint_var or taint_src or dynamic):
            continue
        out.append(ctx.hit(
            "PLG001", "high",
            "Native plugin loaded from a user-controlled path (Go)", i,
            "plugin.Open() loads a shared object and runs its init() "
            "functions immediately with the process's privileges — a "
            "plugin path the user controls is arbitrary native code "
            "execution (CWE-829).",
            "Load only plugins from a fixed, allowlisted directory: "
            "resolve the requested name against a hardcoded list and "
            "reject anything else.",
            taint=_taint_note(taint_var, taint_src, "plugin.Open")))
    return out


_RS_LIB002_GATE_RE = re.compile(r"\blibloading\b")
_RS_LIB002_ALIAS_RE = re.compile(
    r"\buse\s+libloading\s*::\s*(?:os\s*::\s*(?:unix|windows)\s*::\s*)?"
    r"Library\s+as\s+([A-Za-z_]\w*)")


def rule_LIB002(ctx):
    """Rust libloading::Library::new on a user-controlled path (#859).

    Library::new() loads a shared object and runs its initializers
    immediately, so a library path that comes from the caller, the
    request, or a string built from one is arbitrary native code
    execution — the Rust counterpart of Go plugin.Open (PLG001) and
    Python ctypes.CDLL (LIB001). A literal path, a name resolved
    against a fixed plugin directory, or a match-allowlisted name is
    a normal deployment detail. The file must use libloading first,
    mirroring the sxd-xpath gate in _xpath_rs, so an unrelated
    `Library::new` elsewhere never counts.
    """
    out = []
    rs_code = [_code_line(l, "rs") for l in ctx.lines]
    if not any(_RS_LIB002_GATE_RE.search(l) for l in rs_code):
        return out
    sink_pats = [
        r"(?:\blibloading\s*::\s*)?"
        r"(?:os\s*::\s*(?:unix|windows)\s*::\s*)?Library\s*::\s*new"]
    for cl in rs_code:
        for m in _RS_LIB002_ALIAS_RE.finditer(cl):
            sink_pats.append(r"\b" + re.escape(m.group(1))
                             + r"\s*::\s*new")

    # Function parameters by line: a path handed to the function is
    # caller-controlled, which for a native-code sink is the same
    # exposure as a tainted value (the issue's snippet loads a
    # `path: &str` parameter). Extractor patterns (`Path(name): ..`)
    # name the inner binding.
    params_at = {}
    joined = "\n".join(rs_code)
    for m in re.finditer(r"\bfn\s+[A-Za-z_]\w*\s*(?:<[^()]*>)?\s*\(",
                         joined):
        depth = 0
        end = None
        for pos in range(m.end() - 1, len(joined)):
            if joined[pos] == "(":
                depth += 1
            elif joined[pos] == ")":
                depth -= 1
                if depth == 0:
                    end = pos
                    break
        if end is None:
            continue
        lineno = joined.count("\n", 0, m.start()) + 1
        names = params_at.setdefault(lineno, set())
        for part in _split_top_level_args(joined[m.end():end]):
            part = part.strip()
            if not part or part in ("self", "&self", "mut self",
                                    "&mut self"):
                continue
            inner = re.match(
                r"(?:[A-Za-z_]\w*\s*\(\s*(?:mut\s+)?([A-Za-z_]\w*)"
                r"\s*\))\s*:", part)
            if inner:
                names.add(inner.group(1))
                continue
            named = re.match(r"(?:mut\s+)?([A-Za-z_]\w*)\s*:", part)
            if named:
                names.add(named.group(1))
    for lineno, cl in enumerate(rs_code, 1):
        for m in re.finditer(r"\|([^|]*)\|", cl):
            for part in _split_top_level_args(m.group(1)):
                named = re.match(
                    r"\s*(?:mut\s+)?([A-Za-z_]\w*)\s*:", part)
                if named:
                    params_at.setdefault(lineno, set()).add(
                        named.group(1))

    def unwrap(text):
        """Strip & / parens / content-preserving views and wrappers
        (Path::new(x), PathBuf::from(x), x.as_os_str(), ...) down to
        the value that chooses the path."""
        t = text.strip().rstrip(";").strip()
        for _ in range(8):
            t = t.lstrip("&").strip()
            if t.startswith("*"):
                t = t[1:].strip()
            while t.startswith("(") and t.endswith(")"):
                depth = 0
                wraps = True
                stripped = _strip_strings(t)
                for pos, ch in enumerate(stripped):
                    if ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                        if depth == 0 and pos < len(stripped) - 1:
                            wraps = False
                            break
                if not wraps or depth != 0:
                    break
                t = t[1:-1].strip().lstrip("&").strip()
            m_wrap = re.match(
                r"^(?:Path|PathBuf|OsStr|OsString|String)\s*::\s*"
                r"(?:new|from)\s*\((.*)\)$", t, re.S)
            if m_wrap:
                t = m_wrap.group(1).strip()
                continue
            m_view = re.match(
                r"^(.*)\.\s*(?:as_str|as_ref|as_os_str|as_path|clone|"
                r"to_string|to_owned|to_str)\s*\(\s*\)$", t, re.S)
            if m_view and _strip_strings(m_view.group(1)).count("(") == \
                    _strip_strings(m_view.group(1)).count(")"):
                t = m_view.group(1).strip()
                continue
            break
        return t

    def match_fixed(text, literal_vars):
        """True for a match whose every arm yields a fixed string —
        the allowlist shape (`"a" => "/opt/a.so", _ => "/opt/b.so"`)."""
        if "match" not in text:
            return False
        arms = re.findall(r"=>\s*([^,{};]+)", text)
        return bool(arms) and all(fixed_expr(a, literal_vars)
                                  for a in arms)

    def format_fixed(text, literal_vars):
        """True for format!/concat! over fixed parts only."""
        m = re.match(r"(?:format|concat)!\s*\((.*)\)$", text.strip(),
                     re.S)
        if not m:
            return False
        parts = _split_top_level_args(m.group(1))
        return bool(parts) and all(fixed_expr(part, literal_vars)
                                   for part in parts)

    def fixed_expr(text, literal_vars):
        """True if text is a fixed path: a literal, a literal-only
        build, a variable holding one, a match-allowlisted name, or a
        fixed name resolved against a fixed directory."""
        if text is None:
            return False
        t = unwrap(text)
        if re.fullmatch(r"[A-Za-z_]\w*", t):
            return t in literal_vars
        if re.fullmatch(r"'(?:\\.|[^'\\])'", t):
            return True
        if match_fixed(t, literal_vars) or format_fixed(t, literal_vars):
            return True
        join_at = -1
        for jm in re.finditer(r"\.join\s*\(", t):
            if not _in_string(t, jm.start(), "rs"):
                join_at = jm.start()
        if join_at > 0:
            base, rest = t[:join_at], t[join_at + 6:]
            rest = rest.lstrip()
            if rest.startswith("("):
                rest = rest[1:]
            if rest.rstrip().endswith(")"):
                return (fixed_expr(base, literal_vars)
                        and fixed_expr(rest.rstrip()[:-1], literal_vars))
        fixed = re.sub(r"\.(?:to_string|to_owned)\s*\(\s*\)", "", t)
        return ((is_string_literal(t) and is_single_string_literal(t))
                or _RS_XPATH_RAW_STR_RE.match(t) is not None
                or _fixed_string_expression(fixed, "rs"))

    def dynamic_expr(text, built, literal_vars):
        """True if text builds its path at run time: an interpolating
        format! with a non-fixed argument, a concatenation with a
        non-fixed part, or a variable built that way."""
        t = unwrap(text)
        if re.fullmatch(r"[A-Za-z_]\w*", t):
            return t in built
        if "format!" in t:
            return not format_fixed(t, literal_vars)
        if re.search(r'"\s*\+\s*|\+\s*"|'
                     r'\.(?:to_string|to_owned)\s*\(\s*\)\s*\+', t):
            return not fixed_expr(t, literal_vars)
        return False

    def state_asof(lineno, sink_start):
        """(built, literal_vars, param_vars) at the sink.

        Replays parameters, assignments and string mutations in
        order, mirroring _xpath_rs: a built or caller-supplied value
        stays flagged through copies and wrappers, a reassignment to
        a fixed path clears it, and appending a literal changes
        nothing. The sink line counts only up to the sink.
        """
        built = set()
        literal_vars = set()
        param_vars = set()
        upto = rs_code[:lineno - 1] + [rs_code[lineno - 1][:sink_start]]
        for idx, code in enumerate(upto, 1):
            param_vars |= params_at.get(idx, set())
            # Every assignment on the line, in order (several
            # statements can share a line); each RHS ends at its
            # top-level semicolon.
            assigns = []
            for pat in ASSIGN_PATTERNS["rs"]:
                pos = 0
                while True:
                    m = pat.search(code, pos)
                    if m is None:
                        break
                    if _in_string(code, m.start(), "rs"):
                        pos = m.start() + 1
                        continue
                    rhs = m.group(2)
                    depth = 0
                    cut = len(rhs)
                    for cpos, ch in enumerate(rhs):
                        if _in_string(rhs, cpos, "rs"):
                            continue
                        if ch in "([{":
                            depth += 1
                        elif ch in ")]}":
                            depth -= 1
                        elif ch == ";" and depth <= 0:
                            cut = cpos
                            break
                    assigns.append((m.start(), m.start(2),
                                    m.group(1), rhs[:cut]))
                    # The patterns' RHS is greedy; resume after this
                    # statement so a second assignment on the same
                    # line is still seen.
                    pos = m.start(2) + cut + 1
            assigns.sort(key=lambda a: a[0])
            seen_rhs = set()
            for _start, rhs_start, var, rhs in assigns:
                if rhs_start in seen_rhs:
                    continue
                seen_rhs.add(rhs_start)
                core = unwrap(rhs)
                if "match" in rhs:
                    # Arms may sit on the following lines; gather
                    # them so a match-allowlist reads as fixed.
                    block = rhs
                    for extra in rs_code[idx:idx + 6]:
                        block += " " + extra
                        if "};" in extra:
                            break
                    if match_fixed(block, literal_vars):
                        literal_vars.add(var)
                        built.discard(var)
                        param_vars.discard(var)
                        continue
                if fixed_expr(rhs, literal_vars):
                    literal_vars.add(var)
                    built.discard(var)
                    param_vars.discard(var)
                elif dynamic_expr(rhs, built, literal_vars) \
                        or _rs_rhs_built(rhs) \
                        or any(ctx.flow(rhs, idx)):
                    # A tainted RHS (env::args joined into a path,
                    # say) taints the variable it lands in.
                    built.add(var)
                    literal_vars.discard(var)
                    param_vars.discard(var)
                elif (re.fullmatch(r"[A-Za-z_]\w*", core)
                        and core in param_vars) or any(
                            re.search(r"\b" + re.escape(v) + r"\b",
                                      _strip_strings(rhs))
                            for v in param_vars):
                    # Caller-supplied input propagates through
                    # copies, wrappers and joins alike.
                    param_vars.add(var)
                    built.discard(var)
                    literal_vars.discard(var)
                else:
                    built.discard(var)
                    literal_vars.discard(var)
                    param_vars.discard(var)
            for m in re.finditer(
                    r"\b([A-Za-z_]\w*)\s*\.\s*push(?:_str)?\s*\(",
                    code):
                args = call_args(code[m.start():], r"\bpush(?:_str)?",
                                 lang="rs")
                if args is not None and not fixed_expr(
                        _first_arg(args), literal_vars):
                    built.add(m.group(1))
                    literal_vars.discard(m.group(1))
                    param_vars.discard(m.group(1))
            for m in re.finditer(
                    r"\b([A-Za-z_]\w*)\s*\+=\s*([^;]+);", code):
                if not fixed_expr(m.group(2), literal_vars):
                    built.add(m.group(1))
                    literal_vars.discard(m.group(1))
                    param_vars.discard(m.group(1))
            for m in re.finditer(r"\bwrite(?:ln)?!\s*\(", code):
                args = call_args(code[m.start():], r"\bwrite(?:ln)?!",
                                 lang="rs")
                if args is None:
                    continue
                parts = _split_top_level_args(args)
                if len(parts) < 2:
                    continue
                target = parts[0].strip().lstrip("&").strip()
                target = target.removeprefix("mut ").strip()
                if re.fullmatch(r"[A-Za-z_]\w*", target) and (
                        "{" in parts[1]
                        or not fixed_expr(parts[1], literal_vars)):
                    built.add(target)
                    literal_vars.discard(target)
                    param_vars.discard(target)
        return built, literal_vars, param_vars

    hit_lines = set()
    for i, code in enumerate(rs_code, 1):
        for pat in sink_pats:
            if i in hit_lines:
                break
            sink_starts = [m.start() for m in re.finditer(pat, code)
                           if not _in_string(code, m.start(), "rs")]
            if not sink_starts:
                continue
            for args in _iter_call_args(ctx.lines, i, pat):
                expr = _first_arg(args)
                if expr is None or not expr.strip():
                    continue
                built, literal_vars, param_vars = state_asof(
                    i, sink_starts[0])
                if fixed_expr(expr, literal_vars):
                    continue
                core = unwrap(expr)
                taint_var, taint_src = ctx.flow(expr, i)
                param_hit = (
                    (re.fullmatch(r"[A-Za-z_]\w*", core) is not None
                     and core in param_vars)
                    or any(re.search(r"\b" + re.escape(v) + r"\b",
                                     _strip_strings(expr))
                           for v in param_vars))
                if not (taint_var or taint_src or param_hit
                        or dynamic_expr(expr, built, literal_vars)):
                    continue
                out.append(ctx.hit(
                    "LIB002", "high",
                    "Native library loaded from a user-controlled "
                    "path (Rust)", i,
                    "libloading::Library::new() loads a shared object "
                    "and runs its initializers immediately with the "
                    "process's privileges — a library path the user "
                    "controls is arbitrary native code execution "
                    "(CWE-829).",
                    "Load only libraries from a fixed, allowlisted "
                    "directory: resolve the requested name against a "
                    "hardcoded list and reject anything else.",
                    taint=_taint_note(taint_var, taint_src,
                                      "Library::new")))
                hit_lines.add(i)
                break
    return out


# JS trivia (whitespace and comments) and an empty block made only of it.
_JS_TRIVIA = r"(?:\s|//[^\n]*|/\*[\s\S]*?\*/)*"
_JS_EMPTY_BLOCK = r"\{" + _JS_TRIVIA + r"\}"
_JS_EMPTY_CATCH = re.compile(
    # A catch clause follows the try block's closing brace, which keeps a
    # method that happens to be named `catch() {}` out:
    #   } catch (e) { }   /   } catch { }
    r"\}" + _JS_TRIVIA + r"(?P<clause>catch)" + _JS_TRIVIA
    + r"(?:\([^()]*\)" + _JS_TRIVIA + r")?" + _JS_EMPTY_BLOCK
    # promise.catch(() => {}) / .catch(({ code }) => {}) / .catch(function (e) {})
    + r"|\.(?P<method>catch)" + _JS_TRIVIA + r"\(" + _JS_TRIVIA
    + r"(?:(?:async" + _JS_TRIVIA + r")?(?:\([^()]*\)|[\w$]+)" + _JS_TRIVIA + r"=>"
    + r"|(?:async" + _JS_TRIVIA + r")?function\b" + _JS_TRIVIA + r"[\w$]*" + _JS_TRIVIA
    + r"\([^()]*\))" + _JS_TRIVIA + _JS_EMPTY_BLOCK + _JS_TRIVIA + r"\)")
# PHP: `} catch (Exception $e) {}` (PHP 8 also allows `catch (Exception) {}`).
# PHP comments include `#`, and it has no promise-style .catch() handlers.
# Comments and quoted strings are masked before this expression is used, so
# trivia is whitespace only and cannot backtrack across comment boundaries.
_PHP_TRIVIA = r"\s*"
_PHP_EMPTY_CATCH = re.compile(
    r"(?<=\})" + _PHP_TRIVIA + r"(?P<clause>catch)" + _PHP_TRIVIA
    + r"\([^()]*\)" + _PHP_TRIVIA
    + r"\{" + _PHP_TRIVIA + r"\}", re.IGNORECASE)
# C#: `} catch { }`, `} catch (Exception) { }`, `} catch (Exception ex) { }`.
# C# uses `//` and `/* */` comments like JS, so the JS trivia class fits. A
# `when (...)` filter narrows the catch and is left silent on purpose (issue
# #592 recommends it as a fix), which falls out of the pattern: after the
# optional exception list the next token must be the empty block.
_CS_EMPTY_CATCH = re.compile(
    r"\}" + _JS_TRIVIA + r"(?P<clause>catch)" + _JS_TRIVIA
    + r"(?:\([^()]*\)" + _JS_TRIVIA + r")?" + _JS_EMPTY_BLOCK)


# Go: `if err != nil {}` — the error check whose body is empty or
# comment-only. The error variable is `err` or a named variant
# (`err2`, `readErr`, ...); an optional init statement
# (`if err := f(); err != nil {`) is allowed. Comments, strings and
# rune literals are masked before this expression is used, so trivia
# is whitespace only and a pattern named only in a comment or a
# string stays silent.
_GO_EMPTY_ERR_CHECK = re.compile(
    r"\b(?P<clause>if)\s+(?:[^;{}]*;\s*)?"
    r"(?P<var>\w*[Ee]rr\w*)\s*!=\s*nil\s*\{\s*\}")


def _php_mask_strings_and_comments(text):
    """Replace PHP comments and quoted strings with spaces, preserving offsets."""
    masked = list(text)
    i = 0

    def blank(start, end):
        for pos in range(start, end):
            if text[pos] not in "\r\n":
                masked[pos] = " "

    while i < len(text):
        if text.startswith("<<<", i):
            opener = re.match(
                r"<<<[ \t]*(?:'(?P<nowdoc>[A-Za-z_]\w*)'|"
                r'"(?P<quoted>[A-Za-z_]\w*)"|(?P<plain>[A-Za-z_]\w*))'
                r"[ \t]*\r?\n", text[i:])
            if opener:
                label = (opener.group("nowdoc") or opener.group("quoted")
                         or opener.group("plain"))
                start = i
                body_start = i + opener.end()
                terminator = re.compile(
                    r"(?m)^[ \t]*" + re.escape(label)
                    + r"(?=\s*(?:;|,|\)|\]|\}|$))").search(
                        text, body_start)
                i = terminator.end() if terminator else len(text)
                blank(start, i)
                continue
        if text.startswith(("//", "/*"), i):
            start = i
            if text.startswith("//", i):
                newline = text.find("\n", i + 2)
                i = len(text) if newline < 0 else newline
            else:
                close = text.find("*/", i + 2)
                i = len(text) if close < 0 else close + 2
            blank(start, i)
            continue
        if text[i] == "#" and not text.startswith("#[", i):
            start = i
            newline = text.find("\n", i + 1)
            i = len(text) if newline < 0 else newline
            blank(start, i)
            continue
        if text[i] in "'\"`":
            start = i
            quote = text[i]
            i += 1
            while i < len(text):
                if text[i] == "\\":
                    i += 2
                elif text[i] == quote:
                    i += 1
                    break
                else:
                    i += 1
            i = min(i, len(text))
            blank(start, i)
            continue
        i += 1
    return "".join(masked)


def _go_mask_strings_and_comments(text):
    """Replace Go comments, strings and rune literals with spaces,
    preserving offsets, so a pattern named only in a comment or a
    string literal is not mistaken for code. Raw strings span lines
    (no escapes inside); interpreted strings and rune literals end
    at the line, like the language requires."""
    masked = list(text)
    i = 0

    def blank(start, end):
        for pos in range(start, end):
            if text[pos] not in "\r\n":
                masked[pos] = " "

    while i < len(text):
        if text.startswith("//", i):
            start = i
            newline = text.find("\n", i + 2)
            i = len(text) if newline < 0 else newline
            blank(start, i)
            continue
        if text.startswith("/*", i):
            start = i
            close = text.find("*/", i + 2)
            i = len(text) if close < 0 else close + 2
            blank(start, i)
            continue
        if text[i] == "`":
            start = i
            close = text.find("`", i + 1)
            i = len(text) if close < 0 else close + 1
            blank(start, i)
            continue
        if text[i] in "\"'":
            start = i
            quote = text[i]
            i += 1
            while i < len(text):
                if text[i] == "\\":
                    i += 2
                elif text[i] == quote:
                    i += 1
                    break
                elif text[i] == "\n":
                    break
                else:
                    i += 1
            i = min(i, len(text))
            blank(start, i)
            continue
        i += 1
    return "".join(masked)


def rule_EXC001(ctx):
    """Exception silently swallowed: Python except: pass, JS empty catch,
    Go empty if err != nil."""
    out = []
    lines = ctx.lines
    if ctx.lang == "go":
        # Only an empty body (whitespace or comments) counts, so an
        # error check that logs, returns or handles the error stays
        # silent. The finding goes on the line of the `if`.
        text = _go_mask_strings_and_comments("\n".join(lines))
        line_starts = [0]
        for pos, char in enumerate(text):
            if char == "\n":
                line_starts.append(pos + 1)
        for m in _GO_EMPTY_ERR_CHECK.finditer(text):
            out.append(ctx.hit(
                "EXC001", "medium",
                "Error silently swallowed (empty if err != nil block)",
                bisect.bisect_right(line_starts, m.start("clause")),
                "An empty `if err != nil {}` block discards the error "
                "and lets the program continue as if the operation "
                "succeeded — failed reads, writes and network calls "
                "vanish without a trace.",
                "Handle the error, return it, or at minimum log it "
                "with enough context to debug later."))
        return out
    if ctx.lang in ("js", "php", "cs"):
        # Only an empty body (whitespace or comments) counts, so a catch
        # that logs, rethrows or handles the error stays silent. The
        # finding goes on the line of the `catch` keyword.
        text = "\n".join(lines)
        line_starts = [0]
        for pos, char in enumerate(text):
            if char == "\n":
                line_starts.append(pos + 1)
        if ctx.lang == "php":
            text = _php_mask_strings_and_comments(text)
        pat = {"js": _JS_EMPTY_CATCH, "php": _PHP_EMPTY_CATCH,
               "cs": _CS_EMPTY_CATCH}[ctx.lang]
        for m in pat.finditer(text):
            at = m.start("clause") if m.group("clause") else m.start("method")
            out.append(ctx.hit(
                "EXC001", "medium",
                "Exception silently swallowed (empty catch)",
                bisect.bisect_right(line_starts, at),
                "An empty catch block (or a .catch() handler that does "
                "nothing) hides bugs, failed writes and security errors "
                "alike — the program continues as if the operation "
                "succeeded, and a rejected promise vanishes without a "
                "trace.",
                "Handle the error, rethrow it, or at minimum log it with "
                "enough context to debug later."))
        return out
    for i, line in enumerate(lines, 1):
        m = re.match(r"\s*except\b[^:]*:\s*(pass)?\s*$", line)
        if not m:
            continue
        if m.group(1):
            swallowed = True
        else:
            swallowed = False
            for nxt in lines[i:]:
                if not nxt.strip():
                    continue
                swallowed = nxt.strip() == "pass"
                break
        if swallowed:
            out.append(ctx.hit(
                "EXC001", "medium",
                "Exception silently swallowed (except: pass)", i,
                "Catching an exception and doing nothing hides bugs, "
                "failed writes and security errors alike — the program "
                "continues as if the operation succeeded (Bandit's "
                "B110 try/except/pass).",
                "Handle the error, re-raise it, or at minimum log it "
                "with enough context to debug later."))
    return out


_ASSERT001_RE = re.compile(
    r"^\s*assert\b.*\b(req\.|request\.|input\b|params?\b|args\b|"
    r"headers\b|cookies?\b|session\b|user\b|auth|token)", re.I)


def rule_ASSERT001(ctx):
    """Assert used as runtime input validation (Python, PHP and C#)."""
    out = []
    if ctx.lang == "php":
        pat = re.compile(
            r"^\s*assert\s*\(.*\b(\$_GET|\$_POST|\$_REQUEST|\$_COOKIE|"
            r"\$_SESSION|\$_SERVER|\$user\b|auth|isAdmin|isAuthenticated|"
            r"permission|role\b|token|password|session\b|request\b)",
            re.I)
        for i, line in enumerate(ctx.lines, 1):
            code = _strip_line_comment(line, ("//", "#"))
            m = pat.search(code)
            if not m or _in_string(code, m.start(), "php"):
                continue
            out.append(ctx.hit(
                "ASSERT001", "medium",
                "assert used as runtime validation", i,
                "PHP compiles out assert() calls when zend.assertions "
                "is -1 in the production php.ini, so a check guarding "
                "user input, auth or permissions silently disappears "
                "in production.",
                "Validate with a real if/throw: if (!...) throw ... . "
                "Keep assert for internal invariants that must never "
                "fail."))
        return out
    if ctx.lang == "cs":
        # C# (issue #851): Debug.Assert is stripped from Release builds
        # (and Trace.Assert when TRACE is undefined), so the same hole
        # as Python's assert under -O and PHP's assert() under
        # zend.assertions=-1. The keyword list mirrors the Python
        # branch: only an assert whose condition mentions request /
        # user / auth / token / permission / role / session values
        # fires; a pure internal invariant stays silent.
        pat = re.compile(
            r"\b(?:Debug|Trace)\.Assert\s*\(.*\b("
            r"Request\b|req\.|input\b|params?\b|args\b|"
            r"headers?\b|cookies?\b|session\b|user\b|auth|token|"
            r"password|permission|role\b|isAdmin|IsAuthenticated|"
            r"currentUser)",
            re.I)
        for i, line in enumerate(ctx.lines, 1):
            code = _strip_line_comment(line, ("//",))
            m = pat.search(code)
            if not m or _in_string(code, m.start(), "cs"):
                continue
            out.append(ctx.hit(
                "ASSERT001", "medium",
                "assert used as runtime validation", i,
                "C# strips Debug.Assert calls from Release builds (and "
                "Trace.Assert when TRACE is undefined), so a check "
                "guarding user input, auth or permissions silently "
                "disappears in production.",
                "Validate with a real if/throw: if (!...) throw ... . "
                "Keep assert for internal invariants that must never "
                "fail."))
        return out
    pat = _ASSERT001_RE
    for i, line in enumerate(ctx.lines, 1):
        if pat.search(line):
            out.append(ctx.hit(
                "ASSERT001", "medium",
                "assert used as runtime validation", i,
                "Python strips assert statements entirely when run "
                "with -O / PYTHONOPTIMIZE, so a check guarding user "
                "input, auth or permissions silently disappears in "
                "optimized production runs (Bandit's B101).",
                "Validate with a real if/raise: if not condition: "
                "raise ValueError(...). Keep assert for internal "
                "invariants that must never fail."))
    return out


_CLEAR001_PATS = {
    "py": [re.compile(r"\bimport\s+(?:ftplib|telnetlib)\b"),
           re.compile(r"\b(?:ftplib\.FTP|telnetlib\.Telnet)\s*\(")],
    "php": [re.compile(r"\bftp_connect\s*\("), re.compile(r"\bftp_login\s*\(")],
    "js": [re.compile(r"\brequire\s*\(\s*['\"](?:ftp|telnet-client)['\"]\s*\)"),
           re.compile(r"\bfrom\s+['\"](?:ftp|telnet-client)['\"]")],
    "go": [re.compile(r"\"net/textproto\".*telnet|\"github\.com/.*telnet")],
    "rb": [re.compile(r"\brequire\s*\(?\s*['\"]net/(?:ftp|telnet)['\"]"),
           re.compile(r"\bNet::(?:FTP|Telnet)\s*\.\s*(?:new|open)\b")],
    # C# (issue #785): FtpWebRequest is .NET's built-in FTP client
    # and sends credentials and data in cleartext; WebRequest.Create
    # with an ftp:// URL is the same sink without the cast. An
    # https:// URL stays silent (the second pattern requires the
    # ftp:// scheme right after the opening quote).
    "cs": [re.compile(r"\bFtpWebRequest\s*\.\s*Create\s*\("),
           re.compile(r"""\bWebRequest\s*\.\s*Create\s*\(\s*["']ftp://""")],  # loophalt: skip=REDOS002
    # Rust (issue #840): FtpStream::connect is the ftp / suppaftp
    # crates' plain-FTP entry point and sends credentials and data
    # in cleartext. connect_secure is the explicit-TLS (FTPS)
    # variant, so it stays silent — the pattern requires `connect`
    # followed by `(`, not `connect_secure`.
    "rs": [re.compile(r"\bFtpStream\s*::\s*connect\s*\(")],
}


def rule_CLEAR001(ctx):
    """Cleartext FTP/Telnet protocol use."""
    pats = _CLEAR001_PATS
    return regex_rule(
        ctx, "CLEAR001", "medium",
        "Cleartext FTP/Telnet protocol", pats,
        "FTP and Telnet send credentials and data in cleartext — "
        "anyone on the network path can read or modify them, and both "
        "protocols are blocked by most modern compliance baselines "
        "(Bandit B321/B401/B402).",
        "Use the encrypted equivalent: SFTP/FTPS instead of FTP, "
        "SSH instead of Telnet, HTTPS instead of HTTP for anything "
        "sensitive.")


# ---------------------------------------------------------------------------
# Dockerfile rules (competitor study §1.9): a new file type. KICS and
# Checkov made Dockerfile scanning table stakes for org adoption; the
# checks are line-based and need no taint model.
# ---------------------------------------------------------------------------

def rule_DOCK001(ctx):
    """Dockerfile with no USER instruction (container runs as root)."""
    for line in ctx.lines:
        if re.match(r"(?i)\s*USER\s+\S+", line):
            return []
    return [ctx.hit(
        "DOCK001", "medium",
        "Dockerfile has no USER — container runs as root", 1,
        "Without a USER instruction the container's processes run as "
        "root, so a single application compromise is a root compromise "
        "inside the container, with a much shorter path to the host.",
        "Create an unprivileged user in the image and add "
        "`USER <name>` before the entrypoint.")]


def rule_DOCK002(ctx):
    """Base image unpinned or tagged :latest."""
    out = regex_rule(
        ctx, "DOCK002", "medium",
        "Base image unpinned or :latest",
        {"docker": [r"(?i)^\s*FROM\s+(?:--platform=\S+\s+)?[\w./-]+:(?:latest)\b"]},
        "A :latest (or moving) base tag makes builds non-reproducible "
        "and silently pulls whatever upstream publishes next — "
        "including compromised images.",
        "Pin the base image to a specific version tag or, better, a "
        "digest: FROM image:1.2.3@sha256:…")
    # Untagged FROM (no colon at all) is also unpinned.
    for i, line in enumerate(ctx.lines, 1):
        m = re.match(r"(?i)\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", line)
        if m and ":" not in m.group(1) and "@" not in m.group(1) \
                and m.group(1).lower() != "scratch":
            out.append(ctx.hit(
                "DOCK002", "medium",
                "Base image unpinned or :latest", i,
                "This FROM line names no tag or digest, which means "
                ":latest — builds are non-reproducible and silently "
                "pull whatever upstream publishes next.",
                "Pin the base image to a specific version tag or, "
                "better, a digest: FROM image:1.2.3@sha256:…"))
    return out


def rule_DOCK003(ctx):
    """Secret-looking value baked into ENV/ARG."""
    pats = {"docker": [
        r"(?i)^\s*(?:ENV|ARG)\s+[\w.-]*(?:password|passwd|secret|token|"
        r"api[_-]?key|private[_-]?key)[\w.-]*\s*[= ]\s*\S+",
    ]}
    return regex_rule(
        ctx, "DOCK003", "high",
        "Secret value in Dockerfile ENV/ARG", pats,
        "Values set with ENV/ARG are visible to anyone who can pull "
        "the image (docker history / image inspect) — the secret ships "
        "with every copy of the image.",
        "Pass secrets at runtime (orchestrator secrets, --env-file on "
        "a trusted host) or use BuildKit secret mounts; never bake "
        "them into the image.")


def rule_DOCK004(ctx):
    """Remote script piped straight into a shell."""
    pats = {"docker": [
        r"(?i)\b(?:curl|wget)\b[^|&;]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b",
        r"(?i)^\s*ADD\s+https?://",
    ]}
    out = regex_rule(
        ctx, "DOCK004", "high",
        "Remote content fetched and executed / added unverified", pats,
        "Piping a remote script into a shell (or ADD-ing a remote "
        "file) executes whatever the server returns at build time — "
        "no signature, no checksum, no review.",
        "Download the artifact, verify its published checksum or "
        "signature, and COPY the verified file into the image.")
    return out


def rule_DOCK005(ctx):
    """Container runs a shell-form entrypoint / sudo present."""
    pats = {"docker": [
        r"(?i)^\s*RUN\s+.*\bapt-get\s+install\s+[^&;]*\bsudo\b",
        r"(?i)^\s*RUN\s+.*\bapk\s+add\s+[^&;]*\bsudo\b",
    ]}
    return regex_rule(
        ctx, "DOCK005", "medium",
        "sudo installed in the image", pats,
        "sudo inside a container exists to escalate from the app user "
        "to root — the exact step DOCK001's USER instruction is meant "
        "to make hard. Images should not carry privilege-escalation "
        "tools the app does not need.",
        "Drop sudo from the image; run privileged setup steps as root "
        "during build, then switch to the unprivileged USER for the "
        "entrypoint.")


# ---------------------------------------------------------------------------
# IaC wave (giants study 2026-12-01): the Snyk IaC / Checkmarx KICS /
# Sonar IaC lesson — misconfiguration scanning is pattern work a
# single file can do offline. Terraform + Kubernetes checks below;
# commented-out lines never fire (both formats comment with '#').
# ---------------------------------------------------------------------------

def _iac_lines(ctx, include_comments=False):
    """(lineno, line) pairs with blank and comment lines removed."""
    for i, line in enumerate(ctx.lines, 1):
        stripped = line.strip()
        if stripped and (include_comments or not stripped.startswith("#")):
            yield i, line


def rule_TF001(ctx):
    """S3 bucket with a public ACL."""
    out = []
    for i, line in _iac_lines(ctx):
        if re.search(r"""\bacl\s*=\s*"(?:public-read|public-read-write)\"""",
                     line):
            out.append(ctx.hit(
                "TF001", "high", "S3 bucket with a public ACL", i,
                "A public-read or public-read-write ACL makes every "
                "object in the bucket readable (and possibly writable) "
                "by anyone on the internet — the classic S3 breach shape.",
                "Remove the public ACL, keep Block Public Access on, "
                "and grant access through bucket policies scoped to "
                "specific principals."))
    return out


def rule_TF002(ctx):
    """Security-group ingress open to the whole internet."""
    out = []
    lines = list(_iac_lines(ctx))
    for pos, (i, line) in enumerate(lines):
        if not re.search(r"\b(?:cidr_blocks|cidr_ipv4)\b", line):
            continue
        if "0.0.0.0/0" not in line and "::/0" not in line:
            continue
        # only ingress is exposure; a route table's cidr_block (no
        # 's') never matches above, and an egress block in the lines
        # just above cancels the ingress reading
        window = [text for _, text in lines[max(0, pos - 8):pos]]
        last_block = None
        for text in window:
            if re.search(r"\bingress\b", text):
                last_block = "ingress"
            elif re.search(r"\begress\b", text):
                last_block = "egress"
        if last_block == "ingress" or any(
                '"ingress"' in text or "type = \"ingress\"" in text
                for text in window):
            out.append(ctx.hit(
                "TF002", "high", "Security group ingress open to 0.0.0.0/0",
                i,
                "An ingress rule open to the whole internet exposes the "
                "attached instances to scanning and attack from any "
                "source address, on every port the rule covers.",
                "Restrict cidr_blocks to the networks that legitimately "
                "connect (office, VPN, load balancer), one rule per "
                "port."))
    return out


def rule_TF003(ctx):
    """RDS instance with storage encryption explicitly off."""
    out = []
    for i, line in _iac_lines(ctx):
        if re.search(r"\bstorage_encrypted\s*=\s*false\b", line):
            out.append(ctx.hit(
                "TF003", "medium", "RDS storage encryption disabled", i,
                "storage_encrypted = false leaves the database volume, "
                "backups and snapshots unencrypted at rest — anyone "
                "with storage-layer access reads the data directly.",
                "Set storage_encrypted = true (the AWS default for new "
                "instances) and recreate pre-encryption instances from "
                "an encrypted snapshot."))
    return out


def rule_TF004(ctx):
    """IAM policy granting wildcard actions."""
    out = []
    for i, line in _iac_lines(ctx):
        if (re.search(r""""Action"\s*:\s*"\*"|'Action'\s*:\s*'\*'""", line)
                or re.search(r"""\bactions\s*=\s*\[\s*"\*"\s*\]""", line)):
            out.append(ctx.hit(
                "TF004", "medium", "IAM policy allows all actions (*)", i,
                "Action \"*\" grants every API operation the policy "
                "attaches to — combined with a broad Resource it is "
                "full administrative access, far beyond least privilege.",
                "List the specific actions the workload calls "
                "(e.g. \"s3:GetObject\") and scope Resource to the "
                "exact ARNs."))
    return out


def rule_TF012(ctx):
    """EC2 instance explicitly requesting a public IP address."""
    out = []
    pat = re.compile(r"\bassociate_public_ip_address\s*=\s*true\b")
    for i, line in _iac_lines(ctx):
        # Drop string literals and trailing comments first, so a quoted
        # or commented-out assignment cannot fire the rule.
        code = re.sub(r'"(?:\\.|[^"\\])*"', '""', line)
        code = re.sub(r"'(?:\\.|[^'\\])*'", "''", code)
        code = re.split(r"#|//", code, 1)[0]
        if pat.search(code):
            out.append(ctx.hit(
                "TF012", "medium",
                "EC2 instance requests a public IP address", i,
                "associate_public_ip_address = true gives the instance "
                "an internet-routable address, so any permissive security "
                "group rule (or a later one) makes it directly reachable "
                "for scanning and exploitation. Workloads that only need "
                "outbound access belong in a private subnet behind NAT.",
                "Confirm the instance really must be internet-facing. "
                "Prefer a load balancer in front of private instances "
                "and set associate_public_ip_address = false."))
    return out


def rule_TF011(ctx):
    """S3 public access block guardrail disabled."""
    out = []
    flags = (r"block_public_acls|block_public_policy|"
             r"ignore_public_acls|restrict_public_buckets")
    for i, line in _iac_lines(ctx):
        m = re.search(r"^\s*(" + flags + r")\s*=\s*false\b", line)
        if m:
            out.append(ctx.hit(
                "TF011", "high",
                f"S3 public access block disabled ({m.group(1)} = false)",
                i,
                "An aws_s3_bucket_public_access_block flag set to false "
                "turns off the guardrail that blocks public ACLs or "
                "policies on the bucket, re-opening the path to public "
                "exposure that other controls (like a public ACL) rely "
                "on being blocked.",
                "Set block_public_acls, block_public_policy, "
                "ignore_public_acls and restrict_public_buckets to true "
                "so public access stays blocked at the bucket level."))
    return out


def _yaml_scalar_text(text, quote=None):
    """Strip an inline comment without treating quoted # text as a comment."""
    pos = 0
    can_quote = True
    while pos < len(text):
        char = text[pos]
        if quote:
            if quote == '"' and char == "\\":
                pos += 2
                continue
            if char == quote:
                if quote == "'" and text[pos:pos + 2] == "''":
                    pos += 2
                    continue
                quote = None
        elif char in "\"'" and can_quote:
            quote = char
        elif char == "#" and (pos == 0 or text[pos - 1].isspace()):
            return text[:pos].strip(), quote
        if not char.isspace():
            can_quote = char in "[,"
        pos += 1
    return text.strip(), quote


def _yaml_block_values(ctx):
    """Yield block-mapping paths and scalars, excluding YAML text blocks.

    This is a narrow line scanner, not a YAML loader. Flow lists remain
    scalar text for the calling rule to inspect; aliases are not resolved.
    """
    parents = []
    text_indent = None
    quote = None
    flow = None
    for number, line in _iac_lines(ctx, include_comments=True):
        if quote is not None:
            _, quote = _yaml_scalar_text(line, quote)
            continue
        indent = len(line) - len(line.lstrip())
        if text_indent is not None:
            if indent > text_indent:
                continue
            text_indent = None
        if line.lstrip().startswith("#"):
            continue
        if flow is not None:
            value, _ = _yaml_scalar_text(line)
            flow[2].append(value)
            if value.endswith("]"):
                yield flow[0], flow[1], " ".join(flow[2])
                flow = None
            continue
        match = re.match(r"\s*(?:-\s+)?(?P<key>[\w-]+):\s*(?P<value>.*)$", line)
        item = re.match(r"\s*-\s+(.+)$", line) if match is None else None
        # YAML permits a sequence at the same indentation as its key.
        while parents and (indent < parents[-1][0] or
                           (indent == parents[-1][0] and item is None)):
            parents.pop()
        if match:
            key = match.group("key")
            value, quote = _yaml_scalar_text(match.group("value"))
            path = tuple(key for _, key in parents) + (key,)
            if quote is not None:
                continue
            if re.fullmatch(r"[|>][1-9+-]*", value):
                text_indent = match.start("key")
            elif value.startswith("[") and not value.endswith("]"):
                flow = (number, path, [value])
            elif value:
                yield number, path, value
            else:
                parents.append((match.start("key"), key))
        elif item:
            value, quote = _yaml_scalar_text(item.group(1))
            if quote is not None:
                continue
            if re.fullmatch(r"[|>][1-9+-]*", value):
                text_indent = indent
            else:
                yield number, tuple(key for _, key in parents), value
        else:
            parents.clear()


def rule_KUB007(ctx):
    """Kubernetes seccomp profile is Unconfined."""
    out = []
    for number, path, value in _yaml_block_values(ctx):
        if path[-2:] != ("seccompProfile", "type"):
            continue
        unsafe = value.strip("\"'") == "Unconfined"
        if unsafe:
            out.append(ctx.hit(
                "KUB007", "high", "Kubernetes seccomp profile is Unconfined", number,
                "Disabling seccomp removes the syscall filter protecting the host kernel from a compromised container.",
                "Use seccompProfile type RuntimeDefault, or a restricted Localhost profile."))
    return out


def rule_KUB006(ctx):
    """Kubernetes container adds broad capabilities."""
    out = []
    for number, path, value in _yaml_block_values(ctx):
        if path[-2:] != ("capabilities", "add"):
            continue
        values = value[1:-1].split(",") if value.startswith("[") and value.endswith("]") else [value]
        unsafe = any(v.strip().strip("\"'") in {"SYS_ADMIN", "NET_ADMIN", "ALL"}
                     for v in values)
        if unsafe:
            out.append(ctx.hit(
                "KUB006", "high", "Kubernetes container adds broad capabilities", number,
                "SYS_ADMIN, NET_ADMIN and ALL grant broad powers that weaken the container boundary and increase the impact of a compromise.",
                "Drop ALL capabilities and add only the narrow capabilities the workload needs, such as NET_BIND_SERVICE."))
    return out


def rule_KUB001(ctx):
    """Privileged container."""
    out = []
    for i, line in _iac_lines(ctx):
        if re.search(r"\bprivileged:\s*true\b", line):
            out.append(ctx.hit(
                "KUB001", "high", "Privileged container (privileged: true)",
                i,
                "A privileged container gets nearly all host "
                "capabilities and device access — a compromise of the "
                "app is effectively a compromise of the node.",
                "Set privileged: false and grant only the specific "
                "capabilities the workload needs via add: [...]."))
    return out


def rule_KUB002(ctx):
    """Privilege escalation explicitly allowed."""
    out = []
    for i, line in _iac_lines(ctx):
        if re.search(r"\ballowPrivilegeEscalation:\s*true\b", line):
            out.append(ctx.hit(
                "KUB002", "medium",
                "allowPrivilegeEscalation: true", i,
                "With privilege escalation allowed, a process can gain "
                "more privileges than its parent (setuid binaries, "
                "file capabilities), weakening the container boundary.",
                "Set allowPrivilegeEscalation: false in the "
                "container's securityContext."))
    return out


def rule_KUB003(ctx):
    """Pod sharing a host namespace."""
    out = []
    for i, line in _iac_lines(ctx):
        if re.search(r"\bhost(?:Network|PID|IPC):\s*true\b", line):
            out.append(ctx.hit(
                "KUB003", "medium", "Pod shares a host namespace", i,
                "hostNetwork / hostPID / hostIPC put the pod in the "
                "node's own namespace — it can see and reach host "
                "traffic and processes that isolation exists to hide.",
                "Remove the host* flag; expose the workload through a "
                "Service instead of the host network."))
    return out


def rule_KUB004(ctx):
    """Container image unpinned or :latest (the DOCK002 lesson, for
    Kubernetes manifests)."""
    out = []
    for i, line in _iac_lines(ctx):
        m = re.match(r"\s*-?\s*image:\s*(\S+)", line)
        if not m:
            continue
        image = m.group(1).strip("\"'")
        if "@sha256:" in image or "${" in image or "{{" in image:
            continue
        last = image.rsplit("/", 1)[-1]
        if ":" not in last or last.endswith(":latest"):
            out.append(ctx.hit(
                "KUB004", "medium",
                "Container image unpinned or :latest", i,
                "An untagged or :latest image makes deploys "
                "non-reproducible and silently pulls whatever upstream "
                "publishes next — including compromised images.",
                "Pin the image to a specific version tag or, better, "
                "a digest: image: app:1.2.3@sha256:…"))
    return out


# ---------------------------------------------------------------------------
# Wave 3 (competitor study §3 remainder): Brakeman's Rails XSS idiom,
# Bearer-style browser-storage / postMessage checks, Gosec's pprof
# exposure, and archive extraction without a path filter.
# ---------------------------------------------------------------------------

_XSS007_WHY = ("html_safe and raw() mark a string as trusted HTML, "
               "disabling Rails' automatic escaping — if any user input "
               "reaches the string, it renders as live markup "
               "(stored/reflected XSS). This is Brakeman's signature "
               "Rails check.")
_XSS007_FIX = ("Let Rails escape output by default; sanitize rich text "
               "with sanitize() and an allowlist instead of marking it "
               "safe.")


def _xss007_static(expr):
    """True if a raw() / html_safe value is a static string: one
    literal, or a concatenation of literals, with no live
    interpolation. Mirrors how XSS006 treats mark_safe() — the
    bypass itself is the hole, so anything else (a variable, a call,
    a concatenation with user input) is flagged."""
    e = expr.strip()
    if not e:
        return True
    if is_single_string_literal(e):
        return not _rb_interp_present(e)
    # Concatenation of literals ("<b>" + "</b>") is still static:
    # blank the literals and require that nothing but operators,
    # whitespace, parens or digits remain. An interpolated literal
    # survives _rb_strip_literals, so its #{...} still counts.
    stripped = _rb_strip_literals(e)
    stripped = stripped.replace('""', "").replace("''", "").replace(
        "``", "")
    return re.search(r"[A-Za-z_$@]", stripped) is None


def _xss007_safe(expr):
    """True if a raw() / html_safe value is provably harmless: a
    static string, or wrapped in escape() — the safe idiom (XSS006).
    A raw() call around a static string is static too."""
    e = expr.strip()
    if not e:
        return True
    if re.search(r"\bescape\s*\(", e):
        return True  # escape()-wrapped: the safe idiom
    inner = call_args(e, r"\braw")
    if inner is not None and _xss007_static(_first_arg(inner).strip()):
        return True  # raw("<b>hi</b>") is a static literal
    return _xss007_static(e)


def _xss007_receiver(before):
    """The expression immediately before a .html_safe call on a code
    line. Walk back from the call site tracking bracket depth and
    string spans, and stop at the first top-level statement boundary
    (assignment, semicolon, comma, opening bracket, ERB tag opener,
    or a binary operator) — so `a + name.html_safe` yields `name`
    while `escape(params[:name]).html_safe` yields the whole call.
    The ERB output tag is stripped first: _rb_string_spans reads
    `<%=` as a %-literal, which would swallow the receiver."""
    before = re.sub(r"^\s*<%[-=]*\s*", "", before)
    spans = {}
    for s, e, _interp in _rb_string_spans(before):
        spans[e - 1] = s
    depth = 0
    i = len(before) - 1
    while i >= 0:
        if i in spans:
            i = spans[i] - 1
            continue
        ch = before[i]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth:
                depth -= 1
            else:
                break
        elif depth == 0 and ch in ";=,":
            break
        elif depth == 0 and ch in "+-*/%<>!&|?:~^":
            break
        i -= 1
    recv = before[i + 1:].strip()
    recv = re.sub(r"^<%==?\s*", "", recv)
    return recv


def rule_XSS007(ctx):
    """Rails html_safe / raw() on dynamic content (Brakeman's check).

    Issue #216: the old regex fired on any .html_safe, including a
    static literal ("<b>hi</b>".html_safe) and an escape()-wrapped
    value, and the rule never fired on any fixture (issue #372).
    Now it mirrors rule_XSS006: raw(<expr>) / <expr>.html_safe in
    .rb and .erb fire when <expr> is tainted or non-literal, while a
    literal string, an escape()-wrapped value, and plain
    <%= params[:name] %> (default-escaped output) stay silent."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "rb")
        # raw(...): flag when the first argument is not a static
        # literal and not escape()-wrapped.
        for args in call_args_all(code, r"\braw"):
            first = _first_arg(args).strip()
            if not first or _xss007_safe(first):
                continue
            taint_var, taint_src = ctx.flow(first, i)
            out.append(ctx.hit(
                "XSS007", "high",
                "Template escaping bypass via raw()", i,
                _XSS007_WHY, _XSS007_FIX,
                taint=_taint_note(taint_var, taint_src, "raw")))
            break
        else:
            # .html_safe: flag when the receiver is not a static
            # literal and not escape()-wrapped.
            for m in re.finditer(r"\.html_safe\b", code):
                recv = _xss007_receiver(code[:m.start()])
                if not recv or _xss007_safe(recv):
                    continue
                taint_var, taint_src = ctx.flow(recv, i)
                out.append(ctx.hit(
                    "XSS007", "high",
                    "Template escaping bypass via html_safe", i,
                    _XSS007_WHY, _XSS007_FIX,
                    taint=_taint_note(taint_var, taint_src,
                                      "html_safe")))
                break
    return out


def rule_XSS008(ctx):
    """C# Response.Write / WriteAsync of unencoded user input."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "cs")
        args = call_args(code, r"Response\.Write(?:Async)?")
        if args is None or is_string_literal(args.strip()):
            continue
        if re.search(r"\b(HtmlEncode|HtmlEncoder)\b", args):
            continue  # encoded: safe (XSS004's htmlspecialchars precedent)
        taint_var, taint_src = ctx.flow(args, i)
        dynamic = (_cs_interp_present(args)
                   or re.search(r'"\s*\+\s*|\+\s*"', args) is not None
                   or _first_arg(args).strip() in ctx.formatted_at(i))
        if taint_var or taint_src or dynamic:
            out.append(ctx.hit(
                "XSS008", "high", "Unencoded user input via Response.Write (C#)",
                i,
                "Response.Write sends the value to the browser without "
                "HTML-encoding it — user input renders as live markup "
                "(reflected XSS: session theft, defacement, malware).",
                "HTML-encode the value (HttpUtility.HtmlEncode / "
                "HtmlEncoder.Default.Encode) or render it through a "
                "Razor view, which encodes by default.",
                taint=_taint_note(taint_var, taint_src, "Response.Write")))
    return out


def rule_LS001(ctx):
    """Tokens/secrets stored in localStorage/sessionStorage."""
    pats = {"js": [
        r"\b(?:localStorage|sessionStorage)\s*\.\s*setItem\s*\(\s*['\"][^'\"]*"
        r"(?:token|jwt|secret|password|passwd|auth|session|api[_-]?key)",
        r"\b(?:localStorage|sessionStorage)\s*(?:\[|\.)\s*\[?\s*['\"]?"
        r"(?:access[_-]?token|refresh[_-]?token|id[_-]?token|jwt)",
    ]}
    return regex_rule(
        ctx, "LS001", "medium",
        "Token or secret stored in web storage", pats,
        "localStorage/sessionStorage is readable by every script on "
        "the page, so one XSS anywhere exfiltrates stored tokens — "
        "and unlike cookies, storage entries cannot be marked "
        "HttpOnly.",
        "Keep session tokens in HttpOnly, Secure, SameSite cookies; "
        "store only non-sensitive preferences in web storage.")


def rule_MSG001(ctx):
    """postMessage sent without a target origin."""
    pats = {"js": [
        r"\.postMessage\s*\([^,]+,\s*['\"]\*['\"]\s*\)",
    ]}
    return regex_rule(
        ctx, "MSG001", "medium",
        "postMessage with wildcard target origin", pats,
        "postMessage(data, '*') delivers the message to any window "
        "that holds a reference — a malicious frame or popup receives "
        "whatever the message carries, including tokens.",
        "Pass the exact expected origin as the second argument, and "
        "validate event.origin in every message listener.")


def rule_PPROF001(ctx):
    """Go net/http/pprof exposed."""
    pats = {"go": [
        r"_\s+\"net/http/pprof\"",
        r"\bpprof\.(?:Handler|Index|Cmdline|Profile|Symbol|Trace)\b",
    ]}
    return regex_rule(
        ctx, "PPROF001", "medium",
        "Go pprof debug endpoints exposed", pats,
        "net/http/pprof serves heap/goroutine profiles and the "
        "command line over HTTP — in production it leaks memory "
        "contents (often secrets) and enables profiling-based DoS.",
        "Import pprof only in debug builds, or serve it on a "
        "separate authenticated admin listener — never the public "
        "mux.")


def rule_EXTRACT001(ctx):
    """Archive extraction without a path-traversal filter."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if ctx.lang == "py" and re.search(r"\.extractall\s*\(", line) \
                and "filter=" not in line:
            out.append(ctx.hit(
                "EXTRACT001", "medium",
                "zip/tar extractall without a path filter", i,
                "extractall() without filter='data' (Python 3.12+) "
                "extracts entries exactly as named in the archive — "
                "a crafted ../ member writes outside the target "
                "directory (zip-slip), overwriting code or config.",
                "Pass filter='data' to extractall, or validate every "
                "member name resolves inside the destination before "
                "extracting."))
        elif ctx.lang == "js" and re.search(
                r"\bextractall\s*\(|\bunzipper\s*\.\s*Extract\b", line):
            out.append(ctx.hit(
                "EXTRACT001", "medium",
                "Archive extraction without path validation", i,
                "Extracting an archive without validating member "
                "paths allows zip-slip: a ../ entry writes outside "
                "the destination directory.",
                "Validate each entry path resolves inside the "
                "destination (or use a library that does) before "
                "writing it."))
    return out


# ---------------------------------------------------------------------------
# Rule registry — 126 rules

# ---------------------------------------------------------------------------

RULES = [
    # id,       languages,        check function
    # IaC files carry credentials as often as source code does; the SEC rules
    # cover .tf, Kubernetes YAML and Dockerfiles too (issue #485).
    ("SEC001", ("js", "py", "go", "php", "cs", "rs", "rb",
                "tf", "yaml", "docker"), rule_SEC001),
    ("SEC002", ("js", "py", "go", "php", "cs", "rs", "rb",
                "tf", "yaml", "docker"), rule_SEC002),
    ("SEC003", ("js", "py", "go", "php", "cs", "rs", "rb",
                "tf", "yaml", "docker"), rule_SEC003),
    ("SEC004", ("js", "py", "go", "php", "cs", "rs", "rb",
                "tf", "yaml", "docker"), rule_SEC004),
    ("SEC005", ("js", "py", "go", "php", "cs", "rs", "rb",
                "tf", "yaml", "docker"), rule_SEC005),
    ("SQLI001", ("js",), _sqli_js),
    ("SQLI002", ("py",), _sqli_py),
    ("SQLI003", ("go",), _sqli_go),
    ("SQLI004", ("php",), _sqli_php),
    ("SQLI005", ("rb",), _sqli_rb),
    ("SQLI006", ("cs",), _sqli_cs),
    ("SQLI007", ("rs",), _sqli_rs),
    ("XSS001", ("js",), rule_XSS001),
    ("XSS002", ("js",), rule_XSS002),
    ("XSS003", ("js",), rule_XSS003),
    ("XSS004", ("php",), rule_XSS004),
    ("CMD001", ("js",), rule_CMD001),
    ("CMD002", ("py",), rule_CMD002),
    ("CMD003", ("go",), rule_CMD003),
    ("CMD004", ("php",), rule_CMD004),
    ("CMD005", ("rb",), rule_CMD005),
    ("CMD006", ("cs",), rule_CMD006),
    ("CMD007", ("rs",), rule_CMD007),
    ("CMD008", ("rb",), rule_CMD008),
    ("PATH001", ("js", "py", "go", "php", "rb", "rs"), rule_PATH001),
    ("PATH002", ("js", "py", "go", "php", "rs", "cs"), rule_PATH002),
    ("PATH003", ("py", "js", "php", "rs"), rule_PATH003),
    ("RAND001", ("js",), rule_RAND001),
    ("RAND002", ("py",), rule_RAND002),
    ("RAND003", ("go",), rule_RAND003),
    ("CRY001", ("js", "py", "go", "php", "rb", "cs", "rs"), rule_CRY001),
    ("CRY002", ("js", "py", "go", "php", "rb", "cs", "rs"), rule_CRY002),
    ("CRY006", ("js", "py", "go", "php", "rb", "cs", "rs"), rule_CRY006),
    ("CRY007", ("js", "py", "cs", "php", "go", "rb", "rs"), rule_CRY007),
    ("CRY008", ("js", "py", "go", "php", "cs", "rb", "rs"), rule_CRY008),
    ("CRY009", ("js", "py", "go", "php", "cs", "rb", "rs"), rule_CRY009),
    ("CRY010", ("js", "py", "go", "php", "cs", "rb", "rs"), rule_CRY010),
    ("CRY011", ("js", "py", "go", "php", "cs", "rb", "rs"), rule_CRY011),
    ("CRY003", ("js", "py", "go", "php", "cs", "rs"), rule_CRY003),
    ("CRY004", ("js", "py", "go", "php", "rb", "cs", "rs"), rule_CRY004),
    ("EVAL001", ("js", "py", "go", "php"), rule_EVAL001),
    ("EVAL002", ("js",), rule_EVAL002),
    ("EVAL003", ("php",), rule_EVAL003),
    ("EVAL004", ("rb",), rule_EVAL004),
    ("EVAL005", ("js",), rule_EVAL005),
    ("EVAL006", ("py",), rule_EVAL006),
    ("EVAL007", ("rb",), rule_EVAL007),
    ("EVAL008", ("js",), rule_EVAL008),
    ("LIB001", ("py", "php", "js"), rule_LIB001),
    ("EVAL009", ("php",), rule_EVAL009),
    ("SSRF001", ("js", "py", "go", "php", "rb", "cs", "rs"), rule_SSRF001),
    ("AUTH001", ("js", "py", "go", "php", "rb", "cs", "rs"), rule_AUTH001),
    ("CORS001", ("js", "py", "go", "php", "rs"), rule_CORS001),
    ("JWT001", ("js", "py", "php", "go", "rs", "cs"), rule_JWT001),
    ("TLS001", ("js", "py", "php", "rb", "rs"), rule_TLS001),
    ("DBG001", ("js", "py", "go", "php", "rb", "cs", "rs"), rule_DBG001),
    ("ERR001", ("js", "py", "go", "php", "rb", "cs"), rule_ERR001),
    ("PROTO001", ("js",), rule_PROTO001),
    ("DESER001", ("js", "py", "php", "cs"), rule_DESER001),
    ("NOSQL001", ("js", "py", "php", "go", "cs", "rs"), rule_NOSQL001),
    ("XXE001", ("py", "php", "cs"), rule_XXE001),
    ("REDIR001", ("js", "py", "go", "php", "rb", "cs"), rule_REDIR001),
    ("ZIP001", ("js", "py", "php", "go", "rb", "cs"), rule_ZIP001),
    ("CSRF001", ("js", "py", "go", "php", "rs"), rule_CSRF001),
    ("CSRF002", ("rb", "py"), rule_CSRF002),
    ("UPL001", ("js", "py", "php", "go", "rb", "cs"), rule_UPL001),
    ("REDOS001", ("js", "py", "go", "php", "rb", "rs", "cs"), rule_REDOS001),
    ("REDOS002", ("js", "py", "go", "php", "rb"), rule_REDOS002),
    ("JWT002", ("js", "py", "php", "go", "rb", "rs", "cs"), rule_JWT002),
    ("TLS002", ("js", "py", "go", "php", "rb", "cs", "rs"), rule_TLS002),
    ("CRY005", ("js", "py", "php", "go", "cs", "rs"), rule_CRY005),
    ("LOG001", ("js", "py", "go", "php", "rb", "cs", "rs"), rule_LOG001),
    ("LOG002", ("js", "py", "go", "php", "rb", "cs"), rule_LOG002),
    ("LDAP001", ("js", "py", "php", "rb", "cs", "rs"), rule_LDAP001),
    ("HDR001", ("js", "py", "go", "php", "cs", "rs"), rule_HDR001),
    ("HDR002", ("js", "py", "go", "php", "rb"), rule_HDR002),
    ("SSTI001", ("js", "py", "go", "php", "rb", "rs", "cs"), rule_SSTI001),
    ("COOKIE001", ("js", "py", "php", "rb", "rs", "go"), rule_COOKIE001),
    ("RAND004", ("php",), rule_RAND004),
    ("RAND005", ("rb",), rule_RAND005),
    ("TLS003", ("js", "py", "php", "rb", "rs"), rule_TLS003),
    ("TLS004", ("go",), rule_TLS004),
    ("TLS005", ("cs",), rule_TLS005),
    ("CORS002", ("js", "py", "go", "php", "rb", "rs", "cs"), rule_CORS002),
    ("CRLF001", ("js", "py", "php", "rb", "cs"), rule_CRLF001),
    ("CRLF002", ("php",), rule_CRLF002),
    ("CMP001", ("js", "py", "go", "php", "rb", "cs"), rule_CMP001),
    ("REDIR002", ("js",), rule_REDIR002),
    ("XXE002", ("js",), rule_XXE002),
    ("XSS005", ("js", "go", "py", "rb", "cs", "php"), rule_XSS005),
    ("DESER002", ("js", "py"), rule_DESER002),
    ("XSS006", ("py",), rule_XSS006),
    ("DESER003", ("rb",), rule_DESER003),
    ("DESER004", ("cs",), rule_DESER004),
    ("MASS001", ("rb", "py", "go", "rs"), rule_MASS001),
    ("DISP001", ("rb", "php", "py", "go", "cs"), rule_DISP001),
    ("SEC006", ("js", "py", "go", "php", "rb", "cs", "rs",
                "tf", "yaml", "docker"), rule_SEC006),
    ("SEC007", ("py", "js", "rb", "cs", "go"), rule_SEC007),
    ("PERM001", ("js", "py", "go", "php", "rb", "rs", "cs"), rule_PERM001),
    ("BIND001", ("js", "py", "go", "php", "rb", "rs", "cs"), rule_BIND001),
    ("SSH001", ("js", "py", "go", "php", "rb", "rs", "cs"), rule_SSH001),
    ("TIMEOUT001", ("py", "rb", "js", "rs", "cs"), rule_TIMEOUT001),
    ("DOS001", ("go", "py", "cs", "js"), rule_DOS001),
    ("PLG001", ("go",), rule_PLG001),
    ("LIB002", ("rs",), rule_LIB002),
    ("EXC001", ("py", "js", "php", "go", "cs"), rule_EXC001),
    ("ASSERT001", ("py", "php", "cs"), rule_ASSERT001),
    ("CLEAR001", ("js", "py", "go", "php", "rb", "cs", "rs"), rule_CLEAR001),
    ("DOCK001", ("docker",), rule_DOCK001),
    ("DOCK002", ("docker",), rule_DOCK002),
    ("DOCK003", ("docker",), rule_DOCK003),
    ("DOCK004", ("docker",), rule_DOCK004),
    ("DOCK005", ("docker",), rule_DOCK005),
    ("TMO001", ("go", "js"), rule_TMO001),
    ("XSS007", ("rb",), rule_XSS007),
    ("XSS008", ("cs",), rule_XSS008),
    ("LS001", ("js",), rule_LS001),
    ("MSG001", ("js",), rule_MSG001),
    ("PPROF001", ("go",), rule_PPROF001),
    ("EXTRACT001", ("py", "js"), rule_EXTRACT001),
    ("TF001", ("tf",), rule_TF001),
    ("TF002", ("tf",), rule_TF002),
    ("TF003", ("tf",), rule_TF003),
    ("TF004", ("tf",), rule_TF004),
    ("TF012", ("tf",), rule_TF012),
    ("TF011", ("tf",), rule_TF011),
    ("KUB001", ("yaml",), rule_KUB001),
    ("KUB002", ("yaml",), rule_KUB002),
    ("KUB003", ("yaml",), rule_KUB003),
    ("KUB004", ("yaml",), rule_KUB004),
    ("KUB007", ("yaml",), rule_KUB007),
    ("KUB006", ("yaml",), rule_KUB006),
    ("XPATH001", ("js", "py", "php", "rb", "cs", "rs"), rule_XPATH001),
    ("SES001", ("php", "py"), rule_SES001),

]


# ---------------------------------------------------------------------------
# CWE identifiers (Issue #31)
#
# Every rule in RULES maps to exactly one CWE id. RULE_CWE is the
# single source of truth: rule_cwe() is the only lookup, used by
# Finding (so JSON findings carry it), --rules, --explain, SARIF
# (taxa + rule metadata), the HTML report and the GitLab identifiers
# — the id can never drift between outputs. The selftest asserts
# every registry rule has a non-empty, well-formed CWE-<number> id,
# so a future rule cannot ship without one.
# ---------------------------------------------------------------------------

RULE_CWE = {
    # Secrets / hardcoded credentials (CWE-798); private keys (CWE-321).
    "SEC001": "CWE-798", "SEC002": "CWE-798", "SEC003": "CWE-321",
    "SEC004": "CWE-798", "SEC005": "CWE-798", "SEC006": "CWE-798",
    "SEC007": "CWE-598",
    # World-writable permissions (CWE-732); all-interfaces bind
    # (CWE-200); SSH host-key verification off (CWE-295); HTTP call
    # with no timeout (CWE-400); swallowed exception (CWE-703).
    "PERM001": "CWE-732", "BIND001": "CWE-200", "SSH001": "CWE-295",
    "TIMEOUT001": "CWE-400", "EXC001": "CWE-703",
    # Unbounded request-body read (CWE-400).
    "DOS001": "CWE-400",
    # Native plugin loaded from a user-controlled path (CWE-829).
    "PLG001": "CWE-829",
    # Native library loaded from a user-controlled path (CWE-829).
    "LIB002": "CWE-829",
    # Go HTTP server with no timeouts (CWE-400).
    "TMO001": "CWE-400",
    # assert as validation (CWE-617); cleartext protocols (CWE-319);
    # Dockerfile: root user (CWE-250), unpinned/remote content (CWE-829),
    # baked-in secrets (CWE-798).
    "ASSERT001": "CWE-617", "CLEAR001": "CWE-319",
    "DOCK001": "CWE-250", "DOCK002": "CWE-829", "DOCK003": "CWE-798",
    "DOCK004": "CWE-829", "DOCK005": "CWE-250",
    # wave 3: Rails XSS (CWE-79), web-storage tokens (CWE-922),
    # postMessage origin (CWE-707), pprof exposure (CWE-489 family —
    # debug code in production), zip-slip extraction (CWE-22).
    "XSS007": "CWE-79", "LS001": "CWE-922", "MSG001": "CWE-707",
    "PPROF001": "CWE-489", "EXTRACT001": "CWE-22",
    # IaC wave (2026-12-01): public ACL (CWE-732), open ingress and
    # host namespaces (CWE-200), unencrypted storage (CWE-311),
    # wildcard IAM (CWE-284), privileged containers (CWE-250),
    # unpinned images (CWE-829).
    "TF001": "CWE-732", "TF002": "CWE-200", "TF003": "CWE-311",
    "TF004": "CWE-284", "TF012": "CWE-200", "TF011": "CWE-284", "KUB001": "CWE-250", "KUB002": "CWE-250",
    "KUB003": "CWE-200", "KUB004": "CWE-829", "KUB007": "CWE-693", "KUB006": "CWE-250",
    # SQL injection (CWE-89).
    "SQLI001": "CWE-89", "SQLI002": "CWE-89", "SQLI003": "CWE-89",
    "SQLI004": "CWE-89", "SQLI005": "CWE-89", "SQLI006": "CWE-89", "SQLI007": "CWE-89",
    # Cross-site scripting (CWE-79).
    "XSS001": "CWE-79", "XSS002": "CWE-79", "XSS003": "CWE-79",
    "XSS004": "CWE-79", "XSS005": "CWE-79", "XSS006": "CWE-79",
    "XSS008": "CWE-79",
    # OS command injection (CWE-78).
    "CMD001": "CWE-78", "CMD002": "CWE-78", "CMD003": "CWE-78",
    "CMD004": "CWE-78", "CMD005": "CWE-78", "CMD006": "CWE-78", "CMD007": "CWE-78",
    "CMD008": "CWE-78",
    # Path traversal / Zip Slip (CWE-22).
    "PATH001": "CWE-22", "PATH002": "CWE-22", "ZIP001": "CWE-22",
    # Predictable temporary file (CWE-377; merged into main after the
    # PR base, so the map covers it to stay complete on rebase).
    "PATH003": "CWE-377",
    # Weak randomness (CWE-338).
    "RAND001": "CWE-338", "RAND002": "CWE-338", "RAND003": "CWE-338",
    "RAND004": "CWE-338", "RAND005": "CWE-338",
    # Weak / broken crypto (CWE-327); hardcoded IV (CWE-329);
    # password hashing (CWE-916).
    "CRY001": "CWE-916", "CRY002": "CWE-916", "CRY006": "CWE-916", "CRY007": "CWE-916", "CRY003": "CWE-327",
    "CRY008": "CWE-327", "CRY009": "CWE-327", "CRY010": "CWE-327", "CRY011": "CWE-327",
    "CRY004": "CWE-329", "CRY005": "CWE-327",
    # Code / eval injection (CWE-95); PHP external variable
    # modification (CWE-473); template injection (CWE-1336).
    "EVAL001": "CWE-95", "EVAL002": "CWE-95", "EVAL003": "CWE-473", "EVAL004": "CWE-95", "EVAL005": "CWE-95", "EVAL006": "CWE-706", "EVAL007": "CWE-706", "EVAL008": "CWE-706", "EVAL009": "CWE-94", "SSTI001": "CWE-1336",
    # Native library loaded from a user-controlled path (CWE-829:
    # inclusion of functionality from an untrusted control sphere).
    "LIB001": "CWE-829",
    "SSRF001": "CWE-918",
    "AUTH001": "CWE-306",
    "CORS001": "CWE-942", "CORS002": "CWE-942",
    # JWT signature handling (CWE-347).
    "JWT001": "CWE-347", "JWT002": "CWE-347",
    # TLS: certificate validation (CWE-295), weak protocol (CWE-327).
    "TLS001": "CWE-295", "TLS002": "CWE-327", "TLS003": "CWE-295",
    "TLS004": "CWE-295", "TLS005": "CWE-295",
    "DBG001": "CWE-489",
    "ERR001": "CWE-209",
    "PROTO001": "CWE-1321",
    "DESER001": "CWE-502", "DESER002": "CWE-502", "DESER003": "CWE-502",
    "DESER004": "CWE-502",
    # Mass assignment (CWE-915).
    "MASS001": "CWE-915",
    # Unsafe reflection: externally-controlled input selecting
    # classes or code (CWE-470).
    "DISP001": "CWE-470",
    "NOSQL001": "CWE-943",
    "XXE001": "CWE-611", "XXE002": "CWE-611",
    "REDIR001": "CWE-601", "REDIR002": "CWE-601",
    "CSRF001": "CWE-352", "CSRF002": "CWE-352",
    "UPL001": "CWE-434",
    "REDOS001": "CWE-1333",
    # RegExp built from user input (CWE-1333; merged into main after
    # the PR base, so the map covers it to stay complete on rebase).
    "REDOS002": "CWE-1333",
    "LOG001": "CWE-532",
    "LOG002": "CWE-117",
    "LDAP001": "CWE-90",
    "XPATH001": "CWE-643",
    "HDR001": "CWE-693",
    "HDR002": "CWE-693",
    "COOKIE001": "CWE-614",
    "CRLF001": "CWE-113",
    "CRLF002": "CWE-113",
    "CMP001": "CWE-208",
    # Session fixation (CWE-384).
    "SES001": "CWE-384",
}

# Short names for the CWEs used above (MITRE titles, shortened).
# Used for the SARIF taxa entries.
_CWE_NAMES = {
    "CWE-200": "Exposure of Sensitive Information to an "
               "Unauthorized Actor",
    "CWE-284": "Improper Access Control",
    "CWE-311": "Missing Encryption of Sensitive Data",
    "CWE-250": "Execution with Unnecessary Privileges",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-400": "Uncontrolled Resource Consumption",
    "CWE-617": "Reachable Assertion",
    "CWE-707": "Improper Neutralization",
    "CWE-922": "Insecure Storage of Sensitive Information",
    "CWE-703": "Improper Check or Handling of Exceptional Conditions",
    "CWE-706": "Use of Incorrectly-Resolved Name or Reference",
    "CWE-732": "Incorrect Permission Assignment for Critical Resource",
    "CWE-829": "Inclusion of Functionality from Untrusted Control "
               "Sphere",
    "CWE-22": "Improper Limitation of a Pathname to a Restricted "
              "Directory ('Path Traversal')",
    "CWE-78": "Improper Neutralization of Special Elements used in an "
              "OS Command ('OS Command Injection')",
    "CWE-79": "Improper Neutralization of Input During Web Page "
              "Generation ('Cross-site Scripting')",
    "CWE-89": "Improper Neutralization of Special Elements used in an "
              "SQL Command ('SQL Injection')",
    "CWE-90": "Improper Neutralization of Special Elements used in an "
              "LDAP Query ('LDAP Injection')",
    "CWE-94": "Improper Control of Generation of Code "
              "('Code Injection')",
    "CWE-95": "Improper Neutralization of Directives in Dynamically "
              "Evaluated Code ('Eval Injection')",
    "CWE-113": "Improper Neutralization of CRLF Sequences in HTTP "
               "Headers ('HTTP Response Splitting')",
    "CWE-117": "Improper Output Neutralization for Logs",
    "CWE-208": "Observable Timing Discrepancy",
    "CWE-209": "Generation of Error Message Containing Sensitive "
               "Information",
    "CWE-295": "Improper Certificate Validation",
    "CWE-306": "Missing Authentication for Critical Function",
    "CWE-321": "Use of Hard-coded Cryptographic Key",
    "CWE-323": "Reusing a Nonce, Key Pair in Encryption",
    "CWE-327": "Use of a Broken or Risky Cryptographic Algorithm",
    "CWE-329": "Generation of Predictable IV with CBC Mode",
    "CWE-338": "Use of Cryptographically Weak Pseudo-Random Number "
               "Generator (PRNG)",
    "CWE-347": "Improper Verification of Cryptographic Signature",
    "CWE-352": "Cross-Site Request Forgery (CSRF)",
    "CWE-377": "Insecure Temporary File",
    "CWE-384": "Session Fixation",
    "CWE-434": "Unrestricted Upload of File with Dangerous Type",
    "CWE-470": "Use of Externally-Controlled Input to Select Classes "
               "or Code ('Unsafe Reflection')",
    "CWE-473": "PHP External Variable Modification",
    "CWE-489": "Active Debug Code",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-532": "Insertion of Sensitive Information into Log File",
    "CWE-598": "Use of GET Request Method With Sensitive Query Strings",
    "CWE-601": "URL Redirection to Untrusted Site ('Open Redirect')",
    "CWE-611": "Improper Restriction of XML External Entity Reference",
    "CWE-614": "Sensitive Cookie in HTTPS Session Without 'Secure' "
               "Attribute",
    "CWE-643": "Improper Neutralization of Data within XPath Expressions "
               "('XPath Injection')",
    "CWE-693": "Protection Mechanism Failure",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-862": "Missing Authorization",
    "CWE-915": "Improperly Controlled Modification of "
               "Dynamically-Determined Object Attributes",
    "CWE-916": "Use of Password Hash With Insufficient Computational "
               "Effort",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-942": "Permissive Cross-domain Policy with Untrusted Domains",
    "CWE-943": "Improper Neutralization of Special Elements in Data "
               "Query Logic",
    "CWE-1004": "Sensitive Cookie Without 'HttpOnly' Flag",
    "CWE-1321": "Improperly Controlled Modification of Object "
                "Prototype Attributes ('Prototype Pollution')",
    "CWE-1333": "Inefficient Regular Expression Complexity",
    "CWE-1336": "Improper Neutralization of Special Elements Used in "
                "a Template Engine",
}

# Stable GUID of the CWE taxonomy component in SARIF output (see
# write_sarif): rule relationships and result taxa reference the
# taxonomy through this guid, so consumers can resolve every CWE.
_CWE_TAXONOMY_GUID = "8601c8ac-675e-4b83-93d8-421527d6c754"


def rule_cwe(rule_id):
    """CWE identifier for one rule id, e.g. "CWE-89"; "" when unknown."""
    return RULE_CWE.get(rule_id, "")


def cwe_help_uri(cwe_id):
    """MITRE CWE page for one CWE id, e.g. CWE-89."""
    return f"https://cwe.mitre.org/data/definitions/{cwe_id[4:]}.html"


def cwe_taxa(findings=()):
    """SARIF taxa entries, one per distinct CWE used by RULES.

    In RULES order, each with an id, name, shortDescription and a
    MITRE helpUri, so SARIF consumers can resolve every finding's
    CWE. Per-finding CWE overrides (e.g. COOKIE001 CWE-1004,
    CRY004 CWE-323) are appended after the rule defaults, so a
    finding's CWE always has a taxonomy index; findings with an
    empty CWE are skipped and stay valid. Returns a list of
    (cwe_id, taxa_entry) pairs in order.
    """
    order = []
    for rid, _langs, _fn in RULES:
        cwe = rule_cwe(rid)
        if cwe and cwe not in order:
            order.append(cwe)
    for finding in findings:
        cwe = getattr(finding, "cwe", None)
        if cwe and cwe not in order:
            order.append(cwe)
    return [(cwe, {"id": cwe,
                   "name": _CWE_NAMES.get(cwe, cwe),
                   "shortDescription": {
                       "text": _CWE_NAMES.get(cwe, cwe)},
                   "helpUri": cwe_help_uri(cwe)})
            for cwe in order]


# ---------------------------------------------------------------------------
# Rule metadata for `scan --explain`
#
# The rule functions are the single source of truth for their own
# metadata: each one passes its title, severity, why and fix to
# ctx.hit() or regex_rule(). The helpers below re-read those literals
# from this file's AST at runtime, so the text --explain prints can
# never drift from what a scan actually reports.
# ---------------------------------------------------------------------------

def _unparse(node):
    """Source text for an AST expression node.

    ``ast.unparse()`` exists only from Python 3.9 onward. On 3.8 the
    common expression shapes are rendered by hand so ``_static_str()``
    keeps working (rule metadata uses f-strings, and ``--explain`` must
    still print a non-empty Why/Fix there); anything exotic falls back
    to ``ast.dump()``. The text is only shown inside ``{...}``
    placeholders, so it must stay readable, not byte-perfect.
    """
    if hasattr(ast, "unparse"):
        return ast.unparse(node)
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Constant):
        return repr(node.value)
    if isinstance(node, ast.Attribute):
        return _unparse(node.value) + "." + node.attr
    if isinstance(node, ast.Call):
        args = [_unparse(a) for a in node.args]
        for kw in node.keywords:
            if kw.arg is None:
                args.append("**" + _unparse(kw.value))
            else:
                args.append(kw.arg + "=" + _unparse(kw.value))
        return _unparse(node.func) + "(" + ", ".join(args) + ")"
    if isinstance(node, ast.Subscript):
        return _unparse(node.value) + "[" + _unparse(node.slice) + "]"
    if isinstance(node, ast.Index):  # Python 3.8 wraps slices in Index
        return _unparse(node.value)
    if isinstance(node, ast.ExtSlice):  # Python 3.8 multi-dim slices
        return ", ".join(_unparse(d) for d in node.dims)
    if isinstance(node, ast.Slice):
        parts = ["" if node.lower is None else _unparse(node.lower),
                 "" if node.upper is None else _unparse(node.upper)]
        if node.step is not None:
            parts.append(_unparse(node.step))
        return ":".join(parts)
    if isinstance(node, ast.BinOp):
        ops = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*",
               ast.Div: "/", ast.Mod: "%", ast.Pow: "**",
               ast.LShift: "<<", ast.RShift: ">>", ast.BitOr: "|",
               ast.BitXor: "^", ast.BitAnd: "&", ast.FloorDiv: "//"}
        return _unparse(node.left) + " " + ops[type(node.op)] + " " + _unparse(node.right)
    if isinstance(node, ast.UnaryOp):
        ops = {ast.USub: "-", ast.UAdd: "+", ast.Not: "not ", ast.Invert: "~"}
        return ops[type(node.op)] + _unparse(node.operand)
    if isinstance(node, ast.BoolOp):
        sep = " and " if isinstance(node.op, ast.And) else " or "
        return sep.join(_unparse(v) for v in node.values)
    if isinstance(node, ast.Compare):
        ops = {ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<",
               ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">=",
               ast.Is: "is", ast.IsNot: "is not",
               ast.In: "in", ast.NotIn: "not in"}
        text = _unparse(node.left)
        for op, comp in zip(node.ops, node.comparators):
            text += " " + ops[type(op)] + " " + _unparse(comp)
        return text
    if isinstance(node, ast.IfExp):
        return (_unparse(node.body) + " if " + _unparse(node.test) +
                " else " + _unparse(node.orelse))
    if isinstance(node, ast.JoinedStr):
        parts = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                parts.append(val.value)
            elif isinstance(val, ast.FormattedValue):
                parts.append("{" + _unparse(val.value) + "}")
            else:
                return ast.dump(node)
        return 'f"' + "".join(parts) + '"'
    if isinstance(node, ast.Tuple):
        return "(" + ", ".join(_unparse(e) for e in node.elts) + ")"
    if isinstance(node, ast.List):
        return "[" + ", ".join(_unparse(e) for e in node.elts) + "]"
    if isinstance(node, ast.Dict):
        items = []
        for k, v in zip(node.keys, node.values):
            if k is None:
                items.append("**" + _unparse(v))
            else:
                items.append(_unparse(k) + ": " + _unparse(v))
        return "{" + ", ".join(items) + "}"
    if isinstance(node, ast.Starred):
        return "*" + _unparse(node.value)
    return ast.dump(node)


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
                parts.append("{" + _unparse(val.value) + "}")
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


# Some rules build their finding title (and, for EVAL001/EVAL004/DESER003, the
# why/fix) from the matched sink, e.g. `f"{name}() with dynamic input"`. Real
# findings carry the filled text, but the AST reader below recovers the literal
# with the placeholder still in it, so `--rules --json`, `--explain` and the
# SARIF rule cards showed `{name}()` to users (issue #581). Each such rule gets
# a static catalogue title here; per-finding titles are untouched.
CATALOGUE_TEXT = {
    "CMD004": {"title": "Command injection via a PHP shell function"},
    "TF011": {"title": "Terraform: S3 public access block guardrail disabled"},
    "CMD006": {"title": "Shell invocation via a C# process API"},
    "CRY007": {"title": "Weak bcrypt/argon2 cost factor"},
    "EVAL007": {"title": "Ruby require()/require_relative()/load() with a user-controlled path"},
    "SEC007": {"title": "Credential in URL query string"},
    "SSH001": {"title": "SSH host-key verification disabled"},
    "DESER004": {
        "title": "Unsafe .NET deserializer on user-controlled input",
        "why": "Deserialising attacker-controlled data with "
               "BinaryFormatter, LosFormatter, SoapFormatter or "
               "NetDataContractSerializer is arbitrary code execution "
               "— a crafted payload runs code during deserialization, "
               "before validation can happen.",
        "fix": "Never deserialize untrusted data with an unsafe .NET "
               "formatter. Use System.Text.Json or another safe "
               "format instead.",
    },
    "EVAL001": {
        "title": "eval()/exec() with dynamic input",
        "why": "Evaluating attacker-controlled strings runs them as code in "
               "the app's context — arbitrary code execution.",
        "fix": "Never eval()/exec() dynamic input. Use JSON.parse, "
               "ast.literal_eval, or a proper parser instead.",
    },
    "EVAL004": {
        "title": "Ruby eval()/instance_eval() with dynamic input",
        "why": "Evaluating attacker-controlled strings runs them as code in "
               "the app's context — arbitrary code execution.",
        "fix": "Never eval()/instance_eval() dynamic input. Parse the data "
               "instead of evaluating it.",
    },
    "DESER003": {
        "title": "Ruby object deserialisation on dynamic data",
        "why": "Deserialising data of unknown origin with Marshal is "
               "arbitrary code execution if the data is ever "
               "attacker-controlled.",
        "fix": "Use JSON for untrusted data; never Marshal.load anything you "
               "did not produce yourself.",
    },
    "DISP001": {
        "title": "Dynamic dispatch on user-controlled input",
        "why": "Dynamic dispatch turns a string into a method or attribute "
               "lookup, so a user-controlled name hands the attacker every "
               "method or attribute on the object — including destructive "
               "and private ones.",
        "fix": "Only dispatch names from an allowlist, or map the input to "
               "a fixed set of names.",
    },
}
def _load_all_rule_meta():
    """Metadata variants for every rule in RULES, parsed once.

    Returns {rule_id: [{severity, title, why, fix}, ...]} in source
    order. The rule functions stay the single source of truth — the
    literals are re-read from this file's AST — but the file is parsed
    a single time and the result cached, so emitting SARIF (which needs
    all 126 rules, fired or not) stays fast. Returns {} when the file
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
    for rule_id, static in CATALOGUE_TEXT.items():
        for variant in meta.get(rule_id, ()):
            for key, text in static.items():
                variant[key] = text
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


def _custom_rule_info(rule):
    """get_rule_info()-shaped metadata for a rule from a config file.

    A custom rule has exactly one variant: its own severity, title,
    why and fix. Config files carry no CWE, so "cwe" is "" — the same
    value rule_cwe() gives a built-in with no mapping, which keeps
    explain_rule()'s `if info["cwe"]` working for both branches.
    """
    severity = rule.get("severity", "")
    return {"id": str(rule.get("id", "")),
            "languages": list(rule.get("languages", [])),
            "severity": severity,
            "cwe": "",
            "description": "",
            "custom": True,
            "variants": [{"severity": severity,
                          "title": rule.get("title", ""),
                          "why": rule.get("why", ""),
                          "fix": rule.get("fix", "")}]}


def get_rule_info(rule_id, custom_rules=None):
    """Metadata for one rule ID, or None when the ID is unknown.

    Returns id, languages, severity (the first variant's severity),
    description (the rule function's docstring, or "") and variants,
    a list of {severity, title, why, fix} in source order. Rules from
    a config file are searched after the built-ins, so `--explain`
    knows every id `--rules` lists (issue #200).
    """
    rid = rule_id.strip().upper()
    for _rid, langs, func in RULES:
        if _rid != rid:
            continue
        doc = (func.__doc__ or "").strip()
        variants = _extract_rule_meta(func, rid)
        return {"id": rid, "languages": list(langs),
                "severity": variants[0]["severity"] if variants else "",
                "cwe": rule_cwe(rid),
                "description": doc,
                "variants": variants}
    for rule in custom_rules or ():
        if str(rule.get("id", "")).strip().upper() == rid:
            return _custom_rule_info(rule)
    return None


def explain_rule(rule_id, custom_rules=None):
    """Print one rule's detail for `scan --explain`. Returns exit code."""
    info = get_rule_info(rule_id, custom_rules)
    if info is None:
        valid = [r for r, _, _ in RULES]
        valid += [str(r.get("id", "")) for r in custom_rules or ()]
        close = difflib.get_close_matches(rule_id.strip().upper(), valid,
                                          n=3, cutoff=0.6)
        escaped = rule_id.encode("unicode_escape").decode("ascii")
        print(f"loophalt: unknown rule '{escaped}'", file=sys.stderr)
        if close:
            print(f"did you mean: {', '.join(close)}?", file=sys.stderr)
        print("run `loophalt scan --rules` to list all rule IDs.",
              file=sys.stderr)
        return 2
    if not info["variants"]:
        print(f"loophalt: no metadata found for rule {info['id']} "
              "(internal error)", file=sys.stderr)
        return 2
    print(info["id"] + ("  (custom)" if info.get("custom") else ""))
    print(f"  Languages: {', '.join(info['languages'])}")
    print(f"  Severity: {info['severity']}")
    if info["cwe"]:
        print(f"  CWE: {info['cwe']} ({cwe_help_uri(info['cwe'])})")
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


def rule_catalogue_entry(rule_id):
    """One machine-readable catalogue entry for a rule ID (issue #149).

    The six fields `scan --rules --json` emits, taken from the same
    source `--explain` uses: id, languages, severity, title and cwe (the
    first variant's, matching get_rule_info) and help_uri. Returns
    None when the ID is unknown or the rule has no metadata.
    """
    info = get_rule_info(rule_id)
    if info is None or not info["variants"]:
        return None
    return {"id": info["id"],
            "languages": info["languages"],
            "severity": info["severity"],
            "title": info["variants"][0]["title"],
            "cwe": rule_cwe(info["id"]),
            "help_uri": rule_help_uri(info["id"])}


def write_rules_json(out_path):
    """Write the rule catalogue (issue #149): one JSON object per
    built-in rule, in RULES order. Returns the path written."""
    catalogue = []
    for rule_id, _langs, _func in RULES:
        entry = rule_catalogue_entry(rule_id)
        if entry is not None:
            catalogue.append(entry)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(catalogue, fh, indent=2)
    return out_path
