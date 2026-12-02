"""Loophalt configuration: version, language maps, taint
sources, config-file loading (.loophalt.json) and ignore patterns.
"""

import fnmatch
import json
import os
import re
import sys

VERSION = "1.4.0"
# v5: findings gained taint_trace (wave 2) — older caches lack it and
# would serialize differently from a fresh scan, so they are rescanned.
# v6: Ruby TLS checks require rescanning previously clean Ruby files.
# v6: JWT002 now checks Ruby files, so previous caches need rescanning.
# v7: EXC001 now checks PHP files, so previous caches need rescanning.
# v9: ERR001 now checks Ruby files, so previous caches need rescanning.
CACHE_VERSION = 9

# Home of the rule docs: the README rules table carries one named anchor
# per rule (<a name="rule-sec001">), so every rule links to its own row.
RULE_DOC_URL = "https://github.com/rootsiemen/loophalt"


def rule_help_uri(rule_id):
    """Doc URL for one rule, e.g. .../loophalt#rule-cry002."""
    return f"{RULE_DOC_URL}#rule-{rule_id.lower()}"

# ---------------------------------------------------------------------------
# Finding model
# ---------------------------------------------------------------------------

SEVERITIES = ("critical", "high", "medium")
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2}


# ---------------------------------------------------------------------------
# Language detection
# ---------------------------------------------------------------------------

LANG_BY_EXT = {
    ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js",
    ".ts": "js", ".tsx": "js",          # TypeScript handled by the JS engine
    ".mts": "js", ".cts": "js",         # explicit ESM / CJS TypeScript modules
    ".py": "py", ".pyw": "py",          # .pyw is the Windows GUI script ext
    ".go": "go",
    ".php": "php", ".phtml": "php",
    ".rb": "rb", ".erb": "rb",  # ERB templates scanned as plain Ruby text
    ".rake": "rb", ".gemspec": "rb",    # plain Ruby under another name
    ".tf": "tf",                          # Terraform (IaC wave, 2026-12-01)
    ".yaml": "yaml", ".yml": "yaml",    # Kubernetes manifests live here
}

# Extensionless (or oddly suffixed) files whose name alone settles the
# language. config.ru is listed here rather than mapping all of ".ru",
# which is not a Ruby extension in general.
LANG_BY_NAME = {
    "rakefile": "rb", "gemfile": "rb", "guardfile": "rb",
    "capfile": "rb", "vagrantfile": "rb", "config.ru": "rb",
    "dockerfile": "docker",
}

SHEBANG_SNIFF_BYTES = 128

DEFAULT_EXCLUDES = {
    ".git", "node_modules", "vendor", "__pycache__", ".venv", "venv",
    "dist", "build", ".next", "target", "coverage",
}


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
        # Koa: input lives on ctx.query / ctx.params / ctx.request.body,
        # and on the header accessor ctx.get(...). Boundaries are
        # identifier-aware: (?<![\w$]) keeps myctx.query out (and, as
        # \w is Unicode-aware, a Unicode-prefixed ...ctx out) while
        # still matching this.ctx.query; (?![\w$]) keeps
        # ctx.queryString and ctx.query$custom out.
        r"(?<![\w$])ctx\.(query|params|request\.body|request\.query)(?![\w$])",
        r"(?<![\w$])ctx\.get\s*\(",
        # Full-name `request` objects: Fastify's canonical
        # (request, reply) signature and Express code that names the
        # object `request` instead of `req`. Same boundaries as above:
        # myrequest.query stays out, request.query$custom stays out.
        r"(?<![\w$])request\.(query|body|params|headers|cookies)(?![\w$])",
        # Fastify: the raw Node request object.
        r"(?<![\w$])request\.raw(?![\w$])",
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
    # Ruby (Rails / Sinatra): request params, cookies, body, headers, stdin.
    # request.headers is attacker-controlled input too: copying one
    # into a response header is CRLF001 (issue #298 follow-up).
    "rb": [
        r"\bparams\b",
        r"\bcookies\b",
        r"request\.(body|params|headers)\b",
        r"\bSTDIN\b",
        r"\$stdin\.gets\b",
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
    "rb": [
        # sigiled (@ivar, @@cvar, $gvar) and bare locals; `||=`/`&&=`
        # conditional assignment counts as a source assignment too.
        r"([@$]{1,2}[A-Za-z_]\w*)\s*(?:\|\|=|&&=|=)\s*(.+)",
        r"([A-Za-z_]\w*)\s*(?:\|\|=|&&=|=)\s*(.+)",
    ],
}


# ---------------------------------------------------------------------------
# Inline suppressions:
#   # loophalt: skip              -> every rule on the line
#   # loophalt: skip=SEC001,CRY003
#   // loophalt:ignore SEC001     -> space form, same effect ("ignore"
#                                    is an alias of "skip")
# A suppression comment may also sit on the line immediately ABOVE the
# finding (eslint disable-next-line style, issue #144): it silences the
# next line only, with the same id-list semantics, and stacks with a
# same-line comment (either one suppresses).
# ---------------------------------------------------------------------------

_SKIP_RE = re.compile(r"loophalt\s*:\s*(?:skip|ignore)\b(.*)",
                      re.IGNORECASE)
# Rule ids are LETTERS+DIGITS (SEC001) or underscore-joined words
# (ACME_CHECK): custom ids need not contain digits, so the token
# must not require them -- otherwise a digit-less id in skip=
# matches nothing and _suppressed() falls through to silencing
# the whole line.
_RULE_ID_TOKEN = re.compile(r"[A-Z]{2,}(?:_[A-Z0-9]+)+|[A-Z]{2,}[0-9]+")  # loophalt: skip=REDOS001


def _suppressed(line, rule_id):
    """True when the line carries a loophalt skip/ignore comment that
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
# Config file (.loophalt.json)
# ---------------------------------------------------------------------------

# Custom rule ids: uppercase, start with a letter (e.g. ACME001).
_CUSTOM_ID_RE = re.compile(r"[A-Z][A-Z0-9_]+$")


def _load_custom_rules(data, path):
    """Validate the `custom_rules` array from a config dict (issue #25).

    Returns a list of rule dicts {id, severity, languages, pattern
    (compiled), title, why, fix}. An invalid entry warns on stderr and
    is skipped — a broken custom rule must never kill a scan.
    """
    from .rules import RULES  # lazy: rules imports config
    raw = data.get("custom_rules")
    if raw is None:
        return []
    if not isinstance(raw, list):
        print(f"loophalt: warning: config {path}: ignoring invalid "
              f"custom_rules {raw!r} (expected a list)", file=sys.stderr)
        return []
    known = {r for r, _, _ in RULES}
    langs = sorted(set(LANG_BY_EXT.values()))
    rules = []
    seen = set()
    for i, entry in enumerate(raw):
        if not isinstance(entry, dict):
            print(f"loophalt: warning: config {path}: ignoring invalid "
                  f"custom rule #{i} {entry!r} (expected an object)",
                  file=sys.stderr)
            continue
        rid = entry.get("id")
        if not isinstance(rid, str) or not _CUSTOM_ID_RE.match(
                rid.strip().upper()):
            print(f"loophalt: warning: config {path}: ignoring custom "
                  f"rule #{i}: invalid id {rid!r} (use uppercase "
                  f"letters/digits, e.g. ACME001)", file=sys.stderr)
            continue
        rid = rid.strip().upper()
        label = f"custom rule {rid}"
        if rid in known:
            print(f"loophalt: warning: config {path}: ignoring "
                  f"{label}: id collides with a built-in rule",
                  file=sys.stderr)
            continue
        if rid in seen:
            print(f"loophalt: warning: config {path}: ignoring "
                  f"{label}: duplicate id", file=sys.stderr)
            continue
        severity = entry.get("severity", "medium")
        if not isinstance(severity, str) \
                or severity.strip().lower() not in SEV_ORDER:
            print(f"loophalt: warning: config {path}: ignoring "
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
            print(f"loophalt: warning: config {path}: ignoring "
                  f"{label}: invalid languages {entry_langs!r} "
                  f"(choose from {', '.join(langs)})", file=sys.stderr)
            continue
        else:
            entry_langs = [x.strip().lower() for x in entry_langs]
        pattern = entry.get("pattern")
        if not isinstance(pattern, str) or not pattern:
            print(f"loophalt: warning: config {path}: ignoring "
                  f"{label}: missing or invalid 'pattern'",
                  file=sys.stderr)
            continue
        try:
            compiled = re.compile(pattern)
        except re.error as exc:
            print(f"loophalt: warning: config {path}: ignoring "
                  f"{label}: invalid regex {pattern!r}: {exc}",
                  file=sys.stderr)
            continue
        title = entry.get("title", rid)
        why = entry.get("why", "")
        fix = entry.get("fix", "")
        if not isinstance(title, str) or not isinstance(why, str) \
                or not isinstance(fix, str):
            print(f"loophalt: warning: config {path}: ignoring "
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

    --config wins; otherwise a .loophalt.json in the scanned root (or
    the scanned file's directory) is picked up automatically. A broken
    config warns on stderr and is ignored — a scan must never die
    because of its config file.
    """
    from .rules import RULES  # lazy: rules imports config
    path = explicit_path
    if not path:
        base = root if os.path.isdir(root) else os.path.dirname(
            os.path.abspath(root))
        cand = os.path.join(base, ".loophalt.json")
        if not os.path.isfile(cand):
            legacy = os.path.join(base, ".loophole.json")
            if os.path.isfile(legacy):
                cand = legacy
        path = cand if os.path.isfile(cand) else None
    if not path:
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"loophalt: warning: cannot read config {path}: {exc}",
              file=sys.stderr)
        return {}
    if not isinstance(data, dict):
        print(f"loophalt: warning: config {path} is not a JSON object",
              file=sys.stderr)
        return {}
    cfg = {"exclude": [], "disable": set(), "severity": {},
           "custom_rules": []}
    if "exclude" in data and not isinstance(data["exclude"], list):
        print(f"loophalt: warning: config {path}: ignoring invalid "
              f"exclude {data['exclude']!r} (expected a list)",
              file=sys.stderr)
    elif isinstance(data.get("exclude"), list):
        cfg["exclude"] = [str(x) for x in data["exclude"]]
    # Both disable and severity can name custom rules (issue #25).
    cfg["custom_rules"] = _load_custom_rules(data, path)
    known = {r for r, _, _ in RULES} | \
        {r["id"] for r in cfg["custom_rules"]}
    if "disable" in data and not isinstance(data["disable"], list):
        print(f"loophalt: warning: config {path}: ignoring invalid "
              f"disable {data['disable']!r} (expected a list)",
              file=sys.stderr)
    elif isinstance(data.get("disable"), list):
        for rid in data["disable"]:
            rule = str(rid).upper()
            if rule in known:
                cfg["disable"].add(rule)
            else:
                escaped = rule.encode("unicode_escape").decode("ascii")
                print(f"loophalt: warning: config {path}: ignoring "
                      f"unknown rule {escaped} in disable", file=sys.stderr)
    if "severity" in data and not isinstance(data["severity"], dict):
        print(f"loophalt: warning: config {path}: ignoring invalid "
              f"severity {data['severity']!r} (expected an object)",
              file=sys.stderr)
    elif isinstance(data.get("severity"), dict):
        for rid, level in data["severity"].items():
            rule = str(rid).upper()
            norm = str(level).strip().lower()
            if rule not in known:
                print(f"loophalt: warning: config {path}: ignoring "
                      f"unknown rule {rule}", file=sys.stderr)
            elif norm in SEV_ORDER:
                cfg["severity"][rule] = norm
            else:
                print(f"loophalt: warning: config {path}: ignoring "
                      f"invalid severity {level!r} for rule "
                      f"{rule} (choose from critical, high, "
                      f"medium)", file=sys.stderr)
    return cfg


def load_ignore_patterns(root):
    """Read .loophaltignore from the scanned root (or the scanned
    file's directory): gitignore-style patterns, one per line. Blank
    lines and '#' comments are ignored. A leading '!' negates a
    pattern (see ignore_match): the last matching pattern wins. A
    broken file warns on stderr and is ignored — a scan must never
    die because of its ignore file. Returns the pattern list (empty
    when no file exists).
    """
    base = root if os.path.isdir(root) else os.path.dirname(
        os.path.abspath(root))
    path = os.path.join(base, ".loophaltignore")
    if not os.path.isfile(path):
        legacy = os.path.join(base, ".loopholeignore")
        if os.path.isfile(legacy):
            path = legacy
    if not os.path.isfile(path):
        return []
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError as exc:
        print(f"loophalt: warning: cannot read ignore file {path}: {exc}",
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


SKIP_SNIFF_BYTES = 8192
DEFAULT_MAX_SIZE_KB = 1024
