"""Loophalt configuration: version, language maps, taint
sources, config-file loading (.loophalt.json) and ignore patterns.
"""

import fnmatch
import json
import os
import re
import sys


VERSION = "1.4.0"

# Precompiled-pattern cache. Rule pattern tables are compiled once at
# module load (issue #142); the few patterns still built at scan time
# go through _as_compiled so they are compiled once per process, not
# once per file (Python's `re` cache holds 512 entries, far fewer than
# this scanner's working set).
_COMPILED_PATTERNS = {}


def _as_compiled(pat):
    """Return `pat` as a compiled pattern, compiling strings once."""
    if isinstance(pat, re.Pattern):
        return pat
    compiled = _COMPILED_PATTERNS.get(pat)
    if compiled is None:
        compiled = re.compile(pat)  # loophalt: skip=REDOS002
        _COMPILED_PATTERNS[pat] = compiled
    return compiled


def _compile_table(table):
    """{lang: [compiled, ...]} for a {lang: [pattern, ...]} table.

    Keeps a pattern table readable as plain strings at module level
    while compiling every pattern once at import (issue #142). Used
    where the patterns are built from shared pieces, so wrapping
    them in re.compile() inline would look dynamic to REDOS002.
    """
    return {lang: [re.compile(p) for p in pats]  # loophalt: skip=REDOS002
            for lang, pats in table.items()}
# v5: findings gained taint_trace (wave 2) — older caches lack it and
# would serialize differently from a fresh scan, so they are rescanned.
# v6: Ruby TLS checks require rescanning previously clean Ruby files.
# v6: JWT002 now checks Ruby files, so previous caches need rescanning.
# v7: EXC001 now checks PHP files, so previous caches need rescanning.
# v9: ERR001 now checks Ruby files, so previous caches need rescanning.
# v10: C# support added five new rules, so previous caches need rescanning.
# v11: DOS001 is a new rule, so previous caches need rescanning.
# v13: CMD002 learned shlex.quote() (issue #385), so previously
# flagged sanitised commands are now silent and caches need rescanning.
# v14: ZIP001 was ported to Go (issue #158), and CMD002 now reports
# every sink call on a line (issue #386), so previously missed second
# sinks are now reported and caches need rescanning.
# v15: review fixes for #386 — CMD001 reports every JS sink on a line
# too, nested sinks are reported, sink-shaped text in strings/comments
# stays silent, and distinct same-line sinks keep separate findings —
# so caches written before these changes are rescanned.
# v16: %Q interpolated strings count as formatted strings (issue #202).
# v17: DISP001 now checks PHP files, so previous caches need rescanning.
# v22: PATH001/PATH002 now check Flask send_file / send_from_directory
# (issue #487), so previously silent Flask file-serving sinks are now
# reported and caches need rescanning.
# v25: EXC001 now checks Go files, so previous caches need rescanning.
# v26: HDR001 now checks C# files on top of the EXC001 Go port
# (issues #467 and #361), so caches written by either side
# need rescanning.
# v27: CRLF002 is a new rule for PHP mail() header injection (issue
# #486), so previously silent mail() sinks are now reported and caches
# need rescanning.
# v28: EXC001 now checks C# files (issue #592), so previously silent empty
# catch blocks are now reported and caches need rescanning.
# v29: CRY007 now checks PHP files (issue #589), so previously silent
# password_hash() calls with a low cost are now reported.
# v30: CSRF001 now checks PHP files (issue #165), so POST handlers with
# no CSRF token check are now reported.
# v31: CRY007 now checks Go files (issue #567), so previously silent
# bcrypt.GenerateFromPassword() calls with a low cost are now reported.
# v32: CRY005 now checks C# files (issue #566), so previously silent ECB-mode
# and all-zero-IV uses are now reported.
# v33: LDAP001 now checks C# files (issue #569), so previously silent
# DirectorySearcher.Filter assignments are now reported and caches
# need rescanning.
# v34: CORS002 now checks Ruby files, so previous caches need rescanning.
# v35: HDR001 now checks Rust files (issue #598), so previously silent
# axum/actix servers are now reported and caches need rescanning.
# v36: SEC001-SEC006 now check .tf, YAML and Dockerfile files (issue #485), so
# credentials previously invisible in infrastructure-as-code are reported.
# v37: MASS001 now checks Python files (issue #364), so previously
# silent model construction/update from raw request data is now
# reported and caches need rescanning.
# v38: SQLI006 now treats EF Core's FromSqlRaw/ExecuteSqlRaw as sinks
# (issue #481), so previously silent interpolated raw SQL is reported.
# v39: CORS001 now checks Rust files (issue #570), so Cors::permissive()
# and allow_origin(Any) are now reported.
# v40: CSRF002 is a new rule for Rails controllers that disable CSRF
# protection (issue #309), so previously silent opt-outs are now
# reported and caches need rescanning.
# v41: CRY004 now checks Ruby files (issue #289), so previously silent
# hardcoded cipher IVs are now reported and caches need rescanning.
# v42: taint now flows through derived expressions (issue #222), so
# previously silent sinks on values derived from tainted input are now
# reported and caches need rescanning.
# v43: DBG001 now checks Ruby files (issue #295), so previously silent
# consider_all_requests_local / debugger calls are now reported and
# caches need rescanning.
# v44: AUTH001 now checks Ruby files (issue #355), so previously silent
# Rails admin controllers without authentication are now reported and
# caches need rescanning.
# v46: HDR002 is a new rule for security headers set with weak values
# (issue #478), so previously silent weak HSTS/CSP/X-Frame-Options
# values are now reported and caches need rescanning.
# v47: JWT001 now checks C# files (issue #470), so previously silent
# JwtSecurityToken / ReadJwtToken / ReadToken uses are now reported and
# caches need rescanning.
# v48: SSRF001 now checks C# HttpClient calls and Rust reqwest calls
# (issue #476), so previously silent user-controlled URLs in
# GetAsync / reqwest::get and friends are now reported and caches need
# rescanning.
# v49: TIMEOUT001 now checks Rust reqwest calls (issue #692), so
# previously silent reqwest calls with no timeout are now reported and
# caches need rescanning.
# v50: BIND001 now checks C# files (issue #695), so previously silent
# Kestrel / TcpListener binds to 0.0.0.0 are now reported.
# v51: CRY007 now checks Rust files (issue #699), so previously silent
# bcrypt::hash() calls with a low cost are now reported.
# v52: LOG001 now checks C# files (issue #590), so ILogger / Serilog
# calls writing a password/token/secret to the log are now reported.
# v53: TLS002 now checks C# files (issue #701), so previously silent
# SslProtocols / SecurityProtocolType pins of TLS 1.0/1.1 are now reported.
# v54: CRY004 now checks C# files (issue #697), so previously silent
# hardcoded SymmetricAlgorithm.IV assignments are now reported.
# v55: SSTI001 now checks Rust files (issue #706), so previously silent
# Tera / Handlebars template renders with user-controlled input are now
# reported.
# v56: MASS001 now checks Go files (issue #714), so previously silent
# gin ShouldBindJSON / json.Decode / json.Unmarshal binds of the request
# body straight into a DB model are now reported and caches need
# rescanning.
# v57: CRY004 now checks Rust files (issue #698), so previously silent
# hardcoded IVs in cbc::Encryptor / Decryptor construction are now reported.
# v58: cache entries carry a digest over their findings payload and are
# validated on replay (issue #727), so an entry written before this
# version has no digest and is a cache miss anyway.
# v59: CLEAR001 now checks C# files (issue #785), so previously silent
# FtpWebRequest / WebRequest.Create("ftp://...") uses are now reported.
# v60: SSH001 now checks Rust files (issue #784), so previously silent
# ssh2 Session::handshake calls with no host-key verification are now
# reported.
# v61: LOG002 now checks C# files (issue #703), so previously silent
# ILogger / Serilog calls with user input interpolated or concatenated
# into the message are now reported.
# v63: DBG001 now checks C# files (issue #783), so a previously silent
# unconditional UseDeveloperExceptionPage() call is now reported and
# v64: TIMEOUT001 now checks JavaScript fetch/axios calls (issue #302),
# so previously silent bare fetch()/axios calls are now reported and
# caches need rescanning.
# v65: DISP001 now checks Python files (issue #359), so previously silent
# getattr / setattr calls with user-controlled attribute names are now
# reported and caches need rescanning.
# v66: AUTH001 now checks Rust files (issue #775), so previously silent
# axum / actix-web admin routes without auth middleware are now reported
# and caches need rescanning.
# v67: CMD003 no longer fires on a command variable whose last
# assignment is a string literal (issue #391), and CMD002's
# shell-safe check now treats a later augmented assignment as
# unknown — so previously flagged literal commands are now silent
# and caches need rescanning.
# v68: ZIP001 now checks C# files (issue #474), so previously silent
# ZipFile.ExtractToDirectory / ZipArchiveEntry.ExtractToFile calls are
# now reported and caches need rescanning.
# v69: DISP001 now checks Go files (issue #716), so a previously silent
# reflect MethodByName dispatch on user input is now reported and
# caches need rescanning.
# v70: CSRF001 now checks Rust files (issue #773), so previously silent
# axum/actix-web state-changing routes with no CSRF defence are now
# reported and caches need rescanning.
# v71: CORS002 now checks Rust files (issue #782), so previously silent
# CorsLayer::permissive() / allow_origin(Any) / AllowOrigin::mirror()
# setups are now reported and caches need rescanning.
# v72: concatenated literals no longer hide dynamic command/path/URL
# input, and command rules retain local shell-quoting proofs (#724/#725).
CACHE_VERSION = 72# v73: SEC007 now checks Ruby files (issue #719), so previously silent
# Net::HTTP / URI.open / HTTParty / RestClient / Faraday calls whose URL
# carries a credential query parameter are now reported and caches need
# rescanning.
CACHE_VERSION = 73
# v74: XSS005 now checks Python files (issue #849), so previously silent
# Markup() calls wrapping dynamic values are now reported and caches
# need rescanning.
CACHE_VERSION = 74
# v75: TLS002 now checks Rust files (issue #841), so previously silent
# openssl set_min/max_proto_version pins to TLS 1.0/1.1 are now reported
# and caches need rescanning.
CACHE_VERSION = 75
# v76: CMP001 now checks C# files (issue #693), so previously silent
# == / .Equals() comparisons of secrets are now reported and caches
# need rescanning.
CACHE_VERSION = 76
# v77: XPATH001 now checks Rust files (issue #837), so previously silent
# sxd-xpath evaluate_xpath / Factory builds over user-built expressions
# are now reported and caches need rescanning.
CACHE_VERSION = 77
# v78: PERM001 now checks C# files (issue #839), so previously silent
# FileSystemAccessRule grants of FullControl/Modify/Write to Everyone
# are now reported and caches need rescanning.
CACHE_VERSION = 78
# v79: SES001 flags session_id() with user-controlled input (issue #720),
# so previously silent session-fixation calls are now reported.
CACHE_VERSION = 79
# v80: XSS005 now checks Ruby files (issue #847), so previously silent
# raw() / .html_safe calls on dynamic values are now reported and
# caches need rescanning.
CACHE_VERSION = 80
# v81: HDR002 now checks PHP files (issue #853), so previously silent
# header() calls setting weak security-header values are now reported
# and caches need rescanning.
CACHE_VERSION = 81
# v82: CRY007 now checks Ruby files (issue #712), so previously silent
# BCrypt::Password.create() calls with a low cost are now reported.
CACHE_VERSION = 82
# v83: DESER001 now checks C# files (issue #842), so previously silent
# JsonConvert.DeserializeObject / PopulateObject calls with
# TypeNameHandling switched on are now reported and caches need
# rescanning.
# v84: DESER004 also flags NetDataContractSerializer.ReadObject and
# LosFormatter/SoapFormatter.Deserialize (issue #505), and
# Request.InputStream / Request["..."] count as C# taint sources.
CACHE_VERSION = 84
# v85: SQLI001-SQLI004 no longer flag values that pass through a scalar
# cast (issue #903) — (int)$_GET['id'], int(...), strconv.Atoi/Itoa,
# Number(...) — so previously flagged clean casts are now silent and
# caches need rescanning.
CACHE_VERSION = 85
# v86: CRY005 now checks Rust files (issue #835), so previously silent
# zero-IV cbc::Encryptor / Decryptor constructions and ecb-crate ECB
# mode are now reported and caches need rescanning.
CACHE_VERSION = 86
# v89: ASSERT001 now checks C# files (issue #851), so previously silent
# Debug.Assert / Trace.Assert calls guarding user input, auth or
# permissions are now reported and caches need rescanning.
CACHE_VERSION = 89
# v90: CLEAR001 now checks Rust files (issue #840), so previously silent
# FtpStream::connect(...) uses are now reported and caches need
# rescanning.
CACHE_VERSION = 90
# v91: DISP001 now checks C# files (issue #846), so previously silent
# Type.GetMethod / GetProperty / GetField reflection dispatches on
# user-controlled names are now reported and caches need rescanning.
CACHE_VERSION = 91
# v92: XSS005 now checks C# / Razor files (issue #848), so previously
# silent Html.Raw() calls wrapping dynamic values are now reported and
# caches need rescanning.
CACHE_VERSION = 92
# v93: MASS001 now checks Rust files (issue #915), so previously
# silent axum/actix Json<Model> bindings persisted without a DTO
# are now reported and caches need rescanning.
CACHE_VERSION = 93
# v101: HDR002 now checks Ruby files (issue #854), so previously silent
# response.headers[...] assignments setting weak security-header values
# in Rails controllers are now reported and caches need rescanning.
CACHE_VERSION = 101

# v111: DOS001 now checks Python files (issue #916), so previously
# silent Flask request-body reads with no MAX_CONTENT_LENGTH are now
# reported and caches need rescanning.
CACHE_VERSION = 111
# v98: XSS005 now checks PHP files (issue #913), so previously silent
# Blade `{!! ... !!}` unescaped output of user input is now reported
# and caches need rescanning.
CACHE_VERSION = 98
# v99: HDR002's Ruby gate now also covers ActionController::API
# controllers (issue #854 follow-up), so weak security headers set
# in a Rails API controller are now reported and caches need
# rescanning.
CACHE_VERSION = 99
# v112: PATH003 now checks JavaScript files (issue #923), so previously
# silent /tmp/ paths built from Math.random()/Date.now()/process.pid
# and written with fs are now reported and caches need rescanning.
CACHE_VERSION = 112
# v113: DOS001 now checks C# files (issue #920), so previously silent
# Request.Body.CopyToAsync / CopyTo and StreamReader(Request.Body)
# ReadToEndAsync / ReadToEnd calls with no size limit are now reported
# and caches need rescanning.
CACHE_VERSION = 113
# v114: DOS001 now checks JavaScript files (issue #917), so previously
# silent unbounded req.on('data') accumulation and express.json()
# with an infinite limit are now reported and caches need rescanning.
CACHE_VERSION = 114
# v115: SSH001 now checks C# files (issue #711), so previously silent
# SSH.NET HostKeyReceived handlers that set CanTrust = true
# unconditionally are now reported.
CACHE_VERSION = 115
# v121: SES001 now checks Python files (issue #927), so previously silent
# hand-rolled Django logins that write request.session[...] after
# authenticate() without cycle_key()/flush() are now reported and caches
# need rescanning.
CACHE_VERSION = 121
# v122: Python taint now respects function scope (issue #389), so a
# same-named local no longer taints the module-level variable and
# caches need rescanning.
CACHE_VERSION = 122
# v134: LIB002 now checks Rust files (issue #859), so previously silent
# libloading::Library::new calls on a user-controlled path are now
# reported and caches need rescanning. Version 134 assigned by the
# maintainer for this PR, on top of the Python taint scope fix's 122.
CACHE_VERSION = 134
# v135: new Kubernetes checks must invalidate previously clean cache entries.
CACHE_VERSION = 135
# v139: CORS002 now checks C# files (issue #781), so previously silent
# AllowAnyOrigin().AllowCredentials() and SetIsOriginAllowed(_ => true)
# calls are now reported and caches need rescanning.
CACHE_VERSION = 139
# v140: SSTI001 now checks C# files (issue #705), so previously silent
# RazorLight / Scriban / RazorEngine renders of a user-controlled
# template string are now reported.
CACHE_VERSION = 140
# v141: TMO001 now checks JavaScript files (issue #857), so previously
# silent Node http.Server starts with no timeout are now reported
# and caches need rescanning.
CACHE_VERSION = 141
# v142: LIB001 now checks PHP files (issue #924), so previously silent
# dl() calls with a user-controlled extension path are now reported
# and caches need rescanning.
CACHE_VERSION = 142
# v143: DBG001 now checks Rust files (issue #930), so a previously silent
# dbg!(...) macro call left in shipped code is now reported and caches
# need rescanning.
CACHE_VERSION = 143
# v162: CRY003 now checks Rust files (issue #696), so previously silent
# des / rc4 crate cipher uses are now reported and caches need
# rescanning. Version 162 was reserved for this PR by the maintainer.
CACHE_VERSION = 162
# v163: LOG001 now checks Rust files (issue #838), so previously silent
# log:: / tracing:: / println! calls writing a password, token or
# secret are now reported and caches need rescanning.
CACHE_VERSION = 163
# v164: SEC007 now checks C# files (issue #779), so previously silent
# HttpClient calls whose URL carries a credential query parameter are
# now reported and caches need rescanning.
CACHE_VERSION = 164
# v167: LIB001 now checks JavaScript files (issue #970), so previously
# silent ffi-napi / koffi / process.dlopen loads of a user-controlled
# native library path are now reported and caches need rescanning.
# Version 167 was assigned for this PR by the maintainer.
CACHE_VERSION = 167
# v181: ERR001 now checks C# files (issue #709), so previously silent
# `return StatusCode(500, ex.Message)` / `Results.Problem(ex.ToString())`
# responses are now reported. Version 181 was reserved for this PR by
# the maintainer.
CACHE_VERSION = 181
# v186: new post-quantum migration rules CRY008 (RSA), CRY009 (ECDH/
# ECDSA), CRY010 (DH/DSA) and CRY011 (AES-128) now report previously
# silent quantum-vulnerable crypto, so caches need rescanning.
# Versions 182-185 are reserved for in-flight contributor PRs.
CACHE_VERSION = 186
# v189: PATH003 now checks PHP files (issue #966), so previously
# silent sys_get_temp_dir() (or /tmp/) paths built from uniqid()/
# rand()/mt_rand()/time()/getmypid() — or fixed names — and written
# with file_put_contents/fopen/fwrite are now reported and caches
# need rescanning.
CACHE_VERSION = 189
# v192: COOKIE001 now checks Go files (issue #77), so previously
# silent http.Cookie literals without HttpOnly (and .HttpOnly = false
# assignments) are now reported and caches need rescanning.
# Version 192 was assigned for this PR by the maintainer (172 was below main's 181).
CACHE_VERSION = 192
# v203: broad Kubernetes capability grants must invalidate cached clean scans.
# v204: REDOS001 now checks C# files (issue #912), so previously silent
# new Regex / Regex.IsMatch literal nested-quantifier patterns are now
# reported and caches need rescanning.
CACHE_VERSION = 204
# v205: new rule TF012 flags EC2 instances with
# associate_public_ip_address = true, so caches need rescanning.
# Version 205 was assigned for this PR by the maintainer (204 was
# taken by REDOS001 in #935, merged ahead of this one).
CACHE_VERSION = 205
# v206: TF011 flags aws_s3_bucket_public_access_block flags set to
# false (issue #1015), so previously silent public-access-block
# disables are now reported and caches need rescanning.
# Version 206 was assigned for this PR by the maintainer (205 was
# taken by TF012 in #1024, merged ahead of this one).
CACHE_VERSION = 206
# v207: CSRF002 now checks Python files (issue #971), so previously
# silent Django views decorated with @csrf_exempt are now reported and
# caches need rescanning. Version 207 is the next free slot above main's
# 206; the maintainer's earlier 150 predates the 140-206 allocations.
CACHE_VERSION = 207
# v208: SEC007 now checks Go files (issue #717), so credentials in the
# query string of http.Get / http.NewRequest / client calls are now
# reported and caches need rescanning.
CACHE_VERSION = 208
# v209: PATH003 now checks Rust files (issue #968), so previously
# silent predictable temp paths under env::temp_dir() (built
# from process::id()/rand/time or a fixed name) written with
# fs::write/File::create/OpenOptions without create_new(true)
# are now reported and caches need rescanning. Version 209 was
# assigned by the maintainer for this PR (queue re-sequence).
CACHE_VERSION = 209

# Home of the rule docs: the README rules table carries one named anchor
# per rule (<a name="rule-sec001">), so every rule links to its own row.
RULE_DOC_URL = "https://github.com/loophalt/loophalt"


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
    ".pyi": "py",                       # typed stubs can hold hardcoded secrets
    ".go": "go",
    ".php": "php", ".phtml": "php",
    ".rb": "rb", ".erb": "rb",  # ERB templates scanned as plain Ruby text
    ".rake": "rb", ".gemspec": "rb",    # plain Ruby under another name
    ".vue": "js", ".svelte": "js",      # single-file components: only
    # their <script> blocks are scanned (issue #146)
    ".cs": "cs",                          # C# (issue #42)
    ".cshtml": "cs", ".razor": "cs",      # Razor views scanned as C# (issue #848)
    ".rs": "rs",                        # Rust (issue #43)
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
        # The *http.Request receiver is usually `r`, but handlers also
        # name it `req` or `request` — the same reads from those
        # receivers are tainted too (issue #157 review). The lookbehind
        # keeps myrequest.URL.Query() out.
        r"(?<![A-Za-z0-9_])(?:r|req|request)\.URL\.Query\(\)",
        r"(?<![A-Za-z0-9_])(?:r|req|request)\.FormValue\s*\(",
        r"(?<![A-Za-z0-9_])(?:r|req|request)\.PostFormValue\s*\(",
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
    # C# (ASP.NET / .NET): request query/form/headers, the HttpContext
    # request, console input and Main's args. The receiver is usually
    # `Request`, sometimes `HttpContext.Request`; `Request.QueryString`
    # is the raw query string. `args` only counts when indexed
    # (`args[0]`): a bare parameter named args is not user input.
    "cs": [
        r"(?<![\w.])Request\.(Query|Form|Headers|Params|Cookies|QueryString|Body|InputStream)\b",
        # Classic ASP.NET indexer: Request["x"] searches QueryString,
        # Form, Cookies and ServerVariables (issue #505).
        r"(?<![\w.])Request\s*\[",
        r"HttpContext\.Request\b",
        r"Console\.ReadLine\s*\(",
        r"Environment\.GetCommandLineArgs\s*\(",
        r"(?<![\w.])args\s*\[",
    ],
    # Rust (issue #43): CLI args and stdin reads, plus web-framework
    # extractors (axum Query/Json/Form/Path, actix-web web::Query/...).
    # Extractors usually arrive as handler parameters, which the
    # assignment-based taint model cannot seed without call sites —
    # the patterns below still catch `let q = Query(...)` bindings and
    # direct use in a sink call via ctx.flow()'s direct-source check.
    "rs": [
        r"(?<![A-Za-z0-9_:])(?:std::)?env::args\s*\(",
        r"(?<![A-Za-z0-9_:])(?:std::)?io::stdin\s*\(",
        r"(?<![A-Za-z0-9_:])(Query|Json|Form|Path)\s*\(",
        r"(?<![A-Za-z0-9_:])web::(?:Query|Json|Form|Path)\b",
    ],
}

# (variable-name pattern, assignment regex) per language. Group 1 = var name.
ASSIGN_PATTERNS = {
    "js": [
        # const user = req.query.user   /   let x = req.body
        re.compile(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(.+)"),
        # destructuring: const {a, b} = req.query
        re.compile(r"(?:const|let|var)\s+\{([^}]+)\}\s*=\s*(.+)"),
        # plain re-assign: x = req.query.x
        re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*(?![=>])(.+)"),
    ],
    "py": [
        re.compile(r"(?<!\w)([A-Za-z_]\w*)\s*=\s*(.+)"),
    ],
    "go": [
        re.compile(r"(?<!\w)([A-Za-z_]\w*)\s*:?=\s*(.+)"),
    ],
    "php": [
        re.compile(r"(?<!\w)(\$[A-Za-z_]\w*)\s*=\s*(.+)"),
    ],
    "rb": [
        # sigiled (@ivar, @@cvar, $gvar) and bare locals; `||=`/`&&=`
        # conditional assignment counts as a source assignment too.
        re.compile(r"(?<!\w)([@$]{1,2}[A-Za-z_]\w*)\s*(?:\|\|=|&&=|=)\s*(.+)"),
        re.compile(r"(?<!\w)([A-Za-z_]\w*)\s*(?:\|\|=|&&=|=)\s*(.+)"),
    ],
    # C#: `string id = Request.Query["id"];` / `var x = ...` — the type
    # prefix is skipped by the search, which lands on `id = ...`.
    # Same shape as Java (issue #22) and Python.
    "cs": [
        re.compile(r"(?<!\w)([A-Za-z_]\w*)\s*=\s*(.+)"),
    ],
    "rs": [
        # let x = ... / let mut x: Type = ... (type annotation optional)
        re.compile(r"let\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*(.+)"),
        # plain re-assign: x = ...
        re.compile(r"(?<!\w)([A-Za-z_]\w*)\s*=\s*(?![=>])(.+)"),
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
_RULE_ID_TOKEN = re.compile(r"[A-Z]{2,}(?:_[A-Z0-9]+)+|[A-Z]{2,}[0-9]+")


# Cache of parsed loophalt skip markers per line (issue #691):
# _suppressed() runs once per finding, and a minified line carries
# thousands of findings, so re-running the skip regex over the whole
# line for each one is quadratic in line length. The marker parse
# depends only on the line, so it is computed once and reused;
# bounded by total retained line text like the string-spans cache.
_SKIP_INFO_CACHE = {}
_SKIP_INFO_BYTES = 0
_SKIP_INFO_BUDGET = 8 * 1024 * 1024
_SKIP_INFO_MISS = object()


def _skip_info(line):
    """(bare, ids, start) for the loophalt skip marker on a line.

    None when the line carries no marker. `bare` is True when the
    marker names no rule list ("loophalt: skip" silences every rule
    on the line); `ids` is the set of rule ids the marker names, or
    None when it names none (a free-text reason only, which also
    silences the line); `start` is the marker's offset, for the
    above-line comment-only check.
    """
    global _SKIP_INFO_BYTES
    info = _SKIP_INFO_CACHE.get(line, _SKIP_INFO_MISS)
    if info is not _SKIP_INFO_MISS:
        return info
    m = _SKIP_RE.search(line)
    if not m:
        info = None
    else:
        rest = m.group(1).strip().lstrip("=").strip()
        if not rest:
            info = (True, None, m.start())
        else:
            ids = {t.upper() for t in _RULE_ID_TOKEN.findall(rest)}
            info = (False, ids or None, m.start())
    _SKIP_INFO_CACHE[line] = info
    _SKIP_INFO_BYTES += len(line)
    while (_SKIP_INFO_BYTES > _SKIP_INFO_BUDGET
           and _SKIP_INFO_CACHE):
        old_line, _old = _SKIP_INFO_CACHE.popitem(last=False)
        _SKIP_INFO_BYTES -= len(old_line)
    return info


def _suppressed(line, rule_id):
    """True when the line carries a loophalt skip/ignore comment that
    covers this rule."""
    info = _skip_info(line)
    if info is None:
        return False
    bare, ids, _start = info
    if bare or ids is None:
        return True  # bare skip/ignore, or a free-text reason only
    return rule_id.upper() in ids


def _above_line_suppressed(line, rule_id):
    """True when the line is a comment-only line carrying a loophalt
    skip/ignore comment that covers this rule (issue #578).

    The above-line (disable-next-line) form only counts on a line
    that holds no code: everything before the marker must be
    whitespace and/or comment syntax (#, //, /*, *, <!--, --). A
    trailing suppression on a code line silences that line only --
    without this check it leaked onto the next line's findings,
    silently hiding real findings on consecutive lines."""
    info = _skip_info(line)
    if info is None:
        return False
    _bare, _ids, start = info
    prefix = line[:start].strip()
    if prefix.strip("#/* \t-<>!"):
        return False
    return _suppressed(line, rule_id)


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


_CONFIG_KEYS = frozenset({"exclude", "disable", "severity", "custom_rules"})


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
        for x in data["exclude"]:
            if isinstance(x, str):
                cfg["exclude"].append(x)
            else:
                print(f"loophalt: warning: config {path}: ignoring "
                      f"non-string entry {x!r} in exclude",
                      file=sys.stderr)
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
            if not isinstance(rid, str):
                print(f"loophalt: warning: config {path}: ignoring "
                      f"non-string entry {rid!r} in disable",
                      file=sys.stderr)
                continue
            rule = rid.upper()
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
            escaped = rule.encode("unicode_escape").decode("ascii")
            norm = str(level).strip().lower()
            if rule not in known:
                print(f"loophalt: warning: config {path}: ignoring "
                      f"unknown rule {escaped}", file=sys.stderr)
            elif norm in SEV_ORDER:
                cfg["severity"][rule] = norm
            else:
                print(f"loophalt: warning: config {path}: ignoring "
                      f"invalid severity {level!r} for rule "
                      f"{escaped} (choose from critical, high, "
                      f"medium)", file=sys.stderr)
    # A typo'd top-level key (issue #492) would otherwise be dropped
    # silently, so the user thinks the setting is active.
    for key in sorted(k for k in data if k not in _CONFIG_KEYS):
        escaped = key.encode("unicode_escape").decode("ascii")
        print(f"loophalt: warning: config {path}: ignoring unknown key "
              f'"{escaped}" (expected exclude, disable, severity, '
              f"custom_rules)", file=sys.stderr)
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
