#!/usr/bin/env python3
with open('loophalt.py', 'r') as f:
    content = f.read()

# Find the insertion point (before rule_TMO001)
insert_marker = 'def rule_TMO001(ctx):'
pos = content.find(insert_marker)

if pos < 0:
    print("ERROR: Could not find rule_TMO001")
    exit(1)

# Add the PHP handler function
php_handler = '''def _tmo001_php(ctx):
    """PHP set_time_limit(0) or ini_set max_execution_time bypass."""
    code = [_blank_strings_keep_interp(line, "php") for line in ctx.lines]
    out = []
    for i, line in enumerate(code, 1):
        if _TMO001_PHP_PAT1.search(line) or _TMO001_PHP_PAT2.search(line):
            out.append(ctx.hit(
                "TMO001", "medium",
                "PHP timeout disabled (DoS)", i,
                "set_time_limit(0) or ini_set('max_execution_time', 0) "
                "disables PHP script execution timeouts entirely, allowing "
                "long-running or infinite loops to freeze the server "
                "process and exhaust resources.",
                "Set a finite timeout instead (e.g., set_time_limit(30) "
                "or ini_set('max_execution_time', '30')), sized to the "
                "slowest legitimate request."))
    return out


_TMO001_PHP_PAT1 = re.compile(r"(?i)set_time_limit\\s*\\(\\s*0\\s*\\)")
_TMO001_PHP_PAT2 = re.compile(r"(?i)ini_set\\s*\\(['\"]max_execution_time['\"]\\s*,\\s*['\"]?0")


'''

content = content[:pos] + php_handler + content[pos:]

# Now update rule_TMO001 to call the PHP handler
old_func = '''def rule_TMO001(ctx):
    """HTTP server started with no timeouts (Slowloris) — Go
    http.ListenAndServe / http.Server, Node http.Server, gunicorn
    --timeout 0, Rust axum::serve, and Unicorn timeout 0."""
    if ctx.lang == "js":
        return _tmo001_js(ctx)
    if ctx.lang == "py":
        return _tmo001_py(ctx)
    if ctx.lang == "rs":
        return _tmo001_rs(ctx)
    if ctx.lang == "cs":
        return _tmo001_cs(ctx)
    if ctx.lang == "rb":
        return _tmo001_rb(ctx)'''

new_func = '''def rule_TMO001(ctx):
    """HTTP server started with no timeouts (Slowloris) — Go
    http.ListenAndServe / http.Server, Node http.Server, gunicorn
    --timeout 0, Rust axum::serve, and Unicorn timeout 0."""
    if ctx.lang == "js":
        return _tmo001_js(ctx)
    if ctx.lang == "py":
        return _tmo001_py(ctx)
    if ctx.lang == "php":
        return _tmo001_php(ctx)
    if ctx.lang == "rs":
        return _tmo001_rs(ctx)
    if ctx.lang == "cs":
        return _tmo001_cs(ctx)
    if ctx.lang == "rb":
        return _tmo001_rb(ctx)'''

content = content.replace(old_func, new_func)

with open('loophalt.py', 'w') as f:
    f.write(content)

print("SUCCESS: Added _tmo001_php handler and patterns")
