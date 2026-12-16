# Contributing to Loophalt

Thanks for helping make codebases safer. Loophalt is a single-file Python
scanner (`loophalt.py`) with zero dependencies — contributions should keep it
that way: standard library only, Python 3.8+.

## Getting started

```bash
git clone https://github.com/loophalt/loophalt
cd loophalt
python3 loophalt.py scan ./some-project
python3 tests/selftest.py   # must pass before you open a PR
```

No build step, no virtualenv, no pip install. If it needs a dependency, it
doesn't belong in Loophalt.

## How rules work

Every check is a function in `loophalt.py` named `rule_<ID>` taking a scan
context (`ctx`):

```python
def rule_SEC042(ctx):
    ...
```

One exception: the SQL-injection family (SQLI001–SQLI007) is implemented
as per-language helpers `_sqli_js`, `_sqli_py`, `_sqli_go`, `_sqli_php`,
`_sqli_rb`, `_sqli_cs` and `_sqli_rs` instead of a single `rule_SQLI...` function.

Rule IDs are grouped by family:

| Prefix  | Family                                                       |
|---------|--------------------------------------------------------------|
| `ASSERT`  | assert used for runtime input validation                     |
| `AUTH`    | missing authentication on sensitive routes                   |
| `BIND`    | services bound to all network interfaces (0.0.0.0)           |
| `CLEAR`   | cleartext protocols (FTP/Telnet)                             |
| `CMD`     | command injection                                            |
| `CMP`     | timing-unsafe secret/token comparison                        |
| `COOKIE`  | insecure cookies                                             |
| `CORS`    | CORS misconfiguration                                        |
| `CRLF`    | user input written into response headers                     |
| `CRY`     | weak cryptography                                            |
| `CSRF`    | cross-site request forgery                                   |
| `DBG`     | debug mode / endpoints exposed                               |
| `DESER`   | insecure deserialization                                     |
| `DISP`    | dynamic dispatch on user-controlled input (Ruby send)        |
| `DOCK`    | Dockerfile misconfiguration (root user, unpinned images)     |
| `DOS`     | unbounded reads on request bodies                            |
| `ERR`     | stack traces / exception details sent to clients             |
| `EVAL`    | dynamic code evaluation                                      |
| `EXC`     | silently swallowed exceptions                                |
| `EXTRACT` | unsafe archive extraction                                    |
| `HDR`     | missing security headers                                     |
| `JWT`     | JWT validation flaws                                         |
| `KUB`     | Kubernetes manifest misconfiguration                         |
| `LDAP`    | LDAP injection                                               |
| `LIB`     | native library loaded from a user-controlled path            |
| `LOG`     | secrets passed to logging calls                              |
| `LS`      | secrets stored in browser storage                            |
| `MASS`    | mass assignment with raw params                              |
| `MSG`     | postMessage sent without a target origin                     |
| `NOSQL`   | NoSQL injection                                              |
| `PATH`    | path traversal / file handling                               |
| `PERM`    | world-writable file permissions                              |
| `PLG`     | native plugin loaded from a user-controlled path             |
| `PPROF`   | Go pprof debug endpoints exposed                             |
| `PROTO`   | prototype pollution                                          |
| `RAND`    | insecure randomness                                          |
| `REDIR`   | open redirect                                                |
| `REDOS`   | regular-expression denial of service                         |
| `SEC`     | secrets, credentials, general security                       |
| `SES`     | session fixation (client-supplied / unrotated session ID)    |
| `SQLI`    | SQL injection                                                |
| `SSH`     | SSH host-key verification disabled                           |
| `SSRF`    | server-side request forgery                                  |
| `SSTI`    | server-side template injection                               |
| `TF`      | Terraform misconfiguration (public S3, open security groups) |
| `TIMEOUT` | HTTP requests with no timeout                                |
| `TLS`     | TLS verification flaws                                       |
| `TMO`     | HTTP server started with no timeouts (Go, Node, Python, Rust axum)   |
| `UPL`     | insecure file upload                                         |
| `XPATH`   | XPath injection                                              |
| `XSS`     | cross-site scripting                                         |
| `XXE`     | XML external entities                                        |
| `ZIP`     | unsafe archive extraction (Zip Slip)                         |

Run `python3 loophalt.py scan --rules` for the authoritative list of rules
and families — it always reflects the scanner, even if this table lags.

A rule reports a `Finding` with a rule id, severity
(`critical` / `high` / `medium`), a plain-English title, file and line,
the offending snippet — and, most importantly, **why it is dangerous and how to
fix it**. A finding without a fix suggestion is incomplete.

## Adding a new rule

1. Pick the next free ID in the family (check the existing `rule_` functions).
2. Write the rule in `loophalt.py`. Prefer precise patterns and, where the
   family supports it, taint information over raw keyword matching — false
   positives are the enemy.
3. Add a fixture: a small vulnerable sample (and a safe counterpart) under
   `tests/fixtures/`, and cover the rule in `tests/selftest.py`.
4. Run the self-tests, then scan Loophalt itself:
   `python3 loophalt.py scan .` must stay clean.
5. Add a changelog fragment: one new file `changes/<rule-id>.md`
   starting with a single `- ` bullet (see `changes/README.md`).
   Do **not** edit `CHANGELOG.md`, do **not** bump `CACHE_VERSION`
   (it is derived from the scanner source automatically), and do
   **not** update rule counts in the README — those shared lines are
   what used to make every merge conflict with every other open PR.
   Counts are regenerated by the maintainer
   (`scripts/check_counts.py --write`) and fragments are collected
   into `CHANGELOG.md` at release time.
6. Open a PR using the *New rule* issue/PR description: what it catches, the
   vulnerable pattern, and why the safe counterpart is safe.

## Reporting bugs and false positives

A false positive is a bug. Open an issue with the *Bug report* template and
include the smallest code sample that triggers it — that sample usually
becomes a regression fixture.

## Pull requests

- One rule or one fix per PR; small PRs get reviewed the same day.
- Keep the single-file design: everything ships in `loophalt.py`.
- Tests must pass (`python3 tests/selftest.py`) and Loophalt must scan its
  own codebase clean.
- Changelog goes in a `changes/<name>.md` fragment, never in
  `CHANGELOG.md`; no manual `CACHE_VERSION` bump; no hand-edited
  rule counts (see step 5 above).
- By contributing you agree to the [Code of Conduct](CODE_OF_CONDUCT.md) and
  that your contribution is licensed under the project's MIT license.
