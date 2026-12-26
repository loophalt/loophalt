- **PROXY001** (issue #1082): Express `app.set('trust proxy', true)` /
  `app.enable('trust proxy')` now fires in JavaScript. Only unsafe values
  (`true`, `'*'`, `0.0.0.0/0`, `::/0`) fire; hop counts, loopback, named
  ranges, IP lists, comments and string-only mentions stay silent.
  Added `js_proxy_vuln.js` and `js_proxy_clean.js` fixtures plus selftest
  and CWE-345 coverage.
