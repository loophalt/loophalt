- **DOCK012** (issue #1073): Dockerfile `ENV` now fires when it bakes in
  debug/development mode (`FLASK_DEBUG=1`, `DEBUG=true`/`1`,
  `NODE_ENV=development`), including quoted and legacy `ENV KEY value`
  forms. `NODE_ENV=production`, `DEBUG=false`, `ARG`-only forms, comments,
  and patterns named only in strings stay silent. Added vuln/clean fixtures,
  selftest coverage and CWE-489.
