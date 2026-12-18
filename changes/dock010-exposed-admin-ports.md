- **New rule DOCK010 — Dockerfile `EXPOSE`s a sensitive admin port
  (fixes #1071)** — `EXPOSE 2375` (the unauthenticated Docker
  daemon), `EXPOSE 22` (SSH) and `EXPOSE 3389` (RDP) now fire
  DOCK010 (high, CWE-284), naming the port, including `/tcp`-style
  protocol suffixes, multi-port lines, port ranges covering an
  admin port, line continuations and a literal `${PORT:-2375}`
  default. Ordinary application ports (80, 443, 8000, 8080), a
  commented-out `EXPOSE`, a trailing comment naming an admin port,
  a bare `$PORT`, and the pattern named only in a string or another
  instruction stay silent. Dockerfile fixtures extended and covered
  by selftest (`TestDock010ExposedAdminPorts`).
