- **DOCK014 (fixes #1177)** — new rule: a Dockerfile
  `ADD http(s)://…` with no `--checksum=` fires (unverified
  remote content baked into the image); the `--checksum=sha256:…`
  form, local-file ADD/COPY and commented-out instructions stay
  silent. Remote ADD moves out of DOCK004 (which keeps curl|sh) so
  the shape is reported once, under the new ID. Registered in
  `RULES` with a `RULE_CWE` entry (CWE-829), covered by the
  `Dockerfile_vuln` / `Dockerfile_clean` fixture pair in
  `PINNED_MATRIX` and a dedicated selftest class.
