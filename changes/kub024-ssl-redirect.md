- **New rule KUB024 — Kubernetes Ingress annotation
  `nginx.ingress.kubernetes.io/ssl-redirect: "false"` (fixes
  #1176)** — disabling the HTTP-to-HTTPS redirect serves
  credentials, cookies and content over cleartext HTTP even when a
  TLS certificate is configured, so it now fires KUB024 (medium,
  CWE-319) in quoted, unquoted, quoted-key and flow forms.
  `"true"`, commented-out lines, and the annotation named only in
  a ConfigMap `data:` payload or text block stay silent.
  Kubernetes fixtures extended on both sides and covered by
  selftest (`TestKub024`).
