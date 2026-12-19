- **New rule KUB025 — Kubernetes `hostAliases` overrides DNS
  resolution inside the pod (fixes #1235)** — a non-empty
  `hostAliases` list injects entries into the pod's `/etc/hosts`,
  silently redirecting traffic meant for an internal service,
  package registry or metadata hostname to an arbitrary IP and
  bypassing cluster DNS, so it now fires KUB025 (medium, CWE-350)
  once per list in both block and flow form. An empty list, an
  omitted field, commented-out lines, the pair quoted as a string,
  and ConfigMap `data:` mentions stay silent. Kubernetes fixtures
  extended on both sides and covered by selftest (`TestKub025`).
