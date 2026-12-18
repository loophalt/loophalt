- **New rule KUB021 — Kubernetes RBAC Role/ClusterRole with
  wildcard verbs/resources/apiGroups (fixes #1172)** — a `"*"`
  entry under a Role/ClusterRole `rules:` block is effectively
  cluster-admin for whatever service account it binds to, so it
  now fires KUB021 (high, CWE-284) in both block and flow forms.
  Named verbs/resources/apiGroups, a `"*"` inside a ConfigMap
  `data:` payload, and commented-out lines stay silent.
  Kubernetes fixtures extended on both sides and covered by
  selftest (`TestKub021`).
