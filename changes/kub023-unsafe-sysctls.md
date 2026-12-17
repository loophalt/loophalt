- **New rule KUB023 — Kubernetes pod with unsafe sysctls
  (fixes #1175)** — `securityContext.sysctls` entries in the unsafe
  families Kubernetes gates behind `--allowed-unsafe-sysctls`
  (`kernel.msg*`, `kernel.sem`, `fs.mqueue.*`,
  `net.ipv4.ip_forward`, `net.ipv6.conf.*.forwarding`) now fire
  KUB023 (high, CWE-693) in both block and flow form, since they are
  not namespaced per-pod and change node-wide kernel behaviour. The
  documented safe sysctls (`kernel.shm_rmid_forced`,
  `net.ipv4.ip_local_port_range`, `net.ipv4.tcp_syncookies`,
  `net.ipv4.ping_group_range`), ConfigMap `data:` payloads, and
  commented-out lines stay silent. Kubernetes fixtures extended on
  both sides and covered by selftest (`TestKub023`).
