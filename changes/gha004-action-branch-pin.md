- **GHA004 — GitHub Actions action pinned to a branch (fixes #1181)** —
  `uses: owner/repo@main` / `@master` / any bare branch name in a
  `.github/workflows/*.yml|yaml` file now fires; version tags
  (`@v4`, `@v5.1.0`), full commit SHAs, local (`./…`) and Docker
  (`docker://…`) actions, and commented-out lines stay silent.
  Covered by the `gha_vuln.yml` / `gha_clean.yml` fixture pair,
  `PINNED_MATRIX`, and targeted selftests.
