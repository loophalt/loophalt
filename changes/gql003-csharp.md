- **GQL003 — Flag C# HotChocolate `AllowIntrospection()` /
  `AllowIntrospection = true` (fixes #1189)** — the C# port of
  the GraphQL introspection check: unconditional introspection
  ships the full schema in production (medium, CWE-200), while
  development-gated forms (`env.IsDevelopment()` blocks,
  `#if DEBUG`, non-literal values), commented-out code and
  string-only mentions stay silent; adds `cs_vuln.cs` /
  `cs_clean.cs` fixture coverage and a `TestIssue1189Gql003`
  selftest.
