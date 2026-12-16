- **COOKIE001 ported to C# (fixes #465)** — `Response.Cookies.Append`
  with no `CookieOptions` (ASP.NET Core defaults `HttpOnly` to
  false), options that never set `HttpOnly`, a bare `HttpCookie` /
  `Cookie`, or a hand-built `Set-Cookie` header without `HttpOnly`
  now fire COOKIE001 (medium, CWE-1004); explicit `HttpOnly = false`
  and `Secure = false` fire as the stronger findings. Multi-line
  `CookieOptions` initializers with `HttpOnly = true` stay silent.
  C# fixtures extended and covered by selftest; `scan --rules`
  lists COOKIE001 with `js,py,php,rb,rs,go,cs`.
