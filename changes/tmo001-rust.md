- **TMO001 ported to Rust (fixes #922)** — `axum::serve(..)` now
  fires TMO001 (medium, CWE-400) when the file configures no
  timeout defence: axum sets no read timeout by default, so a
  client that dribbles request headers holds the connection
  indefinitely (Slowloris). The same serve call stays silent with
  a `TimeoutLayer` / `tower::timeout` layer on the router or
  hyper's `header_read_timeout` in the file, as do serves named
  only in a comment or a string and servers started inside
  `#[cfg(test)]` modules; a reqwest client `.timeout(..)` does
  not count as a server defence. Rust fixtures extended and
  covered by selftest;
  `scan --rules` lists TMO001 with `go,js,py,rs`.
