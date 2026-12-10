<?php
// Fixture: HDR002 ported to PHP (issue #853) — security headers set
// with weak values via header(). A Location: redirect is not a
// security header, and strong values (see php_clean.php) stay silent.
header('Strict-Transport-Security: max-age=60'); // HDR002 (short max-age)
header("Content-Security-Policy: default-src 'self' 'unsafe-inline'"); // HDR002 (unsafe-inline)
header("X-Frame-Options: ALLOWALL"); // HDR002 (not DENY / SAMEORIGIN)

// One high-severity line so this EXPECTED fixture exits 1:
// test_vulnerable_fixtures requires a critical/high finding per fixture,
// and HDR002 is medium-only.
$db_password = "hunter2"; // SEC002
