<?php
// --- Issue #973: Laravel VerifyCsrfToken $except wildcard (CSRF002) ---
class VerifyCsrfToken extends Middleware {
    protected $except = ['*']; // CSRF002 (site-wide exemption)
}

// One high-severity line so this EXPECTED fixture exits 1:
// test_vulnerable_fixtures requires a critical/high finding per fixture,
// and CSRF002 is medium-only.
$db_password = 'fixture-password-973'; // SEC002
