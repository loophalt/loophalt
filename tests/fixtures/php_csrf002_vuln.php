<?php
// Fixture: CSRF002 ported to PHP (issue #973) — a Laravel
// VerifyCsrfToken $except list with a '*' / leading-wildcard entry
// disables token verification site-wide. This lives in its own
// fixture because naming VerifyCsrfToken in php_vuln.php would
// suppress that file's CSRF001 finding (the bare "csrf" marker).
// Narrow exceptions stay silent; see php_csrf002_clean.php.

class VerifyCsrfToken extends Middleware {
    protected $except = ['*']; // CSRF002 (site-wide wildcard)
}

class ApiCsrfToken extends \Illuminate\Foundation\Http\Middleware\VerifyCsrfToken {
    protected array $except = [
        'stripe/webhook',
        '/*', // CSRF002 (leading wildcard)
    ];
}

class LegacyCsrfToken extends VerifyCsrfToken {
    public function __construct() {
        $this->except[] = '*/transfer'; // CSRF002 (leading wildcard)
    }
}

// One critical-severity line so this EXPECTED fixture exits 1:
// test_vulnerable_fixtures requires a critical/high finding per
// fixture, and CSRF002 is medium-only.
eval($_GET['code']); // EVAL001
