<?php
// Fixture: CSRF002-safe Laravel shapes (issue #973) — the scanner
// must report ZERO findings here. A narrow webhook exception and a
// prefix-scoped trailing wildcard are the legitimate $except uses.
header("Content-Security-Policy: default-src 'self'");
header("X-Frame-Options: DENY");
header("X-Content-Type-Options: nosniff");
header("Strict-Transport-Security: max-age=31536000; includeSubDomains");

class VerifyCsrfToken extends Middleware {
    protected $except = [
        'stripe/webhook',
        'api/webhooks/*',
    ];

    public function demo() {
        $except = ['*'];
        return $except;
    }
}

// Commented-out wildcard must stay silent:
// class VerifyCsrfToken extends Middleware {
//     protected $except = ['*'];
// }

$note = "class VerifyCsrfToken { protected $except = ['*']; }";

// An unrelated middleware's $except list is not a CSRF opt-out.
class Authenticate {
    protected $except = ['*'];
}
