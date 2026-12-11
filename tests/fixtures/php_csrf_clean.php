<?php
// Fixture: CSRF002-safe Laravel idioms (issue #973) — none of these may
// fire. A specific URI exception and a scoped wildcard are the
// legitimate shapes; a commented-out $except and the sink named only
// in a string stay silent, as do $except in another class and a bare
// assignment with no VerifyCsrfToken class.
class VerifyCsrfToken extends Middleware {
    protected $except = ['stripe/webhook'];
}
class VerifyCsrfToken extends Middleware {
    protected $except = ['stripe/*'];
}
class VerifyCsrfToken extends Middleware {
    // protected $except = ['*'];
    protected $doc = "VerifyCsrfToken \$except = ['*']";
}
class OtherMiddleware {
    protected $except = ['*'];
}
$except = ['*'];
