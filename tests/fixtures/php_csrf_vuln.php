<?php
// Fixture: Laravel VerifyCsrfToken with a wildcard $except (issue #973).
// Kept in its own file because the class name contains "csrf", which
// suppresses CSRF001's heuristic in any file that mentions it —
// appending this to php_vuln.php would silently drop its CSRF001
// finding. The SQLI004 line keeps the file tripping the critical/high
// gate every vulnerable fixture must trip.
$id = $_GET['id']; // tainted
$result = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id); // SQLI004

class VerifyCsrfToken extends Middleware {
    protected $except = ['*']; // CSRF002
}
