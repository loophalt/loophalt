<?php
header("Content-Security-Policy: default-src 'self'");
header("X-Frame-Options: DENY");
header("X-Content-Type-Options: nosniff");
header("Strict-Transport-Security: max-age=31536000; includeSubDomains");
$user = $_GET["q"];
$safe = escapeshellarg($user);
system("ls " . $safe);
system("ls " . $safe . " -l");
system("ls -l");
system("ls " . "-l");
