<?php
$user = $_GET["q"];
$safe = escapeshellarg($user);
system("ls " . $user . " -l");
system("ls " . $user);
system($user . " -l");
system("ls " . $safe . $user);
