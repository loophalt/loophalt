<?php
// Fixture: safe temporary file creation (PATH003 must stay silent).
//
// tempnam()/tmpfile() create the file atomically with O_EXCL, so the
// name cannot be squatted by a symlink race; a crypto-random suffix
// and fopen() with the 'x' mode are safe the same way. This file must
// never be executed.

function saveTempnam($data) {
    $p = tempnam(sys_get_temp_dir(), 'up-');
    file_put_contents($p, $data);
    return $p;
}

function saveTmpfile($data) {
    $fh = tmpfile();
    fwrite($fh, $data);
    fclose($fh);
}

function saveExclusive($data) {
    $p = sys_get_temp_dir() . '/up-' . uniqid() . '.tmp';
    $fh = fopen($p, 'x');
    fwrite($fh, $data);
    fclose($fh);
    return $p;
}

function saveRead($data) {
    $p = sys_get_temp_dir() . '/up-' . uniqid() . '.tmp';
    $fh = fopen($p, 'r');
    fclose($fh);
    return $p;
}

function saveRandomBytes($data) {
    $p = sys_get_temp_dir() . '/up-' . bin2hex(random_bytes(8)) . '.tmp';
    file_put_contents($p, $data);
    return $p;
}

function saveRandomInt($data) {
    $p = '/tmp/up-' . random_int(0, 999999) . '.tmp';
    file_put_contents($p, $data);
    return $p;
}

function saveElsewhere($data) {
    $p = '/var/log/app-' . uniqid() . '.log';
    file_put_contents($p, $data);
    return $p;
}

function saveNoSink($data) {
    $p = '/tmp/upload-' . uniqid() . '.tmp';
    return $p;
}

function saveReassigned($data) {
    $p = '/tmp/stale-' . uniqid() . '.tmp';
    $p = tempnam(sys_get_temp_dir(), 'up-');
    file_put_contents($p, $data);
    return $p;
}

function saveReassignedToSafe($data) {
    $id = uniqid();
    $p = '/tmp/up-' . $id;
    $p = '/var/cache/out.txt';
    file_put_contents($p, $data);
    return $p;
}

// Commented-out code must stay silent:
// $p = sys_get_temp_dir() . '/up-' . uniqid(); file_put_contents($p, $data);
/*
$p = '/tmp/multi-' . uniqid();
file_put_contents($p, $data);
*/
// A sink named only in a string stays silent:
$note = "file_put_contents('/tmp/x-' . uniqid(), \$data)";
