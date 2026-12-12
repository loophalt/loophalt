<?php
// Fixture: predictable temporary file names (PATH003, PHP).
//
// A sys_get_temp_dir() (or /tmp/) path built from uniqid()/rand()/
// mt_rand()/time()/getmypid() — or a fixed name — is guessable, so a
// local attacker can pre-create a symlink at that path and redirect
// the write. This file must never be executed.

function saveUpload($data) {
    $p = sys_get_temp_dir() . '/up-' . uniqid() . '.tmp';
    file_put_contents($p, $data);
    return $p;
}

function saveRand($data) {
    $p = sys_get_temp_dir() . '/r-' . rand(0, 999999) . '.tmp';
    $fh = fopen($p, 'w');
    fwrite($fh, $data);
    fclose($fh);
    return $p;
}

function saveMtRand($data) {
    $p = '/tmp/mr-' . mt_rand() . '.tmp';
    $fh = fopen($p, 'w+');
    fputs($fh, $data);
    fclose($fh);
    return $p;
}

function saveInline($data) {
    file_put_contents('/tmp/inline-' . time() . '.tmp', $data);
}

function savePid($data) {
    $p = sys_get_temp_dir() . '/worker-' . getmypid() . '.tmp';
    file_put_contents($p, $data);
    return $p;
}

function saveAppended($data) {
    $p = '/tmp/part-';
    $p .= uniqid();
    file_put_contents($p, $data);
    return $p;
}

function saveSameLine($data) {
    $p = '/tmp/x-' . uniqid(); file_put_contents($p, $data);
    return $p;
}

function saveInterpolated($data) {
    $id = uniqid();
    $p = sys_get_temp_dir() . "/up-$id.tmp";
    file_put_contents($p, $data);
    return $p;
}

function saveFixed($data) {
    file_put_contents('/tmp/fixed-name.txt', $data);
}

function saveFixedVar($data) {
    $p = sys_get_temp_dir() . '/fixed-name.txt';
    file_put_contents($p, $data);
    return $p;
}

function saveJoined($data) {
    $p = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'up-' . uniqid();
    file_put_contents($p, $data);
    return $p;
}
