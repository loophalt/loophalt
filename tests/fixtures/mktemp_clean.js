// Fixture: safe temporary file creation (PATH003 must stay silent).
//
// fs.mkdtempSync() creates the directory atomically with O_EXCL, so
// the name cannot be squatted by a symlink race; a crypto-random
// suffix and a fixed literal name carry no predictable part either.
// This file must never be executed.
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

function saveUpload(data) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'up-'));
  const p = path.join(dir, 'upload.txt');
  fs.writeFileSync(p, data);
  return p;
}

function saveRandom(data) {
  const p = path.join(os.tmpdir(), 'up-' + crypto.randomBytes(8).toString('hex'));
  fs.writeFileSync(p, data);
  return p;
}

function saveUuid(data) {
  const p = path.join(os.tmpdir(), 'up-' + crypto.randomUUID());
  fs.writeFileSync(p, data);
  return p;
}

function saveFixed(data) {
  fs.writeFileSync('/tmp/fixed-name.txt', data);
}

function saveReassigned(data) {
  let p = '/tmp/stale-' + Math.random();
  p = fs.mkdtempSync(path.join(os.tmpdir(), 'up-'));
  fs.writeFileSync(path.join(p, 'out.txt'), data);
  return p;
}

// Commented-out code must stay silent:
// const p = '/tmp/upload-' + Math.random(); fs.writeFileSync(p, data);
/*
const q = '/tmp/multi-' + Math.random();
fs.writeFileSync(q, data);
*/
// (A single-line /* ... */ comment around the same build is covered
// by the selftest instead: PATH001 still flags that shape today, so
// it cannot live in a zero-findings fixture.)
