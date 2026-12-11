// Fixture: predictable temporary file names (PATH003, JS).
//
// A /tmp/ path built from Math.random()/Date.now()/process.pid is
// guessable, so a local attacker can pre-create a symlink at that
// path and redirect the write. This file must never be executed.
const fs = require('fs');
const os = require('os');
const path = require('path');

function saveUpload(data) {
  const p = '/tmp/upload-' + Math.random();
  fs.writeFileSync(p, data);
  return p;
}

function saveDated(data) {
  const p = '/tmp/report-' + Date.now() + '.txt';
  fs.writeFile(p, data, () => {});
  return p;
}

function savePid(data) {
  const p = path.join(os.tmpdir(), 'worker-' + process.pid);
  const stream = fs.createWriteStream(p);
  stream.end(data);
  return p;
}

function saveInline(data) {
  fs.writeFileSync('/tmp/inline-' + Math.random(), data);
}

function saveTemplate(data) {
  const p = `/tmp/tpl-${Date.now()}`;
  fs.writeFileSync(p, data);
  return p;
}

function saveJoined(data) {
  const p = path.join(os.tmpdir(), 'up-' + Date.now());
  fs.writeFileSync(p, data);
  return p;
}

async function saveOpen(data) {
  const p = '/tmp/fd-' + Math.random();
  const fh = await fs.promises.open(p, 'w');
  await fh.writeFile(data);
  await fh.close();
}

function saveAppended(data) {
  let p = '/tmp/part-';
  p += Math.random();
  fs.writeFileSync(p, data);
  return p;
}
