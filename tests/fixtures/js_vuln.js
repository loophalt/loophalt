// Fixture: vulnerable JavaScript (intentionally insecure — scanner must flag)
const express = require('express');
const { exec } = require('child_process');
const jwt = require('jsonwebtoken');

const API_KEY = "sk-live-9f2k4m7q8w3e5r6t7y2u9i4o6p1"; // SEC001
const password = "s3cr3t-p@ssw0rd-2024"; // SEC002
const app = express();

app.get('/search', (req, res) => {
  const q = req.query.q;
  db.query("SELECT * FROM users WHERE name = '" + q + "'", (err, rows) => { // SQLI001
    res.json(rows);
  });
});

app.get('/admin/users', (req, res) => { // vuln: exposed admin route
  res.json(allUsers);
});

app.get('/profile', (req, res) => {
  const bio = req.body.bio;
  document.getElementById('bio').innerHTML = bio; // XSS001 (tainted)
});

app.get('/feed', (req, res) => {
  const name = req.query.name;
  document.getElementById('feed').innerHTML += `<div>${name}</div>`; // XSS001 (+= interpolated)
  document.getElementById('card').outerHTML += name; // XSS001 (+= variable)
});

app.get('/page', (req, res) => {
  const el = document.createElement('div');
  el.innerHTML = '<b>static</b>'; // OK — static literal, must NOT flag
  res.send('ok');
});

app.get('/run', (req, res) => {
  const cmd = req.query.cmd;
  exec(cmd, (err, out) => res.send(out)); // CMD001 critical (tainted)
});

app.get('/calc', (req, res) => {
  res.send(String(eval(req.query.expr))); // EVAL001 critical (tainted)
});

app.get('/dynamic', (req, res) => {
  const fn = new Function('return ' + req.query.expr); // EVAL002 (dynamic)
  document.write(`<h1>${req.query.name}</h1>`); // XSS002 (dynamic)
  res.send('ok');
});

app.get('/me', (req, res) => {
  const token = jwt.decode(req.headers.authorization); // JWT001
  if (token && token.admin) return res.json({ ok: true });
  res.status(403).end();
});

app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*'); // CORS001
  next();
});

const https = require('https');
https.get('https://internal/api', { rejectUnauthorized: false }); // TLS001

app.get('/boom', (req, res) => {
  try { risky(); } catch (err) { res.status(500).send(err.stack); } // ERR001
});

function makeSessionToken() {
  return Math.random().toString(36).slice(2); // RAND001
}

function renderBio(bio) {
  return '<div dangerouslySetInnerHTML={{ __html: bio }} />'; // XSS003
}

// --- 2026 expansion: new-rule coverage ---
const serialize = require('node-serialize');
const restored = serialize.unserialize(req.body.payload); // DESER001

const _ = require('lodash');
_.merge({}, req.body); // PROTO001

app.post('/login', (req, res) => { // NOSQL001
  User.findOne({ user: req.body.user, pass: req.body.pass }, (err, u) => {
    res.json({ ok: !!u });
  });
});

app.get('/go', (req, res) => {
  res.redirect(req.query.next); // REDIR001
});

const weakToken = jwt.verify(req.body.tok, 'secret',
  { algorithms: ['none', 'HS256'] }); // JWT002

const multer = require('multer');
const upload = multer({ dest: 'uploads/' }); // UPL001

const EMAIL_RE = /(a+)+$/; // REDOS001

function debugLogin(password) {
  console.log('login attempt for', password); // LOG001
}

const AdmZip = require('adm-zip');
new AdmZip('up.zip').extractAllTo('/tmp/out', true); // ZIP001

const tlsOpts = { minVersion: 'TLSv1.1' }; // TLS002

const crypto2 = require('crypto');
const ecbCipher = crypto2.createCipheriv('aes-256-ecb', key, null); // CRY005

function hashPassword(password) {
  return crypto2.createHash('md5').update(password).digest('hex'); // CRY001 password hash
}

const ldapClient = require('ldapjs').createClient({ url: 'ldap://dc' });
app.post('/directory', (req, res) => {
  ldapClient.search('dc=example,dc=com', { filter: `(uid=${req.body.user})` }, () => {}); // LDAP001
});
app.get('/timer', (req, res) => {
  const x = req.query.code;
  setTimeout(req.query.code, 100); // EVAL002 (tainted)
  setTimeout("run(" + x + ")", 10); // EVAL002 (dynamic)
  res.send('ok');
});

// --- #102: Koa (ctx.*) and Fastify / full-name `request` taint sources ---
// (Fixture comments deliberately avoid naming source patterns: the
// scanner's plain `x = ...` matcher also sees `=` inside SQL strings,
// so a pattern-named comment would re-taint unrelated variables.)
const Koa = require('koa');
const koaApp = new Koa();
koaApp.use(async (ctx) => {
  const targetUrl = ctx.query.url;
  fetch(targetUrl); // SSRF001 (Koa source tainted)
});
koaApp.use(async (ctx) => {
  const { id } = ctx.query;
  db.query("SELECT * FROM users WHERE id = '" + id + "'"); // SQLI001 (destructured Koa source)
});
koaApp.use(async (ctx) => {
  const payload = ctx.request.body;
  db.query(`SELECT * FROM items WHERE label = '${payload.title}'`); // SQLI001 (Koa request body)
});
koaApp.use(async (ctx) => {
  const host = ctx.get('X-Forwarded-Host');
  fetch(host + '/ping'); // SSRF001 (Koa header source)
});

const fastify = require('fastify')();
fastify.get('/item', async (request, reply) => {
  const itemId = request.query.id;
  db.query("SELECT * FROM items WHERE sku = '" + itemId + "'"); // SQLI001 (Fastify source)
});
fastify.get('/search', async (request, reply) => {
  const { term } = request.query;
  db.query(`SELECT * FROM items WHERE label LIKE '%${term}%'`); // SQLI001 (destructured source)
});
fastify.get('/go', async (request, reply) => {
  fetch(request.query.url); // SSRF001 (direct source)
});
