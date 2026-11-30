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
const ivCipher = crypto2.createCipheriv('aes-256-cbc', key, '0123456789abcdef'); // CRY004

function hashPassword(password) {
  return crypto2.createHash('md5').update(password).digest('hex'); // CRY001 password hash
}

function hashPasswordSha256(password) {
  return crypto2.createHash('sha256').update(password).digest('hex'); // CRY006 password hash
}

function hashPasswordSha512(password) {
  return crypto2.createHash('sha512').update(password).digest('hex'); // CRY006 password hash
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

app.get('/find', (req, res) => {
  const re = new RegExp(req.query.q); // REDOS002 (tainted)
  const re2 = new RegExp('^' + req.query.q + '$'); // REDOS002 (concatenated)
  const re3 = new RegExp(`^${req.query.q}$`); // REDOS002 (interpolated)
  res.send(String(re.test('x') || re2.test('y') || re3.test('z')));
});

// --- Issue #97: DBG001 debug mode enabled ---
const appConfig = { debug: true }; // DBG001

// --- Issue #102: Koa (ctx.*) and Fastify / full-name `request` sources ---
const Koa = require('koa');
const koaApp = new Koa();

koaApp.use(async (ctx) => {
  const target = ctx.query.url;
  const res = await fetch(target); // SSRF001 (tainted via ctx.query)
  ctx.body = await res.text();
});

koaApp.use(async (ctx) => {
  // destructuring from a Koa source
  const { id } = ctx.query;
  db.query("SELECT * FROM items WHERE id = '" + id + "'", (err, rows) => { // SQLI001
    ctx.body = rows;
  });
});

koaApp.use(async (ctx) => {
  const name = ctx.params.name;
  document.getElementById('who').innerHTML = name; // XSS001 (tainted via ctx.params)
});

koaApp.use(async (ctx) => {
  const payload = ctx.request.body;
  db.query("INSERT INTO notes (text) VALUES ('" + payload.text + "')", () => {}); // SQLI001
});

koaApp.use(async (ctx) => {
  // header accessor: ctx.get(...) is a Koa input source too
  const headerUrl = ctx.get("x-target");
  const res = await fetch(headerUrl); // SSRF001 (tainted via ctx.get)
  ctx.body = await res.text();
});

const fastify = require('fastify')();

fastify.get('/lookup', async (request, reply) => {
  const term = request.query.term;
  db.query("SELECT * FROM docs WHERE title = '" + term + "'", (err, rows) => { // SQLI001
    reply.send(rows);
  });
});

fastify.get('/profile', async (request, reply) => {
  // destructuring from a full-name request object
  const { name } = request.query;
  document.getElementById('profile').innerHTML = name; // XSS001 (tainted)
});

fastify.post('/save', async (request, reply) => {
  const body = request.body;
  exec(body.command, (err, out) => reply.send(out)); // CMD001 (tainted via request.body)
});
