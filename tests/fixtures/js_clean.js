// Fixture: clean JavaScript — the scanner must report ZERO findings here.
const express = require('express');
const { execFile } = require('child_process');
const jwt = require('jsonwebtoken');
const vm = require('vm');
const crypto = require('crypto');
const helmet = require('helmet');

const API_KEY = process.env.API_KEY;
const app = express();
app.use(helmet());

function requireAuth(req, res, next) {
  const token = jwt.verify(req.headers.authorization, process.env.JWT_SECRET, {
    algorithms: ['HS256'],
  });
  req.user = token;
  next();
}

app.get('/search', requireAuth, (req, res) => {
  const q = req.query.q;
  db.query('SELECT * FROM users WHERE name = ?', [q], (err, rows) => {
    res.json(rows);
  });
});

app.get('/admin/users', requireAuth, (req, res) => {
  res.json([]);
});

app.get('/profile', (req, res) => {
  const bio = req.body.bio;
  document.getElementById('bio').textContent = bio;
});

app.get('/feed', (req, res) => {
  const name = req.body.name;
  document.getElementById('feed').innerHTML += '<b>static</b>'; // XSS001-safe: static literal (+=)
  document.getElementById('feed').textContent += name; // textContent: safe
  if (document.getElementById('feed').innerHTML == '<b>x</b>') { // comparison, not assignment: must NOT flag
    res.send('match');
  }
});

app.get('/run', requireAuth, (req, res) => {
  execFile('/usr/bin/convert', ['input.png', 'out.png'], (err, out) => {
    res.send('done');
  });
});

function makeSessionToken() {
  return crypto.randomUUID();
}

function fileChecksum(data) {
  return crypto.createHash('sha256').update(data).digest('hex'); // safe: checksum of file data
}

app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', 'https://example.com');
  next();
});

app.get('/boom', (req, res) => {
  try {
    risky();
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Internal error' });
  }
});

const data = JSON.parse(req.body.payload);

// --- 2026 expansion: safe counterparts (must stay silent) ---
const defaults = { port: 8080, host: 'localhost' };
const mergedCfg = Object.assign({}, defaults, { port: 9090 }); // PROTO001-safe

app.get('/old-home', (req, res) => {
  res.redirect('/home'); // REDIR001-safe: fixed target
});

function findAlice() {
  return User.findOne({ user: 'alice', active: true }); // NOSQL001-safe
}

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/; // REDOS001-safe

console.log('server started'); // LOG001-safe: no sensitive values

// Static code construction — plain literals, must NOT flag (EVAL002/XSS002-safe)
const staticFn = new Function('return 1 + 1');
document.write('<p>hello</p>');


// setTimeout with a function reference / arrow function — normal usage, must NOT flag (EVAL002-safe)
function tick() {}
setTimeout(() => tick(), 10);
setTimeout(tick, 10);

// Static code in the vm module — plain literals, must NOT flag (EVAL005-safe)
vm.runInNewContext('1 + 1', {});
vm.runInThisContext('console.log("hi")');
vm.compileFunction('return 42', [], {});

// RegExp from a literal pattern, or with the input escaped — must NOT flag (REDOS002-safe)
const safeRe = new RegExp('^abc$');
const escapedRe = new RegExp('^' + escapeRegExp(req.query.q) + '$');

// --- Issue #102: Koa / Fastify sources used safely (must stay silent) ---
const Koa = require('koa');
const koaApp = new Koa();

koaApp.use(async (ctx) => {
  const id = ctx.query.id;
  db.query('SELECT * FROM items WHERE id = ?', [id], (err, rows) => { // parameterized: safe
    ctx.body = rows;
  });
  // lookalikes of the Koa sources: must stay silent (fetch of a bare
  // variable fires SSRF001 only when the variable is tainted, so these
  // two lines are the regression guard for the boundary fix)
  const lookalike = ctx.query$custom;
  const res1 = await fetch(lookalike); // NOT a source: $ continues the name
  const mine = myctx.query.id;
  const res2 = await fetch(mine); // NOT a source: myctx is not ctx
  const header = ctx.get("x-safe");
  document.getElementById('safe').textContent = header; // textContent: safe
});

const fastify = require('fastify')();
fastify.get('/safe', async (request, reply) => {
  const name = request.query.name;
  document.getElementById('safe').textContent = name; // textContent: safe
});

function readPrefs() {
  try {
    return JSON.parse(localStorage.getItem("prefs"));
  } catch (e) {
    console.error("could not read prefs", e); // safe: the error is logged
    return null;
  }
}
function parseOrThrow(raw) {
  try {
    return JSON.parse(raw);
  } catch (e) {
    throw new Error("bad input: " + e.message); // safe: rethrown
  }
}
fetch("/api/sync").catch((err) => console.error(err)); // safe: logged
fetch("/api/ping").catch(reportError); // safe: handled by a function

// PR #315 review: a string built in one function must not taint a
// same-named constant query in another function (SQLI001 stays silent).
function constantQuery() { const sql = "SELECT 1"; db.query(sql); }
function logLabel(id) { const sql = "label: " + id; console.log(sql); }

// --- Issue #161: XPath injection safe form (XPATH001-safe) ---
document.evaluate("//user[username='alice']/email", document, null, XPathResult.ANY_TYPE, null);

// --- Issue #308: GQL001 safe forms (must stay silent) ---
const { gql } = require('graphql-tag');
const { graphql } = require('graphql');

const safeQuery = gql`query ($id: ID!) { user(id: $id) { name } }`;
const litQuery = gql`query { user(id: 1) { name } }`;
app.get('/gql-safe', (req, res) => {
  const userId = req.query.id;
  client.execute(safeQuery, { id: userId }); // GQL001-safe: parameterised
  client.execute(litQuery); // GQL001-safe: literal document
  graphql(schema, litQuery); // GQL001-safe: literal query arg
  graphql({ schema, source: 'query { user(id: 1) { name } }' }); // GQL001-safe: literal source
});

// --- Issue #484: CRY007 safe counterparts (must stay silent) ---
const strongHash = bcrypt.hash(pw, 12); // CRY007-safe: recommended cost
const strongSalt = bcrypt.genSalt(12); // CRY007-safe: recommended cost

// --- Issue #370: EVAL008 safe counterparts (must stay silent) ---
const fsMod = require('fs'); // EVAL008-safe: literal module name
const cfgMod = require('./config.js'); // EVAL008-safe: literal module name
const cfgDyn = import('./config.js'); // EVAL008-safe: literal module name

// --- Issue #571: SEC007 safe counterparts (must stay silent) ---
const authHeaders = { Authorization: "Bearer " + authToken };
fetch("https://api.example.com/v1/items", { headers: authHeaders }); // SEC007-safe: credential in header, not URL
fetch("https://api.example.com/v1/items?page=2"); // SEC007-safe: non-sensitive query param
fetch("https://api.example.com/v1/items", { method: "POST", body: JSON.stringify({ password: pw }) }); // SEC007-safe: credential in POST body
// --- Issue #222: sanitized values stay clean ---
app.get('/safe-derived', (req, res) => {
  const u = req.query.f;
  const p = sanitize(u);
  fs.readFile(p); // clean: sanitize() may validate
  res.send('ok');
});
