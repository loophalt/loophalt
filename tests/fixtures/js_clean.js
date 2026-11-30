// Fixture: clean JavaScript — the scanner must report ZERO findings here.
const express = require('express');
const { execFile } = require('child_process');
const jwt = require('jsonwebtoken');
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
