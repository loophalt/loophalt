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
const csrf = require('csurf');
app.use(csrf()); // CSRF001-safe: CSRF token middleware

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

// --- Issue #903: scalar-cast values are inert for SQLI001 (must stay silent) ---
app.get('/item-cast', (req, res) => {
  const id = Number(req.query.n);
  db.query("SELECT * FROM t WHERE id = " + id); // SQLI001-safe: Number() cast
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

// Issue #572: LOG002-safe log shapes — %-args and sanitised.
function logLoginSafe(req) {
  const loginName = req.query.username; // tainted
  console.log('Login attempt for user: %s', loginName); // LOG002-safe: %-args
  const loginSafe = loginName.replace(/\n/g, '');
  console.log('Login attempt for user: ' + loginSafe); // LOG002-safe: sanitised
}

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
  const res1 = await fetch(lookalike, { signal: AbortSignal.timeout(5000) }); // NOT a source: $ continues the name
  const mine = myctx.query.id;
  const res2 = await fetch(mine, { signal: AbortSignal.timeout(5000) }); // NOT a source: myctx is not ctx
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
fetch("/api/sync", { signal: AbortSignal.timeout(5000) }).catch((err) => console.error(err)); // safe: logged
fetch("/api/ping", { signal: AbortSignal.timeout(5000) }).catch(reportError); // safe: handled by a function

// PR #315 review: a string built in one function must not taint a
// same-named constant query in another function (SQLI001 stays silent).
function constantQuery() { const sql = "SELECT 1"; db.query(sql); }
function logLabel(id) { const sql = "label: " + id; console.log(sql); }

// --- Issue #161: XPath injection safe form (XPATH001-safe) ---
document.evaluate("//user[username='alice']/email", document, null, XPathResult.ANY_TYPE, null);

// --- Issue #484: CRY007 safe counterparts (must stay silent) ---
const strongHash = bcrypt.hash(pw, 12); // CRY007-safe: recommended cost
const strongSalt = bcrypt.genSalt(12); // CRY007-safe: recommended cost

// --- Issue #370: EVAL008 safe counterparts (must stay silent) ---
const fsMod = require('fs'); // EVAL008-safe: literal module name
const cfgMod = require('./config.js'); // EVAL008-safe: literal module name
const cfgDyn = import('./config.js'); // EVAL008-safe: literal module name

// --- Issue #571: SEC007 safe counterparts (must stay silent) ---
const authHeaders = { Authorization: "Bearer " + authToken };
fetch("https://api.example.com/v1/items", { headers: authHeaders, signal: AbortSignal.timeout(5000) }); // SEC007-safe: credential in header, not URL
fetch("https://api.example.com/v1/items?page=2", { signal: AbortSignal.timeout(5000) }); // SEC007-safe: non-sensitive query param
fetch("https://api.example.com/v1/items", { method: "POST", body: JSON.stringify({ password: pw }), signal: AbortSignal.timeout(5000) }); // SEC007-safe: credential in POST body
// --- Issue #222: sanitized values stay clean ---
app.get('/safe-derived', (req, res) => {
  const u = req.query.f;
  const p = sanitize(u);
  fs.readFile(p); // clean: sanitize() may validate
  res.send('ok');
});
// --- Issue #302: fetch/axios calls WITH a timeout stay silent ---
const axios = require('axios');
fetch("/api/health", { signal: AbortSignal.timeout(5000) }); // safe: timeout signal set
axios.get("/api/health", { timeout: 5000 }); // safe: timeout set
axios.post("/api/health", { item: "x" }, { timeout: 5000 }); // safe: timeout set

// --- Issue #917: DOS001 safe counterparts (must stay silent) ---
app.post('/upload-capped', (req, res) => {
  let cappedBody = '';
  req.on('data', (chunk) => {
    cappedBody += chunk;
    if (cappedBody.length > 1048576) { req.destroy(); }
  });
  req.on('end', () => res.send(cappedBody));
});
app.use(express.json({ limit: '100kb' })); // DOS001-safe: finite limit
app.use(bodyParser.json({ limit: '10kb' })); // DOS001-safe: finite limit
req.on('data', (chunk) => { uploadSink.write(chunk); }); // streamed, not buffered

// --- Issue #857: Node http.Server WITH a timeout stays silent (TMO001-safe) ---
const http = require('http');
const timedServer = http.createServer((req, res) => { res.end('ok'); });
timedServer.timeout = 5000; // TMO001-safe: timeout set
timedServer.listen(8080);
const timedServer2 = http.createServer((req, res) => { res.end('ok'); });
timedServer2.setTimeout(5000); // TMO001-safe: setTimeout
timedServer2.listen(8081);
const timedServer3 = http.createServer({ headersTimeout: 60000, requestTimeout: 300000 }, (req, res) => { res.end('ok'); });
timedServer3.listen(8082); // TMO001-safe: headersTimeout/requestTimeout options

// --- Issue #970: LIB001 safe counterparts (must stay silent) ---
const ffi = require('ffi-napi');
const koffi = require('koffi');
const fixedLib = ffi.Library('/usr/lib/libm.so.6', {}); // LIB001-safe: literal path
const fixedKoffi = koffi.load('libssl.so'); // LIB001-safe: literal path
process.dlopen(module, './build/Release/addon.node'); // LIB001-safe: literal path
const ALLOWED_LIBS = { math: '/usr/lib/libm.so.6' };
app.get('/load-allowed', (req, res) => {
  const allowedLib = ffi.Library(ALLOWED_LIBS[req.query.name], {}); // LIB001-safe: allowlist-resolved
  res.send('ok');
});
// ffi.Library(req.query.path, {}); // LIB001-safe: commented out
const libNote = "koffi.load(req.query.lib)"; // LIB001-safe: sink named in a string

// --- Issue #369: TLS006 safe counterparts (must stay silent) ---
const secureMailer = nodemailer.createTransport({ host: 'smtp.example.com', port: 465, secure: true }); // TLS006-safe: implicit TLS
const starttlsMailer = nodemailer.createTransport({ host: 'smtp.example.com', port: 587, secure: false }); // TLS006-safe: STARTTLS upgrade
const secure25Mailer = nodemailer.createTransport({ host: 'smtp.example.com', port: 25, secure: true }); // TLS006-safe: TLS on

// --- Issue #1081: GQL001 safe counterparts (must stay silent) ---
const gqlSafe = new ApolloServer({ typeDefs, resolvers, introspection: false }); // GQL001-safe: disabled
const gqlEnv = new ApolloServer({ introspection: process.env.NODE_ENV !== 'production' }); // GQL001-safe: env-gated
// const gqlCommented = new ApolloServer({ introspection: true }); // GQL001-safe: commented out
const gqlNote = "introspection: true"; // GQL001-safe: pattern named in a string
