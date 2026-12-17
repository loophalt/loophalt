// Fixture: vulnerable JavaScript (intentionally insecure — scanner must flag)
const express = require('express');
const { exec } = require('child_process');
const jwt = require('jsonwebtoken');
const vm = require('vm');

const API_KEY = "sk-live-9f2k4m7q8w3e5r6t7y2u9i4o6p1"; // SEC001
const password = "s3cr3t-p@ssw0rd-2024"; // SEC002
const sessionToken = "xK9mQ2vZ8wLp4RtY7uI3oP6sA1dF5gH0jK9mN3bV6cX8z"; // SEC005 (issue #729)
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

// Issue #572: LOG002 log injection via unsanitised user input.
const loginName = req.query.username; // tainted
console.log('Login attempt for user: ' + loginName); // LOG002 (concatenation)
console.log(`Login attempt for user: ${loginName}`); // LOG002 (template literal)

function logUserInput(req) {
  const username = req.query.username;
  console.log('Login attempt for user: ' + username); // LOG002
  console.log(`Login attempt for user: ${username}`); // LOG002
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

function hashPasswordSha1(password) {
  return crypto2.createHash('sha1').update(password).digest('hex'); // CRY002 password hash
}

function hashPasswordSha256(password) {
  return crypto2.createHash('sha256').update(password).digest('hex'); // CRY006 password hash
}

function hashPasswordSha512(password) {
  return crypto2.createHash('sha512').update(password).digest('hex'); // CRY006 password hash
}

const desCipher = crypto2.createCipher('des', key); // CRY003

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

// --- Issue #365: Node vm module executes user-controlled code (EVAL005) ---
app.get('/sandbox', (req, res) => {
  const code = req.query.code;
  vm.runInNewContext(code, {}); // EVAL005 (tainted)
  vm.runInThisContext('return ' + req.query.expr); // EVAL005 (dynamic)
  vm.runInContext(`console.log(${req.query.msg})`, vm.createContext({})); // EVAL005 (interpolated)
  vm.compileFunction(code, [], {}); // EVAL005 (tainted)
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

function loadPrefs() {
  try {
    return JSON.parse(localStorage.getItem("prefs"));
  } catch (e) {} // EXC001 (empty catch)
}
fetch("/api/sync").catch(() => {}); // EXC001 (empty .catch handler)

// --- Issue #302: fetch/axios calls with no timeout (TIMEOUT001) ---
const axios = require('axios');
fetch("/api/data"); // TIMEOUT001: no timeout signal
axios.get("/api/data"); // TIMEOUT001: no timeout in config
axios.post("/api/data", { item: 1 }); // TIMEOUT001: no timeout in config

// --- Issue #168: secret fixtures (JS) ---
const pem = '-----BEGIN PRIVATE KEY-----'; // SEC003
const awsId = 'AKIAIOSFODNN7EXAMPLE'; // SEC004

// --- Issue #261: variable-mediated SQLI001 ---
app.get('/item', (req, res) => {
  const id = req.query.id;
  const sql = "SELECT * FROM items WHERE id = " + id;
  db.query(sql, (err, rows) => { // SQLI001 (formatted var via concat)
    res.json(rows);
  });
});

// --- Issue #161: XPath injection (XPATH001) ---
app.get('/xpath', (req, res) => {
  const user = req.query.user;
  document.evaluate("//u[n='" + user + "']", document, null, XPathResult.ANY_TYPE, null); // NOSONAR
});

// App entrypoint: the app is served here (issue #265).
app.listen(3000);
// Issue #262: SQLI001 must fire when the sink call wraps across lines.
const rows = await db.query(
  "SELECT * FROM users WHERE id = " + req.params.id
); // SQLI001 (wrapped call)

// --- Issue #500: the EXTRACT001 JS branch ---
const unzipper = require('unzipper');
await unzipper.Extract({ path: '/tmp/out' }); // EXTRACT001 (no member-path check)
archive.extractall('/tmp/out'); // EXTRACT001

// --- Issue #372: positive fixtures for rules that never fired on any fixture ---
localStorage.setItem('access_token', token); // LS001
window.postMessage({ token: token }, '*'); // MSG001

// --- Issue #497: CLEAR001 cleartext FTP (was Ruby-only) ---
const ftp = require('ftp'); // CLEAR001

// --- Issue #308: GQL001 — GraphQL query built from user input ---
const { gql } = require('graphql-tag');
const { graphql } = require('graphql');

app.get('/gql-user', (req, res) => {
  const userId = req.query.id;
  const userQuery = gql`query { user(id: ${userId}) { name } }`; // GQL001
  client.execute(userQuery, { id: userId }); // GQL001 (tainted document)
  graphql(schema, `query { user(id: ${userId}) { name } }`); // GQL001 (template query arg)
  const litQuery = gql`query { user(id: 1) { name } }`;
  const paramQuery = gql`query ($id: ID!) { user(id: $id) { name } }`;
  client.execute(paramQuery, { id: userId }); // clean — parameterised
  client.execute(litQuery); // clean — literal document
});

// --- Issue #484: CRY007 weak bcrypt cost factor ---
const weakHash = bcrypt.hash(password, 4); // CRY007

// --- Issue #370: EVAL008 — JS dynamic require / import of user-controlled module ---
app.get('/plugin', (req, res) => {
  const name = req.query.mod; // tainted
  const plugin = require(name); // EVAL008 (tainted)
  const other = require(`./plugins/${name}`); // EVAL008 (interpolated)
  const dyn = import(name); // EVAL008 (tainted)
  const concat = require('./plugins/' + name); // EVAL008 (concatenated)
  res.send('ok');
});

// SEC006: a provider token in a known leaked format
const leakedProviderToken = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

// --- Issue #571: SEC007 credential in URL query string ---
const apiKey = "sk-live-9f2c4a7d1e5b8a3c6d0f2a4b6";
const keyUrl = "https://api.example.com/data?api_key=" + apiKey;
fetch(keyUrl); // SEC007 (variable: sensitive param in query string)

const token = req.query.token; // tainted
fetch("https://api.example.com/data?token=" + token); // SEC007 (taint shape)
fetch("https://api.example.com/data?password=hunter2"); // SEC007 (literal shape)
// --- Issue #222: taint flows through derived expressions ---
app.get('/derived', (req, res) => {
  const u = req.query.f; // tainted
  const p = "/data/" + u;
  fs.readFile(p); // PATH001 (concatenated)
  const url = "https://api.example.com/" + u;
  fetch(url); // SSRF001 (concatenated)
  const tpl = `/data/${u}`;
  fs.readFile(tpl); // PATH001 (template literal)
  const {query} = req;
  const q = query.q;
  fs.readFile(q); // PATH001 (destructured request object)
  res.send('ok');
});

// --- Issue #917: DOS001 unbounded JS request-body read ---
app.post('/upload-raw', (req, res) => {
  let rawBody = '';
  req.on('data', (chunk) => { rawBody += chunk; }); // DOS001
  req.on('end', () => res.send(rawBody));
});
const bodyChunks = [];
request.on('data', (chunk) => { bodyChunks.push(chunk); }); // DOS001
app.use(express.json({ limit: Infinity })); // DOS001

// --- Issue #857: Node http.Server with no timeout (TMO001) ---
const http = require('http');
const server = http.createServer((req, res) => { res.end('ok'); });
server.listen(8080); // TMO001

// --- Issue #970: LIB001 native library from a user-controlled path ---
const ffi = require('ffi-napi');
const koffi = require('koffi');
app.get('/load-lib', (req, res) => {
  const lib = ffi.Library(req.query.path, {}); // LIB001
  const klib = koffi.load(req.query.lib); // LIB001
  process.dlopen(module, req.query.native); // LIB001
  const built = ffi.Library('/opt/libs/' + req.query.name, {}); // LIB001
  res.send('ok');
});

// Post-quantum migration: quantum-vulnerable crypto
const pqcRsa = generateKeyPairSync('rsa', { modulusLength: 2048 }); // CRY008
const pqcEc = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }); // CRY009
const pqcDh = createDiffieHellman(2048); // CRY010
const pqcCipher = 'aes-128-gcm'; // CRY011

// --- Issue #369: TLS006 SMTP without TLS (nodemailer, no TLS) ---
const t = nodemailer.createTransport({ host: 'smtp.test', port: 25, secure: false }); // TLS006
const mailer25 = nodemailer.createTransport({ // TLS006
  host: 'smtp.example.com',
  port: 25,
});

// --- MSG001: a comma inside the message must not hide a '*' origin ---
window.postMessage({ type: 'auth', token: token }, '*'); // MSG001
frame.contentWindow.postMessage(buildMessage('auth', token), '*'); // MSG001
frame.contentWindow.postMessage({ type: 'auth', token: token }, '*', [port]); // MSG001
window.postMessage({ type: 'auth', token: token }, { targetOrigin: '*' }); // MSG001

// --- Issue #1138: MASS001 Mongoose mass assignment ---
app.post('/users', async (req, res) => {
  const newUser = new User(req.body); // MASS001
  await newUser.save();
  await User.findByIdAndUpdate(req.params.id, req.body); // MASS001
  res.json(newUser);
});

// SSH001: SSH host-key verification disabled
var sshCfg = { StrictHostKeyChecking: "no" };
// BIND001: service bound to all interfaces (issue #583)
app.listen(3000, "0.0.0.0"); // BIND001
// --- Issue #969: ASSERT001 console.assert() as auth validation ---
app.get('/admin', (req, res) => {
  console.assert(req.user && req.user.isAdmin, 'admin only'); // ASSERT001
  console.assert(session.role === 'admin'); // ASSERT001
  res.send(secret);
});

// --- Issue #845: DISP001 JS dynamic dispatch ---
const dispHandlers = { a: () => {}, b: () => {} };
app.get('/run', (req, res) => {
  const op = req.query.op;
  dispHandlers[op](); // DISP001 (tainted index)
  dispHandlers[req.query.op](); // DISP001 (direct source)
  dispHandlers[op].call(null); // DISP001 (.call)
  res.send('ok');
});

// --- Issue #1011: CSRF002 — csurf configured to skip state-changing methods ---
const csurf = require('csurf');
app.use(csurf({ ignoreMethods: ['GET', 'POST', 'PUT', 'DELETE'] })); // CSRF002
const { doubleCsrf } = require('csrf-csrf');
const csrfProtection1011 = doubleCsrf({ ignoredMethods: ['GET', 'PATCH'] }); // CSRF002

// --- Issue #1139: WS002 ws verifyClient accepts every origin ---
const { WebSocketServer } = require('ws');
const wssAny = new WebSocketServer({ port: 8080, verifyClient: () => true }); // WS002
const wssFn = new WebSocketServer({ port: 8081, verifyClient: function () { return true; } }); // WS002
const wssCb = new WebSocketServer({ port: 8082, verifyClient: (info, cb) => cb(true) }); // WS002

// --- Issue #964: SES001 Express login without session regeneration ---
app.post('/login', (req, res) => {
  req.session.userId = req.body.userId; // SES001
  res.redirect('/');
});
function handleLogin(req, res) {
  req.session.userId = req.body.userId; // SES001
  res.redirect('/');
}
app.post('/login', handleLogin);

app.use(express.static(__dirname, { dotfiles: 'allow' })); // SEC008

// --- Issue #1187: NEXT001 Next.js remotePatterns wildcard hostname ---
const nextConfigAny = { images: { remotePatterns: [{ protocol: 'https', hostname: '**' }] } }; // NEXT001
const nextConfigStar = { images: { remotePatterns: [{ hostname: "*" }] } }; // NEXT001
const nextConfigMulti = {
  images: {
    remotePatterns: [
      { protocol: 'https', hostname: 'images.example.com' },
      {
        protocol: 'https',
        hostname: '**', // NEXT001
        pathname: '/**',
      },
    ],
  },
};
