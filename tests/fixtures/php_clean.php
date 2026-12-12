<?php
// Fixture: clean PHP — the scanner must report ZERO findings here.
// Issue #300: baseline security headers sent on every response.
header("Content-Security-Policy: default-src 'self'");
header("X-Frame-Options: DENY");
header("X-Content-Type-Options: nosniff");
header("Strict-Transport-Security: max-age=31536000; includeSubDomains");

$api_key = getenv('API_KEY');

// CSRF guard (#165): POST handlers in this file validate the session token.
if ($_SERVER['REQUEST_METHOD'] === 'POST'
        && !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'] ?? '')) {
    http_response_code(403);
    exit;
}

$stmt = $conn->prepare("SELECT * FROM users WHERE id = ?");
$stmt->bind_param("i", $_GET['id']);
$stmt->execute();

$name = $_GET['name'] ?? 'guest';
echo "Hello, " . htmlspecialchars($name, ENT_QUOTES, 'UTF-8');

$cmd = $_POST['cmd'] ?? '';
$allowed = ['resize', 'rotate'];
if (in_array($cmd, $allowed, true)) {
    // validated against allowlist; still avoid shell
    error_log("action: " . $cmd);
}

// Issue #572: LOG002-safe log shape — sanitised value.
$login = $_POST['username'] ?? '';
$loginSafe = str_replace("\n", "", $login);
error_log("Login attempt for user: " . $loginSafe); // LOG002-safe: sanitised

$hash = password_hash($_POST['password'], PASSWORD_ARGON2ID);

$checksum = hash("sha256", file_get_contents('/data/static.json')); // safe: file checksum

$bytes = random_bytes(32);

$data = file_get_contents('/data/static.json');

$ch = curl_init('https://api.example.com/hook');
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
curl_exec($ch);

// --- 2026 expansion: safe counterparts (must stay silent) ---
$signedToken = JWT::encode($payload, getenv('JWT_SECRET'), 'HS256'); // JWT002-safe

$obj = unserialize($cache, ['allowed_classes' => false]); // DESER001-safe

$serial = unserialize('a:2:{i:0;s:3:"foo";i:1;i:42;}'); // DESER001-safe: literal
$lit2 = unserialize('a:0:{}', ['allowed_classes' => ['A']]); // DESER001-safe: literal payload + options
$safe = json_decode($_GET['data'], true); // DESER001-safe: json_decode

$ext = strtolower(pathinfo($_FILES['doc']['name'], PATHINFO_EXTENSION));
if (in_array($ext, ['pdf', 'png'], true)) { // UPL001-safe: allowlist
    move_uploaded_file($_FILES['doc']['tmp_name'],
        '/uploads/' . bin2hex(random_bytes(8)) . '.' . $ext);
}

header('Location: /dashboard'); // REDIR001-safe: fixed target

$safeName = basename($_FILES['up']['name']); // safe: basename strips directories
// DOS001-safe: oversized bodies are rejected before the read.
if ((int)($_SERVER['CONTENT_LENGTH'] ?? 0) > 1048576) {
    http_response_code(413);
    exit;
}
$body = file_get_contents('php://input'); // DOS001-safe: CONTENT_LENGTH checked above
$payload = json_decode($body, true); // safe: decoded, never executed

$token = bin2hex(random_int(0, PHP_INT_MAX)); // RAND004-safe: CSPRNG

<form action="<?php echo htmlspecialchars($_SERVER['PHP_SELF'], ENT_QUOTES, 'UTF-8'); ?>"></form> <!-- XSS004-safe: escaped -->

<!-- Issue #913: safe Blade forms stay silent (XSS005-safe) -->
<div>{{ $name }}</div> <!-- XSS005-safe: escaped output -->
<div>{{ $request->input('name') }}</div> <!-- XSS005-safe: escaped output -->
<div>{!! '<b>static</b>' !!}</div> <!-- XSS005-safe: literal -->
<div>{!! "<b>x</b>" !!}</div> <!-- XSS005-safe: literal -->
<div>{!! 'a' . 'b' !!}</div> <!-- XSS005-safe: literal concatenation -->
<div>{!! e($request->input('n')) !!}</div> <!-- XSS005-safe: escaped -->
<div>{!! htmlspecialchars($_GET['n'], ENT_QUOTES) !!}</div> <!-- XSS005-safe: escaped -->
<div>{!! htmlentities($request->input('n')) !!}</div> <!-- XSS005-safe: escaped -->
{{-- {!! $request->input('x') !!} --}} <!-- XSS005-safe: Blade comment -->
<div>@{!! $request->input('x') !!}</div> <!-- XSS005-safe: escaped literal -->
<div>{!! $trustedHtml !!}</div> <!-- XSS005-safe: untainted -->
$otp = random_int(100000, 999999); // RAND004-safe: CSPRNG

$users = (new MongoDB\Client('mongodb://localhost'))->app->users;
// NOSQL001-safe: query built from scalar casts only
$users->findOne(['user' => (string) 'alice']);
$uid = (int) $_GET['id'];
$users->find(['_id' => $uid]);
$users->updateOne(['age' => (int) $_POST['age']], ['$set' => ['seen' => true]]);

// Issue #903: scalar-cast values are inert for SQLI004 (must stay silent).
$castId = (int) $_GET['id'];
mysqli_query($conn, "SELECT * FROM users WHERE id = $castId"); // SQLI004-safe: (int) cast


// --- Issue #263: escapeshellarg() sanitises shell arguments (must stay silent) ---
$imgCmd = "convert " . escapeshellarg($_GET["file"]) . " out.png";
shell_exec($imgCmd); // CMD004-safe: argument passed through escapeshellarg()
shell_exec("convert " . escapeshellarg($_GET["thumb"]) . " thumb.png"); // CMD004-safe: direct

// --- Issue #86: safe counterparts (must stay silent) ---
parse_str($query, $out); // EVAL003-safe: second argument captures into array
$row = ['id' => 7, 'name' => 'alice'];
extract($row); // EVAL003-safe: local array, not request-tainted

// --- Issue #161: XPath injection safe form (XPATH001-safe) ---
$doc = new DOMDocument();
$doc->load('users.xml');
$xpath = new DOMXPath($doc);
$safe = $xpath->query("//user[username='alice']/email");

// --- Issue #301: REDOS002-safe (preg_* with literal or preg_quote-wrapped pattern) ---
$re = $_GET['re'] ?? '';
preg_match('/^abc$/', $s); // REDOS002-safe (literal)
preg_match('/^' . preg_quote($re, '/') . '$/', $s); // REDOS002-safe (escaped)

// --- Issue #360: DISP001-safe (literal callables / fixed names / literal-assigned) ---
call_user_func('strtolower', $name); // DISP001-safe: literal callable
call_user_func_array('trim', [$name]); // DISP001-safe: literal callable
$handler = 'strtolower';
call_user_func($handler, $name); // DISP001-safe: literal-assigned callable
$svc->save(); // DISP001-safe: fixed method name
$safe = 'name';
$$safe = 'x'; // DISP001-safe: literal-assigned variable name
call_user_func([$svc, 'save'], $name); // DISP001-safe: array callable, literal method

// --- Issue #164: AUTH001-safe (auth middleware / IsGranted present) ---
Route::get("/admin/reports", [AdminController::class, "reports"])->middleware("auth"); // AUTH001-safe
Route::middleware("auth")->group(function () {
    Route::get("/admin/audit", [AdminController::class, "audit"]); // AUTH001-safe (group middleware)
});
Route::get("/home", [HomeController::class, "index"]); // AUTH001-safe (not sensitive)

#[Route("/admin/panel")]
#[IsGranted("ROLE_ADMIN")]
class SafeAdminController {
    #[Route("/users")]
    public function users() {} // AUTH001-safe (class IsGranted)
}
// --- Issue #363: ASSERT001-safe (real validation / internal invariants) ---
if (!$user->isAdmin()) {
    throw new ForbiddenException();
}
assert($count > 0); // ASSERT001-safe: internal invariant, no request/auth data
assert(is_string($name)); // ASSERT001-safe: type check on a local value

// --- Issue #482: CMD004-safe backtick forms (must stay silent) ---
$out = `ls -la`; // CMD004-safe: constant backtick command
$f = $_GET['f'] ?? '';
$safe = escapeshellarg($f);
$out2 = `ls $safe`; // CMD004-safe: escapeshellarg-built argument
$out3 = `ls \$dir`; // CMD004-safe: escaped dollar, no interpolation
$note = "run `ls $dir` now"; // CMD004-safe: backtick inside a string
// run `ls $dir` // CMD004-safe: backtick inside a comment

// --- Issue #371: create_function() with a literal body stays clean (EVAL009-safe) ---
$fn = create_function('$a', 'return $a * 2;'); // EVAL009-safe (literal body)

// --- Issue #498: EXC001-safe handled catch (must stay silent) ---
try {
    risky();
} catch (Exception $e) {
    throw $e;
}

// CRY007 clean: a recommended cost, no explicit cost, and a multi-line call
$strongHash = password_hash($pw, PASSWORD_BCRYPT, ['cost' => 12]);
$defaultHash = password_hash($pw, PASSWORD_BCRYPT);
$multiLineHash = password_hash(
    $pw,
    PASSWORD_BCRYPT,
    ['cost' => 12]
);

<?php // --- Issue #222: sanitized values stay clean ---
$u = $_GET['f'];
$p = sanitize($u);
file_get_contents($p); // clean: sanitize() may validate

// --- Issue #720: session_id() safe forms stay clean (SES001-safe) ---
session_id('fixed-server-side-id'); // SES001-safe: literal session ID
$current = session_id(); // SES001-safe: getter form, no argument
session_regenerate_id(true); // SES001-safe: rotation is the fix, not the hole

// --- Issue #924: dl() with a fixed extension stays clean (LIB001-safe) ---
dl('gd.so'); // LIB001-safe: literal extension name
dl("mbstring.so"); // LIB001-safe: literal, no interpolation
// dl($_GET['ext']); // LIB001-safe: sink named only in a comment
// --- Issue #918: DOS001-safe bounded / commented php://input reads ---
$chunk = fread(fopen('php://input', 'r'), 8192); // DOS001-safe: bounded length
// $whole = file_get_contents('php://input'); // DOS001-safe: commented out
