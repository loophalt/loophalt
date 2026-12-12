<?php
// Fixture: vulnerable PHP (intentionally insecure — scanner must flag)
$api_key = "sk-live-9f2k4m7q8w3e5r6t7y2u9i4o6p1"; // SEC001
$session_token = "xK9mQ2vZ8wLp4RtY7uI3oP6sA1dF5gH0jK9mN3bV6cX8z"; // SEC005 (issue #729)

$id = $_GET['id']; // tainted
$result = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id); // SQLI004

echo "Hello, " . $_GET['name']; // XSS004
echo $_SERVER['REQUEST_URI']; // XSS004: attacker-controlled request path
?>
<div><?= $_COOKIE['theme'] ?></div> <!-- XSS004 short echo -->
<form action="<?php echo $_SERVER['PHP_SELF']; ?>"></form> <!-- XSS004: PHP_SELF form action -->
<?= $_SERVER['HTTP_USER_AGENT'] ?> <!-- XSS004 short echo -->

<!-- Issue #913: unescaped Blade output of user input ({!! !!}) -->
<div>{!! $request->input('name') !!}</div> <!-- XSS005: request input -->
<div>{!! $request->name !!}</div> <!-- XSS005: request property -->
<div>{!! $request->query('page') !!}</div> <!-- XSS005: request query -->
<div>{!! $_GET['q'] !!}</div> <!-- XSS005: superglobal -->
<div>{!! $_SERVER['REQUEST_URI'] !!}</div> <!-- XSS005: attacker-influenced $_SERVER key -->
<div>{!! request('q') !!}</div> <!-- XSS005: request() helper -->
<div>{!! request()->input('q') !!}</div> <!-- XSS005: request()->input() -->
<div>{!! Request::input('q') !!}</div> <!-- XSS005: Request facade -->
<div>{!! Input::get('q') !!}</div> <!-- XSS005: Input facade -->
<div>{!! Route::input('user') !!}</div> <!-- XSS005: Route::input -->
<div>{!! strip_tags($request->input('bio')) !!}</div> <!-- XSS005: strip_tags is not an escaper -->
<?php $bladeName = $_GET['name']; ?>
<div>{!! $bladeName !!}</div> <!-- XSS005: tainted variable -->
<div>{!! "<p>$bladeName</p>" !!}</div> <!-- XSS005: tainted interpolation -->
<?php
$cmd = $_POST['cmd']; // tainted
system($cmd); // CMD004 critical (tainted)

$expr = $_GET['expr'];
eval($expr); // EVAL001 critical

$pw = $_POST['password'];
$hash = md5($_POST['password']); // CRY001
$hash_sha1 = sha1($_POST['password']); // CRY002
$hash_sha256 = hash("sha256", $_POST['password']); // CRY006
$hash_sha512 = hash("sha512", $_POST['password']); // CRY006
$password = "s3cr3t-p@ssw0rd-2024"; // SEC002

$url = $_POST['webhook']; // tainted
$ch = curl_init($url); // SSRF001 (tainted)
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false); // TLS001
curl_exec($ch);

$data = file_get_contents($_GET['page']); // PATH001 (tainted)
include $_GET['tpl']; // PATH001 (tainted, LFI)

// --- 2026 expansion: new-rule coverage ---
$claims = JWT::decode($_GET['token']); // JWT001 (PHP decode pattern)
$weakToken = JWT::encode($payload, 'secret', 'HS256'); // JWT002 (weak secret)

$obj = unserialize($_GET['data']); // DESER001 (direct superglobal)

$prefs = $_COOKIE['prefs']; // tainted
$obj2 = unserialize($prefs); // DESER001 (tainted var, 2-hop)

$stored = $cache->get('session'); // origin unknown to the scanner
$obj3 = unserialize($stored); // DESER001 (dynamic data, medium)

$obj4 = unserialize(file_get_contents('php://input')); // DESER001 (php://input)

$copy = $prefs; // tainted copy
$obj5 = unserialize($copy); // DESER001 (tainted var, copied)

$obj6 = unserialize(
    $_GET['multi']
); // DESER001 (multiline tainted, high)

$zip = new ZipArchive;
$zip->open('up.zip');
$zip->extractTo('/var/www/html'); // ZIP001

move_uploaded_file($_FILES['doc']['tmp_name'],
    '/uploads/' . $_FILES['doc']['name']); // UPL001 (no validation)

header('Location: ' . $_GET['next']); // REDIR001

$xml = simplexml_load_string($_POST['xml']); // XXE001

curl_setopt($ch, CURLOPT_SSLVERSION, 'TLSv1.0'); // TLS002

$password = $_POST['password'];
error_log("login attempt: " . $password); // LOG001

// Issue #572: LOG002 log injection via unsanitised user input.
$username = $_POST['username']; // tainted
error_log("Login attempt for user: " . $username); // LOG002 (concatenation)
error_log("Login attempt for user: $username"); // LOG002 (interpolation)

$username = $_GET['username'];
error_log("Login attempt for user: " . $username); // LOG002

$res = ldap_search($ldap, 'dc=example,dc=com', '(uid=' . $_GET['u'] . ')'); // LDAP001

$cipher = 'aes-256-ecb'; // CRY005
$enc = openssl_encrypt($data, 'aes-256-ecb', $key); // CRY005

$des = openssl_encrypt($data, 'des-ede3', $key); // CRY003
$iv = '0123456789abcdef'; // CRY004
$pem = '-----BEGIN PRIVATE KEY-----'; // SEC003
$id = 'AKIAIOSFODNN7EXAMPLE'; // SEC004
$data = file_get_contents($_GET['file'] . '/../secret.txt'); // PATH002

$ok = preg_match('/(a+)+$/', $input); // REDOS001

$up = $_FILES['x']['name']; // tainted ($_FILES)
include($up); // PATH001 ($_FILES taint)

$raw = file_get_contents('php://input'); // tainted (php://input)
eval($raw); // EVAL001 (php://input taint)

$token = mt_rand(0, 999999); // RAND004 (weak randomness for token)

$users = (new MongoDB\Client('mongodb://localhost'))->app->users;
$users->findOne(['user' => $_POST['u']]); // NOSQL001 (operator injection via superglobal array)
$users->find(['$where' => $_GET['js']]); // NOSQL001 ($where from request)

// --- Issue #97: ERR001 error leak + CORS001 wildcard + DBG001 debug mode ---
header("Access-Control-Allow-Origin: *"); // CORS001
ini_set('display_errors', '1'); // DBG001

try {
    risky();
} catch (Exception $e) {
    echo $e->getMessage(); // ERR001
}

// --- Issue #86: extract() / parse_str() on request data ---
extract($_POST); // EVAL003 (direct superglobal)
$input = $_GET; // tainted
extract($input); // EVAL003 (tainted var)
parse_str($_SERVER['QUERY_STRING']); // EVAL003 (one-arg, query string)
$qs = $_SERVER['QUERY_STRING']; // tainted query string
parse_str($qs); // EVAL003 (tainted var)

// --- Issue #261: variable-mediated SQLI004 & XSS004 ---
$sql = "SELECT * FROM items WHERE id = " . $id;
$conn->query($sql); // SQLI004 concat via variable

$q = $_GET["q"]; // tainted
echo $q; // XSS004 tainted variable

// --- Issue #161: XPath injection (XPATH001) ---
$doc = new DOMDocument();
$doc->load('users.xml');
$xpath = new DOMXPath($doc);
$user = $_GET['user']; // tainted
$result = $xpath->query("//user[username='" . $user . "']/email"); // XPATH001 (concat) NOSONAR

// --- Issue #301: REDOS002 ported to PHP (preg_* built from user input) ---
$re = $_GET['re']; // tainted
preg_match($re, $s); // REDOS002 (tainted)
preg_match($_GET['pat'], $s); // REDOS002 (direct source)
preg_match('/^' . $re . '$/', $s); // REDOS002 (concatenated)
preg_replace("/^$re$/", '', $s); // REDOS002 (interpolated)
preg_grep($_POST['rx'], $arr); // REDOS002 (preg_grep, tainted)

// --- Issue #360: DISP001 ported to PHP ---
$fn = $_GET['fn']; // tainted
call_user_func($fn, $_GET['x']); // DISP001 (tainted var)
call_user_func($_GET['fn'], $_GET['x']); // DISP001 (direct superglobal)
call_user_func_array($fn, [$_GET['x']]); // DISP001 (array form)
$method = $_GET['method']; // tainted
$svc->$method(); // DISP001 (variable method)
$svc->{$method}(); // DISP001 (braced variable method)
$varname = $_GET['name']; // tainted
$$varname = 'x'; // DISP001 (variable variable, write)
${$varname} = 'y'; // DISP001 (braced variable variable, write)
$x = $$varname; // DISP001 (variable variable, read)
call_user_func('del_' . $_GET['suffix'], $x); // DISP001 (concatenated)
call_user_func([$svc, $method], $x); // DISP001 (array callable, tainted method)

// --- Issue #164: AUTH001 ported to PHP (Laravel/Symfony sensitive routes) ---
Route::get("/admin/users", [AdminController::class, "users"]); // AUTH001 (no middleware)
Route::post("/admin/settings", [AdminController::class, "updateSettings"]); // AUTH001
Route::prefix("admin")->group(function () {
    Route::get("/reports", [AdminController::class, "reports"]); // AUTH001 (prefix group)
});

#[Route("/admin/panel")]
class AdminPanelController {
    #[Route("/users")]
    public function users() {} // AUTH001 (class prefix, no IsGranted)
}
// --- Issue #363: ASSERT001 ported to PHP ---
assert($user->isAdmin()); // ASSERT001 (auth check stripped in production)
assert($_GET['token'] === $expected); // ASSERT001 (token check, also CMP001)
assert($_POST['password'] === $stored); // ASSERT001 (password check)

// --- Issue #482: CMD004 backtick operator (shell_exec equivalent) ---
$dir = $_GET['dir']; // tainted
$out = `ls $dir`; // CMD004 (backtick, tainted var)
$out2 = `ls $_GET['dir']`; // CMD004 (backtick, direct superglobal)
$out3 = `ls ${dir}`; // CMD004 (backtick, braced interpolation)
echo `ls $dir`; // CMD004 (backtick via echo)

// --- Issue #371: create_function() with user-controlled code (EVAL009) ---
$fn = create_function('$a', $_GET['code']); // EVAL009 (direct superglobal)
$fn2 = create_function('$a', 'return ' . $_GET['expr'] . ';'); // EVAL009 (concatenated)
$body = $_POST['body']; // tainted
$fn3 = create_function('$a', $body); // EVAL009 (tainted var)

// --- Issue #497: CLEAR001 cleartext FTP (was Ruby-only) ---
$ftp = ftp_connect('ftp.example.com'); // CLEAR001

// --- Issue #498: EXC001 swallowed exceptions (PHP) ---
// EXC001: empty catch swallows the exception
try {
    risky();
} catch (Exception $e) {
}

// EXC001: comment-only catch swallows the exception
try {
    risky();
} catch (Exception $e) {
    // ignored on purpose
}

<?php // SEC006: a provider token in a known leaked format
$leakedProviderToken = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

<?php // CRY007: bcrypt with a trivial cost factor
$weakHash = password_hash($pw, PASSWORD_BCRYPT, ['cost' => 4]);

// --- Issue #165: POST handler with no token check ---
session_start();
if ($_SERVER["REQUEST_METHOD"] === "POST") {
    $email = $_POST["email"];
    update_profile($email);
    echo "saved";
}
<?php // --- Issue #222: taint flows through derived expressions ---
$userInput = $_GET['f'];
$builtPath = "/data/" . $userInput;
file_get_contents($builtPath); // PATH001 (concatenated)
$interpPath = "/data/$userInput";
file_get_contents($interpPath); // PATH001 (interpolated)
$accPath = "/data/";
$accPath .= $userInput;
file_get_contents($accPath); // PATH001 (concat-assign)

// --- Issue #720: session_id() with user-controlled input (SES001) ---
session_id($_GET['PHPSESSID']); // SES001 (direct superglobal)
$sid = $_REQUEST['sid']; // tainted
session_id($sid); // SES001 (tainted var)
session_id('sess-' . $_COOKIE['id']); // SES001 (concatenated superglobal)

// --- Issue #924: dl() with user-controlled extension path (LIB001) ---
dl($_GET['ext']); // LIB001 (direct superglobal)
$ext = $_REQUEST['ext']; // tainted
dl($ext); // LIB001 (tainted var)
dl('/usr/lib/php/' . $_POST['ext']); // LIB001 (concatenated superglobal)

<?php
// Post-quantum migration: quantum-vulnerable crypto
$pqcRsa = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA]); // CRY008
$pqcEc = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC]); // CRY009
$pqcDh = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_DH]); // CRY010
$pqcCipher = 'aes-128-gcm'; // CRY011
// --- Issue #918: DOS001 unbounded php://input read (no CONTENT_LENGTH check) ---
$rawBody = file_get_contents('php://input'); // DOS001
$allBody = fread(fopen('php://input', 'r'), PHP_INT_MAX); // DOS001
