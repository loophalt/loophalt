<?php
// Fixture: vulnerable PHP (intentionally insecure — scanner must flag)
$api_key = "sk-live-9f2k4m7q8w3e5r6t7y2u9i4o6p1"; // SEC001

$id = $_GET['id']; // tainted
$result = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id); // SQLI004

echo "Hello, " . $_GET['name']; // XSS004
echo $_SERVER['REQUEST_URI']; // XSS004: attacker-controlled request path
?>
<div><?= $_COOKIE['theme'] ?></div> <!-- XSS004 short echo -->
<form action="<?php echo $_SERVER['PHP_SELF']; ?>"></form> <!-- XSS004: PHP_SELF form action -->
<?= $_SERVER['HTTP_USER_AGENT'] ?> <!-- XSS004 short echo -->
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

// --- Issue #371: create_function() with user-controlled code (EVAL009) ---
$fn = create_function('$a', $_GET['code']); // EVAL009 (direct superglobal)
$fn2 = create_function('$a', 'return ' . $_GET['expr'] . ';'); // EVAL009 (concatenated)
$body = $_POST['body']; // tainted
$fn3 = create_function('$a', $body); // EVAL009 (tainted var)
