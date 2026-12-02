<?php
// Fixture: clean PHP — the scanner must report ZERO findings here.
$api_key = getenv('API_KEY');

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
$body = file_get_contents('php://input');
$payload = json_decode($body, true); // safe: decoded, never executed

$token = bin2hex(random_int(0, PHP_INT_MAX)); // RAND004-safe: CSPRNG

<form action="<?php echo htmlspecialchars($_SERVER['PHP_SELF'], ENT_QUOTES, 'UTF-8'); ?>"></form> <!-- XSS004-safe: escaped -->
$otp = random_int(100000, 999999); // RAND004-safe: CSPRNG

$users = (new MongoDB\Client('mongodb://localhost'))->app->users;
// NOSQL001-safe: query built from scalar casts only
$users->findOne(['user' => (string) 'alice']);
$uid = (int) $_GET['id'];
$users->find(['_id' => $uid]);
$users->updateOne(['age' => (int) $_POST['age']], ['$set' => ['seen' => true]]);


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

// --- Issue #371: create_function() with a literal code body (EVAL009-safe) ---
$fn = create_function('$a', 'return $a * 2;'); // EVAL009-safe: literal body
$fn2 = create_function('$a', 'return 1;'); // EVAL009-safe: literal body
$litCode = 'return $a;';
$fn3 = create_function('$a', $litCode); // EVAL009-safe: variable holding a literal
// $fn4 = create_function('$a', $_GET['code']); // EVAL009-safe: commented out
$obj->create_function('$a', $_GET['code']); // EVAL009-safe: method call, not the global function
$s = "create_function('\$a', \$_GET['x'])"; // EVAL009-safe: sink named inside a string
