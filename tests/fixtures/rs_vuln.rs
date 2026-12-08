// Fixture: vulnerable Rust (intentionally insecure — scanner must flag)
use std::fs;
use std::fs::File;
use std::process::Command;
use std::time::Duration;

fn main() {
    let api_key = "sk-live-9f2h7dKQp4vX8wZ1mN6b"; // SEC001
    let password = "hunter2-hunter2"; // SEC002
    const PRIVATE_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC"; // SEC003
    let aws_key = "AKIAIOSFODNN7EXAMPLE"; // SEC004
    let auth_token = "Xk9mQ2vZ8wLp4rT7sY1nB5hJ3dF6gH8"; // SEC005 (also SEC001)
    let gh_token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"; // SEC006 (also SEC005)

    let name = std::env::args().nth(2).unwrap(); // tainted
    let id = std::env::args().nth(3).unwrap(); // tainted
    let cmd = std::env::args().nth(4).unwrap(); // tainted
    let path = std::env::args().nth(5).unwrap(); // tainted
    let user_file = std::env::args().nth(6).unwrap(); // tainted
    let file = std::env::args().nth(7).unwrap(); // tainted
    let url = std::env::args().nth(8).unwrap(); // tainted
    let data = std::io::read_to_string(std::io::stdin()).unwrap(); // tainted

    // SQL injection: format!-built and tainted queries.
    let q = format!("SELECT * FROM users WHERE name = '{}'", name); // formatted
    client.query(&q); // SQLI007 (formatted var)
    client.execute(&format!("DELETE FROM users WHERE id = {}", id)); // SQLI007 (format!)
    db.query(&name); // SQLI007 (tainted var)
    sqlx::query(&format!("SELECT * FROM orders WHERE id = {}", id)); // SQLI007 (format!)
    client.query("SELECT * FROM users WHERE id = $1", &[id]); // safe: placeholder
    client.query("SELECT * FROM users WHERE id = ?", &[id]); // safe: placeholder
    client.query("SELECT * FROM users"); // safe: literal

    // Command injection: sh -c with tainted input, tainted program.
    Command::new("sh").arg("-c").arg(cmd).output().unwrap(); // CMD007 critical (sh -c)
    Command::new(cmd).output().unwrap(); // CMD007 high (tainted program)
    Command::new("ls").arg("-la").output().unwrap(); // safe: literal program + args
    Command::new("sh").arg("-c").arg("ls -la").output().unwrap(); // safe: literal -c arg

    // TLS verification disabled (reqwest).
    let _client = reqwest::Client::builder().timeout(Duration::from_secs(10)).danger_accept_invalid_certs(true).build().unwrap(); // TLS001
    let _safe_client = reqwest::Client::builder().timeout(Duration::from_secs(10)).danger_accept_invalid_certs(false).build().unwrap(); // safe

    // Weak hashes for passwords.
    let _hash = md5::compute(password.as_bytes()); // CRY001 (MD5 password hash)
    let _sha = Sha1::digest(password.as_bytes()); // CRY002 (SHA-1 password hash)
    let _sha256 = Sha256::digest(password.as_bytes()); // CRY006 (SHA-256 password hash)
    let _sum = md5::compute(data.as_bytes()); // safe: checksum of non-secret data
    let _static = Sha256::digest(b"static-pepper"); // safe: static string, not a credential

    // File access with user-influenced paths.
    let _data = fs::read(path).unwrap(); // PATH001 (tainted var)
    let _f = File::open(user_file).unwrap(); // PATH001 (tainted var)
    let _s = fs::read_to_string(format!("uploads/{}", name)).unwrap(); // PATH001 (format!)
    let _x = fs::read(format!("data/../{}", file)).unwrap(); // PATH002 (traversal + tainted)
    let _ok = fs::read("config/settings.toml").unwrap(); // safe: fixed literal path
    let _w = fs::write("tmp/out.txt", b"hello").unwrap(); // safe: tainted content, fixed path

    // ReDoS-prone regex.
    let _re = Regex::new("(a+)+$").unwrap(); // REDOS001 (nested quantifiers)
    let _phone = Regex::new(r"\A\d{3}-\d{4}\z").unwrap(); // safe: no repeated group

    // World-writable permissions.
    let mut perms = fs::metadata("out.txt").unwrap().permissions();
    perms.set_mode(0o777); // PERM001
    perms.set_mode(0o644); // safe

    // Bot-review follow-ups (PR #406): token hashing, cmd /C,
    // array-form and multiline shell chains, tainted args to literal
    // programs, direct-source flows, turbofish / as_str / to_string SQL.
    let token = std::env::var("TOKEN").unwrap();
    let _th = md5::compute(token.as_bytes()); // CRY001 (MD5 token hash)
    let _ts = Sha1::digest(token.as_bytes()); // CRY002 (SHA-1 token hash)
    Command::new("cmd").arg("/C").arg(cmd).output().unwrap(); // CMD007 critical (cmd /C)
    Command::new("sh").args(["-c", cmd]).output().unwrap(); // CMD007 critical (array -c)
    Command::new("curl").arg(url).output().unwrap(); // CMD007 high (tainted arg)
    Command::new(std::env::args().nth(9).unwrap()).output().unwrap(); // CMD007 high (direct-source program)
    Command::new("sh") // CMD007 critical (multiline chain)
        .arg("-c")
        .arg(cmd)
        .output().unwrap();
    sqlx::query_as::<_, User>(&q).fetch_all(&pool).await; // SQLI007 (turbofish)
    sqlx::query(q.as_str()); // SQLI007 (as_str view of formatted var)
    let q2 = "SELECT * FROM users WHERE name = '".to_string() + &name + "'"; // formatted
    client.query(&q2); // SQLI007 (owned-string concat)
    let q3 =
        format!("SELECT * FROM users WHERE name = '{}'", name); // formatted (multiline)
    client.query(&q3); // SQLI007 (multiline format!)
    sqlx::query(&std::env::args().nth(10).unwrap()); // SQLI007 (direct source)
    let u = format!("https://example.com/{}", name); // tainted via format!
    Command::new("curl").arg(u).output().unwrap(); // CMD007 high (format! taint)

    // Service bound to all interfaces.
    let _listener = TcpListener::bind("0.0.0.0:8080"); // BIND001
    let _local = TcpListener::bind("127.0.0.1:8080"); // safe
}

// SSRF001 (issue #476): reqwest calls with a user-controlled URL.
async fn fetch_remote() {
    let target = std::env::args().nth(11).unwrap(); // tainted
    let _body = reqwest::get(&target).await.unwrap().text().await.unwrap(); // SSRF001 (tainted var)
    let _direct = reqwest::post(&std::env::args().nth(12).unwrap()).await.unwrap(); // SSRF001 (direct source)
    let http = reqwest::Client::new();
    let _resp = http.get(&target).send().await.unwrap(); // SSRF001 (client var)
    let _chained = reqwest::Client::new().get(&target).send().await.unwrap(); // SSRF001 (Client::new chain)
    let _safe = reqwest::get("https://api.example.com/health").await.unwrap(); // safe: literal URL
}

// TIMEOUT001 (issue #692): reqwest calls with no timeout configured.
async fn fetch_no_timeout() {
    let client = reqwest::Client::new();
    let _r1 = client.get("https://example.com/").send().await.unwrap(); // TIMEOUT001
    let _r2 = reqwest::get("https://example.com/").await.unwrap(); // TIMEOUT001
    let _c = reqwest::Client::new().post("https://example.com").send().await.unwrap(); // TIMEOUT001
    let _b = reqwest::Client::builder().build().unwrap(); // TIMEOUT001
    let _multi = client
        .post("https://example.com/") // TIMEOUT001
        .send()
        .await
        .unwrap();
    let _timed = reqwest::Client::builder() // safe: builder timeout
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let _ok = _timed.get("https://example.com/").send().await.unwrap(); // safe: timed client
    let _per = client.get("https://example.com/")
        .timeout(Duration::from_secs(5)) // safe: per-request timeout
        .send()
        .await
        .unwrap();
}

async fn download(path: web::Path<String>) {
    let _d = fs::read(path.into_inner()).unwrap(); // PATH001 (extractor param)
}

async fn search(Query(params): Query<String>) {
    let _d = fs::read(params).unwrap(); // PATH001 (axum extractor param)
}

fn read_stdin_path() {
    let mut buf = String::new();
    std::io::stdin().read_line(&mut buf).unwrap();
    let _d = fs::read(buf).unwrap(); // PATH001 (stdin buffer)
}

fn with_lifetime(_: &'static str) { let p = std::env::args().nth(1).unwrap(); let _d = fs::read(p).unwrap(); } // PATH001 (lifetime)

// axum app served with no security headers anywhere (issue #598).
async fn serve_app() {
    let app = Router::new().route("/", get(index));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await.unwrap();
    axum::serve(listener, app).await.unwrap(); // HDR001
}

fn permissive_cors() {
    let _app = App::new().wrap(Cors::permissive()); // CORS001
}

fn weak_jwt_validation(token: &str, key: &DecodingKey) {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_exp = false; // JWT002
    let _data = decode::<Claims>(token, key, &validation);
}

fn weak_cookie(token: &str) {
    let _c = Cookie::build("session", token).path("/").finish(); // COOKIE001
}

fn unverified_jwt(token: &str, key: &DecodingKey) {
    let _data = jsonwebtoken::dangerous_insecure_decode::<Claims>(&token); // JWT001 (also JWT002)
    let _data2 = decode::<Claims>(&token, key, &Validation::new(Algorithm::None)); // JWT001
}

async fn find_user_untrusted(collection: &mongodb::Collection<Document>) {
    let username = std::env::args().nth(1).unwrap();
    let filter = doc! { "user": username };
    let _cur = collection.find(filter).await.unwrap(); // NOSQL001
}

fn hash_password_weak(password: &str) -> String {
    bcrypt::hash(password, 4).unwrap() // CRY007
}

fn hash_password_low_cost(password: &str) -> String {
    bcrypt::hash(password, 8).unwrap() // CRY007
}

// TLS003 (issue #702): certificate verification disabled (openssl / rustls).
fn insecure_tls() {
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    builder.set_verify(SslVerifyMode::NONE); // TLS003
    let _ctx = builder.build();
}

struct AcceptAllVerifier;

impl ServerCertVerifier for AcceptAllVerifier {
    fn verify_server_cert(&self, _end_entity: &CertificateDer<'_>, _intermediates: &[CertificateDer<'_>], _server_name: &ServerName<'_>, _ocsp_response: &[u8], _now: UnixTime) -> Result<ServerCertVerified, rustls::Error> { // TLS003 (accept-all body)
        Ok(ServerCertVerified::assertion())
    }
}

// LOG002 (issue #704): user input interpolated into a log message.
fn log_injection() {
    let username = std::env::args().nth(1).unwrap(); // tainted
    let query = std::env::args().nth(2).unwrap(); // tainted
    log::info!("User login: {}", username); // LOG002
    tracing::info!("search: {}", query); // LOG002
    log::warn!("login failed for {username}"); // LOG002 (captured)
    let msg = format!("login attempt: {}", username);
    tracing::error!("{}", msg); // LOG002 (prebuilt message)
}
