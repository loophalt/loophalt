// Fixture: clean Rust — the scanner must report ZERO findings here.
use std::fs;
use std::fs::File;
use std::process::Command;
use std::time::Duration;

fn main() {
    // Secrets come from the environment, never from literals.
    let api_key = std::env::var("API_KEY").unwrap();
    let password = read_password_from_vault();
    let auth_token = std::env::var("AUTH_TOKEN").unwrap();
    let _ = (api_key, password, auth_token);

    let name = std::env::args().nth(2).unwrap();
    let id = std::env::args().nth(3).unwrap();

    // Parameterized queries stay silent (SQLI007).
    client.query("SELECT * FROM users WHERE id = $1", &[id]);
    client.query("SELECT * FROM users WHERE id = ?", &[name]);
    client.query("SELECT * FROM users");
    db.execute("INSERT INTO audit (event) VALUES ($1)", &[name]);

    // Literal programs with literal args stay silent (CMD007).
    Command::new("ls").arg("-la").output().unwrap();
    Command::new("sh").arg("-c").arg("ls -la").output().unwrap();
    Command::new("convert").arg("in.png").arg("out.png").output().unwrap();

    // Certificate verification stays on (TLS001).
    let _client = reqwest::Client::builder().timeout(Duration::from_secs(10)).danger_accept_invalid_certs(false).build().unwrap();

    // Hashes of static data, not passwords, stay silent (CRY001/CRY002/CRY006).
    let _sum = md5::compute(b"logo.png");
    let _sha = Sha1::digest(b"static-pepper");
    let _sha256 = Sha256::digest(b"static-pepper");

    // Fixed literal paths stay silent (PATH001/PATH002).
    let _data = fs::read("config/settings.toml").unwrap();
    let _f = File::open("config/settings.toml").unwrap();
    let _s = fs::read_to_string("data/seed.txt").unwrap();
    let _w = fs::write("tmp/out.txt", b"hello").unwrap();

    // Regexes without nested quantifiers stay silent (REDOS001).
    let _phone = Regex::new(r"\A\d{3}-\d{4}\z").unwrap();
    let _word = Regex::new(r"\A[a-z]+\z").unwrap();

    // Least-privilege permissions stay silent (PERM001).
    let mut perms = fs::metadata("out.txt").unwrap().permissions();
    perms.set_mode(0o644);

    // Localhost-only binds stay silent (BIND001).
    let _local = TcpListener::bind("127.0.0.1:8080");

    // A placeholder secret is not a real credential (SEC001/SEC005).
    let api_key2 = "***REDACTED_SECRET_ASSIGNMENT***";

    // A constant format! is a fixed query (SQLI007).
    client.query(format!("SELECT * FROM users WHERE id = 1"));

    // A formatted var reassigned to a constant before the sink (SQLI007).
    let mut q = format!("SELECT * FROM users WHERE name = '{}'", name);
    q = "SELECT * FROM users";
    client.query(&q);

    // -c on a non-shell program is argument handling, not a shell (CMD007).
    Command::new("git").arg("-c").arg("status").output().unwrap();
    Command::new("curl").arg("https://example.com").output().unwrap();

    // A comment naming a sink must stay silent.
    // Command::new("sh") with user input is dangerous — see the docs.
    // env::args() input is validated upstream.
}

// An axum app that sets response headers in middleware (HDR001, issue #598).
async fn serve_app() {
    let app = Router::new()
        .route("/", get(index))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

fn explicit_cors() {
    let _cors = CorsLayer::new().allow_origin("https://app.example.com"); // CORS001-safe
}

fn verify_jwt(token: &str, key: &DecodingKey) {
    let _data = decode::<Claims>(token, key, &Validation::default()); // JWT002-safe
}

fn safe_cookie(token: &str) {
    let _c = Cookie::build("session", token).http_only(true).secure(true).finish(); // COOKIE001-safe
}

// SSRF001 clean (issue #476): fixed URLs stay silent.
// TIMEOUT001 clean (issue #692): the client is built with a timeout.
async fn fetch_health() {
    let http = reqwest::Client::builder().timeout(Duration::from_secs(10)).build().unwrap();
    let _health = http.get("https://api.example.com/health").send().await.unwrap();
    let _status = http.get("https://status.example.com/").send().await.unwrap();
}

fn verified_jwt_hs256(token: &str, key: &DecodingKey) {
    let _data = decode::<Claims>(&token, key, &Validation::new(Algorithm::HS256)); // JWT001-safe
}

async fn find_static_user(collection: &mongodb::Collection<Document>) {
    let filter = doc! { "role": "viewer" };
    let _cur = collection.find(filter).await.unwrap(); // NOSQL001-safe
}

fn hash_password_safe(password: &str) -> String {
    bcrypt::hash(password, 12).unwrap() // CRY007-safe: recommended cost
}

fn hash_password_default_cost(password: &str) -> String {
    bcrypt::hash(password, bcrypt::DEFAULT_COST).unwrap() // CRY007-safe: library default
}

// TLS003 clean (issue #702): verification stays on for openssl / rustls.
fn verified_tls() {
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    builder.set_verify(SslVerifyMode::PEER);
    let _ctx = builder.build();
    let _connector = TlsConnector::new().unwrap(); // default verification
}

struct PinningVerifier;

impl ServerCertVerifier for PinningVerifier {
    fn verify_server_cert(&self, _end_entity: &CertificateDer<'_>, _intermediates: &[CertificateDer<'_>], _server_name: &ServerName<'_>, _ocsp_response: &[u8], _now: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        // Real validation happens here; a failure is an error, never Ok.
        Err(rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer))
    }
}

// LOG002 clean (issue #704): structured fields, a sanitised value,
// Debug formatting and constant messages stay silent.
fn structured_logging() {
    let username = std::env::args().nth(1).unwrap();
    tracing::info!(username = %username, "login"); // LOG002-safe: structured field
    tracing::info!(%username, "login"); // LOG002-safe: sigil field
    log::info!(user = username; "login"); // LOG002-safe: log key-value
    log::info!("login {}", username.replace('\n', " ")); // LOG002-safe: sanitised
    log::info!("login {:?}", username); // LOG002-safe: Debug escapes newlines
    log::info!("login ok"); // LOG002-safe: constant message
}
