// Fixture: clean Rust — the scanner must report ZERO findings here.
use std::fs;
use std::fs::File;
use std::process::Command;
use std::time::Duration;
use zip::ZipArchive;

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

    // Safe deserialization formats and constant payloads stay silent (DESER005).
    let _j: Value = serde_json::from_str(&name).unwrap();
    let _k: Vec<u8> = bincode::deserialize(b"\x01\x02").unwrap();
    let _m: Vec<u8> = bincode::deserialize(&[]).unwrap();

    // -c on a non-shell program is argument handling, not a shell (CMD007).
    Command::new("git").arg("-c").arg("status").output().unwrap();
    Command::new("curl").arg("https://example.com").output().unwrap();

    // A comment naming a sink must stay silent.
    // Command::new("sh") with user input is dangerous — see the docs.
    // env::args() input is validated upstream.
}

// An axum app that sets response headers in middleware (HDR001, issue #598)
// and bounds each request with a timeout layer (TMO001-safe, issue #922).
async fn serve_app() {
    let app = Router::new()
        .route("/", get(index))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(tower_http::timeout::TimeoutLayer::new(
            std::time::Duration::from_secs(30),
        ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await.unwrap();
    axum::serve(listener, app).await.unwrap(); // TMO001-safe: TimeoutLayer above
    // axum::serve(listener, app).await.unwrap(); // TMO001-safe: commented out
}

fn explicit_cors() {
    let _cors = CorsLayer::new().allow_origin("https://app.example.com"); // CORS001-safe
}

// Issue #782: an explicit origin list combined with credentials stays
// clean (CORS002-safe) — only a wildcard / reflected origin fires.
fn explicit_cors_with_credentials() {
    let _cors = CorsLayer::new()
        .allow_origin(["https://app.example.com".parse().unwrap()])
        .allow_credentials(true); // CORS002-safe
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
// Zip extraction guarded by a destination-containment check (ZIP001).
fn extract_zip_guarded(zip_path: &str, dest: &std::path::Path) {
    let zip_file = File::open(zip_path).unwrap();
    let mut archive = ZipArchive::new(zip_file).unwrap();
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).unwrap();
        let target = dest.join(entry.name());
        let target = target.canonicalize().unwrap();
        if !target.starts_with(dest) {
            continue;
        }
        let mut out = File::create(&target).unwrap();
        std::io::copy(&mut entry, &mut out).unwrap();
    }
}

fn hash_password_safe(password: &str) -> String {
    bcrypt::hash(password, 12).unwrap() // CRY007-safe: recommended cost
}

fn hash_password_default_cost(password: &str) -> String {
    bcrypt::hash(password, bcrypt::DEFAULT_COST).unwrap() // CRY007-safe: library default
}

// SSTI001-safe (issue #706): fixed templates stay silent — only the
// template argument matters, so tainted data passed as context is fine.
fn render_fixed_template() {
    use tera::Tera;
    use handlebars::Handlebars;
    let context = Context::new();
    let data = serde_json::json!({});
    let mut tera = Tera::default();
    let hb = Handlebars::new();
    let _a = Tera::one_off("Hello {{ name }}", &context, true).unwrap(); // literal template
    let _b = tera.render_str("Hello {{ name }}", &context).unwrap(); // literal template
    let _c = hb.render_template("Hello {{ name }}", &data).unwrap(); // literal template
    let _d = tera.render("index.html", &context).unwrap(); // fixed template name, not a sink
    let _e = Tera::one_off(&format!("Hello"), &context, true).unwrap(); // format! with no {} is fixed
    let _f = hb.render_template("Hello {{ name }}", &name).unwrap(); // tainted data, fixed template
    // A sink named only in a comment or a string must stay silent.
    // Tera::one_off(user_template, &context, true) is dangerous — see the docs.
    let _doc = "call handlebars.render_template(tpl, &data) to render";
    let _ = _doc;
}

// TLS003 clean (issue #702): verification stays on for openssl / rustls.
fn verified_tls() {
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    builder.set_verify(SslVerifyMode::PEER);
    let _ctx = builder.build();
    let _connector = TlsConnector::new().unwrap(); // default verification
}

// TLS002 clean (issue #841): TLS 1.2+ pins stay silent.
fn modern_tls() {
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    builder.set_min_proto_version(Some(SslVersion::TLS1_2)).unwrap();
    builder.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    let _ctx = builder.build();
}

struct PinningVerifier;

impl ServerCertVerifier for PinningVerifier {
    fn verify_server_cert(&self, _end_entity: &CertificateDer<'_>, _intermediates: &[CertificateDer<'_>], _server_name: &ServerName<'_>, _ocsp_response: &[u8], _now: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        // Real validation happens here; a failure is an error, never Ok.
        Err(rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer))
    }
}

// SSH001 clean (issue #784): host key verified against known hosts.
fn connect_verified() {
    let tcp = std::net::TcpStream::connect("example.com:22").unwrap();
    let mut sess = ssh2::Session::new().unwrap();
    sess.handshake(&tcp).unwrap();
    let mut known_hosts = sess.knownhosts().unwrap();
    known_hosts.read_file("known_hosts").unwrap();
    let (key, _) = sess.host_key().unwrap();
    known_hosts.check("example.com", key).unwrap();
}

// SSH001 clean (issue #784): host-key fingerprint compared before use.
fn connect_pinned(expected_key: &[u8]) {
    let tcp = std::net::TcpStream::connect("example.com:22").unwrap();
    let mut sess = ssh2::Session::new().unwrap();
    sess.handshake(&tcp).unwrap();
    assert_eq!(sess.host_key(), Some(expected_key)); // SSH001-safe: fingerprint pinned
}

// CRY004 clean (issue #698): IVs from OsRng / a variable / a short
// literal stay silent.
fn random_iv_cbc(key: &GenericArray<u8, U16>, iv: &GenericArray<u8, U16>) {
    let _ok1 = cbc::Encryptor::<Aes256>::new(key.into(), iv); // CRY004-safe: variable IV
    let mut rng_iv = [0u8; 16];
    OsRng.fill_bytes(&mut rng_iv);
    let _ok2 = cbc::Encryptor::<Aes256>::new(key.into(), rng_iv.into()); // CRY004-safe: RNG IV
    let _ok3 = cbc::Decryptor::<Aes256>::new(key.into(), b"short".into()); // CRY004-safe: short literal
}

// LDAP001 clean (issue #707): static filter literals stay silent —
// inline, via a variable holding a literal, and via a format! with no
// interpolation.
async fn ldap_lookup_safe(conn: &mut LdapConn) {
    let (_rs, _res) = conn.search("dc=example,dc=com", Scope::Subtree,
        "(objectClass=user)", vec!["cn"]).await.unwrap(); // LDAP001-safe: static filter
    let filter = "(objectClass=user)";
    let (_rs2, _res2) = conn.search_ext("dc=example,dc=com", Scope::Subtree,
        &filter, vec!["cn"]).await.unwrap(); // LDAP001-safe: variable holding a literal
    let (_rs3, _res3) = conn.search("dc=example,dc=com", Scope::Subtree,
        &format!("(objectClass=user)"), vec!["cn"]).await.unwrap(); // LDAP001-safe: format! without interpolation
    let _ = (_rs, _res, _rs2, _res2, _rs3, _res3);
}

// AUTH001 clean (issue #775): the same /admin route stays silent
// under an auth layer — chained after the route, before the route,
// on the method router, on the router variable, via a trailing
// router layer on a multi-line chain, and via actix wrap.
fn auth001_routes_safe() {
    let _ok1 = Router::new().route("/admin/users", get(list_users)).layer(AuthLayer);
    let _ok2 = Router::new().layer(AuthLayer).route("/admin/users", get(list_users));
    let _ok3 = Router::new().route("/admin/users", get(list_users).layer(AuthLayer));
    let app = Router::new().route("/admin/users", get(list_users));
    let _ok4 = app.layer(AuthLayer);
    let _ok5 = Router::new()
        .route("/admin/users", get(list_users))
        .route("/admin/settings", get(settings))
        .layer(AuthLayer);
    let _ok6 = web::scope("/admin").wrap(AuthMiddleware).route("/users", web::get().to(list_users));
    let _ok7 = Router::new().route("/home", get(list_users));
    let _ = (_ok1, _ok2, _ok3, _ok4, _ok5, _ok6, _ok7);
}

// State-changing routes with a defence (issue #773): a token
// middleware layer covers the axum routes, and a strict same-site
// session cookie covers the actix route — both stay silent.
fn state_changing_routes_safe() {
    let _app = Router::new()
        .route("/submit", post(submit_form))
        .layer(CsrfConfig::new());
    let _actix_submit = App::new().route("/submit", web::post().to(submit_form));
    let _cookie = Cookie::build("session", "abc")
        .same_site(SameSite::Strict).http_only(true).secure(true).finish();
    let _ = (_app, _actix_submit, _cookie);
}

// CLEAR001 clean (issue #840): FTPS via connect_secure and SFTP via ssh2
// stay silent — the credentials travel encrypted.
fn secure_ftp() {
    let mut ftps = FtpStream::connect_secure("ftp.example.com:21").unwrap(); // CLEAR001-safe: explicit TLS
    ftps.login("user", "secret").unwrap();
    let tcp = std::net::TcpStream::connect("example.com:22").unwrap();
    let mut sess = ssh2::Session::new().unwrap();
    sess.handshake(&tcp).unwrap();
    let mut known_hosts = sess.knownhosts().unwrap();
    known_hosts.read_file("known_hosts").unwrap();
    let (key, _) = sess.host_key().unwrap();
    known_hosts.check("example.com", key).unwrap();
}

// XPath with fixed expressions (issue #837): literal, literal-var,
// placeholder-free format!, bound-variable and match-allowlisted
// expressions stay silent, as does one reassigned to a constant.
fn xpath_fixed_lookup(doc: &sxd_document::dom::Document, user: &str) {
    let _v = sxd_xpath::evaluate_xpath(doc, "//user[active='true']").unwrap();
    let expr = "//user[name='alice']";
    let _v2 = sxd_xpath::evaluate_xpath(doc, expr).unwrap();
    let _v3 = sxd_xpath::evaluate_xpath(doc, &format!("//user[active='true']")).unwrap();
    let factory = sxd_xpath::Factory::new();
    let _e = factory.build("//user[@id=$id]").unwrap();
    let kind = std::env::args().nth(1).unwrap();
    let allowed = match kind.as_str() { "admin" => "//admin", _ => "//user" };
    let _v4 = sxd_xpath::evaluate_xpath(doc, allowed).unwrap();
    let mut reassigned = format!("//user[name='{}']", user);
    reassigned = "//user".to_string();
    let _v5 = sxd_xpath::evaluate_xpath(doc, &reassigned).unwrap();
    let _ = (_v, _v2, _v3, _e, _v4, _v5);

// REDIR001 clean (issue #774): literal redirect targets stay silent,
// for both axum Redirect::to and an actix Found with a literal Location.
async fn redir001_rust_safe() -> Redirect {
    Redirect::to("/dashboard")
}

async fn redir001_rust_actix_safe() -> HttpResponse {
    HttpResponse::Found().append_header(("Location", "/home"))
}

// CRY005 clean (issue #835): a random IV, a GCM construction, a
// variable IV, and an ECB sink named only in a comment or a string
// stay silent.
fn cry005_safe(key: &GenericArray<u8, U16>, iv: &GenericArray<u8, U16>) {
    let mut rng_iv = [0u8; 16];
    OsRng.fill_bytes(&mut rng_iv);
    let _ok1 = cbc::Encryptor::<Aes256>::new(&key.into(), rng_iv.into());
    let _ok2 = Aes256Gcm::new(key.into());
    let _ok3 = cbc::Encryptor::<Aes256>::new(&key.into(), iv.into());
    // ecb::Encryptor::<Aes256>::new(&key.into()) in a comment is not code
    let note = "ecb::Encryptor::<Aes256>::new(&key.into()) in a string is not code";
    let _ = note;
    let _ = (_ok1, _ok2, _ok3);
}

// MASS001 clean (issue #915): a dedicated CreateUserRequest DTO
// mapped field-by-field, a deny_unknown_fields model, a read-only
// binding, and a config-file parse all stay silent.
async fn mass_create_user_safe(Json(req): Json<CreateUserRequest>) {
    let user = User { name: req.name, is_admin: false };
    db.insert(user).await;
}

#[serde(deny_unknown_fields)]
struct StrictProfile { name: String, is_admin: bool }

async fn mass_create_profile_safe(Json(profile): Json<StrictProfile>) {
    db.insert(profile).await;
}

async fn mass_read_only(Json(user): Json<User>) {
    println!("{}", user.name);
}

async fn mass_config_safe() {
    let cfg: Config = serde_json::from_str(include_str!("config.json")).unwrap();
    db.insert(cfg).await;
// Issue #838: LOG001 stays silent — a user id, a token fingerprint,
// a sensitive word in the message alone, or a guarded value.
fn log001_rust_clean() {
    let user_id = "user-42";
    let fingerprint = "tok_9f8e";
    log::info!("user {} logged in", user_id);
    tracing::info!("token fingerprint: {}", fingerprint);
    println!("Password reset requested");
    eprintln!("login failed for user {}", user_id);
    log::warn!("auth token rejected for user {}", user_id);
    let _ = (user_id, fingerprint);
}

// libloading with fixed paths (issue #859): literal, literal-var,
// fixed-directory join, match-allowlisted and reassigned-to-constant
// paths stay silent.
fn load_fixed_library(user: &str) {
    let _l1 = unsafe { libloading::Library::new("/opt/plugins/auth.so").unwrap() };
    let p = "/opt/plugins/auth.so";
    let _l2 = unsafe { libloading::Library::new(p).unwrap() };
    let joined = std::path::Path::new("/opt/plugins").join("auth.so");
    let _l3 = unsafe { libloading::Library::new(joined).unwrap() };
    let allowed = match user { "a" => "/opt/plugins/a.so", _ => "/opt/plugins/b.so" };
    let _l4 = unsafe { libloading::Library::new(allowed).unwrap() };
    let mut reassigned = format!("/opt/plugins/{}.so", user);
    reassigned = "/opt/plugins/auth.so".to_string();
    let _l5 = unsafe { libloading::Library::new(&reassigned).unwrap() };
    let _ = (_l1, _l2, _l3, _l4, _l5);
// Strong ciphers stay silent (CRY003, issue #696).
fn strong_ciphers(key: &[u8]) {
    let _aes = aes::Aes256::new(key.into()); // CRY003-safe
    let _chacha = chacha20::ChaCha20Poly1305::new(key.into()); // CRY003-safe
}
}

// DBG001 clean (issue #930): a debugging aid inside a test module is
// development practice, and a call named only in a comment or a string
// literal is not live code.
#[cfg(test)]
mod tests {
    #[test]
    fn debug_in_test() {
        let value = 1;
        dbg!(value);
    }
}

fn commented_and_quoted_dbg(x: u32) {
    // dbg!(x); — removed before shipping.
    let _example = "dbg!(x)";
// Issue #856: HDR002-safe — strong header values stay silent.
fn hdr002_strong_hsts() -> HttpResponse {
    HttpResponse::Ok().insert_header(("Strict-Transport-Security", "max-age=31536000; includeSubDomains")).finish()
}

fn hdr002_strong_csp() -> HttpResponse {
    HttpResponse::Ok().insert_header(("Content-Security-Policy", "default-src 'self'")).finish()
}

fn hdr002_strong_xfo() -> HttpResponse {
    HttpResponse::Ok().append_header(("X-Frame-Options", "DENY")).finish()
}

// --- Issue #968: PATH003 Rust port — atomic creation stays silent ---
fn path003_named_temp_file(data: &[u8]) {
    let mut f = tempfile::NamedTempFile::new().unwrap();
    use std::io::Write;
    f.write_all(data).unwrap();
}

fn path003_create_new(data: &[u8]) {
    let p = std::env::temp_dir().join("upload.dat");
    let _f = std::fs::OpenOptions::new().write(true).create_new(true).open(p).unwrap();
}

fn path003_unknown_suffix(data: &[u8], suffix: &str) {
    let p = std::env::temp_dir().join(format!("up-{}", suffix));
    std::fs::write(p, data).unwrap();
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

// ERR001 clean (issue #776): the error is logged server-side and the
// client only gets a generic message / correlation ID.
fn err001_safe(err: anyhow::Error, correlation_id: &str) {
    log::error!("{}", err.to_string());
    eprintln!("{:?}", err);
    let _a = HttpResponse::InternalServerError().body("internal error");
    let _b = (StatusCode::INTERNAL_SERVER_ERROR, "internal error".to_string());
    let _c = HttpResponse::InternalServerError()
        .body(format!("internal error (ref {})", correlation_id));
    // A sink named only in a comment or a string is inert text.
    // .body(err.to_string())
    let example = ".body(err.to_string())";
    let _ = (_a, _b, _c, example);
}

// XSS005 clean (issue #850): plain interpolation is escaped by the
// engine, and a literal / sanitised value marked safe is inert.
fn xss005_tera_safe_page(xss_name: &str, xss_bio: &str) {
    let mut tera = Tera::default();
    let mut ctx = Context::new();
    ctx.insert("xss_name", xss_name);
    ctx.insert("xss_banner", "<b>Sale ends Friday</b>");
    ctx.insert("xss_bio", &ammonia::clean(xss_bio));
    let _a = tera.render_str("Hello {{ xss_name }}", &ctx).unwrap();
    let _b = tera.render_str("{{ xss_banner | safe }}", &ctx).unwrap();
    let _c = tera.render_str("{{ xss_bio | safe }}", &ctx).unwrap();
    let _d = tera.render_str("{{ xss_name | escape | safe }}", &ctx).unwrap();
    // A sink named only in a comment or a plain string is inert text.
    // tera.render_str("{{ xss_name | safe }}", &ctx);
    let _example = "{{ xss_name | safe }}";
}

// DISP001 clean (issue #1075): literal key, fixed match arms, and the
// pattern named only in a comment or a string stay silent.
fn disp001_safe(req: Request, handlers: &Handlers, action: &str) {
    let handler = handlers.get("show").unwrap();
    handler(req);
    match action {
        "show" => show(),
        "list" => list(),
        _ => {}
    }
    // let handler = handlers.get(action).unwrap(); handler(req);
    let example = "handlers.get(action).unwrap()(req)";
    let _ = example;
}
