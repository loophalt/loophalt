// Fixture: vulnerable Rust (intentionally insecure — scanner must flag)
use std::fs;
use std::fs::File;
use std::process::Command;
use std::time::Duration;
use zip::ZipArchive;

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

    // Unsafe Rust deserialization of untrusted bytes (DESER005).
    let _v: Vec<u8> = bincode::deserialize(data.as_bytes()).unwrap(); // DESER005 high (tainted stdin)
    let _w: String = serde_yaml::from_str(&name).unwrap(); // DESER005 high (tainted argv)
    let _t: String = bincode::deserialize::<String>(data.as_bytes()).unwrap(); // DESER005 high (turbofish)
    let _d: (Vec<u8>, usize) = bincode::serde::decode_from_slice(data.as_bytes(), bincode::config::standard()).unwrap(); // DESER005 high
    let _e: Vec<u8> = bincode::deserialize_from(&data.as_bytes()[..]).unwrap(); // DESER005 high
    let contents = fs::read_to_string("config.ron").unwrap();
    let _r: Config = ron::from_str(&contents).unwrap(); // DESER005 medium (dynamic, unknown origin)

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
    axum::serve(listener, app).await.unwrap(); // HDR001, TMO001 (no timeout layer)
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
// Zip Slip: archive extraction without path validation (ZIP001).
fn extract_zip(zip_path: &str, dest: &std::path::Path) {
    let zip_file = File::open(zip_path).unwrap();
    let mut archive = ZipArchive::new(zip_file).unwrap();
    archive.extract(dest).unwrap(); // ZIP001 (bulk extract: member names verbatim)
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).unwrap();
        let mut out = File::create(dest.join(entry.name())).unwrap(); // ZIP001 (member name joined into dest)
        std::io::copy(&mut entry, &mut out).unwrap();
    }
    let mut named = archive.by_name("config.toml").unwrap();
    let target = dest.join(named.name());
    let mut buf = Vec::new();
    std::io::copy(&mut named, &mut buf).unwrap();
    std::fs::write(&target, &buf).unwrap(); // ZIP001 (path via variable built from entry name)
}

fn hash_password_weak(password: &str) -> String {
    bcrypt::hash(password, 4).unwrap() // CRY007
}

fn hash_password_low_cost(password: &str) -> String {
    bcrypt::hash(password, 8).unwrap() // CRY007
}

// SSTI001 (issue #706): user input rendered AS a template (Tera / Handlebars).
fn render_user_template() {
    use tera::Tera;
    use handlebars::Handlebars;
    let tpl = std::env::args().nth(13).unwrap(); // tainted
    let context = Context::new();
    let data = serde_json::json!({});
    let mut tera = Tera::default();
    let _a = Tera::one_off(&tpl, &context, true).unwrap(); // SSTI001 (tainted var)
    let _b = tera.render_str(&tpl, &context).unwrap(); // SSTI001 (tainted var)
    let hb = Handlebars::new();
    let _c = hb.render_template(&tpl, &data).unwrap(); // SSTI001 (tainted var)
    let _d = Handlebars::render_template(&tpl, &data).unwrap(); // SSTI001 (tainted var)
    let _e = Tera::one_off(&format!("Hello {}", tpl), &context, true).unwrap(); // SSTI001 (format!)
    let built = format!("Hello {}", tpl); // formatted
    let _f = tera.render_str(&built, &context).unwrap(); // SSTI001 (formatted var)
    let _g = Tera::one_off(built.as_str(), &context, true).unwrap(); // SSTI001 (as_str view of formatted var)
    let _h = Tera::one_off(&std::env::args().nth(14).unwrap(), &context, true).unwrap(); // SSTI001 (direct source)
    let _i = tera.render_str(&(tpl.to_string() + "!"), &context).unwrap(); // SSTI001 (concat)
    let _j = tera.render_str( // SSTI001 (multiline call)
        &tpl,
        &context,
    ).unwrap();
}

// TLS003 (issue #702): certificate verification disabled (openssl / rustls).
fn insecure_tls() {
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    builder.set_verify(SslVerifyMode::NONE); // TLS003
    let _ctx = builder.build();
}

// TLS002 (issue #841): outdated TLS versions pinned via openssl.
fn old_tls() {
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    builder.set_min_proto_version(Some(SslVersion::TLS1_0)).unwrap(); // TLS002
    builder.set_max_proto_version(Some(SslVersion::TLS1_1)).unwrap(); // TLS002
    let _ctx = builder.build();
}

struct AcceptAllVerifier;

impl ServerCertVerifier for AcceptAllVerifier {
    fn verify_server_cert(&self, _end_entity: &CertificateDer<'_>, _intermediates: &[CertificateDer<'_>], _server_name: &ServerName<'_>, _ocsp_response: &[u8], _now: UnixTime) -> Result<ServerCertVerified, rustls::Error> { // TLS003 (accept-all body)
        Ok(ServerCertVerified::assertion())
    }
}

// SSH001 (issue #784): ssh2 handshake with no host-key verification.
fn connect_unverified() {
    let tcp = std::net::TcpStream::connect("example.com:22").unwrap();
    let mut sess = ssh2::Session::new().unwrap();
    sess.handshake(&tcp).unwrap(); // SSH001
    let mut channel = sess.channel_session().unwrap();
    channel.exec("id").unwrap();
}

// CRY004 (issue #698): hardcoded IV in cbc::Encryptor / Decryptor.
fn fixed_iv_cbc(key: &GenericArray<u8, U16>) {
    let _e1 = cbc::Encryptor::new(key, GenericArray::from_slice(b"1234567890123456")); // CRY004
    let _e2 = cbc::Decryptor::new(key, b"1234567890123456".into()); // CRY004
    let _e3 = Encryptor::new(key, [0u8; 16].into()); // CRY004, CRY005
    let _e4 = cbc::Encryptor::new_from_slices(key, b"1234567890123456"); // CRY004
    let _e5 = Encryptor::new(key, [1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8, 8u8].into()); // CRY004
}

// LDAP injection (issue #707): ldap3 filter built from user input — the
// issue's format! case (multi-line call) and a filter held in a
// variable, resolved via its `let` binding, via search_ext.
async fn ldap_lookup(conn: &mut LdapConn) {
    let username = std::env::args().nth(1).unwrap();
    let (rs, _res) = conn.search("dc=example,dc=com", Scope::Subtree, // LDAP001
        &format!("(uid={})", username), vec!["cn"]).await.unwrap();
    let filter = format!("(uid={})", username);
    let (_rs2, _res2) = conn.search_ext("dc=example,dc=com", Scope::Subtree, // LDAP001
        &filter, vec!["cn"]).await.unwrap();
    let _ = (rs, _res, _rs2, _res2);
}

// AUTH001 (issue #775): axum / actix-web routes under /admin with no
// auth middleware fire — the issue's Router::route case, a chained
// .route, a nested router mounted under /admin, an actix scope and a
// web::resource. A multi-line chain fires on its unprotected route
// only; a trailing comment naming auth is not middleware.
fn auth001_routes() {
    let _app = Router::new().route("/admin/users", get(list_users)); // AUTH001
    let _app2 = Router::new()
        .route("/admin/users", get(list_users)) // AUTH001
        .route("/admin/audit", get(audit).layer(AuthLayer));
    let admin_routes = Router::new().route("/users", get(list_users)); // AUTH001
    let _nested = Router::new().nest("/admin", admin_routes);
    let _actix = web::scope("/admin").route("/users", web::get().to(list_users)); // AUTH001
    let _res = web::resource("/admin/reports").route(web::get().to(list_users)); // AUTH001
    let _logs = Router::new().route("/admin/logs", get(list_users)); // AUTH001
    let _static = Router::route("/admin/users", get(list_users)); // AUTH001
    let _ = (_app, _app2, _nested, _actix, _res, _logs, _static);
}

// State-changing axum / actix-web routes with no token defence
// (issue #773): a POST route, a PUT route, a bare-handler route and
// an actix web::post route — the rule fires once, at the first
// registration. A multi-line route whose arguments span lines fires
// on its opening line.
async fn submit_form() {}
async fn update_form() {}
async fn remove_form() {}
fn state_changing_routes() {
    let _app = Router::new().route("/submit", post(submit_form));
    let _app2 = Router::new().route("/update", put(update_form));
    let _app3 = Router::new().route("/remove", delete(remove_form));
    let _app4 = Router::new().route("/legacy", submit_form);
    let _actix_submit = App::new().route("/submit", web::post().to(submit_form));
    let _multi = Router::new().route(
        "/multi",
        post(submit_form),
    );
    let _ = (_app, _app2, _app3, _app4, _actix_submit, _multi);
}

// Issue #782: CORS002 ported to Rust — tower-http layer reflects any
// Origin, and a permissive layer / credentials combined with a
// wildcard origin.
fn cors_reflect_any_origin() {
    let _cors = CorsLayer::new().allow_origin(Any); // CORS002
}

fn cors_permissive_layer() {
    let _cors = CorsLayer::permissive(); // CORS002
}

fn cors_mirror_origin() {
    let _cors = CorsLayer::new().allow_origin(AllowOrigin::mirror()); // CORS002
}

fn cors_credentials_wildcard() {
    let _cors = CorsLayer::new()
        .allow_origin(Any) // CORS002
        .allow_credentials(true); // CORS002
}

// CLEAR001 (issue #840): cleartext FTP via the ftp / suppaftp crates.
fn cleartext_ftp() {
    let mut ftp = FtpStream::connect("ftp.example.com:21").unwrap(); // CLEAR001
    ftp.login("user", "secret").unwrap();
}

fn cleartext_ftp_qualified() {
    let mut ftp = suppaftp::FtpStream::connect("ftp.example.com:21").unwrap(); // CLEAR001
    let _ = ftp;
}

// XPath injection via sxd-xpath (issue #837): expressions built from
// user input reach evaluate_xpath / Factory builds.
fn xpath_user_lookup(doc: &sxd_document::dom::Document, user: &str) {
    let expr = format!("//user[name='{}']", user);
    let _v = sxd_xpath::evaluate_xpath(doc, &expr).unwrap(); // XPATH001 (formatted var)
    let _v2 = sxd_xpath::evaluate_xpath(doc, &format!("//user[name='{}']", user)).unwrap(); // XPATH001 (format!)
    let name = std::env::args().nth(1).unwrap();
    let _v3 = sxd_xpath::evaluate_xpath(doc, &name).unwrap(); // XPATH001 (tainted var)
    let factory = sxd_xpath::Factory::new();
    let _e = factory.build(&("//user[name='".to_string() + user + "']")).unwrap(); // XPATH001 (concat build)
    let mut built = String::from("//user[name='");
    built.push_str(user);
    let _v4 = sxd_xpath::evaluate_xpath(doc, &built).unwrap(); // XPATH001 (push_str build)
    let _ = (_v, _v2, _v3, _e, _v4);

// Open-redirect port (issue #774): axum Redirect::to / temporary /
// permanent and actix HttpResponse::Found / TemporaryRedirect with a
// user-controlled target fire; a literal target stays silent (see
// rs_clean.rs).
async fn redir001_rust_axum(Query(params): Query<Params>) -> Redirect {
    Redirect::to(&params.next) // REDIR001
}

async fn redir001_rust_temporary(Query(params): Query<Params>) -> Redirect {
    Redirect::temporary(&params.next) // REDIR001
}

async fn redir001_rust_permanent(Query(params): Query<Params>) -> Redirect {
    Redirect::permanent(format!("/{}", params.next)) // REDIR001
}

async fn redir001_rust_actix(Query(params): Query<Params>) -> HttpResponse {
    HttpResponse::Found().append_header(("Location", &params.next)) // REDIR001
}

async fn redir001_rust_actix_temp(Query(params): Query<Params>) -> HttpResponse {
    HttpResponse::TemporaryRedirect().append_header(("Location", params.next)) // REDIR001
}

// Issue #835: a zero IV into cbc::Encryptor / Decryptor — built in a
// `let` binding and passed later, inline, via vec! / a slice, or
// across lines — and ECB mode via the ecb crate.
fn zero_iv_and_ecb(key: &GenericArray<u8, U16>) {
    let iv = GenericArray::from_slice(&[0u8; 16]);
    let _c1 = Encryptor::<Aes256>::new(&key.into(), iv); // CRY005
    let _c2 = cbc::Encryptor::new(&key.into(), GenericArray::from_slice(&[0u8; 16])); // CRY004, CRY005
    let zero = vec![0; 16];
    let _c3 = cbc::Decryptor::new(&key.into(), zero.as_slice()); // CRY005
    let slice_iv: &[u8] = &[0; 16];
    let _c4 = cbc::Encryptor::new_from_slices(&key[..], slice_iv); // CRY005
    let _c5 = cbc::Encryptor::<Aes256>::new( // CRY005
        &key.into(),
        iv,
    );
    let _c6 = ecb::Encryptor::<Aes256>::new(&key.into()); // CRY005
    let _c7 = Ecb::<Aes256, U16>::new(&key.into()); // CRY005
    let _ = (_c1, _c2, _c3, _c4, _c5, _c6, _c7);
}

// MASS001 (issue #915): axum/actix Json<Model> bound straight from
// the request body and persisted, and serde_json::from_str of the
// body into a model — serde fills every field present in the JSON.
async fn mass_create_user(Json(user): Json<User>) { // MASS001
    db.insert(user).await;
}

async fn mass_update_account(payload: web::Json<Account>) { // MASS001
    repo.save(&payload.0).await;
}

async fn mass_from_body(body: String) {
    let member: Member = serde_json::from_str(&body).unwrap(); // MASS001
    db.update(member).await;
}

async fn mass_alias(Json(user): Json<models::User>) { // MASS001
    let u = user.clone();
    diesel::insert_into(users::table).values(&u).execute(conn);
// Issue #838: LOG001 ported to Rust — log / tracing macros and the
// std print macros writing a password / token / secret to the log.
fn log001_rust_sensitive() {
    let password = "hunter2-hunter2";
    let token = "tok_live_9f8e7d6c5b4a";
    let secret = "sk_live_1a2b3c4d5e6f";
    log::info!("login attempt with password {}", password); // LOG001
    log::error!("auth failed for token {}", token); // LOG001
    tracing::warn!("secret rejected: {}", secret); // LOG001
    println!("password is {}", password); // LOG001
    eprintln!("token {} expired", token); // LOG001
    log::debug!("login failed for {password}"); // LOG001
    let _ = (password, token, secret);
}

// Native library from a user-controlled path (issue #859): libloading
// Library::new over caller-supplied or built paths.
fn load_user_library(path: &str, user: &str) {
    let _l1 = unsafe { libloading::Library::new(path).unwrap() }; // LIB002 (param)
    let name = std::env::args().nth(1).unwrap();
    let _l2 = unsafe { libloading::Library::new(&name).unwrap() }; // LIB002 (tainted var)
    let _l3 = unsafe { libloading::Library::new(format!("/opt/plugins/{}.so", user)).unwrap() }; // LIB002 (format!)
    let p = std::path::Path::new("/opt/plugins").join(user);
    let _l4 = unsafe { libloading::Library::new(p).unwrap() }; // LIB002 (join user name)
    let mut built = String::from("/opt/plugins/");
    built.push_str(user);
    let _l5 = unsafe { libloading::Library::new(&built).unwrap() }; // LIB002 (push_str build)
    let _ = (_l1, _l2, _l3, _l4, _l5);
// Weak ciphers: DES / 3DES / RC4 (issue #696).
use des::Des; // CRY003
use rc4::Rc4; // CRY003

fn weak_ciphers(key: &[u8]) {
    let _des = Des::new(key.into()); // CRY003
    let _tdes = des::TdesEde3::new(key.into()); // CRY003
    let _tdes2 = TdesEde2::new(key.into()); // CRY003
    let mut _rc4 = Rc4::new(key.into()); // CRY003
}
}

// Issue #930: DBG001 ported to Rust — std's dbg! macro prints the
// expression, file and line to stderr, so calls left in shipped code
// leak runtime values into the logs.
fn debug_left_in_handler(x: u32) {
    dbg!(x); // DBG001
    let y = dbg!(x + 1); // DBG001
    std::dbg!(x); // DBG001
    core::dbg!(x); // DBG001
    dbg! { x }; // DBG001
    dbg![x]; // DBG001
    let _ = y;
}

// Post-quantum migration: quantum-vulnerable crypto
fn pqc_vuln() {
    let _rsa: RsaPrivateKey = todo!(); // CRY008
    let _ec = ecdsa::SigningKey::random(&mut OsRng); // CRY009
    let _dsa: dsa::SigningKey = todo!(); // CRY010
    let _cipher = "aes-128-gcm"; // CRY011
}

// --- Issue #968: PATH003 Rust port — predictable temp path ---
fn path003_pid_temp_path(data: &[u8]) {
    let p = std::env::temp_dir().join(format!("up-{}", std::process::id()));
    std::fs::write(p, data).unwrap(); // PATH003
}

fn path003_fixed_temp_path(data: &[u8]) {
    let p = std::env::temp_dir().join("upload.dat");
    let _f = std::fs::File::create(p).unwrap(); // PATH003
}

fn path003_time_temp_path(data: &[u8]) {
    let p = std::env::temp_dir().join(format!(
        "report-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    ));
    let _f = std::fs::OpenOptions::new().write(true).create(true).open(p).unwrap(); // PATH003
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

// ERR001 (issue #776): error details rendered into the response body —
// actix .body(...) and axum (500, body) tuples, Display and Debug.
fn err001_leaks(err: anyhow::Error, e: std::io::Error) {
    let _a = HttpResponse::InternalServerError().body(err.to_string()); // ERR001
    let _b = HttpResponse::InternalServerError().body(format!("{:?}", err)); // ERR001
    let _c = (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()); // ERR001
    let _d = (StatusCode::INTERNAL_SERVER_ERROR, format!("{:?}", e)); // ERR001
    let _f = HttpResponse::InternalServerError()
        .body(err.to_string()); // ERR001
    let _ = (_a, _b, _c, _d, _f);
}

// XSS005 (issue #850): Tera / Askama `| safe` filter renders a value
// without escaping — inline templates in .rs files.
fn xss005_tera_page(xss_name: &str) -> String {
    let mut tera = Tera::default();
    let mut ctx = Context::new();
    ctx.insert("xss_name", xss_name);
    tera.render_str("Hello {{ xss_name | safe }}", &ctx).unwrap() // XSS005
}

fn xss005_tera_one_off(xss_bio: &str) {
    let mut ctx = Context::new();
    ctx.insert("xss_bio", xss_bio);
    let _ = Tera::one_off("<div>{{ xss_bio|safe }}</div>", &ctx, true); // XSS005
}

#[template(source = "<h1>{{ xss_title | safe }}</h1>", ext = "html")] // XSS005
struct Xss005Page {
    xss_title: String,
}

// DISP001 (issue #1075): dispatch table keyed by request input, called.
fn disp001_dispatch(req: Request, handlers: &Handlers) {
    let action = req.query.get("action").unwrap();
    let handler = handlers.get(action).unwrap(); // DISP001
    handler(req);
}

// Issue #922: axum::serve with no TimeoutLayer / tower::timeout /
// hyper header_read_timeout anywhere in the file (TMO001, Slowloris).
async fn serve_no_timeout() {
    let app = Router::new().route("/", get(index));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3001").await.unwrap();
    axum::serve(listener, app).await.unwrap(); // TMO001
}
