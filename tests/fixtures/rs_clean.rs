// Fixture: clean Rust — the scanner must report ZERO findings here.
use std::fs;
use std::fs::File;
use std::process::Command;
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
    let _client = reqwest::Client::builder().danger_accept_invalid_certs(false).build().unwrap();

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
