// Issue #856: HDR002 — security headers set with weak values in Rust
// (actix insert_header / append_header, HeaderMap::insert). A separate
// fixture from rs_vuln.rs: the header names themselves count as
// protection for HDR001, so these lines would silence its pinned
// (HDR001, rs) pair there. The hardcoded password fires SEC002 (high)
// so the fixture exits 1, as test_vulnerable_fixtures requires.
use actix_web::http::header::HeaderMap;
use actix_web::{App, HttpResponse, HttpServer};

fn hdr002_weak_hsts() -> HttpResponse {
    HttpResponse::Ok().insert_header(("Strict-Transport-Security", "max-age=60")).finish() // HDR002
}

fn hdr002_weak_csp() -> HttpResponse {
    HttpResponse::Ok().insert_header(("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")).finish() // HDR002
}

fn hdr002_weak_xfo() -> HttpResponse {
    HttpResponse::Ok().append_header(("X-Frame-Options", "ALLOWALL")).finish() // HDR002
}

fn hdr002_weak_headermap(headers: &mut HeaderMap) {
    HeaderMap::insert(headers, "Strict-Transport-Security", "max-age=60".parse().unwrap()); // HDR002
}

async fn main() {
    let db_password = "supersecret123"; // SEC002
    HttpServer::new(|| App::new()).bind("127.0.0.1:8080").unwrap().run().await;
}
