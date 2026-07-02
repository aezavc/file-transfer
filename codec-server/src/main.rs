use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tiny_http::{Server, Response, Request, Method, StatusCode, Header};
use serde::Serialize;
mod routes;
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut host = String::from("0.0.0.0");
    let mut port = 8100u16;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--host" | "-h" => { i += 1; if let Some(v) = args.get(i) { host = v.clone(); } }
            "--port" | "-p" => { i += 1; if let Some(v) = args.get(i) { port = v.parse().unwrap_or(8100); } }
            _ => {}
        }
        i += 1;
    }
    let addr = format!("{host}:{port}");
    let server = match Server::http(&addr) {
        Ok(s) => s,
        Err(e) => { eprintln!("error: cannot bind {addr} — {e}"); std::process::exit(1); }
    };
    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();
    ctrlc::set_handler(move || {
        r.store(false, Ordering::Relaxed);
        std::process::exit(0);
    }).ok();
    println!("codec db — http://{addr}/docs");
    println!();
    println!("  GET  /docs         — API documentation");
    println!("  GET  /api/health   — health check");
    println!("  GET  /api/db/query — search fenc files (SQL-like)");
    println!("  GET  /api/db/info  — file metadata");
    println!("  POST /api/db/insert — pack a file");
    println!("  POST /api/db/extract — unpack a .fenc");
    println!();
    println!("press Ctrl+C to stop");
    while running.load(Ordering::Relaxed) {
        match server.recv_timeout(std::time::Duration::from_secs(1)) {
            Ok(Some(request)) => handle(request),
            Ok(None) => continue,
            Err(_) => break,
        }
    }
}
fn json_hdr() -> Header { Header::from_bytes("Content-Type", "application/json; charset=utf-8").unwrap() }
fn cors_hdr() -> Header { Header::from_bytes("Access-Control-Allow-Origin", "*").unwrap() }
fn cors_m() -> Header { Header::from_bytes("Access-Control-Allow-Methods", "GET, POST, OPTIONS").unwrap() }
fn cors_h() -> Header { Header::from_bytes("Access-Control-Allow-Headers", "Content-Type").unwrap() }
pub fn json_ok<T: Serialize>(req: Request, data: &T) {
    let body = serde_json::to_string_pretty(data).unwrap_or_default();
    let resp = Response::from_string(body).with_status_code(200).with_header(json_hdr()).with_header(cors_hdr());
    let _ = req.respond(resp);
}
pub fn json_err(req: Request, msg: &str, code: StatusCode) {
    let j = serde_json::json!({ "error": msg });
    let body = serde_json::to_string_pretty(&j).unwrap_or_default();
    let resp = Response::from_string(body).with_status_code(code).with_header(json_hdr()).with_header(cors_hdr());
    let _ = req.respond(resp);
}
fn handle(req: Request) {
    let url = req.url().to_string();
    let method = req.method();
    if method == &Method::Options {
        let resp = Response::from_string("").with_header(cors_hdr()).with_header(cors_m()).with_header(cors_h());
        let _ = req.respond(resp);
        return;
    }
    match (method, url.as_str()) {
        (&Method::Get, "/docs") => routes::docs(req),
        (&Method::Get, "/api/health") => routes::health(req),
        (&Method::Get, _) if url.starts_with("/api/db/query") => routes::db_query(req, &url),
        (&Method::Get, _) if url.starts_with("/api/db/info") => routes::db_info(req, &url),
        (&Method::Post, "/api/db/insert") => routes::db_insert(req),
        (&Method::Post, "/api/db/extract") => routes::db_extract(req),
        _ => json_err(req, "not found", StatusCode(404)),
    }
}
