use std::fs;
use std::io::BufReader;
use std::path::Path;
use tiny_http::{Request, Response, StatusCode};
use crate::{json_ok, json_err, cors_hdr};
const DOCS: &str = include_str!("../docs.html");
pub fn docs(req: Request) {
    let ct = tiny_http::Header::from_bytes("Content-Type", "text/html; charset=utf-8").unwrap();
    let resp = Response::from_string(DOCS).with_header(ct).with_header(cors_hdr());
    let _ = req.respond(resp);
}
pub fn health(req: Request) {
    json_ok(req, &serde_json::json!({
        "status": "ok",
        "version": "0.1.0",
        "format": "FENC"
    }));
}
pub fn db_query(req: Request, url: &str) {
    let params = parse_query(url);
    let dir = params.get("dir").map(|s| s.as_str()).unwrap_or(".");
    let name_filter = params.get("name");
    let size_min = params.get("size_min").and_then(|s| s.parse::<u64>().ok());
    let size_max = params.get("size_max").and_then(|s| s.parse::<u64>().ok());
    let compressed_only = params.get("compressed").map(|s| s == "true").unwrap_or(false);
    let encrypted_only = params.get("encrypted").map(|s| s == "true").unwrap_or(false);
    let limit = params.get("limit").and_then(|s| s.parse::<usize>().ok()).unwrap_or(usize::MAX);
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => { json_err(req, &format!("cannot read dir: {e}"), StatusCode(400)); return; }
    };
    let mut result: Vec<serde_json::Value> = Vec::new();
    for entry in entries {
        let entry = match entry { Ok(e) => e, Err(_) => continue };
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("fenc") { continue; }
        let fenc_size = match fs::metadata(&path) { Ok(m) => m.len(), Err(_) => continue };
        let header = match read_header(&path) {
            Ok(h) => h,
            Err(_) => continue,
        };
        if let Some(ref pat) = name_filter {
            let name = header.filename.as_deref().unwrap_or("");
            if !wildcard_match(name, pat) { continue; }
        }
        if let Some(min) = size_min {
            if header.original_size < min { continue; }
        }
        if let Some(max) = size_max {
            if header.original_size > max { continue; }
        }
        if compressed_only && !header.compressed { continue; }
        if encrypted_only && !header.encrypted { continue; }
        let ratio = if header.original_size > 0 {
            (100.0 * fenc_size as f64 / header.original_size as f64) as u32
        } else { 100 };
        result.push(serde_json::json!({
            "name": path.file_name().and_then(|s| s.to_str()).unwrap_or("?"),
            "original_name": header.filename,
            "original_size": header.original_size,
            "fenc_size": fenc_size,
            "ratio_pct": ratio,
            "compressed": header.compressed,
            "encrypted": header.encrypted,
        }));
        if result.len() >= limit { break; }
    }
    json_ok(req, &serde_json::json!({
        "query": { "dir": dir, "name": name_filter, "size_min": size_min, "size_max": size_max, "limit": limit },
        "count": result.len(),
        "rows": result,
    }));
}
pub fn db_info(req: Request, url: &str) {
    let params = parse_query(url);
    let path = match params.get("path") {
        Some(p) => p.clone(),
        None => { json_err(req, "missing ?path=", StatusCode(400)); return; }
    };
    let header = match read_header(Path::new(&path)) {
        Ok(h) => h,
        Err(e) => { json_err(req, &e, StatusCode(400)); return; }
    };
    let fenc_size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let ratio = if header.original_size > 0 {
        (100.0 * header.data_size as f64 / header.original_size as f64) as u32
    } else { 100 };
    json_ok(req, &serde_json::json!({
        "file": path,
        "original_name": header.filename,
        "original_size": header.original_size,
        "data_size": header.data_size,
        "fenc_size": fenc_size,
        "ratio_pct": ratio,
        "compression": header.compressed,
        "compression_level": if header.compressed { Some("zstd") } else { None::<&str> },
        "encryption": header.encrypted,
        "encryption_algorithm": if header.encrypted { Some("chacha20-poly1305") } else { None::<&str> },
        "sha256": hex_str(&header.sha256),
        "segments": header.num_segments(),
    }));
}
pub fn db_insert(mut req: Request) {
    let body = match read_body(&mut req) {
        Some(b) => b,
        None => { json_err(req, "cannot read body", StatusCode(400)); return; }
    };
    let input: serde_json::Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => { json_err(req, &format!("invalid JSON: {e}"), StatusCode(400)); return; }
    };
    let file_path = input["path"].as_str().unwrap_or("");
    if file_path.is_empty() { json_err(req, "missing 'path' field", StatusCode(400)); return; }
    let compress = input["compress"].as_bool().unwrap_or(true);
    let best = input["best"].as_bool().unwrap_or(false);
    let key_str = input["key"].as_str().and_then(|s| if s.is_empty() { None } else { Some(s) });
    let key = key_str.and_then(|s| parse_hex32(s));
    let output = format!("{}.fenc", strip_ext(file_path));
    let opts = codec::encoder::EncodeOptions {
        compression: compress,
        compression_level: if best { 22 } else { 3 },
        zstd_long: best,
        zstd_no_checksum: best,
        encryption: key.is_some(),
        key,
        include_filename: true,
        filename: Some(filename_from(file_path)),
        progress: None,
        ..Default::default()
    };
    let infile = match fs::File::open(file_path) {
        Ok(f) => f,
        Err(e) => { json_err(req, &format!("cannot open: {e}"), StatusCode(400)); return; }
    };
    let outfile = match fs::File::create(&output) {
        Ok(f) => f,
        Err(e) => { json_err(req, &format!("cannot create: {e}"), StatusCode(500)); return; }
    };
    match codec::encoder::encode(&mut std::io::BufReader::new(infile), outfile, &opts) {
        Ok(r) => {
            let ratio = if r.original_size > 0 { (100.0 * r.data_size as f64 / r.original_size as f64) as u32 } else { 100 };
            json_ok(req, &serde_json::json!({
                "status": "inserted",
                "path": file_path,
                "output": output,
                "original_size": r.original_size,
                "data_size": r.data_size,
                "ratio_pct": ratio,
            }));
        }
        Err(e) => { json_err(req, &format!("encode failed: {e}"), StatusCode(500)); }
    }
}
pub fn db_extract(mut req: Request) {
    let body = match read_body(&mut req) {
        Some(b) => b,
        None => { json_err(req, "cannot read body", StatusCode(400)); return; }
    };
    let input: serde_json::Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => { json_err(req, &format!("invalid JSON: {e}"), StatusCode(400)); return; }
    };
    let file_path = input["path"].as_str().unwrap_or("");
    if file_path.is_empty() { json_err(req, "missing 'path' field", StatusCode(400)); return; }
    let key_str = input["key"].as_str().and_then(|s| if s.is_empty() { None } else { Some(s) });
    let key = key_str.and_then(|s| parse_hex32(s));
    let opts = codec::decoder::DecodeOptions { key, progress: None };
    let header = match read_header(Path::new(file_path)) {
        Ok(h) => h,
        Err(e) => { json_err(req, &format!("cannot read: {e}"), StatusCode(400)); return; }
    };
    let output = header.filename.clone().unwrap_or_else(|| strip_ext(file_path));
    let reader = std::io::BufReader::new(match fs::File::open(file_path) {
        Ok(f) => f, Err(e) => { json_err(req, &format!("cannot open: {e}"), StatusCode(400)); return; }
    });
    let outfile = match fs::File::create(&output) {
        Ok(f) => f, Err(e) => { json_err(req, &format!("cannot create: {e}"), StatusCode(500)); return; }
    };
    match codec::decoder::decode(reader, outfile, &opts) {
        Ok(r) => {
            json_ok(req, &serde_json::json!({
                "status": "extracted",
                "path": file_path,
                "output": output,
                "original_size": r.original_size,
            }));
        }
        Err(e) => { json_err(req, &format!("decode failed: {e}"), StatusCode(500)); }
    }
}
fn read_header(path: &Path) -> Result<codec::header::Header, String> {
    let f = fs::File::open(path).map_err(|e| format!("{e}"))?;
    let mut r = BufReader::new(f);
    codec::header::Header::decode(&mut r).map_err(|e| format!("{e}"))
}
fn read_body(req: &mut Request) -> Option<String> {
    let mut buf = Vec::new();
    req.as_reader().read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).to_string())
}
fn parse_query(url: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    if let Some(q) = url.split('?').nth(1) {
        for pair in q.split('&') {
            let mut parts = pair.splitn(2, '=');
            let key = parts.next().unwrap_or("").to_string();
            let val = url_decode(parts.next().unwrap_or(""));
            map.insert(key, val);
        }
    }
    map
}
fn url_decode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            let hi = chars.next().and_then(|c| c.to_digit(16)).unwrap_or(0);
            let lo = chars.next().and_then(|c| c.to_digit(16)).unwrap_or(0);
            out.push((hi as u8 * 16 + lo as u8) as char);
        } else if c == '+' {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out
}
fn wildcard_match(name: &str, pattern: &str) -> bool {
    if pattern == "*" { return true; }
    if !pattern.contains('*') { return name == pattern; }
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut pos = 0;
    if !parts[0].is_empty() {
        if !name.starts_with(parts[0]) { return false; }
        pos = parts[0].len();
    }
    for i in 1..parts.len() - 1 {
        if let Some(p) = name[pos..].find(parts[i]) {
            pos += p + parts[i].len();
        } else {
            return false;
        }
    }
    if let Some(last) = parts.last() {
        if !last.is_empty() && !name.ends_with(last) { return false; }
    }
    true
}
fn hex_str(data: &[u8; 32]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}
fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 { return None; }
    let mut key = [0u8; 32];
    for i in 0..32 {
        let hi = hex_val(bytes[i * 2])?;
        let lo = hex_val(bytes[i * 2 + 1])?;
        key[i] = (hi << 4) | lo;
    }
    Some(key)
}
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
fn strip_ext(path: &str) -> String {
    Path::new(path).file_stem().and_then(|s| s.to_str()).unwrap_or(path).to_string()
}
fn filename_from(path: &str) -> String {
    Path::new(path).file_name().and_then(|n| n.to_str()).unwrap_or("unknown").to_string()
}
