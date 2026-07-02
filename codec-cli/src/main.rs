mod api;
use std::fs::File;
use std::io::{BufReader, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::thread;
use codec::encoder::{self, EncodeOptions};
use codec::decoder::{self, DecodeOptions};
const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const RED: &str = "\x1b[31m";
pub(crate) fn parse_hex32(s: &str) -> Option<[u8; 32]> {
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
pub(crate) fn filename_from(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown")
        .to_string()
}
pub(crate) fn strip_ext(path: &str) -> String {
    let p = Path::new(path);
    if let Some(stem) = p.file_stem() {
        stem.to_string_lossy().to_string()
    } else {
        path.to_string()
    }
}
fn extract_key(args: &[String]) -> Option<[u8; 32]> {
    for a in args {
        if let Some(k) = a.strip_prefix("p=") {
            return parse_hex32(k);
        }
    }
    None
}
fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        show_help();
        return;
    }
    match args[1].as_str() {
        "decode" => cmd_decode(&args[2..]),
        "api" => api::run(&args[2..]),
        "min" => cmd_min(&args[2..]),
        "allah" => cmd_allah(&args[2..]),
        "get" => cmd_get(&args[2..]),
        "!make" => cmd_make(&args[2..]),
        "help" | "--help" | "-h" => show_help(),
        _ => cmd_encode(&args[1..]),
    }
}
fn show_help() {
    println!("{BOLD}codec — reversible file encoding{RESET}");
    println!();
    println!("  {GREEN}codec <file>{RESET}                     encode file → <file>.fenc");
    println!("  {GREEN}codec <file> --compress{RESET}          zstd compression (level 3)");
    println!("  {GREEN}codec <file> --best{RESET}              ultra compression (level 22)");
    println!("  {GREEN}codec min <file>{RESET}                 максимальное сжатие + минимум размера");
    println!("  {GREEN}codec allah <file>{RESET}               АБСОЛЮТНЫЙ минимум (BOM strip + long mode)");
    println!("  {GREEN}codec <file> --level <1-22>{RESET}       custom compression level");
    println!("  {GREEN}codec <file> p=<64hex>{RESET}           encode with encryption");
    println!("  {GREEN}codec decode <file>{RESET}               decode .fenc → original");
    println!("  {GREEN}codec decode <file> p=<64hex>{RESET}     decode with key");
    println!("  {GREEN}codec get <file>{RESET}                   read file → hex .hex");
    println!("  {GREEN}codec !make <hex> [file]{RESET}          hex string → binary file");
    println!("  {GREEN}codec !make -f <hex.txt> [file]{RESET}    читает hex из .txt (Tab работает)");
    println!("  {GREEN}codec api [command]{RESET}               manage .fenc (ls/info/pack/unpack)");
    println!();
    println!("  {YELLOW}p=<64hex>{RESET} — ChaCha20-Poly1305 key (64 hex chars, 32 bytes)");
}
const MB50: u64 = 50 * 1024 * 1024;
fn spinner_progress(label: &str, big: bool) -> (Spinner, codec::encoder::ProgressFn) {
    let done = Arc::new(AtomicBool::new(false));
    let progress = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let total = Arc::new(std::sync::atomic::AtomicU64::new(1));
    if !big {
        let p = progress.clone();
        let t = total.clone();
        let cb: codec::encoder::ProgressFn = Box::new(move |cur, tot, _phase| {
            p.store(cur, Ordering::Relaxed);
            t.store(tot, Ordering::Relaxed);
        });
        return (Spinner { done: None, progress: None, total: None }, cb);
    }
    let d = done.clone();
    let msg = label.to_owned();
    let prog_cb = progress.clone();
    let tot_cb = total.clone();
    let prog_spin = progress.clone();
    let tot_spin = total.clone();
    let start = Instant::now();
    let cb: codec::encoder::ProgressFn = Box::new(move |cur, tot_val, _phase| {
        prog_cb.store(cur, Ordering::Relaxed);
        tot_cb.store(tot_val, Ordering::Relaxed);
    });
    thread::spawn(move || {
        let chars = [b'|', b'/', b'-', b'\\'];
        let mut i = 0;
        while !d.load(Ordering::Relaxed) {
            let cur = prog_spin.load(Ordering::Relaxed);
            let tot = tot_spin.load(Ordering::Relaxed);
            let elapsed = start.elapsed().as_secs_f64();
            let eta = if cur > 0 && elapsed > 0.0 {
                let rate = cur as f64 / elapsed;
                let remaining = (tot - cur) as f64 / rate;
                format!("{:4}s", remaining as u64)
            } else {
                " --".to_string()
            };
            let pct_str = if tot > 0 && cur < tot {
                let pct = cur * 100 / tot;
                format!("{pct:3}%")
            } else if cur >= tot && tot > 0 {
                "  --".to_string()
            } else {
                "  0%".to_string()
            };
            let s = chars[i % 4] as char;
            eprint!("\r{s} {msg}... {pct_str} ETA: {eta}");
            i += 1;
            thread::sleep(Duration::from_millis(200));
        }
    });
    (Spinner { done: Some(done), progress: Some(progress), total: Some(total) }, cb)
}
struct Spinner {
    done: Option<Arc<AtomicBool>>,
    progress: Option<Arc<std::sync::atomic::AtomicU64>>,
    total: Option<Arc<std::sync::atomic::AtomicU64>>,
}
impl Drop for Spinner {
    fn drop(&mut self) {
        if let Some(ref d) = self.done {
            d.store(true, Ordering::Relaxed);
            eprint!("\r");
            let _ = std::io::stderr().flush();
        }
    }
}
fn is_big(path: &str) -> bool {
    std::fs::metadata(path).map(|m| m.len() > MB50).unwrap_or(false)
}
fn cmd_encode(args: &[String]) {
    if args.is_empty() {
        eprintln!("{RED}error: missing file{RESET}");
        std::process::exit(1);
    }
    let input = &args[0];
    let key = extract_key(args);
    let encrypted = key.is_some();
    let mut compress = has_flag(args, "--compress");
    let mut compress_level = 3i32;
    if has_flag(args, "--best") {
        compress = true;
        compress_level = 22;
    }
    if let Some(idx) = args.iter().position(|a| a == "--level") {
        compress = true;
        if let Some(s) = args.get(idx + 1) {
            compress_level = s.parse().unwrap_or(3).clamp(1, 22);
        }
    }
    let output = format!("{}.fenc", strip_ext(input));
    let opts = EncodeOptions {
        compression: compress,
        compression_level: compress_level,
        encryption: encrypted,
        key,
        include_filename: true,
        filename: Some(filename_from(input)),
        ..Default::default()
    };
    let big = is_big(input);
    let (_spin, progress_cb) = spinner_progress("encoding", big);
    let infile = match File::open(input) {
        Ok(f) => f,
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    };
    let mut reader = BufReader::new(infile);
    let outfile = match File::create(&output) {
        Ok(f) => f,
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    };
    let mut opts = opts;
    opts.progress = Some(progress_cb);
    match encoder::encode(&mut reader, outfile, &opts) {
        Ok(r) => {
            drop(_spin);
            let enc = if encrypted { " + encrypt" } else { "" };
            let comp = if compress { " + compress" } else { "" };
            println!("{GREEN}✔ encoded:{RESET} {BOLD}{input}{RESET} → {output}");
            println!("  size: {} → {} bytes{}", r.original_size, r.data_size, format!("{}{}", comp, enc));
        }
        Err(e) => { eprintln!("{RED}encode error: {e}{RESET}"); std::process::exit(1); }
    }
}
fn cmd_min(args: &[String]) {
    if args.is_empty() {
        eprintln!("{RED}usage: codec min <file>{RESET}");
        std::process::exit(1);
    }
    let input = &args[0];
    let output = format!("{}.fenc", strip_ext(input));
    let opts = EncodeOptions {
        compression: true,
        compression_level: 22,
        encryption: false,
        key: None,
        include_filename: true,
        filename: Some(filename_from(input)),
        ..Default::default()
    };
    let big = is_big(input);
    let (_spin, progress_cb) = spinner_progress("encoding", big);
    let infile = match File::open(input) {
        Ok(f) => f,
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    };
    let mut reader = BufReader::new(infile);
    let outfile = match File::create(&output) {
        Ok(f) => f,
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    };
    let mut opts = opts;
    opts.progress = Some(progress_cb);
    match encoder::encode(&mut reader, outfile, &opts) {
        Ok(r) => {
            drop(_spin);
            let pct = if r.original_size > 0 {
                (r.data_size as f64 / r.original_size as f64 * 100.0) as u32
            } else { 0 };
            println!("{GREEN}✔ min:{RESET} {BOLD}{input}{RESET} → {output}");
            println!("  {} → {} bytes ({}%)", r.original_size, r.data_size, pct);
        }
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    }
}
fn cmd_allah(args: &[String]) {
    if args.is_empty() {
        eprintln!("{RED}usage: codec allah <file>{RESET}");
        std::process::exit(1);
    }
    let input = &args[0];
    let output = format!("{}.fenc", strip_ext(input));
    let opts = EncodeOptions {
        compression: true,
        compression_level: 22,
        zstd_long: true,
        zstd_no_checksum: true,
        strip_bom: false,
        encryption: false,
        key: None,
        include_filename: true,
        filename: Some(filename_from(input)),
        default_segment_size: true,
        ..Default::default()
    };
    let big = is_big(input);
    let (_spin, progress_cb) = spinner_progress("encoding", big);
    let infile = match File::open(input) {
        Ok(f) => f,
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    };
    let mut reader = BufReader::new(infile);
    let outfile = match File::create(&output) {
        Ok(f) => f,
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    };
    let mut opts = opts;
    opts.progress = Some(progress_cb);
    match encoder::encode(&mut reader, outfile, &opts) {
        Ok(r) => {
            drop(_spin);
            let pct = if r.original_size > 0 {
                (r.data_size as f64 / r.original_size as f64 * 100.0) as u32
            } else { 0 };
            println!("{GREEN}✔ allah:{RESET} {BOLD}{input}{RESET} → {output}");
            println!("  {} → {} bytes ({}%)", r.original_size, r.data_size, pct);
        }
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    }
}
fn cmd_decode(args: &[String]) {
    if args.is_empty() {
        eprintln!("{RED}error: missing file{RESET}");
        std::process::exit(1);
    }
    let input = &args[0];
    let key = extract_key(args);
    let opts = DecodeOptions { key, progress: None };
    let infile = match File::open(input) {
        Ok(f) => f,
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    };
    let mut reader = BufReader::new(infile);
    let header = match codec::header::Header::decode(&mut reader) {
        Ok(h) => h,
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    };
    let fallback = strip_ext(input);
    let stored_name = header.filename.as_deref().unwrap_or(&fallback);
    let output = stored_name.to_string();
    let outfile = match File::create(&output) {
        Ok(f) => f,
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    };
    let big = header.original_size > MB50;
    let (_spin, progress_cb) = spinner_progress("decoding", big);
    drop(header);
    let mut opts = opts;
    opts.progress = Some(progress_cb);
    let reader2 = BufReader::new(File::open(input).unwrap_or_else(|_| {
        eprintln!("{RED}error: cannot reopen{RESET}"); std::process::exit(1);
    }));
    match decoder::decode(reader2, outfile, &opts) {
        Ok(r) => {
            drop(_spin);
            println!("{GREEN}✔ decoded:{RESET} {BOLD}{input}{RESET} → {output}");
            println!("  size: {} bytes", r.original_size);
        }
        Err(e) => { eprintln!("{RED}decode error: {e}{RESET}"); std::process::exit(1); }
    }
}
fn cmd_get(args: &[String]) {
    if args.is_empty() {
        eprintln!("{RED}usage: codec get <file>{RESET}");
        std::process::exit(1);
    }
    let input = &args[0];
    let data = match std::fs::read(input) {
        Ok(d) => d,
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    };
    let hex_str: String = data.iter().map(|b| format!("{:02X}", b)).collect();
    let out_name = format!("{}.hex", input);
    match std::fs::write(&out_name, &hex_str) {
        Ok(_) => println!("{GREEN}✔ wrote {} hex chars → {}{RESET}", hex_str.len(), out_name),
        Err(e) => eprintln!("{RED}error: {e}{RESET}"),
    }
}
fn cmd_make(args: &[String]) {
    if args.is_empty() {
        eprintln!("{RED}usage: codec !make <hex> [file]");
        eprintln!("       codec !make f=<path> [file]");
        eprintln!("       codec !make -f <path> [file]{RESET}");
        std::process::exit(1);
    }
    let mut out_name = "output.bin".to_string();
    let mut hex_str;
    if let Some(f) = args[0].strip_prefix("f=") {
        let path = f;
        hex_str = match std::fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::InvalidData {
                    eprintln!("{RED}file is not text. Use 'codec get <file>' first to create a .hex file{RESET}");
                } else {
                    eprintln!("{RED}error: {e}{RESET}");
                }
                std::process::exit(1);
            }
        };
        if args.len() > 1 { out_name = args[1].clone(); }
    } else if args[0] == "-f" || args[0] == "--file" {
        if args.len() < 2 {
            eprintln!("{RED}missing file path after -f{RESET}");
            std::process::exit(1);
        }
        let path = &args[1];
        hex_str = match std::fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::InvalidData {
                    eprintln!("{RED}file is not text. Use 'codec get <file>' first to create a .hex file{RESET}");
                } else {
                    eprintln!("{RED}error: {e}{RESET}");
                }
                std::process::exit(1);
            }
        };
        if args.len() > 2 { out_name = args[2].clone(); }
    } else {
        hex_str = args[0].clone();
        if args.len() > 1 { out_name = args[1].clone(); }
    }
    hex_str = hex_str.trim().to_string();
    let hex_bytes = hex_str.as_bytes();
    if hex_bytes.is_empty() {
        eprintln!("{RED}error: empty hex string{RESET}");
        std::process::exit(1);
    }
    let mut clean = Vec::with_capacity(hex_bytes.len());
    for &b in hex_bytes {
        if b == b' ' || b == b'\n' || b == b'\r' || b == b'\t' {
            continue;
        }
        clean.push(b);
    }
    if clean.len() % 2 != 0 {
        eprintln!("{RED}error: hex string ({clean_len} chars) must have even length{RESET}", clean_len = clean.len());
        std::process::exit(1);
    }
    let byte_len = clean.len() / 2;
    let mut data = Vec::with_capacity(byte_len);
    for i in 0..byte_len {
        let hi = match hex_val(clean[i * 2]) {
            Some(v) => v,
            None => {
                eprintln!("{RED}error: invalid hex char '{}' at position {}. Use hex digits 0-9 A-F only.{RESET}",
                    clean[i * 2] as char, i * 2);
                std::process::exit(1);
            }
        };
        let lo = match hex_val(clean[i * 2 + 1]) {
            Some(v) => v,
            None => {
                eprintln!("{RED}error: invalid hex char '{}' at position {}. Use hex digits 0-9 A-F only.{RESET}",
                    clean[i * 2 + 1] as char, i * 2 + 1);
                std::process::exit(1);
            }
        };
        data.push((hi << 4) | lo);
    }
    if data.is_empty() {
        eprintln!("{RED}error: no valid hex data found{RESET}");
        std::process::exit(1);
    }
    match std::fs::write(&out_name, &data) {
        Ok(_) => println!("{GREEN}✔ wrote {byte_len} bytes → {out_name}{RESET}"),
        Err(e) => eprintln!("{RED}error: {e}{RESET}"),
    }
}
