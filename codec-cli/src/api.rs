use std::fs;
use std::io::BufReader;
use std::path::Path;
use codec::header::Header;
use codec::encoder::{self, EncodeOptions};
use codec::decoder::{self, DecodeOptions};
const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const RED: &str = "\x1b[31m";
pub fn run(args: &[String]) {
    if args.is_empty() {
        interactive();
        return;
    }
    match args[0].as_str() {
        "ls" | "list" => cmd_ls(args.get(1).map(|s| s.as_str())),
        "info" => cmd_info(&args[1..]),
        "pack" => cmd_pack(&args[1..]),
        "unpack" => cmd_unpack(&args[1..]),
        "export" => cmd_export(&args[1..]),
        "import" => cmd_import(&args[1..]),
        "stats" => cmd_stats(args.get(1).map(|s| s.as_str())),
        "help" | "--help" | "-h" => help(),
        _ => { eprintln!("{RED}unknown api command: {}{RESET}", args[0]); std::process::exit(1); }
    }
}
fn help() {
    println!("{BOLD}codec api — управление .fenc файлами{RESET}\n");
    println!("  {GREEN}codec api ls [dir]{RESET}           список .fenc");
    println!("  {GREEN}codec api info <file>{RESET}         информация о .fenc");
    println!("  {GREEN}codec api pack <file> [opts]{RESET}  запаковать (--best, --key)");
    println!("  {GREEN}codec api unpack <file>{RESET}       распаковать .fenc");
    println!("  {GREEN}codec api export <dir>{RESET}        распаковать все .fenc из папки");
    println!("  {GREEN}codec api import <dir>{RESET}        запаковать все файлы из папки");
    println!("  {GREEN}codec api stats [dir]{RESET}         статистика\n");
    println!("  {YELLOW}codec api{RESET} — интерактивный режим");
}
fn size_str(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut s = bytes as f64;
    let mut u = 0;
    while s >= 1024.0 && u < UNITS.len() - 1 {
        s /= 1024.0;
        u += 1;
    }
    if u == 0 { format!("{} {}", bytes, UNITS[u]) }
    else { format!("{:.1} {}", s, UNITS[u]) }
}
fn read_header(path: &str) -> Result<Header, String> {
    let f = fs::File::open(path).map_err(|e| format!("{}", e))?;
    let mut r = BufReader::new(f);
    Header::decode(&mut r).map_err(|e| format!("{}", e))
}
fn cmd_ls(dir: Option<&str>) {
    let dir = dir.unwrap_or(".");
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    };
    let mut files: Vec<(String, u64, u64, Option<String>, bool, bool)> = Vec::new();
    for entry in entries {
        let entry = match entry { Ok(e) => e, Err(_) => continue };
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("fenc") { continue; }
        let path_str = path.to_string_lossy().to_string();
        let meta = match fs::metadata(&path) { Ok(m) => m, Err(_) => continue };
        let fenc_size = meta.len();
        let (orig_size, name, compressed, encrypted) = match read_header(&path_str) {
            Ok(h) => (h.original_size, h.filename, h.compressed, h.encrypted),
            Err(_) => (0, None, false, false),
        };
        files.push((path_str, fenc_size, orig_size, name, compressed, encrypted));
    }
    if files.is_empty() {
        println!("{YELLOW}no .fenc files found{RESET}");
        return;
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    println!("{BOLD}{:60} {:>10} {:>10}  {:8}  Info{RESET}", "Name", "FENC", "Original", "Ratio");
    println!("{}", "-".repeat(110));
    for (path, fenc_sz, orig_sz, name, compressed, encrypted) in &files {
        let ratio = if *orig_sz > 0 {
            (100.0 * *fenc_sz as f64 / *orig_sz as f64) as u32
        } else { 100 };
        let fname = name.as_deref().unwrap_or(Path::new(path).file_name()
            .and_then(|s| s.to_str()).unwrap_or("?"));
        let orig_str = if *orig_sz > 0 { size_str(*orig_sz) } else { "".to_string() };
        let info = format!("{}{}{}",
            if *compressed { "z" } else { "-" },
            if *encrypted { "e" } else { "-" },
            if *orig_sz > *fenc_sz { "↓" } else { "" },
        );
        println!("{:60} {:>10} {:>10}  {:6}%  {}", fname, size_str(*fenc_sz), orig_str, ratio, info);
    }
}
fn cmd_info(args: &[String]) {
    if args.is_empty() {
        eprintln!("{RED}usage: codec api info <file>{RESET}");
        std::process::exit(1);
    }
    let path = &args[0];
    let header = match read_header(path) {
        Ok(h) => h,
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    };
    let ratio = if header.original_size > 0 {
        (100.0 * header.data_size as f64 / header.original_size as f64) as u32
    } else { 0 };
    println!("{BOLD}FENC Container Info{RESET}");
    println!("  {}", "-".repeat(40));
    println!("  File:        {YELLOW}{}{RESET}", path);
    if let Some(ref name) = header.filename {
        println!("  Original:    {} ({})", name, size_str(header.original_size));
    } else {
        println!("  Original:    {} ({})", "not stored", size_str(header.original_size));
    }
    println!("  Data size:   {}", size_str(header.data_size));
    println!("  FENC size:   {}", size_str(fs::metadata(path).map(|m| m.len()).unwrap_or(0)));
    println!("  Ratio:       {}%{}", ratio,
        if ratio < 100 { format!(" {GREEN}(saved {}){RESET}", size_str(header.original_size - header.data_size)) } else { "".to_string() });
    println!("  Compression: {}", if header.compressed { "Zstandard" } else { "none" });
    println!("  Encryption:  {}", if header.encrypted { "ChaCha20-Poly1305" } else { "none" });
    println!("  SHA-256:     {}", hex_str(&header.sha256));
    println!("  Segments:    {}", header.num_segments());
}
fn hex_str(data: &[u8; 32]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}
fn cmd_pack(args: &[String]) {
    if args.is_empty() {
        eprintln!("{RED}usage: codec api pack <file> [--best] [--key <hex>]{RESET}");
        std::process::exit(1);
    }
    let input = &args[0];
    let best = args.iter().any(|a| a == "--best");
    let key = args.iter().skip(1).find(|a| a.starts_with("p="))
        .and_then(|a| super::parse_hex32(a.strip_prefix("p=").unwrap_or("")));
    let key_flag = if let Some(idx) = args.iter().position(|a| a == "--key") {
        args.get(idx + 1).and_then(|s| super::parse_hex32(s))
    } else { None };
    let key = key.or(key_flag);
    let output = format!("{}.fenc", super::strip_ext(input));
    let opts = EncodeOptions {
        compression: true,
        compression_level: if best { 22 } else { 3 },
        zstd_long: best,
        zstd_no_checksum: best,
        encryption: key.is_some(),
        key,
        include_filename: true,
        filename: Some(super::filename_from(input)),
        default_segment_size: best,
        ..Default::default()
    };
    let infile = match fs::File::open(input) {
        Ok(f) => f,
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    };
    let outfile = match fs::File::create(&output) {
        Ok(f) => f,
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    };
    match encoder::encode(&mut BufReader::new(infile), outfile, &opts) {
        Ok(r) => {
            let pct = if r.original_size > 0 {
                (r.data_size as f64 / r.original_size as f64 * 100.0) as u32
            } else { 0 };
            let saved = if r.data_size < r.original_size {
                format!(" {GREEN}(saved {}){RESET}", size_str(r.original_size - r.data_size))
            } else { "".to_string() };
            println!("{GREEN}✔ packed:{RESET} {BOLD}{input}{RESET} → {output}");
            println!("  {} → {} ({}%){}", size_str(r.original_size), size_str(r.data_size), pct, saved);
        }
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    }
}
fn cmd_unpack(args: &[String]) {
    if args.is_empty() {
        eprintln!("{RED}usage: codec api unpack <file> [--key <hex>]{RESET}");
        std::process::exit(1);
    }
    let input = &args[0];
    let key = if let Some(idx) = args.iter().position(|a| a == "--key") {
        args.get(idx + 1).and_then(|s| super::parse_hex32(s))
    } else { None };
    let header = match read_header(input) {
        Ok(h) => h,
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    };
    let output = header.filename.clone().unwrap_or_else(|| super::strip_ext(input));
    let opts = DecodeOptions { key, progress: None };
    let reader2 = BufReader::new(fs::File::open(input).unwrap());
    let outfile = match fs::File::create(&output) {
        Ok(f) => f,
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    };
    match decoder::decode(reader2, outfile, &opts) {
        Ok(r) => println!("{GREEN}✔ unpacked:{RESET} {BOLD}{input}{RESET} → {output} ({} bytes)", r.original_size),
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    }
}
fn cmd_export(args: &[String]) {
    let dir = args.first().map(|s| s.as_str()).unwrap_or(".");
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    };
    let mut count = 0u32;
    for entry in entries {
        let entry = match entry { Ok(e) => e, Err(_) => continue };
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("fenc") { continue; }
        let path_str = path.to_string_lossy().to_string();
        let header = match read_header(&path_str) {
            Ok(h) => h,
            Err(_) => continue,
        };
        let output = header.filename.unwrap_or_else(|| {
            Path::new(&path_str).file_stem().and_then(|s| s.to_str()).unwrap_or("unknown").to_string()
        });
        let opts = DecodeOptions { key: None, progress: None };
        let reader2 = BufReader::new(match fs::File::open(&path_str) {
            Ok(f) => f, Err(_) => continue
        });
        let outfile = match fs::File::create(&output) {
            Ok(f) => f, Err(_) => continue
        };
        match decoder::decode(reader2, outfile, &opts) {
            Ok(r) => {
                println!("  {GREEN}✔{RESET} {BOLD}{}{RESET} → {}{}",
                    Path::new(&path_str).file_name().and_then(|s| s.to_str()).unwrap_or("?"),
                    output, if r.compressed { " (zstd)" } else { "" });
                count += 1;
            }
            Err(_) => eprintln!("  {RED}✖{RESET} {} — error", Path::new(&path_str).file_name().and_then(|s| s.to_str()).unwrap_or("?")),
        }
    }
    println!("\n{}{} files extracted from {}{}", GREEN, count, dir, RESET);
}
fn cmd_import(args: &[String]) {
    let dir = args.first().map(|s| s.as_str()).unwrap_or(".");
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    };
    let mut count = 0u32;
    for entry in entries {
        let entry = match entry { Ok(e) => e, Err(_) => continue };
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("fenc") { continue; }
        if path.is_dir() { continue; }
        let path_str = path.to_string_lossy().to_string();
        let output = format!("{}.fenc", path_str);
        let opts = EncodeOptions {
            compression: true,
            compression_level: 3,
            include_filename: true,
            filename: Some(path.file_name().and_then(|s| s.to_str()).unwrap_or("file").to_string()),
            ..Default::default()
        };
        let infile = match fs::File::open(&path_str) {
            Ok(f) => f, Err(_) => continue
        };
        let outfile = match fs::File::create(&output) {
            Ok(f) => f, Err(_) => continue
        };
        match encoder::encode(&mut BufReader::new(infile), outfile, &opts) {
            Ok(r) => {
                let saved = if r.data_size < r.original_size {
                    format!("{GREEN}↓{RESET}")
                } else { format!("{YELLOW}↔{RESET}") };
                println!("  {} {} ({})", saved,
                    Path::new(&path_str).file_name().and_then(|s| s.to_str()).unwrap_or("?"),
                    size_str(r.original_size));
                count += 1;
            }
            Err(_) => eprintln!("  {RED}✖{RESET} {} — error", Path::new(&path_str).file_name().and_then(|s| s.to_str()).unwrap_or("?")),
        }
    }
    println!("\n{}{} files packed from {}{}", GREEN, count, dir, RESET);
}
fn cmd_stats(dir: Option<&str>) {
    let dir = dir.unwrap_or(".");
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => { eprintln!("{RED}error: {e}{RESET}"); std::process::exit(1); }
    };
    let mut total_orig = 0u64;
    let mut total_fenc = 0u64;
    let mut count = 0u32;
    let mut comp_count = 0u32;
    let mut enc_count = 0u32;
    for entry in entries {
        let entry = match entry { Ok(e) => e, Err(_) => continue };
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("fenc") { continue; }
        let fenc_size = match fs::metadata(&path) { Ok(m) => m.len(), Err(_) => continue };
        let header = match read_header(&path.to_string_lossy()) {
            Ok(h) => h,
            Err(_) => continue,
        };
        total_orig += header.original_size;
        total_fenc += fenc_size;
        count += 1;
        if header.compressed { comp_count += 1; }
        if header.encrypted { enc_count += 1; }
    }
    if count == 0 {
        println!("{YELLOW}no .fenc files in '{}'{RESET}", dir);
        return;
    }
    let ratio = if total_orig > 0 {
        (100.0 * total_fenc as f64 / total_orig as f64) as u32
    } else { 100 };
    println!("{BOLD}FENC Statistics — {}{RESET}", dir);
    println!("  {}", "-".repeat(40));
    println!("  Files:       {}", count);
    println!("  Original:    {}", size_str(total_orig));
    println!("  Compressed:  {}", size_str(total_fenc));
    println!("  Ratio:       {}%", ratio);
    if total_fenc < total_orig {
        println!("  Saved:       {}{}{}", GREEN, size_str(total_orig - total_fenc), RESET);
    }
    println!("  Compressed:  {}/{}", comp_count, count);
    println!("  Encrypted:   {}/{}", enc_count, count);
}
fn interactive() {
    println!("{BOLD}codec api — interactive mode{RESET}");
    println!("{YELLOW}type 'help' for commands or 'exit' to quit{RESET}\n");
    loop {
        print!("\r\n{BOLD}api> {RESET}");
        use std::io::Write;
        let _ = std::io::stdout().flush();
        let mut buf = String::new();
        if std::io::stdin().read_line(&mut buf).is_err() { break; }
        let buf = buf.trim().to_string();
        if buf.is_empty() { continue; }
        let parts: Vec<String> = buf.split_whitespace().map(|s| s.to_string()).collect();
        match parts[0].as_str() {
            "exit" | "q" | "quit" => { println!("bye"); break; }
            "help" => {
                println!("\n  ls [dir]     — list .fenc files");
                println!("  info <file>  — file info");
                println!("  pack <file>  — pack file");
                println!("  unpack <file> — unpack file");
                println!("  export <dir> — extract all");
                println!("  import <dir> — pack all");
                println!("  stats [dir]  — statistics");
                println!("  exit         — quit");
            }
            "ls" | "list" => cmd_ls(parts.get(1).map(|s| s.as_str())),
            "info" => cmd_info(&parts[1..]),
            "pack" => cmd_pack(&parts[1..]),
            "unpack" => cmd_unpack(&parts[1..]),
            "export" => cmd_export(&parts[1..]),
            "import" => cmd_import(&parts[1..]),
            "stats" => cmd_stats(parts.get(1).map(|s| s.as_str())),
            _ => eprintln!("{RED}unknown: {}{RESET}", parts[0]),
        }
    }
}
