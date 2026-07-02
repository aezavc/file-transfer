use std::env;
use ft_core::sender::Sender;
use ft_core::receiver::Receiver;

fn parse_hex(s: &str) -> Option<[u8; 32]> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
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

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: ft send <file> --connect <addr> [--key <hex>] [--buf-size <n>]");
        eprintln!("       ft recv --listen <addr> [--key <hex>] [--output <dir>] [--buf-size <n>]");
        std::process::exit(1);
    }

    match args[1].as_str() {
        "send" => cmd_send(&args[2..]),
        "recv" => cmd_recv(&args[2..]),
        _ => {
            eprintln!("unknown command: {}", args[1]);
            std::process::exit(1);
        }
    }
}

fn cmd_send(args: &[String]) {
    if args.is_empty() {
        eprintln!("missing file path");
        std::process::exit(1);
    }
    let file_path = &args[0];
    let mut addr = String::new();
    let mut key = None;
    let mut buf_size = 0;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--connect" => {
                i += 1;
                addr = args.get(i).cloned().unwrap_or_default();
            }
            "--key" => {
                i += 1;
                if let Some(h) = args.get(i) {
                    key = parse_hex(h);
                    if key.is_none() {
                        eprintln!("invalid hex key");
                        std::process::exit(1);
                    }
                }
            }
            "--buf-size" => {
                i += 1;
                if let Some(s) = args.get(i) {
                    buf_size = s.parse().unwrap_or(0);
                }
            }
            _ => {}
        }
        i += 1;
    }

    if addr.is_empty() {
        eprintln!("missing --connect");
        std::process::exit(1);
    }

    let mut sender = Sender::new(key);
    if buf_size > 0 {
        sender = sender.with_buffer_size(buf_size);
    }

    match sender.send(file_path, &addr) {
        Ok(_) => eprintln!("sent: {}", file_path),
        Err(e) => {
            eprintln!("send error: {}", e);
            std::process::exit(1);
        }
    }
}

fn cmd_recv(args: &[String]) {
    let mut addr = String::new();
    let mut key = None;
    let mut output_dir = None;
    let mut buf_size = 0;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" => {
                i += 1;
                addr = args.get(i).cloned().unwrap_or_default();
            }
            "--key" => {
                i += 1;
                if let Some(h) = args.get(i) {
                    key = parse_hex(h);
                    if key.is_none() {
                        eprintln!("invalid hex key");
                        std::process::exit(1);
                    }
                }
            }
            "--output" => {
                i += 1;
                output_dir = args.get(i).cloned();
            }
            "--buf-size" => {
                i += 1;
                if let Some(s) = args.get(i) {
                    buf_size = s.parse().unwrap_or(0);
                }
            }
            _ => {}
        }
        i += 1;
    }

    if addr.is_empty() {
        eprintln!("missing --listen");
        std::process::exit(1);
    }

    let mut receiver = Receiver::new(key);
    if let Some(dir) = output_dir {
        receiver = receiver.with_output_dir(dir);
    }
    if buf_size > 0 {
        receiver = receiver.with_buffer_size(buf_size);
    }

    match receiver.receive(&addr) {
        Ok(_) => eprintln!("receive complete"),
        Err(e) => {
            eprintln!("receive error: {}", e);
            std::process::exit(1);
        }
    }
}
