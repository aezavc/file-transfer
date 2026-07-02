use std::fs::File;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::thread;
use crossbeam_channel;
use sha2::{Sha256, Digest};
use crate::crypto;
use crate::error::ProtocolError;
use crate::header::Header;

const DEFAULT_BUF_SIZE: usize = 262144;
const DEFAULT_SEGMENT_SIZE: u32 = 1 << 20;
const CHAN_CAP: usize = 8;

pub struct Sender {
    key: Option<[u8; 32]>,
    buf_size: usize,
    segment_size: u32,
}

impl Sender {
    pub fn new(key: Option<[u8; 32]>) -> Self {
        Sender { key, buf_size: DEFAULT_BUF_SIZE, segment_size: DEFAULT_SEGMENT_SIZE }
    }

    pub fn with_buffer_size(mut self, size: usize) -> Self {
        self.buf_size = size.clamp(4096, 1 << 24);
        self
    }

    pub fn with_segment_size(mut self, size: u32) -> Self {
        self.segment_size = size.clamp(4096, 1 << 24);
        self
    }

    pub fn send(&self, file_path: &str, addr: &str) -> Result<(), ProtocolError> {
        let meta = std::fs::metadata(file_path)?;
        let file_size = meta.len();
        let filename = std::path::Path::new(file_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .to_string();

        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; self.buf_size];
        let mut reader = File::open(file_path)?;
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let sha256: [u8; 32] = hasher.finalize().into();

        let encrypted = self.key.is_some();
        let mut nonce = [0u8; 12];
        if encrypted {
            getrandom::getrandom(&mut nonce)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
        }

        let cipher = self.key.as_ref().map(crypto::cipher_from_key);
        let seg_size = self.segment_size;
        let buf_size = self.buf_size;

        let header = Header {
            encrypted,
            filename,
            file_size,
            sha256,
            segment_size: seg_size,
            nonce,
        };

        let mut stream = TcpStream::connect(addr)?;
        stream.set_nodelay(true)?;

        let mut hbuf = Vec::with_capacity(header.wire_len());
        header.encode(&mut hbuf)?;
        stream.write_all(&hbuf)?;

        let mut writer_stream = stream.try_clone()?;

        let (reader_tx, reader_rx) = crossbeam_channel::bounded::<Vec<u8>>(CHAN_CAP);
        let (writer_tx, writer_rx) = crossbeam_channel::bounded::<Vec<u8>>(CHAN_CAP);

        let reader_path = file_path.to_owned();
        let reader_handle = thread::spawn(move || -> Result<(), ProtocolError> {
            let mut f = File::open(&reader_path)?;
            let mut buf = vec![0u8; buf_size];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                buf.truncate(n);
                if reader_tx.send(buf).is_err() {
                    break;
                }
                buf = vec![0u8; buf_size];
            }
            Ok(())
        });

        let encryptor_handle = thread::spawn(move || -> Result<(), ProtocolError> {
            let mut segment_buf = Vec::with_capacity(seg_size as usize);
            let mut seg_index = 0u32;

            for mut chunk in reader_rx {
                segment_buf.append(&mut chunk);

                while segment_buf.len() >= seg_size as usize {
                    let mut excess = segment_buf.split_off(seg_size as usize);
                    std::mem::swap(&mut segment_buf, &mut excess);

                    if let Some(ref c) = cipher {
                        let tag = crypto::encrypt_segment(c, &nonce, seg_index, &mut segment_buf)
                            .map_err(|_| {
                                ProtocolError::Io(std::io::Error::other(
                                    "encryption failed",
                                ))
                            })?;
                        segment_buf.extend_from_slice(&tag);
                    }

                    if writer_tx.send(segment_buf).is_err() {
                        return Ok(());
                    }
                    segment_buf = excess;
                    seg_index += 1;
                }
            }

            if !segment_buf.is_empty() || seg_index == 0 {
                if let Some(ref c) = cipher {
                    let tag = crypto::encrypt_segment(c, &nonce, seg_index, &mut segment_buf)
                        .map_err(|_| {
                            ProtocolError::Io(std::io::Error::other(
                                "encryption failed",
                            ))
                        })?;
                    segment_buf.extend_from_slice(&tag);
                }
                if writer_tx.send(segment_buf).is_err() {
                    return Ok(());
                }
            }

            Ok(())
        });

        let writer_handle = thread::spawn(move || -> Result<(), ProtocolError> {
            for data in writer_rx {
                writer_stream.write_all(&data)?;
            }
            writer_stream.flush()?;
            Ok(())
        });

        for h in [reader_handle, encryptor_handle, writer_handle] {
            match h.join() {
                Ok(result) => result?,
                Err(_) => return Err(ProtocolError::Io(
                    std::io::Error::other("thread panic"),
                )),
            }
        }

        stream.shutdown(std::net::Shutdown::Write)?;
        Ok(())
    }
}
