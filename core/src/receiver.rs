use std::fs::File;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use crossbeam_channel;
use sha2::{Sha256, Digest};
use crate::crypto;
use crate::error::ProtocolError;
use crate::header::Header;

const CHAN_CAP: usize = 8;
const TAG_LEN: usize = 16;

pub struct Receiver {
    key: Option<[u8; 32]>,
    buf_size: usize,
    output_dir: Option<String>,
}

impl Receiver {
    pub fn new(key: Option<[u8; 32]>) -> Self {
        Receiver { key, buf_size: 262144, output_dir: None }
    }

    pub fn with_buffer_size(mut self, size: usize) -> Self {
        self.buf_size = size.clamp(4096, 1 << 24);
        self
    }

    pub fn with_output_dir(mut self, dir: String) -> Self {
        self.output_dir = Some(dir);
        self
    }

    pub fn receive(&self, addr: &str) -> Result<(), ProtocolError> {
        let listener = TcpListener::bind(addr)?;
        let (mut stream, _peer) = listener.accept()?;
        stream.set_nodelay(true)?;

        let header = Header::decode(&mut stream)?;

        let filename = if let Some(ref dir) = self.output_dir {
            let dir = dir.trim_end_matches('/').trim_end_matches('\\');
            format!("{}/{}", dir, header.filename)
        } else {
            header.filename.clone()
        };

        let cipher = header.encrypted.then(|| {
            self.key.as_ref()
                .map(crypto::cipher_from_key)
                .ok_or_else(|| ProtocolError::Io(
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "encrypted but no key provided"),
                ))
        }).transpose()?;

        let (tx, rx) = crossbeam_channel::bounded::<Vec<u8>>(CHAN_CAP);
        let seg_size = header.segment_size as u64;
        let file_size = header.file_size;
        let base_nonce = header.nonce;

        let reader_handle = thread::spawn(move || -> Result<(), ProtocolError> {
            let mut remaining = file_size;

            while remaining > 0 {
                let to_read = seg_size.min(remaining) as usize;
                let mut buf = vec![0u8; to_read];
                stream.read_exact(&mut buf)?;
                remaining -= to_read as u64;

                if header.encrypted {
                    let mut tag = [0u8; TAG_LEN];
                    stream.read_exact(&mut tag)?;
                    buf.extend_from_slice(&tag);
                }

                if tx.send(buf).is_err() {
                    return Ok(());
                }
            }

            Ok(())
        });

        let processor_handle = thread::spawn(move || -> Result<(), ProtocolError> {
            let mut hasher = Sha256::new();
            let tmp_path = format!("{}.tmp", filename);
            let mut tmp_file = File::create(&tmp_path)?;
            let mut seg_index = 0u32;

            for mut data in rx {
                if let Some(ref c) = cipher {
                    if data.len() < TAG_LEN {
                        return Err(ProtocolError::UnexpectedEof);
                    }
                    let data_len = data.len() - TAG_LEN;
                    let tag_bytes: [u8; TAG_LEN] = {
                        let mut t = [0u8; TAG_LEN];
                        t.copy_from_slice(&data[data_len..]);
                        t
                    };
                    data.truncate(data_len);

                    crypto::decrypt_segment(c, &base_nonce, seg_index, &mut data, &tag_bytes)
                        .map_err(|_| ProtocolError::TagMismatch)?;
                    seg_index += 1;
                }

                hasher.update(&data);
                tmp_file.write_all(&data)?;
            }

            tmp_file.flush()?;
            drop(tmp_file);

            let computed_hash: [u8; 32] = hasher.finalize().into();

            if computed_hash != header.sha256 {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(ProtocolError::Sha256Mismatch {
                    expected: header.sha256,
                    actual: computed_hash,
                });
            }

            if cfg!(target_family = "windows") {
                let _ = std::fs::remove_file(&filename);
            }
            std::fs::rename(&tmp_path, &filename)?;

            Ok(())
        });

        match reader_handle.join() {
            Ok(result) => result?,
            Err(_) => return Err(ProtocolError::Io(
                std::io::Error::other("reader thread panic"),
            )),
        }

        match processor_handle.join() {
            Ok(result) => result?,
            Err(_) => return Err(ProtocolError::Io(
                std::io::Error::other("processor thread panic"),
            )),
        }

        Ok(())
    }
}
