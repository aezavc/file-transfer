use std::io::{Read, Write, Seek};
use aead::{AeadInPlace, KeyInit};
use aead::generic_array::GenericArray;
use chacha20poly1305::ChaCha20Poly1305;
use sha2::{Sha256, Digest};
use getrandom;
use crate::error::CodecError;
use crate::header::{Header, DEFAULT_SEGMENT_SIZE};
const BUF_SIZE: usize = 262144;
fn derive_nonce(base: &[u8; 12], index: u32) -> GenericArray<u8, <ChaCha20Poly1305 as aead::AeadCore>::NonceSize> {
    let mut nonce = *base;
    let idx = index.to_le_bytes();
    nonce[8] ^= idx[0];
    nonce[9] ^= idx[1];
    nonce[10] ^= idx[2];
    nonce[11] ^= idx[3];
    GenericArray::clone_from_slice(&nonce)
}
pub type ProgressFn = Box<dyn Fn(u64, u64, &str) + Send>;
pub struct EncodeOptions {
    pub compression: bool,
    pub compression_level: i32,
    pub zstd_long: bool,
    pub zstd_no_checksum: bool,
    pub strip_bom: bool,
    pub encryption: bool,
    pub key: Option<[u8; 32]>,
    pub include_filename: bool,
    pub filename: Option<String>,
    pub segment_size: u32,
    pub default_segment_size: bool,
    pub progress: Option<ProgressFn>,
}
impl Default for EncodeOptions {
    fn default() -> Self {
        EncodeOptions {
            compression: false,
            compression_level: 3,
            zstd_long: false,
            zstd_no_checksum: false,
            strip_bom: false,
            encryption: false,
            key: None,
            include_filename: true,
            filename: None,
            segment_size: DEFAULT_SEGMENT_SIZE,
            default_segment_size: false,
            progress: None,
        }
    }
}
pub struct EncodeResult {
    pub original_size: u64,
    pub data_size: u64,
    pub sha256: [u8; 32],
}
pub fn encode<R, W>(mut reader: R, writer: W, opts: &EncodeOptions) -> Result<EncodeResult, CodecError>
where
    R: Read + Seek,
    W: Write,
{
    let original_size = reader.seek(std::io::SeekFrom::End(0))?;
    reader.seek(std::io::SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; BUF_SIZE];
    let mut hashed = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 { break; }
        hasher.update(&buf[..n]);
        hashed += n as u64;
        if let Some(ref cb) = opts.progress {
            cb(hashed, original_size, "hashing");
        }
    }
    let sha256: [u8; 32] = hasher.finalize().into();
    reader.seek(std::io::SeekFrom::Start(0))?;
    let mut raw = Vec::with_capacity(original_size as usize);
    let mut read_total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 { break; }
        raw.extend_from_slice(&buf[..n]);
        read_total += n as u64;
        if let Some(ref cb) = opts.progress {
            cb(read_total, original_size, "reading");
        }
    }
    if opts.strip_bom && raw.len() >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF {
        raw.drain(0..3);
    }
    if let Some(ref cb) = opts.progress {
        cb(0, 1, "compressing");
    }
    let mut data: Vec<u8> = if opts.compression {
        let mut compressed = Vec::with_capacity((raw.len() / 3).max(64));
        let level = opts.compression_level.clamp(1, 22);
        let mut zenc = zstd::Encoder::new(&mut compressed, level)?;
        if opts.zstd_long {
            zenc.long_distance_matching(true)?;
        }
        if opts.zstd_no_checksum {
            zenc.include_checksum(false)?;
        }
        zenc.write_all(&raw)?;
        zenc.finish()?;
        compressed
    } else {
        raw
    };
    let data_size = data.len() as u64;
    let encrypted = opts.encryption;
    let mut nonce = [0u8; 12];
    if encrypted {
        getrandom::getrandom(&mut nonce)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
    }
    let filename = if opts.include_filename {
        opts.filename.clone()
    } else {
        None
    };
    let header = Header {
        compressed: opts.compression,
        encrypted,
        filename,
        original_size,
        data_size,
        segment_size: opts.segment_size,
        default_segment: opts.default_segment_size,
        sha256,
        nonce,
    };
    let mut out = writer;
    let mut hbuf = Vec::with_capacity(header.wire_len());
    header.encode(&mut hbuf)?;
    out.write_all(&hbuf)?;
    let cipher = encrypted.then(|| {
        let k = GenericArray::clone_from_slice(
            opts.key.as_ref().ok_or(CodecError::MissingKey)?
        );
        Ok::<ChaCha20Poly1305, CodecError>(ChaCha20Poly1305::new(&k))
    }).transpose()?;
    let mut pos = 0usize;
    let mut seg_index = 0u32;
    let write_total = data_size;
    while pos < data.len() {
        let end = (pos + opts.segment_size as usize).min(data.len());
        let segment = &mut data[pos..end];
        if let Some(ref c) = cipher {
            let nonce = derive_nonce(&nonce, seg_index);
            let tag = c.encrypt_in_place_detached(&nonce, &[], segment)
                .map_err(|_| {
                    CodecError::Other("encryption failed".into())
                })?;
            out.write_all(segment)?;
            out.write_all(&tag)?;
        } else {
            out.write_all(segment)?;
        }
        pos = end;
        seg_index += 1;
        if let Some(ref cb) = opts.progress {
            cb(pos as u64, write_total, "writing");
        }
    }
    Ok(EncodeResult { original_size, data_size, sha256 })
}
