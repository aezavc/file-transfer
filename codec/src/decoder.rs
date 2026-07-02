use std::io::{Read, Write};
use aead::{AeadInPlace, KeyInit};
use aead::generic_array::GenericArray;
use chacha20poly1305::ChaCha20Poly1305;
use sha2::{Sha256, Digest};
use crate::error::CodecError;
use crate::header::Header;
const TAG_LEN: usize = 16;
fn derive_nonce(base: &[u8; 12], index: u32) -> GenericArray<u8, <ChaCha20Poly1305 as aead::AeadCore>::NonceSize> {
    let mut nonce = *base;
    let idx = index.to_le_bytes();
    nonce[8] ^= idx[0];
    nonce[9] ^= idx[1];
    nonce[10] ^= idx[2];
    nonce[11] ^= idx[3];
    GenericArray::clone_from_slice(&nonce)
}
struct DecryptFeed<R: Read> {
    reader: R,
    remaining: u64,
    seg_size: u32,
    seg_index: u32,
    encrypted: bool,
    cipher: Option<ChaCha20Poly1305>,
    nonce: [u8; 12],
    buf: Vec<u8>,
    buf_pos: usize,
}
impl<R: Read> Read for DecryptFeed<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.buf_pos < self.buf.len() {
            let n = (out.len()).min(self.buf.len() - self.buf_pos);
            out[..n].copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + n]);
            self.buf_pos += n;
            return Ok(n);
        }
        if self.remaining == 0 {
            return Ok(0);
        }
        let to_read = (self.seg_size as u64).min(self.remaining) as usize;
        let mut segment = vec![0u8; to_read];
        self.reader.read_exact(&mut segment)?;
        self.remaining -= to_read as u64;
        if self.encrypted {
            let mut tag = [0u8; TAG_LEN];
            self.reader.read_exact(&mut tag)?;
            if let Some(ref cipher) = self.cipher {
                let nonce = derive_nonce(&self.nonce, self.seg_index);
                let tag_ga = GenericArray::clone_from_slice(&tag);
                cipher.decrypt_in_place_detached(&nonce, &[], &mut segment, &tag_ga)
                    .map_err(|_| std::io::Error::other("authentication failed"))?;
            }
        }
        self.seg_index += 1;
        self.buf = segment;
        self.buf_pos = 0;
        let n = (out.len()).min(self.buf.len());
        out[..n].copy_from_slice(&self.buf[..n]);
        self.buf_pos = n;
        Ok(n)
    }
}
struct HashWriter<W: Write> {
    inner: W,
    hasher: Sha256,
}
impl<W: Write> Write for HashWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.hasher.update(buf);
        self.inner.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
pub type ProgressFn = crate::encoder::ProgressFn;
pub struct DecodeOptions {
    pub key: Option<[u8; 32]>,
    pub progress: Option<ProgressFn>,
}
impl Default for DecodeOptions {
    fn default() -> Self {
        DecodeOptions { key: None, progress: None }
    }
}
pub struct DecodeResult {
    pub original_size: u64,
    pub filename: Option<String>,
    pub compressed: bool,
    pub encrypted: bool,
}
pub fn decode<R, W>(mut reader: R, writer: W, opts: &DecodeOptions) -> Result<DecodeResult, CodecError>
where
    R: Read,
    W: Write,
{
    let header = Header::decode(&mut reader)?;
    let cipher = if header.encrypted {
        let key = opts.key.as_ref().ok_or(CodecError::MissingKey)?;
        let k = GenericArray::clone_from_slice(key);
        Some(ChaCha20Poly1305::new(&k))
    } else {
        None
    };
    let mut feed = DecryptFeed {
        reader,
        remaining: header.data_size,
        seg_size: header.segment_size,
        seg_index: 0,
        encrypted: header.encrypted,
        cipher,
        nonce: header.nonce,
        buf: Vec::new(),
        buf_pos: 0,
    };
    let mut hash_writer = HashWriter {
        inner: writer,
        hasher: Sha256::new(),
    };
    let copy_total = header.original_size;
    let mut copied = 0u64;
    let mut buf = vec![0u8; 65536];
    let computed_hash: [u8; 32] = if header.compressed {
        let mut dec = zstd::stream::Decoder::new(feed)?;
        let mut hasher = Sha256::new();
        loop {
            let n = match dec.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => return Err(CodecError::Io(e)),
            };
            copied += n as u64;
            if let Some(ref cb) = opts.progress {
                cb(copied, copy_total, "decompressing");
            }
            hasher.update(&buf[..n]);
            hash_writer.inner.write_all(&buf[..n])?;
        }
        hasher.finalize().into()
    } else {
        let mut hasher = Sha256::new();
        loop {
            let n = match feed.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => return Err(CodecError::Io(e)),
            };
            copied += n as u64;
            if let Some(ref cb) = opts.progress {
                cb(copied, copy_total, "decrypting");
            }
            hasher.update(&buf[..n]);
            hash_writer.inner.write_all(&buf[..n])?;
        }
        hasher.finalize().into()
    };
    if computed_hash != header.sha256 {
        return Err(CodecError::Sha256Mismatch);
    }
    Ok(DecodeResult {
        original_size: header.original_size,
        filename: header.filename,
        compressed: header.compressed,
        encrypted: header.encrypted,
    })
}
