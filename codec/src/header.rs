use std::io::{Read, Write};
use crate::error::CodecError;
pub const MAGIC: &[u8; 4] = b"FENC";
pub const VERSION: u8 = 1;
pub const MAX_FILENAME_LEN: usize = 65535;
pub const DEFAULT_SEGMENT_SIZE: u32 = 1 << 20;
const FLAG_COMPRESSED: u8 = 0x01;
const FLAG_ENCRYPTED: u8 = 0x02;
const FLAG_FILENAME: u8 = 0x04;
const FLAG_DEFAULT_SEGMENT: u8 = 0x08;
pub struct Header {
    pub compressed: bool,
    pub encrypted: bool,
    pub filename: Option<String>,
    pub original_size: u64,
    pub data_size: u64,
    pub segment_size: u32,
    pub default_segment: bool,
    pub sha256: [u8; 32],
    pub nonce: [u8; 12],
}
impl Header {
    pub fn wire_len(&self) -> usize {
        let mut len = 4 + 1 + 1;
        if let Some(ref name) = self.filename {
            len += 2 + name.len();
        }
        len += 8 + 8;
        if !self.default_segment {
            len += 4;
        }
        len += 32;
        if self.encrypted {
            len += 12;
        }
        len
    }
    pub fn encode(&self, w: &mut impl Write) -> std::io::Result<()> {
        w.write_all(MAGIC)?;
        w.write_all(&[VERSION])?;
        let mut flags = 0u8;
        if self.compressed { flags |= FLAG_COMPRESSED; }
        if self.encrypted { flags |= FLAG_ENCRYPTED; }
        if self.filename.is_some() { flags |= FLAG_FILENAME; }
        if self.default_segment { flags |= FLAG_DEFAULT_SEGMENT; }
        w.write_all(&[flags])?;
        if let Some(ref name) = self.filename {
            let name_bytes = name.as_bytes();
            let name_len = u16::try_from(name_bytes.len()).unwrap_or(u16::MAX);
            w.write_all(&name_len.to_be_bytes())?;
            w.write_all(name_bytes)?;
        }
        w.write_all(&self.original_size.to_be_bytes())?;
        w.write_all(&self.data_size.to_be_bytes())?;
        if !self.default_segment {
            w.write_all(&self.segment_size.to_be_bytes())?;
        }
        w.write_all(&self.sha256)?;
        if self.encrypted {
            w.write_all(&self.nonce)?;
        }
        Ok(())
    }
    pub fn decode(r: &mut impl Read) -> Result<Self, CodecError> {
        let mut magic = [0u8; 4];
        r.read_exact(&mut magic).map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                CodecError::UnexpectedEof
            } else {
                CodecError::Io(e)
            }
        })?;
        if &magic != MAGIC {
            return Err(CodecError::InvalidSignature);
        }
        let mut version = [0u8; 1];
        r.read_exact(&mut version)?;
        if version[0] != VERSION {
            return Err(CodecError::UnsupportedVersion(version[0]));
        }
        let mut flags = [0u8; 1];
        r.read_exact(&mut flags)?;
        let compressed = (flags[0] & FLAG_COMPRESSED) != 0;
        let encrypted = (flags[0] & FLAG_ENCRYPTED) != 0;
        let has_filename = (flags[0] & FLAG_FILENAME) != 0;
        let default_segment = (flags[0] & FLAG_DEFAULT_SEGMENT) != 0;
        let filename = if has_filename {
            let mut name_len_buf = [0u8; 2];
            r.read_exact(&mut name_len_buf)?;
            let name_len = u16::from_be_bytes(name_len_buf) as usize;
            if name_len > MAX_FILENAME_LEN {
                return Err(CodecError::FilenameTooLong(name_len));
            }
            let mut name_bytes = vec![0u8; name_len];
            r.read_exact(&mut name_bytes)?;
            Some(String::from_utf8(name_bytes).map_err(|_| CodecError::InvalidFilename)?)
        } else {
            None
        };
        let mut orig_size_buf = [0u8; 8];
        r.read_exact(&mut orig_size_buf)?;
        let original_size = u64::from_be_bytes(orig_size_buf);
        let mut data_size_buf = [0u8; 8];
        r.read_exact(&mut data_size_buf)?;
        let data_size = u64::from_be_bytes(data_size_buf);
        let segment_size = if default_segment {
            DEFAULT_SEGMENT_SIZE
        } else {
            let mut seg_size_buf = [0u8; 4];
            r.read_exact(&mut seg_size_buf)?;
            u32::from_be_bytes(seg_size_buf)
        };
        let mut sha256 = [0u8; 32];
        r.read_exact(&mut sha256)?;
        let mut nonce = [0u8; 12];
        if encrypted {
            r.read_exact(&mut nonce)?;
        }
        Ok(Header { compressed, encrypted, filename, original_size, data_size, segment_size, default_segment, sha256, nonce })
    }
    pub fn num_segments(&self) -> u64 {
        self.data_size.div_ceil(self.segment_size as u64)
    }
}
