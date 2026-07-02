use std::io::{Read, Write};
use crate::error::ProtocolError;

pub const MAGIC: &[u8; 4] = b"FTv1";
pub const VERSION: u8 = 1;
pub const MAX_FILENAME_LEN: usize = 65535;

const FLAG_ENCRYPTED: u8 = 0x01;

pub struct Header {
    pub encrypted: bool,
    pub filename: String,
    pub file_size: u64,
    pub sha256: [u8; 32],
    pub segment_size: u32,
    pub nonce: [u8; 12],
}

impl Header {
    pub fn wire_len(&self) -> usize {
        4 + 1 + 1 + 2 + self.filename.len() + 8 + 32 + 4 + 12
    }

    pub fn encode(&self, w: &mut impl Write) -> std::io::Result<()> {
        w.write_all(MAGIC)?;
        w.write_all(&[VERSION])?;
        let flags = if self.encrypted { FLAG_ENCRYPTED } else { 0 };
        w.write_all(&[flags])?;
        let name_bytes = self.filename.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).unwrap_or(u16::MAX);
        w.write_all(&name_len.to_be_bytes())?;
        w.write_all(name_bytes)?;
        w.write_all(&self.file_size.to_be_bytes())?;
        w.write_all(&self.sha256)?;
        w.write_all(&self.segment_size.to_be_bytes())?;
        w.write_all(&self.nonce)?;
        Ok(())
    }

    pub fn decode(r: &mut impl Read) -> Result<Self, ProtocolError> {
        let mut magic = [0u8; 4];
        r.read_exact(&mut magic).map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                ProtocolError::UnexpectedEof
            } else {
                ProtocolError::Io(e)
            }
        })?;
        if &magic != MAGIC {
            return Err(ProtocolError::InvalidMagic);
        }

        let mut version = [0u8; 1];
        r.read_exact(&mut version)?;
        if version[0] != VERSION {
            return Err(ProtocolError::UnsupportedVersion(version[0]));
        }

        let mut flags = [0u8; 1];
        r.read_exact(&mut flags)?;
        let encrypted = (flags[0] & FLAG_ENCRYPTED) != 0;

        let mut name_len_buf = [0u8; 2];
        r.read_exact(&mut name_len_buf)?;
        let name_len = u16::from_be_bytes(name_len_buf) as usize;

        if name_len > MAX_FILENAME_LEN {
            return Err(ProtocolError::FilenameTooLong(name_len));
        }

        let mut name_bytes = vec![0u8; name_len];
        r.read_exact(&mut name_bytes)?;
        let filename = String::from_utf8(name_bytes)
            .map_err(|_| ProtocolError::InvalidFilename)?;

        let mut file_size_buf = [0u8; 8];
        r.read_exact(&mut file_size_buf)?;
        let file_size = u64::from_be_bytes(file_size_buf);

        let mut sha256 = [0u8; 32];
        r.read_exact(&mut sha256)?;

        let mut seg_size_buf = [0u8; 4];
        r.read_exact(&mut seg_size_buf)?;
        let segment_size = u32::from_be_bytes(seg_size_buf);

        let mut nonce = [0u8; 12];
        r.read_exact(&mut nonce)?;

        Ok(Header { encrypted, filename, file_size, sha256, segment_size, nonce })
    }
}
