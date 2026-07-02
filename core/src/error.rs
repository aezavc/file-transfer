use std::io;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum ProtocolError {
    #[error("invalid magic")]
    InvalidMagic,
    #[error("unsupported version: {0}")]
    UnsupportedVersion(u8),
    #[error("invalid filename encoding")]
    InvalidFilename,
    #[error("authentication tag mismatch")]
    TagMismatch,
    #[error("sha-256 mismatch")]
    Sha256Mismatch { expected: [u8; 32], actual: [u8; 32] },
    #[error("filename too long: {0}")]
    FilenameTooLong(usize),
    #[error("unexpected eof")]
    UnexpectedEof,
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl From<ProtocolError> for io::Error {
    fn from(e: ProtocolError) -> Self {
        match e {
            ProtocolError::Io(e) => e,
            other => io::Error::other(other),
        }
    }
}
