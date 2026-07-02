use std::io;
use thiserror::Error;
#[derive(Error, Debug)]
pub enum CodecError {
    #[error("invalid signature")]
    InvalidSignature,
    #[error("unsupported version: {0}")]
    UnsupportedVersion(u8),
    #[error("invalid filename encoding")]
    InvalidFilename,
    #[error("authentication tag mismatch")]
    TagMismatch,
    #[error("sha-256 mismatch")]
    Sha256Mismatch,
    #[error("filename too long: {0}")]
    FilenameTooLong(usize),
    #[error("unexpected eof")]
    UnexpectedEof,
    #[error("invalid compression flag")]
    InvalidCompression,
    #[error("encrypted but no key provided")]
    MissingKey,
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Other(#[from] Box<dyn std::error::Error + Send + Sync>),
}
impl From<CodecError> for io::Error {
    fn from(e: CodecError) -> Self {
        match e {
            CodecError::Io(e) => e,
            other => io::Error::other(other),
        }
    }
}
