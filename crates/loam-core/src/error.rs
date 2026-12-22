use std::convert::Infallible;

use thiserror::Error;

/// Errors produced by `loam-core` codecs and Hybrid Logical Clocks.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum CoreError {
    /// Binary payload failed structural or UTF-8 decoding.
    #[error("invalid binary encoding: {0}")]
    InvalidEncoding(String),

    /// Block CID did not match the canonical SHA-256 digest of its fields.
    #[error("event block CID mismatch")]
    CidMismatch,

    /// Hybrid Logical Clock value overflowed or violated bit-layout invariants.
    #[error("invalid HLC timestamp: {0}")]
    InvalidHlc(String),

    /// Application-supplied payload cipher failed encryption, decryption, or hashing.
    #[error("payload cipher error: {0}")]
    Crypto(String),
}

impl From<Infallible> for CoreError {
    fn from(never: Infallible) -> Self {
        match never {}
    }
}
