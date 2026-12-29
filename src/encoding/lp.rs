//! The canonical length-prefixed layout every signature, MAC, hash and AAD covers.

use crate::crypto::TypedKey;
use crate::error::{Error, Result};
use uuid::Uuid;

/// Writes the signed-bytes layout.
#[derive(Debug, Default, Clone)]
pub struct LpWriter(Vec<u8>);

impl LpWriter {
    /// An empty writer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A writer starting with a domain label, `str("SB <purpose>")`.
    #[must_use]
    pub fn label(label: &str) -> Self {
        Self::new().str(label)
    }

    /// Writes bytes with their length before them: `u32_be(len(x)) || x`.
    #[must_use]
    pub fn lp(mut self, data: &[u8]) -> Self {
        self.0.extend_from_slice(&(data.len() as u32).to_be_bytes());
        self.0.extend_from_slice(data);
        self
    }

    /// `lp(utf8(s))`; absent strings are written as `str("")`.
    #[must_use]
    pub fn str(self, value: &str) -> Self {
        self.lp(value.as_bytes())
    }

    /// Writes an integer as eight length-prefixed bytes: `lp(i64_be(v))`.
    #[must_use]
    pub fn int(self, value: i64) -> Self {
        self.lp(&value.to_be_bytes())
    }

    /// Writes a boolean as an integer: `int(b ? 1 : 0)`.
    #[must_use]
    pub fn bool(self, value: bool) -> Self {
        self.int(value as i64)
    }

    /// `lp(16 raw bytes)`, or `lp(empty)` for an absent one.
    #[must_use]
    pub fn uuid(self, value: Option<&Uuid>) -> Self {
        match value {
            Some(uuid) => self.lp(uuid.as_bytes()),
            None => self.lp(&[]),
        }
    }

    /// `str(algorithm) || lp(raw)`, or `str("") || lp("")` for an absent key.
    #[must_use]
    pub fn key(self, key: Option<&TypedKey>) -> Self {
        match key {
            Some(key) => self.str(key.algorithm().name()).lp(key.raw()),
            None => self.str("").lp(&[]),
        }
    }

    /// Raw bytes with no prefix.
    #[must_use]
    pub fn raw(mut self, data: &[u8]) -> Self {
        self.0.extend_from_slice(data);
        self
    }

    /// The bytes written so far.
    #[must_use]
    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}

/// Reads the signed-bytes layout.
#[derive(Debug)]
pub struct LpReader<'a>(&'a [u8]);

impl<'a> LpReader<'a> {
    /// A reader over bytes.
    #[must_use]
    pub fn new(data: &'a [u8]) -> Self {
        Self(data)
    }

    /// Reads one length-prefixed value.
    ///
    /// # Errors
    ///
    /// Fails when fewer than four bytes are left for the length, or the length runs past the end.
    pub fn lp(&mut self) -> Result<&'a [u8]> {
        let Some(length) = self.0.first_chunk() else {
            return Err(Error::encoding("truncated length prefix"));
        };
        let length = u32::from_be_bytes(*length) as usize;
        if length > self.0.len() - 4 {
            return Err(Error::encoding("invalid length prefix"));
        }
        let value = &self.0[4..4 + length];
        self.0 = &self.0[4 + length..];
        Ok(value)
    }

    /// Reads a UTF-8 string.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::lp`] does, or when the value is not UTF-8.
    pub fn str(&mut self) -> Result<&'a str> {
        std::str::from_utf8(self.lp()?).map_err(|_| Error::encoding("invalid UTF-8"))
    }

    /// Reads a 64 bit integer.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::lp`] does, or when the value is not eight bytes.
    pub fn int(&mut self) -> Result<i64> {
        let value = self.lp()?;
        Ok(i64::from_be_bytes(
            value
                .try_into()
                .map_err(|_| Error::encoding("invalid integer length"))?,
        ))
    }

    /// Whether bytes are left to read.
    #[must_use]
    pub fn has_remaining(&self) -> bool {
        !self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Specification test vectors
    #[test]
    fn spec_vectors() {
        assert_eq!(
            hex::encode(LpWriter::new().str("SB").finish()),
            "000000025342"
        );
        assert_eq!(hex::encode(LpWriter::new().str("").finish()), "00000000");
        assert_eq!(
            hex::encode(LpWriter::new().int(1).finish()),
            "000000080000000000000001"
        );
        assert_eq!(
            hex::encode(LpWriter::new().int(-1).finish()),
            "00000008ffffffffffffffff"
        );
        let uuid = Uuid::parse_str("00010203-0405-0607-0809-0a0b0c0d0e0f").unwrap();
        assert_eq!(
            hex::encode(LpWriter::new().uuid(Some(&uuid)).finish()),
            "00000010000102030405060708090a0b0c0d0e0f"
        );
        let key = TypedKey::new(crate::crypto::Algorithm::MlDsa65, vec![0; 1952]).unwrap();
        let bytes = LpWriter::new().key(Some(&key)).finish();
        assert_eq!(
            hex::encode(&bytes[..17]),
            "000000096d6c2d6473612d3635000007a0"
        );
        assert!(bytes[17..].iter().all(|b| *b == 0) && bytes.len() == 17 + 1952);
    }

    #[test]
    fn reads_back() {
        let bytes = LpWriter::label("SB x").int(42).str("hi").finish();
        let mut reader = LpReader::new(&bytes);
        assert_eq!(reader.str().unwrap(), "SB x");
        assert_eq!(reader.int().unwrap(), 42);
        assert_eq!(reader.str().unwrap(), "hi");
        assert!(!reader.has_remaining());
        assert!(LpReader::new(&[0, 0, 0, 5, 1]).lp().is_err());
    }
}
