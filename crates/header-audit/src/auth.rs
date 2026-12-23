//! Explicit, single-request Bearer credentials.

use crate::AuditError;
use reqwest::header::HeaderValue;
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    io::{BufRead, Read},
};
use zeroize::Zeroizing;

pub const MAX_TOKEN_BYTES: usize = 8192;
const BYTE_ORDER_MARK: &[u8] = b"\xEF\xBB\xBF";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RequestAuthentication {
    None,
    Bearer,
}

impl RequestAuthentication {
    pub const fn key(self) -> &'static str {
        match self {
            Self::None => "auth.none",
            Self::Bearer => "auth.bearer",
        }
    }

    pub const fn context_key(self, http_status: u16) -> &'static str {
        match (self, http_status) {
            (Self::None, _) => "auth.anonymousContext",
            (Self::Bearer, 401) => "auth.unauthorized",
            (Self::Bearer, 403) => "auth.forbidden",
            (Self::Bearer, _) => "auth.bearerContext",
        }
    }
}

/// Cannot be serialized or cloned. Debug never reveals the token.
/// Owned input buffers are cleared, but HTTP/TLS and IPC copies are not guaranteed erased.
pub struct BearerToken(HeaderValue);

impl fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BearerToken([REDACTED])")
    }
}

impl BearerToken {
    pub fn new(input: String) -> Result<Self, AuditError> {
        let input = Zeroizing::new(input);
        Self::from_bytes(input.as_bytes())
    }

    /// Reads one line or EOF, without consuming further lines. The producer must
    /// finish that line or close the stream. No interactive prompt is provided.
    /// A UTF-8 byte order mark before the token is not part of it: Windows
    /// PowerShell 5.1 puts one in front of piped text on a UTF-8 console.
    pub fn read_from(reader: &mut impl BufRead) -> Result<Self, AuditError> {
        // Avoid reallocation leaving earlier input buffers behind.
        const LIMIT: usize = BYTE_ORDER_MARK.len() + MAX_TOKEN_BYTES + 3;
        let mut input = Zeroizing::new(Vec::with_capacity(LIMIT));
        reader
            .take(LIMIT as u64)
            .read_until(b'\n', &mut input)
            .map_err(|_| AuditError::TokenInput)?;
        if input.last() == Some(&b'\n') {
            input.pop();
            if input.last() == Some(&b'\r') {
                input.pop();
            }
        }
        Self::from_bytes(input.strip_prefix(BYTE_ORDER_MARK).unwrap_or(&input))
    }

    fn from_bytes(input: &[u8]) -> Result<Self, AuditError> {
        if input.is_empty() || input.len() > MAX_TOKEN_BYTES {
            return Err(AuditError::InvalidToken);
        }
        let mut padding = false;
        for (index, &byte) in input.iter().enumerate() {
            if byte == b'=' && index != 0 {
                padding = true;
            } else if padding || !(byte.is_ascii_alphanumeric() || b"-._~+/".contains(&byte)) {
                return Err(AuditError::InvalidToken);
            }
        }
        let mut value = Zeroizing::new(Vec::with_capacity(7 + input.len()));
        value.extend_from_slice(b"Bearer ");
        value.extend_from_slice(input);
        let mut header = HeaderValue::from_bytes(&value).map_err(|_| AuditError::InvalidToken)?;
        header.set_sensitive(true);
        Ok(Self(header))
    }

    pub(crate) fn header(&self) -> HeaderValue {
        self.0.clone()
    }

    /// Whether an address a site sent holds the token, also with its signs percent-encoded.
    /// Upper and lower case count as the same, which can only hide more.
    pub(crate) fn is_in(&self, address: &str) -> bool {
        let token = Zeroizing::new(self.for_file_export().to_ascii_lowercase());
        let mut address = Zeroizing::new(address.to_ascii_lowercase());
        for (written, sign) in [("%2b", "+"), ("%2f", "/"), ("%3d", "="), ("%7e", "~")] {
            address = Zeroizing::new(address.replace(written, sign));
        }
        address.contains(token.as_str())
    }

    pub(crate) fn for_file_export(&self) -> &str {
        // Construction enforces this prefix and an ASCII token.
        &self.0.to_str().expect("validated ASCII authorization")[7..]
    }
}
