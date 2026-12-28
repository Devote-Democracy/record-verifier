//! The registration log as a proof reads it (SPEC.md 15.14): each entry opened against the hash chain by its commitment, with no
//! decryption. An entry in the log's first form (hashed as ciphertext) can't be read here, so a proof can't cover one.

use crate::{ensure, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// An entry's salt, JSON and padding together are a multiple of this.
const PAD: usize = 512;
const SALT: usize = 32;
/// 0x01, a key id, an X-Wing encapsulation and at least one byte, in base64url.
const KEY_MIN: usize = (1 + 8 + 1120 + 1) * 4 / 3;

#[derive(Clone, Serialize, Deserialize)]
pub enum Entry {
    Committed {
        at: u64,
        /// The salt, the canonical JSON and the padding: what the commitment is of.
        #[serde(with = "serde_bytes")]
        plain: Vec<u8>,
        /// SHA-256 of the sealed bytes, which a proof never opens.
        sealed: [u8; 32],
    },
    /// A new log key, wrapped to the aggregator. It says nothing about any account, so a replay passes over it; its own first byte,
    /// under the chain, says that it is one.
    Key { at: u64, sealed: String },
}

/// The log read so far.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
pub struct Chain {
    pub seq: u64,
    pub head: [u8; 32],
    pub at: u64,
}

impl Chain {
    pub const GENESIS: Chain = Chain { seq: 0, head: [0; 32], at: 0 };

    /// Reads the next entry. Returns its time and its JSON, or None for a key entry. The JSON repeats the time as `at`: whoever
    /// parses it checks that the two agree.
    pub fn read<'a>(&mut self, e: &'a Entry) -> Result<Option<(u64, &'a str)>> {
        let seq = self.seq + 1;
        let (at, hash, said) = match e {
            Entry::Committed { at, plain, sealed } => {
                ensure(!plain.is_empty() && plain.len() % PAD == 0, "a log entry isn't padded")?;
                let commit = hash(b"devote-registry/log-commit/v1\0", &[plain]);
                let end = plain.iter().rposition(|b| *b != b' ').map_or(SALT, |i| (i + 1).max(SALT));
                let said = core::str::from_utf8(&plain[SALT..end]).map_err(|_| "a log entry isn't text")?;
                (
                    *at,
                    hash(b"devote/vote-registry/log/v2\0", &[&seq.to_be_bytes(), &at.to_be_bytes(), &self.head, &commit, sealed]),
                    Some((*at, said)),
                )
            }
            Entry::Key { at, sealed } => {
                let b = sealed.as_bytes();
                ensure(b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')), "a key entry isn't base64url")?;
                // the first byte is 0x01: six zero bits, then 01 and four bits of the key id
                ensure(
                    b.len() > KEY_MIN && b[0] == b'A' && matches!(b[1], b'Q'..=b'Z' | b'a'..=b'f'),
                    "an entry in the log's first form isn't a key entry",
                )?;
                let body = format!("{{\"at\":{at},\"prev\":\"{}\",\"sealed\":\"{sealed}\",\"seq\":{seq}}}", crate::hex(&self.head));
                (*at, hash(b"devote/vote-registry/log/v1\0", &[body.as_bytes()]), None)
            }
        };
        ensure(at >= self.at, "the log runs backwards in time")?;
        *self = Chain { seq, head: hash, at };
        Ok(said)
    }
}

fn hash(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}
