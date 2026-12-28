//! The registration log as a proof reads it (SPEC.md 15.14): each entry opened against the hash chain by its commitment, with no
//! decryption. An entry in the log's first form (hashed as ciphertext) can only be hashed on, so a proof covers none of them: it may
//! pass them on the way to a restatement, and nowhere else.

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
    /// An entry hashed as its ciphertext: a log key, or anything at all in the log's first form. Its own first byte, under the chain,
    /// says which.
    Sealed { at: u64, sealed: String },
}
/// What an entry says to a proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Said<'a> {
    /// A new log key, wrapped to the aggregator. It says nothing about any account, so a replay passes over it.
    Key,
    /// An entry in the log's first form: it may say anything.
    Unread,
    /// Its time and its JSON. The JSON repeats the time as `at`: whoever parses it checks that the two agree.
    Entry(u64, &'a str),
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

    /// Reads the next entry.
    pub fn read<'a>(&mut self, e: &'a Entry) -> Result<Said<'a>> {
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
                    Said::Entry(*at, said),
                )
            }
            Entry::Sealed { at, sealed } => {
                let b = sealed.as_bytes();
                ensure(b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')), "a sealed entry isn't base64url")?;
                // the first byte: six zero bits, then 01 (a key) or 10 (the first form), and four bits of the key id
                let said = match b {
                    [b'A', b'Q'..=b'Z' | b'a'..=b'f', ..] if b.len() > KEY_MIN => Said::Key,
                    [b'A', b'g'..=b'v', ..] => Said::Unread,
                    _ => return Err("a sealed entry is neither a key nor in the log's first form".into()),
                };
                let body = format!("{{\"at\":{at},\"prev\":\"{}\",\"sealed\":\"{sealed}\",\"seq\":{seq}}}", crate::hex(&self.head));
                (*at, hash(b"devote/vote-registry/log/v1\0", &[body.as_bytes()]), said)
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
