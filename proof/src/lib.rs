//! The count's proof statements (SPEC.md 15.12). Each function takes a prover's private and public inputs, checks them, and
//! returns the statement's journal: the only bytes that leave the proof. A prover wraps one function and commits what it returns;
//! where a function returns an error there is no proof. The reference is this repo's TypeScript (`src/tally.ts`, `src/proofs.ts`),
//! and `tests/vectors/proofs-v1.json` holds both to the same bytes.

pub mod aggregation;
pub mod answer;
pub mod field;
pub mod json;
pub mod plan;
pub mod prio3;
pub mod publish;
pub mod rlog;
pub mod rules;
pub mod selection;
pub mod standing;
pub mod xof;

// the tests' made-up registries, which the crate's own tests share, name it from outside
#[cfg(test)]
extern crate self as count_proof;
#[cfg(test)]
#[path = "../tests/common/selection.rs"]
mod vectors;

use sha2::{Digest, Sha256};

pub type Result<T> = core::result::Result<T, String>;

pub(crate) fn ensure(ok: bool, why: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(why.into())
    }
}

/// `"devote-record/<name>/v1" || 0x00`.
pub(crate) fn domain(name: &str) -> Vec<u8> {
    let mut d = format!("devote-record/{name}/v1").into_bytes();
    d.push(0);
    d
}

pub(crate) fn hash(name: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain(name));
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub(crate) fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    b.iter().flat_map(|x| [D[(x >> 4) as usize] as char, D[(x & 15) as usize] as char]).collect()
}

/// Base64url without padding.
pub(crate) fn b64u(b: &[u8]) -> String {
    const D: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = c.iter().fold(0u32, |n, x| n << 8 | u32::from(*x)) << (8 * (3 - c.len()));
        (0..=c.len()).for_each(|i| out.push(D[(n >> (18 - 6 * i) & 63) as usize] as char));
    }
    out
}

pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    let d = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    b.chunks(2).map(|p| Some(d(p[0])? << 4 | d(p[1])?)).collect()
}
