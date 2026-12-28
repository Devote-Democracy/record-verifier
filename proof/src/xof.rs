//! The two hashes a tally's Prio3 can use, framed alike (draft-irtf-cfrg-vdaf-22, 6.2), and elements read from their output by
//! rejection: the draft's XofTurboShake128 (6.2.1), and XofSha256 (SPEC.md 15.13), which a prover has a circuit for.

use crate::field::F;
use keccak::Keccak;
use sha2::{digest::generic_array::GenericArray, Digest, Sha256};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Hash {
    TurboShake128,
    Sha256,
}
impl Hash {
    /// The hash of a stage's tally scheme (SPEC.md 5), or None for one this program doesn't know.
    pub fn of(tally: &str) -> Option<Hash> {
        match tally {
            "prio3-bound-v1" | "prio3-bound-v2" => Some(Hash::TurboShake128),
            "prio3-bound-sha256-v1" | "prio3-bound-sha256-v2" => Some(Hash::Sha256),
            _ => None,
        }
    }
}

pub enum Xof {
    TurboShake128(Sponge),
    Sha256(Sha256),
}

impl Xof {
    pub fn new(hash: Hash, seed: &[u8; 32], dst: &[&[u8]]) -> Xof {
        let mut x = match hash {
            Hash::TurboShake128 => Xof::TurboShake128(Sponge { state: [0; 25], at: 0 }),
            Hash::Sha256 => Xof::Sha256(Sha256::new_with_prefix([0; 64])),
        };
        x.update(&(dst.iter().map(|d| d.len()).sum::<usize>() as u16).to_le_bytes());
        dst.iter().for_each(|d| x.update(d));
        x.update(&[32]);
        x.update(seed);
        x
    }
    pub fn update(&mut self, data: &[u8]) {
        match self {
            Xof::TurboShake128(s) => s.update(data),
            Xof::Sha256(h) => h.update(data),
        }
    }
    pub fn finish(self) -> Stream {
        match self {
            Xof::TurboShake128(s) => Stream::TurboShake128(s.finish()),
            Xof::Sha256(h) => Stream::Sha256(Counter::new(h.finalize().into())),
        }
    }
}

pub enum Stream {
    TurboShake128(Squeeze),
    Sha256(Counter),
}

impl Stream {
    /// The first 32 bytes.
    pub fn seed(self) -> [u8; 32] {
        let words = match self {
            Stream::TurboShake128(mut s) => std::array::from_fn(|_| s.word()),
            Stream::Sha256(mut c) => c.block(),
        };
        let mut out = [0; 32];
        out.as_chunks_mut::<8>().0.iter_mut().zip(words).for_each(|(o, w): (_, u64)| o.copy_from_slice(&w.to_le_bytes()));
        out
    }
    pub fn elements(self, n: usize) -> Vec<F> {
        let mut out = Vec::with_capacity(n + 1);
        match self {
            Stream::TurboShake128(mut s) => {
                while out.len() < n {
                    let (lo, hi) = (s.word(), s.word());
                    out.extend(F::from_words(lo, hi));
                }
            }
            Stream::Sha256(mut c) => {
                while out.len() < n {
                    let [a, b, c, d] = c.block();
                    out.extend(F::from_words(a, b));
                    out.extend(F::from_words(c, d));
                }
                out.truncate(n);
            }
        }
        out
    }
}

/// SHA-256(root || i) for i = 0, 1, …: 36 bytes, so one block each.
pub struct Counter {
    block: [u8; 64],
    next: u32,
}

/// SHA-256's initial state.
const START: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

impl Counter {
    fn new(root: [u8; 32]) -> Counter {
        let mut block = [0; 64];
        block[..32].copy_from_slice(&root);
        block[36] = 0x80;
        block[62..].copy_from_slice(&(36u16 * 8).to_be_bytes());
        Counter { block, next: 0 }
    }
    /// The next 32 bytes, as little-endian words.
    fn block(&mut self) -> [u64; 4] {
        self.block[32..36].copy_from_slice(&self.next.to_be_bytes());
        self.next += 1;
        let mut s = START;
        sha2::compress256(&mut s, std::slice::from_ref(GenericArray::from_slice(&self.block)));
        std::array::from_fn(|i| s[2 * i].swap_bytes() as u64 | (s[2 * i + 1].swap_bytes() as u64) << 32)
    }
}

const RATE: usize = 168;

pub struct Sponge {
    state: [u64; 25],
    at: usize,
}

impl Sponge {
    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.at.is_multiple_of(8) && data.len() >= 8 {
                let (word, rest) = data.split_at(8);
                self.state[self.at / 8] ^= u64::from_le_bytes(word.try_into().expect("8 bytes"));
                self.at += 8;
                data = rest;
            } else {
                self.put(data[0]);
                self.at += 1;
                data = &data[1..];
            }
            if self.at == RATE {
                permute(&mut self.state);
                self.at = 0;
            }
        }
    }
    fn put(&mut self, b: u8) {
        self.state[self.at / 8] ^= (b as u64) << (8 * (self.at % 8));
    }
    fn finish(mut self) -> Squeeze {
        self.put(1);
        self.at = RATE - 1;
        self.put(0x80);
        permute(&mut self.state);
        Squeeze { state: self.state, at: 0 }
    }
}

pub struct Squeeze {
    state: [u64; 25],
    at: usize,
}

impl Squeeze {
    fn word(&mut self) -> u64 {
        if self.at == RATE / 8 {
            permute(&mut self.state);
            self.at = 0;
        }
        self.at += 1;
        self.state[self.at - 1]
    }
}

fn permute(state: &mut [u64; 25]) {
    Keccak::new().with_p1600::<12>(|p| p(state));
}
