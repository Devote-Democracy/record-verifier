//! VDAF's XofTurboShake128 (draft-irtf-cfrg-vdaf-22, 6.2.1), and elements read from its output (6.2, by rejection).

use crate::field::F;
use keccak::Keccak;

const RATE: usize = 168;

pub struct Xof {
    state: [u64; 25],
    at: usize,
}

impl Xof {
    pub fn new(seed: &[u8; 32], dst: &[&[u8]]) -> Xof {
        let mut x = Xof { state: [0; 25], at: 0 };
        x.update(&(dst.iter().map(|d| d.len()).sum::<usize>() as u16).to_le_bytes());
        dst.iter().for_each(|d| x.update(d));
        x.update(&[32]);
        x.update(seed);
        x
    }
    pub fn update(&mut self, mut data: &[u8]) {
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
    pub fn finish(mut self) -> Stream {
        self.put(1);
        self.at = RATE - 1;
        self.put(0x80);
        permute(&mut self.state);
        Stream { state: self.state, at: 0 }
    }
}

pub struct Stream {
    state: [u64; 25],
    at: usize,
}

impl Stream {
    fn word(&mut self) -> u64 {
        if self.at == RATE / 8 {
            permute(&mut self.state);
            self.at = 0;
        }
        self.at += 1;
        self.state[self.at - 1]
    }
    pub fn seed(&mut self) -> [u8; 32] {
        let mut out = [0; 32];
        out.as_chunks_mut::<8>().0.iter_mut().for_each(|o| o.copy_from_slice(&self.word().to_le_bytes()));
        out
    }
    pub fn elements(&mut self, n: usize) -> Vec<F> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            let (lo, hi) = (self.word(), self.word());
            out.extend(F::from_words(lo, hi));
        }
        out
    }
}

fn permute(state: &mut [u64; 25]) {
    Keccak::new().with_p1600::<12>(|p| p(state));
}
