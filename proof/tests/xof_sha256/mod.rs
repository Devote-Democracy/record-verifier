//! XofSha256 (SPEC.md 15.13) for the general library, so its Prio3 can be compared with this crate's under either hash.

use prio::field::Field128;
use prio::flp::{
    gadgets::{Mul, ParallelSum},
    types::Histogram,
};
use prio::vdaf::{prio3::Prio3, xof::Xof};
use rand_core::TryRng;
use sha2::{Digest, Sha256};
use std::convert::Infallible;

pub type Library<X> = Prio3<Histogram<Field128, ParallelSum<Field128, Mul>>, X, 32>;

/// The library's Prio3Histogram with this hash, for two aggregators.
pub trait Named: Xof<32> {
    const ID: u32;
    fn library(cells: usize, chunk: usize) -> Library<Self> {
        Prio3::new(2, 1, Self::ID, Histogram::new(cells, chunk).unwrap()).unwrap()
    }
}
impl Named for prio::vdaf::xof::XofTurboShake128 {
    const ID: u32 = 4;
}
impl Named for XofSha256 {
    const ID: u32 = 0xffff_0004;
}

#[derive(Clone, Debug)]
pub struct XofSha256(Vec<u8>);
impl Xof<32> for XofSha256 {
    type SeedStream = Bytes;
    fn init(seed: &[u8; 32], dst: &[&[u8]]) -> Self {
        let dst = dst.concat();
        XofSha256([&[0; 64][..], &(dst.len() as u16).to_le_bytes(), &dst, &[32], seed].concat())
    }
    fn update(&mut self, binder: &[u8]) {
        self.0.extend(binder);
    }
    fn into_seed_stream(self) -> Bytes {
        Bytes { root: Sha256::digest(&self.0).into(), at: 0 }
    }
}

pub struct Bytes {
    root: [u8; 32],
    at: usize,
}
impl TryRng for Bytes {
    type Error = Infallible;
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Infallible> {
        for o in out {
            let block = Sha256::new().chain_update(self.root).chain_update((self.at as u32 / 32).to_be_bytes()).finalize();
            *o = block[self.at % 32];
            self.at += 1;
        }
        Ok(())
    }
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
}
