//! The field of VDAF's Field128: integers modulo p = 2^128 - 28 * 2^64 + 1. Written for a prover's 32-bit machine, where every
//! step costs: sums of products are reduced once, at the end.

// word by word, as written on paper
#![allow(clippy::needless_range_loop)]

use std::ops::{Add, Mul, Neg, Sub};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct F([u32; 4]);

/// A sum of up to 2^32 products, not reduced.
#[derive(Clone, Copy)]
pub struct Sum([u32; 9]);

/// 2^128 mod p = 28 * 2^64 - 1.
const C: [u32; 4] = [u32::MAX, u32::MAX, 27, 0];

impl F {
    pub const ZERO: F = F([0; 4]);
    pub const ONE: F = F([1, 0, 0, 0]);
    /// 1 / 2.
    pub const HALF: F = F([1, 0, 0u32.wrapping_sub(14), 0x7fff_ffff]);

    pub const fn new(x: u128) -> F {
        F([x as u32, (x >> 32) as u32, (x >> 64) as u32, (x >> 96) as u32])
    }

    /// Its 16 little-endian bytes, or None when they aren't the one encoding of an element.
    #[inline(always)]
    pub fn read(b: &[u8; 16]) -> Option<F> {
        let w = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        F::of([w(0), w(4), w(8), w(12)])
    }
    /// The same from two little-endian words.
    #[inline(always)]
    pub fn from_words(lo: u64, hi: u64) -> Option<F> {
        F::of([lo as u32, (lo >> 32) as u32, hi as u32, (hi >> 32) as u32])
    }
    #[inline(always)]
    fn of(v: [u32; 4]) -> Option<F> {
        // p's words are 1, 0, 2^32 - 28, 2^32 - 1
        const TOP: u32 = 0u32.wrapping_sub(28);
        let below = v[3] != u32::MAX || v[2] < TOP || (v[2] == TOP && v[1] == 0 && v[0] == 0);
        below.then_some(F(v))
    }
    pub fn value(&self) -> u128 {
        u128::from_le_bytes(self.bytes())
    }
    #[inline(always)]
    pub fn bytes(&self) -> [u8; 16] {
        let mut out = [0; 16];
        for (o, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.0) {
            o.copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    pub fn pow(self, mut e: u128) -> F {
        let (mut r, mut x) = (F::ONE, self);
        while e > 0 {
            if e & 1 == 1 {
                r = r.mul(x);
            }
            x = x.mul(x);
            e >>= 1;
        }
        r
    }
}

impl Add for F {
    type Output = F;
    #[inline(always)]
    fn add(self, o: F) -> F {
        let mut r = [0; 4];
        let mut c = 0u64;
        for i in 0..4 {
            c += self.0[i] as u64 + o.0[i] as u64;
            r[i] = c as u32;
            c >>= 32;
        }
        settle(r, c as u32)
    }
}
impl Sub for F {
    type Output = F;
    #[inline(always)]
    fn sub(self, o: F) -> F {
        let mut r = [0; 4];
        let mut c = 0i64;
        for i in 0..4 {
            c += self.0[i] as i64 - o.0[i] as i64;
            r[i] = c as u32;
            c >>= 32;
        }
        if c != 0 {
            // the difference is 2^128 too large: 2^128 - C is p
            let mut c = 0i64;
            for i in 0..4 {
                c += r[i] as i64 - C[i] as i64;
                r[i] = c as u32;
                c >>= 32;
            }
        }
        F(r)
    }
}
impl Mul for F {
    type Output = F;
    #[inline(always)]
    fn mul(self, o: F) -> F {
        let mut r = [0u32; 8];
        for i in 0..4 {
            let mut c = 0u64;
            for j in 0..4 {
                c += self.0[i] as u64 * o.0[j] as u64 + r[i + j] as u64;
                r[i + j] = c as u32;
                c >>= 32;
            }
            r[i + 4] = c as u32;
        }
        finish(fold::<7, 5>(&fold::<8, 7>(&r)))
    }
}
impl Neg for F {
    type Output = F;
    #[inline(always)]
    fn neg(self) -> F {
        F::ZERO.sub(self)
    }
}

impl Sum {
    pub const ZERO: Sum = Sum([0; 9]);
    #[inline(always)]
    pub fn add_product(&mut self, a: F, b: F) {
        let mut top = 0u64;
        for i in 0..4 {
            let mut c = 0u64;
            for j in 0..4 {
                c += a.0[i] as u64 * b.0[j] as u64 + self.0[i + j] as u64;
                self.0[i + j] = c as u32;
                c >>= 32;
            }
            top += c + self.0[i + 4] as u64;
            self.0[i + 4] = top as u32;
            top >>= 32;
        }
        self.0[8] += top as u32;
    }
    #[inline(always)]
    pub fn add(&mut self, a: F) {
        let mut c = 0u64;
        for i in 0..9 {
            c += self.0[i] as u64 + if i < 4 { a.0[i] as u64 } else { 0 };
            self.0[i] = c as u32;
            c >>= 32;
        }
    }
    pub fn reduce(&self) -> F {
        finish(fold::<6, 5>(&fold::<8, 6>(&fold::<9, 8>(&self.0))))
    }
}

/// One step of reduction: lo + 2^128 * hi is lo + C * hi, which has fewer words.
#[inline(always)]
fn fold<const N: usize, const M: usize>(v: &[u32; N]) -> [u32; M] {
    let hi = |i: usize| if i < N - 4 { v[i + 4] as i64 } else { 0 };
    let mut r = [0; M];
    let mut c = 0i64;
    for i in 0..M {
        c += if i < 4 { v[i] as i64 } else { 0 } - hi(i) + if i >= 2 { 28 * hi(i - 2) } else { 0 };
        r[i] = c as u32;
        c >>= 32;
    }
    debug_assert_eq!(c, 0);
    r
}
/// The last steps, once what is above 2^128 is one word.
#[inline(always)]
fn finish(v: [u32; 5]) -> F {
    let w = fold::<5, 5>(&v);
    settle([w[0], w[1], w[2], w[3]], w[4])
}
/// r + 2^128 * over, which is below 2p, as an element.
#[inline(always)]
fn settle(r: [u32; 4], over: u32) -> F {
    // adding C carries out of 2^128 exactly when r is p or more, and what stays is r - p
    if over == 0 && r[3] != u32::MAX {
        return F(r);
    }
    let mut s = [0; 4];
    let mut c = 0u64;
    for i in 0..4 {
        c += r[i] as u64 + C[i] as u64;
        s[i] = c as u32;
        c >>= 32;
    }
    F(if over != 0 || c != 0 { s } else { r })
}
