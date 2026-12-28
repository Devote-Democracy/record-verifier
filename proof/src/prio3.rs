//! One aggregator's check of a Prio3Histogram ballot (draft-irtf-cfrg-vdaf-22, 7.2 and 7.4.4; two aggregators, one proof), done the
//! short way: the general library builds and transforms polynomials that this circuit only ever needs at one point. The tests hold
//! it to that library and to the draft's own test vectors, byte for byte.

use crate::field::{Sum, F};
use crate::xof::{Hash, Xof};
use std::ops::{Add, Mul, Sub};

/// draft's version 18, a VDAF, algorithm 4 (with SHA-256, the private 0xFFFF0004: SPEC.md 15.13), and what the output is for.
fn dst(hash: Hash, usage: u8) -> [u8; 8] {
    let private = if hash == Hash::Sha256 { 0xff } else { 0 };
    [18, 0, private, private, 0, 4, 0, usage]
}
const MEASUREMENT: u8 = 1;
const PROOF: u8 = 2;
const JOINT_RANDOMNESS: u8 = 3;
const QUERY: u8 = 5;
const JOINT_SEED: u8 = 6;
const JOINT_PART: u8 = 7;

pub struct Histogram {
    cells: usize,
    chunk: usize,
    calls: usize,
    /// The points a wire polynomial is given at: the powers of a root of unity of order `points`, the least power of 2 above `calls`.
    points: usize,
    /// The powers of a root of unity of order 2 * `points`: a gadget polynomial's points. Every second one is a wire's.
    roots: Vec<F>,
    /// 1 / (2 * points).
    scale: F,
}

/// What an aggregator has of a ballot in one table once it has done its own part.
pub struct Mine {
    /// The ballot's row, as this aggregator's share: its output share.
    pub row: Vec<F>,
    /// Its verifier share: the numbers, then its part of the joint randomness. What it publishes.
    pub encoded: Vec<u8>,
    verifier: Vec<F>,
}

impl Histogram {
    pub fn new(cells: usize, chunk: usize) -> Histogram {
        let calls = cells.div_ceil(chunk);
        let points = (calls + 1).next_power_of_two();
        // 7^((p - 1) / 2^66) has order 2^66
        let mut root = F::new(7).pow(ROOT_EXPONENT);
        for _ in (2 * points).ilog2()..66 {
            root = root.mul(root);
        }
        let mut roots = vec![F::ONE];
        for i in 1..2 * points {
            roots.push(roots[i - 1].mul(root));
        }
        let scale = (0..(2 * points).ilog2()).fold(F::ONE, |x, _| x.mul(F::HALF));
        Histogram { cells, chunk, calls, points, roots, scale }
    }
    fn proof_len(&self) -> usize {
        2 * self.chunk + 2 * self.points - 1
    }
    /// The bytes of a verifier share.
    pub fn encoded_len(&self) -> usize {
        16 * (2 + 2 * self.chunk) + 32
    }

    /// verify_init for aggregator `id` (0 is A, which holds the row and the proof; 1 is B, which holds a seed for both). None when the
    /// share doesn't decode, or in the draft's one unusable query. `hash` is that of the stage the ballot was cast in.
    #[allow(clippy::too_many_arguments)] // the draft's own list, and the hash
    pub fn verify_init(&self, hash: Hash, id: u8, key: &[u8; 32], ctx: &[u8], nonce: &[u8; 16], public: &[u8; 64], input: &[u8]) -> Option<Mine> {
        let split = input.len().checked_sub(32)?;
        let (share, blind) = (&input[..split], <&[u8; 32]>::try_from(&input[split..]).ok()?);
        let xof = |seed: &[u8; 32], usage: u8, binder: &[&[u8]]| {
            let mut x = Xof::new(hash, seed, &[&dst(hash, usage), ctx]);
            binder.iter().for_each(|b| x.update(b));
            x
        };
        let part = |row: &[u8]| xof(blind, JOINT_PART, &[&[id], nonce, row]).finish().seed();
        let (row, proof, part) = if id == 0 {
            if share.len() != 16 * (self.cells + self.proof_len()) {
                return None;
            }
            let (row, proof) = share.split_at(16 * self.cells);
            (read(row)?, read(proof)?, part(row))
        } else {
            let seed = share.try_into().ok()?;
            let row = xof(seed, MEASUREMENT, &[&[id]]).finish().elements(self.cells);
            let proof = xof(seed, PROOF, &[&[1, id]]).finish().elements(self.proof_len());
            let part = part(&write(&row));
            (row, proof, part)
        };

        // the joint randomness as this aggregator sees it: its own part, and the public share's word for the other's
        let (a, b): (&[u8], &[u8]) = if id == 0 { (&part, &public[32..]) } else { (&public[..32], &part) };
        let seed = xof(&[0; 32], JOINT_SEED, &[a, b]).finish().seed();
        let joint = xof(&seed, JOINT_RANDOMNESS, &[&[1]]).finish().elements(self.calls);
        let query = xof(key, QUERY, &[&[1], nonce]).finish().elements(3);

        let verifier = self.query(&row, &proof, &joint, [query[0], query[1], query[2]])?;
        let mut encoded = write(&verifier);
        encoded.extend(part);
        Some(Mine { row, encoded, verifier })
    }

    /// The circuit's output, every wire polynomial at `t`, and the gadget polynomial at `t`: this aggregator's share of each.
    ///
    /// Call j of the gadget takes chunk j of the row, x: on wire 2k, r^(k+1) x[k] with r the call's joint randomness, and on wire
    /// 2k+1, x[k] - 1/2 (its share of x[k] - 1; past the row's end, 0 and -1/2). A wire polynomial has its blind at the first point,
    /// call j's value at the j-th and 0 at the rest, so at `t` it is the sum of those times each point's Lagrange basis polynomial.
    fn query(&self, row: &[F], proof: &[F], joint: &[F], [q0, q1, t]: [F; 3]) -> Option<Vec<F>> {
        if t.pow(self.points as u128) == F::ONE {
            return None;
        }
        let (blinds, gadget) = proof.split_at(2 * self.chunk);
        let at_wire = self.basis(t, 2);
        let calls = &at_wire[1..=self.calls];
        let sum_calls = calls.iter().fold(F::ZERO, |s, c| s.add(*c));

        let mut check = Sum::ZERO;
        let (mut range, mut total) = (Sum::ZERO, Sum::ZERO);
        (1..=self.calls).for_each(|j| range.add(gadget[2 * j]));
        row.iter().for_each(|x| total.add(*x));
        check.add_product(q0, range.reduce());
        check.add_product(q1, total.reduce().sub(F::HALF));

        let mut out = Vec::with_capacity(2 + 2 * self.chunk);
        out.push(check.reduce());
        let rest = F::HALF.mul(sum_calls);
        let mut weights: Vec<F> = calls.iter().zip(joint).map(|(c, r)| c.mul(*r)).collect();
        for k in 0..self.chunk {
            let (mut even, mut odd) = (Sum::ZERO, Sum::ZERO);
            even.add_product(at_wire[0], blinds[2 * k]);
            odd.add_product(at_wire[0], blinds[2 * k + 1]);
            for (j, x) in row[k..].iter().step_by(self.chunk).enumerate() {
                even.add_product(weights[j], *x);
                odd.add_product(calls[j], *x);
                weights[j] = weights[j].mul(joint[j]);
            }
            out.push(even.reduce());
            out.push(odd.reduce().sub(rest));
        }

        // The gadget polynomial has one value fewer than it has points, being of a degree one lower than they could fix: its top
        // coefficient is 0, which says what the last value is.
        let at_gadget = self.basis(t, 1);
        let (last, last_root) = (at_gadget[gadget.len()], self.roots[1]);
        let mut value = Sum::ZERO;
        for ((y, l), w) in gadget.iter().zip(&at_gadget).zip(&self.roots) {
            value.add_product(*y, l.sub(last.mul(w.mul(last_root))));
        }
        out.push(value.reduce());
        Some(out)
    }

    /// Every Lagrange basis polynomial at `t`, over every `step`-th root: l_i(t) = w_i / n * the product of (t - w_j) for j != i.
    fn basis(&self, t: F, step: usize) -> Vec<F> {
        let n = self.roots.len() / step;
        let scale = if step == 2 { self.scale.add(self.scale) } else { self.scale };
        let mut out = Vec::with_capacity(n);
        let mut before = scale;
        for w in self.roots.iter().step_by(step) {
            out.push(before);
            before = before.mul(t.sub(*w));
        }
        let mut after = F::ONE;
        for (o, w) in out.iter_mut().zip(self.roots.iter().step_by(step)).rev() {
            *o = o.mul(after).mul(*w);
            after = after.mul(t.sub(*w));
        }
        out
    }

    /// Whether both aggregators accept, which either can tell from both verifier shares: the circuit's output is 0, the gadget
    /// polynomial is what the wires say, and the public share gave each aggregator the other's true part of the joint randomness.
    pub fn accepts(&self, public: &[u8; 64], a: &Verifier, b: &Verifier) -> bool {
        if public[..32] != a.part || public[32..] != b.part {
            return false;
        }
        let sum: Vec<F> = a.numbers.iter().zip(&b.numbers).map(|(x, y)| x.add(*y)).collect();
        let (wires, value) = sum[1..].split_at(2 * self.chunk);
        let mut gadget = Sum::ZERO;
        wires.as_chunks::<2>().0.iter().for_each(|w| gadget.add_product(w[0], w[1]));
        sum[0] == F::ZERO && gadget.reduce() == value[0]
    }
    /// Another aggregator's verifier share, or None when it doesn't decode.
    pub fn verifier(&self, encoded: &[u8]) -> Option<Verifier> {
        if encoded.len() != self.encoded_len() {
            return None;
        }
        let (numbers, part) = encoded.split_at(encoded.len() - 32);
        Some(Verifier { numbers: read(numbers)?, part: part.try_into().ok()? })
    }
}

pub struct Verifier {
    numbers: Vec<F>,
    part: [u8; 32],
}
impl Mine {
    pub fn verifier(&self) -> Verifier {
        Verifier { numbers: self.verifier.clone(), part: self.encoded[self.encoded.len() - 32..].try_into().expect("32 bytes") }
    }
}

/// (p - 1) / 2^66.
const ROOT_EXPONENT: u128 = ((u128::MAX - (28 << 64)) + 1) >> 66;

pub fn read(b: &[u8]) -> Option<Vec<F>> {
    let (all, rest) = b.as_chunks::<16>();
    if !rest.is_empty() {
        return None;
    }
    all.iter().map(F::read).collect()
}
pub fn write(v: &[F]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 * v.len());
    v.iter().for_each(|x| out.extend(x.bytes()));
    out
}
