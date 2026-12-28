//! The short ballot check (`src/prio3.rs`) against the draft's test vectors, and against the general library under both hashes on
//! ballots that are honest and ballots that aren't.

mod xof_sha256;

use count_proof::field::{Sum, F};
use count_proof::plan::chunk_length;
use count_proof::prio3::{write, Histogram, Mine};
use count_proof::xof::{Hash, Xof as OurXof};
use prio::codec::{Encode, ParameterizedDecode};
use prio::field::{Field128, FieldElement};
use prio::vdaf::prio3::{Prio3InputShare, Prio3PublicShare};
use prio::vdaf::{xof::XofTurboShake128, Aggregator, Client};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::ops::{Add, Mul, Neg, Sub};
use xof_sha256::{Library, Named, XofSha256};

const CTX: &[u8] = b"a context";
const KEY: [u8; 32] = [7; 32];

/// Numbers to test with: the same ones every run.
struct Rng(u64);
impl Rng {
    fn block(&mut self) -> [u8; 32] {
        self.0 += 1;
        Sha256::digest(self.0.to_le_bytes()).into()
    }
    fn below(&mut self, n: usize) -> usize {
        (u64::from_le_bytes(self.block()[..8].try_into().unwrap()) % n as u64) as usize
    }
    /// An element, often one next to an edge of the field or of a word.
    fn element(&mut self) -> F {
        let p = P;
        let edges = [
            0,
            1,
            2,
            p - 1,
            p - 2,
            (p - 1) / 2,
            p.div_ceil(2),
            1 << 32,
            (1 << 64) - 1,
            1 << 64,
            (28 << 64) - 1,
            28 << 64,
            u128::MAX >> 32,
            p - (1 << 96),
        ];
        match self.below(3) {
            0 => F::new(edges[self.below(edges.len())]),
            _ => F::new(u128::from_le_bytes(self.block()[..16].try_into().unwrap()) % p),
        }
    }
}
const P: u128 = u128::MAX - (28 << 64) + 2;

fn theirs(x: F) -> Field128 {
    Field128::from(x.value())
}

#[test]
fn the_field_is_the_librarys() {
    let mut r = Rng(0);
    for _ in 0..200_000 {
        let (a, b) = (r.element(), r.element());
        let (x, y) = (theirs(a), theirs(b));
        assert_eq!(a.add(b).value(), u128::from(x + y));
        assert_eq!(a.sub(b).value(), u128::from(x - y));
        assert_eq!(a.mul(b).value(), u128::from(x * y), "{a:?} * {b:?}");
        assert_eq!(a.neg().value(), u128::from(-x));
    }
    assert_eq!(F::HALF.add(F::HALF), F::ONE);
    // the largest sums, and sums of anything
    let top = F::new(P - 1);
    let (mut s, mut t) = (Sum::ZERO, Field128::zero());
    for i in 0..100_000 {
        let (a, b) = if i < 50_000 { (top, top) } else { (r.element(), r.element()) };
        s.add_product(a, b);
        s.add(a);
        t += theirs(a) * theirs(b) + theirs(a);
        if i % 97 == 0 {
            assert_eq!(s.reduce().value(), u128::from(t));
        }
    }
    // one encoding per element
    for (x, ok) in [(P - 1, true), (P, false), (P + 1, false), (u128::MAX, false), (P - (1 << 32), true), (0, true)] {
        assert_eq!(F::read(&x.to_le_bytes()).map(|f| f.value()), ok.then_some(x));
    }
}

struct Shared {
    public: [u8; 64],
    inputs: [Vec<u8>; 2],
    nonce: [u8; 16],
}
fn shard<X: Named>(vdaf: &Library<X>, cell: usize, nonce: [u8; 16]) -> Shared {
    let (public, inputs) = vdaf.shard(CTX, &cell, &nonce).unwrap();
    Shared { public: public.get_encoded().unwrap().try_into().unwrap(), inputs: [0, 1].map(|i| inputs[i].get_encoded().unwrap()), nonce }
}
/// Verifier shares, output shares and verdict by the library; None where a share doesn't decode or the query fails.
type Outcome = [Option<Vec<u8>>; 2];
fn library<X: Named>(vdaf: &Library<X>, s: &Shared) -> (Outcome, bool) {
    let public = Prio3PublicShare::get_decoded_with_param(vdaf, &s.public).unwrap();
    let done: Vec<_> = [0, 1]
        .iter()
        .map(|&id| {
            let input = Prio3InputShare::get_decoded_with_param(&(vdaf, id), &s.inputs[id]).ok()?;
            vdaf.verify_init(&KEY, CTX, id, &(), &s.nonce, &public, &input).ok()
        })
        .collect();
    let encoded = [0, 1].map(|i| done[i].as_ref().map(|d| d.1.get_encoded().unwrap()));
    let ok = done.into_iter().collect::<Option<Vec<_>>>().is_some_and(|d| {
        let (states, shares): (Vec<_>, Vec<_>) = d.into_iter().unzip();
        vdaf.verifier_shares_to_message(CTX, &(), shares).is_ok_and(|m| states.into_iter().all(|st| vdaf.verify_next(CTX, st, m.clone()).is_ok()))
    });
    (encoded, ok)
}
fn ours(hash: Hash, h: &Histogram, s: &Shared) -> (Outcome, bool, [Option<Mine>; 2]) {
    let mine = [0, 1].map(|i| h.verify_init(hash, i as u8, &KEY, CTX, &s.nonce, &s.public, &s.inputs[i]));
    let encoded = [0, 1].map(|i| mine[i].as_ref().map(|m| m.encoded.clone()));
    let ok = match &encoded {
        [Some(a), Some(b)] => {
            let (a, b) = (h.verifier(a).unwrap(), h.verifier(b).unwrap());
            h.accepts(&s.public, &a, &b)
        }
        _ => false,
    };
    (encoded, ok, mine)
}

#[test]
fn every_ballot_gets_the_librarys_answer() {
    every_ballot::<XofTurboShake128>(Hash::TurboShake128);
}
#[test]
fn every_ballot_gets_the_librarys_answer_with_sha256() {
    every_ballot::<XofSha256>(Hash::Sha256);
}
fn every_ballot<X: Named>(hash: Hash) {
    let mut r = Rng(1 << 40);
    let (mut accepted, mut refused) = (0, 0);
    for cells in [1, 2, 3, 4, 5, 7, 9, 12, 16, 48, 60, 63, 64, 65, 200, 255] {
        let n = chunk_length(cells);
        for chunk in [n, 1, cells, n + 1] {
            let (vdaf, h) = (X::library(cells, chunk), Histogram::new(cells, chunk));
            for turn in 0..24 {
                let cell = r.below(cells);
                let mut s = shard(&vdaf, cell, r.block()[..16].try_into().unwrap());
                // a third of the ballots honest, the rest with one byte changed somewhere, or an element that isn't in the field
                let id = r.below(2);
                let at = r.below(s.inputs[id].len());
                match turn % 6 {
                    0 | 1 => {}
                    2 => s.public[r.below(64)] ^= 1 << r.below(8),
                    3 | 4 => s.inputs[id][at] ^= 1 << r.below(8),
                    _ => {
                        let e = 16 * r.below((s.inputs[0].len() - 32) / 16);
                        s.inputs[0][e..e + 16].fill(0xff);
                    }
                }
                let (theirs, their_word) = library(&vdaf, &s);
                let (got, word, mine) = ours(hash, &h, &s);
                assert!(got == theirs, "{cells} cells in chunks of {chunk}, turn {turn}");
                assert_eq!(word, their_word, "{cells} cells in chunks of {chunk}, turn {turn}");
                assert_eq!(word, turn % 6 < 2);
                if word {
                    accepted += 1;
                    let [a, b] = mine.map(|m| m.unwrap().row);
                    let row: Vec<u128> = a.iter().zip(&b).map(|(x, y)| x.add(*y).value()).collect();
                    assert_eq!(row, (0..cells).map(|i| u128::from(i == cell)).collect::<Vec<_>>());
                } else {
                    refused += 1;
                }
            }
        }
    }
    assert!(accepted > 500 && refused > 1000);
}

/// A cheat who knows the whole circuit: rows that aren't one vote, with everything else made honestly for them.
#[test]
fn a_row_that_is_not_one_vote_is_refused() {
    not_one_vote::<XofTurboShake128>(Hash::TurboShake128);
    not_one_vote::<XofSha256>(Hash::Sha256);
}
fn not_one_vote<X: Named>(hash: Hash) {
    for (cells, chunk) in [(3, 2), (12, 4), (48, 7)] {
        let (vdaf, h) = (X::library(cells, chunk), Histogram::new(cells, chunk));
        let honest = shard(&vdaf, 1, [3; 16]);
        for change in [vec![(0, 1)], vec![(1, P - 1)], vec![(0, 1), (1, P - 1)], vec![(0, 5), (1, P - 5)], vec![(1, 1)]] {
            let mut s = Shared { public: honest.public, inputs: honest.inputs.clone(), nonce: honest.nonce };
            for (cell, by) in change {
                let at = 16 * cell;
                let x = F::read(s.inputs[0][at..at + 16].try_into().unwrap()).unwrap().add(F::new(by));
                s.inputs[0][at..at + 16].copy_from_slice(&x.bytes());
            }
            // the joint randomness made right for the changed row, as its maker would
            let mine = h.verify_init(hash, 0, &KEY, CTX, &s.nonce, &s.public, &s.inputs[0]).unwrap();
            s.public[..32].copy_from_slice(&mine.encoded[mine.encoded.len() - 32..]);
            assert!(!ours(hash, &h, &s).1);
            assert!(!library(&vdaf, &s).1);
        }
    }
}

fn hexed(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}
#[test]
fn the_drafts_vectors() {
    let file = |f: &str| -> Value {
        serde_json::from_str(&std::fs::read_to_string(format!("../tests/vectors/vdaf-22/Prio3Histogram_{f}.json")).unwrap()).unwrap()
    };
    for (name, accepted) in [("0", true), ("2", true), ("bad_helper_jr_blind", false), ("bad_leader_jr_blind", false), ("bad_public_share", false)] {
        let v = file(name);
        let h = Histogram::new(v["length"].as_u64().unwrap() as usize, v["chunk_length"].as_u64().unwrap() as usize);
        let (key, ctx) = (hexed(&v["verify_key"]).try_into().unwrap(), hexed(&v["ctx"]));
        for r in v["reports"].as_array().unwrap() {
            let (nonce, public) = (hexed(&r["nonce"]).try_into().unwrap(), hexed(&r["public_share"]).try_into().unwrap());
            let mine =
                [0, 1].map(|i| h.verify_init(Hash::TurboShake128, i as u8, &key, &ctx, &nonce, &public, &hexed(&r["input_shares"][i])).unwrap());
            for (i, m) in mine.iter().enumerate() {
                assert_eq!(m.encoded, hexed(&r["verifier_shares"][0][i]), "{name}");
                if accepted {
                    assert_eq!(write(&m.row), hexed(&r["out_shares"][i]));
                }
            }
            let [a, b] = mine.map(|m| m.verifier());
            assert_eq!(h.accepts(&public, &a, &b), accepted, "{name}");
        }
    }
}

/// The reference's own ballot under each scheme, and the hash's own vector.
#[test]
fn the_references_vectors() {
    let file = |f: &str| -> Value { serde_json::from_str(&std::fs::read_to_string(format!("../tests/vectors/{f}.json")).unwrap()).unwrap() };
    let v = file("xof-sha256");
    let stream = || {
        let mut x = OurXof::new(Hash::Sha256, &hexed(&v["seed"]).try_into().unwrap(), &[&hexed(&v["dst"])]);
        x.update(&hexed(&v["binder"]));
        x.finish()
    };
    assert_eq!(stream().seed().to_vec(), hexed(&v["derived_seed"]));
    assert_eq!(write(&stream().elements(v["length"].as_u64().unwrap() as usize)), hexed(&v["expanded_vec_field128"]));
    assert_eq!(write(&stream().elements(39)), hexed(&v["expanded_vec_field128"])[..39 * 16], "an odd number too");

    for scheme in ["prio3-bound-v1", "prio3-bound-sha256-v1"] {
        let v = file(scheme);
        for (_, t) in v["tables"].as_object().unwrap() {
            let h = Histogram::new(t["length"].as_u64().unwrap() as usize, t["chunkLength"].as_u64().unwrap() as usize);
            let get = |k: &str| hexed(&t[k]);
            let public = get("publicShare").try_into().unwrap();
            let mine = [(0, "inputShareA", "verifierShareA"), (1, "inputShareB", "verifierShareB")].map(|(id, input, share)| {
                let hash = Hash::of(scheme).unwrap();
                let m = h.verify_init(
                    hash,
                    id,
                    &get("verifyKey").try_into().unwrap(),
                    &get("ctx"),
                    &get("nonce").try_into().unwrap(),
                    &public,
                    &get(input),
                );
                let m = m.unwrap();
                assert_eq!(m.encoded, get(share), "{scheme}");
                m.verifier()
            });
            assert!(h.accepts(&public, &mine[0], &mine[1]));
        }
    }
}
