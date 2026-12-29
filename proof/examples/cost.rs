//! How long one aggregator's half takes outside a prover, for a stage's plan: `cost <plan.json> <tally scheme>
//! [ballots] [out-dir]`. It is the measure of the work a proof repeats, not of the proof. With `out-dir` it also writes each half's input there,
//! for `../zkvm`: `a-<ballots>.bin` for every table, and `a-<ballots>-totals.bin` for the first alone (SPEC.md 22.4).

#[path = "../tests/xof_sha256/mod.rs"]
mod xof_sha256;

use count_proof::aggregation::{aggregation, Ballot, Half, HalfTable, Input, Role, Stage};
use count_proof::plan::{chunk_length, Plan};
use count_proof::prio3::Histogram;
use count_proof::xof::Hash;
use hkdf::Hkdf;
use prio::codec::Encode;
use prio::vdaf::{xof::XofTurboShake128, Client};
use sha2::{Digest, Sha256};
use std::time::Instant;
use xof_sha256::{Named, XofSha256};

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

fn main() {
    let mut args: Vec<String> = std::env::args().collect();
    match args.remove(2).as_str() {
        "prio3-bound-v1" => run::<XofTurboShake128>(args, "prio3-bound-v1"),
        "prio3-bound-sha256-v1" => run::<XofSha256>(args, "prio3-bound-sha256-v1"),
        other => panic!("no tally scheme {other}"),
    }
}
fn run<X: Named>(args: Vec<String>, tally: &str) {
    let plan_text = std::fs::read_to_string(&args[1]).unwrap();
    let count: usize = args.get(2).map_or(50, |x| x.parse().unwrap());
    let (plan, _) = Plan::read(&plan_text).unwrap();
    let mut halves = [vec![], vec![]];
    for i in 0..count {
        let nonce: [u8; 16] = sha(&[&i.to_le_bytes()])[..16].try_into().unwrap();
        let (mut shares, mut a, mut b) = (vec![], vec![], vec![]);
        for t in &plan.tables {
            let n = plan.cells(t);
            let ctx = [&b"devote-record/tally/v1\0"[..], b"7\0", t.id.as_bytes()].concat();
            let (public, inputs) = X::library(n, chunk_length(n)).shard(&ctx, &(i % n), &nonce).unwrap();
            let public_share = public.get_encoded().unwrap();
            let [x, y] =
                [0, 1].map(|r| HalfTable { nonce: nonce.into(), public_share: public_share.clone(), input_share: inputs[r].get_encoded().unwrap() });
            let h = |name: &str, s: &HalfTable| hex::encode(sha(&[name.as_bytes(), &[0], &nonce, &public_share, &s.input_share]));
            shares.push(format!("\"{}\":\"{}{}\"", t.id, h("devote-record/share-a/v1", &x), h("devote-record/share-b/v1", &y)));
            a.push(x);
            b.push(y);
        }
        shares.sort();
        let commitments = format!("{{\"shares\":{{{}}}}}", shares.join(",")).into_bytes();
        let digest = sha(&[b"devote-record/ballot/v1\0", &commitments]);
        for (into, tables) in halves.iter_mut().zip([a, b]) {
            into.push(Ballot {
                stage: 7,
                digest,
                half: Some(Half { commitments: commitments.clone(), tables: tables.into_iter().map(Some).collect() }),
            });
        }
    }
    halves.iter_mut().for_each(|h| h.sort_by_key(|b| b.digest));
    let lists = [0, 1].map(|id| {
        let mut out = vec![];
        for b in &halves[id as usize] {
            for (t, h) in plan.tables.iter().zip(&b.half.as_ref().unwrap().tables) {
                let (n, h) = (plan.cells(t), h.as_ref().unwrap());
                let with = |name: &str| [format!("devote-record/{name}/v1\0").as_bytes(), b"7\0", t.id.as_bytes()].concat();
                let mut key = [0u8; 32];
                Hkdf::<Sha256>::new(None, &[5; 32]).expand(&with("verify-key"), &mut key).unwrap();
                let (nonce, public) = (h.nonce[..].try_into().unwrap(), h.public_share[..].try_into().unwrap());
                let mine =
                    Histogram::new(n, chunk_length(n)).verify_init(Hash::of(tally).unwrap(), id, &key, &with("tally"), nonce, public, &h.input_share);
                out.push(1);
                out.extend(mine.unwrap().encoded);
            }
        }
        out
    });
    for (role, i) in [(Role::A, 0), (Role::B, 1)] {
        let mut input = Input {
            role,
            manifest: 7,
            plan: plan_text.clone(),
            stages: [(7, Stage { beacon: [5; 32], tally: tally.into() })].into(),
            ballots: halves[i].clone(),
            other: lists[1 - i].clone(),
            own: None,
        };
        let name = ["a", "b"][i];
        for (what, file) in [("every table", ""), ("the totals", "-totals")] {
            if !file.is_empty() {
                input.ballots.iter_mut().for_each(|b| b.half.as_mut().unwrap().tables[1..].iter_mut().for_each(|t| *t = None));
                input.own = Some(lists[i].clone());
            }
            if let Some(dir) = args.get(3) {
                std::fs::write(format!("{dir}/{name}-{count}{file}.bin"), postcard::to_stdvec(&input).unwrap()).unwrap();
            }
            let start = Instant::now();
            let journal = String::from_utf8(aggregation(&input).unwrap()).unwrap();
            assert!(journal.ends_with(&format!("\"valid\":{count}}}")), "every ballot is valid: {journal}");
            println!("{name} proves {what} of a ballot in {:.2} ms", start.elapsed().as_secs_f64() * 1e3 / count as f64);
        }
    }
    println!("cells per ballot: {}", plan.tables.iter().map(|t| plan.cells(t)).sum::<usize>());
}
