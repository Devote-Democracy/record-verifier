//! How long one aggregator's half takes outside a prover, for a stage's plan: `cost <plan.json> <tally scheme>
//! [ballots] [out-dir]`. It is the measure of the work a proof repeats, not of the proof. With `out-dir` it also writes each half's input there,
//! for `../zkvm`.

#[path = "../tests/xof_sha256/mod.rs"]
mod xof_sha256;

use count_proof::aggregation::{aggregation, Ballot, Half, HalfTable, Input, Role, Stage};
use count_proof::plan::{chunk_length, Plan};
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
            into.push(Ballot { stage: 7, digest, half: Some(Half { commitments: commitments.clone(), tables }) });
        }
    }
    for (role, i) in [(Role::A, 0), (Role::B, 1)] {
        halves[i].sort_by_key(|b| b.digest);
        let other = vec![0; count * plan.tables.len()];
        let input = Input {
            role,
            manifest: 7,
            plan: plan_text.clone(),
            stages: [(7, Stage { beacon: [5; 32], tally: tally.into() })].into(),
            ballots: halves[i].clone(),
            other,
        };
        if let Some(dir) = args.get(3) {
            std::fs::write(format!("{dir}/{}-{count}.bin", if i == 0 { "a" } else { "b" }), postcard::to_stdvec(&input).unwrap()).unwrap();
        }
        let start = Instant::now();
        aggregation(&input).unwrap();
        let per = start.elapsed().as_secs_f64() * 1e3 / count as f64;
        println!("{} verifies a ballot in {per:.2} ms (its checks and its own list; the sums come on top)", if i == 0 { "A" } else { "B" });
    }
    println!("cells per ballot: {}", plan.tables.iter().map(|t| plan.cells(t)).sum::<usize>());
}
