//! The reference's scripted stage as inputs to the statements. `../../zkvm/tests` uses it too.

use count_proof::aggregation::{Ballot, Half, HalfTable, Input, Role, Stage};
use count_proof::publish;
use serde_json::Value;

pub fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../tests/vectors/proofs-v1.json")).unwrap()
}
pub fn text(v: &Value) -> String {
    v.as_str().unwrap().into()
}
pub fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

pub fn input(v: &Value, role: Role) -> Input {
    let (me, them) = if role == Role::A { ("a", "b") } else { ("b", "a") };
    let mut ballots: Vec<Ballot> = v["ballots"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| Ballot {
            stage: b["stage"].as_u64().unwrap(),
            digest: bytes(&b["ballot"]).try_into().unwrap(),
            half: b[me].is_object().then(|| Half {
                commitments: text(&b["commitments"]).into(),
                tables: ["totals", "area"]
                    .map(|t| {
                        Some(HalfTable {
                            nonce: bytes(&b[me][t]["nonce"]),
                            public_share: bytes(&b[me][t]["publicShare"]),
                            input_share: bytes(&b[me][t]["inputShare"]),
                        })
                    })
                    .into(),
            }),
        })
        .collect();
    ballots.sort_by_key(|b| b.digest);
    Input {
        role,
        manifest: v["manifest"].as_u64().unwrap(),
        plan: text(&v["plan"]),
        stages: v["stages"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, s)| (k.parse().unwrap(), Stage { beacon: bytes(&s["beacon"]).try_into().unwrap(), tally: text(&s["tally"]) }))
            .collect(),
        ballots,
        other: bytes(&v["lists"][them]),
        own: None,
    }
}
/// The same for `totals` alone: only the shares it takes, and its own list.
pub fn part(v: &Value, role: Role) -> Input {
    let me = if role == Role::A { "a" } else { "b" };
    let mut i = input(v, role);
    for (b, give) in i.ballots.iter_mut().zip(v["part"]["give"][me].as_array().unwrap()) {
        let Some(half) = &mut b.half else { continue };
        for (t, id) in half.tables.iter_mut().zip(["totals", "area"]) {
            if !give.as_array().unwrap().iter().any(|x| x == id) {
                *t = None;
            }
        }
    }
    i.own = Some(bytes(&v["lists"][me]));
    i
}
pub fn shares(v: &Value) -> Vec<Vec<u8>> {
    ["totals", "area"].map(|t| bytes(&v[t])).into()
}
pub fn publishing(v: &Value, i: usize) -> publish::Input {
    let d = &v["publish"][i]["disclosure"];
    // serde_json writes 1.0 for the 1 that canonical JSON has
    let share = d["maxWithheldShare"].to_string();
    publish::Input {
        manifest: 7,
        plan: text(&v["plan"]),
        disclosure: format!("{{\"k\":{},\"l\":{},\"maxWithheldShare\":{share},\"minChoiceSupport\":{}}}", d["k"], d["l"], d["minChoiceSupport"]),
        valid: v["valid"].as_u64().unwrap(),
        invalid: v["invalid"].as_u64().unwrap(),
        ta: shares(&v["ta"]),
        tb: shares(&v["tb"]),
    }
}
