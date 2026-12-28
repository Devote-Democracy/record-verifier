//! Both statements against the reference's scripted stage (`tests/vectors/proofs-v1.json`), then every way a prover could cheat.

use count_proof::aggregation::{aggregation, Ballot, Half, HalfTable, Input, Role};
use count_proof::publish::{self, publish};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../tests/vectors/proofs-v1.json")).unwrap()
}
fn text(v: &Value) -> String {
    v.as_str().unwrap().into()
}
fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn input(v: &Value, role: Role) -> Input {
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
                    .map(|t| HalfTable {
                        nonce: bytes(&b[me][t]["nonce"]),
                        public_share: bytes(&b[me][t]["publicShare"]),
                        input_share: bytes(&b[me][t]["inputShare"]),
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
        beacons: v["beacons"].as_object().unwrap().iter().map(|(k, b)| (k.parse().unwrap(), bytes(b).try_into().unwrap())).collect(),
        ballots,
        other: bytes(&v["lists"][them]),
    }
}
fn shares(v: &Value) -> Vec<Vec<u8>> {
    ["totals", "area"].map(|t| bytes(&v[t])).into()
}
fn publishing(v: &Value, i: usize) -> publish::Input {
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
fn run(i: &Input) -> Result<Value, String> {
    aggregation(i).map(|j| serde_json::from_slice(&j).unwrap())
}

#[test]
fn each_aggregators_journal_is_the_references() {
    let v = vectors();
    for (role, key) in [(Role::A, "a"), (Role::B, "b")] {
        assert_eq!(String::from_utf8(aggregation(&input(&v, role)).unwrap()).unwrap(), text(&v["aggregation"][key]));
    }
}

#[test]
fn the_published_numbers_are_the_references() {
    let v = vectors();
    for i in 0..v["publish"].as_array().unwrap().len() {
        let (journal, result) = publish(&publishing(&v, i)).unwrap();
        assert_eq!(String::from_utf8(result).unwrap(), text(&v["publish"][i]["result"]));
        assert_eq!(String::from_utf8(journal).unwrap(), text(&v["publish"][i]["journal"]));
    }
}

#[test]
fn a_ballot_cannot_be_dropped_changed_or_added_quietly() {
    let v = vectors();
    let honest = input(&v, Role::A);
    let base = run(&honest).unwrap();

    // left out: the selection's hash and the other list's length both say so
    let mut i = honest.clone();
    i.ballots.remove(0);
    assert!(run(&i).unwrap_err().contains("too long"));
    // claimed missing: the count of missing says so, and its own list is no longer the committed one
    let mut i = honest.clone();
    i.ballots[0].half = None;
    let j = run(&i).unwrap();
    assert_eq!((&j["missing"], &j["csel"]), (&Value::from(1), &base["csel"]));
    assert_ne!(j["own"], base["own"]);
    // other shares than the ballot commits to: the same as none
    let mut i = honest.clone();
    i.ballots[0].half.as_mut().unwrap().tables[0].input_share[0] ^= 1;
    assert_eq!(run(&i).unwrap(), j);
    // moving bytes between fields keeps the hash's input, not the lengths
    let mut i = honest.clone();
    let t = &mut i.ballots[0].half.as_mut().unwrap().tables[0];
    t.nonce.push(t.public_share.remove(0));
    assert_eq!(run(&i).unwrap(), j);
    // another ballot's commitments
    let mut i = honest.clone();
    i.ballots[0].half.as_mut().unwrap().commitments = i.ballots[1].half.as_ref().unwrap().commitments.clone();
    assert!(run(&i).unwrap_err().contains("aren't the ballot's"));
    // counted twice, or out of order
    let mut i = honest.clone();
    i.ballots.insert(0, i.ballots[0].clone());
    assert!(run(&i).unwrap_err().contains("repeat"));
    let mut i = honest.clone();
    i.ballots.swap(0, 1);
    assert!(run(&i).unwrap_err().contains("out of order"));
    // claimed for another stage
    let mut i = honest.clone();
    let k = i.ballots.iter().position(|b| b.stage == 3).unwrap();
    i.ballots[k].stage = 7;
    assert_ne!(run(&i).unwrap()["csel"], base["csel"]);
}

#[test]
fn another_plan_beacon_or_list_shows_in_the_journal_or_fails() {
    let v = vectors();
    let honest = input(&v, Role::B);
    let base = run(&honest).unwrap();
    let mut i = honest.clone();
    i.plan = i.plan.replacen("aye", "yes", 1);
    assert_ne!(run(&i).unwrap()["plan"], base["plan"]);
    // a beacon of the prover's choosing: the proof checks fail, and the journal names it
    let mut i = honest.clone();
    i.beacons.insert(7, [9; 32]);
    let j = run(&i).unwrap();
    assert_ne!(j["beacons"], base["beacons"]);
    assert_eq!(j["valid"], 2, "only the carried ballots still check");
    let mut i = honest.clone();
    i.beacons.insert(8, [9; 32]);
    assert!(run(&i).unwrap_err().contains("beacon"));
    let mut i = honest.clone();
    i.beacons.remove(&3);
    assert!(run(&i).unwrap_err().contains("beacon"));
    // the other list, changed anywhere: named by its hash
    for at in [1, 40, honest.other.len() - 1] {
        let mut i = honest.clone();
        i.other[at] ^= 1;
        assert_ne!(run(&i).unwrap()["other"], base["other"]);
    }
    for (f, why) in
        [((|o: &mut Vec<u8>| o.push(0)) as fn(&mut Vec<u8>), "too long"), (|o| o.truncate(o.len() - 1), "too short"), (|o| o[0] = 2, "malformed")]
    {
        let mut i = honest.clone();
        f(&mut i.other);
        assert!(run(&i).unwrap_err().contains(why));
    }
    // nobody voted
    let mut i = honest.clone();
    i.ballots.clear();
    i.other.clear();
    i.beacons.remove(&3);
    assert_eq!(run(&i).unwrap()["valid"], 0);
}

#[test]
fn shares_that_do_not_add_up_are_never_published() {
    let v = vectors();
    let honest = publishing(&v, 0);
    let mut i = honest.clone();
    i.valid += 1;
    assert!(publish(&i).unwrap_err().contains("doesn't sum"));
    // a vote moved from one cell to another still sums: only the share's hash, which the aggregation proof fixes, tells
    let mut i = honest.clone();
    i.ta[0][0] ^= 1;
    assert!(publish(&i).is_err() || publish(&i).unwrap().0 != publish(&honest).unwrap().0);
    let mut i = honest.clone();
    i.ta.swap(0, 1);
    assert!(publish(&i).unwrap_err().contains("wrong length"));
    let mut i = honest.clone();
    i.tb[1][..16].fill(0xff);
    assert!(publish(&i).is_err());
    let mut i = honest;
    i.disclosure = i.disclosure.replacen("\"k\":3", "\"k\":2", 1);
    assert_ne!(publish(&i).unwrap().0, text(&v["publish"][0]["journal"]).into_bytes());
}
