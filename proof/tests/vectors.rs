//! Both statements against the reference's scripted stage (`tests/vectors/proofs-v1.json`), then every way a prover could cheat.

mod common;

use common::{input, publishing, text, vectors};
use count_proof::aggregation::{aggregation, Input, Role};
use count_proof::publish::publish;
use serde_json::Value;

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
    // one digest under two stages, a copy signed by another voter: allowed, in stage order, and invalid where it wasn't cast
    let mut i = honest.clone();
    let k = i.ballots.iter().position(|b| b.stage == 3).unwrap();
    let mut copy = i.ballots[k].clone();
    copy.stage = 7;
    i.ballots.insert(k + 1, copy);
    // (the other list is a ballot short of it now)
    assert!(!run(&i).unwrap_err().contains("out of order"));
    i.ballots.swap(k, k + 1);
    assert!(run(&i).unwrap_err().contains("out of order"));
    // claimed for another stage
    let mut i = honest.clone();
    let k = i.ballots.iter().position(|b| b.stage == 3).unwrap();
    i.ballots[k].stage = 7;
    assert_ne!(run(&i).unwrap()["csel"], base["csel"]);
}

#[test]
fn another_plan_stage_or_list_shows_in_the_journal_or_fails() {
    let v = vectors();
    let honest = input(&v, Role::B);
    let base = run(&honest).unwrap();
    let mut i = honest.clone();
    i.plan = i.plan.replacen("aye", "yes", 1);
    assert_ne!(run(&i).unwrap()["plan"], base["plan"]);
    // a beacon of the prover's choosing: the proof checks fail, and the journal names it
    let mut i = honest.clone();
    i.stages.get_mut(&7).unwrap().beacon = [9; 32];
    let j = run(&i).unwrap();
    assert_ne!(j["stages"], base["stages"]);
    assert_eq!(j["valid"], 2, "only the carried ballots still check");
    // the other hash for a stage: the same, and an unknown scheme has no proof at all
    for (stage, valid) in [(7, 2), (3, 9)] {
        let mut i = honest.clone();
        let tally = &mut i.stages.get_mut(&stage).unwrap().tally;
        *tally = if tally == "prio3-bound-v1" { "prio3-bound-sha256-v1" } else { "prio3-bound-v1" }.into();
        let j = run(&i).unwrap();
        assert_ne!(j["stages"], base["stages"]);
        assert_eq!(j["valid"], valid);
        i.stages.get_mut(&stage).unwrap().tally = "prio3-bound-v3".into();
        assert!(run(&i).unwrap_err().contains("scheme"));
    }
    let mut i = honest.clone();
    let extra = i.stages[&7].clone();
    i.stages.insert(8, extra);
    assert!(run(&i).unwrap_err().contains("nothing was cast"));
    let mut i = honest.clone();
    i.stages.remove(&3);
    assert!(run(&i).unwrap_err().contains("isn't given"));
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
    i.stages.remove(&3);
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
