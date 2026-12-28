//! Inputs as the aggregators write them (`tests/vectors/proof-inputs-v1.jsonl.gz`, from made-up stages): each statement still reads
//! them, and says what it said. If this fails, the format of an input changed: whoever writes them has to change with it.

use base64::{engine::general_purpose::STANDARD, Engine};
use count_proof::answer::{framed, run};
use flate2::read::GzDecoder;
use std::io::{BufRead, BufReader};

#[test]
fn every_input_comes_to_its_journal() {
    let file = std::fs::File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/vectors/proof-inputs-v1.jsonl.gz")).unwrap();
    let mut seen = std::collections::BTreeMap::new();
    for line in BufReader::new(GzDecoder::new(file)).lines() {
        let x: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
        let name = x["statement"].as_str().unwrap().to_string();
        let mut input = STANDARD.decode(x["input"].as_str().unwrap()).unwrap();
        let a = run(&name, &input).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(String::from_utf8(a.journal.clone()).unwrap(), x["journal"].as_str().unwrap());
        assert_eq!(a.accounts.is_empty(), name != "selection");
        // nothing may stand behind it, and it isn't another statement's
        input.push(0);
        assert!(run(&name, &input).is_err());
        assert!(run(if name == "publish" { "aggregation" } else { "publish" }, &input[..input.len() - 1]).is_err());
        *seen.entry(name).or_insert(0) += 1;
    }
    assert!(seen.len() == 3 && seen.values().all(|n| *n > 5), "{seen:?}");
}

#[test]
fn an_answers_parts_stand_behind_their_lengths() {
    let a = count_proof::answer::Answer { journal: b"j1".to_vec(), accounts: vec![], carried: vec![7], lanes: vec![] };
    assert_eq!(
        framed(&a, "id", &[9; 3]).unwrap(),
        [&[0, 0, 0, 6, 0, 0, 0, 2][..], b"id", &[0, 0, 0, 2], b"j1", &[0, 0, 0, 3, 9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0, 0, 0]].concat()
    );
}
