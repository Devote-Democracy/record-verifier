//! The proof's reading of the registration log, against a log its writer's code made.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use count_proof::rlog::{Chain, Entry, Said};
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
struct Written {
    seq: u64,
    at: u64,
    sealed: String,
    hash: String,
    plain: Option<String>,
}
#[derive(Deserialize)]
struct File {
    entries: Vec<Written>,
}

fn log() -> (Vec<Written>, Vec<Entry>) {
    let f: File = serde_json::from_slice(&std::fs::read("../tests/vectors/rlog-v2.json").unwrap()).unwrap();
    let b = |s: &str| URL_SAFE_NO_PAD.decode(s).unwrap();
    let entries = f
        .entries
        .iter()
        .map(|e| match &e.plain {
            Some(p) => Entry::Committed { at: e.at, plain: b(p), sealed: Sha256::digest(b(&e.sealed)).into() },
            None => Entry::Sealed { at: e.at, sealed: e.sealed.clone() },
        })
        .collect();
    (f.entries, entries)
}

fn read(entries: &[Entry]) -> Result<Chain, String> {
    let mut c = Chain::GENESIS;
    for e in entries {
        c.read(e)?;
    }
    Ok(c)
}

#[test]
fn every_entry_reaches_the_hash_its_writer_gave_it() {
    let (written, entries) = log();
    let mut c = Chain::GENESIS;
    let mut kinds = vec![];
    for (w, e) in written.iter().zip(&entries) {
        if let Said::Entry(at, json) = c.read(e).unwrap() {
            let v: serde_json::Value = serde_json::from_str(json).unwrap();
            assert_eq!(v["at"], at);
            assert!(!json.ends_with(' '));
            kinds.push(v["k"].as_str().unwrap().to_owned());
        }
        assert_eq!((c.seq, hex::encode(c.head)), (w.seq, w.hash.clone()));
    }
    assert_eq!(kinds, ["enrol", "stage", "tick", "step", "document", "tick"]);
}

#[test]
fn anything_changed_left_out_or_moved_gives_another_head() {
    let (_, entries) = log();
    let head = read(&entries).unwrap();
    for i in 0..entries.len() {
        let mut without = entries.clone();
        without.remove(i);
        assert_ne!(read(&without).unwrap().head, head.head, "without entry {}", i + 1);
        let mut changed = entries.clone();
        match &mut changed[i] {
            Entry::Committed { plain, .. } => plain[40] ^= 1,
            Entry::Sealed { sealed, .. } => sealed.replace_range(100..101, if &sealed[100..101] == "x" { "y" } else { "x" }),
        }
        assert!(read(&changed).map_or(true, |c| c.head != head.head), "entry {} changed", i + 1);
        let mut later = entries.clone();
        match &mut later[i] {
            Entry::Committed { at, .. } | Entry::Sealed { at, .. } => *at += 1,
        }
        assert!(read(&later).map_or(true, |c| c.head != head.head), "entry {} at another time", i + 1);
    }
    for i in 1..entries.len() {
        let mut swapped = entries.clone();
        swapped.swap(i - 1, i);
        assert!(read(&swapped).map_or(true, |c| c.head != head.head));
    }
}

#[test]
fn an_entry_hashed_as_ciphertext_cannot_be_passed_over_as_a_key() {
    let old = |first: u8, len: usize| {
        let mut b = vec![7u8; len];
        b[0] = first;
        Entry::Sealed { at: 1, sealed: URL_SAFE_NO_PAD.encode(b) }
    };
    let said = |e: &Entry| Chain::GENESIS.clone().read(e).map(|s| s == Said::Key);
    assert!(said(&old(1, 1177)).unwrap());
    assert!(!said(&old(2, 1177)).unwrap(), "the first form is hashed on, and says that it wasn't read");
    for first in [0, 3, 17, 129] {
        assert!(read(&[old(first, 1177)]).is_err(), "first byte {first}");
    }
    assert!(read(&[old(1, 1129)]).is_err(), "too short to hold a key");
    assert!(read(&[Entry::Sealed { at: 1, sealed: format!("AQ\",\"x\":\"{}", "A".repeat(1600)) }]).is_err(), "not base64url");
}

#[test]
fn an_unpadded_entry_or_a_log_that_runs_backwards_is_refused() {
    let e = |at, len| Entry::Committed { at, plain: vec![b' '; len], sealed: [0; 32] };
    assert!(read(&[e(5, 512), e(5, 1024)]).is_ok());
    assert!(read(&[e(5, 512), e(4, 512)]).is_err());
    for len in [0, 31, 511, 513] {
        assert!(read(&[e(5, len)]).is_err(), "{len} bytes");
    }
}
