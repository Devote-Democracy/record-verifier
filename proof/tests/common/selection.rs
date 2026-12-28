//! The made-up registries of `tests/vectors/selection-v1.json.gz`, and their stages as the prover's inputs.
#![allow(dead_code)]
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use count_proof::rlog::Entry;
use count_proof::selection::{Cast, Done, Input, Leaf};
use flate2::read::GzDecoder;
use serde::Deserialize;
use std::io::Read;

#[derive(Deserialize)]
pub struct Row {
    pub at: u64,
    pub plain: Option<String>,
    pub sealed: String,
}
#[derive(Deserialize)]
pub struct Head {
    pub seq: u64,
    pub head: String,
}
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Received {
    pub root: String,
    pub shard_bits: u32,
    pub leaf_count: u32,
}
#[derive(Deserialize)]
pub struct Ballot {
    at: u64,
    label: String,
    epoch: u32,
    seq: u32,
    digest: String,
    key: String,
    sig: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Chain {
    label: String,
    chain_key: String,
    sealed: String,
}
#[derive(Deserialize)]
pub struct Stage {
    pub manifest: u64,
    pub bill: String,
    pub stage: u32,
    pub beacon: String,
    pub opened: u64,
    pub closed: u64,
    pub opens: u64,
    pub closes: u64,
    pub held: u64,
    pub result: String,
    pub csel: Option<String>,
    pub count: Option<u32>,
    pub received: Received,
    pub ballots: Vec<Ballot>,
    pub leaves: Vec<Chain>,
    pub padding: Vec<String>,
}
#[derive(Deserialize)]
pub struct History {
    pub log: Vec<Row>,
    pub published: Vec<Head>,
    pub stages: Vec<Stage>,
}
#[derive(Deserialize)]
pub struct Padding {
    pub labels: u32,
    pub received: Received,
}
#[derive(Deserialize)]
pub struct File {
    pub histories: Vec<History>,
    pub padding: Padding,
}

pub fn b(s: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(s).unwrap()
}
pub fn h(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}
pub fn file() -> File {
    let mut json = String::new();
    if let Ok(path) = std::env::var("SELECTION_VECTORS") {
        return serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    }
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/vectors/selection-v1.json.gz");
    // the zkVM's tests include this file from their own folder
    let path = if std::path::Path::new(path).exists() { path.into() } else { path.replace("/zkvm", "") };
    GzDecoder::new(std::fs::File::open(path).unwrap()).read_to_string(&mut json).unwrap();
    serde_json::from_str(&json).unwrap()
}

impl History {
    pub fn entries(&self, from: u64, to: u64) -> Vec<Entry> {
        let row = |r: &Row| match &r.plain {
            Some(p) => Entry::Committed { at: r.at, plain: b(p), sealed: h(&r.sealed) },
            None => Entry::Key { at: r.at, sealed: r.sealed.clone() },
        };
        self.log[from as usize..to as usize].iter().map(row).collect()
    }
    /// The first published head at or after an entry.
    pub fn head_after(&self, seq: u64) -> u64 {
        self.published.iter().find(|p| p.seq >= seq).unwrap().seq
    }
    /// The stage's input, from the state another proof left at entry `from.0`, or from the log's start.
    pub fn input(&self, s: &Stage, from: Option<(u64, &Done)>) -> Input {
        let after = from.map_or(0, |f| f.0);
        let to = self.head_after(s.closed);
        Input {
            manifest: s.manifest,
            bill: s.bill.clone(),
            beacon: h(&s.beacon),
            salt: [s.manifest as u8; 32],
            accounts: from.map_or(vec![], |f| f.1.accounts.clone()),
            carried: from.filter(|_| s.stage > 1).map_or(vec![], |f| f.1.carried.clone()),
            log: self.entries(after, to),
            published: self.published.iter().map(|p| p.seq).filter(|p| *p > after && *p <= to).collect(),
            ballots: s
                .ballots
                .iter()
                .map(|x| Cast { at: x.at, label: x.label.clone(), epoch: x.epoch, seq: x.seq, digest: h(&x.digest), key: b(&x.key), sig: b(&x.sig) })
                .collect(),
            leaves: s.leaves.iter().map(|x| Leaf { label: x.label.clone(), chain_key: h(&x.chain_key), sealed: b(&x.sealed) }).collect(),
            padding: s.padding.iter().map(|x| h(x)).collect(),
        }
    }
}
