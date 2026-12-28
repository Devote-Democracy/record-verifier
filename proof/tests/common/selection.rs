//! The made-up registries of `tests/vectors/selection-v1.json.gz`, and their stages as the prover's inputs.
#![allow(dead_code)]
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use count_proof::rlog::Entry;
use count_proof::selection::{Cast, Delegation, Done, Input, Leaf, Standing};
use count_proof::standing::{Follow, Part, Public, Rule, SignedSet};
use flate2::read::GzDecoder;
use serde::Deserialize;
use std::collections::BTreeMap;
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
    /// The history's parts that a proof of this stage reads, if it reads instructions.
    pub parts: Option<Vec<usize>>,
    pub standing: Option<Takes>,
}
/// What the record says of a stage that takes instructions, and its delegation tree.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Takes {
    topics: Vec<String>,
    choices: Vec<String>,
    plan_key: String,
    stance_lock_at: String,
    stances: BTreeMap<String, String>,
    carriers: Vec<u64>,
    pub delegations: Received,
    leaves: Vec<Chain>,
    padding: Vec<String>,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Topics {
    All(String),
    These(Vec<String>),
}
#[derive(Deserialize)]
struct Follows {
    collective: String,
    topics: Topics,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Ruled {
    follow: Vec<Follows>,
    topic_order: Option<Vec<String>>,
    until: Option<String>,
}
#[derive(Deserialize)]
pub struct Signed {
    label: String,
    epoch: u32,
    dseq: u32,
    manifest: u64,
    plan: String,
    rule: Ruled,
    set: Vec<String>,
    key: String,
    sig: String,
}
/// Where the registry's log takes its committed form.
#[derive(Deserialize, Clone, Copy)]
pub struct Restated {
    /// The last published entry before the restatement.
    pub head: u64,
    /// The restatement's first entry.
    pub at: u64,
    pub hour: u64,
}
#[derive(Deserialize)]
pub struct History {
    pub log: Vec<Row>,
    pub restated: Option<Restated>,
    pub published: Vec<Head>,
    pub stages: Vec<Stage>,
    #[serde(default)]
    pub sets: Vec<Signed>,
    /// When each came, its set, and which part it is.
    #[serde(default)]
    pub parts: Vec<(u64, usize, u32)>,
}
#[derive(Deserialize)]
pub struct Padding {
    pub labels: u32,
    pub received: Received,
}
#[derive(Deserialize)]
pub struct File {
    pub histories: Vec<History>,
    /// A log that restates its accounts again and again.
    pub restatements: Vec<Row>,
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

fn leaves(chains: &[Chain]) -> Vec<Leaf> {
    chains.iter().map(|x| Leaf { label: x.label.clone(), chain_key: h(&x.chain_key), sealed: b(&x.sealed) }).collect()
}

pub fn entries(rows: &[Row]) -> Vec<Entry> {
    let row = |r: &Row| match &r.plain {
        Some(p) => Entry::Committed { at: r.at, plain: b(p), sealed: h(&r.sealed) },
        None => Entry::Sealed { at: r.at, sealed: r.sealed.clone() },
    };
    rows.iter().map(row).collect()
}

impl History {
    /// The instructions a stage's proof reads from a time on.
    fn delegation(&self, s: &Stage, since: u64) -> Option<Delegation> {
        let mut at = BTreeMap::new();
        let mut d = Delegation::default();
        for (when, set, part) in s.parts.as_ref()?.iter().map(|i| self.parts[*i]).filter(|p| p.0 >= since) {
            let set = *at.entry(set).or_insert_with(|| {
                let x = &self.sets[set];
                let topics = |t: &Topics| match t {
                    Topics::All(all) => (all != "all").then(Vec::new),
                    Topics::These(t) => Some(t.clone()),
                };
                let follow = x.rule.follow.iter().map(|f| Follow { collective: f.collective.clone(), topics: topics(&f.topics) }).collect();
                d.sets.push(SignedSet {
                    label: x.label.clone(),
                    epoch: x.epoch,
                    dseq: x.dseq,
                    manifest: x.manifest,
                    plan: h(&x.plan),
                    rule: Rule { follow, topic_order: x.rule.topic_order.clone(), until: x.rule.until.clone() },
                    parts: x.set.iter().map(|x| h(x)).collect(),
                    key: b(&x.key),
                    sig: b(&x.sig),
                });
                d.sets.len() as u32 - 1
            });
            d.parts.push(Part { at: when, set, part });
        }
        d.stage = s.standing.as_ref().map(|x| Standing {
            public: Public {
                topics: x.topics.clone(),
                choices: x.choices.clone(),
                plan: h(&x.plan_key),
                lock_at: x.stance_lock_at.clone(),
                stances: x.stances.clone(),
                carriers: x.carriers.clone(),
            },
            leaves: leaves(&x.leaves),
            padding: x.padding.iter().map(|x| h(x)).collect(),
        });
        Some(d)
    }
    pub fn entries(&self, from: u64, to: u64) -> Vec<Entry> {
        entries(&self.log[from as usize..to as usize])
    }
    /// The hash of a published entry, or the log's start.
    pub fn head(&self, seq: u64) -> [u8; 32] {
        self.published.iter().find(|p| p.seq == seq).map_or([0; 32], |p| h(&p.head))
    }
    /// The first published head at or after an entry.
    pub fn head_after(&self, seq: u64) -> u64 {
        self.published.iter().find(|p| p.seq >= seq).unwrap().seq
    }
    /// The stage's input, from the state another proof left at entry `from.0`, or from the log's start: its restatement, if it has one.
    pub fn input(&self, s: &Stage, from: Option<(u64, &Done)>) -> Input {
        let restated = self.restated.filter(|_| from.is_none()).map(|r| r.head);
        let after = from.map_or(restated.unwrap_or(0), |f| f.0);
        let to = self.head_after(s.closed);
        Input {
            manifest: s.manifest,
            bill: s.bill.clone(),
            beacon: h(&s.beacon),
            salt: [s.manifest as u8; 32],
            accounts: from.map_or(vec![], |f| f.1.accounts.clone()),
            restated: restated.map(|seq| (seq, self.head(seq))),
            carried: from.filter(|_| s.stage > 1).map_or(vec![], |f| f.1.carried.clone()),
            log: self.entries(after, to),
            published: self.published.iter().map(|p| p.seq).filter(|p| *p > after && *p <= to).collect(),
            ballots: s
                .ballots
                .iter()
                .map(|x| Cast { at: x.at, label: x.label.clone(), epoch: x.epoch, seq: x.seq, digest: h(&x.digest), key: b(&x.key), sig: b(&x.sig) })
                .collect(),
            leaves: leaves(&s.leaves),
            padding: s.padding.iter().map(|x| h(x)).collect(),
            lanes: from.map_or(vec![], |f| f.1.lanes.clone()),
            delegation: self.delegation(s, if from.is_none() { 0 } else { self.log[after as usize - 1].at }),
        }
    }
}
