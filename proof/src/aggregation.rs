//! One aggregator's half of the count (SPEC.md 15.5): over exactly the selected ballots, its verifier list, which ballots are
//! valid by both lists, and its sum of the valid ones.

use crate::field::F;
use crate::json::{n, obj, s};
use crate::plan::{chunk_length, Plan};
use crate::prio3::{write, Histogram, Mine};
use crate::xof::Hash;
use crate::{domain, ensure, hash, hex, unhex, Result};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Add;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    A,
    B,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct HalfTable {
    #[serde(with = "serde_bytes")]
    pub nonce: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub public_share: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub input_share: Vec<u8>,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Half {
    /// The ballot's commitments, canonical JSON: the bytes its digest is of.
    #[serde(with = "serde_bytes")]
    pub commitments: Vec<u8>,
    /// This aggregator's shares, in the plan's table order.
    pub tables: Vec<HalfTable>,
}
/// A selected ballot, and this aggregator's half of it if it holds one.
#[derive(Clone, Serialize, Deserialize)]
pub struct Ballot {
    pub stage: u64,
    pub digest: [u8; 32],
    pub half: Option<Half>,
}
/// A stage ballots were cast in: its beacon and its tally scheme, from its own entries on the record.
#[derive(Clone, Serialize, Deserialize)]
pub struct Stage {
    pub beacon: [u8; 32],
    pub tally: String,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Input {
    pub role: Role,
    pub manifest: u64,
    /// The plan's canonical JSON.
    pub plan: String,
    /// The stage, and every stage a ballot was cast in.
    pub stages: BTreeMap<u64, Stage>,
    /// In C_sel order: by digest, then stage.
    pub ballots: Vec<Ballot>,
    /// The other aggregator's verifier list.
    #[serde(with = "serde_bytes")]
    pub other: Vec<u8>,
}

struct Tab {
    id: String,
    vdaf: Histogram,
    agg: Vec<F>,
}
/// What a ballot's check takes from the stage it was cast in: the hash, and the verify key and context for each table.
struct StageKeys {
    hash: Hash,
    tables: Vec<([u8; 32], Vec<u8>)>,
}

/// The statement. Its journal is `AggregationJournal` of `src/proofs.ts`.
pub fn aggregation(input: &Input) -> Result<Vec<u8>> {
    let (plan, plan_hash) = Plan::read(&input.plan)?;
    let mut tabs = plan
        .tables
        .iter()
        .map(|t| {
            let n = plan.cells(t);
            Tab { id: t.id.clone(), vdaf: Histogram::new(n, chunk_length(n)), agg: vec![F::ZERO; n] }
        })
        .collect::<Vec<_>>();
    let keys = input.stages.iter().map(|(n, s)| Ok((*n, stage_keys(*n, s, &tabs)?))).collect::<Result<BTreeMap<u64, StageKeys>>>()?;

    let mut used = BTreeSet::from([input.manifest]);
    let mut csel = Sha256::new();
    csel.update(domain("csel"));
    let mut own = Sha256::new();
    own.update(domain(if input.role == Role::A { "verify-a" } else { "verify-b" }));
    let mut other = &input.other[..];
    let (mut valid, mut missing) = (0, 0);

    for (i, b) in input.ballots.iter().enumerate() {
        ensure(
            i == 0 || (input.ballots[i - 1].digest, input.ballots[i - 1].stage) < (b.digest, b.stage),
            "the selected ballots are out of order or repeat",
        )?;
        csel.update(if i == 0 { "[" } else { "," });
        csel.update(format!("{{\"ballot\":\"{}\",\"stage\":{}}}", hex(&b.digest), b.stage));
        used.insert(b.stage);
        let keys = keys.get(&b.stage).ok_or("a ballot's stage isn't given")?;

        let held = holding(input.role, &tabs, b)?;
        if matches!(held, Holding::Missing) {
            missing += 1;
        }
        let mine = match held {
            Holding::Ours(half) => verify_init(input.role, &tabs, keys, half),
            _ => None,
        };
        for j in 0..tabs.len() {
            match &mine {
                Some(m) => {
                    own.update([1]);
                    own.update(&m[j].encoded);
                }
                None => own.update([0]),
            }
        }
        // the other's entries are read whatever ours are, so the list is known to be exactly as long as it should be
        let mut theirs = Vec::with_capacity(tabs.len());
        for t in &tabs {
            theirs.push(take_entry(&mut other, t)?);
        }
        let (Some(mine), Some(half)) = (mine, &b.half) else { continue };
        let accepted = mine.iter().zip(theirs).zip(&tabs).zip(&half.tables).all(|(((m, o), t), h)| {
            let (Some(theirs), Ok(public)) = (o.and_then(|o| t.vdaf.verifier(o)), h.public_share[..].try_into()) else { return false };
            let ours = m.verifier();
            let (a, b) = if input.role == Role::A { (&ours, &theirs) } else { (&theirs, &ours) };
            t.vdaf.accepts(public, a, b)
        });
        if accepted {
            valid += 1;
            for (t, m) in tabs.iter_mut().zip(&mine) {
                t.agg.iter_mut().zip(&m.row).for_each(|(sum, x)| *sum = sum.add(*x));
            }
        }
    }
    csel.update(if input.ballots.is_empty() { "[]" } else { "]" });
    ensure(other.is_empty(), "the other aggregator's list is too long")?;
    ensure(input.stages.keys().copied().collect::<BTreeSet<_>>() == used, "a stage is missing, or nothing was cast in it")?;

    let (other_name, agg_name, role) = match input.role {
        Role::A => ("verify-b", "agg-a", "a"),
        Role::B => ("verify-a", "agg-b", "b"),
    };
    let journal = obj([
        ("agg", obj(tabs.iter().map(|t| (t.id.clone(), s(agg_hash(agg_name, &t.id, &write(&t.agg))))))),
        ("count", n(input.ballots.len())),
        ("csel", s(hex(&csel.finalize()))),
        ("manifest", n(input.manifest as usize)),
        ("missing", n(missing)),
        ("other", s(hex(&hash(other_name, &[&input.other])))),
        ("own", s(hex(&own.finalize()))),
        ("plan", s(plan_hash)),
        ("role", s(role)),
        ("stages", obj(input.stages.iter().map(|(k, x)| (k.to_string(), obj([("beacon", s(hex(&x.beacon))), ("tally", s(x.tally.clone()))]))))),
        ("statement", s("aggregation")),
        ("v", n(1)),
        ("valid", n(valid)),
    ]);
    Ok(journal.bytes())
}

/// SPEC.md 15.6: `SHA-256("devote-record/agg-a/v1" || 0x00 || t || 0x00 || encoded aggregate share)`.
pub(crate) fn agg_hash(name: &str, table: &str, encoded: &[u8]) -> String {
    hex(&hash(name, &[table.as_bytes(), &[0], encoded]))
}

fn stage_keys(stage: u64, Stage { beacon, tally }: &Stage, tabs: &[Tab]) -> Result<StageKeys> {
    let hash = Hash::of(tally).ok_or("a stage's tally scheme isn't known")?;
    let with = |name: &str, t: &Tab| [&domain(name)[..], stage.to_string().as_bytes(), &[0], t.id.as_bytes()].concat();
    let tables = tabs
        .iter()
        .map(|t| {
            let mut vk = [0u8; 32];
            Hkdf::<Sha256>::new(None, beacon).expand(&with("verify-key", t), &mut vk).expect("32 bytes is a valid length");
            (vk, with("tally", t))
        })
        .collect();
    Ok(StageKeys { hash, tables })
}

enum Holding<'a> {
    Ours(&'a Half),
    /// The phone's own fault, and provable: what the ballot commits to isn't one share of the right length per table.
    Malformed,
    /// The aggregator holds nothing that the ballot commits to. Its word: the journal counts these.
    Missing,
}

/// SPEC.md 15.3's checks of a half against the ballot's digest.
fn holding<'a>(role: Role, tabs: &[Tab], b: &'a Ballot) -> Result<Holding<'a>> {
    let Some(half) = &b.half else { return Ok(Holding::Missing) };
    // an honest prover always has these bytes: the digest is of them
    ensure(hash("ballot", &[&half.commitments]) == b.digest, "a half's commitments aren't the ballot's")?;
    let Some(committed) = shares_of(&half.commitments, role, tabs) else { return Ok(Holding::Malformed) };
    let name = if role == Role::A { "share-a" } else { "share-b" };
    let ours = half.tables.len() == tabs.len()
        && half.tables.iter().zip(&committed).all(|(h, c)| {
            // the hash runs the three together, so their lengths have to be right before it says anything
            h.nonce.len() == 16 && h.public_share.len() == 64 && hash(name, &[&h.nonce, &h.public_share, &h.input_share]) == **c
        });
    Ok(if ours { Holding::Ours(half) } else { Holding::Missing })
}

/// This role's hash for every table, or None when `shares` isn't exactly one commitment per table (15.3).
fn shares_of(commitments: &[u8], role: Role, tabs: &[Tab]) -> Option<Vec<Vec<u8>>> {
    let mut all: BTreeMap<String, BTreeMap<String, String>> = serde_json::from_slice(commitments).ok()?;
    let shares = all.remove("shares")?;
    if shares.len() != tabs.len() {
        return None;
    }
    tabs.iter()
        .map(|t| {
            let c = unhex(shares.get(&t.id)?).filter(|c| c.len() == 64)?;
            Some(if role == Role::A { c[..32].to_vec() } else { c[32..].to_vec() })
        })
        .collect()
}

/// verify_init for every table, or None when a share doesn't decode: then all the ballot's entries are 0x00.
fn verify_init(role: Role, tabs: &[Tab], keys: &StageKeys, half: &Half) -> Option<Vec<Mine>> {
    let id = if role == Role::A { 0 } else { 1 };
    tabs.iter()
        .zip(&keys.tables)
        .zip(&half.tables)
        .map(|((t, (vk, ctx)), h)| {
            t.vdaf.verify_init(keys.hash, id, vk, ctx, h.nonce[..].try_into().ok()?, h.public_share[..].try_into().ok()?, &h.input_share)
        })
        .collect()
}

/// The other list's next entry: its bytes, or None for 0x00.
fn take_entry<'a>(list: &mut &'a [u8], t: &Tab) -> Result<Option<&'a [u8]>> {
    let (flag, rest) = list.split_first().ok_or("the other aggregator's list is too short")?;
    let len = match flag {
        0 => 0,
        1 => t.vdaf.encoded_len(),
        _ => return Err("the other aggregator's list is malformed".into()),
    };
    ensure(rest.len() >= len, "the other aggregator's list is too short")?;
    let (entry, rest) = rest.split_at(len);
    *list = rest;
    Ok((*flag == 1).then_some(entry))
}
