//! One aggregator's half of the count (SPEC.md 15.5): over exactly the selected ballots, its verifier list, which ballots are
//! valid by both lists, and its sum of the valid ones.

use crate::json::{n, obj, s};
use crate::plan::Plan;
use crate::{domain, ensure, hash, hex, unhex, Result};
use hkdf::Hkdf;
use prio::codec::{Encode, ParameterizedDecode};
use prio::field::Field128;
use prio::vdaf::prio3::{Prio3Histogram, Prio3InputShare, Prio3PublicShare, Prio3VerifierShare, Prio3VerifyState};
use prio::vdaf::xof::{Xof, XofTurboShake128};
use prio::vdaf::{Aggregator, OutputShare, VerifyTransition};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    A,
    B,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct HalfTable {
    pub nonce: Vec<u8>,
    pub public_share: Vec<u8>,
    pub input_share: Vec<u8>,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Half {
    /// The ballot's commitments, canonical JSON: the bytes its digest is of.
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
#[derive(Clone, Serialize, Deserialize)]
pub struct Input {
    pub role: Role,
    pub manifest: u64,
    /// The plan's canonical JSON.
    pub plan: String,
    /// The beacon of the stage, and of every stage a ballot was cast in.
    pub beacons: BTreeMap<u64, [u8; 32]>,
    /// In C_sel order: by digest.
    pub ballots: Vec<Ballot>,
    /// The other aggregator's verifier list.
    pub other: Vec<u8>,
}

struct Tab {
    id: String,
    vdaf: Prio3Histogram,
    agg: Vec<Field128>,
}
/// A ballot's keys for one table: the verify key and the context, which only depend on the stage it was cast in.
type StageKeys = Vec<([u8; 32], Vec<u8>)>;

type Share = Prio3VerifierShare<Field128, 32>;
type State = Prio3VerifyState<Field128, 32>;

/// The statement. Its journal is `AggregationJournal` of `src/proofs.ts`.
pub fn aggregation(input: &Input) -> Result<Vec<u8>> {
    let (plan, plan_hash) = Plan::read(&input.plan)?;
    let mut tabs = plan
        .tables
        .iter()
        .map(|t| Ok(Tab { id: t.id.clone(), vdaf: plan.vdaf(t)?, agg: vec![Field128::from(0u128); plan.cells(t)] }))
        .collect::<Result<Vec<_>>>()?;
    let keys: BTreeMap<u64, StageKeys> = input.beacons.iter().map(|(stage, b)| (*stage, stage_keys(*stage, b, &tabs))).collect();

    let mut used = BTreeSet::from([input.manifest]);
    let mut csel = Sha256::new();
    csel.update(domain("csel"));
    let mut own = Sha256::new();
    own.update(domain(if input.role == Role::A { "verify-a" } else { "verify-b" }));
    let mut other = &input.other[..];
    let (mut valid, mut missing) = (0, 0);

    for (i, b) in input.ballots.iter().enumerate() {
        ensure(i == 0 || input.ballots[i - 1].digest < b.digest, "the selected ballots are out of order or repeat")?;
        csel.update(if i == 0 { "[" } else { "," });
        csel.update(format!("{{\"ballot\":\"{}\",\"stage\":{}}}", hex(&b.digest), b.stage));
        used.insert(b.stage);
        let keys = keys.get(&b.stage).ok_or("a ballot's stage has no beacon")?;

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
        let Some(mine) = mine else { continue };
        let accepted: Option<Vec<OutputShare<Field128>>> =
            mine.into_iter().zip(theirs).zip(&tabs).zip(keys).map(|(((m, o), t), (_, ctx))| accept(input.role, t, ctx, m, o?)).collect();
        if let Some(outs) = accepted {
            valid += 1;
            for (t, out) in tabs.iter_mut().zip(&outs) {
                for (sum, x) in t.agg.iter_mut().zip(out.as_ref()) {
                    *sum += *x;
                }
            }
        }
    }
    csel.update(if input.ballots.is_empty() { "[]" } else { "]" });
    ensure(other.is_empty(), "the other aggregator's list is too long")?;
    ensure(input.beacons.keys().copied().collect::<BTreeSet<_>>() == used, "a beacon is missing, or for a stage nothing was cast in")?;

    let (other_name, agg_name, role) = match input.role {
        Role::A => ("verify-b", "agg-a", "a"),
        Role::B => ("verify-a", "agg-b", "b"),
    };
    let journal = obj([
        ("agg", obj(tabs.iter().map(|t| (t.id.clone(), s(agg_hash(agg_name, &t.id, &encode_vec(&t.agg))))))),
        ("beacons", obj(input.beacons.iter().map(|(k, b)| (k.to_string(), s(hex(b)))))),
        ("count", n(input.ballots.len())),
        ("csel", s(hex(&csel.finalize()))),
        ("manifest", n(input.manifest as usize)),
        ("missing", n(missing)),
        ("other", s(hex(&hash(other_name, &[&input.other])))),
        ("own", s(hex(&own.finalize()))),
        ("plan", s(plan_hash)),
        ("role", s(role)),
        ("statement", s("aggregation")),
        ("v", n(1)),
        ("valid", n(valid)),
    ]);
    Ok(journal.bytes())
}

pub(crate) fn encode_vec(v: &[Field128]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 * v.len());
    for x in v {
        x.encode(&mut out).expect("a field element always encodes");
    }
    out
}

/// SPEC.md 15.6: `SHA-256("devote-record/agg-a/v1" || 0x00 || t || 0x00 || encoded aggregate share)`.
pub(crate) fn agg_hash(name: &str, table: &str, encoded: &[u8]) -> String {
    hex(&hash(name, &[table.as_bytes(), &[0], encoded]))
}

fn stage_keys(stage: u64, beacon: &[u8; 32], tabs: &[Tab]) -> StageKeys {
    let with = |name: &str, t: &Tab| [&domain(name)[..], stage.to_string().as_bytes(), &[0], t.id.as_bytes()].concat();
    tabs.iter()
        .map(|t| {
            let mut vk = [0u8; 32];
            Hkdf::<Sha256>::new(None, beacon).expand(&with("verify-key", t), &mut vk).expect("32 bytes is a valid length");
            (vk, with("tally", t))
        })
        .collect()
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

struct Mine {
    state: State,
    share: Share,
    encoded: Vec<u8>,
    public_share: Vec<u8>,
}

/// verify_init for every table, or None when a share doesn't decode: then all the ballot's entries are 0x00.
fn verify_init(role: Role, tabs: &[Tab], keys: &StageKeys, half: &Half) -> Option<Vec<Mine>> {
    let id = if role == Role::A { 0 } else { 1 };
    tabs.iter()
        .zip(keys)
        .zip(&half.tables)
        .map(|((t, (vk, ctx)), h)| {
            let nonce: &[u8; 16] = h.nonce.as_slice().try_into().ok()?;
            let public = Prio3PublicShare::get_decoded_with_param(&t.vdaf, &h.public_share).ok()?;
            let input = Prio3InputShare::get_decoded_with_param(&(&t.vdaf, id), &h.input_share).ok()?;
            let (state, share) = t.vdaf.verify_init(vk, ctx, id, &(), nonce, &public, &input).ok()?;
            let encoded = share.get_encoded().ok()?;
            Some(Mine { state, share, encoded, public_share: h.public_share.clone() })
        })
        .collect()
}

/// The other list's next entry: its bytes, or None for 0x00.
fn take_entry<'a>(list: &mut &'a [u8], t: &Tab) -> Result<Option<&'a [u8]>> {
    let (flag, rest) = list.split_first().ok_or("the other aggregator's list is too short")?;
    let len = match flag {
        0 => 0,
        1 => 16 * t.vdaf.verifier_len() + 32,
        _ => return Err("the other aggregator's list is malformed".into()),
    };
    ensure(rest.len() >= len, "the other aggregator's list is too short")?;
    let (entry, rest) = rest.split_at(len);
    *list = rest;
    Ok((*flag == 1).then_some(entry))
}

/// Whether both aggregators accept (15.5), which each can tell alone: the proof check passes over both verifier shares, and each
/// one's corrected joint randomness seed is the verifier message. Returns our output share.
fn accept(role: Role, t: &Tab, ctx: &[u8], mine: Mine, theirs: &[u8]) -> Option<OutputShare<Field128>> {
    let other = Share::get_decoded_with_param(&mine.state, theirs).ok()?;
    let their_part = &theirs[theirs.len() - 32..];
    let shares = if role == Role::A { [mine.share, other] } else { [other, mine.share] };
    let message = t.vdaf.verifier_shares_to_message(ctx, &(), shares).ok()?;
    let theirs_at = if role == Role::A { 32 } else { 0 };
    // their view: the public share, with their own part in place of the one it gives for them
    let mut parts = mine.public_share;
    parts[theirs_at..theirs_at + 32].copy_from_slice(their_part);
    if joint_rand_seed(ctx, &parts).as_slice() != message.get_encoded().ok()?.as_slice() {
        return None;
    }
    match t.vdaf.verify_next(ctx, mine.state, message).ok()? {
        VerifyTransition::Finish(out) => Some(out),
        VerifyTransition::Continue(..) => None,
    }
}

/// The draft's joint_rand_seed (7.2.6) over the encoded parts: usage 6 of algorithm 4 (Prio3Histogram), version 18.
fn joint_rand_seed(ctx: &[u8], parts: &[u8]) -> Vec<u8> {
    let mut x = XofTurboShake128::init(&[0; 32], &[&[18, 0, 0, 0, 0, 4, 0, 6], ctx]);
    x.update(parts);
    x.into_seed().as_ref().to_vec()
}
