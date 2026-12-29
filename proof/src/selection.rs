//! Which ballots count in one stage (SPEC.md 15.12): the registry's log replayed with the stage's ballots, the selected list, and
//! the `received` tree over everything that came in. What A knows and nobody else may (labels, devices, who sent what) stays in the
//! proof: the journal has only what the record publishes, and hashes of the state the next proof starts from.

use crate::json::{n, obj, s, Json};
use crate::rlog::{self, Chain, Entry};
use crate::rules::{Account, Bill, Clock, Env, Event, Id, Outcome, Pending, Queued, Set, Settings, Times, Via, Who, NONE, OWN};
use crate::standing::{Lane, Lanes, Part, Placed, Public, SignedSet};
use crate::{b64u, domain, ensure, hash, hex, Result};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::{Deref, DerefMut};

/// A P-256 SubjectPublicKeyInfo up to its uncompressed point, the only encoding a ballot's half may have (15.9).
const SPKI: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
    0x42, 0x00,
];

/// A ballot A linked: it named a label of the log and was signed by a device that is or was its voting device.
#[derive(Clone, Serialize, Deserialize)]
pub struct Cast {
    /// When Intake says it arrived (ms).
    pub at: u64,
    pub label: String,
    pub epoch: u32,
    pub seq: u32,
    /// Its digest (14.2).
    pub digest: [u8; 32],
    /// The voting key: an uncompressed point.
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
    /// The voting key's signature over the label, epoch, sequence, stage and digest (15.9).
    #[serde(with = "serde_bytes")]
    pub sig: Vec<u8>,
}
/// What only the voter can check of its leaf: a wrong chain key or sealed view shows in its own check.
#[derive(Clone, Serialize, Deserialize)]
pub struct Leaf {
    pub label: String,
    pub chain_key: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub sealed: Vec<u8>,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Input {
    pub manifest: u64,
    /// The bill, as the registry's log names it: its manifests' `billKey`.
    pub bill: String,
    pub beacon: [u8; 32],
    /// Keeps the hash of the state from confirming a guess at it.
    pub salt: [u8; 32],
    /// The accounts to start from, as an earlier proof left them; empty at the log's start and before a restatement.
    #[serde(with = "serde_bytes")]
    pub accounts: Vec<u8>,
    /// To start at the log's restatement (15.14): the published head to come to it from, by its place and its hash.
    pub restated: Option<(u64, [u8; 32])>,
    /// The bill's carried ballots, as the proof of its last stage left them; empty for its first.
    #[serde(with = "serde_bytes")]
    pub carried: Vec<u8>,
    /// The log from there to a published head at or after the stage's close.
    pub log: Vec<Entry>,
    /// The entries whose hashes the record publishes as `registry` heads (section 19).
    pub published: Vec<u64>,
    /// In order of arrival, then digest.
    pub ballots: Vec<Cast>,
    /// One for each label that sent a ballot.
    pub leaves: Vec<Leaf>,
    /// The seeds of the padding leaves (14.3).
    pub padding: Vec<[u8; 32]>,
    /// Every label's instructions, as an earlier proof left them; empty if no stage that takes them had opened by then.
    #[serde(with = "serde_bytes")]
    pub lanes: Vec<u8>,
    /// Needed once a stage that takes instructions has opened, whether or not this is one: they apply until they are replaced.
    pub delegation: Option<Delegation>,
}
/// The instructions that came between the state the proof starts from and the stage's close, and the ones the stage carried.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Delegation {
    pub sets: Vec<SignedSet>,
    /// In order of arrival, then digest.
    pub parts: Vec<Part>,
    /// Only for a `standing-v1` stage.
    pub stage: Option<Standing>,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Standing {
    pub public: Public,
    /// The delegation tree's leaves and padding (17.6), as the ballots' above.
    pub leaves: Vec<Leaf>,
    pub padding: Vec<[u8; 32]>,
}

/// The journal, and the state the next proofs start from.
pub struct Done {
    pub journal: Vec<u8>,
    pub accounts: Vec<u8>,
    pub carried: Vec<u8>,
    /// Empty if the proof read no instructions.
    pub lanes: Vec<u8>,
}

/// One label as the registry's log leaves it.
#[derive(Clone, Serialize, Deserialize)]
struct Label {
    name: String,
    /// The devices, sessions and accounts its state names. `Id`s 0 and 1 are "none" and its own account.
    names: Vec<String>,
    /// Every device that has been its voting device.
    voting: Set,
    /// Its devices as its last tick had them: whether somebody else could have used the key, and which are the person's.
    facts: Option<(bool, Set)>,
    account: Kept,
}
/// An account, and the first tick that may change it. Reaching into it to change anything forgets that, so its next tick is run.
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
struct Kept {
    account: Account,
    #[serde(skip)]
    quiet_until: i64,
}
impl From<Account> for Kept {
    fn from(account: Account) -> Kept {
        Kept { account, quiet_until: i64::MIN }
    }
}
impl Deref for Kept {
    type Target = Account;
    fn deref(&self) -> &Account {
        &self.account
    }
}
impl DerefMut for Kept {
    fn deref_mut(&mut self) -> &mut Account {
        self.quiet_until = i64::MIN;
        &mut self.account
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct State {
    salt: [u8; 32],
    chain: Chain,
    /// The last published head passed.
    published: [u8; 32],
    /// The registry's hour.
    now: i64,
    bills: Vec<String>,
    labels: Vec<Label>,
    /// An account nobody has, in every bill the log opened: how a stage closes while no label is enrolled.
    clock: Account,
}
#[derive(Clone, Serialize, Deserialize)]
struct Carried {
    bill: String,
    /// Label (its place in the state), the stage the ballot was cast in, its digest, and the hour it was cast.
    ballots: Vec<(u32, u64, [u8; 32], i64)>,
    /// The instructions already in the bill's next stage.
    placed: Vec<Placed>,
}

fn place(names: &mut Vec<String>, name: &str) -> usize {
    names.iter().position(|x| x == name).unwrap_or_else(|| {
        names.push(name.into());
        names.len() - 1
    })
}
impl Label {
    fn id(&mut self, name: &str) -> Id {
        match name {
            "none" => NONE,
            "A" => OWN,
            _ => place(&mut self.names, name) as Id + 2,
        }
    }
    fn ids(&mut self, names: &[Cow<str>]) -> Set {
        Set::of(names.iter().map(|x| self.id(x)))
    }
    fn queued(&mut self, q: &WireQueued) -> Queued {
        Queued { who: self.id(&q.who), left: q.left }
    }
    fn times(&mut self, times: &BTreeMap<Cow<str>, i64>) -> Times {
        Times::of(times.iter().map(|(d, t)| (self.id(d), *t)))
    }
    fn who(&mut self, w: &WireWho) -> Who {
        Who {
            id: self.id(&w.id),
            vd: w.vd,
            vd_cancel: w.vd_cancel,
            trusted: w.trusted,
            pw: w.pw,
            pw_a: w.pw_a,
            face: w.face,
            t2: w.t2,
            reviewers: w.reviewers_side,
            own: self.ids(&w.own),
        }
    }
    fn note_voting(&mut self) {
        if self.account.vd != NONE {
            self.voting.add(self.account.vd);
        }
    }
    /// Leaves only the names still used, in the order they were in.
    fn compact(&mut self) {
        let mut used = BTreeSet::new();
        let (facts, voting) = (&mut self.facts, &mut self.voting);
        self.account.each_name(&mut |x| _ = used.insert(*x));
        used.extend(voting.as_slice().iter().chain(facts.iter().flat_map(|f| f.1.as_slice())));
        used.retain(|x| *x > OWN);
        let to: BTreeMap<Id, Id> = used.iter().zip(2..).map(|(x, i)| (*x, i)).collect();
        let rename = |x: Id| to.get(&x).copied().unwrap_or(x);
        self.account.each_name(&mut |x| *x = rename(*x));
        *voting = Set::of(voting.as_slice().iter().map(|x| rename(*x)));
        if let Some(f) = facts {
            f.1 = Set::of(f.1.as_slice().iter().map(|x| rename(*x)));
        }
        self.names = used.iter().map(|x| core::mem::take(&mut self.names[*x as usize - 2])).collect();
    }
}

// ---- the log's entries, as the registry writes them ----

#[derive(Deserialize)]
struct Kind<'a> {
    #[serde(borrow)]
    k: Cow<'a, str>,
    at: u64,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireWho<'a> {
    #[serde(borrow)]
    id: Cow<'a, str>,
    vd: bool,
    vd_cancel: bool,
    trusted: bool,
    pw: bool,
    pw_a: bool,
    face: bool,
    t2: bool,
    #[serde(rename = "email")]
    _email: bool,
    reviewers_side: bool,
    #[serde(borrow)]
    own: Vec<Cow<'a, str>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireVia<'a> {
    chip: Option<bool>,
    #[serde(borrow)]
    device: Option<Cow<'a, str>>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireEvent<'a> {
    #[serde(borrow)]
    t: Cow<'a, str>,
    #[serde(borrow)]
    who: Option<WireWho<'a>>,
    #[serde(borrow)]
    bill: Option<Cow<'a, str>>,
    #[serde(borrow)]
    via: Option<WireVia<'a>>,
    #[serde(borrow)]
    to: Option<Cow<'a, str>>,
    #[serde(borrow)]
    device: Option<Cow<'a, str>>,
    #[serde(borrow)]
    from: Option<Cow<'a, str>>,
    tier: Option<u8>,
    face: Option<bool>,
    chip: Option<bool>,
    h: Option<i64>,
    identity_move: Option<bool>,
    len: Option<i64>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Later {
    gap: i64,
    len: i64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireClock {
    start: i64,
    len: i64,
    ex: i64,
    stage: usize,
    later: Vec<Later>,
    rb: i64,
    nores: bool,
    #[serde(default)]
    more: bool,
    #[serde(default)]
    waiting: bool,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireFacts<'a> {
    #[serde(rename = "oldKeyPC")]
    old_key_pc: bool,
    #[serde(borrow)]
    person_devs: Vec<Cow<'a, str>>,
}
/// The members of every entry a replay reads. Each kind needs its own; one nobody expects may mean something, so it stops the proof.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Said<'a> {
    #[serde(borrow, rename = "k")]
    _k: Cow<'a, str>,
    #[serde(rename = "at")]
    _at: u64,
    now: i64,
    #[serde(borrow)]
    label: Option<Cow<'a, str>>,
    #[serde(borrow)]
    vd: Option<Cow<'a, str>>,
    #[serde(borrow)]
    bills: Option<BTreeMap<Cow<'a, str>, WireClock>>,
    #[serde(borrow)]
    bill: Option<Cow<'a, str>>,
    start: Option<i64>,
    len: Option<i64>,
    gap: Option<i64>,
    #[serde(default)]
    later: Vec<Later>,
    #[serde(default)]
    more: bool,
    #[serde(borrow)]
    event: Option<WireEvent<'a>>,
    down: Option<bool>,
    #[serde(borrow)]
    facts: Option<BTreeMap<Cow<'a, str>, WireFacts<'a>>>,
}
/// The entry a restatement starts with. The accounts come right behind it, one entry each.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Restate<'a> {
    #[serde(borrow, rename = "k")]
    _k: Cow<'a, str>,
    #[serde(rename = "at")]
    _at: u64,
    now: i64,
    labels: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Restated<'a> {
    #[serde(borrow, rename = "k")]
    _k: Cow<'a, str>,
    #[serde(rename = "at")]
    _at: u64,
    now: i64,
    #[serde(borrow)]
    label: Cow<'a, str>,
    #[serde(borrow)]
    state: WireAccount<'a>,
    #[serde(borrow)]
    facts: Option<WireFacts<'a>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireQueued<'a> {
    #[serde(borrow)]
    who: Cow<'a, str>,
    left: i64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePending<'a> {
    tier: u8,
    #[serde(borrow)]
    who: Cow<'a, str>,
    #[serde(borrow)]
    nd: Cow<'a, str>,
    left: i64,
    rt: i64,
    id: bool,
    gd: bool,
    esc: bool,
    #[serde(borrow)]
    hb: Vec<Cow<'a, str>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireBill<'a> {
    #[serde(borrow)]
    id: Cow<'a, str>,
    start: i64,
    len: i64,
    ex: i64,
    stage: usize,
    later: Vec<Later>,
    more: bool,
    waiting: bool,
    rb: i64,
    nores: bool,
    killed: bool,
    tko: bool,
    #[serde(borrow)]
    qkill: WireQueued<'a>,
    qkb: bool,
    #[serde(borrow)]
    snap: Vec<Cow<'a, str>>,
    hold: bool,
}
/// An account as the registry has it: everything but what a ballot or an instruction wrote.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireAccount<'a> {
    #[serde(borrow)]
    vd: Cow<'a, str>,
    epoch: i64,
    self_susp: bool,
    #[serde(borrow)]
    pending: Option<WirePending<'a>>,
    rec90: i64,
    #[serde(borrow)]
    acct: Cow<'a, str>,
    a_gone: bool,
    #[serde(borrow)]
    close_q: WireQueued<'a>,
    close_due: bool,
    #[serde(borrow)]
    trusted: Vec<Cow<'a, str>>,
    #[serde(borrow)]
    approved: Vec<Cow<'a, str>>,
    #[serde(borrow)]
    unbl: Vec<Cow<'a, str>>,
    #[serde(borrow)]
    rem: Vec<Cow<'a, str>>,
    rem_left: i64,
    #[serde(borrow)]
    kept: Vec<Cow<'a, str>>,
    coerce: u8,
    #[serde(borrow)]
    hrel: Cow<'a, str>,
    hblk: bool,
    #[serde(rename = "hrT")]
    hr_t: i64,
    #[serde(borrow)]
    apk: Vec<Cow<'a, str>>,
    #[serde(borrow)]
    apt: BTreeMap<Cow<'a, str>, i64>,
    #[serde(borrow)]
    pt: BTreeMap<Cow<'a, str>, i64>,
    r9t: i64,
    ct: i64,
    cdue: i64,
    #[serde(borrow)]
    bills: Vec<WireBill<'a>>,
}
impl WireAccount<'_> {
    fn read(&self, l: &mut Label, bills: &mut Vec<String>) -> Result<Account> {
        let pending = match &self.pending {
            None => Pending::default(),
            Some(p) => {
                ensure((1..=3).contains(&p.tier), "a restated recovery of no tier")?;
                Pending {
                    tier: p.tier,
                    who: l.id(&p.who),
                    nd: l.id(&p.nd),
                    left: p.left,
                    rt: p.rt,
                    id: p.id,
                    gd: p.gd,
                    esc: p.esc,
                    hb: p.hb.iter().map(|b| place(bills, b) as Id + 1).collect(),
                }
            }
        };
        ensure(self.coerce <= 2, "a restated account in no coercion mode")?;
        let mut a = Account {
            epoch: self.epoch,
            suspended: self.self_susp,
            pending,
            rec90: self.rec90,
            acct: l.id(&self.acct),
            gone: self.a_gone,
            close_q: l.queued(&self.close_q),
            close_due: self.close_due,
            trusted: l.ids(&self.trusted),
            approved: l.ids(&self.approved),
            unbl: l.ids(&self.unbl),
            rem: l.ids(&self.rem),
            rem_left: self.rem_left,
            kept: l.ids(&self.kept),
            coerce: self.coerce,
            hrel: l.id(&self.hrel),
            hblk: self.hblk,
            hr_t: self.hr_t,
            apk: l.ids(&self.apk),
            apt: l.times(&self.apt),
            pt: l.times(&self.pt),
            r9t: self.r9t,
            ct: self.ct,
            cdue: self.cdue,
            ..Account::new(l.id(&self.vd))
        };
        for b in &self.bills {
            let id = place(bills, &b.id) as Id + 1;
            ensure(b.stage >= 1 && a.bill(id).is_none(), "a restated bill in no stage, or twice")?;
            a.bills.push(Bill {
                id,
                start: b.start,
                len: b.len,
                ex: b.ex,
                stage: b.stage,
                later: pairs(&b.later),
                more: b.more,
                waiting: b.waiting,
                rb: b.rb,
                nores: b.nores,
                killed: b.killed,
                outranks: b.tko,
                qkill: l.queued(&b.qkill),
                qkb: b.qkb,
                snap: l.ids(&b.snap),
                hold: b.hold,
                cc: NONE,
                cct: -1,
                ..Bill::default()
            });
        }
        Ok(a)
    }
}

fn need<T>(x: Option<T>, what: &str) -> Result<T> {
    x.ok_or_else(|| format!("a log entry has no {what}"))
}
fn parse<'a, T: Deserialize<'a>>(json: &'a str) -> Result<T> {
    serde_json::from_str(json).map_err(|e| format!("a log entry isn't what the registry writes: {e}"))
}
fn pairs(later: &[Later]) -> Vec<(i64, i64)> {
    later.iter().map(|x| (x.gap, x.len)).collect()
}

fn event(l: &mut Label, bills: &mut Vec<String>, e: &WireEvent) -> Result<Event> {
    fn some<T>(x: Option<T>) -> Result<T> {
        need(x, "whole event")
    }
    let who = |l: &mut Label| some(e.who.as_ref()).map(|w| l.who(w));
    let bill = |bills: &mut Vec<String>| some(e.bill.as_ref()).map(|b| place(bills, b) as Id + 1);
    Ok(match &*e.t {
        "queueKill" => Event::QueueKill { bill: bill(bills)?, who: who(l)? },
        "cancelQueuedKill" => Event::CancelQueuedKill { bill: bill(bills)?, who: who(l)? },
        "kill" => Event::Kill {
            bill: bill(bills)?,
            via: match some(e.via.as_ref())? {
                WireVia { chip: Some(true), device: None } => Via::Chip,
                WireVia { chip: None, device: Some(d) } => Via::Device(l.id(d)),
                _ => return Err("a kill came neither by chip nor from a device".into()),
            },
        },
        "move" => Event::Move { who: who(l)?, to: l.id(some(e.to.as_ref())?) },
        "recover" => Event::Recover {
            who: who(l)?,
            tier: some(e.tier.filter(|t| (1..=3).contains(t)))?,
            to: l.id(some(e.to.as_ref())?),
            face: some(e.face)?,
            chip: some(e.chip)?,
            h: some(e.h)?,
            id: e.identity_move.unwrap_or(false),
        },
        "cancelRecovery" => Event::CancelRecovery { who: who(l)? },
        "review" => Event::Review { who: who(l)? },
        "changePassword" => Event::ChangePassword { who: who(l)? },
        "approve" => Event::Approve { who: who(l)?, device: l.id(some(e.device.as_ref())?), face: some(e.face)? },
        "cancelAgeing" => Event::CancelAgeing { who: who(l)?, face: some(e.face)? },
        "remove" => Event::Remove {
            who: who(l)?,
            from_vd: match &**some(e.from.as_ref())? {
                "vd" => true,
                "trusted" => false,
                _ => return Err("a removal from neither the voting device nor a trusted one".into()),
            },
        },
        "suspend" => Event::Suspend { who: who(l)? },
        "reverify" => Event::Reverify { who: who(l)?, face: some(e.face)?, chip: some(e.chip)? },
        "close" => Event::Close { who: who(l)? },
        "cancelClose" => Event::CancelClose { who: who(l)? },
        "coerce" => Event::Coerce { who: who(l)?, len: some(e.len)? },
        "coerceEnd" => Event::CoerceEnd { who: who(l)? },
        "blockHistory" => Event::BlockHistory { who: who(l)? },
        // the registry never sees a ballot, an instruction or the shield
        other => return Err(format!("an event the registry doesn't take: {other}")),
    })
}

// ---- the replay ----

/// A link of a label's chain (14.2).
struct Link {
    epoch: u32,
    seq: u32,
    digest: [u8; 32],
    late: bool,
    coerced: bool,
}
/// How the stage closed.
struct Close {
    stage: usize,
    start: i64,
    len: i64,
    held: i64,
    flooded: bool,
    eligible: usize,
    /// Places in `Replay::cast`.
    counted: Vec<Id>,
    /// The parts selected for the labels whose instruction decides, from what had arrived by then: digest and carrier.
    followed: Vec<([u8; 32], u64)>,
}
/// What arrives: a ballot or a part, by its place in the input.
#[derive(Clone, Copy)]
enum Arrival {
    Ballot(usize),
    Part(usize),
}
/// How far a proof that starts at a restatement has come.
#[derive(Clone, Copy, PartialEq)]
enum Start {
    /// Before it: the entries only lead up to it.
    Before,
    /// This many accounts are still to come.
    Accounts(usize),
    Done,
}
struct Replay<'a> {
    input: &'a Input,
    begun: Start,
    /// The registry's hour in the restatement it started at.
    restated: Option<i64>,
    cfg: Settings,
    st: State,
    by_name: BTreeMap<String, usize>,
    bill: Id,
    /// Hours before the stage's last that T fell.
    cut: i64,
    /// The ballots the rules may name, by `Id` from 1: the carried ones, then this stage's.
    cast: Vec<(u64, [u8; 32])>,
    carried: usize,
    /// The highest (epoch, sequence) applied, per label.
    last: BTreeMap<usize, (u32, u32)>,
    links: BTreeMap<usize, Vec<Link>>,
    /// Labels in the order their first ballot was linked.
    order: Vec<usize>,
    /// Ballots that came before the log opened the stage.
    early: Vec<usize>,
    close: Option<Close>,
    /// Every label's instructions, if the proof reads them.
    lanes: Option<Vec<Lane>>,
    /// The stage takes instructions.
    standing: bool,
}

/// The device a voting key is, if it is or was the label's voting device.
fn voted_with(l: &Label, key: &[u8]) -> Option<Id> {
    let device = b64u(&Sha256::new().chain_update(SPKI).chain_update(key).finalize());
    l.names.iter().position(|d| *d == device).map(|d| d as Id + 2).filter(|d| l.voting.has(*d))
}

impl Replay<'_> {
    fn label(&self, name: &str) -> Result<usize> {
        self.by_name.get(name).copied().ok_or_else(|| "a label the log never enrolled".into())
    }
    /// The stage's real cutoff, on the account's copy of its clock.
    fn mark(&mut self, l: usize) {
        let (id, cut) = (self.bill, self.cut);
        if let Some(b) = self.st.labels[l].account.bills.iter_mut().find(|b| b.id == id) {
            if b.dts.len() != b.stage {
                b.dts = vec![0; b.stage];
            }
            b.dts[b.stage - 1] = cut;
        }
    }

    /// Reads towards the restatement and through it.
    fn begin(&mut self, kind: &str, at: u64, json: &str) -> Result<()> {
        match (self.begun, kind) {
            (Start::Before, "restate") => {
                let e: Restate = parse(json)?;
                // what an instruction from before did to its account isn't in the accounts, and nobody would see it left out
                let early = self.input.delegation.as_ref().and_then(|d| d.parts.first());
                ensure(early.is_none_or(|p| p.at >= at), "an instruction from before the restatement")?;
                self.st.now = e.now;
                self.restated = Some(e.now);
                self.begun = if e.labels == 0 { Start::Done } else { Start::Accounts(e.labels) };
            }
            (Start::Before, _) => {}
            (Start::Accounts(left), "account") => {
                let e: Restated = parse(json)?;
                ensure(e.now == self.st.now, "an account restated in another hour")?;
                ensure(!self.by_name.contains_key(&*e.label), "an account restated twice")?;
                let mut l =
                    Label { name: e.label.to_string(), names: vec![], voting: Set::default(), facts: None, account: Account::new(NONE).into() };
                l.account = e.state.read(&mut l, &mut self.st.bills)?.into();
                l.facts = e.facts.map(|f| (f.old_key_pc, l.ids(&f.person_devs)));
                // the devices that voted before this one aren't known, so a bill that some may have voted on can't be proven
                ensure(l.account.bill(self.bill).is_none_or(|b| b.stage == 1 && b.start > e.now), "the bill opened before the restatement")?;
                l.note_voting();
                self.by_name.insert(l.name.clone(), self.st.labels.len());
                self.st.labels.push(l);
                self.begun = if left == 1 { Start::Done } else { Start::Accounts(left - 1) };
            }
            _ => return Err("the restatement breaks off".into()),
        }
        Ok(())
    }

    fn apply(&mut self, kind: &str, json: &str) -> Result<()> {
        match kind {
            "enrol" | "stage" | "announce" | "end" | "step" | "tick" => {}
            // notes for the reviewers' trail, which change no account; their hour still counts
            "document" | "review" => {
                #[derive(Deserialize)]
                struct Note {
                    now: i64,
                }
                self.st.now = parse::<Note>(json)?.now;
                return Ok(());
            }
            other => return Err(format!("an entry this replay doesn't know: {other}")),
        }
        let e: Said = parse(json)?;
        self.st.now = e.now;
        let now = e.now;
        match kind {
            "enrol" => {
                let name = need(e.label, "label")?;
                let known = self.by_name.get(&*name).copied();
                // a label that enrols again starts again; a ballot from its old device is still known for what it is
                let mut l = match known {
                    Some(i) => self.st.labels[i].clone(),
                    None => Label { name: name.to_string(), names: vec![], voting: Set::default(), facts: None, account: Account::new(NONE).into() },
                };
                l.account = Account::new(l.id(&need(e.vd, "device")?)).into();
                for (id, c) in need(e.bills, "bills")? {
                    let id = place(&mut self.st.bills, &id) as Id + 1;
                    let later = pairs(&c.later);
                    ensure(c.stage >= 1, "a bill in no stage")?;
                    let clock = Clock {
                        start: c.start,
                        len: c.len,
                        ex: c.ex,
                        stage: c.stage,
                        later,
                        rb: c.rb,
                        nores: c.nores,
                        more: c.more,
                        waiting: c.waiting,
                    };
                    l.account.join(id, clock, vec![], now);
                }
                l.note_voting();
                let at = match known {
                    Some(i) => {
                        self.st.labels[i] = l;
                        i
                    }
                    None => {
                        self.st.labels.push(l);
                        self.by_name.insert(name.to_string(), self.st.labels.len() - 1);
                        self.st.labels.len() - 1
                    }
                };
                self.mark(at);
            }
            "stage" => {
                let id = place(&mut self.st.bills, &need(e.bill, "bill")?) as Id + 1;
                let (start, len) = (need(e.start, "start")?, need(e.len, "length")?);
                let clock = || Clock { start, len, stage: 1, later: pairs(&e.later), more: e.more, ..Clock::default() };
                self.st.clock.join(id, clock(), vec![], now);
                for l in &mut self.st.labels {
                    l.account.join(id, clock(), vec![], now);
                }
                self.mark_all(id);
            }
            "announce" => {
                let id = place(&mut self.st.bills, &need(e.bill, "bill")?) as Id + 1;
                let (gap, len) = (need(e.gap, "gap")?, need(e.len, "length")?);
                // a bill from before the restatement the proof starts at isn't on the clock
                let known = self.st.clock.bill(id).is_some();
                ensure(!known || self.st.clock.announce(id, gap, len, now, e.more), "the log announces a stage its bill can't take")?;
                for l in &mut self.st.labels {
                    ensure(l.account.announce(id, gap, len, now, e.more), "the log announces a stage its bill can't take")?;
                }
                self.mark_all(id);
            }
            "end" => {
                let id = place(&mut self.st.bills, &need(e.bill, "bill")?) as Id + 1;
                let known = self.st.clock.bill(id).is_some();
                ensure(!known || self.st.clock.end(id), "the log ends a bill that can't end")?;
                for l in &mut self.st.labels {
                    ensure(l.account.end(id), "the log ends a bill that can't end")?;
                }
            }
            "step" => {
                let i = self.label(&need(e.label, "label")?)?;
                let l = &mut self.st.labels[i];
                let ev = event(l, &mut self.st.bills, &need(e.event, "event")?)?;
                ensure(l.account.step(&self.cfg, now, &ev), "the log takes an event its account refuses")?;
                l.note_voting();
            }
            _ => {
                for (name, f) in need(e.facts, "facts")? {
                    let i = self.label(&name)?;
                    let l = &mut self.st.labels[i];
                    l.facts = Some((f.old_key_pc, l.ids(&f.person_devs)));
                }
                self.tick(now, need(e.down, "word on whether it was down")?)?;
                self.st.now = now + 1;
            }
        }
        Ok(())
    }

    fn mark_all(&mut self, bill: Id) {
        if bill == self.bill {
            (0..self.st.labels.len()).for_each(|l| self.mark(l));
        }
    }

    /// The clock's tick. Its stage closing counts only while nobody is enrolled; otherwise the labels' own do.
    fn tick_clock(&mut self, now: i64, down: bool) {
        let clock = &mut self.st.clock;
        let was = clock.bill(self.bill).map(|b| (b.stage, b.start, b.len, b.ex));
        clock.sweep(&self.cfg, now, &Env { old_key_pc: false, person_devs: Set::default(), resolve: None }, down);
        clock.drop_closed(now);
        for b in &mut clock.bills {
            let Some(outcome) = b.res.pop() else { continue };
            b.res.clear();
            if b.id == self.bill && self.st.labels.is_empty() && self.close.is_none() {
                let (stage, start, len, held) = was.expect("a bill that closed was there");
                let flooded = matches!(outcome, Outcome::NoResult);
                self.close = Some(Close { stage, start, len, held, flooded, eligible: 0, counted: vec![], followed: vec![] });
            }
        }
    }

    fn tick(&mut self, now: i64, down: bool) -> Result<()> {
        self.tick_clock(now, down);
        for i in 0..self.st.labels.len() {
            let l = &mut self.st.labels[i];
            if !down && now < l.account.quiet_until {
                continue;
            }
            let was = l.account.bill(self.bill).map(|b| (b.stage, b.start, b.len, b.ex));
            let (old_key_pc, person_devs) = l.facts.clone().ok_or("the log ticks a label before saying what devices it has")?;
            l.account.sweep(&self.cfg, now, &Env { old_key_pc, person_devs, resolve: None }, down);
            l.account.drop_closed(now);
            l.note_voting();
            for b in &mut l.account.bills {
                let Some(outcome) = b.res.pop() else { continue };
                b.res.clear();
                if b.id != self.bill {
                    continue;
                }
                let (stage, start, len, held) = was.expect("a bill that closed was there");
                let c = self.close.get_or_insert(Close { stage, start, len, held, flooded: false, eligible: 0, counted: vec![], followed: vec![] });
                ensure((c.stage, c.start, c.len, c.held) == (stage, start, len, held), "the stage closed at two clocks")?;
                c.eligible += 1;
                match outcome {
                    Outcome::None => {}
                    Outcome::NoResult => c.flooded = true,
                    Outcome::Ballot(b) => c.counted.push(b),
                    Outcome::Unresolved(f) => {
                        let stage = self.input.delegation.as_ref().and_then(|d| d.stage.as_ref());
                        let (lanes, x) = self.lanes.as_ref().zip(stage).ok_or("an instruction decided a stage without delegation")?;
                        c.followed.extend(lanes[i].select(f, &x.public).map(|(stage, digest)| (digest, stage)));
                    }
                }
            }
            // where a stage follows at once, its cutoff isn't this one: the next proof's
            if self.close.is_none() {
                self.mark(i);
            }
            let kept = &mut self.st.labels[i].account;
            kept.quiet_until = kept.account.quiet_until(&self.cfg, now);
        }
        Ok(())
    }

    /// Casts a ballot, or links it as received and no more. One that came before the log opened its stage waits for that.
    fn ballot(&mut self, i: usize) -> Result<()> {
        let x = &self.input.ballots[i];
        let at = self.label(&x.label)?;
        let now = self.st.now;
        let l = &mut self.st.labels[at];
        let device = voted_with(l, &x.key).ok_or("a ballot from a device that never voted for its label")?;
        let bill = l.account.bill(self.bill);
        let closed = self.close.is_some();
        if !closed && bill.is_none_or(|b| b.waiting || now < b.start) {
            self.early.push(i);
            return Ok(());
        }
        let open = !closed && bill.is_some_and(|b| b.is_open(now));
        let mut late = !open || bill.is_some_and(|b| b.cut(now));
        let mut coerced = l.account.coerce != 0;
        let order = (x.epoch, x.seq);
        if open && self.last.get(&at).is_none_or(|last| order > *last) {
            self.last.insert(at, order);
            let who = Who { id: device, vd: l.account.vd == device, ..Who::default() };
            let ballot = (self.carried + i + 1) as Id;
            if i64::from(x.epoch) == l.account.epoch && l.account.step(&self.cfg, now, &Event::Cast { bill: self.bill, who, ballot }) {
                let b = l.account.bill(self.bill).and_then(|b| b.ballots.last()).expect("the ballot just cast");
                (late, coerced) = (b.late, b.coerced);
            }
        }
        if !self.links.contains_key(&at) {
            self.order.push(at);
        }
        self.links.entry(at).or_default().push(Link { epoch: x.epoch, seq: x.seq, digest: x.digest, late, coerced });
        Ok(())
    }

    /// A stage that takes no instructions has none in it, whatever its voters send for others.
    fn only_where_standing(&mut self) {
        if self.lanes.is_some() && !self.standing && self.close.is_none() {
            let id = self.bill;
            self.st.labels.iter_mut().for_each(|l| l.account.drop_instructed(id));
        }
    }

    /// Takes a part of an instruction in, and the instruction with the last part of a set.
    fn part(&mut self, i: usize) -> Result<()> {
        let d = self.input.delegation.as_ref().expect("parts come with it");
        let Part { at: arrived_at, set, part } = d.parts[i];
        let x = &d.sets[set as usize];
        let at = self.label(&x.label)?;
        let (now, known) = (self.st.now, self.st.labels.len());
        let l = &mut self.st.labels[at];
        let id = voted_with(l, &x.key).ok_or("an instruction from a device that never voted for its label")?;
        // one for a stage the log hasn't opened yet isn't late
        let late = x.manifest == self.input.manifest
            && l.account.bill(self.bill).is_some_and(|b| self.close.is_some() || (!b.waiting && now >= b.start && (!b.is_open(now) || b.cut(now))));
        let lanes = self.lanes.as_mut().expect("read with the parts");
        lanes.resize_with(known, Lane::default);
        let added = lanes[at].add(x, part, arrived_at, late, l.account.coerce != 0).ok_or("an instruction with two rules")?;
        let Some(handle) = added.arrived.filter(|_| i64::from(x.epoch) == l.account.epoch) else { return Ok(()) };
        let who = Who { id, vd: l.account.vd == id, ..Who::default() };
        // an account may refuse it, as it may a ballot
        let _ = l.account.step(&self.cfg, now, &Event::SetDeleg { who, follow: handle });
        self.only_where_standing();
        Ok(())
    }

    fn arrive(&mut self, a: Arrival) -> Result<()> {
        match a {
            Arrival::Ballot(i) => self.ballot(i),
            Arrival::Part(i) => self.part(i),
        }
    }

    /// The state to start the next proofs from, as the tick that closed the stage leaves it.
    fn save(&self) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut st = self.st.clone();
        let mut ballots = vec![];
        let mut placed = vec![];
        let lanes = self.lanes.clone().map(|mut lanes| {
            lanes.resize_with(st.labels.len(), Lane::default);
            for (i, (lane, l)) in lanes.iter_mut().zip(&mut st.labels).enumerate() {
                placed.extend(l.account.instructed(self.bill).map(|b| (i as u32, b)));
                lane.ins = core::mem::take(&mut l.account.ins);
            }
            Lanes(lanes)
        });
        for (i, l) in st.labels.iter().enumerate() {
            if let Some(b) = l.account.bill(self.bill).filter(|b| b.cc != NONE) {
                let (stage, digest) = self.cast[b.cc as usize - 1];
                ballots.push((i as u32, stage, digest, b.cct));
            }
        }
        let mut used = BTreeSet::new();
        for l in &mut st.labels {
            l.account.forget_ballots();
            l.compact();
            l.account.each_bill(&mut |x| _ = used.insert(*x));
        }
        st.clock.each_bill(&mut |x| _ = used.insert(*x));
        let to: BTreeMap<Id, Id> = used.iter().zip(1..).map(|(x, i)| (*x, i)).collect();
        st.labels.iter_mut().for_each(|l| l.account.each_bill(&mut |x| *x = to[x]));
        st.clock.each_bill(&mut |x| *x = to[x]);
        st.bills = used.iter().map(|x| core::mem::take(&mut st.bills[*x as usize - 1])).collect();
        let bytes = |x: postcard::Result<Vec<u8>>| x.expect("a state always serialises");
        (
            bytes(postcard::to_stdvec(&st)),
            bytes(postcard::to_stdvec(&Carried { bill: self.input.bill.clone(), ballots, placed })),
            lanes.map_or(vec![], |l| bytes(postcard::to_stdvec(&l))),
        )
    }
}

/// What a journal calls a state: the hash of its accounts, and those of the parts that go with them.
fn point(accounts: &[u8], carried: &[u8], lanes: &[u8], head: String) -> Json {
    let a = hash("proof-accounts", &[accounts]);
    let with = |name, x: &[u8]| if x.is_empty() { Json::Null } else { s(hex(&hash(name, &[&a, x]))) };
    obj([
        ("accounts", if accounts.is_empty() { Json::Null } else { s(hex(&a)) }),
        ("bill", with("proof-bill", carried)),
        ("lanes", with("proof-lanes", lanes)),
        ("head", s(head)),
    ])
}

/// The statement. Its journal is `SelectionJournal` of `src/proofs.ts`.
pub fn selection(input: &Input) -> Result<Done> {
    let mut r = start(input)?;
    let from = point(&input.accounts, &input.carried, &input.lanes, hex(&r.st.published));
    let mut chain = r.st.chain.clone();
    let arrivals = arrivals(input, chain.at)?;
    let mut last_head = r.st.published;
    let mut heads = vec![];
    let mut published = input.published.iter();
    let mut next_head = published.next();
    let mut next = 0;
    let mut saved = None;

    for e in &input.log {
        let said = chain.read(e)?;
        if saved.is_none() {
            ensure(said != rlog::Said::Unread || r.begun == Start::Before, "an entry in the log's first form, which a proof can't read")?;
            if let rlog::Said::Entry(at, json) = said {
                let k: Kind = parse(json)?;
                ensure(k.at == at, "an entry's time isn't the one it is chained under")?;
                if r.begun != Start::Done {
                    r.begin(&k.k, at, json)?;
                } else {
                    while next < arrivals.len() && arrivals[next].0 < at {
                        r.arrive(arrivals[next].1)?;
                        next += 1;
                    }
                    r.apply(&k.k, json)?;
                    r.only_where_standing();
                    for i in core::mem::take(&mut r.early) {
                        r.ballot(i)?;
                    }
                }
            }
        }
        if next_head == Some(&chain.seq) {
            last_head = chain.head;
            heads.push(s(hex(&chain.head)));
            next_head = published.next();
        }
        if saved.is_none() {
            r.st.chain = chain.clone();
            r.st.published = last_head;
            if r.close.is_some() {
                saved = Some(r.save());
            }
        }
    }
    let (accounts, carried, lanes) = saved.ok_or("the stage doesn't close in this log")?;
    ensure(next_head.is_none() && last_head == chain.head && !heads.is_empty(), "the log doesn't end at a published head")?;
    // what came after the tick that closed the stage: received, late
    for (_, a) in &arrivals[next..] {
        r.arrive(*a)?;
    }
    ensure(r.early.is_empty(), "a ballot for a stage that never opened")?;

    let close = r.close.as_ref().expect("saved when it closed");
    let tree = |x: ([u8; 32], usize, usize)| obj([("root", s(hex(&x.0))), ("shardBits", n(x.1)), ("leafCount", n(x.2))]);
    let chains = r.order.iter().map(|at| (r.st.labels[*at].name.as_str(), ballot_links(&r.links[at]))).collect();
    let root = received(["slot", "chain-start", "chain"], &input.leaves, chains, &input.padding, close.eligible)?;
    let mut journal = vec![
        ("v", n(1)),
        ("statement", s("selection")),
        ("manifest", Json::Num(input.manifest)),
        ("bill", s(input.bill.as_str())),
        ("stage", n(close.stage)),
        ("opens", Json::Num(close.start.try_into().map_err(|_| "a stage before 1970")?)),
        ("closes", Json::Num((close.start + close.len).try_into().map_err(|_| "a stage before 1970")?)),
        ("held", Json::Num(close.held.try_into().map_err(|_| "a clock held for less than no time")?)),
        ("beacon", s(hex(&input.beacon))),
        ("result", s(if close.flooded { "none" } else { "counted" })),
        ("received", tree(root)),
        ("from", from),
        ("to", point(&accounts, &carried, &lanes, hex(&last_head))),
        ("heads", s(hex(&hash("proof-heads", &[&Json::Arr(heads).bytes()])))),
    ];
    if let Some(hour) = r.restated {
        journal.push(("restated", Json::Num(hour.try_into().map_err(|_| "a restatement before 1970")?)));
    }
    let standing = input.delegation.as_ref().and_then(|d| d.stage.as_ref());
    if let (Some(x), Some(lanes)) = (standing, &r.lanes) {
        let mut chains: Vec<_> =
            lanes.iter().zip(&r.st.labels).filter_map(|(lane, l)| Some((l.name.as_str(), lane.chain(input.manifest)?))).collect();
        chains.sort_by_key(|(_, (first, _))| *first);
        let chains = chains.into_iter().map(|(name, (_, links))| (name, links)).collect();
        let root = received(["deleg-slot", "deleg-chain-start", "deleg-chain"], &x.leaves, chains, &x.padding, close.eligible)?;
        journal.push(("delegations", tree(root)));
        journal.push(("delegation", s(hex(&x.public.digest()))));
    }
    if !close.flooded {
        let mut c: Vec<_> = close.counted.iter().map(|b| r.cast[*b as usize - 1]).map(|(stage, digest)| (digest, stage)).collect();
        c.extend(&close.followed);
        c.sort_unstable();
        ensure(c.windows(2).all(|w| w[0] < w[1]), "a ballot is selected twice")?;
        let list: Vec<String> = c.iter().map(|(d, stage)| format!("{{\"ballot\":\"{}\",\"stage\":{stage}}}", hex(d))).collect();
        journal.push(("csel", s(hex(&hash("csel", &[format!("[{}]", list.join(",")).as_bytes()])))));
        journal.push(("count", n(c.len())));
    }
    Ok(Done { journal: obj(journal).bytes(), accounts, carried, lanes })
}

/// Everything that arrives, in order. An instruction from before the starting state would be one the proof before left out.
fn arrivals(input: &Input, since: u64) -> Result<Vec<(u64, Arrival)>> {
    let mut all: Vec<((u64, [u8; 32], bool), Arrival)> =
        input.ballots.iter().enumerate().map(|(i, x)| ((x.at, x.digest, false), Arrival::Ballot(i))).collect();
    if let Some(d) = &input.delegation {
        for (i, p) in d.parts.iter().enumerate() {
            ensure(p.at >= since, "an instruction from before the starting state")?;
            let digest = d.sets.get(p.set as usize).and_then(|x| x.parts.get(p.part as usize)).ok_or("a part of no set")?;
            all.push(((p.at, *digest, true), Arrival::Part(i)));
        }
        let parts = &all[input.ballots.len()..];
        ensure(parts.windows(2).all(|w| w[0].0 < w[1].0), "the instructions aren't in order of arrival")?;
    }
    all.sort_by_key(|x| x.0);
    Ok(all.into_iter().map(|(k, a)| (k.0, a)).collect())
}

/// Checks a voting key's signature.
fn signed(key: &[u8], sig: &[u8], said: &[u8], or: &str) -> Result<()> {
    ensure(key.len() == 65 && key[0] == 4 && sig.len() == 64, "a voting key or its signature has the wrong form")?;
    let key = VerifyingKey::from_sec1_bytes(key).map_err(|_| "a voting key isn't a point on the curve")?;
    let sig = Signature::from_slice(sig).map_err(|_| "a signature is out of range")?;
    key.verify(said, &sig).map_err(|_| or.into())
}

/// Reads the starting state and checks everything about the ballots that doesn't need the replay.
fn start(input: &Input) -> Result<Replay<'_>> {
    let read = "the starting state doesn't parse";
    let mut st: State = if input.accounts.is_empty() {
        State { salt: input.salt, chain: Chain::GENESIS, published: [0; 32], now: 0, bills: vec![], labels: vec![], clock: Account::new(NONE) }
    } else {
        postcard::from_bytes(&input.accounts).map_err(|_| read)?
    };
    st.salt = input.salt;
    if let Some((seq, head)) = input.restated {
        ensure(input.accounts.is_empty(), "accounts from an earlier proof and from a restatement")?;
        st.chain = Chain { seq, head, at: 0 };
        st.published = head;
    }
    let known = st.bills.iter().any(|b| *b == input.bill);
    ensure(known != input.carried.is_empty(), "a bill's first stage starts without carried ballots, and every other with them")?;
    let bill = place(&mut st.bills, &input.bill) as Id + 1;
    let lanes = match &input.delegation {
        None => {
            ensure(input.lanes.is_empty(), "the starting state has instructions, and the proof doesn't read them")?;
            None
        }
        Some(_) if input.lanes.is_empty() => Some(vec![]),
        Some(_) => {
            let Lanes(mut lanes) = postcard::from_bytes(&input.lanes).map_err(|_| read)?;
            ensure(lanes.len() == st.labels.len(), read)?;
            lanes.iter_mut().zip(&mut st.labels).for_each(|(lane, l)| l.account.ins = core::mem::take(&mut lane.ins));
            Some(lanes)
        }
    };
    let standing = input.delegation.as_ref().is_some_and(|d| d.stage.is_some());
    for x in input.delegation.iter().flat_map(|d| &d.sets) {
        signed(&x.key, &x.sig, &x.said(), "an instruction its voting key didn't sign")?;
    }
    let mut cast = vec![];
    if !input.carried.is_empty() {
        let c: Carried = postcard::from_bytes(&input.carried).map_err(|_| read)?;
        ensure(c.bill == input.bill, "another bill's carried ballots")?;
        for (l, stage, digest, at) in c.ballots {
            cast.push((stage, digest));
            let l = st.labels.get_mut(l as usize).ok_or(read)?;
            ensure(l.account.carry(bill, cast.len() as Id, at, st.now), read)?;
        }
        for (l, ballot) in c.placed {
            ensure(st.labels.get_mut(l as usize).ok_or(read)?.account.place(bill, ballot), read)?;
        }
    }
    let carried = cast.len();
    let sig = domain("ballot-sig");
    for (i, x) in input.ballots.iter().enumerate() {
        ensure(i == 0 || (input.ballots[i - 1].at, input.ballots[i - 1].digest) < (x.at, x.digest), "the ballots aren't in order of arrival")?;
        // JCS: the members sorted, the label escaped as JSON.stringify does
        let said = format!(
            "{{\"ballot\":\"{}\",\"epoch\":{},\"label\":{},\"manifest\":{},\"seq\":{}}}",
            hex(&x.digest),
            x.epoch,
            serde_json::to_string(&x.label).expect("a string always serialises"),
            input.manifest,
            x.seq
        );
        signed(&x.key, &x.sig, &[&sig[..], said.as_bytes()].concat(), "a ballot its voting key didn't sign")?;
        cast.push((input.manifest, x.digest));
    }
    // 23 minus the beacon mod 24 (section 16)
    let cut = 23 - input.beacon.iter().fold(0i64, |m, b| (m * 256 + i64::from(*b)) % 24);
    let by_name = st.labels.iter().enumerate().map(|(i, l)| (l.name.clone(), i)).collect();
    let mut r = Replay {
        input,
        begun: if input.restated.is_some() { Start::Before } else { Start::Done },
        restated: None,
        cfg: Settings { deleg: lanes.is_some(), ..Settings::HOURS },
        st,
        by_name,
        bill,
        cut,
        cast,
        carried,
        last: BTreeMap::new(),
        links: BTreeMap::new(),
        order: vec![],
        early: vec![],
        close: None,
        lanes,
        standing,
    };
    r.mark_all(bill);
    Ok(r)
}

// ---- the `received` tree (14.2 to 14.4) ----

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}
/// RFC 9162's tree hash.
fn tree(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves {
        [] => sha(&[]),
        [one] => *one,
        _ => {
            let (l, r) = leaves.split_at(leaves.len().next_power_of_two() / 2);
            sha(&[&[1], &tree(l), &tree(r)])
        }
    }
}

/// The links of a label's ballots (14.2).
fn ballot_links(links: &[Link]) -> Vec<String> {
    let mut links: Vec<&Link> = links.iter().collect();
    links.sort_by_key(|l| (l.epoch, l.seq));
    let mut note = false;
    let line = |(i, l): (usize, &Link)| {
        note |= l.coerced;
        let (ballot, epoch, late, n, seq) = (hex(&l.digest), l.epoch, l.late, i + 1, l.seq);
        format!("{{\"ballot\":\"{ballot}\",\"coercionNote\":{note},\"epoch\":{epoch},\"late\":{late},\"n\":{n},\"seq\":{seq}}}")
    };
    links.into_iter().enumerate().map(line).collect()
}

/// A tree over every label's chain, and padding up to one leaf for each label the stage closed for. `chains` are in the order their
/// first link came; `names` are the slot's, the chain's start's and its links' domains.
fn received(
    names: [&str; 3],
    given: &[Leaf],
    chains: Vec<(&str, Vec<String>)>,
    padding: &[[u8; 32]],
    eligible: usize,
) -> Result<([u8; 32], usize, usize)> {
    let mut of = BTreeMap::new();
    for l in given {
        ensure(l.sealed.len() == 80, "a sealed view has the wrong length")?;
        ensure(of.insert(l.label.as_str(), l).is_none(), "two leaves for one label")?;
    }
    ensure(of.len() == chains.len(), "a leaf for a label that sent nothing")?;
    let sent = chains.len();
    let mut slots = BTreeSet::new();
    let mut leaves: Vec<([u8; 32], [u8; 32])> = vec![];
    for (label, links) in chains {
        let leaf = of.get(label).ok_or("a label that sent a ballot has no leaf")?;
        let slot = hash(names[0], &[&leaf.chain_key]);
        // two labels with one chain key: the first to arrive has the leaf, and the other is padded
        if !slots.insert(slot) {
            continue;
        }
        let head = links.iter().fold(hash(names[1], &[&leaf.chain_key]), |head, link| hash(names[2], &[&head, link.as_bytes()]));
        leaves.push((slot, sha(&[&[0], &slot, &head, &leaf.sealed])));
    }
    // a label that sent something never pads, so a leaf is only ever hidden as padding if its slot isn't made from a seed
    ensure(leaves.len() + padding.len() == eligible.max(sent), "the padding doesn't make one leaf for each label")?;
    for seed in padding {
        let block = |i: u8| hash("dummy-leaf", &[seed, &[i]]);
        let (slot, last) = (block(0), block(4));
        ensure(slots.insert(slot), "two leaves share a slot")?;
        leaves.push((slot, sha(&[&[0], &slot, &block(1), &block(2), &block(3), &last[..16]])));
    }
    leaves.sort_unstable();
    let count = leaves.len();
    let mut bits = 0;
    while bits < 24 && count >> (bits + 1) >= 1024 {
        bits += 1;
    }
    let mut rest = &leaves[..];
    let tops: Vec<[u8; 32]> = (0..1u32 << bits)
        .map(|shard| {
            let top = |slot: &[u8; 32]| if bits == 0 { 0 } else { u32::from_be_bytes([slot[0], slot[1], slot[2], slot[3]]) >> (32 - bits) };
            let (mine, others) = rest.split_at(rest.partition_point(|l| top(&l.0) == shard));
            rest = others;
            sha(&[&[0], &tree(&mine.iter().map(|l| l.1).collect::<Vec<_>>())])
        })
        .collect();
    Ok((tree(&tops), bits, count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors as common;

    /// The accounts in a restatement are the ones that everything before it in the log made, member by member.
    #[test]
    fn a_restatement_is_what_the_log_before_it_adds_up_to() {
        let f = common::file();
        let log = common::entries(&f.restatements);
        let hist = &f.histories[0];
        let mut input = hist.input(&hist.stages[0], None);
        (input.delegation, input.ballots) = (None, vec![]);
        let read = |e| match Chain::GENESIS.clone().read(e) {
            Ok(rlog::Said::Entry(at, json)) => Some((at, json, parse::<Kind>(json).unwrap().k.into_owned())),
            _ => None,
        };
        let said: Vec<_> = log.iter().filter_map(read).collect();
        let markers: Vec<usize> = (0..said.len()).filter(|i| said[*i].2 == "restate").collect();
        let mut seen = [0; 12];
        for m in &markers {
            let mut b = start(&input).unwrap();
            b.begun = Start::Before;
            let mut rest = said[*m..].iter();
            while b.begun != Start::Done {
                let (at, json, k) = rest.next().unwrap();
                // whether the made-up bill had opened is beside the point here
                b.bill = 0;
                b.begin(k, *at, json).unwrap();
            }
            // the replay gives names the same ids if it finds them there
            let mut a = start(&input).unwrap();
            a.bill = 0;
            (a.st.bills, a.st.labels, a.by_name) = (b.st.bills.clone(), b.st.labels.clone(), b.by_name.clone());
            for l in &mut a.st.labels {
                (l.account, l.facts) = (Account::new(NONE).into(), Some((false, Set::default())));
            }
            for (_, json, k) in said[..*m].iter().filter(|x| x.2 != "restate" && x.2 != "account") {
                a.apply(k, json).unwrap();
            }
            assert_eq!((a.st.now, a.st.labels.len()), (b.st.now, b.st.labels.len()));
            for (x, y) in a.st.labels.iter_mut().zip(&b.st.labels) {
                x.account.forget_ballots();
                // the bills a final window holds are a set, in the order it was made
                x.account.pending.hb.sort_unstable();
                let mut y = y.clone();
                y.account.pending.hb.sort_unstable();
                assert_eq!(*x.account, *y.account, "{} at entry {m}", x.name);
                assert!(y.facts.is_none() || x.facts == y.facts);
                let y = &y.account;
                let is = [
                    y.pending.tier > 0,
                    !y.pending.hb.is_empty(),
                    y.suspended,
                    y.gone || y.close_q.left > 0,
                    !y.trusted.is_empty(),
                    !y.approved.is_empty(),
                    !y.unbl.is_empty(),
                    !y.rem.is_empty(),
                    !y.kept.is_empty(),
                    y.coerce > 0,
                    y.bills.iter().any(|b| b.killed),
                    y.bills.iter().any(|b| b.qkill.left > 0),
                ];
                seen.iter_mut().zip(is).for_each(|(n, is)| *n += u32::from(is));
            }
        }
        assert!(markers.len() >= 20 && seen.iter().all(|n| *n > 0), "a state no restatement here has: {seen:?}");
    }
}
