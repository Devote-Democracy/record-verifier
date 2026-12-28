//! Which ballots count in one stage (SPEC.md 15.12): the registry's log replayed with the stage's ballots, the selected list, and
//! the `received` tree over everything that came in. What A knows and nobody else may (labels, devices, who sent what) stays in the
//! proof: the journal has only what the record publishes, and hashes of the state the next proof starts from.

use crate::json::{n, obj, s, Json};
use crate::rlog::{Chain, Entry};
use crate::rules::{Account, Clock, Env, Event, Id, Outcome, Set, Settings, Via, Who, NONE, OWN};
use crate::{b64u, domain, ensure, hash, hex, Result};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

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
    /// The accounts to start from, as an earlier proof left them; empty at the log's start.
    #[serde(with = "serde_bytes")]
    pub accounts: Vec<u8>,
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
}

/// The journal, and the state the next proofs start from.
pub struct Done {
    pub journal: Vec<u8>,
    pub accounts: Vec<u8>,
    pub carried: Vec<u8>,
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
    account: Account,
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
}
#[derive(Clone, Serialize, Deserialize)]
struct Carried {
    bill: String,
    /// Label (its place in the state), the stage the ballot was cast in, its digest, and the hour it was cast.
    ballots: Vec<(u32, u64, [u8; 32], i64)>,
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
struct Facts<'a> {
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
    facts: Option<BTreeMap<Cow<'a, str>, Facts<'a>>>,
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
}
struct Replay<'a> {
    input: &'a Input,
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
                    None => Label { name: name.to_string(), names: vec![], voting: Set::default(), facts: None, account: Account::new(NONE) },
                };
                l.account = Account::new(l.id(&need(e.vd, "device")?));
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
                for l in &mut self.st.labels {
                    let clock = Clock { start, len, stage: 1, later: pairs(&e.later), more: e.more, ..Clock::default() };
                    l.account.join(id, clock, vec![], now);
                }
                self.mark_all(id);
            }
            "announce" => {
                let id = place(&mut self.st.bills, &need(e.bill, "bill")?) as Id + 1;
                let (gap, len) = (need(e.gap, "gap")?, need(e.len, "length")?);
                for l in &mut self.st.labels {
                    ensure(l.account.announce(id, gap, len, now, e.more), "the log announces a stage its bill can't take")?;
                }
                self.mark_all(id);
            }
            "end" => {
                let id = place(&mut self.st.bills, &need(e.bill, "bill")?) as Id + 1;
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

    fn tick(&mut self, now: i64, down: bool) -> Result<()> {
        for i in 0..self.st.labels.len() {
            let l = &mut self.st.labels[i];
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
                let c = self.close.get_or_insert(Close { stage, start, len, held, flooded: false, eligible: 0, counted: vec![] });
                ensure((c.stage, c.start, c.len, c.held) == (stage, start, len, held), "the stage closed at two clocks")?;
                c.eligible += 1;
                match outcome {
                    Outcome::None => {}
                    Outcome::NoResult => c.flooded = true,
                    Outcome::Ballot(b) => c.counted.push(b),
                    Outcome::Unresolved(_) => return Err("an instruction decided a stage without delegation".into()),
                }
            }
            // where a stage follows at once, its cutoff isn't this one: the next proof's
            if self.close.is_none() {
                self.mark(i);
            }
        }
        Ok(())
    }

    /// Casts a ballot, or links it as received and no more. One that came before the log opened its stage waits for that.
    fn ballot(&mut self, i: usize) -> Result<()> {
        let x = &self.input.ballots[i];
        let at = self.label(&x.label)?;
        let now = self.st.now;
        let l = &mut self.st.labels[at];
        let device = b64u(&Sha256::new().chain_update(SPKI).chain_update(&x.key).finalize());
        let device = l.names.iter().position(|d| *d == device).map(|d| d as Id + 2).filter(|d| l.voting.has(*d));
        let device = device.ok_or("a ballot from a device that never voted for its label")?;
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

    /// The state to start the next proofs from, as the tick that closed the stage leaves it.
    fn save(&self) -> (Vec<u8>, Vec<u8>) {
        let mut st = self.st.clone();
        let mut ballots = vec![];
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
        let to: BTreeMap<Id, Id> = used.iter().zip(1..).map(|(x, i)| (*x, i)).collect();
        st.labels.iter_mut().for_each(|l| l.account.each_bill(&mut |x| *x = to[x]));
        st.bills = used.iter().map(|x| core::mem::take(&mut st.bills[*x as usize - 1])).collect();
        let bytes = |x: postcard::Result<Vec<u8>>| x.expect("a state always serialises");
        (bytes(postcard::to_stdvec(&st)), bytes(postcard::to_stdvec(&Carried { bill: self.input.bill.clone(), ballots })))
    }
}

/// The hashes a journal names two states by.
fn names(accounts: &[u8], carried: &[u8]) -> (Json, Json) {
    if accounts.is_empty() {
        return (Json::Null, Json::Null);
    }
    let a = hash("proof-accounts", &[accounts]);
    let b = if carried.is_empty() { Json::Null } else { s(hex(&hash("proof-bill", &[&a, carried]))) };
    (s(hex(&a)), b)
}

/// The statement. Its journal is `SelectionJournal` of `src/proofs.ts`.
pub fn selection(input: &Input) -> Result<Done> {
    let mut r = start(input)?;
    let from = names(&input.accounts, &input.carried);
    let from_head = hex(&r.st.published);
    let begun = r.st.chain.clone();
    let mut chain = begun;
    let mut last_head = r.st.published;
    let mut heads = vec![];
    let mut published = input.published.iter();
    let mut next_head = published.next();
    let mut next = 0;
    let mut saved = None;

    for e in &input.log {
        let said = chain.read(e)?;
        if saved.is_none() {
            if let Some((at, json)) = said {
                while next < input.ballots.len() && input.ballots[next].at < at {
                    r.ballot(next)?;
                    next += 1;
                }
                let k: Kind = parse(json)?;
                ensure(k.at == at, "an entry's time isn't the one it is chained under")?;
                r.apply(&k.k, json)?;
                for i in core::mem::take(&mut r.early) {
                    r.ballot(i)?;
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
    let (accounts, carried) = saved.ok_or("the stage doesn't close in this log")?;
    ensure(next_head.is_none() && last_head == chain.head && !heads.is_empty(), "the log doesn't end at a published head")?;
    // what came after the tick that closed the stage: received, late
    for i in next..input.ballots.len() {
        r.ballot(i)?;
    }
    ensure(r.early.is_empty(), "a ballot for a stage that never opened")?;

    let close = r.close.as_ref().expect("saved when it closed");
    let (root, shard_bits, leaf_count) = received(input, &r, close.eligible)?;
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
        ("received", obj([("root", s(hex(&root))), ("shardBits", n(shard_bits)), ("leafCount", n(leaf_count))])),
        ("from", obj([("accounts", from.0), ("bill", from.1), ("head", s(from_head))])),
        ("heads", s(hex(&hash("proof-heads", &[&Json::Arr(heads).bytes()])))),
    ];
    let to = names(&accounts, &carried);
    journal.push(("to", obj([("accounts", to.0), ("bill", to.1), ("head", s(hex(&last_head)))])));
    if !close.flooded {
        let mut c: Vec<_> = close.counted.iter().map(|b| r.cast[*b as usize - 1]).map(|(stage, digest)| (digest, stage)).collect();
        c.sort_unstable();
        ensure(c.windows(2).all(|w| w[0] < w[1]), "a ballot is selected twice")?;
        let list: Vec<String> = c.iter().map(|(d, stage)| format!("{{\"ballot\":\"{}\",\"stage\":{stage}}}", hex(d))).collect();
        journal.push(("csel", s(hex(&hash("csel", &[format!("[{}]", list.join(",")).as_bytes()])))));
        journal.push(("count", n(c.len())));
    }
    Ok(Done { journal: obj(journal).bytes(), accounts, carried })
}

/// Reads the starting state and checks everything about the ballots that doesn't need the replay.
fn start(input: &Input) -> Result<Replay<'_>> {
    let read = "the starting state doesn't parse";
    let mut st: State = if input.accounts.is_empty() {
        State { salt: input.salt, chain: Chain::GENESIS, published: [0; 32], now: 0, bills: vec![], labels: vec![] }
    } else {
        postcard::from_bytes(&input.accounts).map_err(|_| read)?
    };
    st.salt = input.salt;
    let known = st.bills.iter().any(|b| *b == input.bill);
    ensure(known != input.carried.is_empty(), "a bill's first stage starts without carried ballots, and every other with them")?;
    let bill = place(&mut st.bills, &input.bill) as Id + 1;
    let mut cast = vec![];
    if !input.carried.is_empty() {
        let c: Carried = postcard::from_bytes(&input.carried).map_err(|_| read)?;
        ensure(c.bill == input.bill, "another bill's carried ballots")?;
        for (l, stage, digest, at) in c.ballots {
            cast.push((stage, digest));
            let l = st.labels.get_mut(l as usize).ok_or(read)?;
            ensure(l.account.carry(bill, cast.len() as Id, at, st.now), read)?;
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
        ensure(x.key.len() == 65 && x.key[0] == 4 && x.sig.len() == 64, "a voting key or its signature has the wrong form")?;
        let key = VerifyingKey::from_sec1_bytes(&x.key).map_err(|_| "a voting key isn't a point on the curve")?;
        let signature = Signature::from_slice(&x.sig).map_err(|_| "a signature is out of range")?;
        key.verify(&[&sig[..], said.as_bytes()].concat(), &signature).map_err(|_| "a ballot its voting key didn't sign")?;
        cast.push((input.manifest, x.digest));
    }
    // 23 minus the beacon mod 24 (section 16)
    let cut = 23 - input.beacon.iter().fold(0i64, |m, b| (m * 256 + i64::from(*b)) % 24);
    let by_name = st.labels.iter().enumerate().map(|(i, l)| (l.name.clone(), i)).collect();
    let mut r = Replay {
        input,
        cfg: Settings::HOURS,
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

/// Every label's chain, and padding up to one leaf for each label the stage closed for.
fn received(input: &Input, r: &Replay, eligible: usize) -> Result<([u8; 32], usize, usize)> {
    let mut given = BTreeMap::new();
    for l in &input.leaves {
        ensure(l.sealed.len() == 80, "a sealed view has the wrong length")?;
        ensure(given.insert(l.label.as_str(), l).is_none(), "two leaves for one label")?;
    }
    ensure(given.len() == r.order.len(), "a leaf for a label that sent nothing")?;
    let mut slots = BTreeSet::new();
    let mut leaves: Vec<([u8; 32], [u8; 32])> = vec![];
    for at in &r.order {
        let leaf = given.get(r.st.labels[*at].name.as_str()).ok_or("a label that sent a ballot has no leaf")?;
        let slot = hash("slot", &[&leaf.chain_key]);
        // two labels with one chain key: the first to arrive has the leaf, and the other is padded
        if !slots.insert(slot) {
            continue;
        }
        let mut links: Vec<&Link> = r.links[at].iter().collect();
        links.sort_by_key(|l| (l.epoch, l.seq));
        let mut head = hash("chain-start", &[&leaf.chain_key]);
        let mut note = false;
        for (i, l) in links.into_iter().enumerate() {
            note |= l.coerced;
            let link = format!(
                "{{\"ballot\":\"{}\",\"coercionNote\":{note},\"epoch\":{},\"late\":{},\"n\":{},\"seq\":{}}}",
                hex(&l.digest),
                l.epoch,
                l.late,
                i + 1,
                l.seq
            );
            head = hash("chain", &[&head, link.as_bytes()]);
        }
        leaves.push((slot, sha(&[&[0], &slot, &head, &leaf.sealed])));
    }
    // a label that sent something never pads, so a leaf is only ever hidden as padding if its slot isn't made from a seed
    ensure(leaves.len() + input.padding.len() == eligible.max(r.order.len()), "the padding doesn't make one leaf for each label")?;
    for seed in &input.padding {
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
