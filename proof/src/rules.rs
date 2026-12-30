//! The account rules: which of a label's ballots counts in a stage. This is the reference state machine (the TypeScript the
//! registry and machine A run, itself checked against the TLA+ model's traces) written for a prover. `tests/rules.rs` replays
//! the reference's own histories through it and compares the whole state after every step.
//!
//! Only the settings a deployment chooses are parameters (`Settings`: waits and windows, in ticks). The design's other switches
//! are fixed at the values in force, so a proof can't be made under different rules by passing different settings.
//!
//! Left out, because nothing here reads them: notices, the phone's own record, the shield, and the banner after a queued kill.

use serde::{Deserialize, Serialize};

/// A device, a session, a collective's handle or a ballot's handle, numbered by the caller. 0 is "none".
pub type Id = u32;
pub const NONE: Id = 0;
/// The label's own account (`Account::acct`), as opposed to the filer of an identity move.
pub const OWN: Id = 1;

/// Waits and windows, in ticks (hours in production).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    pub wait: i64,
    pub wait_h: i64,
    pub final_lead: i64,
    pub tw: i64,
    pub age_t: i64,
    pub hist_t: i64,
    pub allow_t: i64,
    pub coer_t: i64,
    pub coer_t_max: i64,
    pub r_ext: i64,
    /// The extension from a tick on, in place of `r_ext`: (tick, extension). `(i64::MAX, 0)`: one value throughout.
    pub r_ext_next: (i64, i64),
    pub deleg: bool,
}
impl Settings {
    /// The settings in force: a tick is an hour. `tests/rules.rs` holds them to the reference's.
    pub const HOURS: Settings = Settings {
        wait: 72,
        wait_h: 336,
        final_lead: 72,
        tw: 24,
        age_t: 720,
        hist_t: 720,
        allow_t: 2160,
        coer_t: 24,
        coer_t_max: 48,
        r_ext: 1,
        r_ext_next: (500_400, 24), // 1 February 2027, 00:00 UTC
        deleg: false,
    };
    /// Hours without the registry that a stage's clock gives back, for an outage in the hour `now`.
    fn extension(&self, now: i64) -> i64 {
        let (from, ticks) = self.r_ext_next;
        if now >= from { ticks } else { self.r_ext }
    }
}
/// A bill stays in its accounts this many ticks after it closes.
const KEEP_CLOSED: i64 = 30 * 24;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Set(Vec<Id>);

impl Set {
    pub fn of(ids: impl IntoIterator<Item = Id>) -> Self {
        let mut s = Self::default();
        ids.into_iter().for_each(|d| s.add(d));
        s
    }
    pub fn has(&self, d: Id) -> bool {
        self.0.binary_search(&d).is_ok()
    }
    pub fn add(&mut self, d: Id) {
        if let Err(at) = self.0.binary_search(&d) {
            self.0.insert(at, d);
        }
    }
    fn join(&mut self, other: &Set) {
        other.0.iter().for_each(|&d| self.add(d));
    }
    fn drop_all(&mut self, other: &Set) {
        self.0.retain(|&d| !other.has(d));
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn as_slice(&self) -> &[Id] {
        &self.0
    }
}

/// When something happened to each device.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Times(Vec<(Id, i64)>);

impl Times {
    pub fn of(times: impl IntoIterator<Item = (Id, i64)>) -> Self {
        let mut x = Self::default();
        times.into_iter().for_each(|(d, t)| x.set(d, t));
        x
    }
    fn get(&self, d: Id) -> i64 {
        self.0.binary_search_by_key(&d, |x| x.0).map_or(-1, |i| self.0[i].1)
    }
    fn set(&mut self, d: Id, t: i64) {
        match self.0.binary_search_by_key(&d, |x| x.0) {
            Ok(i) => self.0[i].1 = t,
            Err(i) => self.0.insert(i, (d, t)),
        }
    }
    pub fn as_slice(&self) -> &[(Id, i64)] {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ballot {
    /// The key epoch it was cast under; -1 for a ballot carried from the last stage, -2 for a delta (a standing instruction).
    pub e: i64,
    pub q: i64,
    /// The ballot's handle; for a delta, the instruction's.
    pub c: Id,
    pub void: bool,
    pub late: bool,
    pub at: i64,
    pub coerced: bool,
    /// Voided by a kill, so it comes back if the kill is lifted.
    pub killed: bool,
}

pub const CARRIED: i64 = -1;
pub const DELTA: i64 = -2;

impl Ballot {
    fn live(&self) -> bool {
        !self.void && !self.late
    }
    fn delta(&self) -> bool {
        self.e == DELTA
    }
}

/// The ballot with the greatest (epoch, sequence).
fn latest<'a>(ballots: impl Iterator<Item = &'a Ballot>) -> Option<&'a Ballot> {
    ballots.reduce(|a, b| if (b.e, b.q) > (a.e, a.q) { b } else { a })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Instruction {
    pub t: i64,
    pub f: Id,
    pub void: bool,
    pub coerced: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Queued {
    pub who: Id,
    pub left: i64,
}

/// The pending recovery; `tier` 0 is none.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub tier: u8,
    pub who: Id,
    pub nd: Id,
    pub left: i64,
    /// Ballots cast from this tick on are voided when it completes.
    pub rt: i64,
    pub id: bool,
    pub gd: bool,
    pub esc: bool,
    /// The bills whose final window held it.
    pub hb: Vec<Id>,
}

/// What a stage came to for this label.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    None,
    /// The stage was flooded beyond its extension: it has no result.
    NoResult,
    Ballot(Id),
    /// An instruction decided it and no stance was supplied.
    Unresolved(Id),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bill {
    pub id: Id,
    pub start: i64,
    pub len: i64,
    /// Ticks the stage's clock was held by a flood.
    pub ex: i64,
    pub stage: usize,
    /// Stages to come: the gap before each, and its length.
    pub later: Vec<(i64, i64)>,
    pub more: bool,
    pub waiting: bool,
    pub rb: i64,
    pub nores: bool,
    /// Each stage's real cutoff, in ticks before its last tick.
    pub dts: Vec<i64>,
    pub ballots: Vec<Ballot>,
    pub killed: bool,
    pub silent: bool,
    pub outranks: bool,
    pub qkill: Queued,
    pub qkb: bool,
    pub snap: Set,
    pub cc: Id,
    pub cct: i64,
    pub hold: bool,
    pub res: Vec<Outcome>,
}

impl Bill {
    fn end(&self) -> i64 {
        self.start + self.ex + self.len
    }
    fn lt(&self, now: i64) -> i64 {
        now - self.start - self.ex
    }
    pub fn is_open(&self, now: i64) -> bool {
        now >= self.start && now < self.end()
    }
    pub fn closed(&self, now: i64) -> bool {
        self.later.is_empty() && !self.more && now >= self.end()
    }
    fn in_gap(&self, now: i64) -> bool {
        self.waiting || (self.stage > 1 && now < self.start)
    }
    /// Past the stage's real cutoff.
    pub fn cut(&self, now: i64) -> bool {
        let dt = self.dts.get(self.stage - 1).copied().unwrap_or(0);
        !self.waiting && now >= self.start && self.lt(now) >= self.len - 1 - dt
    }
    /// A landing in this tick falls in the final window.
    fn in_window(&self, cfg: &Settings, now: i64) -> bool {
        self.is_open(now) && self.lt(now) + 1 + cfg.wait >= self.len - cfg.tw
    }
    fn kill(&mut self, late_only: bool) {
        self.killed = true;
        for b in self.ballots.iter_mut().filter(|b| !b.void && (!late_only || b.late)) {
            b.void = true;
            b.killed = true;
        }
    }
    /// A live direct or carried ballot, else the latest live instruction's.
    fn counted(&self, resolve: Option<Resolve>) -> Outcome {
        if let Some(b) = self.live_direct() {
            return Outcome::Ballot(b.c);
        }
        match (latest(self.ballots.iter().filter(|b| b.live())).map_or(NONE, |b| b.c), resolve) {
            (NONE, _) => Outcome::None,
            (f, None) => Outcome::Unresolved(f),
            (f, Some(r)) => match r(self.id, self.stage, f) {
                NONE => Outcome::None,
                c => Outcome::Ballot(c),
            },
        }
    }
    fn live_direct(&self) -> Option<&Ballot> {
        latest(self.ballots.iter().filter(|b| b.live() && !b.delta()))
    }
}

/// (bill, stage, instruction) to the ballot it resolves to, or `NONE`.
pub type Resolve<'a> = &'a dyn Fn(Id, usize, Id) -> Id;

/// Facts a tick needs that the state doesn't hold.
pub struct Env<'a> {
    /// The current key could have been used by someone other than the person.
    pub old_key_pc: bool,
    pub person_devs: Set,
    pub resolve: Option<Resolve<'a>>,
}

/// What a request proved, as the registry judged it.
#[derive(Clone, Debug, Default)]
pub struct Who {
    pub id: Id,
    pub vd: bool,
    pub vd_cancel: bool,
    pub trusted: bool,
    pub pw: bool,
    pub pw_a: bool,
    pub face: bool,
    pub t2: bool,
    pub reviewers: bool,
    pub own: Set,
}

#[derive(Clone, Copy, Debug)]
pub enum Via {
    Chip,
    Device(Id),
}

#[derive(Clone, Debug)]
pub enum Event {
    Cast { bill: Id, who: Who, ballot: Id },
    QueueKill { bill: Id, who: Who },
    CancelQueuedKill { bill: Id, who: Who },
    Kill { bill: Id, via: Via },
    Move { who: Who, to: Id },
    Recover { who: Who, tier: u8, to: Id, face: bool, chip: bool, h: i64, id: bool },
    CancelRecovery { who: Who },
    Review { who: Who },
    ChangePassword { who: Who },
    Approve { who: Who, device: Id, face: bool },
    CancelAgeing { who: Who, face: bool },
    Remove { who: Who, from_vd: bool },
    Suspend { who: Who },
    Reverify { who: Who, face: bool, chip: bool },
    Close { who: Who },
    CancelClose { who: Who },
    Coerce { who: Who, len: i64 },
    CoerceEnd { who: Who },
    BlockHistory { who: Who },
    SetDeleg { who: Who, follow: Id },
}

/// A bill's clock, as a label that joins it part-way takes it.
#[derive(Clone, Debug, Default)]
pub struct Clock {
    pub start: i64,
    pub len: i64,
    pub ex: i64,
    pub stage: usize,
    pub later: Vec<(i64, i64)>,
    pub rb: i64,
    pub nores: bool,
    pub more: bool,
    pub waiting: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub vd: Id,
    pub epoch: i64,
    pub seq: i64,
    pub suspended: bool,
    pub pending: Pending,
    pub rec90: i64,
    pub acct: Id,
    pub gone: bool,
    pub close_q: Queued,
    pub close_due: bool,
    pub trusted: Set,
    pub approved: Set,
    /// Devices whose rights a tier 2 would revoke.
    pub unbl: Set,
    pub rem: Set,
    pub rem_left: i64,
    pub kept: Set,
    /// Coercion mode: 0 off, 1 on, 2 ending.
    pub coerce: u8,
    pub hrel: Id,
    pub hblk: bool,
    pub hr_t: i64,
    /// Approvals made with the current key.
    pub apk: Set,
    pub apt: Times,
    pub pt: Times,
    pub r9t: i64,
    pub ct: i64,
    pub cdue: i64,
    pub ins: Vec<Instruction>,
    pub bills: Vec<Bill>,
}

impl Account {
    pub fn new(vd: Id) -> Self {
        Self {
            vd,
            epoch: 0,
            seq: 0,
            suspended: false,
            pending: Pending::default(),
            rec90: 0,
            acct: OWN,
            gone: false,
            close_q: Queued::default(),
            close_due: false,
            trusted: Set::default(),
            approved: Set::default(),
            unbl: Set::default(),
            rem: Set::default(),
            rem_left: 0,
            kept: Set::default(),
            coerce: 0,
            hrel: NONE,
            hblk: false,
            hr_t: 0,
            apk: Set::default(),
            apt: Times::default(),
            pt: Times::default(),
            r9t: -1,
            ct: 0,
            cdue: 0,
            ins: Vec::new(),
            bills: Vec::new(),
        }
    }

    pub fn bill(&self, id: Id) -> Option<&Bill> {
        self.bills.iter().find(|b| b.id == id)
    }
    fn at(&self, id: Id) -> Option<usize> {
        self.bills.iter().position(|b| b.id == id)
    }
    fn any_open(&self, now: i64) -> bool {
        self.bills.iter().any(|b| b.is_open(now))
    }
    fn all_closed(&self, now: i64) -> bool {
        self.bills.iter().all(|b| b.closed(now))
    }
    fn follows(&self) -> Option<(i64, &Instruction)> {
        let i = self.ins.iter().rposition(|x| !x.void)?;
        Some((i as i64 + 1, &self.ins[i]))
    }
    /// The current instruction's ballot, as it stands when a stage opens.
    fn delta(&self) -> Option<Ballot> {
        let (q, x) = self.follows()?;
        Some(Ballot { e: DELTA, q, c: x.f, void: false, late: false, at: x.t, coerced: false, killed: false })
    }

    // ---- what a proof keeps between stages ----

    /// The account without anything a ballot or an instruction wrote: what the registry itself knows of it. No rule for an account's
    /// own events reads what goes, so two proofs that count different bills agree on what is left.
    pub fn forget_ballots(&mut self) {
        // only the order of a label's ballots within one stage matters, and there are none here
        self.seq = 0;
        self.ins = Vec::new();
        for b in &mut self.bills {
            b.ballots = Vec::new();
            b.dts = Vec::new();
            b.res = Vec::new();
            b.silent = false;
            (b.cc, b.cct) = (NONE, -1);
        }
    }
    /// Gives a bill its carried ballot back, as the close that carried it left it.
    #[must_use]
    pub fn carry(&mut self, id: Id, ballot: Id, at: i64, now: i64) -> bool {
        let Some(b) = self.bills.iter_mut().find(|b| b.id == id) else { return false };
        (b.cc, b.cct) = (ballot, at);
        // the next stage opened in the tick that closed the last: the ballot is in it already, void if a kill was held for it
        if b.is_open(now) && b.stage > 1 && !b.waiting {
            b.ballots.push(Ballot { e: CARRIED, q: 0, c: ballot, void: b.killed, late: false, at, coerced: false, killed: b.killed });
        }
        true
    }
    /// A bill's current instruction, if it holds one.
    pub fn instructed(&self, id: Id) -> Option<Ballot> {
        latest(self.bill(id)?.ballots.iter().filter(|b| b.delta())).cloned()
    }
    /// Puts back what `instructed` gave.
    #[must_use]
    pub fn place(&mut self, id: Id, ballot: Ballot) -> bool {
        self.bills.iter_mut().find(|b| b.id == id).is_some_and(|b| {
            b.ballots.push(ballot);
            true
        })
    }
    /// Takes the instructions out of a bill whose stage doesn't take them.
    pub fn drop_instructed(&mut self, id: Id) {
        self.bills.iter_mut().filter(|b| b.id == id).for_each(|b| b.ballots.retain(|x| !x.delta()));
    }
    /// Every device, session and account the state names. Renaming must keep their order.
    pub fn each_name(&mut self, f: &mut impl FnMut(&mut Id)) {
        let Self { vd, pending, acct, close_q, trusted, approved, unbl, rem, kept, hrel, apk, apt, pt, bills, .. } = self;
        [vd, &mut pending.who, &mut pending.nd, acct, &mut close_q.who, hrel].into_iter().for_each(&mut *f);
        [trusted, approved, unbl, rem, kept, apk].into_iter().flat_map(|s| s.0.iter_mut()).for_each(&mut *f);
        [apt, pt].into_iter().flat_map(|t| t.0.iter_mut()).for_each(|x| f(&mut x.0));
        for b in bills {
            f(&mut b.qkill.who);
            b.snap.0.iter_mut().for_each(&mut *f);
        }
    }
    /// Every bill the state names.
    pub fn each_bill(&mut self, f: &mut impl FnMut(&mut Id)) {
        self.pending.hb.iter_mut().for_each(&mut *f);
        self.bills.iter_mut().for_each(|b| f(&mut b.id));
    }

    // ---- bills ----

    /// Adds a bill on a running clock. A bill's first stage has `stage` 1 and nothing held.
    pub fn join(&mut self, id: Id, c: Clock, dts: Vec<i64>, now: i64) {
        let opened = c.start <= now && !c.waiting;
        let mut b = Bill {
            id,
            start: c.start,
            len: c.len,
            ex: c.ex,
            stage: c.stage,
            later: c.later,
            more: c.more,
            waiting: c.waiting,
            rb: c.rb,
            nores: c.nores,
            dts,
            cct: -1,
            ..Bill::default()
        };
        if opened {
            b.snap = self.trusted.clone();
            if now < b.end() {
                b.ballots.extend(self.delta());
            }
        }
        match self.at(id) {
            Some(i) => self.bills[i] = b,
            None => self.bills.push(b),
        }
    }

    /// The bill's next stage, `gap` ticks after the current one closes. False if none is due.
    #[must_use]
    pub fn announce(&mut self, id: Id, gap: i64, len: i64, now: i64, more: bool) -> bool {
        let Some(b) = self.bills.iter_mut().find(|b| b.id == id) else { return false };
        if !b.more || !b.later.is_empty() || b.end() + gap <= now {
            return false;
        }
        b.more = more;
        if b.waiting {
            b.waiting = false;
            b.stage += 1;
            b.start = b.end() + gap;
            b.len = len;
            b.ex = 0;
            b.nores = false;
        } else {
            b.later = vec![(gap, len)];
        }
        true
    }

    /// The bill ends with no further stage. False if one is announced, or none was due.
    #[must_use]
    pub fn end(&mut self, id: Id) -> bool {
        let Some(b) = self.bills.iter_mut().find(|b| b.id == id) else { return false };
        if !b.more || !b.later.is_empty() {
            return false;
        }
        b.more = false;
        b.waiting = false;
        true
    }

    // ---- events ----

    /// Applies one event at tick `now`. A refused event changes nothing and returns false.
    #[must_use]
    pub fn step(&mut self, cfg: &Settings, now: i64, event: &Event) -> bool {
        // account events: refused once every bill has closed; some need a stage to be open
        let shut = !self.any_open(now) && !self.bills.is_empty() && self.all_closed(now);
        let in_stage = self.any_open(now);
        match event {
            Event::Cast { bill, who, ballot } => {
                let Some(i) = self.at(*bill) else { return false };
                if !self.bills[i].is_open(now) || !who.vd || self.suspended {
                    return false;
                }
                let coerced = self.coerce != 0;
                let b = &mut self.bills[i];
                self.seq += 1;
                b.ballots.push(Ballot {
                    e: self.epoch,
                    q: self.seq,
                    c: *ballot,
                    void: b.killed || b.silent || coerced,
                    late: b.cut(now),
                    at: now,
                    coerced,
                    killed: b.killed && !b.silent && !coerced,
                });
                true
            }
            Event::QueueKill { bill, who } => {
                let Some(i) = self.at(*bill) else { return false };
                let b = &mut self.bills[i];
                if !b.is_open(now) || !who.pw || b.qkill.who != NONE || b.qkb {
                    return false;
                }
                b.qkill = Queued { who: who.id, left: cfg.wait };
                true
            }
            Event::CancelQueuedKill { bill, who } => {
                let Some(i) = self.at(*bill) else { return false };
                let b = &mut self.bills[i];
                if b.qkill.who == NONE || !(who.vd_cancel || who.trusted || who.face) {
                    return false;
                }
                b.qkill = Queued::default();
                b.qkb = true;
                true
            }
            Event::Kill { bill, via } => {
                let Some(i) = self.at(*bill) else { return false };
                let gap = self.bills[i].in_gap(now);
                if !(self.bills[i].is_open(now) || gap) || self.vd == NONE {
                    return false;
                }
                if let Via::Device(d) = via {
                    // a device that aged into trust has kill rights only in stages that open after it
                    let b = &self.bills[i];
                    let aged = self.trusted.has(*d) && (b.waiting || self.pt.get(*d) < b.start);
                    if !(aged || b.snap.has(*d) || self.kept.has(*d)) {
                        return false;
                    }
                }
                let b = &mut self.bills[i];
                if gap {
                    b.hold = true;
                } else if !(matches!(via, Via::Device(_)) && b.outranks) {
                    b.kill(b.cut(now));
                }
                true
            }
            Event::Move { who, to } => {
                if shut || !who.vd || self.suspended || *to == self.vd || self.trusted.has(*to) || !who.own.has(*to) || !who.pw {
                    return false;
                }
                self.vd = *to;
                self.epoch += 1;
                self.seq = 0;
                true
            }
            Event::Recover { who, tier, to, face, chip, h, id } => {
                let p = &self.pending;
                let light = p.tier == 1 || p.tier == 3;
                let free = p.tier == 0 || (who.trusted && light && !p.gd) || (*tier == 2 && *chip && light);
                if shut || !free || !who.own.has(*to) || *to == self.vd || self.trusted.has(*to) || !*face {
                    return false;
                }
                if (*tier == 2 && !*chip) || (*tier == 1 && self.rec90 != 0) {
                    return false;
                }
                self.pending = Pending {
                    tier: *tier,
                    who: who.id,
                    nd: *to,
                    left: if *tier == 3 { cfg.wait_h } else { cfg.wait },
                    rt: now - h,
                    id: *id,
                    gd: who.trusted,
                    esc: false,
                    hb: core::mem::take(&mut self.pending.hb),
                };
                true
            }
            Event::CancelRecovery { who } => {
                let p = &self.pending;
                let light = (p.tier == 1 || p.tier == 3) && (who.vd_cancel || who.trusted || (who.face && !p.gd));
                let review = p.tier == 2 && p.esc && p.who != who.id && who.reviewers && (who.trusted || who.vd_cancel);
                if !(light || (p.tier == 2 && who.t2) || review) {
                    return false;
                }
                self.pending = Pending::default();
                self.rec90 += 1;
                if cfg.allow_t > 0 {
                    self.r9t = now;
                }
                true
            }
            Event::Review { who } => {
                if shut || self.pending.tier != 2 || self.pending.esc || !(who.trusted || who.vd_cancel) {
                    return false;
                }
                self.pending.esc = true;
                true
            }
            Event::ChangePassword { who } => who.pw,
            Event::Approve { who, device, face } => {
                let d = *device;
                if shut || !who.vd || !*face || !who.own.has(d) || !who.pw || self.trusted.has(d) || self.approved.has(d) {
                    return false;
                }
                self.approved.add(d);
                self.unbl.add(d);
                self.apk.add(d);
                if cfg.age_t > 0 {
                    self.apt.set(d, now);
                }
                true
            }
            Event::CancelAgeing { who, face } => {
                if shut || !who.vd || !*face {
                    return false;
                }
                let mut c = core::mem::take(&mut self.apk);
                c.0.retain(|&d| self.approved.has(d));
                self.approved.drop_all(&c);
                self.unbl.drop_all(&c);
                true
            }
            Event::Remove { who, from_vd } => {
                let others = Set(self.trusted.0.iter().copied().filter(|&d| !who.own.has(d)).collect());
                if shut || !(if *from_vd { who.vd } else { who.trusted }) || others.is_empty() || !self.rem.is_empty() {
                    return false;
                }
                self.rem = others;
                self.rem_left = cfg.wait;
                true
            }
            Event::Suspend { who } => {
                if shut || !who.vd {
                    return false;
                }
                self.suspended = !self.suspended;
                true
            }
            Event::Reverify { who, face, chip } => {
                if !in_stage || !who.vd || !*face || !*chip {
                    return false;
                }
                self.unbl = Set::default();
                for b in self.bills.iter_mut().filter(|b| b.is_open(now)) {
                    if b.killed && b.lt(now) + cfg.wait < b.len - cfg.tw {
                        b.killed = false;
                        for x in b.ballots.iter_mut().filter(|x| x.killed) {
                            x.void = false;
                            x.killed = false;
                        }
                    }
                    b.outranks = true;
                }
                true
            }
            Event::Close { who } => {
                if shut || self.bills.iter().any(|b| b.qkb) || !who.pw_a || self.gone || self.close_q.who != NONE || self.close_due {
                    return false;
                }
                self.close_q = Queued { who: who.id, left: cfg.wait };
                true
            }
            Event::CancelClose { who } => {
                if self.close_q.who == NONE || !((self.acct == OWN && who.vd_cancel) || who.trusted || who.face) {
                    return false;
                }
                self.close_q = Queued::default();
                self.bills.iter_mut().filter(|b| b.is_open(now)).for_each(|b| b.qkb = true);
                true
            }
            Event::Coerce { who, len } => {
                if cfg.coer_t_max > 0 && !(cfg.coer_t..=cfg.coer_t_max).contains(len) {
                    return false;
                }
                if !in_stage || self.coerce == 1 || !who.vd {
                    return false;
                }
                self.coerce = 1;
                self.cdue = if cfg.coer_t_max > 0 { *len } else { 0 };
                true
            }
            Event::CoerceEnd { who } => {
                if !in_stage || !who.vd {
                    return false;
                }
                if self.coerce == 1 {
                    self.coerce = 2;
                    self.ct = 0;
                }
                true
            }
            Event::BlockHistory { who } => {
                if (cfg.hist_t == 0 && shut) || self.hrel == NONE || self.hrel == who.id || self.hblk || !who.trusted {
                    return false;
                }
                self.hblk = true;
                true
            }
            Event::SetDeleg { who, follow } => {
                if !cfg.deleg || self.all_closed(now) || !who.vd || self.suspended {
                    return false;
                }
                let coerced = self.coerce != 0;
                self.ins.push(Instruction { t: now, f: *follow, void: coerced, coerced });
                let q = self.ins.len() as i64;
                for b in self.bills.iter_mut().filter(|b| b.is_open(now)) {
                    b.ballots.push(Ballot {
                        e: DELTA,
                        q,
                        c: *follow,
                        void: b.killed || b.silent || coerced,
                        late: b.cut(now),
                        at: now,
                        coerced,
                        killed: b.killed && !b.silent && !coerced,
                    });
                }
                true
            }
        }
    }

    // ---- time ----

    /// One tick; the caller then advances `now`. `down`: the registry was unreachable for it, so nothing lands.
    pub fn sweep(&mut self, cfg: &Settings, now: i64, env: &Env, down: bool) {
        if self.coerce == 2 {
            self.ct += 1;
            if self.ct >= if cfg.coer_t_max > 0 && self.cdue > 0 { self.cdue } else { cfg.coer_t } {
                self.coerce = 0;
                self.ct = 0;
            }
        } else {
            self.ct = 0;
        }
        if down {
            let ext = cfg.extension(now);
            for b in self.bills.iter_mut().filter(|b| b.is_open(now)) {
                b.rb += 1;
                b.nores |= b.lt(now) + 1 >= b.len - cfg.final_lead - cfg.tw && b.rb > ext;
                if b.rb <= ext {
                    b.ex += 1;
                }
            }
        } else {
            for b in self.bills.iter_mut().filter(|b| b.qkill.who != NONE) {
                if b.qkill.left > 1 {
                    b.qkill.left -= 1;
                    continue;
                }
                b.qkill = Queued::default();
                // too near the earliest cutoff to land; a person who re-verified outranks it
                if b.lt(now) + cfg.wait < b.len - cfg.tw && !b.outranks {
                    b.kill(false);
                }
            }
            self.land_close(cfg, now, env);
            self.land_removal();
            self.land_recovery(cfg, now, env);
            self.promote(cfg, now);
            if cfg.hist_t > 0 && self.hrel != NONE && now + 1 >= self.hr_t {
                self.hrel = NONE;
                self.hblk = false;
            }
            if cfg.allow_t > 0 && self.rec90 > 0 && self.r9t >= 0 && now + 1 - self.r9t >= cfg.allow_t {
                self.rec90 = 0;
            }
        }
        for b in self.bills.iter_mut().filter(|b| now + 1 == b.end()) {
            close_stage(b, now, env.resolve);
        }
        let delta = if cfg.deleg { self.delta() } else { None };
        for b in self.bills.iter_mut().filter(|b| now + 1 == b.start) {
            b.snap = self.trusted.clone();
            if b.stage > 1 {
                b.ballots = Vec::new();
                if b.cc != NONE {
                    b.ballots.push(Ballot { e: CARRIED, q: 0, c: b.cc, void: false, late: false, at: b.cct, coerced: false, killed: false });
                }
            }
            b.ballots.extend(delta.clone());
            if b.stage > 1 && b.hold {
                b.kill(false);
                b.hold = false;
            }
        }
    }

    /// Drops the bills that closed long before the tick at `now`, once it has run; one a pending recovery is held by stays.
    pub fn drop_closed(&mut self, now: i64) {
        let held = &self.pending.hb;
        self.bills.retain(|b| !b.closed(now - KEEP_CLOSED) || held.contains(&b.id));
    }

    /// The first tick after `now` that may change anything here, as long as the registry isn't down in one and nothing else happens to the
    /// account: `sweep` and `drop_closed` do nothing at the ticks between. Too early costs a step; too late would be a wrong count.
    pub fn quiet_until(&self, cfg: &Settings, now: i64) -> i64 {
        let next = now + 1;
        let counting = self.coerce == 2
            || self.ct != 0
            || self.close_q.who != NONE
            || self.close_due
            || !self.rem.is_empty()
            || self.pending != Pending::default()
            || self.bills.iter().any(|b| b.qkill.who != NONE);
        if counting {
            return next;
        }
        let mut until = i64::MAX;
        // what is overdue is due at the next tick; a stage's start and end are single ticks, so a past one is over
        let mut due = |at: i64| until = until.min(at.max(next));
        if cfg.age_t > 0 {
            self.approved.0.iter().map(|&d| self.apt.get(d)).filter(|t| *t >= 0).for_each(|t| due(t + cfg.age_t - 1));
        }
        if cfg.hist_t > 0 && self.hrel != NONE {
            due(self.hr_t - 1);
        }
        if cfg.allow_t > 0 && self.rec90 > 0 && self.r9t >= 0 {
            due(self.r9t + cfg.allow_t - 1);
        }
        for b in &self.bills {
            [b.start - 1, b.end() - 1].into_iter().filter(|at| *at > now).for_each(&mut due);
            if b.later.is_empty() && !b.more {
                due(b.end() + KEEP_CLOSED);
            }
        }
        until
    }

    fn land_close(&mut self, cfg: &Settings, now: i64, env: &Env) {
        let late = self.bills.iter().any(|b| b.is_open(now) && b.lt(now) + cfg.wait >= b.len - cfg.tw);
        let due = if self.close_q.who != NONE {
            if self.close_q.left > 1 {
                self.close_q.left -= 1;
                return;
            }
            true
        } else {
            self.close_due
        };
        if !due {
            return;
        }
        self.close_q = Queued::default();
        self.close_due = late;
        if late {
            return;
        }
        for &d in env.person_devs.as_slice() {
            if self.trusted.has(d) {
                self.kept.add(d);
            }
        }
        self.trusted.drop_all(&env.person_devs);
        self.gone = true;
        if self.acct == OWN {
            self.bills.iter_mut().filter(|b| b.is_open(now) && !b.outranks).for_each(|b| b.kill(false));
        }
    }

    fn land_removal(&mut self) {
        if self.rem.is_empty() {
            return;
        }
        if self.rem_left > 1 {
            self.rem_left -= 1;
            return;
        }
        let rem = core::mem::take(&mut self.rem);
        self.rem_left = 0;
        self.trusted.drop_all(&rem);
        self.kept.join(&rem);
    }

    /// The recovery's countdown and landing. The final windows a tier 2 meets hold it, once.
    fn land_recovery(&mut self, cfg: &Settings, now: i64, env: &Env) {
        if self.pending.tier == 0 {
            return;
        }
        if self.pending.left > 1 {
            self.pending.left -= 1;
            return;
        }
        if self.pending.tier == 2 {
            if self.pending.hb.is_empty() {
                let held: Vec<Id> = self.bills.iter().filter(|b| b.in_window(cfg, now)).map(|b| b.id).collect();
                if !held.is_empty() {
                    self.pending.left = 1;
                    self.pending.hb = held;
                    return;
                }
            }
            if self.pending.hb.iter().any(|&id| !self.bill(id).expect("a held bill").closed(now)) {
                return;
            }
        }
        let p = core::mem::take(&mut self.pending);
        // if nobody but the person could have used the old key, its ballots stand
        let voids = env.old_key_pc;
        for b in &mut self.bills {
            let window = b.in_window(cfg, now);
            for x in &mut b.ballots {
                x.void |= p.tier == 2 || (voids && x.at >= p.rt);
                // inside the final window the key changes and the kill stays
                x.killed &= window;
            }
            b.killed &= window;
            // an older ballot still stands, so the new key's ballots are void
            b.silent = p.tier != 2 && latest(b.ballots.iter().filter(|x| x.live())).is_some_and(|x| x.at < p.rt);
            b.hold = false;
            if p.tier == 2 {
                b.snap.drop_all(&self.unbl);
            }
        }
        if voids {
            self.ins.iter_mut().filter(|x| x.t >= p.rt).for_each(|x| x.void = true);
        }
        self.vd = p.nd;
        self.epoch += 1;
        self.seq = 0;
        self.suspended = false;
        self.rec90 += 1;
        if p.tier == 2 {
            let gone = core::mem::take(&mut self.unbl);
            self.trusted.drop_all(&gone);
            self.kept = Set::default();
        } else {
            self.unbl.drop_all(&self.approved);
            self.hrel = p.who;
            self.hblk = false;
            if cfg.hist_t > 0 {
                self.hr_t = now + cfg.hist_t;
            }
        }
        self.approved = Set::default();
        self.apk = Set::default();
        if p.id {
            self.acct = p.who;
        }
        if self.coerce == 1 {
            self.coerce = 2;
            self.ct = 0;
        }
        if cfg.allow_t > 0 {
            self.r9t = now;
        }
    }

    /// Approvals that have aged into trust.
    fn promote(&mut self, cfg: &Settings, now: i64) {
        if cfg.age_t == 0 {
            return;
        }
        let aged = |d: Id| self.apt.get(d) >= 0 && now + 1 - self.apt.get(d) >= cfg.age_t;
        let ready = Set(self.approved.0.iter().copied().filter(|&d| aged(d)).collect());
        for &d in ready.as_slice() {
            self.pt.set(d, now + 1);
        }
        self.trusted.join(&ready);
        self.approved.drop_all(&ready);
        self.apk.drop_all(&ready);
    }
}

fn close_stage(b: &mut Bill, now: i64, resolve: Option<Resolve>) {
    b.res.push(if b.nores { Outcome::NoResult } else { b.counted(resolve) });
    b.rb = 0;
    if b.later.is_empty() && !b.more {
        return;
    }
    (b.cc, b.cct) = b.live_direct().map_or((NONE, -1), |x| (x.c, x.at));
    b.ballots = Vec::new();
    b.killed = false;
    b.outranks = false;
    b.qkb = false;
    b.silent = false;
    b.qkill = Queued::default();
    if b.later.is_empty() {
        b.waiting = true;
    } else {
        let (gap, len) = b.later.remove(0);
        b.stage += 1;
        b.start = now + 1 + gap;
        b.len = len;
        b.ex = 0;
        b.nores = false;
    }
}
