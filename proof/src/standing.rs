//! Standing instructions (SPEC.md section 17), as `selection` reads them: a voter's rule arrives as a signed set of parts, one ballot
//! for each choice, and where the voter cast nothing the part that matches a followed collective's stance is selected.

use crate::json::{n, obj, s, Json};
use crate::rules::{Ballot, Id, Instruction};
use crate::{domain, hash, hex};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The topics a followed collective decides; none for all of them.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Follow {
    pub collective: String,
    pub topics: Option<Vec<String>>,
}
/// A rule (17.3).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub follow: Vec<Follow>,
    /// The order topics decide in; none for the policy that takes the collectives in the order they are listed.
    pub topic_order: Option<Vec<String>>,
    /// An hour, in UTC.
    pub until: Option<String>,
}

fn list(xs: &[String]) -> Json {
    Json::Arr(xs.iter().map(|x| s(x.as_str())).collect())
}

impl Rule {
    pub fn digest(&self) -> [u8; 32] {
        let follow =
            |f: &Follow| obj([("collective", s(f.collective.as_str())), ("topics", f.topics.as_ref().map_or_else(|| s("all"), |t| list(t)))]);
        let mut rule = vec![
            ("follow", Json::Arr(self.follow.iter().map(follow).collect())),
            ("policy", s(if self.topic_order.is_some() { "topic" } else { "collective" })),
        ];
        rule.extend(self.topic_order.iter().map(|t| ("topicOrder", list(t))));
        rule.extend(self.until.iter().map(|u| ("until", s(u.as_str()))));
        hash("rule", &[&obj(rule).bytes()])
    }
    /// The choice of the first collective that decides the stage (17.4, step 3).
    fn choice<'a>(&self, stage: &'a Public) -> Option<&'a str> {
        // both are whole hours, written alike as far as the hour
        let hour = |t: &str| t.get(..13).map(str::to_string);
        if self.until.as_ref().is_some_and(|u| hour(u) < hour(&stage.lock_at)) {
            return None;
        }
        let decides = |f: &Follow, topic: &String| f.topics.as_ref().is_none_or(|t| t.contains(topic));
        let ranked: Vec<&String> = self.topic_order.iter().flatten().filter(|t| stage.topics.contains(t)).collect();
        self.follow
            .iter()
            .filter(|f| f.topics.as_ref().is_none_or(|t| t.iter().any(|t| stage.topics.contains(t))))
            .filter_map(|f| Some((ranked.iter().position(|t| decides(f, t)).unwrap_or(usize::MAX), stage.stances.get(&f.collective)?)))
            .min_by_key(|x| x.0) // the first of equals
            .map(|x| x.1.as_str())
    }
}

/// What the record says of a stage that takes instructions.
#[derive(Clone, Serialize, Deserialize)]
pub struct Public {
    pub topics: Vec<String>,
    pub choices: Vec<String>,
    /// Its `planKey`.
    pub plan: [u8; 32],
    /// Its `stanceLockAt`.
    pub lock_at: String,
    /// The choice of each collective with a stance in force on it (17.2).
    pub stances: BTreeMap<String, String>,
    /// The `standing-v1` stages that close no later than it does, in the record's order: a part they carried can count here.
    pub carriers: Vec<u64>,
}
impl Public {
    pub fn digest(&self) -> [u8; 32] {
        let json = obj([
            ("carriers", Json::Arr(self.carriers.iter().map(|c| Json::Num(*c)).collect())),
            ("choices", list(&self.choices)),
            ("planKey", s(hex(&self.plan))),
            ("stanceLockAt", s(self.lock_at.as_str())),
            ("stances", obj(self.stances.iter().map(|(k, v)| (k.as_str(), s(v.as_str()))))),
            ("topics", list(&self.topics)),
        ]);
        hash("proof-delegation", &[&json.bytes()])
    }
}

/// A set of parts as its voter signed it, carried by one stage.
#[derive(Clone, Serialize, Deserialize)]
pub struct SignedSet {
    pub label: String,
    pub epoch: u32,
    pub dseq: u32,
    /// Its carrier.
    pub manifest: u64,
    pub plan: [u8; 32],
    pub rule: Rule,
    /// Each part's ballot digest.
    pub parts: Vec<[u8; 32]>,
    /// The voting key and its signature, as a ballot's.
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub sig: Vec<u8>,
}
impl SignedSet {
    /// What the voting key signed (17.3).
    pub fn said(&self) -> Vec<u8> {
        let json = obj([
            ("dseq", Json::Num(self.dseq.into())),
            ("epoch", Json::Num(self.epoch.into())),
            ("label", s(self.label.as_str())),
            ("manifest", Json::Num(self.manifest)),
            ("parts", n(self.parts.len())),
            ("plan", s(hex(&self.plan))),
            ("rule", s(hex(&self.rule.digest()))),
            ("set", Json::Arr(self.parts.iter().map(|d| s(hex(d))).collect())),
        ]);
        [&domain("part-sig")[..], &json.bytes()].concat()
    }
}
/// A part of a set, when Intake says it arrived (ms).
#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct Part {
    pub at: u64,
    pub set: u32,
    pub part: u32,
}

/// One label's instructions, kept from proof to proof: an instruction applies until another replaces it.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Lane {
    /// The account's own lane. An instruction's `f` is its place in `given`, from 1.
    pub ins: Vec<Instruction>,
    /// The highest (epoch, sequence) that arrived.
    pub last: Option<(u32, u32)>,
    pub given: Vec<Given>,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Given {
    pub epoch: u32,
    pub dseq: u32,
    pub rule: Rule,
    /// The plans it has every part for.
    complete: Vec<[u8; 32]>,
    copies: Vec<Copy>,
    links: Vec<Link>,
}
/// A part that arrived, in order of arrival. A device may send one again on another stage.
#[derive(Clone, Serialize, Deserialize)]
struct Copy {
    at: u64,
    plan: [u8; 32],
    part: u32,
    digest: [u8; 32],
    manifest: u64,
}
/// An instruction in the chain of a stage that carried it.
#[derive(Clone, Serialize, Deserialize)]
struct Link {
    manifest: u64,
    late: bool,
    coerced: bool,
}

/// What a part that arrives makes of its instruction.
pub struct Added {
    /// The instruction has now arrived, above every other: the account hears of it under this handle.
    pub arrived: Option<Id>,
}

impl Lane {
    /// Takes a part in. Refuses one that gives an instruction a second rule.
    pub fn add(&mut self, set: &SignedSet, part: u32, at: u64, late: bool, coerced: bool) -> Option<Added> {
        let i = self.given.iter().position(|g| (g.epoch, g.dseq) == (set.epoch, set.dseq)).unwrap_or_else(|| {
            let (complete, copies, links) = (vec![], vec![], vec![]);
            self.given.push(Given { epoch: set.epoch, dseq: set.dseq, rule: set.rule.clone(), complete, copies, links });
            self.given.len() - 1
        });
        let g = &mut self.given[i];
        if g.rule != set.rule {
            return None;
        }
        g.copies.push(Copy { at, plan: set.plan, part, digest: set.parts[part as usize], manifest: set.manifest });
        match g.links.iter_mut().find(|l| l.manifest == set.manifest) {
            Some(l) => (l.late, l.coerced) = (late, l.coerced || coerced),
            None => g.links.push(Link { manifest: set.manifest, late, coerced }),
        }
        let held: BTreeSet<u32> = g.copies.iter().filter(|c| c.plan == set.plan).map(|c| c.part).collect();
        if held.len() != set.parts.len() || g.complete.contains(&set.plan) {
            return Some(Added { arrived: None });
        }
        g.complete.push(set.plan);
        let order = (set.epoch, set.dseq);
        // one that isn't above the last to arrive is only linked, and a set for another plan only adds the plan
        if self.last.is_some_and(|last| order <= last) {
            return Some(Added { arrived: None });
        }
        self.last = Some(order);
        Some(Added { arrived: Some(i as Id + 1) })
    }

    /// The part an instruction selects on a stage: its carrier and its digest (17.4, step 3).
    pub fn select(&self, handle: Id, stage: &Public) -> Option<(u64, [u8; 32])> {
        let g = &self.given[handle as usize - 1];
        if !g.complete.contains(&stage.plan) {
            return None;
        }
        let choice = g.rule.choice(stage)?;
        let part = stage.choices.iter().position(|c| c == choice)? as u32;
        // the first copy whose verify key is known when the stage is counted
        let copy = g.copies.iter().find(|c| c.plan == stage.plan && c.part == part && stage.carriers.binary_search(&c.manifest).is_ok())?;
        Some((copy.manifest, copy.digest))
    }

    /// The label's chain for a stage that carried parts of its instructions (17.6), and when the first of them came.
    pub fn chain(&self, manifest: u64) -> Option<((u64, [u8; 32]), Vec<String>)> {
        let mut here: Vec<(&Given, &Link)> = self.given.iter().filter_map(|g| Some((g, g.links.iter().find(|l| l.manifest == manifest)?))).collect();
        here.sort_by_key(|(g, _)| (g.epoch, g.dseq));
        let mut first = None;
        let mut note = false;
        let mut links = vec![];
        for (i, (g, l)) in here.into_iter().enumerate() {
            note |= l.coerced;
            let mut parts: Vec<&Copy> = g.copies.iter().filter(|c| c.manifest == manifest).collect();
            first = first.into_iter().chain(parts.iter().map(|c| (c.at, c.digest))).min();
            parts.sort_by_key(|c| (c.plan, c.part));
            let rows = parts.iter().map(|c| Json::Arr(vec![s(hex(&c.plan)), Json::Num(c.part.into()), s(hex(&c.digest))])).collect();
            links.push(format!(
                "{{\"coercionNote\":{note},\"dseq\":{},\"epoch\":{},\"late\":{},\"n\":{},\"parts\":\"{}\",\"rule\":\"{}\"}}",
                g.dseq,
                g.epoch,
                l.late,
                i + 1,
                hex(&hash("deleg-parts", &[&Json::Arr(rows).bytes()])),
                hex(&g.rule.digest())
            ));
        }
        Some((first?, links))
    }
}

/// Every label's lane, in the state's order of labels, as one proof hands them to the next.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Lanes(pub Vec<Lane>);
/// A label's instruction as it stood in the bill's next stage, if that opened in the tick that closed the last.
pub type Placed = (u32, Ballot);
