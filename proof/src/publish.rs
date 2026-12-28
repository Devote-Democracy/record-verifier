//! B's publishing step (SPEC.md 15.6): the published totals and tables are the disclosure rules applied to TA + TB.

use crate::aggregation::agg_hash;
use crate::json::{n, obj, s, Json};
use crate::plan::{Level, Plan};
use crate::{ensure, hash, hex, Result};
use prio::codec::Decode;
use prio::field::Field128;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::io::Cursor;

#[derive(Clone, Serialize, Deserialize)]
pub struct Input {
    pub manifest: u64,
    /// The plan's canonical JSON.
    pub plan: String,
    /// The canonical JSON of the manifest's k, l, maxWithheldShare and minChoiceSupport.
    pub disclosure: String,
    pub valid: u64,
    pub invalid: u64,
    /// The encoded aggregate shares, in the plan's table order.
    pub ta: Vec<Vec<u8>>,
    pub tb: Vec<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Disclosure<'a> {
    k: u64,
    l: u64,
    #[serde(borrow)]
    max_withheld_share: &'a RawValue,
    min_choice_support: u64,
}

/// The journal, and the result it names: what the `tally` entry has to publish.
pub fn publish(input: &Input) -> Result<(Vec<u8>, Vec<u8>)> {
    let (plan, plan_hash) = Plan::read(&input.plan)?;
    let d: Disclosure = serde_json::from_str(&input.disclosure).map_err(|e| format!("the disclosure rules: {e}"))?;
    let share: f64 = d.max_withheld_share.get().parse().map_err(|_| "maxWithheldShare isn't a number")?;
    let count = plan.tables.len();
    ensure(input.ta.len() == count && input.tb.len() == count, "one aggregate share per table is needed")?;

    let mut cells = Vec::with_capacity(count);
    for (i, t) in plan.tables.iter().enumerate() {
        let (a, b) = (decode(&input.ta[i], plan.cells(t))?, decode(&input.tb[i], plan.cells(t))?);
        let sum = a.into_iter().zip(b).map(|(a, b)| u128::from(a + b)).collect::<Vec<_>>();
        ensure(sum.iter().all(|x| *x <= input.valid as u128), "a cell exceeds the valid ballots: the shares are corrupt")?;
        let sum: Vec<u64> = sum.into_iter().map(|x| x as u64).collect();
        ensure(sum.iter().sum::<u64>() == input.valid, "a table doesn't sum to the valid ballots: the shares are corrupt")?;
        cells.push(sum);
    }
    let marginal = |i: usize| -> Vec<u64> { cells[i].chunks(plan.radix(&plan.tables[i])).map(|c| c.iter().sum()).collect() };
    let totals = marginal(0);
    let marginals = if (0..count).all(|i| marginal(i) == totals) { "ok" } else { "mismatch" };

    let mut out = vec![("valid", n(input.valid as usize)), ("invalid", n(input.invalid as usize)), ("marginals", s(marginals))];
    if input.valid < d.k {
        out.extend([("result", s("none")), ("reason", s("below-k"))]);
    } else {
        let limit = (share * input.valid as f64).floor();
        let rules = Rules { k: d.k, l: d.l, support: d.min_choice_support, counted: input.valid };
        let (mut tables, mut report) = (vec![], vec![]);
        for (i, t) in plan.tables.iter().enumerate().skip(1) {
            let ladder = &plan.table_fields[&t.fields[0]];
            // the finest level that withholds little enough, else the coarsest
            let (mut level, mut at) = (0, suppress(groups_at(&plan, ladder, 0, &cells[i]), &rules));
            while at.withheld.iter().sum::<u64>() as f64 > limit && level + 1 < ladder.len() {
                level += 1;
                at = suppress(groups_at(&plan, ladder, level, &cells[i]), &rules);
            }
            let name = |v: usize| ladder[level].values.get(v).map_or("unstated", |x| x.as_str());
            let rows = at.groups.iter().enumerate().filter(|(v, _)| at.published[*v]);
            let rows = rows.map(|(v, g)| obj([("value", s(name(v))), ("counts", counts(&plan, g))])).collect();
            let withheld: u64 = at.withheld.iter().sum();
            let mut table = vec![("id", s(&t.id)), ("field", s(&t.fields[0])), ("level", s(&ladder[level].level)), ("rows", Json::Arr(rows))];
            if withheld > 0 {
                table.push(("withheld", obj([("rows", n(withheld as usize)), ("counts", counts(&plan, &at.withheld))])));
            }
            tables.push(obj(table));
            let hidden = at.groups.iter().enumerate().filter(|(v, g)| !at.published[*v] && g.iter().any(|x| *x > 0)).count();
            report.push(obj([
                ("id", s(&t.id)),
                ("level", s(&ladder[level].level)),
                ("groupsWithheld", n(hidden)),
                ("rowsWithheld", n(withheld as usize)),
            ]));
        }
        out.extend([
            ("result", s("counted")),
            ("totals", counts(&plan, &totals)),
            ("tables", Json::Arr(tables)),
            (
                "disclosureReport",
                obj([
                    ("k", n(d.k as usize)),
                    ("l", n(d.l as usize)),
                    ("minChoiceSupport", n(d.min_choice_support as usize)),
                    ("maxWithheldShare", Json::Raw(d.max_withheld_share.get().into())),
                    ("counted", n(input.valid as usize)),
                    ("tables", Json::Arr(report)),
                ]),
            ),
        ]);
    }
    let result = obj(out).bytes();
    let hashes = |name: &str, x: &[Vec<u8>]| obj(plan.tables.iter().zip(x).map(|(t, e)| (t.id.clone(), s(agg_hash(name, &t.id, e)))));
    let journal = obj([
        ("disclosure", s(hex(&hash("proof-disclosure", &[input.disclosure.as_bytes()])))),
        ("invalid", n(input.invalid as usize)),
        ("manifest", n(input.manifest as usize)),
        ("plan", s(plan_hash)),
        ("result", s(hex(&hash("proof-result", &[&result])))),
        ("statement", s("publish")),
        ("ta", hashes("agg-a", &input.ta)),
        ("tb", hashes("agg-b", &input.tb)),
        ("v", n(1)),
        ("valid", n(input.valid as usize)),
    ]);
    Ok((journal.bytes(), result))
}

fn decode(bytes: &[u8], cells: usize) -> Result<Vec<Field128>> {
    ensure(bytes.len() == 16 * cells, "an aggregate share has the wrong length")?;
    let mut c = Cursor::new(bytes);
    (0..cells).map(|_| Field128::decode(&mut c).map_err(|e| e.to_string())).collect()
}

fn counts(plan: &Plan, g: &[u64]) -> Json {
    obj(plan.choices.iter().zip(g).map(|(c, x)| (c.clone(), n(*x as usize))))
}

/// A table's groups at one level: per value (unstated last), counts per choice.
fn groups_at(plan: &Plan, ladder: &[Level], level: usize, cells: &[u64]) -> Vec<Vec<u64>> {
    let finest = ladder[0].values.len();
    let mut groups = vec![vec![0; plan.choices.len()]; ladder[level].values.len() + 1];
    for (choice, row) in cells.chunks(finest + 1).enumerate() {
        for (v, x) in row.iter().enumerate() {
            let g = if v == finest {
                ladder[level].values.len()
            } else {
                ladder[..level].iter().fold(v, |g, l| l.parents.as_ref().expect("checked by Plan::read")[g])
            };
            groups[g][choice] += x;
        }
    }
    groups
}

struct Rules {
    k: u64,
    l: u64,
    support: u64,
    counted: u64,
}
impl Rules {
    fn passes(&self, g: &[u64]) -> bool {
        let rows: u64 = g.iter().sum();
        let shown = || g.iter().filter(|x| **x > 0);
        rows >= self.k && (rows == self.counted || (shown().count() as u64 >= self.l && shown().all(|x| *x >= self.support)))
    }
}

struct Suppressed {
    groups: Vec<Vec<u64>>,
    published: Vec<bool>,
    withheld: Vec<u64>,
}

/// Primary and secondary suppression at one level.
fn suppress(groups: Vec<Vec<u64>>, rules: &Rules) -> Suppressed {
    let size = |g: &[u64]| g.iter().sum::<u64>();
    let mut published: Vec<bool> = groups.iter().map(|g| size(g) > 0 && rules.passes(g)).collect();
    loop {
        let mut withheld = vec![0; groups[0].len()];
        for (g, _) in groups.iter().zip(&published).filter(|(_, p)| !**p) {
            withheld.iter_mut().zip(g).for_each(|(w, x)| *w += x);
        }
        // the first of the smallest published groups joins a remainder that could be told apart
        let next = (size(&withheld) > 0 && !rules.passes(&withheld))
            .then(|| (0..groups.len()).filter(|i| published[*i]).min_by_key(|i| size(&groups[*i])))
            .flatten();
        match next {
            Some(i) => published[i] = false,
            None => return Suppressed { groups, published, withheld },
        }
    }
}
