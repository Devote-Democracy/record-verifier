//! A stage's table plan (SPEC.md 15.1), read from its canonical JSON. The journal carries the hash of those exact bytes, and a
//! checker hashes the manifest's own, so a plan read here is the manifest's or the proof is for nothing. The rules of 15.1 are
//! the manifest checker's; here only what keeps the arithmetic in range.

use crate::{ensure, hash, hex, Result};
use prio::vdaf::prio3::Prio3Histogram;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Level {
    pub level: String,
    pub values: Vec<String>,
    pub parents: Option<Vec<usize>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Table {
    pub id: String,
    pub fields: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Plan {
    pub choices: Vec<String>,
    pub table_fields: BTreeMap<String, Vec<Level>>,
    pub tables: Vec<Table>,
}

pub const MAX_TABLE_CELLS: usize = 65536;

impl Plan {
    /// The plan and the hash of the bytes it was read from.
    pub fn read(jcs: &str) -> Result<(Plan, String)> {
        let plan: Plan = serde_json::from_str(jcs).map_err(|e| format!("the plan: {e}"))?;
        ensure(!plan.choices.is_empty(), "the plan has no choices")?;
        ensure(plan.tables.first().is_some_and(|t| t.id == "totals" && t.fields.is_empty()), "the first table must be totals")?;
        for levels in plan.table_fields.values() {
            ensure(!levels.is_empty(), "a field has no levels")?;
            for (i, l) in levels.iter().enumerate() {
                let up = levels.get(i + 1).map_or(0, |u| u.values.len());
                let p = l.parents.as_deref().unwrap_or(&[]);
                ensure(
                    p.len() == if up == 0 { 0 } else { l.values.len() } && p.iter().all(|x| *x < up),
                    "a level's parents don't fit the level above",
                )?;
            }
        }
        for (i, t) in plan.tables.iter().enumerate() {
            ensure(t.fields.len() == usize::from(i > 0), "every table but the first has one field")?;
            ensure(t.fields.iter().all(|f| plan.table_fields.contains_key(f)), "a table uses an undefined field")?;
            ensure(!plan.tables[..i].iter().any(|o| o.id == t.id), "a table is declared twice")?;
            ensure(plan.cells(t) <= MAX_TABLE_CELLS, "a table has too many cells")?;
        }
        Ok((plan, hex(&hash("proof-plan", &[jcs.as_bytes()]))))
    }

    /// How many values a table's field has at its finest level, `unstated` included; 1 for the totals.
    pub fn radix(&self, t: &Table) -> usize {
        t.fields.iter().map(|f| self.table_fields[f][0].values.len() + 1).product()
    }
    pub fn cells(&self, t: &Table) -> usize {
        self.choices.len() * self.radix(t)
    }
    pub fn vdaf(&self, t: &Table) -> Result<Prio3Histogram> {
        let n = self.cells(t);
        Prio3Histogram::new_histogram(2, n, chunk_length(n)).map_err(|e| e.to_string())
    }
}

/// The integer ceiling of the square root.
pub fn chunk_length(n: usize) -> usize {
    (1..).find(|c| c * c >= n).expect("some square is large enough")
}
