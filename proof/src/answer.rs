//! A statement run by name, and its answer as bytes: what `count_statement` and `count_prover` write for the service that asked.

use crate::{aggregation, publish, selection, Result};
use serde::de::DeserializeOwned;

/// What a statement comes to. All but the journal are empty for any but `selection`.
pub struct Answer {
    pub journal: Vec<u8>,
    pub accounts: Vec<u8>,
    pub carried: Vec<u8>,
    pub lanes: Vec<u8>,
}

fn read<T: DeserializeOwned>(input: &[u8]) -> Result<T> {
    let (x, rest) = postcard::take_from_bytes(input).map_err(|_| "the input doesn't parse")?;
    if !rest.is_empty() {
        return Err("bytes after the input".into());
    }
    Ok(x)
}

/// Runs one statement on postcard's bytes of its `Input`.
pub fn run(statement: &str, input: &[u8]) -> Result<Answer> {
    let only = |journal| Answer { journal, accounts: vec![], carried: vec![], lanes: vec![] };
    match statement {
        "aggregation" => aggregation::aggregation(&read(input)?).map(only),
        "publish" => publish::publish(&read(input)?).map(|(journal, _)| only(journal)),
        "selection" => {
            let d = selection::selection(&read(input)?)?;
            Ok(Answer { journal: d.journal, accounts: d.accounts, carried: d.carried, lanes: d.lanes })
        }
        _ => Err("no such statement".into()),
    }
}

/// How many parts, then each behind its length (big-endian u32s): the image id, journal, receipt, accounts, carried ballots and lanes.
pub fn framed(a: &Answer, image_id: &str, receipt: &[u8]) -> Result<Vec<u8>> {
    let len = |n: usize| u32::try_from(n).map(u32::to_be_bytes).map_err(|_| "too long an answer".to_string());
    let parts = [image_id.as_bytes(), &a.journal, receipt, &a.accounts, &a.carried, &a.lanes];
    let mut out = len(parts.len())?.to_vec();
    for p in parts {
        out.extend(len(p.len())?);
        out.extend(p);
    }
    Ok(out)
}
