//! The count's proof programs (SPEC.md 15.12), and running them: to count their steps, or for a receipt.

use count_proof::answer::{framed, run as statement};
#[cfg(feature = "here")]
pub mod pieces;

use risc0_zkvm::{
    default_executor,
    sha::{Digest, Digestible},
    ExecutorEnv, Receipt,
};
#[cfg(not(feature = "here"))]
use risc0_zkvm::{default_prover, ProverOpts};
use std::time::Duration;

pub type Result<T> = std::result::Result<T, String>;

/// Why there is no answer to a job.
pub enum Failed {
    /// The statement refuses the input: it always will.
    Refused(String),
    /// Something else went wrong: the same job may work later.
    Prover(String),
}

/// A job's answer, framed: the statement run as it is, for the state only its asker gets, and a proof that says the same. `kept` is what an
/// earlier try had done of it (nothing if there is none); `keep` gets what this one has done, about once in `every`.
pub fn answer(
    name: &str,
    input: &[u8],
    kept: &[u8],
    every: Duration,
    keep: &mut (dyn FnMut(Vec<u8>) + Send),
) -> std::result::Result<Vec<u8>, Failed> {
    let program = Program::named(name).ok_or_else(|| Failed::Prover("no such statement".into()))?;
    let said = statement(name, input).map_err(Failed::Refused)?;
    let receipt = program.prove_on(input, None, kept, every, keep).map_err(Failed::Prover)?;
    if receipt.journal.bytes != said.journal {
        return Err(Failed::Prover("the proof says something else than the statement".into()));
    }
    framed(&said, &program.image_id(), &file(&receipt)?).map_err(Failed::Prover)
}

/// A receipt as its file (SPEC.md 15.7).
pub fn file(receipt: &Receipt) -> std::result::Result<Vec<u8>, Failed> {
    borsh::to_vec(receipt).map_err(|e| Failed::Prover(e.to_string()))
}

/// Checks a receipt file against the program of that statement, or one that was it before (`../programs/PAST_IMAGE_IDS`). Returns the image id it
/// holds under and its journal.
pub fn check(name: &str, file: &[u8]) -> Result<(String, Vec<u8>)> {
    held(&accepted(name)?, file)
}

/// The ids a statement's receipts are taken under, the program's own first.
pub fn accepted(name: &str) -> Result<Vec<Digest>> {
    let program = Program::named(name).ok_or("no such statement")?;
    let mut ids = vec![program.id];
    for (statement, id, _) in past(include_str!("../../programs/PAST_IMAGE_IDS"))? {
        if statement == name {
            ids.push(id);
        }
    }
    Ok(ids)
}

/// The programs the record used before: `<statement> <image id> <the commit whose source builds it>` on a line, `#` before a remark.
pub fn past(list: &str) -> Result<Vec<(&str, Digest, &str)>> {
    let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let digest = |s: &str| Digest::from(std::array::from_fn::<u8, 32, _>(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex")));
    list.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| match l.split(' ').collect::<Vec<_>>()[..] {
            [name @ ("selection" | "aggregation" | "publish"), id, commit] if hex(id, 64) && hex(commit, 40) => Ok((name, digest(id), commit)),
            _ => Err(format!("not a past program: {l}")),
        })
        .collect()
}

/// Which of these programs a receipt file is a proof by, and its journal.
pub fn held(ids: &[Digest], file: &[u8]) -> Result<(String, Vec<u8>)> {
    let receipt: Receipt = borsh::from_slice(file).map_err(|e| format!("not a receipt: {e}"))?;
    let mut why = String::from("no program to check it against");
    for id in ids {
        match receipt.verify(*id) {
            Ok(()) => return Ok((id.to_string(), receipt.journal.bytes)),
            // the program's own answer is the one to tell
            Err(e) if *id == ids[0] => why = e.to_string(),
            Err(_) => {}
        }
    }
    Err(format!("the receipt doesn't hold: {why}"))
}

pub struct Program {
    elf: Vec<u8>,
    id: Digest,
}
impl Program {
    pub fn named(name: &str) -> Option<Program> {
        let elf = built(name)?;
        let id = risc0_binfmt::compute_image_id(&elf).expect("a built program");
        Some(Program { elf, id })
    }
    /// The image id a `tally` entry's receipt names.
    pub fn image_id(&self) -> String {
        self.id.to_string()
    }
    /// Runs the program without proving it: its journal, and the steps a proof of it would cover.
    pub fn run(&self, input: &[u8]) -> Result<(Vec<u8>, u64)> {
        let session = default_executor().execute(env(input, None)?, &self.elf).map_err(|e| format!("{e:#}"))?;
        Ok((session.journal.bytes.clone(), session.cycles()))
    }
    /// Whether what was kept of a proof is whole and of this run.
    #[cfg(feature = "here")]
    pub fn goes_on_from(&self, kept: &[u8], input: &[u8]) -> bool {
        pieces::usable(kept, self.id, input)
    }
    /// A receipt, already checked.
    pub fn prove(&self, input: &[u8]) -> Result<Receipt> {
        self.prove_on(input, None, &[], Duration::MAX, &mut |_| ())
    }
    /// The same, going on from what was kept of an earlier try (`pieces`). `size`: in pieces of 2^size steps, RISC Zero's own size if none.
    #[cfg(feature = "here")]
    pub fn prove_on(&self, input: &[u8], size: Option<u32>, kept: &[u8], every: Duration, keep: &mut (dyn FnMut(Vec<u8>) + Send)) -> Result<Receipt> {
        let receipt = pieces::prove(&self.elf, self.id, input, size, pieces::Keeping { kept: Some(kept), every, keep })?;
        receipt.verify(self.id).map_err(|e| e.to_string())?;
        Ok(receipt)
    }
    /// Through an installed r0vm, which proves in one go: nothing is kept.
    #[cfg(not(feature = "here"))]
    pub fn prove_on(&self, input: &[u8], size: Option<u32>, _: &[u8], _: Duration, _: &mut (dyn FnMut(Vec<u8>) + Send)) -> Result<Receipt> {
        let info = default_prover().prove_with_opts(env(input, size)?, &self.elf, &ProverOpts::succinct()).map_err(|e| format!("{e:#}"))?;
        info.receipt.verify(self.id).map_err(|e| e.to_string())?;
        Ok(info.receipt)
    }
}

/// The programs the record names (`../programs`, whose build anyone can repeat with `../programs.sh check`).
#[cfg(not(feature = "local"))]
fn built(name: &str) -> Option<Vec<u8>> {
    let program: &[u8] = match name {
        "aggregation" => include_bytes!("../../programs/aggregation"),
        "selection" => include_bytes!("../../programs/selection"),
        "publish" => include_bytes!("../../programs/publish"),
        _ => return None,
    };
    Some(risc0_binfmt::ProgramBinary::new(program, risc0_zkos_v1compat::V1COMPAT_ELF).encode())
}

#[cfg(feature = "local")]
fn built(name: &str) -> Option<Vec<u8>> {
    match name {
        "aggregation" => Some(count_methods::AGGREGATION_ELF.to_vec()),
        "selection" => Some(count_methods::SELECTION_ELF.to_vec()),
        "publish" => Some(count_methods::PUBLISH_ELF.to_vec()),
        _ => None,
    }
}

pub(crate) fn env(input: &[u8], size: Option<u32>) -> Result<ExecutorEnv<'static>> {
    let len = u32::try_from(input.len()).map_err(|_| "the input is too long")?;
    let mut env = ExecutorEnv::builder();
    if let Some(size) = size {
        env.segment_limit_po2(size);
    }
    // the same numbers in every run of this input, for a prover that knows of it (here.sh)
    env.env_var("RANDOM_SEED", &input.digest().to_string());
    env.write_slice(&[len]).write_slice(input).build().map_err(|e| e.to_string())
}
