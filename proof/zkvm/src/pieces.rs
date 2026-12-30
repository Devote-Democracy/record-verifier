//! Proving a run piece by piece. RISC Zero cuts a run into pieces of a million steps; each is proven as the run reaches it and joined to
//! the ones before, so all that is done so far is one receipt of a fixed size. Kept somewhere, it lets another machine go on from there
//! when this one is taken away. A joined receipt proves what the pieces before it did, and says nothing of the input but its steps.

use crate::{env, Result};
use risc0_zkvm::{
    get_prover_server,
    sha::{Digest, Digestible},
    ExecutorImpl, ExitCode, InnerReceipt, NullSegmentRef, ProverOpts, Receipt, ReceiptClaim, SuccinctReceipt, VerifierContext,
};
use std::time::{Duration, Instant};

/// What to go on from, and where to put it. `keep` is called at most once in `every`.
pub struct Keeping<'a> {
    pub kept: Option<&'a [u8]>,
    pub every: Duration,
    pub keep: &'a mut (dyn FnMut(Vec<u8>) + Send),
}

/// The first `pieces` of a run, proven and joined.
struct Done {
    pieces: u32,
    receipt: SuccinctReceipt<ReceiptClaim>,
}

/// Which run it is part of: another program's, or another input's, is of no use.
type Run = ([u8; 32], [u8; 32]);

impl Done {
    fn write(&self, run: &Run) -> std::io::Result<Vec<u8>> {
        borsh::to_vec(&(run, self.pieces, &self.receipt))
    }
    fn read(bytes: &[u8], run: &Run) -> Option<Done> {
        let (of, pieces, receipt): (Run, u32, SuccinctReceipt<ReceiptClaim>) = borsh::from_slice(bytes).ok()?;
        let starts = receipt.claim.as_value().ok()?.pre.digest();
        (of == *run && pieces > 0 && starts == Digest::from(run.0) && receipt.verify_integrity().is_ok()).then_some(Done { pieces, receipt })
    }
}

fn other(e: impl ToString) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

/// Whether what was kept is whole and of this run, so that the proof can go on from it.
pub fn usable(kept: &[u8], id: Digest, input: &[u8]) -> bool {
    Done::read(kept, &(id.into(), input.digest().into())).is_some()
}

/// Proves the run of `elf` on `input`, going on from what was kept if that is of this run. `size`: pieces of 2^size steps. The caller checks the receipt.
pub fn prove(elf: &[u8], id: Digest, input: &[u8], size: Option<u32>, k: Keeping) -> Result<Receipt> {
    let run: Run = (id.into(), input.digest().into());
    if let Some(done) = k.kept.and_then(|b| Done::read(b, &run)) {
        // None: a later RISC Zero that cuts its pieces elsewhere. Then the kept ones are of no use.
        if let Some(receipt) = go(elf, &run, input, size, Some(done), k.every, k.keep)? {
            return Ok(receipt);
        }
    }
    go(elf, &run, input, size, None, k.every, k.keep)?.ok_or_else(|| "the pieces don't fit together".into())
}

fn go(
    elf: &[u8],
    run: &Run,
    input: &[u8],
    size: Option<u32>,
    done: Option<Done>,
    every: Duration,
    keep: &mut (dyn FnMut(Vec<u8>) + Send),
) -> Result<Option<Receipt>> {
    let from = done.as_ref().map_or(0, |d| d.pieces);
    let (mut done, mut fits, mut last) = (done, true, Instant::now());
    let session = ExecutorImpl::from_elf(env(input, size)?, elf).map_err(|e| format!("{e:#}"))?.run_with_callback(|segment| {
        if segment.index >= from {
            let server = get_prover_server(&ProverOpts::succinct())?;
            let piece = server.prove_segment(&VerifierContext::default(), &segment)?;
            if let Some(d) = done.as_ref().filter(|_| segment.index == from) {
                fits = d.receipt.claim.as_value().map_err(other)?.post.digest() == piece.claim.pre.digest();
                if !fits {
                    return Err(other("another cut").into());
                }
            }
            let piece = server.lift(&piece)?;
            let receipt = match done.take() {
                Some(d) => server.join(&d.receipt, &piece)?,
                None => piece,
            };
            let d = done.insert(Done { pieces: segment.index + 1, receipt });
            if last.elapsed() >= every {
                keep(d.write(run)?);
                last = Instant::now();
            }
        }
        Ok(Box::new(NullSegmentRef))
    });
    if !fits {
        return Ok(None);
    }
    let session = session.map_err(|e| format!("{e:#}"))?;
    if session.exit_code != ExitCode::Halted(0) {
        return Err(format!("the program ended with {:?}", session.exit_code));
    }
    // what was kept covers more than the run, or says so and stops short of its end: of no use either
    let Some(d) = done.filter(|d| d.pieces as usize == session.segments.len()) else { return Ok(None) };
    if d.receipt.claim.as_value().map_err(|e| e.to_string())?.exit_code != ExitCode::Halted(0) {
        return Ok(None);
    }
    let journal = session.journal.ok_or("the program says nothing")?.bytes;
    Ok(Some(Receipt::new(InnerReceipt::Succinct(d.receipt), journal)))
}
