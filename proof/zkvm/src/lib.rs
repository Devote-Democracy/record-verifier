//! The count's proof programs (SPEC.md 15.12), and running them: to count their steps, or for a receipt.

pub use count_methods::{AGGREGATION_ELF, AGGREGATION_ID, PUBLISH_ELF, PUBLISH_ID, SELECTION_ELF, SELECTION_ID};
use risc0_zkvm::{default_executor, default_prover, sha::Digest, ExecutorEnv, ProverOpts, Receipt};

pub type Result<T> = std::result::Result<T, String>;

pub struct Program {
    pub elf: &'static [u8],
    pub id: [u32; 8],
}
impl Program {
    pub fn named(name: &str) -> Option<Program> {
        match name {
            "aggregation" => Some(Program { elf: AGGREGATION_ELF, id: AGGREGATION_ID }),
            "selection" => Some(Program { elf: SELECTION_ELF, id: SELECTION_ID }),
            "publish" => Some(Program { elf: PUBLISH_ELF, id: PUBLISH_ID }),
            _ => None,
        }
    }
    /// The image id a `tally` entry's receipt names.
    pub fn image_id(&self) -> String {
        Digest::from(self.id).to_string()
    }
    /// Runs the program without proving it: its journal, and the steps a proof of it would cover.
    pub fn run(&self, input: &[u8]) -> Result<(Vec<u8>, u64)> {
        let session = default_executor().execute(env(input)?, self.elf).map_err(|e| format!("{e:#}"))?;
        Ok((session.journal.bytes.clone(), session.cycles()))
    }
    /// A receipt, already checked.
    pub fn prove(&self, input: &[u8]) -> Result<Receipt> {
        let info = default_prover().prove_with_opts(env(input)?, self.elf, &ProverOpts::succinct()).map_err(|e| format!("{e:#}"))?;
        info.receipt.verify(self.id).map_err(|e| e.to_string())?;
        Ok(info.receipt)
    }
}

fn env(input: &[u8]) -> Result<ExecutorEnv<'static>> {
    let len = u32::try_from(input.len()).map_err(|_| "the input is too long")?;
    ExecutorEnv::builder().write_slice(&[len]).write_slice(input).build().map_err(|e| e.to_string())
}
