//! The selectioned numbers (SPEC.md 15.12): their journal, or no proof.
fn main() {
    risc0_zkvm::guest::env::commit_slice(&count_proof::selection::selection(&count_guest::input()).unwrap().journal);
}
