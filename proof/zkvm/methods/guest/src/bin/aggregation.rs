//! One aggregator's half (SPEC.md 15.12): its journal, or no proof.
fn main() {
    risc0_zkvm::guest::env::commit_slice(&count_proof::aggregation::aggregation(&count_guest::input()).unwrap());
}
