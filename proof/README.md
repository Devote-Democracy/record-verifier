# The count's proofs

What each proof of a stage's count states (SPEC.md 15.12), in Rust, so a prover can run it and anyone can rebuild it.

- `src/aggregation.rs`: one aggregator's half: it checked every selected ballot, and summed exactly the valid ones.
- `src/publish.rs`: the published totals and tables are the disclosure rules applied to the two halves.
- **Not here yet:** `selection` (which ballots count), and the prover that turns these functions into receipts.

`cargo test` holds both to the reference in `../src` through `../tests/vectors/proofs-v1.json`, and tries the ways a prover could
cheat. `cargo run --release --example cost <plan.json> [ballots]` times the work a proof repeats.
