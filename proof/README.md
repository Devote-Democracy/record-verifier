# The count's proofs

What each proof of a stage's count states (SPEC.md 15.12), in Rust, so a prover can run it and anyone can rebuild it.

- `src/aggregation.rs`: one aggregator's half: it checked every selected ballot, and summed exactly the valid ones.
- `src/publish.rs`: the published totals and tables are the disclosure rules applied to the two halves.
- `src/prio3.rs`, `field.rs`, `xof.rs`: the ballot check, written for a prover, where every step costs. The tests hold it to the
  general library (`prio`) and to the draft's own vectors.
- `src/rules.rs`: the account rules, which decide which of a label's ballots counts. `tests/rules.rs` replays the reference's own
  histories (`../tests/vectors/rules-v1.json.gz`) and compares the whole state after every step. `selection` will be built on it.
- `zkvm/`: the RISC Zero programs around those statements, and `count_prover`, which runs or proves them.
- **Not here yet:** `selection` itself (reading the registration log and committing to the ballots chosen), and a build
  of `zkvm/` that gives everyone the same image ids.

`cargo test` holds both statements to the reference in `../src` through `../tests/vectors/proofs-v1.json`, and tries the ways a
prover could cheat. `cargo test --release` in `zkvm/` does the same inside the prover's machine; it needs RISC Zero's tools
(`rzup install`, 3.2.0).

## What a proof costs

Steps per ballot in `aggregation`, measured 2026-12-28 for a plan of 2,076 cells (totals 3, area 1,953, age 48, sex 12, ethnicity
60):

| | A | B |
|---|---|---|
| With the general library | 18.3 million | 20.3 million |
| With `src/prio3.rs` | 4.4 million | 6.2 million |

About 60% of B's steps now are TurboSHAKE128, which the prover has no circuit for. It has one for SHA-256: hashing one ballot's row
takes it 37,000 steps.

RISC Zero 3.2.0 proves on NVIDIA cards or on the processor, not on Apple's graphics chips. An Apple M3 Max, on 6 of its cores, took 28
seconds for 262,144 steps. **An `aggregation` input holds one aggregator's shares**, so it is proved only where those shares may be.

To measure a plan: `cargo run --release --example cost <plan.json> <ballots> <dir>` writes both inputs, and
`cargo run --release -- steps aggregation <dir>/a-<ballots>.bin` in `zkvm/` counts their steps.
