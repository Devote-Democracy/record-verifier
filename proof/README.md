# The count's proofs

What each proof of a stage's count states (SPEC.md 15.12), in Rust, so a prover can run it and anyone can rebuild it.

- `src/aggregation.rs`: one aggregator's half: it checked every selected ballot, and summed exactly the valid ones. For every table, or for the totals alone
  (SPEC.md 22.4).
- `src/selection.rs`: which ballots count, from the registry's log. `tests/selection.rs` holds it to made-up registries that the selection service's own code
  replayed (`../tests/vectors/selection-v1.json.gz`; set `SELECTION_VECTORS` to try others).
- `src/standing.rs`: standing instructions, as `selection` reads them (SPEC.md section 17).
- `src/publish.rs`: the published totals and tables are the disclosure rules applied to the two halves.
- `src/prio3.rs`, `field.rs`, `xof.rs`: the ballot check, written for a prover, where every step costs. The tests hold it to the
  general library (`prio`) under both hashes (SPEC.md 15.13), and to the draft's own vectors.
- `src/rules.rs`: the account rules, which decide which of a label's ballots counts. `tests/rules.rs` replays the reference's own
  histories (`../tests/vectors/rules-v1.json.gz`) and compares the whole state after every step.
- `src/rlog.rs`: the registry's log as `selection` reads it (SPEC.md 15.14), opened by its commitments, with no decryption.
  `tests/rlog.rs` holds it to a log the registry's own code wrote.
- `src/answer.rs`: a statement by its name, on an input's bytes. `count_statement` runs one with no proof, to see why an input is refused.
  `tests/inputs.rs` holds the inputs' format to ones an aggregator's own code wrote.
- `zkvm/`: the RISC Zero programs around those statements, and `count_prover`, which proves them. **`count_prover check <statement>
  <receipt file>`** checks a published receipt and prints the id of the program it is a proof by, and its journal. Built with `./here.sh build --release --features here` (or `cuda`) it proves in its own process, piece by
  piece (`src/pieces.rs`), and `answer` says every so often what is done so far, so that another machine can go on from there. The proof is
  the same either way. `here.sh` says why that needs a small change to RISC Zero's host, and that checking a proof doesn't.
- `programs/`: those programs as the record uses them, and `IMAGE_IDS`, their ids. They are built in a container pinned by its digest, so
  **`./programs.sh check` gives anyone the same bytes from this source** (needs Docker). `count_prover` uses these, so checking a receipt needs
  no RISC Zero tools: `cargo run --release -- check <statement> <file>` in `zkvm/`.

`cargo test` holds every statement to the reference in `../src` through `../tests/vectors/proofs-v1.json`, and tries the ways a
prover could cheat. `cargo test --release` in `zkvm/` does the same inside the prover's machine, on `programs/`.
`./here.sh test --release --features here --test pieces` breaks real proofs off and goes on with them: minutes, and on Linux (on a Mac it needs Apple's Metal compiler).

**After changing a statement,** try it with `--features local` in `zkvm/` (this needs RISC Zero's compiler: `rzup install`), then run
`./programs.sh build`, write the new ids to `IMAGE_IDS`, and add the old ones to `programs/PAST_IMAGE_IDS` with the commit that builds them. New ids are new
programs, and the results proven under the old ones must stay checkable: a proof is checked against an id alone, and that commit shows what the id stands for.

## What a proof costs

Steps per ballot in `aggregation`, measured 2026-12-28 for a plan of 2,076 cells (totals 3, area 1,953, age 48, sex 12, ethnicity
60):

| | A | B |
|---|---|---|
| `prio3-bound-v1`, with the general library | 18.3 million | 20.3 million |
| `prio3-bound-v1`, with `src/prio3.rs` | 4.4 million | 6.2 million |
| `prio3-bound-sha256-v1`, with `src/prio3.rs` | 2.5 million | 2.9 million |

For the totals alone, under SHA-256, measured 2026-12-29 with 200 ballots of the same plan: 106,000 for A and 114,000 for B, about a 24th.

TurboSHAKE128 has no circuit in the prover and SHA-256 has. What is left is almost all multiplications in the field, three per cell.

RISC Zero 3.2.0 proves on NVIDIA cards or on the processor, not on Apple's graphics chips. An Apple M3 Max, on 6 of its cores, took 28
seconds for 262,144 steps. **An `aggregation` input holds one aggregator's shares**, so it is proved only where those shares may be.

**`selection`**, measured 2026-12-28: about 210,000 steps for a ballot or an instruction, nearly all of it the signature; 50,000 for a label; 16,000 for an hour the stage
or the log runs. An hour that can't change a label's account is skipped (`Account::quiet_until`), which leaves about 10 for a label in an hour, measured 2026-12-29; it was 470.
So 1,000 labels over two weeks with 500 ballots is about 165 million, an eighth of what `aggregation` takes for one side of the same ballots.
A proof that starts at the log's restatement reads every account there once, which adds about 40,000 for a label with one bill, and 17,000 for each bill more.
`cargo run --release --example cost_selection <labels> <hours> <ballots> <file> [<bills>]` writes an input to measure, starting at a restatement if `bills` is given. **A `selection` input ties ballots to labels and devices**,
so it is proved only where A may run.

To measure a plan: `cargo run --release --example cost <plan.json> <tally scheme> <ballots> <dir>` writes both sides' inputs (`-totals`: for the totals alone), and
`cargo run --release -- steps aggregation <dir>/a-<ballots>.bin` in `zkvm/` counts their steps.
