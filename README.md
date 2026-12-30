# Devote Public Record verifier

Check the Devote Public Record ([record.devotedemocracy.com](https://record.devotedemocracy.com))
yourself, without trusting Devote.

Devote users vote on the stages of real legislation. Every admission of a voter, every anonymous ballot,
every published row and every result goes into one append-only log, anchored in Bitcoin and Ethereum.
This package is the **specification** of that record ([SPEC.md](SPEC.md)), its **JSON Schemas**
([schemas/](schemas/)) and a **verifier library**. It works in Node 22+ and in browsers.

## What you can check

| Check | Function |
|---|---|
| An entry is well formed and canonical | `parseEntry`, `validateEnvelope` |
| A checkpoint is signed by the log | `verifyCheckpoint` |
| An entry is in the log | `verifyInclusion` |
| The log never rewrote history between two checkpoints | `verifyConsistency` |
| A published value is the one committed during the vote | `opensCommitment` |
| An admission was signed by the stated issuer | `verifySignedBody` |
| A stage's result: supersession, carry, reveals, totals, tables | `recountStage` |
| No published group is small enough to identify anyone | `checkDisclosure` (inside `recountStage`) |
| A `bound-record-v1` stage publishes nothing per ballot and one received root | `checkReceivedStage`, `auditReceivedTree` |
| Your own ballot was received as your phone recorded it (says "received", never "counted"); under a section 15 tally its shares too | `checkBoundRecord` (with `plan`) |
| A `prio3-bound-v1` or `prio3-bound-sha256-v1` result: the table plan, carries, totals, tables, the disclosure rules, the marginals | `checkTallyStage`, `checkTallyBody` |
| Prio3Histogram of draft-irtf-cfrg-vdaf-22, dependency-free, checked against the draft's vectors; with SHA-256 as its hash, against ours | `Prio3Histogram` |
| The two halves of a ballot (SPEC 15.9): their encoding, padding, the voting key's signature, the checks on arrival | `makeHalves`, `padHalf`, `arriveA`, `arriveB` |
| Anchors (SPEC 7): that the log's checkpoints are in Bitcoin and Ethereum, and since when, from this log's entries, block headers and transactions | `anchorChecker`, `publicChains` |
| Proofs by draw (SPEC 22): which results public randomness picks to be proven, and where each stage stands; `tool/check-cutoff.mjs draw` checks the randomness against public sources | `checkDraws`, `buildDrawResult`, `drawnFrom` |
| The hidden cutoff (SPEC 16): T and the beacon from drand, Ethereum and Bitcoin after P; `tool/check-cutoff.mjs` rebuilds them from public sources | `buildCutoff`, `checkCutoff`, `cutoffBeacon` |
| A bound-record stage's manifest (SPEC 15.11): its schemes, roles' keys, plan and hours; Appendix A's ladders as data | `checkBoundManifest`, `GB_LADDERS`, `BOUND_SCHEMES` |
| Intake's sealed ballot (SPEC 15.10): the fixed-size blob, Intake's checks, the signed receipt | `encodeBlob`, `parseBlob`, `blobSize`, `verifyIntakeReceipt` |

Membership proofs (Semaphore v4) are checked through the `verifyProof` option of `recountStage`. A
ready-made Semaphore verifier module and a command-line tool are coming in the next release.

## Example

```ts
import { parseVerifierKey, verifyCheckpoint, recountStage, LOG_ORIGIN } from '@devotedemocracy/record-verifier'

const logKey = await parseVerifierKey(PUBLISHED_LOG_KEY)          // from the site and this repo
const checkpoint = await verifyCheckpoint(noteText, logKey, LOG_ORIGIN)
const result = await recountStage(entries, manifestIndex)           // entries fetched from the tiles
console.log(result.totals, result.tallyMatches, result.issues)
```

## Command line

```bash
npx record-verify log     --base <tiles URL> --key <log verifier key>
npx record-verify stages  --base <tiles URL> --key <log verifier key>
npx record-verify recount --base <tiles URL> --key <log verifier key> --manifest <leaf index>
npx record-verify received --base <tiles URL> --key <log verifier key> --manifest <leaf index> --audit
npx record-verify check    --base <tiles URL> --key <log verifier key> --manifest <leaf index> --record <file> --label-secret-file <file>
npx record-verify tally    --base <tiles URL> --key <log verifier key> --manifest <leaf index>
npx record-verify anchors  --base <tiles URL> --key <log verifier key>
npx record-verify receipts --base <tiles URL> --key <log verifier key> --prover <path to count_prover> [--witness <witness key>]
```

`log` downloads every entry, checks each is canonical and valid and that they hash to the signed
checkpoint, and lists the stages. `recount` recounts one stage and compares it with the published tally.
Stages under `bound-record-v1` (SPEC.md section 14) have no rows to recount: `received` checks the stage's
rules and, with `--audit`, every shard against the root; `check` reads your own record against it.
`tally` checks such a stage's result (SPEC.md section 15), and `receipts` the proofs behind it, for every stage or for one
(`--manifest`). A stage under `proof-draw-v1` (SPEC.md section 22) may have none yet, or never: `receipts` says so, and doesn't call it proven. This package has no RISC Zero verifier, so `receipts` runs `count_prover`: build it with `cargo build --release` in
`proof/zkvm`. The programs it holds the receipts to are in `proof/programs`, and `proof/programs.sh check` rebuilds them from source.

## Develop

```bash
npm install
npm run check      # typecheck and tests
npm run build      # dist/
```

## Status

Draft 20 of the format, 2026-12-28. Its tally schemes `prio3-bound-v1` and `prio3-bound-sha256-v1` wait on the external cryptography
review. No stage's tally has been published yet. The format may still
change until the first real vote; after that, changes come as new scheme ids or envelope versions
(SPEC.md section 13).

## Licence

Apache-2.0. Implement your own verifier from SPEC.md if you prefer: that is the point.
