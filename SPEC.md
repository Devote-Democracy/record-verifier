# The Devote Public Record: format and verification, version 1

Status: **draft 32**, 2026-12-31. Draft 3 added the bound record (`bound-record-v1`, section 14) for new
stages; draft 4 added its tally (`prio3-bound-v1`, section 15), pending the external cryptography review;
draft 5 added the ballot halves the phone sends A and B (15.9); draft 6 pads them to one size per stage and
adds Intake's sealed ballot and receipt (15.10); draft 7 adds the hidden cutoff (`hidden-cutoff-v1`, section 16), which
draft 8 draws as a whole hour; draft 9 fixes a bound-record stage's manifest (15.11) and Appendix A's value lists; draft 10 adds standing delegation (section 17); draft 11 adds the release of voters' records (`release-v1`, section 18);
draft 15 adds the registry's anchored heads (section 19); draft 16 approved app builds (section 20); draft 17 the machine list on
Ethereum (section 21); draft 19 a second hash for the tally (`prio3-bound-sha256-v1`, 15.13); draft 20 the form of the registry's log that a proof can read (15.14); draft 21 what a hostile half may not do (14.3, 15.5, 15.9); draft 22 what the `selection` receipt states (15.12), and padding leaves it can check (14.3); draft 23 the registry's restatement, where a proof can start (15.14); draft 24 what a receipt's file is (15.7).
Earlier stages keep the rules of draft 2 (see the changelog at the end). This document is the single definition of the record's format.
Devote's own services, and anyone who wants to check Devote, implement from it. The JSON Schemas in
`schemas/` are normative for entry shapes; this text is normative for everything else.

Key words: MUST, SHOULD and MAY are used as in RFC 2119.

## 1. What the record is

Devote users vote on stages of legislation. The record lets anyone check, without trusting Devote:

1. **Nothing was altered or dropped.** Every entry is in one append-only Merkle log. Its checkpoints
   are countersigned by witnesses and anchored in Bitcoin and Ethereum.
2. **The results add up.** Every counted ballot is published at close, with commitments made during
   the vote, and anyone can recount.
3. **Every ballot came from an admitted elector, at most once per scope.** Each ballot carries an
   anonymous membership proof and a nullifier.
4. **No published ballot identifies anyone.** Published rows meet the disclosure rules stated in the
   stage's manifest, and anyone can check that.

The record never contains names, account ids, network addresses or per-ballot timestamps.

Points 2 and 3 describe stages under `reveal-and-count-v1`. Stages under `bound-record-v1` (section 14)
publish nothing per ballot: no rows, no reveals, no nullifiers. Their results are checked through the
stage's tally scheme, and each voter checks their own ballot against one published root.

## 2. The log

- The log follows **C2SP tlog-tiles**: tiles and entry bundles served as static files.
- Its **origin** is `record.devotedemocracy.com/log/v1`.
- Each log entry is the **canonical JSON** (section 3) of one envelope, encoded as UTF-8.
- **Leaf hash:** `SHA-256(0x00 || entry)`. **Interior node:** `SHA-256(0x01 || left || right)`,
  as in RFC 9162.
- **Checkpoints** are C2SP tlog-checkpoint signed notes, signed by the log key (Ed25519) under the key
  name equal to the origin.
- **Witnesses** add cosignatures per C2SP tlog-cosignature.
- **Anchors** (section 7) fix checkpoints in public chains.
- Verifiers MUST check:
  - inclusion proofs for entries they rely on;
  - consistency proofs between every pair of checkpoints they have seen.
- **Copies** of the log MAY be served elsewhere, with the same file names. A reader takes the whole log from one place: a copy
  may be some entries behind, so files of two places are never mixed. A checkpoint from any place, signed by the log key,
  whose root isn't that of the same number of entries read elsewhere proves the log signed two records.

## 3. Canonical JSON

Entries are serialised with **RFC 8785 (JSON Canonicalization Scheme)**:
- object members sorted by UTF-16 code units;
- no insignificant whitespace;
- numbers in ECMAScript shortest form;
- strings with the minimal escaping of RFC 8785.

Integers that may exceed 2^53 (for example field elements and nullifiers) are carried as **decimal
strings**. Binary values are **lowercase hex** (hashes) or **base64url without padding** (keys,
ciphertexts, signatures), as each schema field says.

## 4. Envelope

```json
{ "v": 1, "type": "<entry type>", "schemes": { "<port>": "<scheme id>" }, "body": { } }
```

- `v` MUST be `1`.
- `schemes` is required on `manifest` entries and optional elsewhere.
- A verifier that meets an unknown `type` or scheme id MUST report it rather than skip it.

### Entry types

| type | Written | What it holds |
|---|---|---|
| `manifest` | when a stage opens | The stage's rules, schemes, choices, frozen group roots, encryption key, disclosure rules |
| `admission` | when a credential is admitted | A credential commitment joining a franchise group, with the issuer's signature |
| `revocation` | when a credential is retired | Stops a commitment voting from the next manifest on |
| `ballot` | as ballots arrive, in batches | One anonymous row: commitments, ciphertext, membership proof, nullifier |
| `reveal` | at close | The published value and salt of each counted ballot's fields, at the level disclosure control allowed |
| `tally` | at close | Results, tables and the disclosure report |
| `snapshot` | hourly during a vote | A **hash** of the internal live snapshot; the snapshot itself is published after close |
| `query` | per enclave query | What was asked of the live data and when (never the answer) |
| `audit` | periodically | Eligibility checks: member counts, billing reconciliation, sampling |
| `appBuild` | per app release | The hash of a released app build |
| `builds` | when a stage's approved builds change (`app-builds-v1`) | The builds added to or taken off one open stage's list, and why (section 20) |
| `anchor` | per anchor | Proof that a checkpoint was fixed in a public chain |
| `received` | at close (`bound-record-v1` and `-v2`) | One root over every voting key's chain head: every ballot received, counted or not (section 14); under `-v2` also the delegation root (17.6) |
| `collective` | when a collective registers, rotates keys or closes (`stance-v1`) | Its id, its admins' stance keys, the publisher's admission signature (17.2) |
| `stance` | before a stage's stance lock (`stance-v1`) | One collective's signed choice on one stage (17.2) |
| `follows` | at a `standing-v1` stage's close (`follows-v1`) | Each collective's vote-follower count, noised, above a floor (17.5) |
| `draw` | about monthly (`proof-draw-v1`) | Which results the next draw picks from, how many, and when (section 22) |
| `drawResult` | once the draw's randomness has settled | The public randomness, and the stages it picked to be proven (section 22) |
| `proof` | when a stage's proofs are ready (`proof-draw-v1`) | Its receipts, published after its result (section 22) |
| `registry` | hourly while the registry runs (`registry-head-v1`) | The head of the registry's own log, signed by the registry (section 19) |

## 5. Schemes (version 1 registry)

| Port | Scheme id | Meaning |
|---|---|---|
| admission | `devote-issued-v1` | Devote's admission key signs each admission after identity verification |
| membership | `semaphore-v4` | Semaphore v4 groups (one per franchise); Groth16 proofs; nullifier per scope |
| encryption | `hpke-xwing-v1` | HPKE with the X-Wing hybrid KEM (X25519 + ML-KEM-768), HKDF-SHA256, AES-256-GCM |
| transport | `ohttp-v1` | Oblivious HTTP relay with random send delays (not checkable from the record; stated for transparency) |
| tally | `reveal-and-count-v1` | Section 9. Stages that use `bound-record-v1` MUST NOT use it |
| tally | `prio3-bound-v1` | Section 15: Prio3Histogram shares counted by two aggregators, with proofs. Only with `bound-record-v1` |
| record | `bound-record-v1` | Section 14: per-key ballot chains, one received root, and the voter's bound record |
| record | `bound-record-v2` | Section 17: `bound-record-v1` plus delegation chains and the delegation record |
| tally | `prio3-bound-v2` | Section 17.8: `prio3-bound-v1` plus delegation parts. Only with `bound-record-v2` |
| tally | `prio3-bound-sha256-v1`, `prio3-bound-sha256-v2` | 15.13: `prio3-bound-v1` and `-v2` with SHA-256 as Prio3's hash |
| delegation | `standing-v1` | Section 17: standing delegation to a collective, applied at close |
| stance | `stance-v1` | Section 17.2: collectives' signed stances on the log |
| builds | `app-builds-v1` | Section 20: the app builds a stage takes ballots from |
| proof | `proof-draw-v1` | Section 22: results are published at once, and stages picked by public randomness are proven afterwards |
| disclosure | `sdc-kl-v1` | Section 10 |
| slice | `confidential-space-dp-v1` | Live slices from an attested Google Confidential Space workload, minimum group size plus differential-privacy noise |
| anchor | `ots-bitcoin-v1`, `ethereum-l1-v1` | Section 7 |
| dataStore | `arweave-v1`, `gcs-mirror-v1`, `zenodo-v1` | Where entries and bundles are also kept |

A new approach is a new scheme id. Entries under older ids stay verifiable by the rules for those ids.

A manifest without a `record` port is a `reveal-and-count-v1` stage, read by sections 6 to 10 as before.
The tally scheme of `bound-record-v1` stages is `prio3-bound-v1` (section 15) or `prio3-bound-sha256-v1` (15.13). A verifier reports any
other tally scheme on such a stage as unknown, as section 4 requires.

## 5a. What is voted on

A manifest's `kind` says what kind of decision the stage is, and `choices` lists its choice ids, with
display text in `choiceLabels`. The defaults for Great Britain:

| `kind` | `choices` |
|---|---|
| `bill-stage`, `motion` | `aye`, `no`, `abstain` |
| `si-negative`, `treaty` | `object`, `dont-object`, `abstain` |
| `si-affirmative` | `approve`, `reject`, `abstain` |
| `lords-amendments` | `agree`, `disagree`, `abstain` |
| `lcm` | `consent`, `withhold-consent`, `abstain` |
| `nomination` | `confirm`, `reject`, `abstain` |

Verifiers treat choice ids as opaque. Labels are for display only.

## 6. Ballots, rows and commitments

A voter's phone sends three kinds of **row** for one vote. Each is a separate `ballot` entry with its
own nullifier scope, so rows can't be linked to each other.

| rowType | Fields (committed) | Nullifier scope | Revealed at close |
|---|---|---|---|
| `main` | `choice`, `carry`, `area` | `bill:<billKey>` | yes, at disclosure-controlled levels |
| `demographic` | `choice`, `carry`, `value` (of `dimension`, stated in clear) | `bill:<billKey>/dim:<dimension>` | yes, at disclosure-controlled levels |
| `full` | none (contents only in the ciphertext) | `bill:<billKey>/full` | never |

### Fields and levels

Each field has a **ladder** of levels, given in the manifest. For example, `area`:
`constituency` → `region` → `nation`. Single-level fields (`choice`, `carry`) use the level `value`.

### Commitments

For every field, and every level of that field's ladder, the phone draws a fresh 32-byte random salt and
computes:

```
commitment = hex( SHA-256( "devote-record/commit/v1" || 0x00 || JCS([field, level, value]) || salt ) )
```

- `value` is the field's value at that level: the constituency code at `constituency`, its region at
  `region`, and so on.
- `carry` values are JSON booleans; all others are strings.

### The message bound by the proof

```
message = hex( SHA-256( JCS({ "commitments": <commitments object>, "ciphertext": SHA-256(ciphertext.ct bytes) as hex }) ) )
```

How the values are passed to Semaphore v4 (`generateProof` and `verifyProof`):
- **message:** the 32 bytes of `message` as a big-endian unsigned integer.
- **scope:** the big-endian unsigned integer of `SHA-256(UTF-8(scope string))`, for example
  `SHA-256("bill:<billKey>")`. The scope string itself is too long for Semaphore's 31-byte string form.
- Semaphore then hashes both, as v4 always does. The proof's public `nullifier` and `merkleTreeRoot`
  MUST equal the ballot's `nullifier` and `groupRoot`.

A ballot whose proof doesn't bind its commitments and ciphertext is invalid.

The message binds `ct` but not `enc`. Changing `enc` can only make a row undecryptable, never change
what it says. The voter's phone checks that its exact entry is in the log (section 8), so a changed
`enc` is caught there.

### Proofs and groups

- A ballot's `proof.merkleTreeDepth` MUST equal the `depth` frozen for its franchise in the manifest.
  Every proof in a stage then has the same shape, and the depth says nothing about the voter.
- Phones MUST build their own Merkle path from public data (section 11). They MUST never ask a server for
  "my" path, which would reveal which commitment is theirs. Two ways count as building from public data:
  - from the whole list of admissions; or
  - for large groups, from the voter's own **block** of admissions plus the published **block roots**.
    Blocks are aligned runs of `blockSize` leaves (a power of two, 65,536 by default) in admission
    order, each a complete subtree of the group's tree (the last may be partial). The manifest records
    `blockSize` and `blockRootsSha256` for each franchise. The block-roots file, a JSON array of the
    roots in order as decimal strings, is published next to the log at
    `groups/<manifest leaf index>/<franchise>.json`, in canonical form (JCS, e.g. `["123","456"]`).
    `blockRootsSha256` is the lowercase hex `SHA-256` of those canonical bytes.
    Anyone can recompute it from the admissions and check its hash, and the roots must combine to
    `groupRoots[franchise].root`. Fetching one block tells whoever serves it only which block of
    `blockSize` people a phone belongs to. Phones SHOULD fetch blocks through the relay, and the vote
    itself stays anonymous across the whole group.

### Encryption (`hpke-xwing-v1`)

Every row, including demographic and full rows, carries a ciphertext:
- **Algorithm:** HPKE base mode with the X-Wing KEM (X25519 + ML-KEM-768), HKDF-SHA256 and AES-256-GCM.
- **Recipient key:** the stage's encryption key (`manifest.encryption`).
- **`info`:** the bytes `devote-record/row/v1`.
- **`aad`:** `JCS({ "keyId": ..., "rowType": ..., "scope": ... })`, so a ciphertext only opens as the row
  it was made for.
- **Plaintext:** canonical JSON, zero-padded to a multiple of 512 bytes. JSON never contains a NUL byte,
  so the padding is unambiguous.
  - **main and demographic rows:** `{ "v": 1, "rowType": ..., "dimension"?: ..., "fields": { <field>:
    { <level>: { "value": ..., "salt": <base64url> } } } }`. These are the openings of every commitment.
  - **full rows:** `{ "v": 1, "rowType": "full", "fields": { "choice": ..., "carry": ..., "area": {
    <level>: <value> }, "demographics": { <dimension>: { <level>: <value> } } } }`.

### Validity

A `ballot` entry is valid when:
- its manifest exists earlier in the log, and the ballot comes before the stage's first `reveal` entry
  (the service stops accepting at `closesAt` plus `graceSeconds`; anything appended after the first
  reveal is invalid);
- its `groupRoot` is the root frozen in that manifest for its `franchise`;
- the proof verifies for `groupRoot`, `nullifier`, `message` and `scope`;
- its `scope` matches its `rowType` and the manifest's `billKey`.

Ballots appended to the log by the phone's own fallback (published to a data store, then imported)
follow the same rules.

### Supersession

Within one stage, the last valid ballot for a given (`scope`, `nullifier`), in log order, is the voter's
ballot for that stage. Earlier ones are **superseded** and never revealed.

### Carry

For stage S of a bill, a voter's counted row is:
- their last row cast during S; otherwise
- their last revealed row from an earlier stage of the same bill whose `carry` revealed as `true`, among
  stages listed in S's manifest `carryFrom`.

A carried row counts with the values revealed in its own stage, unless S's `reveal` entries
**re-reveal** it. A re-reveal names the earlier ballot's leaf index and opens its commitments at the
same level or a coarser one; `choice` and `carry` can't change. Disclosure control uses this to hide
small changes between stages (section 10).

## 7. Anchors

The anchored value is `SHA-256` of the checkpoint's **signed text**: the note body up to and including
its final newline, without the blank line and signature lines. Adding a witness cosignature doesn't
change it. `anchor.checkpoint.noteSha256` is this value.

- **`ots-bitcoin-v1`:** an OpenTimestamps proof (base64url) committing to that value. It verifies with
  Bitcoin block headers alone.
- **`ethereum-l1-v1`:** an Ethereum mainnet transaction whose input data is `0x` followed by that value.
  The anchor gives chain id, transaction hash and block number.

An anchor shows that the log's first `size` entries stood as they do by the time of a block. A verifier MUST check that:
1. `size` is at most the anchor's own index, `rootHash` is this log's root at `size`, and `noteSha256` is the hash of
   `<origin>\n<size>\n<base64 root>\n`;
2. the proof is of `noteSha256`, and leads to the Merkle root of a Bitcoin block, or the transaction's input is `0x` followed by it;
3. the block is in the chain. For Bitcoin, the header's double SHA-256 has at least 76 leading zero bits, which every block since
   2022 has: making up a header would cost what mining a block does. For Ethereum, the transaction succeeded, by at least two
   nodes of different operators and with none that says otherwise. A node that doesn't have an old transaction says nothing.

The time is the header's `time` field, or the Ethereum block's `timestamp`. A Bitcoin miner may set it up to two hours ahead, so
nothing here depends on it more finely than that.

## 8. Disclosure and reveal

At close, the enclave chooses for every counted row the level at which each field is published. It may
**withhold** a field entirely. A `reveal` entry then gives, per counted ballot and field, either:
- `{ "level": ..., "value": ..., "salt": ... }`, or
- `{ "withheld": true }`.

A verifier recomputes the commitment from the revealed `[field, level, value]` and salt. It MUST find the
result among the ballot's committed values for that field and level.

A counted ballot whose ciphertext doesn't decrypt, or whose plaintext doesn't open its own commitments,
is revealed as `{ "ballot": <index>, "undecryptable": true }`. It counts nowhere. The tally states how
many there were (`disclosureReport.undecryptable`), so a high number is visible to everyone.

## 9. Tally (`reveal-and-count-v1`)

`tally.totals` is the count of counted main rows by revealed `choice`. Every table in `tally.tables` is
recomputable from revealed rows:
- **area tables** from main rows;
- **dimension tables** from demographic rows of that dimension.

A row whose field is withheld counts in the totals but not in that field's table.

## 10. Disclosure rules (`sdc-kl-v1`)

The manifest states `k` and `l`. For each row type, published rows are grouped by their revealed
(field, level, value) quasi-identifiers. Withheld fields are excluded from the grouping, and so are
`choice` and `carry`. Those two are the voter's preferences, not attributes that could identify them.
`carry` can't be hidden in any verifiable design: which rows carried is visible from the next stage's
count.
Every group MUST have:
- at least `k` rows;
- at least `l` distinct `choice` values;
- at least `minChoiceSupport` rows (default 1) behind every choice that appears in it. A value of 2 stops
  a lone dissenter in a group from learning that everyone else voted the other way.

**Exemption:** a group that contains every published row of its row type (and dimension) is exempt from
the `l` and `minChoiceSupport` rules. It is the stage's total, which is public anyway. Without this, a
unanimous stage could never be published.

The groups checked are all rows **counted** in the stage, its own and carried ones, with the values they
are counted at.

The tally's `disclosureReport` states how many fields were generalised and withheld. Verifiers check the
rules on what was published. They can't see what was withheld, by design.

## 11. Eligibility (`devote-issued-v1`)

- Admissions are signed with Devote's admission key (Ed25519). Its public key is published in the
  `manifest` and on the site.
- The signature covers `"devote-record/admission/v1" || 0x00 || JCS(body without signatures)`, and the
  same with `revocation` for revocations.
- A group's members are the admitted commitments for that franchise, in log order, minus those revoked
  before the manifest.
- The manifest's `groupRoots` MUST equal the Semaphore root of that list.
- Under this scheme Devote vouches for eligibility. `audit` entries give the checks a reader can use;
  later schemes move the signature to independent parties.

## 12. Live statistics (`confidential-space-dp-v1`)

During a vote the enclave answers slice queries and makes hourly snapshots. Both use exact
discrete-Gaussian noise under zero-concentrated differential privacy (zCDP). The manifest's optional
`slice` object states the parameters:

```json
{ "mechanism": "discrete-gaussian-zcdp", "rhoPerStage": 2, "rhoPerQuery": 0.02, "snapshotShare": 0.5 }
```

- The budget a stage has spent is counted from its public `query` and `snapshot` entries, so it can't be
  reset by restarting anything.
- A question is logged before it is answered, and nothing is answered if logging fails.
- A **snapshot** is `JCS({ "manifest": <index>, "asOf": <ISO hour>, "sigma": <number>, "tables":
  [<countTable with noisy counts>] })`. The `snapshot` entry holds its SHA-256. The tally lists where each
  snapshot is published after close (`tally.snapshots`), and anyone can check the hash.

## 13. Versioning

Changing anything in this document that alters what a valid entry is requires a new envelope `v` or a
new scheme id. Clarifications don't.

## 14. The bound record (`bound-record-v1`)

Under `reveal-and-count-v1` every counted ballot is named in a `reveal` entry, so a phone that knows
its own ballot could see whether it counted. New stages must not allow that: a voter can cancel their
vote silently (for example after being made to vote in front of someone), and anything that shows
whether a ballot counted would show the cancellation to whoever watches the check. `bound-record-v1`
publishes nothing per ballot. Instead it lets each voter confirm, on their own device after close, that
**what their phone sent is what was received**: a phone that sent one choice and recorded another is
caught.

In a stage that uses it:
- each voting key's ballots form a **hash chain** (14.2);
- after intake closes, one **`received` entry** gives a root over every key's chain head, covering every
  ballot received, counted or not (14.4);
- the voter's **record** holds the openings of their last ballot's salted commitments (14.6);
- a **reader** on the voter's own device checks the record against their key's chain head (14.7).

The check says **received**, never **counted**. Its ballot count is the number of ballots this key sent
in this stage, and never includes a ballot carried from an earlier stage. Either would reveal a
cancellation.

### 14.1 Chain key and slot

- A **label** is one voter's anonymous identity in the selection service, which receives the ballots
  and decides which count. A label's key may change (a new device, or a recovery); each change raises
  its **key epoch**, and the ballot **sequence** number restarts at 1 under each epoch.
- Each label has a 32-byte **chain key** per stage. It MUST be unpredictable to anyone but the label's
  voting device and the selection service, MUST differ per stage, and a recovered device MUST be able to
  derive it again. The RECOMMENDED derivation, from a 32-byte label secret kept in the device's sealed
  store and its backups:
  ```
  chainKey = HMAC-SHA256(labelSecret, "devote-record/chain-key/v1" || 0x00 || JCS(manifest leaf index))
  ```
  The phone sends the chain key to the selection service inside each ballot's encrypted metadata.
- The chain key is never published, and it is **never part of a record**. A reader takes it from its own
  key material, never from the record or the app being checked; otherwise a bad app could point a record
  at another key's chain.
- The label's **slot** is where its leaf sits:
  `slot = SHA-256("devote-record/slot/v1" || 0x00 || chainKey)`.

### 14.2 Chains

The ballots a label sent in the stage, **all of them**: counted, cancelled, overridden, cast in coercion
mode, or late. Ballots carried from earlier stages are never in a chain. Links are ordered by (key
epoch, sequence), ties by arrival.

```
ballotDigest = SHA-256("devote-record/ballot/v1" || 0x00 || JCS(commitments))
head_0       = SHA-256("devote-record/chain-start/v1" || 0x00 || chainKey)
head_n       = SHA-256("devote-record/chain/v1" || 0x00 || head_{n-1} || JCS(link_n))
link_n       = { "n": n, "epoch": <key epoch>, "seq": <sequence>, "ballot": ballotDigest (hex),
                 "late": <received after the hidden cutoff T>, "coercionNote": <any of links 1..n cast in coercion mode> }
```

- `commitments` is the ballot's commitments object, `{ <field>: { <level>: <hex> } }`, made as in
  section 6 (`devote-record/commit/v1`, a fresh 32-byte salt per field and level). It MUST include
  `choice` at level `value`. The tally scheme MUST prove that what it counts for a ballot is the value
  these commitments open to; otherwise a bad app could commit to one choice and send another.
- `late`: a ballot received after the hidden cutoff T is still linked, with `late: true`. It never
  counts.
- `coercionNote`: the voter is told after close that coercion mode was used in the stage. It stays
  `true` from the first such ballot on.
- Nothing in a link may depend on whether a ballot counted, was cancelled, or was carried.

### 14.3 Leaves

A label that sent at least one ballot has one leaf:

| Field | Value |
|---|---|
| `slot` | hex, section 14.1 |
| `head` | hex, `head_n` for the chain's last link |
| `sealed` | base64url, 80 bytes: AES-256-GCM of the 64-byte view below |

The **view**: `head_{n-1}` (32 bytes), then big-endian `uint32` values `n`, `epoch`, `seq` of the last
link and `keyEpoch` (the label's key epoch when intake closed), then one flags byte (bit 0 `late`, bit 1
`coercionNote`), then 15 zero bytes. It is sealed with key
`SHA-256("devote-record/seal/v1" || 0x00 || chainKey)`, a 12-byte zero nonce and no associated data.
Each key seals exactly one view per stage, so the fixed nonce is safe. Sealing keeps the count, epochs
and flags of each pseudonymous leaf from being published, even in aggregate.

**One chain key, one label.** A chain key isn't signed, so two voters can send the same one. The label whose ballot with it arrived first in the stage
has the leaf; any other label that sent it is padded like a label that sent nothing. Its ballots are selected and counted as always,
and its own check fails, as its own phone made it.

**Padding.** The tree MUST hold one leaf per eligible label: labels that sent nothing get a **dummy
leaf**, never at their real slot. So `leafCount` is the eligible label count, and says nothing about turnout,
cancellations or late ballots.

A dummy leaf is made from a secret random 32-byte seed: with `B_i = SHA-256("devote-record/dummy-leaf/v1" || 0x00 || seed || i)`
for the single byte `i`, its `slot` is `B_0`, its `head` is `B_1` and its `sealed` is the first 80 bytes of `B_2 || B_3 || B_4`. Without the
seed it can't be told from a real leaf. The seeds MUST stay secret, or the tree would show how many voted; only the `selection` proof reads them
(15.12), which shows that no padding is a real voter's chain left uncounted. Stages closed before this draft had random bytes here.

The leaf hash is `SHA-256(0x00 || slot || head || sealed)` (32 + 32 + 80 bytes).

### 14.4 The tree and the `received` entry

- Leaves are split into `2^shardBits` **shards** by the top `shardBits` bits of their slot. In each shard
  they are sorted by slot, with no slot twice.
- A shard's root is the RFC 9162 tree hash of its leaf hashes (an empty shard: `SHA-256()` of nothing).
- The stage's **root** is the RFC 9162 tree hash over `SHA-256(0x00 || shardRoot)` for shards `0` to
  `2^shardBits − 1` in order.
- `shardBits` MUST be at most the largest value for which `leafCount / 2^shardBits ≥ 1024`, or 0. Every
  shard then holds about 1,024 leaves or more.
- After intake closes, the selection service appends one `received` entry:
  `{ "manifest": <leaf index>, "root": <hex>, "shardBits": <n>, "leafCount": <n> }`. The root covers
  every ballot received for the stage, including late ones. Witnesses and anchors cover it like any entry.
- Each shard is published as a static file next to the log, at `chains/<manifest leaf index>/<shard>.json`
  (`<shard>` in lowercase hex, zero-padded to `ceil(shardBits / 4)` digits, at least one):
  `{ "v": 1, "manifest", "shard", "shardBits", "leaves": [{ "slot", "head", "sealed" }], "path": [<hex>] }`,
  where `path` is the RFC 9162 inclusion proof of the shard's `SHA-256(0x00 || shardRoot)` in the root.
  The shard schema is `schemas/bound-record-v1.schema.json#/$defs/shard`.

### 14.5 Stage rules

A stage whose manifest declares `record: bound-record-v1`:
- MUST NOT use tally `reveal-and-count-v1`;
- has no `ballot` and no `reveal` entries: any that name its manifest are invalid;
- has exactly one `received` entry, after its manifest;
- obeys the `shardBits` limit of 14.4.

A `received` entry naming a stage without `bound-record-v1` is invalid. Anyone can fetch every shard and
check that they hash to the root and hold `leafCount` leaves.

### 14.6 The voter's record

The voting device writes one record per stage the voter was eligible for, whether they voted or not.
It is the real record that the stage's release rules disclose to the voter; those rules, including the
Privacy shield's release of covered values only after its hidden expiry, are outside this format and
unchanged by it. The format has no field for whether a value is covered, and a reader MUST NOT mark one.

```json
{ "v": 1, "scheme": "bound-record-v1", "manifest": <leaf index>, "epoch": <key epoch>,
  "ballot": null | { "seq": <sequence>, "shareSeed"?: <base64url>,
                     "fields": { <field>: { <level>: { "value": ..., "salt": <base64url> } } } } }
```

- `ballot` is the last ballot the device sent in the stage, with the openings of **every** commitment it
  carried, or `null` if it sent none. A carried stage's record has `ballot: null`.
- `epoch` is the key epoch of that ballot, or, with no ballot, of the key that wrote the record.
- `shareSeed` is present when the stage's tally is one of section 15's: the 32 bytes the ballot's tally
  shares were derived from (15.3). No field may be named `shares`.
- Schema: `schemas/bound-record-v1.schema.json#/$defs/record`.

### 14.7 Reading a record

The reader has the record, the chain key (from its own key material), the `received` entry (from a
verified checkpoint), the shard for its slot, and optionally `deviceEpoch`, the reading device's current
key epoch.

1. If the shard does not verify against the root (14.4), or is not the shard for the slot, **stop
   without a verdict**: fetch it again, from a mirror if need be.
2. Find the leaf at the slot. If there is none: a record with no ballot reads **none**; one with a ballot
   reads **stale** if `record.epoch < deviceEpoch`, else **fail** ("no ballot from your key was received").
3. Open the view. If it doesn't open, **fail**. Let `current = max(keyEpoch, deviceEpoch)`.
4. A record with no ballot reads **stale** if `record.epoch < current`, else **fail**: ballots were
   received that the record doesn't show.
5. Recompute every commitment from the record's openings; under a tally of section 15, also the `shares`
   commitment from `shareSeed` (15.4), and **fail** if there is no `shareSeed`. Then `ballotDigest`, then
   `head_n` from the view's `head_{n-1}`, `n`, `epoch`, `seq`, `late` and `coercionNote`. If `n = 1`, the
   view's `head_{n-1}` MUST be `head_0`. The record is the **last ballot** only if this equals the leaf's
   `head` and the record's `epoch` and `seq` equal the view's.
6. If it isn't the last: **stale** if `record.epoch < current`, else **fail**.
7. If `choice` is missing or not one of the manifest's choices, **fail**.
8. Otherwise the verdict is **late** if `late`, else **coercion-note** if `coercionNote`, else
   **received**.

**A ballot sent without a receipt.** An answer from Intake can be lost after it took the ballot, so a device keeps each
ballot's record before sending it, sends the same sealed ballot again when no answer comes, and tells the voter when it still
doesn't know. When the last ballot has no receipt and its record reads **fail**, the device reads the record before it, back to
the newest ballot that has a receipt (or to a record with no ballot), and takes the first reading that isn't **fail**. A ballot
with a receipt is never passed over: Intake signed for it, so its absence is a fault.

| Verdict | Meaning | A pass? |
|---|---|---|
| `received` | The record's ballot is the last one received from this key, before the cutoff | Yes |
| `late` | It is the last one, but it arrived after the cutoff | No |
| `coercion-note` | It is the last one, and coercion mode was used for a ballot this stage | No |
| `none` | Nothing was received from this key, and the record shows nothing | No |
| `stale` | The record is from an older key epoch, so it can't be confirmed. A restored backup can miss the last ballot | **Never** |
| `fail` | The record doesn't match what was received | No |

The reader also shows `n`, the number of ballots received from this key in the stage, which exposes
ballots the voter never made. It never says whether anything counted.

**What each step stops** (a bad app on the voter's phone, a clean reader after close):

| Attack | Caught by |
|---|---|
| The record points at another key's ballot | The chain key comes from the reader, not the record (step 2 or 5) |
| A true ballot, then a flip, with the true one recorded | Only the chain's last ballot passes (step 5) |
| The ballot is dropped | No leaf, or a head that isn't the record's (steps 2, 5) |
| The ballot is delayed past the cutoff | `late` (step 8) |
| A forged opening | The commitments don't recompute (step 5) |
| A record that shows no ballot while ballots were sent | Step 4, with the count |

What it can't stop: a bad app lying on its own screen or refusing to check. That is why a separate
checker can do the reading, and why the reader must not trust the app for the chain key.

### 14.8 Fetching a proof without saying who asks

A reader needs one shard. Nothing in the request names the voter, and the design keeps what a fetch
reveals small:
- Shards are static files, the same for everyone, fetched through the oblivious relay of the transport
  scheme, without cookies or credentials. They are mirrored with the log, and anyone MAY fetch all of
  them.
- Each shard holds 1,024 or more leaves, dummies included, and slots are new each stage. A fetch tells
  the server only that some label among a thousand or more in that shard asked. Only the selection
  service can link a slot to a label, and it never learns who a label is.
- The voting device fetches its shard **for every stage it was eligible for**, once, at a random time
  after close, whether or not the voter voted or ever checks. A fetch then says nothing about voting or
  checking.
- In `record-v1` the relay carries the fetch to R's gateway, as `POST /v1/shard { "path": <shard path> }`
  inside OHTTP. R reads the public file and answers with it, and learns which shard but not who asks;
  only the selection service can tie a slot to a label. The phone fetches each stage it saw open once,
  at close plus a random 48 hours to 14 days (VOTE_DESIGN_V19 5.14), and keeps the verdict, so a later
  look at the check makes no request.

**Open:** a separate checker app fetches the shard again, so its fetch tells whoever serves the shard
that someone in that shard used a checker. Fetching through the relay hides who; fetching every shard
or using private information retrieval would hide which shard, at a cost not yet measured. How a
separate checker gets the chain key without trusting the voting app is also open: it needs the label
secret from somewhere other than that app.

### 14.9 What this scheme doesn't show

- Whether a ballot counted. By design.
- What the voter pressed. A record proves what the phone sent and that it was received unchanged.
- That the selection service built the chains honestly. The service runs attested code, and the tally
  scheme's proofs must tie what counted to what was received.

## 15. The tally of bound records (`prio3-bound-v1`)

A `bound-record-v1` stage publishes nothing per ballot. Its result comes from two aggregators, neither of
which sees a choice:
- **A** receives one share of each ballot together with its metadata. It selects which ballot of each label
  counts, and it is Prio3's Leader.
- **B** receives the other share and nothing that names a label. It is Prio3's Helper, and it publishes the
  result under the disclosure rules.

Three proofs tie every published number to public inputs. Status: draft, pending the external cryptography
review. Nothing below may be deployed before that review.

**Prio3.** The scheme uses Prio3Histogram of draft-irtf-cfrg-vdaf-22 (August 2026), pinned with its test
vectors:
- Field128, XofTurboShake128, one proof, `SHARES` = 2;
- A is aggregator 0 and B is aggregator 1;
- messages are encoded as in the draft's section 7.2.7, and the draft's names are used below (verifier
  share, verifier message).

Any later draft or RFC is a new scheme id. The draft's vectors pass in this package's tests.

`prio3-bound-sha256-v1` is this whole section with another hash inside Prio3 (15.13).

### 15.1 The table plan

A manifest under this scheme MUST declare its tables:

```json
"tableFields": { "area": [ { "level": "constituency", "values": ["E14000530", …], "parents": [0, …] },
                           { "level": "region", "values": [ … ], "parents": [ … ] },
                           { "level": "nation", "values": [ … ] } ] },
"tables": [ { "id": "totals", "fields": [] }, { "id": "area", "fields": ["area"] } ]
```

The plan's rules:
- **Fields.** Each entry of `tableFields` gives a field's ladder, finest level first. Its levels MUST equal
  `disclosure.ladders[field]`, in order.
- **Values and parents.** Each level lists its values without repeats. `parents[i]` is the index of value
  `i`'s parent one level up. The last level has no `parents`.
- **Reserved names.** `unstated` is reserved: it is never a value, and every field has it implicitly, at
  every level. No table field may be named `choice` or `shares`.
- **Tables.**
  - `tables[0]` MUST be `{ "id": "totals", "fields": [] }`.
  - Every other table has exactly one field. Tables over several fields need a differencing audit across
    tables, which is left to a later scheme.
  - Table ids match `^[a-z][a-z0-9-]{0,31}$` and are unique.
- **Size.** A table has `length = |choices| × Π (|values at its field's finest level| + 1)` cells. That MUST
  be at most 65,536.
- **Carries.** A stage MUST have the same `choices`, `tableFields` and `tables` as every stage it carries from
  (`carryFrom`). Otherwise a carried ballot couldn't count. The stages' tally schemes may differ (15.13).
- **Withholding limit.** `disclosure.maxWithheldShare` (default 0.1) is the most a table may withhold, as a
  share of the counted ballots, before B publishes it one level coarser (15.6).

### 15.2 Measurements

A ballot gives one measurement per table: the mixed-radix index
`choice × Π(nᵢ + 1) + v₁ × Π_{j>1}(nⱼ + 1) + … + vₖ`, where:
- `choice` is the index of the ballot's choice in `choices`;
- `vᵢ` is the index of the ballot's value of field `i` at its finest level, or `nᵢ` (unstated) when the
  ballot has no such value or one that isn't listed.

Each table is a Prio3Histogram with that `length`, and with `chunk_length = ⌈√length⌉`.

### 15.3 Casting

For each ballot the phone draws a fresh 32-byte `shareSeed`. For each table `t` (UTF-8 id) it derives:
```
nonce_t = HKDF-SHA256(IKM = shareSeed, salt = empty, info = "devote-record/nonce/v1" || 0x00 || t, L = 16)
rand_t  = HKDF-SHA256(IKM = shareSeed, salt = empty, info = "devote-record/rand/v1"  || 0x00 || t, L = 128)
ctx_t   = "devote-record/tally/v1" || 0x00 || JCS(manifest leaf index) || 0x00 || t
(P_t, [S_A, S_B]) = Prio3Histogram.shard(ctx_t, measurement_t, nonce_t, rand_t)
hA_t = SHA-256("devote-record/share-a/v1" || 0x00 || nonce_t || P_t || S_A)
hB_t = SHA-256("devote-record/share-b/v1" || 0x00 || nonce_t || P_t || S_B)
```

What the phone sends, and what each aggregator checks:
- **The commitments.** The ballot's commitments (14.2) gain `"shares": { t: hex(hA_t || hB_t) }` for every
  table. Its chain link, and so the `received` root, binds them.
- **A's half** carries the metadata, the commitments, and each table's `nonce_t`, `P_t` and `S_A`.
- **B's half** carries only the commitments, and each table's `nonce_t`, `P_t` and `S_B`.
- **The record.** The voter's record gains `shareSeed` (14.6).
- **Checks on arrival.** Each aggregator checks its own hashes as each half arrives. A half whose hashes or
  encodings fail is **malformed**: the ballot never counts.

`shareSeed` sits inside the real record. That record is released only under the stage's release rules, which
are unchanged. It tells whoever holds the record nothing its choice and fields don't.

### 15.4 Reading a record

Under this scheme the reader adds one step to 14.7 step 5:
1. It recomputes each table's measurement from the record's choice and field openings.
2. It re-shards each table from `shareSeed` as in 15.3.
3. It puts the resulting `shares` into the commitments before computing `ballotDigest`.

A phone that sent shares of another choice or other values, while recording the true ones, then fails exactly
as one that committed to another choice does.

### 15.5 Verification at T

**Selection.** After intake closes, A selects at most one ballot per label for the stage, by the rules of the
vote design, which the selection receipt proves. Each selected ballot is either:
- a ballot received in this stage; or
- a **carry**: a ballot cast in an earlier stage of the bill, counted with the shares it was cast with.

The selected list is `C_sel`: entries `{ "stage": <leaf index of the stage it was cast in>, "ballot":
<ballotDigest> }`, sorted by `ballot`, then `stage`, with no entry twice. One digest can stand under two stages: a voter can sign a copy of a
ballot somebody else cast in another stage. The copy is checked in the context of the stage it names, so it is invalid there, and the original
is untouched. Only its hash is published:
`csel = SHA-256("devote-record/csel/v1" || 0x00 || JCS(C_sel))`. A stage flooded beyond its extension has no
selection and no result, and its last live ballots still carry into the next stage.

**The verify key.** The stage's `beacon` is the 32-byte value its hidden cutoff T was drawn from (section 16).
It is published in the `cutoff` entry and again in the `tally` entry, which must agree. Each table's verify key is
```
vk_t = HKDF-SHA256(IKM = beacon, salt = empty, info = "devote-record/verify-key/v1" || 0x00 || JCS(manifest leaf index) || 0x00 || t, L = 32)
```
Every ballot is verified with the key, the `ctx_t` and the tally scheme's hash of the stage it was cast in, carries included. Nobody knows
`vk_t` before every counted ballot of that stage was sent. That is what Prio3's robustness needs.

**Verification.**
1. **Verifier lists.** Each aggregator runs `verify_init` on every selected ballot, in `C_sel` order and plan
   order. Its verifier list holds, for each ballot and table, `0x01 || verifier share`, or `0x00` where its
   half is malformed or doesn't decode. It publishes `verifyA = SHA-256("devote-record/verify-a/v1" || 0x00 ||
   list)` (B: `verify-b`), and the two exchange lists.
2. **Validity.** A ballot is **valid** only when, in every table:
   - both entries are present;
   - `verifier_shares_to_message` accepts;
   - each aggregator's corrected joint randomness seed equals the verifier message.

   Both aggregators compute this from the public share and the two lists, so they agree. Every other selected
   ballot is **invalid**: it counts nowhere, and the tally reports how many there were.
3. **Sums.** Each aggregator sums its output shares over the valid ballots, per table, into `TA_t` and `TB_t`.
   It publishes `SHA-256("devote-record/agg-a/v1" || 0x00 || t || 0x00 || encoded TA_t)` (B: `agg-b`).

### 15.6 Combining and publishing

**The sum.** `TA_t + TB_t` is every cell of table `t`, small ones included, so neither is published. A sends
`TA_t` to B, sealed to B. B adds them.

**Marginals.** Every table sums to the valid ballots. `marginals` is `ok` when every table's per-choice sums
equal `totals`, and `mismatch` otherwise. Per-table measurements let a bad phone put one choice in `totals`
and another in a table. It can't add a vote, but it shows as this alarm.

**Below k.** With fewer than `k` valid ballots, the stage publishes no totals and no tables (`result: none`,
`reason: below-k`).

**Table disclosure (`sdc-kl-v1`).** A **group** is one value of a table's field at the published level, with
its count per choice. It **passes** when it has at least `k` ballots, and either holds every valid ballot,
or shows at least `l` choices with at least `minChoiceSupport` behind each. For each table, B takes the
levels finest first. At each level:
1. **Primary.** Groups that fail are withheld. Empty groups are neither published nor counted as withheld.
2. **Secondary.** The **remainder**, the sum of the withheld groups, is derivable as totals minus what is
   published, so it must pass too. While it doesn't, B also withholds the smallest published group (ties: the
   earlier value).
3. **The level.** B publishes at the first level whose remainder holds at most
   `floor(maxWithheldShare × valid)` ballots, or else at the coarsest level.

The published rows are the passing groups in value order (`unstated` last). The remainder is published as
`withheld` when it isn't empty.

Two things this scheme does not yet audit: differencing between stages of a bill, and tables over several
fields (which 15.1 forbids). Both are open questions for the review.

### 15.7 The `tally` entry

One per stage, after its `received` entry. Schema: `tallyPrio3` in `schemas/record-v1.schema.json`.
```json
{ "manifest": <leaf index>, "scheme": <the manifest's schemes.tally>, "result": "counted" | "none", "reason"?: "flood" | "below-k",
  "beacon": <hex>, "valid"?: <n>, "invalid"?: <n>, "totals"?: { <choice>: <n> },
  "tables"?: [ { "id", "field", "level", "rows": [ { "value", "counts" } ], "withheld"?: { "rows", "counts" } } ],
  "disclosureReport"?: { "k", "l", "minChoiceSupport", "maxWithheldShare", "counted", "tables": [ { "id", "level", "groupsWithheld", "rowsWithheld" } ] },
  "marginals"?: "ok" | "mismatch",
  "commitments"?: { "csel", "verifyA", "verifyB", "ta": { t: <hex> }, "tb": { t: <hex> } },
  "receipts": [ { "role": "selection" | "aggregation" | "publish", "imageId": <hex>, "uri", "sha256": <hex> } ] }
```

The **receipts** are RISC Zero receipts. Their image ids are reproducible builds of public code, and 15.12 says exactly what each
one states:
- **`selection` (A).** From the registry's log and the ballots received, it proves
  that A selected exactly `C_sel`, or that the stage has no result.
- **`aggregation`, twice: A's and B's.** Each aggregator proves that it checked every selected half it holds against the ballot's
  commitment, computed its verifier list honestly, and summed over exactly the valid ballots.
- **`publish` (B).** It proves that the published totals and tables are 15.6 applied to `TA_t + TB_t`.

A **receipt's file** is the Borsh encoding of a `risc0-zkvm` 3.2 `Receipt`, a succinct one, with its journal in it: about 220 KB whatever the
size of the stage. `sha256` is over the file's bytes. `uri` is an `https` URL, or a path under the log's own address, where its tiles and
its shards are (14.4); the files go up before the `tally` entry. To check one, compare its hash, verify it against the image id you
built yourself (`count_prover check` in `proof/zkvm`), then compare its journal as 15.12 says. The `imageId` in the entry only says which
build to use: it proves nothing. The programs change now and then, and a receipt stands under the ones it was made with: the reference keeps the ids of
earlier programs with the commit whose source builds each (`proof/programs/PAST_IMAGE_IDS`), and takes no receipt under any other.

**Under `proof-draw-v1`** (section 22) `receipts` MUST be empty: the entry goes out as soon as the count is done, and a stage's receipts come later, in a
`proof` entry. What follows about receipts is for stages without that scheme.

**Each result's fields:**
- **`result: counted`** requires all four receipts and every field except `reason`.
- **`below-k`** gives `valid`, `invalid` and the commitments, but no totals, tables or report. It needs all four receipts too: they
  prove that too few ballots counted, which would otherwise be B's word.
- **`flood`** gives only the selection receipt.

### 15.8 What anyone can check

From public data alone, a verifier checks:
- **The stage.**
  - The plan follows 15.1, and is the same as every stage it carries from.
  - There is exactly one `tally` entry, after the `received` entry.
- **The counts.**
  - With a result, `valid ≥ k`, and the totals give every choice and sum to `valid`.
  - Every table is the plan's, in order, at a level of its field's ladder, with listed values only.
  - Each table, its rows plus its remainder, sums to `valid`.
  - The `marginals` flag agrees with the published numbers.
- **The disclosure rules.** Every published group, and every remainder, passes `sdc-kl-v1`.
- **The receipts.** Each receipt verifies against its image id, and its outputs equal the entry's. `checkReceipts` does this for every
  stage, each `selection` going on from an earlier one's. It needs a RISC Zero verifier, which this package doesn't include:
  `record-verify receipts` uses `count_prover` from `proof/zkvm`.

**What it doesn't show:**
- which ballots were selected (by design: that would show whether a ballot counted);
- whether B chose the right level for a table, beyond the publish receipt;
- anything about a single ballot.

### 15.9 The ballot halves

What the phone sends A and B for one ballot (15.3), so that the voting app, the aggregators and the
proofs read one encoding. Halves are never published.

**A's half** is the canonical JSON (section 3) of:
```json
{ "v": 1, "role": "a", "manifest": <leaf index>, "label": <label id>, "chainKey": <base64url, 32 bytes>,
  "epoch": <key epoch>, "seq": <sequence>, "spki": <base64url, the voting key's SubjectPublicKeyInfo>,
  "commitments": { ... }, "tables": { <t>: { "nonce": <b64u>, "publicShare": <b64u>, "share": <b64u> } },
  "sig": <base64url, 64 bytes> }
```
**B's half** is the canonical JSON of:
```json
{ "v": 1, "role": "b", "manifest": <leaf index>, "commitments": { ... },
  "tables": { <t>: { "nonce": <b64u>, "publicShare": <b64u>, "share": <b64u> } } }
```
- `share` is that aggregator's encoded input share: A's is the Leader's, B's the Helper's.
- `commitments` are the ballot's (14.2), `shares` included. Both halves carry the same object, so both
  compute the same `ballotDigest` and B can name a ballot without seeing anything else of it.
- `sig` is ECDSA P-256 with SHA-256, as raw `r || s`, by the voting key, over
  `"devote-record/ballot-sig/v1" || 0x00 || JCS({ "ballot", "epoch", "label", "manifest", "seq" })`, where
  `ballot` is the ballot digest in hex. The key is the label's voting device: its id is
  `base64url(SHA-256(spki))`.
- The chain key (14.1) travels only in A's half. B's half names no label, key or device.
- `epoch` and `seq` are at most 2³² − 1, `seq` from 1: a leaf's view holds them in 32 bits (14.3). `label` is 1 to 128 characters of Unicode
  text, with no lone surrogate, and so is every key of `commitments`. Every base64url member decodes.
- No other member is allowed. A half with any other shape is malformed.
- Halves are whatever a phone chose to send. An aggregator MUST drop a malformed one and go on: no half may stop, delay or change what happens
  to another.

**Padding.** A half's length mustn't say anything about the voter: which fields they stated, their label,
their sequence. Before sealing, each half is padded to one size per stage and aggregator:
```
padded       = u32be(len(J)) || J || 0x00 ... 0x00          (J = the half's canonical JSON)
halfSize(r)  = 4096 × ⌈(⌈4·S_r/3⌉ + 16384 + 512 × T) / 4096⌉
S_r          = Σ over the plan's tables of (16 + publicShare_t + share_t)
```
`T` is the number of tables, `publicShare_t` and `share_t` the byte lengths of the table's Prio3 public share
and of that aggregator's input share (Leader for A, Helper for B), 16 the nonce. A half that doesn't fit can't
be cast; the stage opener tries the largest possible half before a stage opens. On arrival a half of the
wrong size, with a length past its end, or with a non-zero padding byte is malformed and dropped.

**Sealing.** Each padded half is sealed with `hpke-xwing-v1` (section 6) to its aggregator's key, with
`info = "devote-record/half-a/v1" || 0x00 || JCS(manifest leaf index)` (or `half-b`) and empty `aad`.
A sealed half is then exactly `1120 + halfSize + 16` bytes (X-Wing's `enc`, the ciphertext and its tag).
Intake's layer (15.10) wraps the two sealed halves together.

**On arrival** each aggregator opens its half and, before storing it:
- checks the padding, the shape, the manifest it was sealed for, and the 15.3 hash checks (`checkHalf`);
- A also checks `sig`. A half with a bad signature isn't from the label's voting key: A drops it, and it
  is never linked.

A signed half that fails a hash check is malformed: A still links and applies it (it is the voter's latest
ballot, as signed), and it never counts. A ballot with no B half, or a B half that fails, is malformed in
the same way, at T: its verifier-list entries are `0x00` (15.5).

**Order, and replays.** A applies a label's ballots in receipt order. A ballot whose `(epoch, seq)` isn't
above the label's highest applied one is linked as received but never applied, so a replayed or delayed
older ballot can't outrank a later one.

### 15.10 Intake's sealed ballot

The phone sends each ballot as one blob through an OHTTP relay (RFC 9458, X-Wing suite) to Intake, as the
body of `POST /v1/ballots`. Intake opens only this layer: it keeps the arrival time, signs a receipt and
passes each half to its aggregator. It never sees inside a half.

**The blob.** Its plaintext is the canonical JSON
```json
{ "v": 1, "kind": "ballot", "manifest": <leaf index>,
  "a": { "enc": <b64u>, "ct": <b64u> }, "b": { "enc": <b64u>, "ct": <b64u> } }
```
padded as in 15.9 (`u32be(len) || JSON || 0x00 …`) to
```
blobSize = 65536 × ⌈(⌈4·N/3⌉ + 1024) / 65536⌉,   N = the two sealed halves' lengths (15.9)
```
and sealed with `hpke-xwing-v1` to Intake's key with `info = "devote-record/intake/v1" || 0x00` and empty
`aad`. What the phone sends is `enc || ct`, exactly `1120 + blobSize + 16` bytes. Every blob of a stage has
this size, so neither the relay nor Intake learns anything from a length. Stages with plans of different sizes
can have different blob sizes, which the relay sees; the stage opener keeps stages that are open together in
one size where it can. `kind` is `ballot`; other kinds (test ballots) come with their features,
at the same size. A stage that declares `release-v1` (section 18) adds a third member, `"r": { "enc": <b64u>, "ct": <b64u> }`,
the V part, and its N counts the V part's sealed length too; Intake holds it and passes it to V in its batches, like the
halves. A stage that declares `app-builds-v1` (section 20) adds `"build": <leaf index>`, the phone's own `appBuild` entry.

**Decoys.** An instruction leaves as a set of blobs (17.3), a ballot as one, so whoever sees a phone's requests could tell them apart. A phone MAY
send decoys after a ballot, so that both leave as the same number of blobs. A decoy is a blob of the ballot's stage like any other: `kind` `ballot`, the same
members and sizes, `r` and `build` included where the stage has them. Its halves, and its V part, are zero bytes of the padded size, sealed with
`hpke-xwing-v1` to the keys of A, B and V with
`info = "devote-record/decoy/v1" || 0x00` and empty `aad`: that is no role's `info`, so they open for nobody, and A, B and V drop them as they drop
Intake's padding. They MUST be sealed that way and never be random bytes: an encapsulated key isn't uniformly random, and Intake could tell.
A decoy carries no signature and nothing about the voter, and no role is told how many there were.

**Intake's checks.** Intake opens the blob, reads its manifest, and refuses it unless the stage is accepting
ballots, the plaintext is exactly the stage's `blobSize` with zero padding, the JSON is canonical with exactly
these members, and each sealed half is exactly its sealed size. Anything inside a half is the aggregators' to
check (15.9).

**The receipt.** Intake answers every blob after the same delay from its arrival, with a body of the same
size whatever the outcome, so neither timing nor length says how it went. An accepted blob gets
```json
{ "v": 1, "receipt": { "manifest": <leaf index>, "blob": <hex SHA-256 of enc || ct>, "at": <arrival, ms>,
  "sigs": [ { "key": <base64url(SHA-256(spki))>, "sig": <base64url, 64 bytes> } ] } }
```
where each Intake instance signs, with ECDSA P-256 and SHA-256 as raw `r || s`,
`"devote-record/intake-receipt/v1" || 0x00 || JCS({ "at", "blob", "manifest" })`. The phone checks the receipt
against the Intake keys it pins and the quorum it needs, and keeps it as evidence that its ballot arrived.
A refused blob gets `{ "v": 1, "refused": <reason> }`: `malformed`, `closed`, or `build` (section 20). Both answers are padded with spaces to 1024 bytes.

**Arrival time.** `at` is the time A orders the ballot by against R's log (15.9). Halves leave Intake in
shuffled batches of a constant size at a constant rate, topped up with padding; an aggregator drops what
doesn't open. Each batch says how far Intake's arrivals have been delivered, and an aggregator doesn't start a
stage's verification until that mark has passed the stage's close.

### 15.11 The stage's manifest

A stage under the bound record declares `schemes` `{ "record": "bound-record-v1", "tally": "prio3-bound-v1",
"cutoff": "hidden-cutoff-v1", "disclosure": "sdc-kl-v1" }`, or `prio3-bound-sha256-v1` as its `tally`. Its manifest:
- carries its table plan (15.1);
- names the keys of the roles the phone seals to, as their attested instances made them:
  ```json
  "roles": { "a": { "hpke": <b64u>, "attestation"?: <token> }, "b": { "hpke": <b64u>, "attestation"?: <token> },
             "intake": { "hpke": <b64u>, "attestation"?: <token>, "ohttp": <b64u, its key configuration>,
                         "receipts": [<b64u SubjectPublicKeyInfo>], "quorum": <n> } }
  ```
  `hpke` is an X-Wing public key (1,216 bytes); A's, B's and Intake's are three different keys. A phone seals a ballot's halves
  to A and B (15.9) and its blob to Intake (15.10), and checks Intake's receipts against `receipts` and `quorum`. Each
  `attestation` binds the role's public keys to the image that made them (below); the machine list (section 21) says which images
  may;
- has none of the row schemes' fields (`groupRoots`, `encryption`, `admissionKeys`): who may vote is R's, through labels;
- opens and closes on the hour, and runs at least 24 hours, since the account rules count hours and the cutoff falls in the
  last 24 (section 16);
- with `schemes.release = "release-v1"` (section 18), also names V's keys:
  `"release": { "hpke": <b64u>, "attestation"?: <token>, "ohttp": <b64u, its key configuration> }`, an X-Wing key of its
  own. A stage without that scheme has no `release`.

`checkBoundManifest` checks what the schema can't: the schemes, the plan, the keys, the hours.

**The attestations.** An `attestation` is a Confidential Space token (a JWT, RS256) that carries its certificate chain in its header (`x5c`), so
it can be checked from the record alone for as long as the record lasts. One of its nonces (`eat_nonce`) is `H("role-keys", keys)`, hex (`H` as in
15.12), where `keys` is what the manifest shows of the role's keys: `{ "role": "a" | "b" | "intake" | "v", "hpke" }`, with `"ohttp"` for Intake and V, and for
Intake `"receipt"`, one of `receipts`. `checkStageAttestations` checks, for each role:
- the chain ends in the issuer's root certificate, which the checker has from the issuer and never from the publisher; each certificate is signed
  by the next, and was valid when the token was issued;
- the signature, the issuer, and the nonce over the manifest's keys;
- a production system image, booted securely, never open to debugging, on a processor that encrypts its memory;
- it was issued before the stage opened.

A manifest is one entry, and an entry holds at most 65,535 bytes, so a certificate that several roles' tokens carry MAY be written once: in place of
one of its `x5c` strings, a token has `"<role>/<n>"`, the string at place `n` (from 0) of the `x5c` of that role's `attestation`, `<role>` being its name in
`roles` (`a`, `b`, `intake`, `release`). That place MUST hold a certificate, not another such name. A checker puts the strings back in the header's text
and changes nothing else, which gives the token as it was issued, before it checks anything (`wholeAttestation`; `shareCertificates` writes them). The
claims are never shortened, so what reads only them reads either form.

It gives the image that made each key, which section 21 judges. The token's own expiry is not a fault: it limits how long the token stands for a live
machine, and this is a statement about the past. The issuer is trusted: whoever holds its keys can sign a false one. Manifests before draft 27 carry
tokens without a chain, over keys the manifest doesn't show; for those `checkStageAttestations` says so, and they show nothing by themselves.

### 15.12 What the receipts state

A proof program ends by writing its **journal**: one canonical JSON object. A receipt proves that the program with that image id
wrote exactly those bytes. A checker builds the journal it expects from the record (`expectedJournals`) and compares bytes, so there
is nothing in a journal to interpret. `proof/` holds the programs' statements in Rust; `tests/vectors/proofs-v1.json` holds them and
this package to the same bytes. `H(name, x)` is `SHA-256("devote-record/" || name || "/v1" || 0x00 || JCS(x))`.

**`aggregation`**, one per aggregator:
```json
{ "v": 1, "statement": "aggregation", "role": "a" | "b", "manifest": <leaf index>, "plan": <H("proof-plan", { choices, tableFields, tables })>,
  "stages": { <leaf index>: { "beacon": <hex>, "tally": <scheme id> } }, "csel": <hex>, "count": <n>, "valid": <n>, "missing": <n>,
  "own": <hex>, "other": <hex>, "agg": { t: <hex> } }
```
- `stages` has the beacon and the tally scheme of the stage and of every stage a selected ballot was cast in, and no other. A checker
  takes both from those stages' own entries.
- `csel` is over entries in strictly rising order of ballot digest, then stage, so none is counted twice. `count` is how many.
- `own` and `other` are the hashes of its own verifier list, which the program computes, and of the other aggregator's, which it is
  given. Each proof fixes what the other was given: A's `own` is B's `other`, and the reverse.
- `agg` are the hashes of its aggregate share per table (15.6), over the `valid` ballots, for the tables the proof covers: every table of the
  plan, or under `proof-draw-v1` `totals` alone (22.4). The journal then also has `"left": <hex>`.
- **`missing`** is how many selected ballots the aggregator says it holds no matching half of. A proof can't show that something is
  absent, so this is the aggregator's word, and a checker shows it. Every other invalid ballot is proved to be the phone's own doing:
  commitments that aren't one per table, a half of the wrong length, a share that doesn't decode, or a check that fails.

**`publish`:**
```json
{ "v": 1, "statement": "publish", "manifest": <leaf index>, "plan": <hex>, "disclosure": <H("proof-disclosure", { k, l, maxWithheldShare, minChoiceSupport })>,
  "valid": <n>, "invalid": <n>, "ta": { t: <hex> }, "tb": { t: <hex> }, "result": <H("proof-result", …)> }
```
`result` is over the `tally` body's `result`, `reason`, `valid`, `invalid`, `totals`, `tables`, `disclosureReport` and `marginals`, those
it has.

**`selection`**, one per stage, A's:
```json
{ "v": 1, "statement": "selection", "manifest": <leaf index>, "bill": <billKey>, "stage": <n>, "opens": <hour>, "closes": <hour>, "held": <hours>,
  "beacon": <hex>, "result": "counted" | "none", "csel"?: <hex>, "count"?: <n>,
  "received": { "root": <hex>, "shardBits": <n>, "leafCount": <n> },
  "delegations"?: { "root": <hex>, "shardBits": <n>, "leafCount": <n> }, "delegation"?: <H("proof-delegation", ...)>,
  "from": { "accounts": <hex> | null, "bill": <hex> | null, "lanes": <hex> | null, "head": <hex> },
  "to": { "accounts": <hex>, "bill": <hex>, "lanes": <hex> | null, "head": <hex> }, "restated"?: <hour>,
  "heads": <H("proof-heads", [<hex>, ...])> }
```
The program replays the registry's log (15.14) from a starting state to the tick that closes the stage, by the account rules, with the stage's
ballots at the places their arrival times give them. It proves that, given that log and those ballots:
- `csel` and `count` are over the ballot the rules count for each label, those carried from earlier stages included; or, with `result: none`, the
  registry was down for too long in the stage and it has no result (`reason: flood`).
- Every ballot was signed (15.9) by a device that is or was its label's voting device, as the log says.
- `received` is the tree (14.4) over every label's chain of these ballots, with the late and coercion marks the rules give, and padding made from
  seeds (14.3). So a ballot A knew of can't be left out of the count and hidden in the tree as padding.
- **For a `standing-v1` stage,** where a label has no live ballot of its own, the part counted is the one 17.4 picks from the instructions that
  had arrived by the closing tick. Every set of parts was signed (17.3) by a device that is or was its label's voting device, and
  `delegations` is the tree (17.6) over the parts the stage carried.

Its members:
- `stage` is the stage's number in its bill, as the log counts it, and a checker compares it with the manifest's place among the bill's manifests.
  `opens` and `closes` are whole hours since 1970, from the log, and MUST be the manifest's. `held` is how many hours the stage stayed open past `closes`
  because the registry was down in it. It isn't on the record otherwise, so a checker shows it when it isn't 0.
  A stage's clock gives back the hours the registry was down in it, up to its **extension**: 1 hour, and 24 from 2027-02-01T00:00:00Z (hour 500400, by the
  hour the registry was down in). `result: none` means it was down for more hours than that, and the first hour too many, or
  one after it, was in the stage's last 96.
- `beacon` is the stage's (section 16). The program takes T from it.
- **The log is the published one.** `heads` is over the list of the record's `registry` heads (section 19) that the program passed after `from.head`, in order, the
  last being `to.head`. The checker computes it from the record. `to.head` is a head at or after the stage's close. Entries after the
  closing tick are only hashed on to it.
- **Where it starts.** `from` is all `null`, with 64 zeros for `head`, for a proof that starts at the log's first entry. A proof that starts at the log's
  restatement (15.14) also has no accounts, bill or lanes in `from`, and `from.head` is the last of the record's `registry` heads before it. Otherwise `from.accounts` MUST be the
  `to.accounts` of another stage's receipt that checks. For a bill's first stage `from.bill` is `null`. For any later stage `from` MUST be the state that the receipt of
  the bill's stage before it left, `bill` included. So a stage's receipt is only as good as the ones it goes on from, and a checker reads those too.
- **`restated`** is there for a proof that starts at a restatement, and only for one: the hour of it. Such a proof takes the accounts as the registry wrote them there. That
  they are the ones its earlier entries made is **not** proven: it is the word of the registry's attested code, and of A's, which stops at any difference from its own copy. A checker
  shows it. It MUST refuse the receipt:
  - if the stage isn't its bill's first, or opened before `restated`;
  - if an earlier receipt without `from.accounts` has another `from.head`. All proofs of a record start at one place.

  If the record's first `standing-v1` stage opened at or before `restated`, someone could have given an instruction before it, and the accounts don't say so. The
  program refuses any instruction that arrived before the restatement, so A can only leave one out, and MUST NOT: it asks for no proof if it holds one. That there was
  none is A's word, and a checker shows that too. `to.lanes` is never `null` in such a receipt, by the rule on `lanes` below.
- `accounts` is the hash of every account as the closing tick leaves it, without anything a ballot wrote, and of the place in the log; `bill` is the hash of the bill's carried
  ballots, bound to `accounts`. All are salted, so none confirms a guess. What the bytes under them are is the program's own business: a checker
  only compares hashes.
- `lanes` is the hash of every label's instructions, bound to `accounts` too. Instructions apply until they are replaced, to stages of any bill, so a proof reads
  every one that came between its two states, whichever stage carried it, and whether or not its own stage takes them. `to.lanes` is `null` only
  if no `standing-v1` stage on the record opened at or before the hour the stage closed (`closes + held`); a checker MUST refuse it otherwise. `from.lanes` MUST be the
  `to.lanes` of the same receipt as `from.accounts`.
- `delegations` and `delegation` are there for a `standing-v1` stage, and only for one. `delegations` is the `received` entry's. `delegation` is over what the record says decides:
  ```
  { "carriers": [<leaf index>, ...], "choices", "planKey", "stanceLockAt", "stances": { <collective>: <choice> }, "topics" }
  ```
  the manifest's own members, the stance in force (17.2) of every collective that has one on the stage, and in order every `standing-v1` stage whose `closesAt` is at
  or before this one's (17.4: the carriers whose parts can count here). The checker builds it from the record (`delegationFacts`).

`checkSelection` does all of this from the journal and the record.

**When a ballot is applied.** A ballot takes its place in the log by its arrival time `at`: after every entry with the same or an earlier time. Ballots with the same time go in order of digest.
A stage opens for a phone on the hour, and in the log when that hour's tick is written, a little later. A ballot that arrives in between is applied as soon as the
log has opened its stage, and isn't late. The stage is decided by the tick that closes it, and nothing written later changes it: a ballot that arrives after that tick is linked, late, and
never applied.

**What it doesn't show:**
- That a ballot A was sent is there at all, or that `at` is when it arrived. Both are the word of A's and Intake's attested code. A voter's own check shows a ballot missing (14.7), and its late
  mark.
- That a leaf's `sealed` view and chain key are right: only the voter can tell, and its check fails if they aren't.
- That nobody gave an instruction before a restatement that came after the first `standing-v1` stage opened. It is A's word.
- That a part another stage carried is there. The delegation tree of the stage that carried it shows it, and that stage's receipt is over that tree, but nothing compares
  the two proofs' instructions. Leaving one out rests on A's attested code.
- The vote-follower counts (17.5), which are A's word.

### 15.13 The tally with SHA-256 (`prio3-bound-sha256-v1`)

An `aggregation` receipt proves every hash its aggregator computed. TurboSHAKE128 is most of that work, because a RISC Zero prover has
no circuit for it; it has one for SHA-256. This scheme changes the hash and nothing else, and proving a ballot takes about half the
steps.

`prio3-bound-sha256-v1` is `prio3-bound-v1` with two changes inside Prio3Histogram:
- **XofSha256** replaces XofTurboShake128 everywhere.
- **The algorithm id** is `0xFFFF0004` instead of `0x00000004`. It is in the draft's range for private use, and it goes into every
  domain separation tag, so no hash input is shared between the schemes.

`prio3-bound-sha256-v2` is `prio3-bound-v2` (17.8) with the same two changes.

**XofSha256.** For a 32-byte `seed`, a domain separation tag `dst` and a `binder`, `message` is framed as the draft frames
XofTurboShake128's input (its section 6.2.1):
```
message = le16(len(dst)) || dst || u8(len(seed)) || seed || binder
root    = SHA-256(64 zero bytes || message)
output  = SHA-256(root || be32(0)) || SHA-256(root || be32(1)) || …
```
`le16` is two little-endian bytes, `be32` four big-endian ones. A seed is the first 32 bytes of output. A vector of field elements is
read from it as the draft reads one: 16 little-endian bytes at a time, skipping any that aren't below the modulus.

**Why it has this shape.** Proofs of Prio3 treat its hash as a random function of any output length. SHA-256 alone isn't one: whoever
knows a digest can extend its input. `root` is therefore hashed again, never given out, and computed behind one block of zeros, so no
input of the first kind can be read as one of the second. RFC 9380's `expand_message_xmd` uses its zero block for the same reason.

**Not the draft's.** The draft defines Prio3Histogram with TurboSHAKE128 only. Its security argument needs a hash that behaves as
above, not that one in particular, but this combination has no test vectors of its own there. `tests/vectors/xof-sha256.json` and
`tests/vectors/prio3-bound-sha256-v1.json` are this package's, which two other implementations match. **It is one more item for the
external cryptography review.**

**Mixing.** A bill's stages may use either scheme. A ballot is made, checked, counted and read back with the hash of the stage it was
cast in: a carry keeps its own, and so does an instruction's part (17.3), which was made for its carrier stage.

### 15.14 The registry's log, as a proof reads it

A replays the registry's log (section 19) to decide which ballots count, and `selection` has to prove that it did. The log is sealed, and
undoing AES in a proof costs far more than the replay. So the chain commits to what each entry **says**, beside its ciphertext.

Entries are numbered from 1. Each has a time `at` (ms) and the hash `prev` of the one before (32 zero bytes for the first), and is one of:

**A committed entry.** `plain = salt (32 random bytes) || JCS(the entry) || spaces`, padded to a multiple of 512 bytes. The entry's JSON
repeats its time as `at`.
```
commit = SHA-256("devote-registry/log-commit/v1" || 0x00 || plain)
sealed = 0x03 || keyId (8) || commit || iv (12) || AES-256-GCM(log key, iv, aad, plain)
aad    = "devote-registry/log-entry/v2" || 0x00 || keyId || commit
hash   = SHA-256("devote/vote-registry/log/v2" || 0x00 || be64(seq) || be64(at) || prev || commit || SHA-256(sealed))
```
**A key entry**, whenever the registry draws a new log key: `sealed` is `0x01 || keyId (8) || enc (1120) || ct`, the log key wrapped to A's
X-Wing key, and `hash = SHA-256("devote/vote-registry/log/v1" || 0x00 || JCS({ at, prev, sealed, seq }))`, with `sealed` in base64url.

- **A MUST** check, when it opens an entry, that `commit` is of what it opened and that the JSON's `at` is the entry's. It MUST stop on an
  entry that fails.
- **A proof** takes `plain` and `SHA-256(sealed)`, computes the hash, and never sees the log key. It passes over a key entry only because
  the hashed bytes say that it is one.
- The salt keeps a commitment from confirming a guess at the entry. The padding keeps an entry's length from telling its kind.
- One entry an hour covers every account. It names an account's devices only when they changed since the hour before.
- A stage closes by that hour whether or not anyone is enrolled: with nobody enrolled its clock runs by the same rules, `leafCount` is 0, and its
  `selection` proves that nobody could vote.

Logs written before this form have entries hashed as ciphertext (first byte `0x02`). They stay readable to A, and a proof can't cover
them.

**The restatement.** A log that began in the older form gives a proof nowhere to start. So right behind the first `tick` it writes in the committed
form, the registry writes every account once:
```
{ "k": "restate", "at", "now": <hour>, "labels": <n> }
{ "k": "account", "at", "now": <hour>, "label", "state": { ... }, "facts"?: { "oldKeyPC", "personDevs" } }     n times
```
- `now` is the hour after that tick's. `state` is the account by the rules, with everything the registry has of it and nothing that a ballot or an instruction wrote, which the
  registry never sees. `facts` are its devices as the last tick had them, or absent if no tick has had it yet.
- Nothing comes between these entries but key entries.
- **A MUST** compare each account with its own copy, which it made from the whole log, take nothing from it, and stop on any difference, a wrong
  number of accounts, or an entry in between.
- **A proof** that starts here only hashes the entries before the restatement on to it, whatever form they have, and takes the accounts from it. It
  MUST refuse a bill that is already open there, or in a later stage: the accounts say which device votes now, and not which ones voted before. So a bill
  open at the restatement is never proven, in any of its stages. A ballot that arrived before the restatement for a bill that opens after it
  counts by the accounts in it, and only from the voting device they name; A does the same.
- A log SHOULD be restated before the first `standing-v1` stage opens. It may be later as long as nobody has given an instruction (17.3): instructions aren't in the
  accounts, so one from before the restatement means no proof can ever start there. The registry can't know, since it never sees one; A says whether it holds any.
- A log that is in the committed form from its first entry needs none, and has none.

`proof/src/rlog.rs` reads the committed form; `tests/vectors/rlog-v2.json` is a log the registry's own code wrote.

## 16. The hidden cutoff (`hidden-cutoff-v1`)

A stage under this scheme (manifest `schemes.cutoff = "hidden-cutoff-v1"`) publishes P, its `closesAt`, and not its
cutoff T. T is somewhere in the 24 hours before P, drawn after P from public randomness that nobody, Devote
included, controls or knows in advance. Nobody can time a last-second action against T, because nobody knows it
until it has passed.

**The sources.** After P, with `p` = P in whole seconds since the epoch:
- **drand:** round `r = ceil((p − 1692803367) / 3) + 1` of the quicknet network (chain hash
  `52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971`, unchained BLS signatures on G1, a round every
  3 seconds): the first round at or after P. Its `randomness` is SHA-256 of its 48-byte `signature`.
- **Ethereum:** the first mainnet block whose `timestamp` is at least `p`, used only once it is finalised.
- **Bitcoin:** the first block whose median time past is at least `p` (median time past only grows, so "first"
  is well defined), used only once it is 6 blocks deep. Its hash is written as block explorers show it.

None of them is known before P. drand can't be biased by anyone short of its threshold of operators; a miner or
validator who withholds a block can only swap one input for another unknown one.

**The beacon and T.**
```
beacon = SHA-256("devote-record/beacon/v1" || 0x00 || JCS(manifest leaf index) || 0x00
                 || drand randomness (32) || Ethereum block hash (32) || Bitcoin block hash (32))
T      = P − 24 h + (beacon as a 256-bit big-endian integer mod 24) h
```
T is a whole number of hours after P − 24 h: one of 24 cutoffs, on the same hourly clock the account rules run on, so a
ballot is late exactly when it arrives in T's hour or after. If P is on the hour, so is T. `23 − (beacon mod 24)` is how many
hours before the stage's last hour T falls.
The manifest's index makes stages that close at the same P draw independent cutoffs. The beacon also gives the
stage's Prio3 verify keys (15.5), so nobody knows them before every counted ballot was sent.

**The `cutoff` entry.** The ledger appends it once the sources are settled, one per stage:
```json
{ "manifest": <leaf index>, "scheme": "hidden-cutoff-v1", "closesAt": <P, as in the manifest>,
  "drand": { "chain": <hex>, "round": <n>, "signature": <hex, 48 bytes>, "randomness": <hex> },
  "ethereum": { "number": <n>, "hash": "0x<hex>", "timestamp": <s> },
  "bitcoin": { "height": <n>, "hash": <hex>, "mediantime": <s> },
  "beacon": <hex>, "cutoffAt": <T, ISO 8601 UTC> }
```
`closesAt` must be a whole-second time. If a source is unavailable the ledger waits; it never substitutes one.

**Checking it.** From the entry and its manifest alone (`checkCutoff`): the stage, P, the drand round P names and
its randomness, that both blocks are at or after P, the beacon, and T. Against the sources themselves
(`tool/check-cutoff.mjs check`, which reads drand from two mirrors, Ethereum from five nodes of which three must agree and Bitcoin from two
explorers that must agree): that the signature is the network's for that round and the blocks are the first ones
at or after P. A `cutoff` entry that fails either check makes the stage's tally unverifiable.

What a ballot received between T and P means, and how R's and A's rules treat that day, belong to the account
rules (the vote design's model), not to this section.

## 17. Standing delegation (`standing-v1`)

A voter may tell their voting device to **follow a collective**: wherever they cast nothing themselves in a stage, the
collective's public stance on that stage is counted for them. Four things stay true:
- **A direct vote always overrides,** and so does a vote carried from an earlier stage of the same bill.
- **Nobody learns who follows whom** from anything published. There is no "cast for you" entry, receipt or count.
- **The stance is public and fixed before the voters' last chance to override it.** A collective's stance on a stage
  counts only if the log held it at the stage's **stance lock** `L`, at least 48 hours before the earliest cutoff.
- **The count is still Prio3's.** The phone sends one ordinary-looking ballot per choice, a **part**. At close the
  selection service (A) selects the one part whose choice matches the stance. A can select only a part the voting key
  signed, and B never learns which part it was.

Delegation uses four scheme ids, together:

| Port | Scheme id | Section |
|---|---|---|
| delegation | `standing-v1` | This section: instructions, their parts and the selection rule |
| stance | `stance-v1` | 17.2: the `collective` and `stance` entries |
| record | `bound-record-v2` | 17.6, 17.7: `bound-record-v1` plus delegation chains and the delegation record |
| tally | `prio3-bound-v2` | 17.8: `prio3-bound-v1` plus parts in `C_sel` and the selection receipt's new statement |

A stage declares all four, or none of them; its tally may be `prio3-bound-sha256-v2` (15.13). Stages under `bound-record-v1` and `prio3-bound-v1` stay valid and are
read as before; a part never counts in them.

### 17.1 The manifest

A stage under `standing-v1` declares `schemes` `{ "record": "bound-record-v2", "tally": "prio3-bound-v2", "cutoff":
"hidden-cutoff-v1", "disclosure": "sdc-kl-v1", "delegation": "standing-v1", "stance": "stance-v1" }`, or `prio3-bound-sha256-v2` as its
`tally` (15.13), and everything 15.11 requires, plus:
- `topics`: the policy topics the stage is about, as a sorted array of distinct topic ids (`^[a-z0-9][a-z0-9-]{0,31}$`), at
  most 16. Every stage of a bill (one `billKey`) MUST repeat the `topics` of the bill's first manifest under this scheme.
  Topics are the publisher's call, public from the manifest on; the tagging rule and the way to contest a tag are published
  with the ledger's policy.
- `stanceLockAt`: `L`, on the hour, `L = max(opensAt, closesAt − 72 h)`.
- `planKey`: `SHA-256("devote-record/plan/v1" || 0x00 || JCS({ "choices": n, "tableFields": ..., "tables": ... }))` in hex,
  where `n` is the number of `choices`. It names the plan a part was made for (17.3). A manifest whose `planKey` doesn't
  recompute is invalid.
- `collectiveKeys`: the publisher's Ed25519 keys that admit collectives (17.2), 1 to 4 of `{ "keyId", "publicKey" }`
  (raw, base64url), as section 11 publishes its admission keys. A `collective` entry counts for this stage only if one of
  the stage's `collectiveKeys` admitted it, whatever other stages list: a key left out of a stage's admits nobody there. (Stance
  carry, 17.2, takes what counted on the earlier stage, under that stage's keys.)

### 17.2 Collectives and stances (`stance-v1`)

Two entry types, both under `schemes.stance = "stance-v1"`.

**`collective`** registers a collective, rotates its keys, or closes it:
```json
{ "collective": <id, ^[A-Za-z0-9_-]{1,128}$: the publisher's public account id>, "status": "active" | "closed",
  "keys": [ { "keyId": <base64url(SHA-256(spki))>, "spki": <base64url, ECDSA P-256 SubjectPublicKeyInfo> } ],
  "admission": { "keyId": <admission key id>, "sig": <base64url, 64 bytes> } }
```
- `keys` (one to eight) are the stance keys of the collective's admins, each made in a device's secure hardware. A later
  `collective` entry with the same id replaces the keys; `status: closed` ends the collective, and its stances stop counting
  for every stage whose `L` is after the closing entry.
- `admission.sig` is an Ed25519 signature by the publisher's admission key (section 11; `keyId` names one of its keys, as the stage's `collectiveKeys` list them, 17.1)
  over `"devote-record/collective/v1" || 0x00 || JCS(body without admission)`. It vouches that the collective's account
  exists, not for its stances.

**`stance`** is one collective's choice on one stage:
```json
{ "collective": <id>, "manifest": <leaf index>, "choice": <one of the manifest's choices>, "carry": true | false,
  "signedAt": <ISO 8601, UTC>, "keyId": <a stance key id>, "sig": <base64url, 64 bytes> }
```
- `sig` is ECDSA P-256 with SHA-256, raw `r || s`, by the named key, over
  `"devote-record/stance/v1" || 0x00 || JCS(body without sig)`. The key MUST be listed in the latest `collective` entry for
  the id before the stance entry, and that entry MUST be `active`.
- The stage MUST be under `standing-v1`. `choice` MUST be one of its `choices`.
- **The lock.** A stance entry counts only if a witnessed checkpoint whose time is at most the stage's `stanceLockAt`
  includes it. The log MUST refuse stance entries for a stage once its `L` has passed. A stance entry that breaks this, or
  any rule above, is invalid and never counts.
- **Witnessed checkpoints.** A checkpoint is witnessed when it carries a C2SP tlog-cosignature (`cosignature/v1`) by a
  witness the reader trusts; its time is that cosignature's timestamp. A log with `stance-v1` stages MUST keep every
  checkpoint it publishes with a cosignature, unchanged and for ever, at `checkpoints/<tree size, decimal>` beside its
  tiles. An entry's **witnessed time** is the earliest time among the witnessed checkpoints whose size is above its leaf
  index (every later checkpoint includes it, since the log only grows).
- Reasons, statements and other material stay off the log: only the choice and its signature are recorded.

**The stance in force.** For collective `c` and stage `s`:
1. if `c` has a counting stance on `s`, the latest one in log order;
2. else, if an earlier stage `s'` of the same bill with the same `choices` has a stance in force for `c` with `carry: true`,
   that of the latest such `s'` (**stance carry**);
3. else none.

The stance in force is a function of the log up to `L`, so anyone can compute it.

### 17.3 Instructions and parts

An **instruction** is the voter's rule, sent as a set of **parts** for each plan it should apply to. Part `j` of a set is a
full `prio3-bound-v2` ballot (15.3) whose choice is the plan's choice index `j`, with the voter's stated fields, sharded in
the context of its **carrier** stage: any stage open when it is sent whose `planKey` is the set's plan. A set has exactly
`n` parts, one per choice.

**The rule** (17.4 says how A applies it):
```json
{ "follow": [ { "collective": <id>, "topics": "all" | [<topic id>, …] } ],
  "policy": "collective" | "topic", "topicOrder"?: [<topic id>, …], "until"?: <ISO 8601 hour, UTC> }
```
`follow` holds at most 8 collectives, in priority order, with no id twice. An empty `follow` is a **revoke**: it is sent as
a full set of parts like any instruction, so a revoke looks like a change. `topicOrder` is required with `policy: topic`
and forbidden otherwise, and holds topic ids only; `until` is a real date. `ruleDigest = SHA-256("devote-record/rule/v1" || 0x00 || JCS(rule))`.

**A's half of a part** (version 2 of 15.9's A half):
```json
{ "v": 2, "role": "a", "kind": "deleg-part", "manifest": <carrier leaf index>, "label": <label id>,
  "dchainKey": <base64url, 32 bytes>, "epoch": <key epoch>, "dseq": <instruction sequence>, "spki": <base64url>,
  "plan": <planKey>, "part": <j>, "parts": <n>, "rule": { ... }, "set": [<hex ballot digest of part 0>, …, <of part n−1>],
  "commitments": { ... }, "tables": { ... }, "sig": <base64url, 64 bytes> }
```
- `set` lists the ballot digests (14.2) of the set's `n` parts, in part order; entry `j` is this part's own digest.
- `sig` is by the voting key over `"devote-record/part-sig/v1" || 0x00 || JCS({ "dseq", "epoch", "label", "manifest",
  "parts", "plan", "rule", "set" })`, with `rule` the `ruleDigest` in hex. Every part of a set carries the same signature,
  so the voter unlocks the voting key once per set, not once per part (the key signs once per unlock). The signature's
  domain differs from a ballot's, so a part can't pass as a ballot or the reverse.
- Under `standing-v1` an ordinary ballot's A half is version 2 too: 15.9's members plus `"kind": "ballot"`, signed as 15.9
  says. A version 1 A half arriving for such a stage is malformed.
- `dchainKey` is the label's delegation chain key for the carrier stage (17.6). It travels only in A's half.
- **B's half is 15.9's, unchanged,** for parts and ballots alike: B can't tell them apart.
- Every half is padded to the stage's `halfSize` (15.9). The rule fits in the 16,384-byte slack.

**The instruction lane.** `dseq` is the label's instruction counter under each key epoch, from 1 to 2³² − 1; it is separate from the
ballot `seq`, and an instruction and a ballot never outrank each other by sequence. All the sets of one instruction carry the
same `(epoch, dseq)` and the same rule; a part whose rule differs from that of a part A already holds under the same
`(epoch, dseq)` is malformed.

**Copies.** The device MAY send a part again under the same `(epoch, dseq)`, rule, plan and index, carried by another stage
(a fresh ballot, so another digest). A keeps every copy. A part can count only with a carrier whose verify key is known when
the stage it counts in closes (17.4), so a device whose carrier closes after a newly opened stage of the same plan sends that
set again on the new stage.

**Complete or nothing.** An instruction **arrives** when A holds, under one `(epoch, dseq)`, every part `0 … n−1` of one set,
each signed and well formed: its arrival time is the arrival of the last of those parts. Until then the label's previous
instruction stands. Sets for other plans may complete later; they add plans the instruction can apply to, and don't move its
arrival. A part whose `(epoch, dseq)` isn't above the label's highest arrived instruction is linked (17.6) and never applied.

### 17.4 Selection at close

For each label and stage `s`, A selects at most one ballot, in this order:
1. **A live direct ballot** cast in `s` (not void, not late), the latest by (epoch, seq), as before.
2. Else **a carried direct ballot** (15.5), as before.
3. Else **the delegation**, if the label's current instruction `I` applies to `s` (the account rules below), as follows.
   - **Eligible collectives:** each `f` in `I.follow` whose `topics` is `all` or shares a topic with `s`'s `topics`, and
     that has a stance in force on `s` (17.2).
   - **Order:** under `policy: collective`, `I.follow` as listed. Under `policy: topic`, the collective whose `topics` hold
     the stage topic ranked highest in `topicOrder` (a collective with `all` holds every topic), then `I.follow` order to
     break ties.
   - **Choice:** the first eligible collective's stance `c`. A selects part `index(c in s's choices)` of `I`'s set whose
     plan is `s`'s `planKey`: of its copies, the first to arrive whose carrier's `closesAt` is at or before `s`'s
     `closesAt` (its verify key is then known when `s` is counted). With no such copy, nothing is selected.
   - Nothing is selected if no collective is eligible, if `I` has no complete set for `s`'s plan, if `I.follow` is empty,
     or if `I.until` is before `s`'s `L`.
4. Else **nothing.**

**The account rules.** Whether `I` applies to `s` follows the vote design's account rules, as for a ballot: the instruction
is the lowest-ranked ballot of the label in `s`, timed at its arrival. In particular:
- an instruction arriving after `s`'s cutoff T is late for `s`, and applies to later stages;
- a kill standing in `s` at T voids it for `s` only; the instruction stands for later stages;
- an instruction sent while coercion mode is on or ending never becomes current, and the previous one keeps applying;
- a recovery that voids the old key's ballots from some time on voids its instructions from that time on too, and the label
  falls back to its latest earlier instruction;
- the delegation never carries: each stage applies it afresh, against the stance in force there;
- what decides a stage is what had arrived by the tick that closes it: a part that comes later completes nothing for it;
- a stage under another scheme than `standing-v1` has no delegation at all: no instruction counts in it, nor changes which of its ballots stand.

A part counts with the shares it was cast with, verified with its carrier stage's `ctx_t` and verify key (15.5), exactly
as a carry is. The `C_sel` entry of a selected part is `{ "stage": <carrier leaf index>, "ballot": <part digest> }`.

### 17.5 What is published

A `tally` under `prio3-bound-v2` has 15.7's shape: delegated parts are ordinary valid ballots inside `totals` and the
tables. No count of delegated votes per stage is published.

**Vote-follower counts (`follows-v1`).** At each `standing-v1` stage's close, A publishes one `follows` entry:
```json
{ "manifest": <the stage's leaf index>, "scheme": "follows-v1", "asOf": <when the stage closed>, "sigma": 10, "floor": 100,
  "counts": { <collective>: <n> } }
```
- **What is counted.** For each collective `f`, the labels whose current instruction (17.4's account rules: the latest not
  void, under the label's current key) names `f` in `follow`, whatever its topics. A label counts once per collective however
  many instructions it sent. Instructions reach A only through Intake, signed with the label's voting key (17.3), so
  nobody can add a count without a verified voter's key, and nothing on the wire says who follows whom.
- **Noise.** Each count gets discrete Gaussian noise with standard deviation `sigma`, drawn from a stream keyed by A's own
  secret and the collective and its true count: the same count always gets the same noise, so publishing it again at
  every close can't average the noise away.
- **The floor.** A noised count below `floor` is left out, as is a collective nobody follows. A reader shows a count
  rounded to the nearest 100.

**What this publishes, accepted by the owner:** a collective's approximate following. A buyer who runs a collective could
pay its followers per head in aggregate, and comparing counts across closes narrows down how many joined or left between
them. Rounding, the floor and the noise blunt that, and the counts move only at closes. A's count can't be checked from
public data, since instructions are sealed; it rests on A's attested code, like A's selection of delegated parts.

### 17.6 Delegation chains

A label's instructions whose parts were carried by stage `s` form its **delegation chain** for `s`, built as 14.2 with
these differences:
- **Key and slot.** `dchainKey` is RECOMMENDED to be
  `HMAC-SHA256(labelSecret, "devote-record/deleg-chain-key/v1" || 0x00 || JCS(manifest leaf index))`; the slot is
  `SHA-256("devote-record/deleg-slot/v1" || 0x00 || dchainKey)`. It obeys every rule 14.1 sets for the chain key.
- **Links.** One link per instruction with at least one part carried by `s`, ordered by (epoch, dseq):
  ```
  dhead_0 = SHA-256("devote-record/deleg-chain-start/v1" || 0x00 || dchainKey)
  dhead_n = SHA-256("devote-record/deleg-chain/v1" || 0x00 || dhead_{n-1} || JCS(dlink_n))
  dlink_n = { "n": n, "epoch": <key epoch>, "dseq": <dseq>, "rule": <ruleDigest, hex>, "parts": <partsDigest, hex>,
              "late": <arrived after s's T>, "coercionNote": <any of links 1..n sent in coercion mode> }
  partsDigest = SHA-256("devote-record/deleg-parts/v1" || 0x00 || JCS([ [plan, part, ballotDigest], … ]))
  ```
  where the list holds every part of that instruction carried by `s`, sorted by `plan`, then `part`. A link never says
  whether the instruction was complete, current or applied.
- **Leaves, tree and shards** are 14.3 and 14.4's, with seal key `SHA-256("devote-record/deleg-seal/v1" || 0x00 ||
  dchainKey)` and the view's `seq` field holding `dseq`. The tree is padded to one leaf per eligible label, as 14.3
  requires. Shards are published at `delegs/<manifest leaf index>/<shard>.json`, in 14.4's shard shape.
- **The `received` entry** of a `bound-record-v2` stage gains a required member
  `"delegations": { "root": <hex>, "shardBits": <n>, "leafCount": <n> }`, with 14.4's `shardBits` limit. A `received` entry
  of a `bound-record-v1` stage MUST NOT have it.

A stage's ballot chains are unchanged: parts are never in them.

### 17.7 The delegation record

Under `bound-record-v2` the voting device writes, besides the stage record of 14.6 (whose `scheme` reads
`bound-record-v2`; it covers direct ballots only and never parts), one **delegation record** per stage it was eligible
for:
```json
{ "v": 1, "scheme": "bound-record-v2", "kind": "delegation", "manifest": <leaf index>, "epoch": <key epoch>,
  "instruction": null | { "dseq": <dseq>, "rule": { ... },
                          "parts": [ { "plan": <planKey>, "part": <j>, "shareSeed": <base64url>,
                                       "fields": { <field>: { <level>: { "value": ..., "salt": <base64url> } } } } ] } }
```
`instruction` is the last instruction the device sent with parts carried by this stage, with the openings of every such
part, or `null` if it sent none.

**Reading** follows 14.7 against the delegation tree, with these changes:
- step 5 recomputes, for each part, its commitments (its `choice` opening MUST be choice `part` of its plan, and `shares`
  from `shareSeed` as 15.4), its ballot digest, then `partsDigest`, `ruleDigest` and `dhead_n`;
- a record whose parts don't cover `part` `0 … n−1` for each plan it names, or name a plan more than once, reads **fail**.

The verdicts are 14.7's: `received`, `late`, `coercion-note`, `none`, `stale`, `fail`. There is no verdict for "applied" and
there never can be: a direct vote overrides the instruction silently, a kill voids it, and coercion mode makes a coerced one
look sent. The record says the device sent this rule and these parts, and that they arrived unchanged. Under the Privacy
shield, an instruction sent while the shield runs is covered, as a ballot is.

**An instruction that didn't all leave.** Parts are sent over some hours, so a stage can close with some still on the
device. Such an instruction never takes effect (17.3) and its record reads **fail** through no fault of the log's. A
device that knows it holds unsent parts for a stage SHOULD say that instead of the verdict, and SHOULD offer to send the
instruction again at the next stage that can carry it. A part sent with no answer is recorded as sent.

### 17.8 The tally (`prio3-bound-v2`)

`prio3-bound-v1` (section 15) with these changes:
- `C_sel` may hold parts, each verified with its carrier stage's context and verify key (17.4).
- The selection receipt also proves step 3 of 17.4 (15.12): that each selected part is the one 17.4 picks, from the sealed rule of each delegating label and
  what the record says of the stage. Which stances are in force is public, so the checker works it out and the receipt names what it took.
- B keeps a part's half for as long as any stage could still select it.

### 17.9 What this scheme doesn't hide

- **A learns each delegating label's effective vote.** A sees the label's rule and the stances are public. A knows labels,
  not people; a breach of A and R together would link a person to their delegated choice. Oblivious evaluation, so that A
  never learns it, is left to a later scheme.
- **B learns roughly how many delegated votes a stage counted:** selected parts carried under other stages, and the same
  part digest recurring across stages. It learns no choice and no label.
- **A collective can test delivery in aggregate.** One that sets an unusual stance on an obscure stage sees its followers in
  the totals. Direct voting has the same leak; minimum group sizes blunt it on small stages, and nothing lets a follower
  prove they followed.
- **Topics are the publisher's call.** A wrong tag turns delegations on or off. Tags are public before `L` and can be
  contested.

## 18. The release of voters' records (`release-v1`)

A stage that declares `schemes.release = "release-v1"` keeps each voter's record (14.6) out of reach until **V**, the release
role, hands back its key. V releases a record's key only after the record's release day, on V's own clock, to a request
that proves the record's secret. Every ballot of such a stage carries a part sealed to V, whether or not the voter's
Privacy shield covered it. V holds every record at least 90 days after its ballot reached Intake (the **seal**), so for
those 90 days nobody, the voter included, can open any record. A vote cast while the shield is on is held a further 30 to
90 days past its seal (the **hold**), drawn by the phone for each vote and known to nobody else; meanwhile the phone's check
shows what it would show had that vote not been cast. Nothing on the wire or at Intake says which votes were covered. V
sees each record's day and so which records are held, but never whose they are. Someone who reads the phone's store after
the seal can see that a record is still sealed, and so that a vote was covered, but not what it was. The shield itself (its
hidden end, its renewal, what the phone shows) belongs to the phone and the vote design, not to this format.

**On the phone, at cast.** For each ballot the phone makes a fresh 32-byte record key `key` and a fresh 32-byte secret,
and keeps the record (14.6) only as
```
sealedRecord = nonce (12) || AES-256-GCM(key, nonce, JCS(record), aad = "devote-record/release-record/v1" || 0x00 || JCS(manifest))
```
with the secret. It keeps neither `key` nor the record in the clear.

**The V part.** Its plaintext is the canonical JSON
```json
{ "id": <b64u>, "key": <b64u, 32 bytes>, "manifest": <leaf index>, "releaseOn": "YYYY-MM-DD", "v": 1 }
```
where `id = base64url(SHA-256("devote-record/release-id/v1" || 0x00 || secret))` and `releaseOn` is the UTC day the
phone asks for. A phone MUST claim, for each ballot and part,
```
uncovered:  releaseOn = normal                                      (V moves it up to the seal's end)
covered:    releaseOn = max(normal, ceilDay(now + 90 days)) + hold   hold drawn uniformly from 30..90 days, per vote
```
(normal as below; `now` is the phone's clock at cast). A hold drawn once per shield would let one covered vote's release
date the others. The phone's check of a stage (14.7) is ready on a day that depends only on the stage, after every
uncovered record's seal; it then shows the latest record V has released, and the real latest vote once V releases it. It is padded as in 15.9 to 512 bytes and sealed with `hpke-xwing-v1` to `roles.release.hpke` with
`info = "devote-record/release-seal/v1" || 0x00 || JCS(manifest)` and empty `aad`; on the wire it is `enc` (1,120 bytes)
and `ct` (528 bytes), as the blob's `r` (15.10).

**V on arrival.** V receives V parts from Intake in its batches, each with the time Intake received its blob. It drops a
part that doesn't open, isn't exactly 512 bytes with zero padding, isn't canonical JSON of exactly this shape, or names
another stage. It then keeps `id → (key, day)`, sealed under its own key, where
```
day    = max(floor, min(releaseOn, cap))
normal = the first 00:00 UTC at or after the stage's closesAt
floor  = max(normal, the first 00:00 UTC at or after arrival + 90 days)
cap    = the first 00:00 UTC at or after arrival + 180 days
```
So every record is sealed at least 90 days after its ballot reached Intake and never past the stage's close, and none
waits more than 180 days, whatever the phone claimed. A second part with an `id` V already holds is dropped: the first one stands.

**A release request.** After close, through an OHTTP relay (RFC 9458, X-Wing suite) to V's key configuration
`roles.release.ohttp`, the phone sends `POST /v1/release` with the body `{ "secret": <b64u, 32 bytes>, "v": 1 }`. V computes
the id and answers, after the same delay every time,
```json
{ "key": <b64u> | null, "v": 1 }
```
padded with spaces to 256 bytes: the key once V's clock has reached the day's 00:00 UTC, otherwise `null`, whether the
id is unknown or its day hasn't come. The answer never says which, or when the day is. The phone opens `sealedRecord`
with the key and reads it as in 14.7.

**While V holds a record** the device shows what it would show had that ballot not been cast, for the stage and for the
delegation record alike: a line missing beside a covered ballot would give it away. V's last day for a stage is at most
its `closesAt` + 181 days. After it, a record V still answers `null` for belongs to a ballot that never reached V, and the
device reads the stage without it (14.7, a ballot sent without a receipt).

**V's clock** is its own, never the requester's. A deployment that runs V in an attested instance SHOULD take it from
drand rounds it verifies (section 16's network), so the host can delay a release but never bring it forward.

**What V learns:** each record's release day and arrival time, never the voter, the label, the ballot or the choice. Days
shared by many records group them only coarsely; that is why the days are whole UTC days.

## 19. The registry's log (`registry-head-v1`)

The **registry** (R) keeps voting accounts: which phone may vote for which label, cancelled votes and recoveries. It writes
every change to its own log, a hash chain whose contents are sealed so that only A, the selection service, can read them.
A replays that log at each close to decide which ballots count. A log that only R and A see could be rewritten, or put back
to an earlier copy, without anyone outside noticing. So R's log is fixed in this record:

```json
{ "scheme": "registry-head-v1", "head": <hex32>, "at": <time>, "keyId": <R's key id>, "publicKey": <b64u>, "sig": <b64u> }
```

- `head` is the hash of the last entry of R's log at the end of R's hourly job, and `at` the time R fixed it.
- `sig` is R's Ed25519 signature, by `publicKey`, over
  `"devote/vote-registry/head/v1" || 0x00 || JCS({ "v": 1, "head": head, "at": at })`.
- The publisher appends one entry an hour while R runs, and none when the head hasn't moved. The record's anchors
  (section 7) then cover it like any other entry.

**A's check.** Before a close, A MUST read the record's `registry` entries, then R's log, and MUST refuse to close if any
entry isn't signed by the R key it was released with, if any `head` isn't the hash of an entry in R's log, or if
the heads don't come in the log's order.

**What anyone can check:** each head is signed, by one unchanging key, with times that only move forward, and none is missing
for longer than R was stopped.

**Why there is no count.** Between its hourly jobs R writes an entry whenever somebody changes something, so the number of
entries would show when, and in a small stage perhaps who. The entry MUST NOT carry it, and R MUST fix the head only in
its hourly job. Every entry R seals has fresh randomness, so `head` says nothing about what or how much was written.

**What this doesn't show.** A change made and rolled back within the same hour, before any head holding it was
published, leaves no trace here. And the outside world can't replay R's log: that A did rests on A's attested code.

## 20. Approved app builds (`app-builds-v1`)

A last-minute release of a tampered app is the cheapest way to change many votes at once. This scheme makes every build that may
vote public before the vote, and keeps the list still while people are voting.

**Builds.** Every release of the voting app has an `appBuild` entry (section 4): its `platform` (`ios` or `android`), `version`,
`build` (the store's build number), the SHA-256 of the file sent to the store, and the public source commit it was built from.
Checkpoints are timed and countersigned, so the record shows how long a build was public before a stage used it.

**A stage's list.** A manifest with `schemes.builds = "app-builds-v1"` carries `"builds": [<leaf index>, ...]`: 1 to 32
`appBuild` entries of phone apps, logged before the manifest, in ascending order. The list is fixed when the stage opens. Only a `builds`
entry changes it, for the rest of that stage:
```json
{ "scheme": "app-builds-v1", "manifest": <leaf index>, "add": [<leaf index>, ...], "remove": [<leaf index>, ...], "reason": <text> }
```
It is for emergencies: withdrawing a build found to be bad, or adding the fix. `reason` says which. Changes apply in log order.

**The phone** finds the entry for its own platform, version and build among the stage's approved builds before it casts. If there is
none it MUST NOT send a ballot, and tells the voter to update the app. Otherwise it puts that entry's leaf index in the blob as `build`
(15.10).

**Intake** MUST refuse, with `build`, a blob whose `build` isn't on the stage's list as the log stands when the blob arrives. It
MUST NOT pass a blob's build on, to A, B, V or anyone, or keep it: `build` is not in the halves and not in the voter's record.
A ballot taken before its build was withdrawn stays; the voter can vote again from another build.

**What anyone can check** (`checkBuilds`): every list and change names phone builds logged earlier, and every change is there with
its reason.

**What this doesn't show.** A build's word about itself proves nothing: a tampered build can name an approved one, and Intake
can't tell. Catching that rests on checks from outside the app: rebuilding a build from its public source, the phone maker's own
attestation of the app, voters checking their recorded vote, and comparing results between builds. How many ballots were refused
isn't published either.

## 21. The machine list on Ethereum

**Draft: the contract isn't deployed yet.** Sections 15 to 18 rest on programs that prove which image they booted. This list says, in
a place Devote can't rewrite, which images may run each role and from when, so nobody is asked to trust an image they first hear
of after the vote.

**The contract** is on Ethereum mainnet, can't be upgraded and takes no money. Its owner can only add to it:
- `list(role, image, evidence)`: the image counts for that role from **14 days** later. Once per role and image, for good.
- `withdraw(role, image, reason)`: the image stops counting at once, with a public reason, and can't be listed again.
- `anchor(log, size, root)`: a log's fingerprint. A log only grows, and a size keeps the first root it was given.
  Only the contract's `anchorer` writes these, and it can do nothing else; the owner can't be the same key.

`role` is keccak-256 of `a`, `b`, `intake`, `v` or `r` (the registry); `image` is the image's SHA-256 digest; `evidence` is the
SHA-256 of a public file naming the image's source commit, its build record and the firmware versions the chip makers endorse;
`log` is the SHA-256 of the log's origin line.

**Reading it** (`machineList`): at a finalised block, from at least two nodes run by different people. Every node that answers must
agree on the block's hash and on the answer; one more than 96 blocks behind the newest doesn't count. The code at the address must be the published contract's.

**What anyone can check** (`checkStageMachines`): each role's image, as the stage's manifest attests it (15.11), was on the list and
counting when the stage opened.

**Which contract**: `VOTE_MACHINES` in this package, null until it is deployed. Programs that check each other against the list take the
address from here, never from whoever runs them (`publishedMachineList`).

**Checking the log against it** (`compareContract`): the root written for the log is the root of the log's first `size` entries. A
fingerprint of more entries than the log shows means the copy being read is old or cut short. These fingerprints aren't entries in
the log: the contract is where they are read. They are written about once a day and after a stage opens or closes, only of
checkpoints every witness has signed.

**What this doesn't show.** The list doesn't judge an image: whoever holds the owner's key can list a bad one, and the 14 days are what
lets people see it coming. `checkStageMachines` reads an attestation, it doesn't check it: `checkStageAttestations` does (15.11), and a checker
needs both. A machine changed for another while
the stage is open isn't in the manifest. The registry's image isn't either.

## 22. Proofs by draw (`proof-draw-v1`)

Proving a count (15.7) costs far more than counting it, and the cost grows with the ballots. A stage that declares
`schemes.proof = "proof-draw-v1"` publishes its result as soon as it is counted. Afterwards, stages picked by public randomness are proven, and so
is every stage that said before it opened that it always would be. Nobody, the publisher included, knows which results will be picked when they
are published, and by then nothing about them can change.

### 22.1 The manifest

```json
"proof": { "when": "always" } | { "when": "drawn", "count": <n >= 1>, "percent": <0..100> }
```
is there with the scheme, and only with it. `count` and `percent` are the least its draw may take (22.3). They are fixed before anyone votes in the stage: a
publisher can take more at any draw, and can promise less only to stages that open later.

### 22.2 What the result fixes

The stage's `tally` entry is 15.7's, with `receipts` empty. Its commitments, its beacon and the stage's `received` entry fix every
member of the journals (15.12) that its receipts will have, but for what 22.4 and 15.12 name as an aggregator's own to say. So a proof made later can only be of the
count that was published. A stage whose count was not what its entry says can't be proven at all.

A and B MUST keep a stage's ballots until its proof is on the record or its draw has passed it over, and those of a bill's earlier stages for as long as a
later one may still be proven (22.5).

### 22.3 The draw

**The `draw` entry** names what is drawn from before anyone can know the outcome:
```json
{ "scheme": "proof-draw-v1", "drawAt": <time>, "count": <n>, "percent": <0..100> }
```
- **The pool** is every stage with `when: "drawn"` whose `tally` entry is before this entry in the log and isn't in the pool of an earlier `draw`. So each
  result is in exactly one draw, the first after it, and the log's own order says which.
- `drawAt` is a whole-second time. The entry MUST be covered by an anchor (section 7) in a block from before `drawAt`. Without one nothing shows
  that the pool was fixed before the randomness was known, and a checker says so.
- `count` and `percent` MUST be at least those of every stage in the pool.
- `drawAt` MUST be at most 40 days after the `closesAt` of every stage in the pool. A result that no draw has taken by then is overdue.

**The randomness** is section 16's three sources, with `drawAt` in place of P:
```
beacon   = SHA-256("devote-record/draw-beacon/v1" || 0x00 || JCS(draw entry's leaf index) || 0x00
                   || drand randomness (32) || Ethereum block hash (32) || Bitcoin block hash (32))
score(m) = SHA-256("devote-record/draw/v1" || 0x00 || beacon (32) || 0x00 || JCS(m))      m: the stage's manifest index
```

**Who is picked.** The pool is split in two: the stages with a result (`counted`), and those without (`none`). From each group the lowest scores are picked:
- of those with a result, `max(count, ceil(size * percent / 100))`, or all if there are fewer;
- of those without, `max(1, ceil(size * percent / 100))`, or all if there are fewer. A stage with no result can hide one: that too few voted is otherwise the
  aggregators' word.

**The `drawResult` entry** writes the outcome down. Anyone can compute it from the `draw` entry and the three sources:
```json
{ "draw": <leaf index>, "drand": { ... }, "ethereum": { ... }, "bitcoin": { ... }, "beacon": <hex>, "drawn": [<manifest>, ...] }
```
The sources are as in the `cutoff` entry, and `drawn` is in rising order. An empty pool still has its `draw` and `drawResult`.

### 22.4 The `proof` entry

```json
{ "manifest": <leaf index>, "receipts": [ <as in 15.7> ] }
```
- A stage's receipts are those of all its `proof` entries. A stage that is **due** needs the ones 15.7 requires for its result: all four for `counted`
  and `below-k`, the `selection` one for `flood`.
- **Due** means `when: "always"`, or picked. The proof is due within 28 days: of the stage's `closesAt`, or of `drawAt`. A due stage without its proof after
  that is a **missed proof**. That may be a fault or a false result, and nothing on the record tells which, so a checker MUST show it as plainly as a failed proof.
- Any other stage may be proven too. A receipt that doesn't check is a problem whichever stage it is of.

**What the `aggregation` receipts cover.** Both cover every table, or both cover `totals` alone. With `totals` alone:
- Each proves that it checked every selected ballot's `totals` half against the ballot's commitment, computed its `totals` entry in its verifier list
  honestly, and summed `totals` over the valid ballots.
- A ballot is valid only if it is valid in every table (15.5). One that is valid in `totals` and is left out for another table must be shown to fail there: the
  aggregator proves its own entry for that table too, for that ballot, and that the two entries fail. `left` is
  `H("proof-left", [[<place in C_sel, from 0>, <table>], ...])` over these ballots in order. It MUST be the same in both journals, so both prove their entry for the same
  table. A vote can't be left out of the totals on anyone's word.
- The breakdowns are **not** proven. The `publish` receipt still proves that they are `TA_t + TB_t` cut to the rules (15.6), and the entry shows whether they add up to
  the proven totals. How each splits those totals rests on the attested code. A checker says so.

### 22.5 Where a `selection` proof starts

15.12's rules hold, with one difference: most stages have no proof to go on from. So a proof MAY start at any earlier stage's receipt that 15.12 lets it, or at the log's start. A bill's
later stage still goes on from its own bill's stage before it. If that one isn't proven, its `selection` receipt is published with the later one's, in a `proof` entry of its own, and so
on back to the bill's first stage. Such an entry says nothing about that stage's count.

### 22.6 What this shows, and what it doesn't

- **The chance of being caught is public.** With `n` picked of `N`, one false result is picked with probability `n / N`, and of `f` false ones at least one with
  probability `1 - C(N - f, n) / C(N, n)`. It is small for one false result among many. A stage that matters should be `always`.
- **A result that isn't proven rests on what 15.7's receipts would have replaced:** the attested code of A and B, and voters' own checks of their records (14.7). A checker MUST NOT show such a
  result as proven.
- **Which stages are `always` is the publisher's choice,** made in public before each opens.

`src/draw.ts` has the pool, the scores, the picks and each stage's standing (`drawBeacon`, `drawnFrom`, `checkDraws`).

## Appendix A. Canonical ladders (Great Britain, version 1)

Phones, the enclave and published tables use these names and values.

| Field or dimension | Levels, finest first | Values |
|---|---|---|
| `area` | `constituency`, `region`, `nation` | ONS GSS codes for the franchise's constituency set; `region` is the ONS region (E12…) in England and the nation code in Scotland, Wales and Northern Ireland; `nation` is E92000001, W92000004, S92000003 or N92000002 |
| `age` | `5y`, `10y`, `20y` | `5y`: `16-19`, `20-24`, `25-29`, `30-34`, `35-39`, `40-44`, `45-49`, `50-54`, `55-59`, `60-64`, `65-69`, `70-74`, `75-79`, `80-84`, `85+`. `10y`: `16-19`, `20-29`, `30-39`, `40-49`, `50-59`, `60-69`, `70-79`, `80+`. `20y`: `16-39`, `40-59`, `60-79`, `80+` |
| `sex` | `value` | `female`, `male`, `other` (as on the identity document) |
| `ethnicity` | `detailed`, `broad` | `detailed`, the 19 ONS 2021 groups in ONS order, each under its broad group: `bangladeshi`, `chinese`, `indian`, `pakistani`, `asian-other` (asian); `african`, `caribbean`, `black-other` (black); `white-and-asian`, `white-and-black-african`, `white-and-black-caribbean`, `mixed-other` (mixed); `white-british`, `irish`, `gypsy-or-irish-traveller`, `roma`, `white-other` (white); `arab`, `other` (other). `broad`: `asian`, `black`, `mixed`, `white`, `other` |

Self-declared dimensions (ethnicity and others) are sent only with the voter's explicit consent. The age, sex and ethnicity
ladders are `GB_LADDERS` in code (`src/manifest_bound.ts`), values and parents, so every stage builds them from one definition.

## Changelog

- **Draft 32 (2026-12-31):** decoys (15.10): what a phone may send after a ballot so that a ballot and an instruction leave alike. No entry's form changes, and
  no role does anything it didn't.
- **Draft 31 (2026-12-30):** from 2027-02-01T00:00:00Z a stage's clock gives back up to 24 hours the registry was down for, not one (15.14). No format
  change, and earlier hours replay as they did. A new `selection` program; receipts by the one before it still check (15.7).
- **Draft 30 (2026-12-29):** a stage that closes while nobody is enrolled has a result and a proof like any other (15.14); before, the replay never saw it
  close. No entry's form and no journal's form changes. The `selection` program does, and so does the hash of the accounts it goes on from; no stage has published a
  receipt.

- **Draft 29 (2026-12-29):** the registry's log may be restated after the first `standing-v1` stage opened, as long as nobody has given an instruction: a checker takes a
  proof that starts there and says whose word that is (15.12, 15.14). No entry's form and no journal changes, and no stage has published a receipt.
- **Draft 28 (2026-12-29):** certificates that several roles' attestations carry may be written once (15.11): four whole ones don't fit in an entry. No
  manifest had been written under draft 27, and no entry's form changes.
- **Draft 27 (2026-12-29):** what a manifest's `attestation` must be for anyone to check it later, and how (15.11). No entry's form changes.
- **Draft 26 (2026-12-29):** how a reader checks an anchor and what time it shows (7); a collective counts for a stage only by that stage's own
  `collectiveKeys`, said outright (17.1). No entry's form changes.
- **Draft 25 (2026-12-29):** proofs by draw (section 22): scheme `proof-draw-v1`, the manifest's `proof`, and the entries `draw`, `drawResult` and `proof`. An `aggregation` receipt
  may cover `totals` alone (22.4), for stages under that scheme. Stages without it are unchanged. No stage has published a receipt.
- **Draft 24 (2026-12-28):** what a proof's receipt file is, where its `uri` points, and how to check one (15.7). No entry changes.
- **Draft 23 (2026-12-28):** the registry's restatement (15.14): every account written once when its log takes the committed form, so a `selection`
  proof can start there; `restated` in its journal, and what a checker refuses (15.12). No entry on the record changes, and no stage has published a receipt.
- **Draft 22 (2026-12-28):** the `selection` receipt (15.12): what it states, where it starts, and when a ballot is applied, including one that arrives before the
  registry's log has opened its stage. Its part for standing delegation, and what decides a stage with some stages of a bill under `standing-v1` and
  some not (17.4, 17.8). Padding leaves come from secret seeds (14.3). No entry on the record changes, and no stage has published a receipt.
- **Draft 21 (2026-12-28):** hostile halves. `epoch`, `seq` and `dseq` fit 32 bits, text is Unicode text, base64url decodes, and an aggregator drops
  a malformed half without stopping (15.9, 17.3). Two labels with one chain key: the first to arrive has the leaf (14.3). `C_sel` is in order of ballot
  digest, then stage, so a copy of another stage's ballot can't stop a count (15.5, 15.12). No entry on the record changes.

- **Draft 20 (2026-12-28):** the registry's log, as a proof reads it (15.14). Nothing in this record's own entries changes: section 19's heads
  are hashes of that log's entries in either form.

- **Draft 19 (2026-12-28):** the tally with SHA-256 as Prio3's hash (15.13): schemes `prio3-bound-sha256-v1` and `-v2`, for new stages. Stages
  under `prio3-bound-v1` and `-v2` keep their hash and their rules. A `tally` entry's `scheme` is its stage's own, which 17.8's stages
  couldn't say before. The `aggregation` journal (15.12) names each stage's tally scheme beside its beacon; no receipt exists yet.

- **Draft 18 (2026-12-28):** what the count's receipts state (15.12): the `aggregation` and `publish` journals. A's own checks and
  sums move from the `selection` receipt to a second `aggregation` receipt, so a counted stage has four, and so does one below k. No stage has published a
  counted tally yet, so nothing on the record changes.

- **2026-12-28:** the log checked against its fingerprint in the contract (section 21): `compareContract`. No format changes.

- **2026-12-28:** copies of the log (section 2): `readLogFrom`, `compareCopy`. No format changes.

- **Draft 17 (2026-12-28):** the machine list on Ethereum (section 21), not deployed yet: `machineList`, `machineProblem`,
  `checkStageMachines`. No format changes.

- **Draft 16 (2026-12-27):** approved app builds (section 20): scheme `app-builds-v1`, the manifest's `builds`, the `builds` entry, and
  `build` in Intake's blob (15.10). Stages without the scheme are unchanged. `approvedBuilds`, `buildIndexOf`, `checkBuilds`.

- **Draft 15 (2026-12-27):** the registry's anchored heads (section 19): the `registry` entry (`registry-head-v1`). Schema
  `registry`; `registryHeadPayload`, `registryHeadSigned`, `checkRegistryHeads`.

- **Draft 14 (2026-12-22):** vote-follower counts (17.5): the `follows` entry (`follows-v1`), published by A at each
  `standing-v1` stage's close, noised and floored. Schema `follows` in `schemas/record-v1.schema.json`; `followsBody`,
  `latestFollows`.

- **Draft 13 (2026-12-21):** the 90-day seal is V's floor for every record, and the shield holds a covered vote a further
  30..90 days, drawn per vote (section 18): V's `floor` and `cap` (arrival + 180 days), `releaseClaim` (uncovered: the
  normal release) and `heldClaim` (covered). No format change; no V had been deployed under draft 11 or 12.

- **Draft 12 (2026-12-21):** every ballot of a `release-v1` stage claims `normal + 91 days` (section 18), covered or not, so
  every record is sealed the full 90 days and the release schedule says nothing about the shield. No format change.

- **Draft 11 (2026-12-21):** the release of voters' records, `release-v1` (section 18): the V part in Intake's blob (15.10),
  `roles.release` in the manifest (15.11), V's clamp of the release day, the release request and its one-size answer, and
  the record kept under its own key on the phone.
- **Draft 10 (2026-12-21):** standing delegation (section 17): schemes `standing-v1`, `stance-v1`, `bound-record-v2`
  and `prio3-bound-v2`; manifests gain `topics`, `stanceLockAt` and `planKey`; the `collective` and `stance` entries and the
  stance lock; instructions sent as parts (version 2 A halves with `kind`); the selection order at close; delegation
  chains, the `received` entry's `delegations` root, and the delegation record and its reader. Pending the external
  cryptography review.
- **Draft 9 (2026-12-16):** a bound-record stage's manifest (15.11): its four schemes, its roles' keys (`roles`), no row-era
  fields, whole-hour times; Appendix A lists every age band and the 19 ethnic groups.
- **Draft 8 (2026-12-15):** the hidden cutoff is a whole hour, `T = P − 24 h + (beacon mod 24) h` (section 16), so it falls on
  the account rules' hourly clock.
- **Draft 7 (2026-12-13):** the hidden cutoff `hidden-cutoff-v1` (section 16): T drawn after P from drand,
  Ethereum and Bitcoin, the beacon that also gives the verify keys, and the new `cutoff` entry.
- **Draft 6 (2026-12-13):** halves are padded to one size per stage and aggregator before sealing (15.9),
  so their length says nothing about the voter; Intake's sealed ballot, its fixed size, its checks and its
  signed receipt (15.10).
- **Draft 5 (2026-12-13):** the ballot halves (15.9): their encoding, the voting key's signature, HPKE
  sealing to each aggregator, the checks on arrival, and the rule that an older or replayed ballot is
  linked but never applied.
- **Draft 4 (2026-11-22):**
  - New tally scheme `prio3-bound-v1` (section 15) for `bound-record-v1` stages. It uses Prio3Histogram of
    draft-irtf-cfrg-vdaf-22, one measurement per table, split between two aggregators.
  - Manifests gain `tableFields`, `tables` and `disclosure.maxWithheldShare`.
  - Ballot commitments gain `shares`, records gain `shareSeed`, and the reader re-shards (15.4).
  - The new `tally` entry shape is `tallyPrio3`, with three RISC Zero receipts.
  - Pending the external cryptography review.

- **Draft 3 (2026-11-03):**
  - New scheme `bound-record-v1` (port `record`) and entry type `received`, section 14, for new stages.
    It replaces `reveal-and-count-v1` for them: per-key ballot chains, one root over every received
    ballot, the voter's record with its commitment openings, and verdicts that say "received", never
    "counted". Nothing is published per ballot.
  - Stages under the earlier schemes are unchanged and stay readable.
- **Draft 2 (2026-10-25):**
  - HPKE `info`, `aad` and plaintext format are fixed, with 512-byte padding.
  - Proof depth is fixed per franchise, and phones build their Merkle path locally, from the whole list or
    from their own block plus published block roots.
  - Carried rows can be re-revealed at a coarser level.
  - Anchors hash the signed text without signatures.
  - Undecryptable ballots are marked as such.
  - New disclosure rules: `minChoiceSupport`, an exemption for whole-stage groups, and checking over
    counted rows.
  - Live statistics and snapshot format are defined.
  - Canonical ladders for Great Britain (Appendix A).
  - Manifest `kind` and `choiceLabels`, with default choice sets per kind (section 5a).
- **Draft 1 (2026-10-25):** first version.
