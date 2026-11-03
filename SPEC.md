# The Devote Public Record: format and verification, version 1

Status: **draft 3**, 2026-11-03. Draft 3 adds the bound record (`bound-record-v1`, section 14) for new
stages; earlier stages keep the rules of draft 2 (see the changelog at the end). This document is the single definition of the record's format.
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
| `anchor` | per anchor | Proof that a checkpoint was fixed in a public chain |
| `received` | at close (`bound-record-v1` only) | One root over every voting key's chain head: every ballot received, counted or not (section 14) |

## 5. Schemes (version 1 registry)

| Port | Scheme id | Meaning |
|---|---|---|
| admission | `devote-issued-v1` | Devote's admission key signs each admission after identity verification |
| membership | `semaphore-v4` | Semaphore v4 groups (one per franchise); Groth16 proofs; nullifier per scope |
| encryption | `hpke-xwing-v1` | HPKE with the X-Wing hybrid KEM (X25519 + ML-KEM-768), HKDF-SHA256, AES-256-GCM |
| transport | `ohttp-v1` | Oblivious HTTP relay with random send delays (not checkable from the record; stated for transparency) |
| tally | `reveal-and-count-v1` | Section 9. Stages that use `bound-record-v1` MUST NOT use it |
| record | `bound-record-v1` | Section 14: per-key ballot chains, one received root, and the voter's bound record |
| disclosure | `sdc-kl-v1` | Section 10 |
| slice | `confidential-space-dp-v1` | Live slices from an attested Google Confidential Space workload, minimum group size plus differential-privacy noise |
| anchor | `ots-bitcoin-v1`, `ethereum-l1-v1` | Section 7 |
| dataStore | `arweave-v1`, `gcs-mirror-v1`, `zenodo-v1` | Where entries and bundles are also kept |

A new approach is a new scheme id. Entries under older ids stay verifiable by the rules for those ids.

A manifest without a `record` port is a `reveal-and-count-v1` stage, read by sections 6 to 10 as before.
The tally scheme that goes with `bound-record-v1` (additive shares counted by two separate services,
with published proofs) is not specified yet. Until it is, a verifier reports that stage's tally scheme
as unknown, as section 4 requires.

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

**Padding.** The tree MUST hold one leaf per eligible label: labels that sent nothing get a **dummy
leaf** of random `slot`, `head` and `sealed` bytes, never at their real slot. So `leafCount` is the
eligible label count, and says nothing about turnout, cancellations or late ballots. A dummy can't be
told from a real leaf without its chain key.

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
  "ballot": null | { "seq": <sequence>, "fields": { <field>: { <level>: { "value": ..., "salt": <base64url> } } } } }
```

- `ballot` is the last ballot the device sent in the stage, with the openings of **every** commitment it
  carried, or `null` if it sent none. A carried stage's record has `ballot: null`.
- `epoch` is the key epoch of that ballot, or, with no ballot, of the key that wrote the record.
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
5. Recompute every commitment from the record's openings, then `ballotDigest`, then
   `head_n` from the view's `head_{n-1}`, `n`, `epoch`, `seq`, `late` and `coercionNote`. If `n = 1`, the
   view's `head_{n-1}` MUST be `head_0`. The record is the **last ballot** only if this equals the leaf's
   `head` and the record's `epoch` and `seq` equal the view's.
6. If it isn't the last: **stale** if `record.epoch < current`, else **fail**.
7. If `choice` is missing or not one of the manifest's choices, **fail**.
8. Otherwise the verdict is **late** if `late`, else **coercion-note** if `coercionNote`, else
   **received**.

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

## Appendix A. Canonical ladders (Great Britain, version 1)

Phones, the enclave and published tables use these names and values.

| Field or dimension | Levels, finest first | Values |
|---|---|---|
| `area` | `constituency`, `region`, `nation` | ONS GSS codes for the franchise's constituency set; `region` is the ONS region (E12…) in England and the nation code in Scotland, Wales and Northern Ireland; `nation` is E92000001, W92000004, S92000003 or N92000002 |
| `age` | `5y`, `10y`, `20y` | `5y`: `16-19`, `20-24`, `25-29`, …, `80-84`, `85+`. `10y`: `16-19`, `20-29`, `30-39`, …, `70-79`, `80+`. `20y`: `16-39`, `40-59`, `60-79`, `80+` |
| `sex` | `value` | `female`, `male`, `other` (as on the identity document) |
| `ethnicity` | `detailed`, `broad` | `detailed`: the 19 ONS 2021 categories as lowercase slugs; `broad`: `asian`, `black`, `mixed`, `white`, `other` |

Self-declared dimensions (ethnicity and others) are sent only with the voter's explicit consent.

## Changelog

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
