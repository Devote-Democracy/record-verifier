import { concat, equalBytes, fromBase64Url, fromHex, toBase64Url, toHex } from './bytes.ts'
import { canonicalize, utf8 } from './canonical.ts'
import { commitment, type Commitments, type FieldValue } from './commitment.ts'
import type { Envelope } from './envelope.ts'
import { leafHash, sha256 } from './hash.ts'
import { inclusionProof, rootHash, verifyInclusion } from './merkle.ts'
import type { Issue, LoggedEntry } from './recount.ts'
import { recordShares, type TablePlan } from './tally.ts'
import { validateBoundRecord, validateChainShard } from './validate-bound.generated.ts'

/**
 * SPEC.md section 14, scheme `bound-record-v1`: each voting key's ballots in a stage form a hash
 * chain; one root (a `received` entry) covers every key's chain head over all ballots received,
 * counted or not; a voter's record opens their last ballot's salted commitments, and a reader on
 * the voter's own device checks it against the chain head. The answer is "received", never
 * "counted", and nothing is published per ballot.
 */

export const BOUND_RECORD_SCHEME = 'bound-record-v1'
/** Shards hold at least this many leaves (dummies included) once a stage has that many. */
export const MIN_SHARD_LEAVES = 1024

const subtle = globalThis.crypto.subtle
const ZERO = new Uint8Array([0x00])
const domain = (name: string) => concat(utf8(`devote-record/${name}/v1`), ZERO)
/** The domain names of a chain's construction: the ballot chain's (14.1-14.3), or the delegation chain's (17.6). */
export type ChainNames = { slot: string; start: string; chain: string; seal: string }
export const BALLOT_CHAIN: ChainNames = { slot: 'slot', start: 'chain-start', chain: 'chain', seal: 'seal' }
export const DELEG_CHAIN: ChainNames = { slot: 'deleg-slot', start: 'deleg-chain-start', chain: 'deleg-chain', seal: 'deleg-seal' }
const SEALED_PLAIN = 64
const SEALED_BYTES = SEALED_PLAIN + 16

export type ReceivedBody = { manifest: number; root: string; shardBits: number; leafCount: number; delegations?: { root: string; shardBits: number; leafCount: number } }
export type ChainLeaf = { slot: string; head: string; sealed: string }
export type ChainShard = { v: 1; manifest: number; shard: number; shardBits: number; leaves: ChainLeaf[]; path: string[] }
export type BoundRecord = {
  v: 1
  scheme: typeof BOUND_RECORD_SCHEME | 'bound-record-v2'
  manifest: number
  epoch: number
  ballot: null | { seq: number; shareSeed?: string; fields: Record<string, Record<string, { value: FieldValue; salt: string }>> }
}

/** One link of a chain, as hashed. `coercionNote` is true once any ballot so far was cast in coercion mode. */
export type ChainLink = { n: number; epoch: number; seq: number; ballot: string; late: boolean; coercionNote: boolean }
/** What the sealed part of a leaf holds: the head's last link, its predecessor, and the label's key epoch at close. */
export type ChainView = Omit<ChainLink, 'ballot'> & { prev: Uint8Array; keyEpoch: number }

/** RECOMMENDED derivation: HMAC-SHA256(labelSecret, "devote-record/chain-key/v1" || 0x00 || JCS(manifest leaf index)). */
export async function deriveChainKey(labelSecret: Uint8Array, manifestIndex: number): Promise<Uint8Array> {
  const key = await subtle.importKey('raw', labelSecret as BufferSource, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  return new Uint8Array(await subtle.sign('HMAC', key, concat(domain('chain-key'), utf8(canonicalize(manifestIndex))) as BufferSource))
}

const need32 = (k: Uint8Array) => { if (k.length !== 32) throw new RangeError('chain key must be 32 bytes') }

/** Where a chain's leaf sits: SHA-256("devote-record/slot/v1" || 0x00 || chainKey). */
export async function chainSlot(chainKey: Uint8Array, names: ChainNames = BALLOT_CHAIN): Promise<string> {
  need32(chainKey)
  return toHex(await sha256(concat(domain(names.slot), chainKey)))
}

/** head_0, before any ballot: SHA-256("devote-record/chain-start/v1" || 0x00 || chainKey). */
export async function chainStart(chainKey: Uint8Array, names: ChainNames = BALLOT_CHAIN): Promise<Uint8Array> {
  need32(chainKey)
  return sha256(concat(domain(names.start), chainKey))
}

/** SHA-256("devote-record/ballot/v1" || 0x00 || JCS(commitments)): what a link binds of its ballot. */
export async function ballotDigest(commitments: Commitments): Promise<string> {
  return toHex(await sha256(concat(domain('ballot'), utf8(canonicalize(commitments)))))
}

/** head_n = SHA-256("devote-record/chain/v1" || 0x00 || head_{n-1} || JCS(link_n)). */
export async function chainHead(prev: Uint8Array, link: ChainLink): Promise<Uint8Array> {
  return sha256(concat(domain('chain'), prev, utf8(canonicalize(link))))
}

async function sealKey(chainKey: Uint8Array, usage: 'encrypt' | 'decrypt', names: ChainNames): Promise<CryptoKey> {
  const raw = await sha256(concat(domain(names.seal), chainKey))
  return subtle.importKey('raw', raw as BufferSource, 'AES-GCM', false, [usage])
}

// Each chain key seals exactly one view per stage, so a fixed nonce is safe.
const NONCE = new Uint8Array(12)

function u32(view: DataView, at: number, n: number) {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw new RangeError('value must fit 32 bits')
  view.setUint32(at, n)
}

/** Seals a leaf's view (14.3). In a delegation chain (17.6) `seq` holds the instruction's dseq. */
export async function sealView(chainKey: Uint8Array, v: ChainView, names: ChainNames = BALLOT_CHAIN): Promise<string> {
  const plain = new Uint8Array(SEALED_PLAIN)
  plain.set(v.prev, 0)
  const dv = new DataView(plain.buffer)
  u32(dv, 32, v.n); u32(dv, 36, v.epoch); u32(dv, 40, v.seq); u32(dv, 44, v.keyEpoch)
  plain[48] = (v.late ? 1 : 0) | (v.coercionNote ? 2 : 0)
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv: NONCE }, await sealKey(chainKey, 'encrypt', names), plain as BufferSource)
  return toBase64Url(new Uint8Array(ct))
}

/** Opens a leaf's sealed view, or null if it wasn't sealed under this chain key. */
export async function openView(chainKey: Uint8Array, sealed: string, names: ChainNames = BALLOT_CHAIN): Promise<ChainView | null> {
  let plain: Uint8Array
  try {
    plain = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: NONCE }, await sealKey(chainKey, 'decrypt', names), fromBase64Url(sealed) as BufferSource))
  } catch {
    return null
  }
  if (plain.length !== SEALED_PLAIN || plain[48]! > 3 || plain.subarray(49).some((b) => b !== 0)) return null
  const dv = new DataView(plain.buffer, plain.byteOffset)
  return { prev: plain.slice(0, 32), n: dv.getUint32(32), epoch: dv.getUint32(36), seq: dv.getUint32(40), keyEpoch: dv.getUint32(44), late: (plain[48]! & 1) === 1, coercionNote: (plain[48]! & 2) === 2 }
}

/** A ballot the selection role received for a label in this stage. Carried ballots are never received ballots. */
export type ReceivedBallot = { epoch: number; seq: number; commitments: Commitments; late: boolean; coercion: boolean }

/**
 * Builds one label's leaf from every ballot it sent in the stage, ordered by (epoch, seq). What
 * counted, what a kill voided and what was carried MUST NOT be inputs: the leaf is the same either way.
 */
export async function buildChainLeaf(chainKey: Uint8Array, ballots: ReceivedBallot[], keyEpoch: number): Promise<ChainLeaf> {
  if (!ballots.length) throw new RangeError('a chain needs at least one received ballot')
  let prev = await chainStart(chainKey)
  let head = prev
  let note = false
  let link: ChainLink | undefined
  for (const [i, b] of ballots.entries()) {
    const before = ballots[i - 1]
    if (before && (b.epoch < before.epoch || (b.epoch === before.epoch && b.seq < before.seq))) throw new RangeError('ballots must be in (epoch, seq) order')
    note ||= b.coercion
    link = { n: i + 1, epoch: b.epoch, seq: b.seq, ballot: await ballotDigest(b.commitments), late: b.late, coercionNote: note }
    prev = head
    head = await chainHead(prev, link)
  }
  const { ballot: _digest, ...rest } = link!
  return { slot: await chainSlot(chainKey), head: toHex(head), sealed: await sealView(chainKey, { ...rest, prev, keyEpoch }) }
}

/**
 * A padding leaf (14.3): its slot, head and sealed bytes all come from one secret 32-byte seed, so without the seed it is
 * indistinguishable from a real leaf, and with it the count's proof shows it is padding and not a voter's chain left out. The
 * seed must never be published.
 */
export async function dummyLeaf(seed: Uint8Array = crypto.getRandomValues(new Uint8Array(32))): Promise<ChainLeaf> {
  if (seed.length !== 32) throw new RangeError('a padding seed is 32 bytes')
  const b = await Promise.all([0, 1, 2, 3, 4].map((i) => sha256(concat(domain('dummy-leaf'), seed, Uint8Array.of(i)))))
  return { slot: toHex(b[0]!), head: toHex(b[1]!), sealed: toBase64Url(concat(b[2]!, b[3]!, b[4]!).slice(0, SEALED_BYTES)) }
}

/** The shard a slot falls in: its top `shardBits` bits. */
export function shardOf(slot: string, shardBits: number): number {
  if (shardBits === 0) return 0
  return Number(BigInt(`0x${slot.slice(0, 8)}`) >> BigInt(32 - shardBits))
}

/** The most shard bits a stage of `leafCount` leaves may use, so every shard averages MIN_SHARD_LEAVES or more. */
export function maxShardBits(leafCount: number): number {
  let bits = 0
  while (bits < 24 && leafCount / 2 ** (bits + 1) >= MIN_SHARD_LEAVES) bits++
  return bits
}

/** Static path of a shard next to the log: chains/<manifest>/<shard in hex>.json. */
export function chainShardPath(manifestIndex: number, shard: number, shardBits: number): string {
  return `chains/${manifestIndex}/${shard.toString(16).padStart(Math.max(1, Math.ceil(shardBits / 4)), '0')}.json`
}

export const chainLeafHash = (l: ChainLeaf) => leafHash(concat(fromHex(l.slot), fromHex(l.head), fromBase64Url(l.sealed)))
const shardRoot = async (leaves: ChainLeaf[]) => rootHash(await Promise.all(leaves.map(chainLeafHash)))

/** Builds the stage's tree: the `received` entry body and every shard file. Leaves may come in any order. */
export async function buildReceivedTree(manifestIndex: number, leaves: ChainLeaf[], shardBits = maxShardBits(leaves.length)): Promise<{ body: ReceivedBody; shards: ChainShard[] }> {
  const buckets: ChainLeaf[][] = Array.from({ length: 2 ** shardBits }, () => [])
  for (const l of leaves) buckets[shardOf(l.slot, shardBits)]!.push(l)
  for (const b of buckets) {
    b.sort((x, y) => (x.slot < y.slot ? -1 : x.slot > y.slot ? 1 : 0))
    for (let i = 1; i < b.length; i++) if (b[i]!.slot === b[i - 1]!.slot) throw new Error('two leaves share a slot')
  }
  const tops = await Promise.all(buckets.map(async (b) => leafHash(await shardRoot(b))))
  const root = await rootHash(tops)
  const shards = await Promise.all(buckets.map(async (b, shard) => ({ v: 1 as const, manifest: manifestIndex, shard, shardBits, leaves: b, path: (await inclusionProof(shard, tops)).map(toHex) })))
  return { body: { manifest: manifestIndex, root: toHex(root), shardBits, leafCount: leaves.length }, shards }
}

/** Checks a shard file against the stage's root. Returns its leaves, or the problem. */
export async function verifyShard(shard: unknown, received: ReceivedBody): Promise<{ ok: true; shard: ChainShard } | { ok: false; problem: string }> {
  if (!validateChainShard(shard)) return { ok: false, problem: 'the shard file is malformed' }
  const s = shard as ChainShard
  if (s.manifest !== received.manifest || s.shardBits !== received.shardBits) return { ok: false, problem: 'the shard belongs to another stage or tree' }
  if (s.shard >= 2 ** s.shardBits) return { ok: false, problem: 'the shard number is out of range' }
  for (const [i, l] of s.leaves.entries()) {
    if (shardOf(l.slot, s.shardBits) !== s.shard) return { ok: false, problem: 'a leaf is in the wrong shard' }
    if (i > 0 && !(s.leaves[i - 1]!.slot < l.slot)) return { ok: false, problem: 'leaves are not in strict slot order' }
  }
  const top = await leafHash(await shardRoot(s.leaves))
  if (!(await verifyInclusion(s.shard, 2 ** s.shardBits, top, s.path.map(fromHex), fromHex(received.root)))) return { ok: false, problem: "the shard doesn't hash to the stage's root" }
  return { ok: true, shard: s }
}

/** For validators: every shard of a stage hashes to its root and together they hold exactly `leafCount` leaves. */
export async function auditReceivedTree(shards: unknown[], received: ReceivedBody): Promise<string[]> {
  const problems: string[] = []
  const seen = new Set<number>()
  let leaves = 0
  for (const raw of shards) {
    const r = await verifyShard(raw, received)
    if (!r.ok) { problems.push(r.problem); continue }
    if (seen.has(r.shard.shard)) problems.push(`shard ${r.shard.shard} given twice`)
    seen.add(r.shard.shard)
    leaves += r.shard.leaves.length
  }
  if (seen.size !== 2 ** received.shardBits) problems.push(`${2 ** received.shardBits - seen.size} shard(s) missing`)
  else if (leaves !== received.leafCount) problems.push(`the shards hold ${leaves} leaves, the entry says ${received.leafCount}`)
  if (received.shardBits > maxShardBits(received.leafCount)) problems.push(`shards are too small: at most ${maxShardBits(received.leafCount)} shard bits for ${received.leafCount} leaves`)
  return problems
}

/**
 * What a check tells the voter. Only `received` is a pass. None of these says whether a ballot
 * counted, and `ballots` never includes carried ballots: either would let a buyer see a kill.
 * - `received`: the record's ballot is the last one received from this key, before the cutoff.
 * - `late`: it is the last one, but it arrived after the cutoff.
 * - `coercion-note`: it is the last one, and a ballot from this key this stage was cast in coercion mode.
 * - `none`: nothing was received from this key and the record shows no ballot.
 * - `stale`: the record is from an older key epoch, so it can't be confirmed. Never a pass.
 * - `fail`: the record doesn't match what was received.
 */
export type RecordVerdict = 'received' | 'late' | 'coercion-note' | 'none' | 'stale' | 'fail'
export type RecordCheck = { verdict: RecordVerdict; pass: boolean; ballots: number; choice?: string; fields?: Record<string, Record<string, FieldValue>>; reason: string }

/**
 * Checks a voter's record. `chainKey` MUST come from the reader's own key material (the label
 * secret), never from the record or from the app being checked. `deviceEpoch` is the reading
 * device's key epoch, if it knows it. `plan` is the stage's table plan (`tablePlanOf`), which names its tally scheme
 * (SPEC.md section 15): the reader then re-shards the ballot from the record's shareSeed, so a phone that sent
 * shares of anything but the record's values fails. Throws if the shard doesn't verify: no answer is possible then.
 */
export async function checkBoundRecord(input: { record: unknown; chainKey: Uint8Array; received: ReceivedBody; shard: unknown; deviceEpoch?: number; choices?: string[]; plan?: TablePlan }): Promise<RecordCheck> {
  const { chainKey, received } = input
  const fail = (reason: string, ballots = 0): RecordCheck => ({ verdict: 'fail', pass: false, ballots, reason })
  const stale = (ballots: number): RecordCheck => ({ verdict: 'stale', pass: false, ballots, reason: 'This record is from an older key, so it cannot be confirmed.' })
  if (!validateBoundRecord(input.record)) return fail('The record is malformed.')
  const record = input.record as BoundRecord
  if (record.manifest !== received.manifest) return fail('The record is for another stage.')

  const slot = await chainSlot(chainKey)
  const sh = await verifyShard(input.shard, received)
  if (!sh.ok) throw new Error(`cannot check: ${sh.problem}`)
  if (sh.shard.shard !== shardOf(slot, received.shardBits)) throw new Error("cannot check: this is not the key's shard")
  const leaf = sh.shard.leaves.find((l) => l.slot === slot)
  const deviceEpoch = input.deviceEpoch ?? 0

  if (!leaf) {
    if (!record.ballot) return { verdict: 'none', pass: false, ballots: 0, reason: 'No ballot was received from your key, and your record shows none.' }
    if (record.epoch < deviceEpoch) return stale(0)
    return fail('No ballot from your key was received.')
  }
  const view = await openView(chainKey, leaf.sealed)
  if (!view) return fail("The published entry for your key can't be opened.")
  const currentEpoch = Math.max(view.keyEpoch, deviceEpoch)
  if (!record.ballot) return record.epoch < currentEpoch ? stale(view.n) : fail(`${view.n} ballot(s) were received from your key, but your record shows none.`, view.n)
  if (view.n === 1 && !equalBytes(view.prev, await chainStart(chainKey))) return fail("The published entry for your key doesn't start its chain.", view.n)

  const commitments: Commitments = {}
  const fields: Record<string, Record<string, FieldValue>> = {}
  for (const [field, levels] of Object.entries(record.ballot.fields)) {
    commitments[field] = {}
    fields[field] = {}
    for (const [level, o] of Object.entries(levels)) {
      commitments[field]![level] = await commitment(field, level, o.value, fromBase64Url(o.salt))
      fields[field]![level] = o.value
    }
  }
  if (input.plan) {
    if (!record.ballot.shareSeed) return fail("The record has no share seed, which this stage's tally needs.", view.n)
    if ('shares' in record.ballot.fields) return fail('The record opens a field named "shares", which is reserved.', view.n)
    try {
      commitments.shares = await recordShares(input.plan, record.manifest, record.ballot.shareSeed, fields)
    } catch {
      return fail("The record's choice is missing or not one of the stage's choices.", view.n)
    }
  }
  const head = await chainHead(view.prev, { n: view.n, epoch: view.epoch, seq: view.seq, ballot: await ballotDigest(commitments), late: view.late, coercionNote: view.coercionNote })
  const isLast = toHex(head) === leaf.head && record.epoch === view.epoch && record.ballot.seq === view.seq
  if (!isLast) return record.epoch < currentEpoch ? stale(view.n) : fail(`Your record is not the last of the ${view.n} ballot(s) received from your key.`, view.n)

  const choice = fields.choice?.value
  if (typeof choice !== 'string' || (input.choices && !input.choices.includes(choice))) return fail("The record's choice is missing or not one of the stage's choices.", view.n)
  const base = { ballots: view.n, choice, fields }
  if (view.late) return { verdict: 'late', pass: false, ...base, reason: 'Your last ballot was received after the cutoff.' }
  if (view.coercionNote) return { verdict: 'coercion-note', pass: false, ...base, reason: 'Your last ballot was received. A ballot from your key this stage was cast in coercion mode.' }
  return { verdict: 'received', pass: true, ...base, reason: 'Your last ballot was received before the cutoff, as your record shows.' }
}

/**
 * Stage rules for `bound-record-v1` and `bound-record-v2` (SPEC.md sections 14.6 and 17.6): no ballot or reveal entries, no
 * `reveal-and-count-v1` tally, exactly one `received` entry after the manifest, shards big enough.
 */
export function checkReceivedStage(entries: LoggedEntry[], manifestIndex: number): { received: ReceivedBody | null; issues: Issue[] } {
  const issues: Issue[] = []
  const manifest = entries.find((e) => e.index === manifestIndex)?.envelope
  if (!manifest || manifest.type !== 'manifest') throw new Error(`entry ${manifestIndex} is not a manifest`)
  if (!usesBoundRecord(manifest)) throw new Error(`manifest ${manifestIndex} does not use a bound record`)
  const scheme = manifest.schemes!.record!, v2 = scheme === 'bound-record-v2'
  if (manifest.schemes?.tally === 'reveal-and-count-v1') issues.push({ severity: 'error', entry: manifestIndex, message: `${scheme} can't be used with reveal-and-count-v1, which names every counted ballot.` })
  const mine = entries.filter((e) => e.envelope.body?.manifest === manifestIndex)
  for (const e of mine) {
    if (e.envelope.type === 'ballot' || e.envelope.type === 'reveal') issues.push({ severity: 'error', entry: e.index, message: `A ${e.envelope.type} entry is invalid in a ${scheme} stage: nothing is published per ballot.` })
  }
  const roots = mine.filter((e) => e.envelope.type === 'received')
  if (roots.length > 1) issues.push({ severity: 'error', message: `Stage has ${roots.length} received entries.` })
  for (const r of roots) if (r.index < manifestIndex) issues.push({ severity: 'error', entry: r.index, message: 'A received entry comes before its manifest.' })
  const received = (roots[0]?.envelope.body as ReceivedBody | undefined) ?? null
  if (received && received.shardBits > maxShardBits(received.leafCount)) issues.push({ severity: 'error', entry: roots[0]!.index, message: `Shards are too small: at most ${maxShardBits(received.leafCount)} shard bits for ${received.leafCount} leaves.` })
  const d = received?.delegations
  if (received && v2 !== !!d) issues.push({ severity: 'error', entry: roots[0]!.index, message: v2 ? `The received entry has no delegations, which ${scheme} needs.` : `The received entry has delegations, which a ${scheme} stage can't have.` })
  if (d && d.shardBits > maxShardBits(d.leafCount)) issues.push({ severity: 'error', entry: roots[0]!.index, message: `Delegation shards are too small: at most ${maxShardBits(d.leafCount)} shard bits for ${d.leafCount} leaves.` })
  if (!received) issues.push({ severity: 'warning', message: 'No received entry yet: the stage has not closed, or its root is missing.' })
  return { received: roots.length === 1 ? received : null, issues }
}

/** Whether nothing is published per ballot: `bound-record-v1`, or `bound-record-v2` where collectives' choices count too. */
export const usesBoundRecord = (manifest: Envelope | undefined) => manifest?.schemes?.record === BOUND_RECORD_SCHEME || manifest?.schemes?.record === 'bound-record-v2'
