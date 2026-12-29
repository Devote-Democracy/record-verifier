import { concat, equalBytes, fromBase64Url, toBase64Url, toHex } from './bytes.ts'
import { canonicalize, utf8 } from './canonical.ts'
import { commitment, type Commitments, type FieldValue } from './commitment.ts'
import { sha256 } from './hash.ts'
import { ed25519Verify } from './note.ts'
import {
  DELEG_CHAIN, ballotDigest, buildReceivedTree, chainSlot, chainStart, openView, sealView, shardOf, verifyShard,
  type ChainLeaf, type ChainShard, type ReceivedBody, type RecordVerdict,
} from './bound.ts'
import { recordShares, type TablePlan } from './tally.ts'

/**
 * SPEC.md section 17, standing delegation: a voter's device sends an instruction ("follow these collectives") as one part per
 * choice; at close the selection service counts the part matching the stance in force, wherever the voter cast nothing. This
 * module holds what anyone can check from the public record and the voter's own device: the plan key and the stance lock
 * (17.1), the `collective` and `stance` entries and the stance in force (17.2), the rule and the part signature (17.3), the
 * selection of 17.4 step 3, the delegation chains (17.6) and the delegation record's reader (17.7).
 */

export const DELEGATION_SCHEME = 'standing-v1'
export const STANCE_SCHEME = 'stance-v1'
export const BOUND_RECORD_V2 = 'bound-record-v2'
export const TALLY_V2 = 'prio3-bound-v2'
export const MAX_FOLLOW = 8
export const MAX_TOPICS = 16
/** L = max(opensAt, closesAt − 72 h) (17.1). */
export const STANCE_LOCK_LEAD_HOURS = 72

const subtle = globalThis.crypto.subtle
const ZERO = new Uint8Array([0x00])
const domain = (name: string) => concat(utf8(`devote-record/${name}/v1`), ZERO)
const ID = /^[A-Za-z0-9_-]{1,128}$/
const TOPIC = /^[a-z0-9][a-z0-9-]{0,31}$/
const HOUR = 3_600_000

// ---- 17.1 the manifest ----

/** planKey = SHA-256("devote-record/plan/v1" || 0x00 || JCS({ choices: n, tableFields, tables })), hex. */
export async function planKey(plan: TablePlan): Promise<string> {
  return toHex(await sha256(concat(domain('plan'), utf8(canonicalize({ choices: plan.choices.length, tableFields: plan.tableFields, tables: plan.tables })))))
}

/** The stance lock L of a stage, on the hour: max(opensAt, closesAt − 72 h), as an ISO 8601 UTC time. */
export function stanceLockAt(opensAt: string, closesAt: string): string {
  const o = Date.parse(opensAt), c = Date.parse(closesAt)
  if (!Number.isFinite(o) || !Number.isFinite(c) || c <= o) throw new RangeError('opensAt and closesAt must be times, opensAt first')
  const l = Math.max(o, c - STANCE_LOCK_LEAD_HOURS * HOUR)
  return new Date(Math.ceil(l / HOUR) * HOUR).toISOString()
}

/** What 17.1 asks of a delegation stage's manifest body beyond 15.11. `plan` recomputes `planKey`. */
export async function checkDelegationManifest(body: { opensAt: string; closesAt: string; topics?: unknown; stanceLockAt?: unknown; planKey?: unknown; collectiveKeys?: unknown }, plan: TablePlan): Promise<string[]> {
  const out: string[] = []
  const ck = body.collectiveKeys
  const isKey = (k: unknown) => !!k && typeof k === 'object' && typeof (k as { keyId?: unknown }).keyId === 'string'
    && typeof (k as { publicKey?: unknown }).publicKey === 'string' && /^[A-Za-z0-9_-]{43}$/.test((k as { publicKey: string }).publicKey)
  if (!Array.isArray(ck) || ck.length < 1 || ck.length > 4 || !ck.every(isKey)) out.push('collectiveKeys must be 1 to 4 Ed25519 keys { keyId, publicKey }')
  const t = body.topics
  if (!Array.isArray(t) || t.length > MAX_TOPICS || !t.every((x) => typeof x === 'string' && TOPIC.test(x))) out.push(`topics must be at most ${MAX_TOPICS} topic ids`)
  else if (t.some((x, i) => i > 0 && !(t[i - 1] < x))) out.push('topics must be sorted, with no topic twice')
  try {
    if (body.stanceLockAt !== stanceLockAt(body.opensAt, body.closesAt)) out.push(`stanceLockAt must be ${stanceLockAt(body.opensAt, body.closesAt)}`)
  } catch (e) { out.push((e as Error).message) }
  if (body.planKey !== (await planKey(plan))) out.push("planKey doesn't recompute from the plan")
  return out
}

/** Every stage of a bill repeats the topics of its first manifest under this scheme (17.1). */
export function sameBillTopics(stages: { billKey: string; topics: string[] }[]): string[] {
  const first = new Map<string, string>()
  const out: string[] = []
  for (const s of stages) {
    const k = canonicalize(s.topics)
    if (!first.has(s.billKey)) first.set(s.billKey, k)
    else if (first.get(s.billKey) !== k) out.push(`a stage of ${s.billKey} changes the bill's topics`)
  }
  return out
}

// ---- 17.2 collectives and stances ----

export type StanceKey = { keyId: string; spki: string }
export type CollectiveBody = { collective: string; status: 'active' | 'closed'; keys: StanceKey[]; admission: { keyId: string; sig: string } }
export type StanceBody = { collective: string; manifest: number; choice: string; carry: boolean; signedAt: string; keyId: string; sig: string }
/** A logged entry with the time of the first witnessed checkpoint that includes it (null: not yet witnessed). */
export type Witnessed<T> = { index: number; witnessedAt: string | null; body: T }

const strip = <T extends object, K extends keyof T>(o: T, k: K): Omit<T, K> => { const { [k]: _, ...rest } = o; return rest }
/** What the admission key signs: "devote-record/collective/v1" || 0x00 || JCS(body without admission). */
export const collectivePayload = (b: CollectiveBody) => concat(domain('collective'), utf8(canonicalize(strip(b, 'admission'))))
/** What a stance key signs: "devote-record/stance/v1" || 0x00 || JCS(body without sig). */
export const stancePayload = (b: StanceBody) => concat(domain('stance'), utf8(canonicalize(strip(b, 'sig'))))
/** A stance key's id: base64url(SHA-256(spki)). */
export const keyIdOf = async (spki: Uint8Array) => toBase64Url(await sha256(spki))

export async function verifyP256(spki: Uint8Array, sig: Uint8Array, message: Uint8Array): Promise<boolean> {
  try {
    const key = await subtle.importKey('spki', spki as BufferSource, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
    return await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig as BufferSource, message as BufferSource)
  } catch {
    return false
  }
}

/** A stage as the stance rules see it: its leaf index, bill, choices and lock, in log order. */
export type DelegStage = { index: number; billKey: string; choices: string[]; stanceLockAt: string }
/** And the keys that may admit a collective for it (its manifest's `collectiveKeys`, 17.1). */
export type StanceStage = DelegStage & { collectiveKeys: { keyId: string; publicKey: string }[] }

/**
 * The counting stances (17.2): for each (stage, collective), the latest valid stance entry in log order that a witnessed
 * checkpoint at or before the stage's L includes, signed by a key of the collective's latest `collective` entry before it,
 * while active, and admitted by one of that stage's own `collectiveKeys`: a key a stage doesn't list admits nobody there, whatever other
 * stages list. Returns stage index -> collective -> its stance, and the invalid entries.
 */
export async function countingStances(input: {
  collectives: Witnessed<CollectiveBody>[]; stances: Witnessed<StanceBody>[]; stages: StanceStage[]
}): Promise<{ counting: Map<number, Map<string, { choice: string; carry: boolean; index: number }>>; invalid: { index: number; why: string }[] }> {
  const invalid: { index: number; why: string }[] = []
  const pair = (k: { keyId: string; publicKey: string }) => `${k.keyId} ${k.publicKey}`
  const keys = new Map(input.stages.flatMap((s) => s.collectiveKeys.map((k) => [pair(k), k] as const)))
  // each sound collective entry, with the keys that admit it
  const entries: { c: Witnessed<CollectiveBody>; by: Set<string> }[] = []
  for (const c of input.collectives) {
    const okShape = ID.test(c.body.collective) && (c.body.status === 'active' || c.body.status === 'closed')
      && Array.isArray(c.body.keys) && c.body.keys.length >= 1 && c.body.keys.length <= 8
    if (!okShape) { invalid.push({ index: c.index, why: 'malformed collective entry' }); continue }
    const by = new Set<string>()
    for (const [name, k] of keys) {
      if (k.keyId === c.body.admission?.keyId && await ed25519Verify(fromBase64Url(k.publicKey), fromBase64Url(c.body.admission.sig), collectivePayload(c.body)).catch(() => false)) by.add(name)
    }
    if (!by.size) {
      invalid.push({ index: c.index, why: 'the admission signature does not verify' }); continue
    }
    if (!(await Promise.all(c.body.keys.map(async (x) => x.keyId === (await keyIdOf(fromBase64Url(x.spki)))))).every(Boolean)) {
      invalid.push({ index: c.index, why: 'a stance key id is not the hash of its key' }); continue
    }
    entries.push({ c, by })
  }
  const stages = new Map(input.stages.map((s) => [s.index, s]))
  const counting = new Map<number, Map<string, { choice: string; carry: boolean; index: number }>>()
  for (const s of [...input.stances].sort((a, b) => a.index - b.index)) {
    const b = s.body
    const stage = stages.get(b.manifest)
    const bad = (why: string) => invalid.push({ index: s.index, why })
    if (!stage) { bad('the stance names no delegation stage'); continue }
    if (!stage.choices.includes(b.choice)) { bad("the choice is not one of the stage's choices"); continue }
    if (typeof b.carry !== 'boolean') { bad('carry must be true or false'); continue }
    if (!s.witnessedAt || Date.parse(s.witnessedAt) > Date.parse(stage.stanceLockAt)) { bad("no witnessed checkpoint at or before the stage's stance lock includes it"); continue }
    const admitted = entries.filter((e) => stage.collectiveKeys.some((k) => e.by.has(pair(k)))).map((e) => e.c)
    const reg = admitted.filter((c) => c.index < s.index && c.body.collective === b.collective).at(-1)
    if (!reg || reg.body.status !== 'active') { bad('the collective is not registered and active'); continue }
    const key = reg.body.keys.find((k) => k.keyId === b.keyId)
    if (!key || !(await verifyP256(fromBase64Url(key.spki), fromBase64Url(b.sig), stancePayload(b)))) { bad('the stance signature does not verify'); continue }
    // a closing entry witnessed by the stage's L ends the collective's stances there
    const closed = admitted.some((c) => c.body.collective === b.collective && c.body.status === 'closed' && c.index > reg.index
      && c.witnessedAt !== null && Date.parse(c.witnessedAt) <= Date.parse(stage.stanceLockAt))
    if (closed) { bad('the collective closed before the stage locked'); continue }
    if (!counting.has(b.manifest)) counting.set(b.manifest, new Map())
    counting.get(b.manifest)!.set(b.collective, { choice: b.choice, carry: b.carry, index: s.index })
  }
  return { counting, invalid }
}

/**
 * The stance in force (17.2) for `collective` on `stage`: its own counting stance; else, with stance carry, that in force on
 * the latest earlier stage of the same bill with the same choices whose stance in force has carry: true; else null.
 */
export function stanceInForce(counting: Map<number, Map<string, { choice: string; carry: boolean }>>, stages: DelegStage[], collective: string, stage: number): string | null {
  const at = (i: number): { choice: string; carry: boolean } | null => {
    const s = stages.find((x) => x.index === i)!
    const own = counting.get(i)?.get(collective)
    if (own) return own
    const earlier = stages.filter((x) => x.index < i && x.billKey === s.billKey && canonicalize(x.choices) === canonicalize(s.choices))
    for (let j = earlier.length - 1; j >= 0; j--) {
      const f = at(earlier[j]!.index)
      if (f) return f.carry ? f : null
    }
    return null
  }
  if (!stages.some((x) => x.index === stage)) throw new RangeError(`stage ${stage} is not a delegation stage`)
  return at(stage)?.choice ?? null
}

// ---- 17.3 the rule and parts ----

export type FollowEntry = { collective: string; topics: 'all' | string[] }
export type Rule = { follow: FollowEntry[]; policy: 'collective' | 'topic'; topicOrder?: string[]; until?: string }

/** What 17.3 asks of a rule. An empty `follow` is a revoke. */
export function checkRule(r: Rule): string[] {
  const out: string[] = []
  if (!Array.isArray(r.follow) || r.follow.length > MAX_FOLLOW) out.push(`follow holds at most ${MAX_FOLLOW} collectives`)
  else {
    const ids = r.follow.map((f) => f.collective)
    if (!ids.every((x) => typeof x === 'string' && ID.test(x)) || new Set(ids).size !== ids.length) out.push('follow names each collective once, by id')
    for (const f of r.follow) if (f.topics !== 'all' && !(Array.isArray(f.topics) && f.topics.length >= 1 && f.topics.every((t) => typeof t === 'string' && TOPIC.test(t)))) out.push('topics are "all" or a list of topic ids')
  }
  if (r.policy !== 'collective' && r.policy !== 'topic') out.push('policy is "collective" or "topic"')
  if ((r.policy === 'topic') !== Array.isArray(r.topicOrder)) out.push('topicOrder goes with policy "topic", and only with it')
  if (Array.isArray(r.topicOrder) && !r.topicOrder.every((t) => typeof t === 'string' && TOPIC.test(t))) out.push('topicOrder is a list of topic ids')
  if (r.until !== undefined && !(/^\d{4}-\d{2}-\d{2}T\d{2}:00:00(\.000)?Z$/.test(r.until) && Number.isFinite(Date.parse(r.until)))) out.push('until is an ISO 8601 hour in UTC')
  return out
}
/** ruleDigest = SHA-256("devote-record/rule/v1" || 0x00 || JCS(rule)), hex. */
export const ruleDigest = async (r: Rule) => toHex(await sha256(concat(domain('rule'), utf8(canonicalize(r)))))
/**
 * What the voting key signs, once, for a whole set of parts: "devote-record/part-sig/v1" || 0x00 || JCS({ dseq, epoch, label,
 * manifest, parts, plan, rule, set }), `set` the parts' ballot digests in part order.
 */
export const partSigPayload = (m: { dseq: number; epoch: number; label: string; manifest: number; parts: number; plan: string; rule: string; set: string[] }) =>
  concat(domain('part-sig'), utf8(canonicalize({ dseq: m.dseq, epoch: m.epoch, label: m.label, manifest: m.manifest, parts: m.parts, plan: m.plan, rule: m.rule, set: m.set })))

// ---- 17.4 selection, step 3 ----

/** The stage as selection sees it. `lockAt` is its L. */
export type SelectionStage = { topics: string[]; choices: string[]; planKey: string; lockAt: string }

/**
 * Step 3 of 17.4 for one label and stage, once steps 1 and 2 found nothing and the account rules say the instruction applies:
 * the collective whose stance counts and the part to select, or null. `inForce` gives a collective's stance in force on the
 * stage (stanceInForce); `plans` the plan keys for which the instruction has a complete set.
 */
export function selectDelegation(rule: Rule, stage: SelectionStage, inForce: (collective: string) => string | null, plans: ReadonlySet<string>):
  { collective: string; choice: string; part: number } | null {
  if (rule.follow.length === 0 || !plans.has(stage.planKey)) return null
  if (rule.until !== undefined && Date.parse(rule.until) < Date.parse(stage.lockAt)) return null
  const covers = (f: FollowEntry, topic: string) => f.topics === 'all' || f.topics.includes(topic)
  const eligible = rule.follow.filter((f) => (f.topics === 'all' || f.topics.some((t) => stage.topics.includes(t))) && inForce(f.collective) !== null)
  if (eligible.length === 0) return null
  let order = eligible
  if (rule.policy === 'topic') {
    const ranked = (rule.topicOrder ?? []).filter((t) => stage.topics.includes(t))
    const rank = (f: FollowEntry) => { const i = ranked.findIndex((t) => covers(f, t)); return i < 0 ? Infinity : i }
    order = [...eligible].sort((a, b) => rank(a) - rank(b) || rule.follow.indexOf(a) - rule.follow.indexOf(b))
  }
  const f = order[0]!
  const choice = inForce(f.collective)!
  const part = stage.choices.indexOf(choice)
  return part < 0 ? null : { collective: f.collective, choice, part }
}

// ---- 17.6 delegation chains ----

/** RECOMMENDED: HMAC-SHA256(labelSecret, "devote-record/deleg-chain-key/v1" || 0x00 || JCS(manifest leaf index)). */
export async function deriveDelegChainKey(labelSecret: Uint8Array, manifestIndex: number): Promise<Uint8Array> {
  const key = await subtle.importKey('raw', labelSecret as BufferSource, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  return new Uint8Array(await subtle.sign('HMAC', key, concat(domain('deleg-chain-key'), utf8(canonicalize(manifestIndex))) as BufferSource))
}
export const delegSlot = (dchainKey: Uint8Array) => chainSlot(dchainKey, DELEG_CHAIN)
export const delegStart = (dchainKey: Uint8Array) => chainStart(dchainKey, DELEG_CHAIN)

export type PartRef = { plan: string; part: number; ballot: string }
/** partsDigest = SHA-256("devote-record/deleg-parts/v1" || 0x00 || JCS([[plan, part, ballotDigest], …])), sorted by plan, then part. */
export async function partsDigest(parts: PartRef[]): Promise<string> {
  const rows = [...parts].sort((a, b) => (a.plan < b.plan ? -1 : a.plan > b.plan ? 1 : a.part - b.part)).map((p) => [p.plan, p.part, p.ballot])
  return toHex(await sha256(concat(domain('deleg-parts'), utf8(canonicalize(rows)))))
}
export type DelegLink = { n: number; epoch: number; dseq: number; rule: string; parts: string; late: boolean; coercionNote: boolean }
/** dhead_n = SHA-256("devote-record/deleg-chain/v1" || 0x00 || dhead_{n-1} || JCS(dlink_n)). */
export const delegHead = (prev: Uint8Array, link: DelegLink) => sha256(concat(domain('deleg-chain'), prev, utf8(canonicalize(link))))

/** An instruction with parts carried by the stage, as A received it. Whether it was complete, current or applied MUST NOT be an input. */
export type ReceivedInstruction = { epoch: number; dseq: number; rule: Rule; parts: { plan: string; part: number; commitments: Commitments }[]; late: boolean; coercion: boolean }

/** One label's delegation leaf for a stage, from every instruction with parts carried by it, in (epoch, dseq) order. */
export async function buildDelegLeaf(dchainKey: Uint8Array, instructions: ReceivedInstruction[], keyEpoch: number): Promise<ChainLeaf> {
  if (!instructions.length) throw new RangeError('a delegation chain needs at least one instruction')
  let prev = await delegStart(dchainKey)
  let head = prev
  let note = false
  let link: DelegLink | undefined
  for (const [i, x] of instructions.entries()) {
    const before = instructions[i - 1]
    if (before && (x.epoch < before.epoch || (x.epoch === before.epoch && x.dseq <= before.dseq))) throw new RangeError('instructions must be in (epoch, dseq) order')
    note ||= x.coercion
    const parts = await Promise.all(x.parts.map(async (p) => ({ plan: p.plan, part: p.part, ballot: await ballotDigest(p.commitments) })))
    link = { n: i + 1, epoch: x.epoch, dseq: x.dseq, rule: await ruleDigest(x.rule), parts: await partsDigest(parts), late: x.late, coercionNote: note }
    prev = head
    head = await delegHead(prev, link)
  }
  const l = link!
  return {
    slot: await delegSlot(dchainKey), head: toHex(head),
    sealed: await sealView(dchainKey, { n: l.n, epoch: l.epoch, seq: l.dseq, late: l.late, coercionNote: l.coercionNote, prev, keyEpoch }, DELEG_CHAIN),
  }
}

/** The delegation tree (17.6): 14.4's construction over delegation leaves; its body is the `received` entry's `delegations`. */
export async function buildDelegTree(manifestIndex: number, leaves: ChainLeaf[], shardBits?: number): Promise<{ delegations: Omit<ReceivedBody, 'manifest'>; shards: ChainShard[] }> {
  const { body, shards } = await buildReceivedTree(manifestIndex, leaves, shardBits)
  const { manifest: _m, ...delegations } = body
  return { delegations, shards }
}
/** Static path of a delegation shard: delegs/<manifest>/<shard in hex>.json. */
export function delegShardPath(manifestIndex: number, shard: number, shardBits: number): string {
  return `delegs/${manifestIndex}/${shard.toString(16).padStart(Math.max(1, Math.ceil(shardBits / 4)), '0')}.json`
}

// ---- 17.7 the delegation record ----

export type DelegationRecord = {
  v: 1; scheme: typeof BOUND_RECORD_V2; kind: 'delegation'; manifest: number; epoch: number
  instruction: null | { dseq: number; rule: Rule; parts: { plan: string; part: number; shareSeed: string; fields: Record<string, Record<string, { value: FieldValue; salt: string }>> }[] }
}
export type DelegationCheck = { verdict: RecordVerdict; pass: boolean; instructions: number; rule?: Rule; reason: string }

function recordShape(r: unknown): r is DelegationRecord {
  const x = r as DelegationRecord
  if (!x || typeof x !== 'object' || x.v !== 1 || x.scheme !== BOUND_RECORD_V2 || x.kind !== 'delegation') return false
  if (!Number.isInteger(x.manifest) || !Number.isInteger(x.epoch) || x.epoch < 0) return false
  if (Object.keys(x).some((k) => !['v', 'scheme', 'kind', 'manifest', 'epoch', 'instruction'].includes(k))) return false
  if (x.instruction === null) return true
  const i = x.instruction
  return !!i && Number.isInteger(i.dseq) && i.dseq >= 1 && !!i.rule && Array.isArray(i.parts) && i.parts.length >= 1
    && i.parts.every((p) => typeof p.plan === 'string' && Number.isInteger(p.part) && p.part >= 0 && typeof p.shareSeed === 'string' && !!p.fields && typeof p.fields === 'object')
}

/**
 * Checks a delegation record (17.7). `dchainKey` MUST come from the reader's own key material. `delegations` is the
 * `received` entry's `delegations` member and `manifest` its stage; `plans` maps each plan key the record may name to its
 * plan. The verdicts never say whether anything counted. Throws if the shard doesn't verify.
 */
export async function checkDelegationRecord(input: {
  record: unknown; dchainKey: Uint8Array; manifest: number; delegations: Omit<ReceivedBody, 'manifest'>; shard: unknown; deviceEpoch?: number; plans: Record<string, TablePlan>
}): Promise<DelegationCheck> {
  const fail = (reason: string, n = 0): DelegationCheck => ({ verdict: 'fail', pass: false, instructions: n, reason })
  const stale = (n: number): DelegationCheck => ({ verdict: 'stale', pass: false, instructions: n, reason: 'This record is from an older key, so it cannot be confirmed.' })
  if (!recordShape(input.record)) return fail('The record is malformed.')
  const record = input.record
  if (record.manifest !== input.manifest) return fail('The record is for another stage.')
  const received: ReceivedBody = { manifest: input.manifest, ...input.delegations }
  const slot = await delegSlot(input.dchainKey)
  const sh = await verifyShard(input.shard, received)
  if (!sh.ok) throw new Error(`cannot check: ${sh.problem}`)
  if (sh.shard.shard !== shardOf(slot, received.shardBits)) throw new Error("cannot check: this is not the key's shard")
  const leaf = sh.shard.leaves.find((l) => l.slot === slot)
  const deviceEpoch = input.deviceEpoch ?? 0
  if (!leaf) {
    if (!record.instruction) return { verdict: 'none', pass: false, instructions: 0, reason: 'No instruction was received from your key, and your record shows none.' }
    return record.epoch < deviceEpoch ? stale(0) : fail('No instruction from your key was received.')
  }
  const view = await openView(input.dchainKey, leaf.sealed, DELEG_CHAIN)
  if (!view) return fail("The published entry for your key can't be opened.")
  const current = Math.max(view.keyEpoch, deviceEpoch)
  if (!record.instruction) return record.epoch < current ? stale(view.n) : fail(`${view.n} instruction(s) were received from your key, but your record shows none.`, view.n)
  if (view.n === 1 && !equalBytes(view.prev, await delegStart(input.dchainKey))) return fail("The published entry for your key doesn't start its chain.", view.n)
  const ins = record.instruction
  if (checkRule(ins.rule).length) return fail("The record's rule is malformed.", view.n)

  // every plan it names is covered once, part 0 … n − 1, each part's choice opening its own index
  const byPlan = new Map<string, number[]>()
  for (const p of ins.parts) byPlan.set(p.plan, [...(byPlan.get(p.plan) ?? []), p.part])
  const refs: PartRef[] = []
  for (const [plan, parts] of byPlan) {
    const tp = input.plans[plan]
    if (!tp) return fail('The record names a plan this stage does not have.', view.n)
    const sorted = [...parts].sort((a, b) => a - b)
    if (sorted.length !== tp.choices.length || sorted.some((x, i) => x !== i)) return fail('The record does not hold one part per choice for each plan it names.', view.n)
  }
  for (const p of ins.parts) {
    const tp = input.plans[p.plan]!
    if ('shares' in p.fields) return fail('A part opens a field named "shares", which is reserved.', view.n)
    const commitments: Commitments = {}
    const values: Record<string, Record<string, FieldValue>> = {}
    for (const [field, levels] of Object.entries(p.fields)) {
      commitments[field] = {}
      values[field] = {}
      for (const [level, o] of Object.entries(levels)) {
        commitments[field]![level] = await commitment(field, level, o.value, fromBase64Url(o.salt))
        values[field]![level] = o.value
      }
    }
    if (values.choice?.value !== tp.choices[p.part]) return fail(`Part ${p.part}'s choice is not choice ${p.part} of its plan.`, view.n)
    try {
      commitments.shares = await recordShares(tp, record.manifest, p.shareSeed, values)
    } catch {
      return fail("A part's shares can't be recomputed.", view.n)
    }
    refs.push({ plan: p.plan, part: p.part, ballot: await ballotDigest(commitments) })
  }
  const head = await delegHead(view.prev, { n: view.n, epoch: view.epoch, dseq: view.seq, rule: await ruleDigest(ins.rule), parts: await partsDigest(refs), late: view.late, coercionNote: view.coercionNote })
  const isLast = toHex(head) === leaf.head && record.epoch === view.epoch && ins.dseq === view.seq
  if (!isLast) return record.epoch < current ? stale(view.n) : fail(`Your record is not the last of the ${view.n} instruction(s) received from your key.`, view.n)
  const base = { instructions: view.n, rule: ins.rule }
  if (view.late) return { verdict: 'late', pass: false, ...base, reason: 'Your last instruction was received after the cutoff.' }
  if (view.coercionNote) return { verdict: 'coercion-note', pass: false, ...base, reason: 'Your last instruction was received. An instruction from your key this stage was sent in coercion mode.' }
  return { verdict: 'received', pass: true, ...base, reason: 'Your last instruction was received before the cutoff, as your record shows.' }
}

// ---- 17.5: vote-follower counts (`follows-v1`) ----

export const FOLLOWS_SCHEME = 'follows-v1'
/** A count is published only at or above this, after noise. */
export const FOLLOWS_FLOOR = 100
/** The discrete Gaussian's standard deviation, per collective. */
export const FOLLOWS_SIGMA = 10

/** The `follows` entry's body (17.5). */
export type FollowsBody = { manifest: number; scheme: 'follows-v1'; asOf: string; sigma: number; floor: number; counts: Record<string, number> }

/**
 * The body A publishes at a stage's close, from each collective's true count and its noise (17.5): noised counts below the
 * floor are left out, and so are collectives with no follower.
 */
export function followsBody(manifest: number, asOf: string, counts: Map<string, number>, noiseOf: (collective: string, count: number) => number): FollowsBody {
  const out: Record<string, number> = {}
  for (const f of [...counts.keys()].sort()) {
    const n = counts.get(f)!
    if (n <= 0) continue
    const noised = n + noiseOf(f, n)
    if (noised >= FOLLOWS_FLOOR) out[f] = noised
  }
  return { manifest, scheme: FOLLOWS_SCHEME, asOf, sigma: FOLLOWS_SIGMA, floor: FOLLOWS_FLOOR, counts: out }
}

/** The latest count per collective over `follows` entries in log order: a collective missing from the latest entry is below the floor. */
export function latestFollows(entries: FollowsBody[]): FollowsBody | null {
  let best: FollowsBody | null = null
  for (const e of entries) if (!best || Date.parse(e.asOf) >= Date.parse(best.asOf)) best = e
  return best
}
