import { concat, equalBytes, fromBase64Url, fromHex, toBase64Url, toHex } from './bytes.ts'
import { canonicalize, utf8 } from './canonical.ts'
import type { FieldValue } from './commitment.ts'
import type { Envelope } from './envelope.ts'
import type { Issue, LoggedEntry } from './recount.ts'
import { sha256 } from './hash.ts'
import { MODULUS, type F } from './prio3/field.ts'
import { Prio3Histogram, chunkLengthFor, NONCE_SIZE, type VerifyState } from './prio3/prio3.ts'
import { SEED_SIZE, type XofName } from './prio3/xof.ts'

/**
 * SPEC.md section 15, tally scheme `prio3-bound-v1` and the three like it, for bound-record stages: each ballot carries one
 * Prio3Histogram measurement per table, split between two aggregators, A (the Leader, who also selects) and
 * B (the Helper, who also publishes). This module is the reference for every party:
 * - the table plan a manifest declares (15.1) and a ballot's measurement for each table (15.2);
 * - the phone's shares and their binding into the ballot's commitments (15.3);
 * - the hash checks on arrival (15.3), the verify key from the beacon and the verification at T (15.5);
 * - B's sum and the disclosure rules for tables (15.6), and the `tally` entry with its public checks (15.7, 15.8).
 * Selection (which ballot of each label counts) is A's, by the rules of the vote design, and is not here.
 */

export const TALLY_SCHEME = 'prio3-bound-v1'
/** The same tally with SHA-256 as Prio3's hash (15.13), which a receipt can prove for a fraction of the cost. */
export const TALLY_SCHEME_SHA256 = 'prio3-bound-sha256-v1'
/** Every tally scheme of this kind: the hash its Prio3 uses, and the record scheme it goes with. */
export const TALLY_SCHEMES = {
  'prio3-bound-v1': { xof: 'turboshake128', record: 'bound-record-v1' },
  'prio3-bound-v2': { xof: 'turboshake128', record: 'bound-record-v2' },
  'prio3-bound-sha256-v1': { xof: 'sha256', record: 'bound-record-v1' },
  'prio3-bound-sha256-v2': { xof: 'sha256', record: 'bound-record-v2' },
} as const satisfies Record<string, { xof: XofName; record: string }>
export type TallyScheme = keyof typeof TALLY_SCHEMES
export const isTallyScheme = (s: unknown): s is TallyScheme => typeof s === 'string' && Object.hasOwn(TALLY_SCHEMES, s)
/** The value a table uses for a field the ballot doesn't state, or states outside the manifest's list. */
export const UNSTATED = 'unstated'
/** The most cells one table may have (choices times values, unstated included). */
export const MAX_TABLE_CELLS = 65536
export const DEFAULT_MAX_WITHHELD_SHARE = 0.1

const subtle = globalThis.crypto.subtle
const ZERO = new Uint8Array([0x00])
const domain = (name: string) => concat(utf8(`devote-record/${name}/v1`), ZERO)

// --- 15.1 The table plan ---

/** One field's ladder as the manifest gives it: levels finest first, each with its values; `parents[i]` is value i's index one level up. */
export type TableFieldLevel = { level: string; values: string[]; parents?: number[] }
export type TableSpec = { id: string; fields: string[] }
/** `tally` is the stage's tally scheme: a ballot's shares are made and checked with the hash of the stage it was cast in. */
export type TablePlan = { tally: TallyScheme; choices: string[]; tableFields: Record<string, TableFieldLevel[]>; tables: TableSpec[] }
export type DisclosureParams = { k: number; l: number; minChoiceSupport: number; maxWithheldShare: number }

const TABLE_ID = /^[a-z][a-z0-9-]{0,31}$/

/** The plan of a manifest entry, or null if it declares none or its tally scheme isn't one of TALLY_SCHEMES. */
export function tablePlanOf(manifest: Envelope): TablePlan | null {
  const b = manifest.body
  const tally = manifest.schemes?.tally
  if (!b?.tables || !b?.tableFields || !isTallyScheme(tally)) return null
  return { tally, choices: b.choices, tableFields: b.tableFields, tables: b.tables }
}

export function disclosureOf(manifest: Envelope): DisclosureParams {
  const d = manifest.body.disclosure
  return { k: d.k, l: d.l, minChoiceSupport: d.minChoiceSupport ?? 1, maxWithheldShare: d.maxWithheldShare ?? DEFAULT_MAX_WITHHELD_SHARE }
}

/** Problems with a plan (SPEC.md 15.1); empty when it is valid. `ladders` is the manifest's disclosure ladders. */
export function checkTablePlan(plan: TablePlan, ladders: Record<string, string[]> = {}): string[] {
  const out: string[] = []
  const t0 = plan.tables[0]
  if (!t0 || t0.id !== 'totals' || t0.fields.length !== 0) out.push('the first table must be "totals", with no fields')
  const ids = new Set<string>()
  for (const t of plan.tables) {
    if (!TABLE_ID.test(t.id)) out.push(`table id "${t.id}" is not allowed`)
    if (ids.has(t.id)) out.push(`table "${t.id}" is declared twice`)
    ids.add(t.id)
    if (t.fields.length > 1) out.push(`table "${t.id}" has more than one field, which this scheme does not allow`)
    if (t.id !== 'totals' && t.fields.length === 0) out.push(`table "${t.id}" has no field; only "totals" may`)
    for (const f of t.fields) if (!plan.tableFields[f]) out.push(`table "${t.id}" uses field "${f}", which tableFields does not define`)
    if (t.fields.every((f) => plan.tableFields[f])) {
      const cells = tableLength(plan, t)
      if (cells > MAX_TABLE_CELLS) out.push(`table "${t.id}" has ${cells} cells, more than ${MAX_TABLE_CELLS}`)
    }
  }
  for (const [field, levels] of Object.entries(plan.tableFields)) {
    if (field === 'shares' || field === 'choice') out.push(`"${field}" can't be a table field`)
    if (!levels.length) out.push(`field "${field}" has no levels`)
    const ladder = ladders[field]
    if (ladder && JSON.stringify(ladder) !== JSON.stringify(levels.map((l) => l.level))) out.push(`field "${field}" levels must be its disclosure ladder, in order`)
    if (!ladder) out.push(`field "${field}" has no disclosure ladder`)
    levels.forEach((lv, i) => {
      if (!lv.values.length) out.push(`field "${field}" level "${lv.level}" has no values`)
      if (new Set(lv.values).size !== lv.values.length) out.push(`field "${field}" level "${lv.level}" repeats a value`)
      if (lv.values.includes(UNSTATED)) out.push(`field "${field}" level "${lv.level}" lists "${UNSTATED}", which is reserved`)
      const up = levels[i + 1]
      if (!up && lv.parents) out.push(`field "${field}": the last level "${lv.level}" can't have parents`)
      if (up && (!lv.parents || lv.parents.length !== lv.values.length || lv.parents.some((p) => !Number.isInteger(p) || p < 0 || p >= up.values.length))) {
        out.push(`field "${field}" level "${lv.level}" needs one parent index into "${up.level}" per value`)
      }
    })
  }
  return out
}

/** Two stages' plans agree, as a carry requires (15.1). Their tally schemes may differ. */
export const samePlan = (a: TablePlan, b: TablePlan) => {
  const what = ({ choices, tableFields, tables }: TablePlan) => canonicalize({ choices, tableFields, tables })
  return what(a) === what(b)
}

const radixOf = (plan: TablePlan, field: string) => plan.tableFields[field]![0]!.values.length + 1

export function tableLength(plan: TablePlan, table: TableSpec): number {
  return table.fields.reduce((n, f) => n * radixOf(plan, f), plan.choices.length)
}

const tableById = (plan: TablePlan, t: string) => {
  const table = plan.tables.find((x) => x.id === t)
  if (!table) throw new RangeError(`no table "${t}"`)
  return table
}

const vdafCache = new WeakMap<TablePlan, Map<string, Prio3Histogram>>()
/**
 * The Prio3Histogram instance of a table: length = choices x (values + 1) per field, chunk length = ceil(sqrt(length)). `tally` is
 * the scheme of the stage a ballot was cast in, where that isn't the plan's own.
 */
export function tableVdaf(plan: TablePlan, t: string, tally: TallyScheme = plan.tally): Prio3Histogram {
  if (!isTallyScheme(tally)) throw new RangeError(`"${tally}" is not a tally scheme this package knows`)
  const { xof } = TALLY_SCHEMES[tally]
  const id = `${xof}/${t}`
  let m = vdafCache.get(plan)
  if (!m) { m = new Map(); vdafCache.set(plan, m) }
  let v = m.get(id)
  if (!v) {
    const length = tableLength(plan, tableById(plan, t))
    v = new Prio3Histogram(length, chunkLengthFor(length), 2, xof)
    m.set(id, v)
  }
  return v
}

/** A ballot's opened values: field -> level -> value, as in a record's openings. */
export type BallotValues = Record<string, Record<string, FieldValue>>

/**
 * 15.2: the measurement of table t, the mixed-radix index choice x (n1 + 1) ... + v1 x ... + vk, where vi is the
 * index of the ballot's value of field i at its finest level, or ni (unstated) if it has none or one not listed.
 */
export function measurementIndex(plan: TablePlan, t: string, choice: string, values: BallotValues): number {
  const c = plan.choices.indexOf(choice)
  if (c < 0) throw new RangeError(`"${choice}" is not one of the stage's choices`)
  let index = c
  for (const f of tableById(plan, t).fields) {
    const finest = plan.tableFields[f]![0]!
    const v = values[f]?.[finest.level]
    const i = typeof v === 'string' ? finest.values.indexOf(v) : -1
    index = index * radixOf(plan, f) + (i < 0 ? finest.values.length : i)
  }
  return index
}

// --- 15.3 Casting ---

async function hkdf(ikm: Uint8Array, info: Uint8Array, length: number): Promise<Uint8Array> {
  const key = await subtle.importKey('raw', ikm as BufferSource, 'HKDF', false, ['deriveBits'])
  return new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: info as BufferSource }, key, length * 8))
}

const tableInfo = (name: string, t: string) => concat(domain(name), utf8(t))

/** ctx_t = "devote-record/tally/v1" || 0x00 || JCS(manifest leaf index) || 0x00 || t: the stage the ballot was cast in. */
export const tableCtx = (manifestIndex: number, t: string) => concat(domain('tally'), utf8(canonicalize(manifestIndex)), ZERO, utf8(t))

/** One table's shares of one ballot: what each aggregator's half carries for it. */
export type TableShares = { nonce: Uint8Array; publicShare: Uint8Array; a: Uint8Array; b: Uint8Array }

/** hA_t or hB_t: SHA-256("devote-record/share-a/v1" || 0x00 || nonce_t || P_t || that aggregator's input share). */
export async function shareHash(role: 'a' | 'b', nonce: Uint8Array, publicShare: Uint8Array, inputShare: Uint8Array): Promise<Uint8Array> {
  return sha256(concat(domain(role === 'a' ? 'share-a' : 'share-b'), nonce, publicShare, inputShare))
}

/**
 * Shards every table of a ballot from its 32-byte shareSeed (deterministic: the reader re-runs it). Returns
 * each table's shares and the `shares` commitment, { t: hex(hA_t || hB_t) }, that goes into the ballot's commitments.
 */
export async function shardBallot(plan: TablePlan, manifestIndex: number, shareSeed: Uint8Array, choice: string, values: BallotValues): Promise<{ shares: Record<string, string>; tables: Record<string, TableShares> }> {
  if (shareSeed.length !== 32) throw new RangeError('shareSeed must be 32 bytes')
  const shares: Record<string, string> = {}
  const tables: Record<string, TableShares> = {}
  for (const { id: t } of plan.tables) {
    const vdaf = tableVdaf(plan, t)
    const nonce = await hkdf(shareSeed, tableInfo('nonce', t), NONCE_SIZE)
    const rand = await hkdf(shareSeed, tableInfo('rand', t), vdaf.RAND_SIZE)
    const { publicShare, inputShares } = vdaf.shard(tableCtx(manifestIndex, t), measurementIndex(plan, t, choice, values), nonce, rand)
    const [a, b] = inputShares as [Uint8Array, Uint8Array]
    tables[t] = { nonce, publicShare, a, b }
    shares[t] = toHex(concat(await shareHash('a', nonce, publicShare, a), await shareHash('b', nonce, publicShare, b)))
  }
  return { shares, tables }
}

/** The phone's side: a fresh shareSeed, the `shares` commitment and the two halves' per-table shares. */
export async function castShares(plan: TablePlan, manifestIndex: number, choice: string, values: BallotValues, shareSeed = crypto.getRandomValues(new Uint8Array(32))) {
  return { shareSeed: toBase64Url(shareSeed), ...(await shardBallot(plan, manifestIndex, shareSeed, choice, values)) }
}

/** What one aggregator's half of a ballot carries for one table. */
export type HalfTable = { nonce: Uint8Array; publicShare: Uint8Array; inputShare: Uint8Array }

/**
 * The hash check on arrival (15.3): every table of the plan is present, each input share has its encoded
 * length, and its hash is this role's half of the commitment. A ballot that fails is malformed and never counts.
 */
export async function checkHalf(plan: TablePlan, role: 'a' | 'b', shares: Record<string, string> | undefined, half: Record<string, HalfTable>): Promise<boolean> {
  if (!shares || Object.keys(shares).length !== plan.tables.length || Object.keys(half).length !== plan.tables.length) return false
  for (const { id: t } of plan.tables) {
    const h = half[t], c = shares[t]
    if (!h || typeof c !== 'string' || !/^[0-9a-f]{128}$/.test(c)) return false
    const s = tableVdaf(plan, t).sizes
    if (h.nonce.length !== NONCE_SIZE || h.publicShare.length !== s.publicShare || h.inputShare.length !== (role === 'a' ? s.leaderShare : s.helperShare)) return false
    const expected = fromHex(c).subarray(role === 'a' ? 0 : 32, role === 'a' ? 32 : 64)
    if (!equalBytes(await shareHash(role, h.nonce, h.publicShare, h.inputShare), expected)) return false
  }
  return true
}

/** The reader's side (15.4): the `shares` commitment a record's openings and shareSeed must have produced. */
export async function recordShares(plan: TablePlan, manifestIndex: number, shareSeed: string, values: BallotValues): Promise<Record<string, string>> {
  const choice = values.choice?.value
  if (typeof choice !== 'string') throw new RangeError('the record has no choice')
  return (await shardBallot(plan, manifestIndex, fromBase64Url(shareSeed), choice, values)).shares
}

// --- 15.5 Verification at T ---

/** vk_t = HKDF-SHA256(beacon, info = "devote-record/verify-key/v1" || 0x00 || JCS(manifest leaf index) || 0x00 || t), 32 bytes. */
export async function verifyKey(beacon: Uint8Array, manifestIndex: number, t: string): Promise<Uint8Array> {
  if (beacon.length !== 32) throw new RangeError('beacon must be 32 bytes')
  return hkdf(beacon, concat(domain('verify-key'), utf8(canonicalize(manifestIndex)), ZERO, utf8(t)), SEED_SIZE)
}

/** A selected ballot: its digest, the stage it was cast in, and this role's half (null when the half was malformed). */
export type Selected = { stage: number; ballot: string; half: Record<string, HalfTable> | null }

/** SHA-256("devote-record/csel/v1" || 0x00 || JCS([{ stage, ballot }, …])), the list sorted by ballot digest then stage. */
export async function cselHash(selected: { stage: number; ballot: string }[]): Promise<string> {
  return toHex(await sha256(concat(domain('csel'), utf8(canonicalize(sortSelected(selected).map(({ stage, ballot }) => ({ stage, ballot })))))))
}

export function sortSelected<T extends { stage: number; ballot: string }>(selected: T[]): T[] {
  const s = [...selected].sort((x, y) => (x.ballot < y.ballot ? -1 : x.ballot > y.ballot ? 1 : x.stage - y.stage))
  for (let i = 1; i < s.length; i++) if (s[i]!.ballot === s[i - 1]!.ballot && s[i]!.stage === s[i - 1]!.stage) throw new RangeError('a ballot is selected twice')
  return s
}

/**
 * One aggregator's verifier list: for each selected ballot in C_sel order and each table in plan order, 0x01
 * then its encoded verifier share, or 0x00 where its half is malformed or doesn't decode.
 */
export type RoleInit = { list: Uint8Array; listHash: string; states: (Record<string, VerifyState> | null)[]; order: Selected[]; tallies: TallyScheme[] }
/** What a ballot's check needs of the stage it was cast in: its beacon and its tally scheme. */
export type CastStage = { beacon: Uint8Array; tally: TallyScheme }

export async function verifierList(plan: TablePlan, role: 'a' | 'b', selected: Selected[], stages: (stage: number) => CastStage): Promise<RoleInit> {
  const order = sortSelected(selected)
  const aggId = role === 'a' ? 0 : 1
  const parts: Uint8Array[] = []
  const states: (Record<string, VerifyState> | null)[] = []
  const keys = new Map<string, Uint8Array>()
  const tallies = order.map((s) => stages(s.stage).tally)
  for (const [i, s] of order.entries()) {
    const per: Record<string, VerifyState> = {}
    const entries: Uint8Array[] = []
    let ok = s.half !== null
    for (const { id: t } of plan.tables) {
      const vdaf = tableVdaf(plan, t, tallies[i])
      const h = s.half?.[t]
      if (!ok || !h) { ok = false; break }
      const keyId = `${s.stage}/${t}`
      if (!keys.has(keyId)) keys.set(keyId, await verifyKey(stages(s.stage).beacon, s.stage, t))
      try {
        const r = vdaf.verifyInit(keys.get(keyId)!, tableCtx(s.stage, t), aggId, h.nonce, h.publicShare, h.inputShare)
        per[t] = r.state
        entries.push(concat(new Uint8Array([1]), r.verifierShare))
      } catch {
        ok = false
        break
      }
    }
    if (ok) { parts.push(...entries); states.push(per) }
    else { parts.push(...plan.tables.map(() => new Uint8Array([0]))); states.push(null) }
  }
  const list = concat(...parts)
  return { list, listHash: await verifierListHash(role, list), states, order, tallies }
}

export async function verifierListHash(role: 'a' | 'b', list: Uint8Array): Promise<string> {
  return toHex(await sha256(concat(domain(role === 'a' ? 'verify-a' : 'verify-b'), list)))
}

/** Splits a verifier list into its entries (null for 0x00), checking its exact length. */
export function parseVerifierList(plan: TablePlan, count: number, list: Uint8Array): (Uint8Array | null)[][] {
  const out: (Uint8Array | null)[][] = []
  let at = 0
  for (let i = 0; i < count; i++) {
    const row: (Uint8Array | null)[] = []
    for (const { id: t } of plan.tables) {
      const flag = list[at++]
      if (flag === 0) row.push(null)
      else if (flag === 1) { const n = tableVdaf(plan, t).sizes.verifierShare; row.push(list.slice(at, at + n)); at += n }
      else throw new RangeError('malformed verifier list')
      if (at > list.length) throw new RangeError('verifier list too short')
    }
    out.push(row)
  }
  if (at !== list.length) throw new RangeError('verifier list too long')
  return out
}

/**
 * The ballots valid in `totals`, the first table, and left out for another: each one's place in C_sel and the first table it fails in, by both lists.
 * Both aggregators come to the same (22.4).
 */
export type LeftOut = [number, string][]

/**
 * After the exchange: which ballots are valid (in every table) and this role's aggregate share per table, summed
 * over the valid ones. `own` is this role's verifyInit, `other` the other role's list (its hash already checked).
 */
export function finishRole(plan: TablePlan, role: 'a' | 'b', own: RoleInit, other: Uint8Array): { valid: boolean[]; agg: Record<string, F[]>; left: LeftOut } {
  const mine = parseVerifierList(plan, own.order.length, own.list)
  const theirs = parseVerifierList(plan, own.order.length, other)
  const agg: Record<string, F[]> = Object.fromEntries(plan.tables.map(({ id }) => [id, tableVdaf(plan, id).aggInit()]))
  const left: LeftOut = []
  const valid = own.order.map((s, i) => {
    if (!own.states[i]) return false
    const fails = plan.tables.findIndex(({ id: t }, j) => {
      const a = role === 'a' ? mine[i]![j] : theirs[i]![j]
      const b = role === 'a' ? theirs[i]![j] : mine[i]![j]
      return !(a && b && tableVdaf(plan, t, own.tallies[i]).allAccept(tableCtx(s.stage, t), s.half![t]!.publicShare, [a, b]))
    })
    if (fails > 0) left.push([i, plan.tables[fails]!.id])
    return fails < 0
  })
  own.order.forEach((_, i) => {
    if (!valid[i]) return
    for (const { id: t } of plan.tables) agg[t] = tableVdaf(plan, t).aggUpdate(agg[t]!, own.states[i]![t]!.outShare)
  })
  return { valid, agg, left }
}

/**
 * The tables whose shares a proof of `totals` alone takes (22.4), per ballot in C_sel's order: `totals`; for one left out, also the table it fails in; and
 * every table of one this aggregator couldn't read, since any of them may be why.
 */
export const partTables = (plan: TablePlan, own: RoleInit, left: LeftOut): string[][] => {
  const all = plan.tables.map((t) => t.id), out = new Map(left)
  return own.order.map((_, i) => (own.states[i] ? [all[0]!, ...(out.has(i) ? [out.get(i)!] : [])] : all))
}

/** SHA-256("devote-record/agg-a/v1" || 0x00 || t || 0x00 || encoded aggregate share): what A's and B's proofs publish. */
export async function aggShareHash(plan: TablePlan, role: 'a' | 'b', t: string, agg: F[]): Promise<string> {
  return toHex(await sha256(concat(domain(role === 'a' ? 'agg-a' : 'agg-b'), utf8(t), ZERO, tableVdaf(plan, t).encodeAggShare(agg))))
}

// --- 15.6 Combining and the disclosure rules for tables ---

export type Counts = Record<string, number>
export type PublishedTable = { id: string; field: string; level: string; rows: { value: string; counts: Counts }[]; withheld?: { rows: number; counts: Counts } }
export type DisclosureReport = { k: number; l: number; minChoiceSupport: number; maxWithheldShare: number; counted: number; tables: { id: string; level: string; groupsWithheld: number; rowsWithheld: number }[] }
export type TallyResult = { result: 'counted' | 'none'; reason?: 'flood' | 'below-k'; valid?: number; invalid?: number; totals?: Counts; tables?: PublishedTable[]; disclosureReport?: DisclosureReport; marginals?: 'ok' | 'mismatch' }

const rowsOf = (c: Counts) => Object.values(c).reduce((a, b) => a + b, 0)

/** sdc-kl-v1 for one group of a count table: k rows, and l distinct choices with minChoiceSupport each, unless it holds every counted ballot. */
export function groupPasses(counts: Counts, counted: number, p: DisclosureParams): boolean {
  const rows = rowsOf(counts)
  if (rows < p.k) return false
  if (rows === counted) return true
  const shown = Object.values(counts).filter((n) => n > 0)
  return shown.length >= p.l && shown.every((n) => n >= p.minChoiceSupport)
}

function toCounts(agg: bigint[], counted: number): number[] {
  return agg.map((x) => {
    if (x > BigInt(counted) || x >= MODULUS) throw new Error('an aggregate cell exceeds the number of valid ballots: the shares are corrupt')
    return Number(x)
  })
}

/** One table's groups at one level: per value (unstated last), counts per choice. */
function groupsAt(plan: TablePlan, field: string, level: number, cells: number[]): Counts[] {
  const ladder = plan.tableFields[field]!
  const n0 = ladder[0]!.values.length
  const groups: Counts[] = Array.from({ length: ladder[level]!.values.length + 1 }, () => Object.fromEntries(plan.choices.map((c) => [c, 0])))
  plan.choices.forEach((choice, ci) => {
    for (let v = 0; v <= n0; v++) {
      let g = v
      if (v < n0) for (let l = 0; l < level; l++) g = ladder[l]!.parents![g]!
      else g = ladder[level]!.values.length
      groups[g]![choice]! += cells[ci * (n0 + 1) + v]!
    }
  })
  return groups
}

/** Primary and secondary suppression at one level: which groups are published, and the pooled remainder. */
function suppress(groups: Counts[], counted: number, p: DisclosureParams): { published: boolean[]; withheld: Counts; groupsWithheld: number } {
  const published = groups.map((g) => rowsOf(g) > 0 && groupPasses(g, counted, p))
  const remainder = () => {
    const r: Counts = Object.fromEntries(Object.keys(groups[0]!).map((c) => [c, 0]))
    groups.forEach((g, i) => { if (!published[i]) for (const c of Object.keys(r)) r[c]! += g[c]! })
    return r
  }
  let r = remainder()
  while (rowsOf(r) > 0 && !groupPasses(r, counted, p)) {
    let pick = -1
    groups.forEach((g, i) => { if (published[i] && (pick < 0 || rowsOf(g) < rowsOf(groups[pick]!))) pick = i })
    if (pick < 0) break
    published[pick] = false
    r = remainder()
  }
  return { published, withheld: r, groupsWithheld: groups.filter((g, i) => !published[i] && rowsOf(g) > 0).length }
}

/**
 * B's publish step (15.6): adds A's and B's aggregate shares, checks the marginals, applies k to the totals and
 * sdc-kl-v1 to each table (the finest level whose withheld ballots are at most maxWithheldShare of the counted
 * ones, else the coarsest), and returns what the `tally` entry carries.
 */
export function publishTally(plan: TablePlan, p: DisclosureParams, counted: { valid: number; invalid: number }, ta: Record<string, F[]>, tb: Record<string, F[]>): TallyResult {
  const { valid, invalid } = counted
  const cells: Record<string, number[]> = {}
  for (const { id: t } of plan.tables) cells[t] = toCounts(tableVdaf(plan, t).unshard([ta[t]!, tb[t]!]), valid)
  const marginal = (t: string) => {
    const n = tableLength(plan, tableById(plan, t)) / plan.choices.length
    return plan.choices.map((_, ci) => cells[t]!.slice(ci * n, (ci + 1) * n).reduce((a, b) => a + b, 0))
  }
  const totalsRow = marginal('totals')
  if (plan.tables.some(({ id }) => marginal(id).reduce((a, b) => a + b, 0) !== valid)) throw new Error('a table does not sum to the valid ballots: the shares are corrupt')
  const marginals = plan.tables.every(({ id }) => marginal(id).every((n, i) => n === totalsRow[i])) ? 'ok' : 'mismatch'
  if (valid < p.k) return { result: 'none', reason: 'below-k', valid, invalid, marginals }

  const totals: Counts = Object.fromEntries(plan.choices.map((c, i) => [c, totalsRow[i]!]))
  const tables: PublishedTable[] = []
  const report: DisclosureReport['tables'] = []
  const limit = Math.floor(p.maxWithheldShare * valid)
  for (const t of plan.tables.slice(1)) {
    const field = t.fields[0]!
    const ladder = plan.tableFields[field]!
    let chosen: { level: number; groups: Counts[]; s: ReturnType<typeof suppress> } | undefined
    for (let level = 0; level < ladder.length; level++) {
      const groups = groupsAt(plan, field, level, cells[t.id]!)
      const s = suppress(groups, valid, p)
      chosen = { level, groups, s }
      if (rowsOf(s.withheld) <= limit) break
    }
    const { level, groups, s } = chosen!
    const values = [...ladder[level]!.values, UNSTATED]
    const rows = groups.flatMap((g, i) => (s.published[i] ? [{ value: values[i]!, counts: g }] : []))
    const withheldRows = rowsOf(s.withheld)
    tables.push({ id: t.id, field, level: ladder[level]!.level, rows, ...(withheldRows > 0 ? { withheld: { rows: withheldRows, counts: s.withheld } } : {}) })
    report.push({ id: t.id, level: ladder[level]!.level, groupsWithheld: s.groupsWithheld, rowsWithheld: withheldRows })
  }
  return { result: 'counted', valid, invalid, totals, tables, marginals, disclosureReport: { k: p.k, l: p.l, minChoiceSupport: p.minChoiceSupport, maxWithheldShare: p.maxWithheldShare, counted: valid, tables: report } }
}

// --- 15.7, 15.8 The tally entry and its public checks ---

export type TallyReceipt = { role: 'selection' | 'aggregation' | 'publish'; imageId: string; uri: string; sha256: string }
export type TallyCommitments = { csel: string; verifyA: string; verifyB: string; ta: Record<string, string>; tb: Record<string, string> }
export type TallyBody = TallyResult & { manifest: number; scheme: TallyScheme; beacon: string; commitments?: TallyCommitments; receipts: TallyReceipt[] }

type Problem = string

/**
 * What anyone can check of a `tally` entry from public data (15.8): its shape against the plan, the k rule on
 * the totals, sdc-kl-v1 on every published group and remainder, the marginals flag, and that the numbers add up.
 * The receipts are not checked here: that needs a RISC Zero verifier and the published image ids. `drawn`: a `proof-draw-v1` stage's (22.2),
 * whose receipts come in entries of their own.
 */
export function checkTallyBody(plan: TablePlan, p: DisclosureParams, body: TallyBody, drawn = false): Problem[] {
  const out: Problem[] = []
  if (body.scheme !== plan.tally) return [`the tally scheme is ${body.scheme}, not the stage's ${plan.tally}`]
  const roles = body.receipts.map((r) => r.role)
  if (drawn && roles.length) out.push('a proof-draw-v1 stage\'s tally entry has no receipts')
  const needsAll = () => {
    if (drawn) return
    for (const role of ['selection', 'aggregation', 'publish'] as const) if (!roles.includes(role)) out.push(`the ${role} receipt is missing`)
    if (roles.filter((x) => x === 'aggregation').length === 1) out.push('an aggregation receipt is missing: one is needed from A and one from B')
  }
  if (body.result === 'none') {
    if (body.totals || body.tables || body.disclosureReport) out.push('a stage with no result publishes no totals or tables')
    if (body.reason === 'below-k') {
      if (body.valid === undefined || body.valid >= p.k) out.push('"below-k" needs fewer than k valid ballots')
      if (body.invalid === undefined || !body.commitments) out.push('"below-k" gives its counts and commitments, which its receipts prove')
      needsAll() // otherwise a result could be withheld on B's word that too few voted
      return out
    } else if (body.reason === 'flood') {
      if (body.commitments || body.valid !== undefined) out.push('a flooded stage has no selection, so no counts or commitments')
    } else out.push('a stage with no result must give its reason')
    if (!drawn && !roles.includes('selection')) out.push('a stage with no result still needs the selection receipt')
    return out
  }
  if (body.reason) out.push('a counted stage has no reason')
  needsAll()
  if (!body.commitments) out.push('a counted stage needs its commitments')
  else for (const k of ['ta', 'tb'] as const) {
    const ids = Object.keys(body.commitments[k]).sort().join(',')
    if (ids !== plan.tables.map((t) => t.id).sort().join(',')) out.push(`commitments.${k} must name every table once`)
  }
  const valid = body.valid ?? -1
  if (valid < p.k) out.push(`a counted stage needs at least k = ${p.k} valid ballots`)
  if (body.invalid === undefined) out.push('a counted stage gives its invalid ballots')
  const totals = body.totals
  if (!totals || Object.keys(totals).sort().join(',') !== [...plan.choices].sort().join(',')) { out.push('totals must give every choice'); return out }
  if (rowsOf(totals) !== valid) out.push('the totals do not add up to the valid ballots')
  const tables = body.tables ?? []
  const expected = plan.tables.slice(1)
  if (tables.length !== expected.length || tables.some((t, i) => t.id !== expected[i]!.id)) { out.push('tables must be the plan\'s tables, in order, after totals'); return out }
  let mismatch = false
  tables.forEach((pt, i) => {
    const field = expected[i]!.fields[0]!
    if (pt.field !== field) out.push(`table ${pt.id}: field must be ${field}`)
    const ladder = plan.tableFields[field] ?? []
    const level = ladder.find((l) => l.level === pt.level)
    if (!level) { out.push(`table ${pt.id}: level ${pt.level} is not on the field's ladder`); return }
    const allowed = new Set([...level.values, UNSTATED])
    const seen = new Set<string>()
    const sums: Counts = Object.fromEntries(plan.choices.map((c) => [c, 0]))
    const add = (c: Counts, what: string) => {
      if (Object.keys(c).sort().join(',') !== [...plan.choices].sort().join(',')) out.push(`table ${pt.id}: ${what} must give every choice`)
      for (const ch of plan.choices) sums[ch]! += c[ch] ?? 0
    }
    for (const r of pt.rows) {
      if (!allowed.has(r.value)) out.push(`table ${pt.id}: ${r.value} is not a value of level ${pt.level}`)
      if (seen.has(r.value)) out.push(`table ${pt.id}: ${r.value} appears twice`)
      seen.add(r.value)
      add(r.counts, `row ${r.value}`)
      if (!groupPasses(r.counts, valid, p)) out.push(`table ${pt.id}: group ${r.value} breaks the disclosure rules`)
    }
    if (pt.withheld) {
      add(pt.withheld.counts, 'the withheld remainder')
      if (rowsOf(pt.withheld.counts) !== pt.withheld.rows) out.push(`table ${pt.id}: the withheld remainder's rows don't add up`)
      if (!groupPasses(pt.withheld.counts, valid, p)) out.push(`table ${pt.id}: the withheld remainder breaks the disclosure rules, so its cells could be told apart`)
    }
    if (rowsOf(sums) !== valid) out.push(`table ${pt.id} does not add up to the valid ballots`)
    if (plan.choices.some((c) => sums[c] !== totals[c])) mismatch = true
  })
  if (body.marginals !== (mismatch ? 'mismatch' : 'ok')) out.push(`the marginals flag says ${body.marginals}, but the published tables ${mismatch ? 'disagree with' : 'agree with'} the totals`)
  if (body.disclosureReport) {
    const d = body.disclosureReport
    if (d.k !== p.k || d.l !== p.l || d.minChoiceSupport !== p.minChoiceSupport || d.maxWithheldShare !== p.maxWithheldShare) out.push("the disclosure report's parameters are not the manifest's")
    if (d.counted !== valid) out.push('the disclosure report counts a different number of ballots')
  } else out.push('a counted stage needs its disclosure report')
  return out
}

/**
 * The stage rules of these schemes from the log (15.7): a bound-record stage with a valid plan, the same plan
 * as every stage it carries from, and exactly one `tally` entry of this scheme after its `received` entry, whose
 * body passes checkTallyBody.
 */
export function checkTallyStage(entries: LoggedEntry[], manifestIndex: number): { plan: TablePlan | null; tally: TallyBody | null; issues: Issue[] } {
  const issues: Issue[] = []
  const err = (message: string, entry?: number) => issues.push({ severity: 'error', message, ...(entry === undefined ? {} : { entry }) })
  const manifest = entries.find((e) => e.index === manifestIndex)?.envelope
  if (!manifest || manifest.type !== 'manifest') throw new Error(`entry ${manifestIndex} is not a manifest`)
  const scheme = manifest.schemes?.tally
  if (!isTallyScheme(scheme)) throw new Error(`manifest ${manifestIndex} does not use a bound-record tally`)
  const { record } = TALLY_SCHEMES[scheme]
  if (manifest.schemes?.record !== record) err(`${scheme} needs record scheme ${record}`, manifestIndex)
  const plan = tablePlanOf(manifest)
  if (!plan) { err('the manifest declares no tables and tableFields', manifestIndex); return { plan: null, tally: null, issues } }
  for (const m of checkTablePlan(plan, manifest.body.disclosure?.ladders ?? {})) err(`table plan: ${m}`, manifestIndex)
  for (const e of entries) {
    const b = e.envelope.body
    if (e.envelope.type !== 'manifest' || e.index >= manifestIndex || b?.billKey !== manifest.body.billKey || !manifest.body.carryFrom?.includes(b?.stageId)) continue
    const earlier = tablePlanOf(e.envelope)
    if (!earlier || !samePlan(earlier, plan)) err(`stage ${b.stageId} (#${e.index}) is carried from but has a different choice list or table plan`, manifestIndex)
  }
  const mine = entries.filter((e) => e.envelope.body?.manifest === manifestIndex)
  const received = mine.find((e) => e.envelope.type === 'received')
  const tallies = mine.filter((e) => e.envelope.type === 'tally')
  if (tallies.length > 1) err(`the stage has ${tallies.length} tally entries`)
  const t = tallies[0]
  if (!t) { issues.push({ severity: 'warning', message: 'No tally entry yet.' }); return { plan, tally: null, issues } }
  if (!received || received.index > t.index) err('the tally entry comes before the stage\'s received entry', t.index)
  const body = t.envelope.body as TallyBody
  for (const m of checkTallyBody(plan, disclosureOf(manifest), body, manifest.schemes?.proof === 'proof-draw-v1')) err(m, t.index)
  issues.push({ severity: 'warning', entry: t.index, message: 'The tally receipts are not verified here: check them with a RISC Zero verifier against the published image ids.' })
  return { plan, tally: body, issues }
}
