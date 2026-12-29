import { concat, fromHex, toHex } from './bytes.ts'
import { canonicalize, utf8 } from './canonical.ts'
import { DRAND_QUICKNET, closesAtSeconds, drandRoundAt, type CutoffBody } from './cutoff.ts'
import type { CutoffSources } from './cutoff_sources.ts'
import type { Envelope } from './envelope.ts'
import { sha256 } from './hash.ts'
import type { LoggedEntry } from './recount.ts'
import type { TallyBody, TallyReceipt } from './tally.ts'

/**
 * Proofs by draw (SPEC.md section 22, `proof-draw-v1`). A stage under this scheme publishes its result as soon as it is counted. About once a
 * month a `draw` entry fixes which results the next draw picks from, public randomness from after it picks some, and those are proven, with
 * every stage that said before it opened that it always would be.
 */
export const PROOF_DRAW_SCHEME = 'proof-draw-v1'
/** How long after its draw, or after closing for an `always` stage, a proof may take. */
export const PROOF_DAYS = 28
/** The latest a result's draw may be, after its stage closed. */
export const DRAW_DAYS = 40
const DAY = 86_400_000

export type ProofRule = { when: 'always' } | { when: 'drawn'; count: number; percent: number }
export type DrawBody = { scheme: typeof PROOF_DRAW_SCHEME; drawAt: string; count: number; percent: number }
export type DrawResultBody = Pick<CutoffBody, 'drand' | 'ethereum' | 'bitcoin' | 'beacon'> & { draw: number; drawn: number[] }
export type ProofBody = { manifest: number; receipts: TallyReceipt[] }

export const usesProofDraw = (manifest: Pick<Envelope, 'schemes'>): boolean => manifest.schemes?.['proof'] === PROOF_DRAW_SCHEME

const whole = (x: unknown, from: number, to = Number.MAX_SAFE_INTEGER): x is number => Number.isSafeInteger(x) && (x as number) >= from && (x as number) <= to

/** Problems with a manifest's `proof` (22.1). */
export function checkProofField(manifest: Pick<Envelope, 'schemes' | 'body'>): string[] {
  const scheme = manifest.schemes?.['proof'], p = manifest.body['proof'] as ProofRule | undefined
  if (scheme === undefined) return p === undefined ? [] : ['proof needs schemes.proof']
  if (scheme !== PROOF_DRAW_SCHEME) return [`schemes.proof, when present, must be ${PROOF_DRAW_SCHEME}`]
  if (p?.when === 'always') return []
  return p?.when === 'drawn' && whole(p.count, 1) && whole(p.percent, 0, 100) ? [] : ['proof says when: always, or drawn with a count of at least 1 and a percent from 0 to 100']
}

const ZERO = new Uint8Array([0x00])

export async function drawBeacon(draw: number, drandRandomness: string, ethereumHash: string, bitcoinHash: string): Promise<string> {
  return toHex(await sha256(concat(
    utf8('devote-record/draw-beacon/v1'), ZERO, utf8(canonicalize(draw)), ZERO,
    fromHex(drandRandomness), fromHex(ethereumHash.replace(/^0x/, '')), fromHex(bitcoinHash),
  )))
}

/** A stage's place in a draw: the lowest scores are picked. */
export async function drawScore(beacon: string, manifest: number): Promise<string> {
  return toHex(await sha256(concat(utf8('devote-record/draw/v1'), ZERO, fromHex(beacon), ZERO, utf8(canonicalize(manifest)))))
}

/** How many of `size` a draw takes, at least `count`. */
export const drawSize = (size: number, count: number, percent: number) => Math.min(size, Math.max(count, Math.ceil((size * percent) / 100)))

export type Pooled = { manifest: number; result: 'counted' | 'none' }

/** The stages a draw picks from its pool (22.3), in rising order. */
export async function drawnFrom(pool: Pooled[], rule: { count: number; percent: number }, beacon: string): Promise<number[]> {
  const out: number[] = []
  for (const [result, least] of [['counted', rule.count], ['none', 1]] as const) {
    const group = await Promise.all(pool.filter((x) => x.result === result).map(async ({ manifest }) => ({ manifest, score: await drawScore(beacon, manifest) })))
    group.sort((a, b) => (a.score < b.score ? -1 : a.score > b.score ? 1 : 0))
    out.push(...group.slice(0, drawSize(group.length, least, rule.percent)).map((x) => x.manifest))
  }
  return out.sort((a, b) => a - b)
}

type Ruled = { manifest: number; closesAt: string; rule: ProofRule }
const ruled = (entries: LoggedEntry[]): Map<number, Ruled> => new Map(entries
  .filter((e) => e.envelope.type === 'manifest' && usesProofDraw(e.envelope))
  .map((e) => [e.index, { manifest: e.index, closesAt: e.envelope.body['closesAt'] as string, rule: e.envelope.body['proof'] as ProofRule }]))

/**
 * What a draw picks from: `before` is the `draw` entry's index, or the log's size for one still to be written. A result belongs to the first draw
 * after it.
 */
export function drawPool(entries: LoggedEntry[], before: number): (Pooled & { closesAt: string; rule: ProofRule & { when: 'drawn' } })[] {
  const last = entries.reduce((n, e) => (e.envelope.type === 'draw' && e.index < before ? Math.max(n, e.index) : n), -1)
  const stages = ruled(entries)
  const seen = new Set<number>()
  const out: (Pooled & { closesAt: string; rule: ProofRule & { when: 'drawn' } })[] = []
  for (const e of entries) {
    if (e.envelope.type !== 'tally' || e.index >= before) continue
    const manifest = e.envelope.body['manifest'] as number, s = stages.get(manifest)
    if (!s || seen.has(manifest)) continue // a stage has one result: its first
    seen.add(manifest)
    if (e.index > last && s.rule.when === 'drawn') out.push({ manifest, result: (e.envelope.body as TallyBody).result, closesAt: s.closesAt, rule: s.rule })
  }
  return out
}

/** The least a draw of these may take: what each of them was promised before it opened. */
export const leastDraw = (pool: { rule: { count: number; percent: number } }[]) => ({
  count: Math.max(1, ...pool.map((x) => x.rule.count)), percent: Math.max(0, ...pool.map((x) => x.rule.percent)),
})

/** Builds the `drawResult` entry once the sources have settled at or after `drawAt`. `entries`: the log, the `draw` entry in it. */
export async function buildDrawResult(entries: LoggedEntry[], draw: number, s: CutoffSources): Promise<DrawResultBody> {
  const e = entries.find((x) => x.index === draw)
  if (e?.envelope.type !== 'draw') throw new RangeError(`entry ${draw} is not a draw`)
  const randomness = toHex(await sha256(fromHex(s.drand.signature)))
  const beacon = await drawBeacon(draw, randomness, s.ethereum.hash, s.bitcoin.hash)
  const body: DrawResultBody = {
    draw, drand: { chain: DRAND_QUICKNET.chain, round: s.drand.round, signature: s.drand.signature, randomness }, ethereum: s.ethereum, bitcoin: s.bitcoin, beacon,
    drawn: await drawnFrom(drawPool(entries, draw), e.envelope.body as DrawBody, beacon),
  }
  const problems = await checkDrawResult(entries, body)
  if (problems.length) throw new Error(problems.join('; '))
  return body
}

/** Whether a `drawResult` follows from its `draw` and its sources. That the sources are the real ones is checked against them (`tool/check-cutoff.mjs draw`). */
export async function checkDrawResult(entries: LoggedEntry[], b: DrawResultBody): Promise<string[]> {
  const e = entries.find((x) => x.index === b.draw)
  if (e?.envelope.type !== 'draw') return [`entry ${b.draw} is not a draw`]
  const draw = e.envelope.body as DrawBody, t = closesAtSeconds(draw.drawAt)
  if (t === null) return ['drawAt is not a whole-second time']
  const out: string[] = []
  if (b.drand.chain !== DRAND_QUICKNET.chain) out.push('drand: not quicknet')
  if (b.drand.round !== drandRoundAt(t)) out.push(`drand: the round at drawAt is ${drandRoundAt(t)}, not ${b.drand.round}`)
  if (b.drand.randomness !== toHex(await sha256(fromHex(b.drand.signature)))) out.push('drand: randomness is not SHA-256 of the signature')
  if (!(b.ethereum.timestamp >= t)) out.push('ethereum: the block is before drawAt')
  if (!(b.bitcoin.mediantime >= t)) out.push('bitcoin: the block\'s median time past is before drawAt')
  if (out.length) return out
  if (b.beacon !== await drawBeacon(b.draw, b.drand.randomness, b.ethereum.hash, b.bitcoin.hash)) return ['the beacon does not follow from the sources']
  if (canonicalize(b.drawn) !== canonicalize(await drawnFrom(drawPool(entries, b.draw), draw, b.beacon))) out.push('the stages it names are not the ones its beacon picks')
  return out
}

/** Every receipt published for a stage: its `tally` entry's, and its `proof` entries'. */
export const receiptsOf = (entries: LoggedEntry[], manifest: number): TallyReceipt[] => entries
  .filter((e) => (e.envelope.type === 'tally' || e.envelope.type === 'proof') && e.envelope.body['manifest'] === manifest)
  .flatMap((e) => (e.envelope.body['receipts'] ?? []) as TallyReceipt[])

/** Whether these are all the receipts a result needs (15.7, 22.4). */
export function hasAllReceipts(result: Pick<TallyBody, 'result' | 'reason'>, receipts: TallyReceipt[]): boolean {
  const n = (role: TallyReceipt['role']) => receipts.filter((r) => r.role === role).length
  return n('selection') === 1 && (result.reason === 'flood' || (n('aggregation') === 2 && n('publish') === 1))
}

export type StageProof = {
  manifest: number
  /**
   * `awaiting-draw`: its result is out and no draw has taken it yet; `passed-over`: a draw did, and didn't pick it; `due`: it is to be proven, by `dueBy`;
   * `missed`: that has passed; `published`: every receipt it needs is on the record (`checkReceipts` says whether they hold).
   */
  state: 'awaiting-draw' | 'passed-over' | 'due' | 'missed' | 'published'
  /** Why it is to be proven, or `null` if it isn't. */
  because: 'always' | 'drawn' | null
  /** Its draw's entry, once it has one, and when that draws. */
  draw?: { index: number; at: string }
  dueBy?: string
}
export type DrawChecks = {
  /** When an entry was first fixed in a public chain, from the record's anchors (section 7), or null. Without it, a note says it wasn't looked at. */
  anchoredAt?(index: number): Promise<string | null>
  now?: number
}

/** Every draw on the record, checked, and where each stage under the scheme stands. */
export async function checkDraws(entries: LoggedEntry[], o: DrawChecks = {}): Promise<{ stages: StageProof[]; problems: string[]; notes: string[] }> {
  const now = o.now ?? Date.now()
  const problems: string[] = [], notes: string[] = []
  const stages = ruled(entries)
  const placed = new Map<number, { index: number; at: string; picked: boolean | null }>()
  const results = new Map<number, DrawResultBody>()
  for (const { index, envelope } of entries) {
    if (envelope.type !== 'drawResult') continue
    const b = envelope.body as DrawResultBody
    if (results.has(b.draw)) { problems.push(`draw ${b.draw} has two results`); continue }
    if (b.draw >= index) problems.push(`draw ${b.draw}'s result comes before it`)
    problems.push(...(await checkDrawResult(entries, b)).map((p) => `draw ${b.draw}: ${p}`))
    results.set(b.draw, b)
  }
  for (const { index, envelope } of entries) {
    if (envelope.type !== 'draw') continue
    const d = envelope.body as DrawBody, at = Date.parse(d.drawAt), pool = drawPool(entries, index)
    const least = leastDraw(pool), result = results.get(index)
    if (d.count < least.count || d.percent < least.percent) problems.push(`draw ${index} takes fewer than its stages were promised before they opened`)
    if (o.anchoredAt) {
      const fixed = await o.anchoredAt(index)
      if (fixed === null ? now >= at : Date.parse(fixed) >= at) problems.push(`nothing in a public chain shows that draw ${index}'s stages were fixed before its randomness was known`)
    } else if (pool.length) notes.push(`not checked: that draw ${index}'s stages were fixed in a public chain before its randomness was known`)
    // the sources settle within hours; after a week something is being held back
    if (!result && now > at + 7 * DAY) problems.push(`draw ${index} has no result`)
    for (const s of pool) {
      if (at > Date.parse(s.closesAt) + DRAW_DAYS * DAY) problems.push(`stage ${s.manifest}'s draw came more than ${DRAW_DAYS} days after it closed`)
      placed.set(s.manifest, { index, at: d.drawAt, picked: result ? result.drawn.includes(s.manifest) : null })
    }
  }
  const iso = (ms: number) => new Date(ms).toISOString().replace('.000Z', 'Z')
  const out: StageProof[] = []
  for (const s of stages.values()) {
    const tally = entries.find((e) => e.envelope.type === 'tally' && e.envelope.body['manifest'] === s.manifest)?.envelope.body as TallyBody | undefined
    if (!tally) {
      if (now > Date.parse(s.closesAt) + DRAW_DAYS * DAY) problems.push(`stage ${s.manifest} has no result, ${DRAW_DAYS} days after it closed`)
      continue
    }
    const p = placed.get(s.manifest)
    const because: StageProof['because'] = s.rule.when === 'always' ? 'always' : p?.picked ? 'drawn' : null
    const dueBy = because && Date.parse(because === 'always' ? s.closesAt : p!.at) + PROOF_DAYS * DAY
    const base = { manifest: s.manifest, because, ...(p ? { draw: { index: p.index, at: p.at } } : {}), ...(dueBy ? { dueBy: iso(dueBy) } : {}) }
    if (hasAllReceipts(tally, receiptsOf(entries, s.manifest))) out.push({ ...base, state: 'published' })
    else if (dueBy) {
      const missed = now > dueBy
      if (missed) problems.push(`stage ${s.manifest} was to be proven by ${iso(dueBy)} and wasn't`)
      out.push({ ...base, state: missed ? 'missed' : 'due' })
    } else {
      if (!p && now > Date.parse(s.closesAt) + DRAW_DAYS * DAY) problems.push(`no draw has taken stage ${s.manifest}, ${DRAW_DAYS} days after it closed`)
      out.push({ ...base, state: p?.picked === false ? 'passed-over' : 'awaiting-draw' })
    }
  }
  return { stages: out, problems, notes }
}
