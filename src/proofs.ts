import { concat, toHex } from './bytes.ts'
import { canonicalize, utf8 } from './canonical.ts'
import { sha256 } from './hash.ts'
import type { ReceivedBody } from './bound.ts'
import type { DisclosureParams, TablePlan, TallyBody, TallyResult, TallyScheme } from './tally.ts'

/**
 * SPEC.md 15.12: what the count's receipts say. Each proof program (`proof/`, in Rust) ends by writing one canonical JSON
 * object, its journal, and a receipt proves that the program with that image id wrote exactly those bytes. Everything in a
 * journal but `missing` is public already, so a checker builds the journal it expects from the record and compares bytes.
 */

const domain = (name: string) => concat(utf8(`devote-record/${name}/v1`), new Uint8Array([0x00]))
const hashOf = async (name: string, value: unknown) => toHex(await sha256(concat(domain(name), utf8(canonicalize(value)))))

/** What the programs take the table plan as: its hash, over exactly these three members of the manifest. */
export const planHash = (plan: TablePlan) => hashOf('proof-plan', { choices: plan.choices, tableFields: plan.tableFields, tables: plan.tables })
export const disclosureHash = (p: DisclosureParams) => hashOf('proof-disclosure', { k: p.k, l: p.l, maxWithheldShare: p.maxWithheldShare, minChoiceSupport: p.minChoiceSupport })
/** The published numbers: a `tally` body's members that come out of 15.6, and nothing else of it. */
export const resultHash = (r: TallyResult) => {
  const { result, reason, valid, invalid, totals, tables, disclosureReport, marginals } = r
  return hashOf('proof-result', Object.fromEntries(Object.entries({ result, reason, valid, invalid, totals, tables, disclosureReport, marginals }).filter(([, v]) => v !== undefined)))
}

/** One aggregator's half of the count: its checks of every selected ballot, and its sum over the valid ones. */
export type AggregationJournal = {
  v: 1; statement: 'aggregation'; role: 'a' | 'b'; manifest: number; plan: string
  /** The beacon and the tally scheme of the stage and of every stage a selected ballot was cast in, by manifest leaf index. */
  stages: Record<string, { beacon: string; tally: TallyScheme }>
  csel: string; count: number; valid: number
  /** Selected ballots this aggregator says it holds no matching half of. It is the prover's word: a proof can't show an absence. */
  missing: number
  /** The hashes of its own verifier list and of the other aggregator's. */
  own: string; other: string
  /** The hash of its aggregate share, per table. */
  agg: Record<string, string>
}
/** B's publishing step: the published numbers are 15.6 applied to TA + TB. */
export type PublishJournal = {
  v: 1; statement: 'publish'; manifest: number; plan: string; disclosure: string; valid: number; invalid: number
  ta: Record<string, string>; tb: Record<string, string>; result: string
}

/** What a `selection` proof leaves the next ones to start from, or `null` at the start: the accounts, the bill's carried ballots, and the last registry head read. */
export type SelectionPoint = { accounts: string | null; bill: string | null; head: string }
/** A's selection: which ballots count in one stage, from the registry's log, and the tree over everything received. */
export type SelectionJournal = {
  v: 1; statement: 'selection'; manifest: number; bill: string; stage: number
  /** The stage's opening and closing hours, as whole hours since 1970. */
  opens: number; closes: number
  /** Hours the stage stayed open past `closes`, because the registry was down in it. */
  held: number
  beacon: string; result: 'counted' | 'none'; csel?: string; count?: number
  received: { root: string; shardBits: number; leafCount: number }
  from: SelectionPoint; to: SelectionPoint
  /** The hash of the list of published registry heads after `from.head`, up to `to.head`. */
  heads: string
}

export const journalBytes = (j: SelectionJournal | AggregationJournal | PublishJournal): Uint8Array => utf8(canonicalize(j))

/**
 * The journals a counted stage's receipts must have. `stages` gives the beacon and tally scheme of the stage and of each earlier
 * stage whose ballots it counts, from their own entries. `missing` is each aggregator's own number, read from its journal: show it, since anything but 0 means that
 * aggregator left ballots out by its own word.
 */
export async function expectedJournals(plan: TablePlan, disclosure: DisclosureParams, body: TallyBody, stages: AggregationJournal['stages'], missing: { a: number; b: number }) {
  const { commitments: c, valid, invalid } = body
  if (!c || valid === undefined || invalid === undefined) throw new RangeError('only a counted or below-k stage has these receipts')
  for (const m of [missing.a, missing.b]) if (!Number.isSafeInteger(m) || m < 0 || m > invalid) throw new RangeError('more ballots missing than invalid')
  const planH = await planHash(plan)
  const aggregation = (role: 'a' | 'b'): AggregationJournal => ({
    v: 1, statement: 'aggregation', role, manifest: body.manifest, plan: planH, stages, csel: c.csel, count: valid + invalid, valid, missing: missing[role],
    own: role === 'a' ? c.verifyA : c.verifyB, other: role === 'a' ? c.verifyB : c.verifyA, agg: role === 'a' ? c.ta : c.tb,
  })
  const publish: PublishJournal = {
    v: 1, statement: 'publish', manifest: body.manifest, plan: planH, disclosure: await disclosureHash(disclosure), valid, invalid, ta: c.ta, tb: c.tb, result: await resultHash(body),
  }
  return { a: aggregation('a'), b: aggregation('b'), publish }
}

const HOUR = 3_600_000
export const GENESIS_HEAD = '0'.repeat(64)
export const headsHash = (heads: string[]) => hashOf('proof-heads', heads)

/** What the record says of a stage whose `selection` receipt is being read. `stage` is its place among its bill's manifests. */
export type SelectionFacts = {
  manifest: number; bill: string; stage: number; opensAt: string; closesAt: string
  received: Pick<ReceivedBody, 'root' | 'shardBits' | 'leafCount'>; tally: Pick<TallyBody, 'result' | 'reason' | 'valid' | 'invalid' | 'beacon' | 'commitments'>
}

/**
 * Reads a `selection` receipt's journal against the record: the stage, its beacon, its `received` root, what was counted, and that
 * the registry's log it read is the one the record's `registry` entries fix. `heads` are those entries' heads, in the record's order. `earlier` are the
 * journals of stages already checked: a proof that doesn't start at the log's start must go on from one of them, and a
 * bill's later stage from the proof of the stage before it. `held` isn't in the record: show it if it isn't 0.
 */
export async function checkSelection(journal: Uint8Array, facts: SelectionFacts, heads: string[], earlier: SelectionJournal[]): Promise<{ journal: SelectionJournal | null; problems: string[] }> {
  let j: SelectionJournal
  try { j = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(journal)) as SelectionJournal } catch { return { journal: null, problems: ['the journal is not JSON'] } }
  const point = (p: unknown): p is SelectionPoint => {
    const x = p as SelectionPoint
    const hash = (h: unknown) => typeof h === 'string' && /^[0-9a-f]{64}$/.test(h)
    return typeof p === 'object' && p !== null && hash(x.head) && (x.accounts === null ? x.bill === null : hash(x.accounts) && (x.bill === null || hash(x.bill)))
  }
  if (typeof j !== 'object' || j === null || !point(j.from) || !point(j.to) || j.to.accounts === null || j.to.bill === null || !Number.isSafeInteger(j.held) || j.held < 0) {
    return { journal: null, problems: ['the journal is not a selection\'s'] }
  }
  const { result, reason, valid, invalid, beacon, commitments } = facts.tally
  const flood = result === 'none' && reason === 'flood'
  const hour = (t: string) => Date.parse(t) / HOUR
  const problems: string[] = []

  // the heads it read are the record's, one after the other
  const first = j.from.head === GENESIS_HEAD ? 0 : heads.indexOf(j.from.head) + 1
  const last = heads.indexOf(j.to.head)
  if ((first === 0 && j.from.head !== GENESIS_HEAD) || last < first) problems.push('it read a registry log whose heads are not the record\'s')
  // where it starts
  if (j.from.accounts === null) {
    if (j.from.head !== GENESIS_HEAD) problems.push('it starts from nothing in the middle of the registry\'s log')
    if (facts.stage !== 1) problems.push('a bill\'s later stage must go on from the stage before it')
  } else {
    const before = earlier.filter((e) => e.to.accounts === j.from.accounts)
    if (!before.length) problems.push('it goes on from a state no earlier receipt left')
    else if (facts.stage === 1 ? j.from.bill !== null : !before.some((e) => e.bill === facts.bill && e.stage === facts.stage - 1 && e.to.bill === j.from.bill)) {
      problems.push('it does not go on from the bill\'s stage before it')
    }
  }
  const { root, shardBits, leafCount } = facts.received
  const expected: SelectionJournal = {
    v: 1, statement: 'selection', manifest: facts.manifest, bill: facts.bill, stage: facts.stage, opens: hour(facts.opensAt), closes: hour(facts.closesAt), held: j.held,
    beacon, result: flood ? 'none' : 'counted', ...(flood ? {} : { csel: commitments?.csel ?? '', count: (valid ?? NaN) + (invalid ?? NaN) }),
    received: { root, shardBits, leafCount }, from: j.from, to: j.to, heads: await headsHash(heads.slice(first, last + 1)),
  }
  for (const k of new Set([...Object.keys(expected), ...Object.keys(j)]) as Set<keyof SelectionJournal>) {
    const [a, b] = [expected[k], j[k]]
    if (a === undefined || b === undefined || Number.isNaN(a) || canonicalize(a) !== canonicalize(b)) problems.push(`its ${k} is not the record's`)
  }
  if (!problems.length && toHex(journal) !== toHex(journalBytes(expected))) problems.push('the journal is not canonical')
  return { journal: problems.length ? null : j, problems }
}
