import { concat, toHex } from './bytes.ts'
import { canonicalize, utf8 } from './canonical.ts'
import { sha256 } from './hash.ts'
import type { ReceivedBody } from './bound.ts'
import { stanceInForce, type DelegStage } from './deleg.ts'
import type { DisclosureParams, LeftOut, TablePlan, TallyBody, TallyResult, TallyScheme } from './tally.ts'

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
  /** The hash of its aggregate share, per table the proof covers: every one, or `totals` alone (22.4). */
  agg: Record<string, string>
  /** Only with `totals` alone: `leftHash` of the ballots valid in it and proved to fail in another table. */
  left?: string
}
export const leftHash = (left: LeftOut) => hashOf('proof-left', left)
/** B's publishing step: the published numbers are 15.6 applied to TA + TB. */
export type PublishJournal = {
  v: 1; statement: 'publish'; manifest: number; plan: string; disclosure: string; valid: number; invalid: number
  ta: Record<string, string>; tb: Record<string, string>; result: string
}

/** What a `selection` proof leaves the next ones to start from, or `null` at the start: the accounts, the bill's carried ballots, every label's standing instructions (`null` before there could be any), and the last registry head read. */
export type SelectionPoint = { accounts: string | null; bill: string | null; lanes: string | null; head: string }
/** A's selection: which ballots count in one stage, from the registry's log, and the tree over everything received. */
export type SelectionJournal = {
  v: 1; statement: 'selection'; manifest: number; bill: string; stage: number
  /** The stage's opening and closing hours, as whole hours since 1970. */
  opens: number; closes: number
  /** Hours the stage stayed open past `closes`, because the registry was down in it. */
  held: number
  beacon: string; result: 'counted' | 'none'; csel?: string; count?: number
  received: { root: string; shardBits: number; leafCount: number }
  /** A `standing-v1` stage's: its delegation tree, and the hash of what the record says decides its instructions. */
  delegations?: { root: string; shardBits: number; leafCount: number }; delegation?: string
  from: SelectionPoint; to: SelectionPoint
  /** The hour of the registry's restatement (15.14), for a proof that takes its accounts from it: `from` has only the head it came to it from. */
  restated?: number
  /** The hash of the list of published registry heads after `from.head`, up to `to.head`. */
  heads: string
}

export const journalBytes = (j: SelectionJournal | AggregationJournal | PublishJournal): Uint8Array => utf8(canonicalize(j))

/**
 * The journals a counted stage's receipts must have. `stages` gives the beacon and tally scheme of the stage and of each earlier
 * stage whose ballots it counts, from their own entries. `missing` is each aggregator's own number, read from its journal: show it, since anything but 0 means that
 * aggregator left ballots out by its own word. `left` is for proofs that cover `totals` alone (22.4): `leftHash`, or what both journals say it is.
 */
export async function expectedJournals(plan: TablePlan, disclosure: DisclosureParams, body: TallyBody, stages: AggregationJournal['stages'], missing: { a: number; b: number }, left?: string) {
  const { commitments: c, valid, invalid } = body
  if (!c || valid === undefined || invalid === undefined) throw new RangeError('only a counted or below-k stage has these receipts')
  for (const m of [missing.a, missing.b]) if (!Number.isSafeInteger(m) || m < 0 || m > invalid) throw new RangeError('more ballots missing than invalid')
  const planH = await planHash(plan)
  const covered = (agg: Record<string, string>) => (left === undefined ? { agg } : { agg: { [plan.tables[0]!.id]: agg[plan.tables[0]!.id]! }, left })
  const aggregation = (role: 'a' | 'b'): AggregationJournal => ({
    v: 1, statement: 'aggregation', role, manifest: body.manifest, plan: planH, stages, csel: c.csel, count: valid + invalid, valid, missing: missing[role],
    own: role === 'a' ? c.verifyA : c.verifyB, other: role === 'a' ? c.verifyB : c.verifyA, ...covered(role === 'a' ? c.ta : c.tb),
  })
  const publish: PublishJournal = {
    v: 1, statement: 'publish', manifest: body.manifest, plan: planH, disclosure: await disclosureHash(disclosure), valid, invalid, ta: c.ta, tb: c.tb, result: await resultHash(body),
  }
  return { a: aggregation('a'), b: aggregation('b'), publish }
}

const HOUR = 3_600_000
export const GENESIS_HEAD = '0'.repeat(64)
export const headsHash = (heads: string[]) => hashOf('proof-heads', heads)

/** What the record says of a `standing-v1` stage that its instructions are decided by (17.1, 17.2, 17.4). */
export type DelegationFacts = {
  topics: string[]; choices: string[]; planKey: string; stanceLockAt: string
  /** The choice of every collective with a stance in force on it. */
  stances: Record<string, string>
  /** The `standing-v1` stages that close no later than it does, in the record's order. */
  carriers: number[]
}
export const delegationHash = (d: DelegationFacts) => hashOf('proof-delegation', { carriers: d.carriers, choices: d.choices, planKey: d.planKey, stanceLockAt: d.stanceLockAt, stances: d.stances, topics: d.topics })
/** Those facts, from every `standing-v1` stage on the record, in its order, and the counting stances (`countingStances`). */
export function delegationFacts(
  index: number, stages: (DelegStage & { topics: string[]; planKey: string; closesAt: string })[], counting: Map<number, Map<string, { choice: string; carry: boolean }>>,
): DelegationFacts {
  const s = stages.find((x) => x.index === index)
  if (!s) throw new RangeError(`stage ${index} is not a delegation stage`)
  const collectives = new Set([...counting.values()].flatMap((m) => [...m.keys()]))
  const stances = Object.fromEntries([...collectives].map((c) => [c, stanceInForce(counting, stages, c, index)]).filter((x): x is [string, string] => x[1] !== null))
  return {
    topics: s.topics, choices: s.choices, planKey: s.planKey, stanceLockAt: s.stanceLockAt, stances,
    carriers: stages.filter((x) => Date.parse(x.closesAt) <= Date.parse(s.closesAt)).map((x) => x.index).sort((a, b) => a - b),
  }
}

/** What the record says of a stage whose `selection` receipt is being read. `stage` is its place among its bill's manifests. */
export type SelectionFacts = {
  manifest: number; bill: string; stage: number; opensAt: string; closesAt: string
  /** A `standing-v1` stage's `received.delegations`, and what decides its instructions. */
  standing?: { delegations: Omit<ReceivedBody, 'manifest'>; facts: DelegationFacts }
  /** When the first `standing-v1` stage on the record opened (`opensAt`), or `null` if it has none. */
  standingSince: string | null
  received: Pick<ReceivedBody, 'root' | 'shardBits' | 'leafCount'>; tally: Pick<TallyBody, 'result' | 'reason' | 'valid' | 'invalid' | 'beacon' | 'commitments'>
}

/** The proof starts at a restatement from after the first stage that takes instructions opened: that nobody had given one by then is A's word. */
export const earlyInstructions = (j: SelectionJournal, standingSince: string | null): boolean =>
  j.restated !== undefined && standingSince !== null && Date.parse(standingSince) / HOUR <= j.restated

/**
 * Reads a `selection` receipt's journal against the record: the stage, its beacon, its `received` root, what was counted, and that
 * the registry's log it read is the one the record's `registry` entries fix. `heads` are those entries' heads, in the record's order. `earlier` are the
 * journals of stages already checked: a proof that doesn't start at the log's start, or at its restatement, must go on from one of them, and a
 * bill's later stage from the proof of the stage before it. Where one starts at a restatement (`restated`), its accounts are the registry's word: say so; and if a stage took instructions by then, that none
 * had been given is A's (`earlyInstructions`). `held` isn't in the record: show it if it isn't 0.
 */
export async function checkSelection(journal: Uint8Array, facts: SelectionFacts, heads: string[], earlier: SelectionJournal[]): Promise<{ journal: SelectionJournal | null; problems: string[] }> {
  let j: SelectionJournal
  try { j = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(journal)) as SelectionJournal } catch { return { journal: null, problems: ['the journal is not JSON'] } }
  const point = (p: unknown): p is SelectionPoint => {
    const x = p as SelectionPoint
    const hash = (h: unknown) => typeof h === 'string' && /^[0-9a-f]{64}$/.test(h)
    return typeof p === 'object' && p !== null && hash(x.head) && [x.bill, x.lanes].every((h) => h === null || (hash(h) && x.accounts !== null)) && (x.accounts === null || hash(x.accounts))
  }
  if (typeof j !== 'object' || j === null || !point(j.from) || !point(j.to) || j.to.accounts === null || j.to.bill === null || !Number.isSafeInteger(j.held) || j.held < 0 || (j.restated !== undefined && !(Number.isSafeInteger(j.restated) && j.from.accounts === null))) {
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
    if ((j.from.head === GENESIS_HEAD) !== (j.restated === undefined)) problems.push('it starts from nothing in the middle of the registry\'s log')
    if (j.restated !== undefined) {
      if (hour(facts.opensAt) < j.restated) problems.push('the stage opened before the restatement it starts at')
    }
    // a second place to start would be a second chance to say what the accounts are
    if (earlier.some((e) => e.from.accounts === null && e.from.head !== j.from.head)) problems.push('it starts at another place in the registry\'s log than an earlier receipt')
    if (facts.stage !== 1) problems.push('a bill\'s later stage must go on from the stage before it')
  } else {
    const before = earlier.filter((e) => e.to.accounts === j.from.accounts && e.to.lanes === j.from.lanes)
    if (!before.length) problems.push('it goes on from a state no earlier receipt left')
    else if (facts.stage === 1 ? j.from.bill !== null : !before.some((e) => e.bill === facts.bill && e.stage === facts.stage - 1 && e.to.bill === j.from.bill)) {
      problems.push('it does not go on from the bill\'s stage before it')
    }
  }
  // instructions apply until they are replaced, so every proof reads them from the first stage that takes them on
  if (j.to.lanes === null && (facts.standing || (facts.standingSince !== null && hour(facts.standingSince) <= hour(facts.closesAt) + j.held))) {
    problems.push('it leaves out the standing instructions')
  }
  const { root, shardBits, leafCount } = facts.received
  const tree = facts.standing?.delegations
  const expected: SelectionJournal = {
    v: 1, statement: 'selection', manifest: facts.manifest, bill: facts.bill, stage: facts.stage, opens: hour(facts.opensAt), closes: hour(facts.closesAt), held: j.held,
    beacon, result: flood ? 'none' : 'counted', ...(flood ? {} : { csel: commitments?.csel ?? '', count: (valid ?? NaN) + (invalid ?? NaN) }),
    received: { root, shardBits, leafCount },
    ...(facts.standing && tree ? { delegations: { root: tree.root, shardBits: tree.shardBits, leafCount: tree.leafCount }, delegation: await delegationHash(facts.standing.facts) } : {}),
    from: j.from, to: j.to, ...(j.restated === undefined ? {} : { restated: j.restated }), heads: await headsHash(heads.slice(first, last + 1)),
  }
  for (const k of new Set([...Object.keys(expected), ...Object.keys(j)]) as Set<keyof SelectionJournal>) {
    const [a, b] = [expected[k], j[k]]
    if (a === undefined || b === undefined || Number.isNaN(a) || canonicalize(a) !== canonicalize(b)) problems.push(`its ${k} is not the record's`)
  }
  if (!problems.length && toHex(journal) !== toHex(journalBytes(expected))) problems.push('the journal is not canonical')
  return { journal: problems.length ? null : j, problems }
}
