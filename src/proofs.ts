import { concat, toHex } from './bytes.ts'
import { canonicalize, utf8 } from './canonical.ts'
import { sha256 } from './hash.ts'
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

export const journalBytes = (j: AggregationJournal | PublishJournal): Uint8Array => utf8(canonicalize(j))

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
