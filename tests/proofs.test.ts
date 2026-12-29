// The count's proof statements (SPEC.md 15.12): the journals a checker expects, over a scripted stage with bad phones, a carried
// ballot and a missing half. The stage and its journals are the vectors the Rust programs in proof/ are tested against.
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync } from 'node:fs'
import { test } from 'node:test'
import { ballotDigest } from '../src/bound.ts'
import { concat, toHex } from '../src/bytes.ts'
import { canonicalize } from '../src/canonical.ts'
import { add, decodeVec, encodeVec, ENCODED_SIZE } from '../src/prio3/field.ts'
import { expectedJournals, journalBytes, leftHash, resultHash } from '../src/proofs.ts'
import {
  aggShareHash, checkHalf, finishRole, publishTally, shardBallot, shareHash, tableCtx, tableVdaf, cselHash, partTables, verifierList,
  type DisclosureParams, type HalfTable, type Selected, type TablePlan, type TallyBody, type TallyScheme,
} from '../src/tally.ts'

const M0 = 3, M = 7
/** The stage has the newer hash, and the earlier one its carried ballots were cast in the older. */
const TALLY: Record<number, TallyScheme> = { [M0]: 'prio3-bound-v1', [M]: 'prio3-bound-sha256-v1' }
const plan: TablePlan = {
  tally: TALLY[M]!,
  choices: ['aye', 'no', 'abstain'],
  tableFields: { area: [
    { level: 'constituency', values: ['C1', 'C2', 'C3', 'C4', 'C5', 'C6'], parents: [0, 0, 0, 1, 1, 1] },
    { level: 'region', values: ['R1', 'R2'], parents: [0, 0] },
    { level: 'nation', values: ['N1'] },
  ] },
  tables: [{ id: 'totals', fields: [] }, { id: 'area', fields: ['area'] }],
}
const BEACON: Record<number, Uint8Array> = { [M0]: new Uint8Array(32).fill(0xb0), [M]: new Uint8Array(32).fill(0xb1) }
type Half = Record<string, HalfTable>
type Cast = { stage: number; commitments: Record<string, Record<string, string>>; ballot: string; a: Half; b: Half }

let seeds = 0
const seed = () => { const s = new Uint8Array(32).fill(0x11); s[0] = ++seeds; return s }
async function seal(stage: number, commitments: Cast['commitments'], a: Half, b: Half): Promise<Cast> {
  const shares: Record<string, string> = {}
  for (const t of Object.keys(a)) shares[t] = toHex(concat(await shareHash('a', a[t]!.nonce, a[t]!.publicShare, a[t]!.inputShare), await shareHash('b', b[t]!.nonce, b[t]!.publicShare, b[t]!.inputShare)))
  const c = { ...commitments, shares }
  return { stage, commitments: c, ballot: await ballotDigest(c), a, b }
}
async function cast(stage: number, choice: string, area?: string): Promise<Cast> {
  const s = await shardBallot({ ...plan, tally: TALLY[stage]! }, stage, seed(), choice, { choice: { value: choice }, ...(area ? { area: { constituency: area } } : {}) })
  const half = (r: 'a' | 'b') => Object.fromEntries(Object.entries(s.tables).map(([t, x]) => [t, { nonce: x.nonce, publicShare: x.publicShare, inputShare: x[r] }]))
  return seal(stage, { choice: { value: 'c0'.repeat(32) } }, half('a'), half('b'))
}
/** Another stage's or measurement's shares for one table: a phone that controls everything it sends. */
async function change(c: Cast, t: string, f: (h: { a: HalfTable; b: HalfTable }) => void): Promise<Cast> {
  const a = structuredClone(c.a), b = structuredClone(c.b)
  f({ a: a[t]!, b: b[t]! })
  return seal(c.stage, { choice: c.commitments.choice! }, a, b)
}

async function stage() {
  seeds = 0
  const good: Cast[] = []
  for (const [choice, area, n, st] of [['aye', 'C1', 4, M], ['no', 'C1', 3, M], ['aye', 'C5', 1, M], ['no', undefined, 1, M], ['abstain', 'C4', 2, M0]] as const) {
    for (let i = 0; i < n; i++) good.push(await cast(st, choice, area))
  }
  const vdaf = tableVdaf(plan, 'area')
  const bad = {
    // a second vote added to a bucket: the proof check fails
    twice: await change(await cast(M, 'aye', 'C2'), 'area', ({ a }) => {
      const n = vdaf.flp.MEAS_LEN * ENCODED_SIZE
      const meas = decodeVec(a.inputShare.subarray(0, n))
      meas[1] = add(meas[1]!, 1n)
      a.inputShare = concat(encodeVec(meas), a.inputShare.subarray(n))
    }),
    // a wrong joint randomness part, in both public shares: one aggregator's own check alone would not see it
    part: await change(await cast(M, 'no', 'C2'), 'totals', ({ a, b }) => { a.publicShare = a.publicShare.slice(); a.publicShare[40]! ^= 1; b.publicShare = a.publicShare }),
    // a share that isn't field elements: A's entry is 0x00, provably
    field: await change(await cast(M, 'no', 'C3'), 'area', ({ a }) => { a.inputShare = a.inputShare.slice(); a.inputShare.fill(0xff, 0, 16) }),
    // cast for stage 3 but claimed for 7: its context is another stage's
    other: { ...(await cast(M0, 'no', 'C3')), stage: M },
  }
  // B never got this one's half: it can only say so. The next one's is a byte short, which its hash proves was the phone's doing
  const lost = await cast(M, 'aye', 'C6')
  const short = await change(await cast(M, 'aye', 'C6'), 'totals', ({ b }) => { b.inputShare = b.inputShare.slice(0, 63) })
  const all = [...good, ...Object.values(bad), lost, short]
  const sel = async (r: 'a' | 'b'): Promise<Selected[]> => Promise.all(all.map(async (c) => {
    const half = r === 'b' && c === lost ? null : c[r]
    return { stage: c.stage, ballot: c.ballot, half: half && (await checkHalf(plan, r, c.commitments.shares, half)) ? half : null }
  }))
  const stages = (s: number) => ({ beacon: BEACON[s]!, tally: TALLY[s]! })
  const A = await verifierList(plan, 'a', await sel('a'), stages), B = await verifierList(plan, 'b', await sel('b'), stages)
  const fa = finishRole(plan, 'a', A, B.list), fb = finishRole(plan, 'b', B, A.list)
  assert.deepEqual([fa.valid, fa.left], [fb.valid, fb.left])
  // of the bad ones, only the second vote passes in the totals: both aggregators name it, and the table it fails in
  assert.deepEqual(fa.left, [[A.order.findIndex((x) => x.ballot === bad.twice.ballot), 'area']])
  const valid = fa.valid.filter(Boolean).length, invalid = all.length - valid
  assert.deepEqual([valid, invalid], [good.length, 6])
  const hashes = async (r: 'a' | 'b', agg: typeof fa.agg) => Object.fromEntries(await Promise.all(plan.tables.map(async ({ id }) => [id, await aggShareHash(plan, r, id, agg[id]!)] as const)))
  const commitments = { csel: await cselHash(all), verifyA: A.listHash, verifyB: B.listHash, ta: await hashes('a', fa.agg), tb: await hashes('b', fb.agg) }
  return { all, lost, A, B, fa, fb, valid, invalid, commitments }
}

const STAGES = Object.fromEntries([M, M0].map((s) => [String(s), { beacon: toHex(BEACON[s]!), tally: TALLY[s]! }]))
const bodyOf = ({ choices, tableFields, tables }: TablePlan) => ({ choices, tableFields, tables })
const DISCLOSURES: DisclosureParams[] = [
  { k: 3, l: 2, minChoiceSupport: 1, maxWithheldShare: 0.1 },
  { k: 3, l: 2, minChoiceSupport: 1, maxWithheldShare: 1 },
  { k: 1, l: 1, minChoiceSupport: 1, maxWithheldShare: 0.25 },
  { k: 100, l: 2, minChoiceSupport: 10, maxWithheldShare: 0.1 },
]

async function vectors() {
  const s = await stage()
  const wire = (h: Half) => Object.fromEntries(Object.entries(h).map(([t, x]) => [t, { nonce: toHex(x.nonce), publicShare: toHex(x.publicShare), inputShare: toHex(x.inputShare) }]))
  const enc = (agg: typeof s.fa.agg) => Object.fromEntries(plan.tables.map(({ id }) => [id, toHex(tableVdaf(plan, id).encodeAggShare(agg[id]!))]))
  const publish = []
  let aggregation, part
  for (const p of DISCLOSURES) {
    const result = publishTally(plan, p, s, s.fa.agg, s.fb.agg)
    const body: TallyBody = { ...result, manifest: M, scheme: plan.tally, beacon: toHex(BEACON[M]!), commitments: s.commitments, receipts: [] }
    const j = await expectedJournals(plan, p, body, STAGES, { a: 0, b: 1 })
    publish.push({ disclosure: p, result: canonicalize(result), journal: new TextDecoder().decode(journalBytes(j.publish)) })
    aggregation = { a: new TextDecoder().decode(journalBytes(j.a)), b: new TextDecoder().decode(journalBytes(j.b)) }
    const few = await expectedJournals(plan, p, body, STAGES, { a: 0, b: 1 }, await leftHash(s.fa.left))
    assert.deepEqual(few.publish, j.publish) // it is of every table either way
    part = {
      left: s.fa.left, give: { a: partTables(plan, s.A, s.fa.left), b: partTables(plan, s.B, s.fb.left) },
      a: new TextDecoder().decode(journalBytes(few.a)), b: new TextDecoder().decode(journalBytes(few.b)),
    }
  }
  return {
    note: 'The count\'s proof statements (SPEC.md 15.12). Written by tests/proofs.test.ts (WRITE_VECTORS=1); read by proof/ in Rust.',
    manifest: M, plan: canonicalize(bodyOf(plan)), stages: STAGES,
    ballots: s.all.map((c) => ({ stage: c.stage, ballot: c.ballot, commitments: canonicalize(c.commitments), a: wire(c.a), b: c === s.lost ? null : wire(c.b) })),
    lists: { a: toHex(s.A.list), b: toHex(s.B.list) }, valid: s.valid, invalid: s.invalid,
    ta: enc(s.fa.agg), tb: enc(s.fb.agg), aggregation, part, publish,
  }
}

test('vectors: the scripted stage gives the published journals', async () => {
  const file = new URL('./vectors/proofs-v1.json', import.meta.url)
  const v = await vectors()
  if (process.env.WRITE_VECTORS) writeFileSync(file, JSON.stringify(v, null, 1) + '\n')
  assert.deepEqual(v, JSON.parse(readFileSync(file, 'utf8')))
  // each rule of 15.6 shows somewhere in them
  const [first, pooled, all, below] = v.publish.map((p) => JSON.parse(p.result))
  assert.ok(first.tables[0].level !== 'constituency' && pooled.tables[0].withheld && !all.tables[0].withheld)
  assert.equal(below.reason, 'below-k')
})

test('a journal is the stage\'s own: any other number, table, beacon or list gives other bytes', async () => {
  const s = await stage()
  const p = DISCLOSURES[0]!
  const body: TallyBody = { ...publishTally(plan, p, s, s.fa.agg, s.fb.agg), manifest: M, scheme: plan.tally, beacon: toHex(BEACON[M]!), commitments: s.commitments, receipts: [] }
  const bytes = async (b: TallyBody, q = p, pl = plan, m = { a: 0, b: 1 }) => {
    const j = await expectedJournals(pl, q, b, STAGES, m)
    return [j.a, j.b, j.publish].map((x) => new TextDecoder().decode(journalBytes(x)))
  }
  const [a, b, pub] = await bytes(body)
  const altered = structuredClone(body)
  altered.totals!.aye! += 1
  assert.notEqual(await resultHash(altered), await resultHash(body))
  assert.deepEqual((await bytes(altered)).slice(0, 2), [a, b])
  assert.notEqual((await bytes(altered))[2], pub)
  assert.notEqual((await bytes(body, { ...p, k: 4 }))[2], pub)
  assert.notEqual((await bytes(body, p, { ...plan, choices: ['no', 'aye', 'abstain'] }))[0], a)
  // the receipts and the scheme aren't numbers: they don't change the result
  assert.equal(await resultHash({ ...body, receipts: [{ role: 'publish', imageId: '', uri: '', sha256: '' }] } as TallyBody), await resultHash(body))
  await assert.rejects(bytes(body, p, plan, { a: 0, b: 7 }), /more ballots missing/)
  await assert.rejects(expectedJournals(plan, p, { ...body, commitments: undefined } as TallyBody, STAGES, { a: 0, b: 0 }), /only a counted/)
})
