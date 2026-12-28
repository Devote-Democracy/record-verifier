// The receipts of whole records (SPEC.md 15.7, 15.12). tests/vectors/receipts-v1.jsonl.gz: records of made-up stages as A and B publish them. A
// receipt there is its journal, standing for a proof that holds: what is tried here is everything but the proof itself.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { gunzipSync } from 'node:zlib'
import { checkReceipts, journalBytes, sha256, toHex, type LoggedEntry, type ReceiptChecks, type TallyBody } from '../src/index.ts'

type Rec = { name: string; entries: LoggedEntry[]; beacons: Record<string, string>; witnessed: Record<string, string>; admissionKeys: { keyId: string; publicKey: string }[]; receipts: Record<string, string> }
const read = () => gunzipSync(readFileSync(new URL('./vectors/receipts-v1.jsonl.gz', import.meta.url))).toString().trim().split('\n').map((l) => JSON.parse(l) as Rec)
const named = (name: string) => read().find((r) => r.name === name)!
const ID = 'ab'.repeat(32) // the test's stand-in for the built programs' ids: what the vectors' entries name is replaced by it

const checks = (r: Rec): ReceiptChecks => ({
  async fetch(uri) { const x = r.receipts[uri]; if (x === undefined) throw new Error(`${uri}: 404`); return new TextEncoder().encode(x) },
  async open(statement, file) {
    if ((JSON.parse(new TextDecoder().decode(file)) as { statement: string }).statement !== statement) throw new Error('the receipt doesn\'t hold')
    return { journal: file, imageId: ID }
  },
  beacon: async (m) => r.beacons[m]!,
  delegation: { admissionKeys: r.admissionKeys, witnessedAt: async (i) => r.witnessed[i] ?? null },
})
const tally = (r: Rec, m: number) => r.entries.find((e) => e.envelope.type === 'tally' && e.envelope.body.manifest === m)!.envelope.body as TallyBody
const prepared = (name: string) => { const r = named(name); for (const e of r.entries) if (e.envelope.type === 'tally') for (const x of e.envelope.body.receipts) x.imageId = ID; return r }
/** Rewrites a receipt, and the entry's hash of it: what a dishonest prover with a proof that holds would have to do. */
async function rewrite(r: Rec, m: number, i: number, over: (j: Record<string, any>) => Record<string, unknown>) {
  const x = tally(r, m).receipts[i]!, j = JSON.parse(r.receipts[x.uri]!) as Record<string, any>
  const bytes = journalBytes({ ...j, ...over(j) } as never)
  r.receipts[x.uri] = new TextDecoder().decode(bytes)
  x.sha256 = toHex(await sha256(bytes))
}
const said = async (r: Rec, o: Partial<ReceiptChecks> = {}) => Object.fromEntries((await checkReceipts(r.entries, { ...checks(r), ...o })).map((x) => [x.manifest, x.problems.join('; ')]))

test('every published record\'s receipts show its results', async () => {
  const seen: Record<string, number[]> = {}
  const notes: string[] = []
  for (const { name } of read()) {
    const r = prepared(name)
    const out = await checkReceipts(r.entries, checks(r))
    assert.deepEqual(out.filter((x) => x.problems.length), [], name)
    seen[name] = out.map((x) => x.manifest)
    notes.push(...out.flatMap((x) => x.notes))
  }
  assert.deepEqual(seen, { 'two bills': [3, 5, 8, 11], flooded: [3], restated: [5], delegation: [3, 11, 25] })
  assert.match(notes.join(), /held it open/)
  assert.match(notes.join(), /wrote every account down again/)
})

test('one stage at a time reads the selections it goes on from, and no other stage\'s count', async () => {
  const r = prepared('two bills'), asked: string[] = []
  const c = checks(r)
  const out = await checkReceipts(r.entries, { ...c, manifests: [11], fetch: async (u) => { asked.push(u); return c.fetch(u) } })
  assert.deepEqual(out, [{ manifest: 11, problems: [], notes: ['A says it holds no matching half of 1 selected ballot(s), which were not counted'] }])
  assert.equal(asked.length, 4 + 3)
})

test('a receipt that is another file, another program\'s, missing, or doesn\'t hold', async () => {
  const at = 1 // A's aggregation
  let r = prepared('two bills'); tally(r, 3).receipts[at]!.sha256 = 'cd'.repeat(32)
  assert.match((await said(r))[3]!, /count: the file is not the one the entry names/)
  r = prepared('two bills'); tally(r, 3).receipts[at]!.imageId = 'cd'.repeat(32)
  assert.match((await said(r))[3]!, /names another program/)
  r = prepared('two bills'); delete r.receipts[tally(r, 3).receipts[at]!.uri]
  assert.match((await said(r))[3]!, /404/)
  r = prepared('two bills')
  assert.match((await said(r, { open: async () => { throw new Error('the receipt doesn\'t hold') } }))[3]!, /selection: the receipt doesn't hold; count: the receipt doesn't hold/)
  // a bill's later stage stands on the selection of the one before it, and the other bill's went on from it too
  r = prepared('two bills'); delete r.receipts[tally(r, 3).receipts[0]!.uri]
  const all = await said(r)
  assert.match(all[3]!, /404/)
  for (const m of [5, 8]) assert.match(all[m]!, /goes on from a state no earlier receipt left/)
})

test('proofs that hold and say something else than the record', async () => {
  const cases: [number, number, (j: Record<string, any>) => Record<string, unknown>, RegExp][] = [
    [3, 0, () => ({ csel: 'ab'.repeat(32) }), /selection: its csel/],
    [3, 0, (j) => ({ to: { ...j['to'], head: 'ab'.repeat(32) } }), /heads are not the record's/],
    [3, 1, (j) => ({ valid: j['valid'] - 1 }), /A's aggregation: it states something else/],
    [3, 1, () => ({ role: 'b' }), /one aggregation receipt from each of A and B/],
    [3, 2, (j) => ({ agg: { ...j['agg'], totals: 'ab'.repeat(32) } }), /B's aggregation: it states something else/],
    [3, 3, () => ({ result: 'ab'.repeat(32) }), /publish: it states something else/],
    [3, 1, (j) => ({ stages: { ...j['stages'], 5: j['stages'][3] } }), /counts ballots of 5, which this stage can't/],
    [8, 1, (j) => ({ stages: { ...j['stages'], 3: j['stages'][8] } }), /counts ballots of 3, which this stage can't/],
    [3, 1, (j) => ({ stages: { 3: { ...j['stages'][3], beacon: 'ab'.repeat(32) } } }), /A's aggregation/],
    [3, 1, () => ({ missing: 99 }), /more ballots missing than invalid/],
  ]
  for (const [m, i, over, why] of cases) {
    const r = prepared('two bills')
    await rewrite(r, m, i, over)
    assert.match((await said(r))[m]!, why)
  }
  // an aggregator's word that it holds no half of a ballot is told, not hidden
  const r = prepared('two bills')
  await rewrite(r, 3, 2, () => ({ missing: 1 }))
  const x = (await checkReceipts(r.entries, checks(r)))[0]!
  assert.deepEqual([x.problems, x.notes], [[], ['A', 'B'].map((n) => `${n} says it holds no matching half of 1 selected ballot(s), which were not counted`)])
})

test('the entry\'s receipts, beacon and stage must be there', async () => {
  let r = prepared('two bills'); tally(r, 3).receipts.push(tally(r, 3).receipts[0]!)
  assert.match((await said(r))[3]!, /2 selection receipts/)
  r = prepared('two bills'); tally(r, 3).receipts.splice(2, 1)
  assert.match((await said(r))[3]!, /one aggregation receipt from each/)
  r = prepared('two bills'); tally(r, 3).receipts.push(tally(r, 3).receipts[2]!)
  assert.match((await said(r))[3]!, /one aggregation receipt from each/)
  r = prepared('two bills'); r.beacons[3] = 'ab'.repeat(32)
  assert.match((await said(r))[3]!, /beacon is not the stage's/)
  r = prepared('two bills')
  const { beacon: _, ...fromTheLog } = checks(r)
  assert.match((await checkReceipts(r.entries, fromTheLog))[0]!.problems.join(), /stage 3 has no cutoff entry/)
  r = prepared('two bills'); r.entries = r.entries.filter((e) => !(e.envelope.type === 'received' && e.envelope.body.manifest === 3))
  assert.match((await said(r))[3]!, /no received entry/)
  // the published numbers themselves
  r = prepared('two bills'); tally(r, 3).totals = { aye: 3, no: 1, abstain: 0 }
  assert.match((await said(r))[3]!, /publish: it states something else/)
})

test('an instruction may come from another bill\'s delegation stage, but not from a plain one', async () => {
  const r = prepared('delegation')
  assert.deepEqual(Object.keys(JSON.parse(r.receipts[tally(r, 3).receipts[1]!.uri]!).stages), ['3', '11'])
  await rewrite(r, 3, 1, (j) => ({ stages: { 3: j['stages'][3], 25: j['stages'][11] } }))
  assert.match((await said(r))[3]!, /counts ballots of 25, which this stage can't/)
  const p = prepared('delegation')
  await rewrite(p, 25, 1, (j) => ({ stages: { ...j['stages'], 3: j['stages'][25] } }))
  assert.match((await said(p))[25]!, /counts ballots of 3, which this stage can't/)
})

test('standing instructions: the stances and when they were witnessed decide, so both are needed', async () => {
  const r = prepared('delegation')
  const { delegation: _, ...without } = checks(r)
  assert.match((await checkReceipts(r.entries, without))[0]!.problems.join(), /needs the admission keys/)
  assert.match((await said(r, { delegation: { ...checks(r).delegation!, witnessedAt: async () => null } }))[3]!, /its delegation is not the record's/)
  assert.match((await said(r, { delegation: { ...checks(r).delegation!, admissionKeys: [] } }))[3]!, /its delegation is not the record's/)
})
