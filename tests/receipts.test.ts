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
  witnessedAt: async (i) => r.witnessed[i] ?? null,
})
const tally = (r: Rec, m: number) => r.entries.find((e) => e.envelope.type === 'tally' && e.envelope.body.manifest === m)!.envelope.body as TallyBody
const prepared = (name: string) => { const r = named(name); for (const e of r.entries) if (e.envelope.type === 'tally' || e.envelope.type === 'proof') for (const x of e.envelope.body.receipts) x.imageId = ID; return r }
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
    const out = await checkReceipts(r.entries, { ...checks(r), ...soon(r) })
    assert.deepEqual(out.filter((x) => !x.proven).map((x) => x.manifest), name === 'proofs by draw' ? [3, 9] : [], name)
    assert.deepEqual(out.filter((x) => x.problems.length), [], name)
    seen[name] = out.map((x) => x.manifest)
    notes.push(...out.flatMap((x) => x.notes))
  }
  assert.deepEqual(seen, { 'two bills': [3, 5, 8, 11], flooded: [3], restated: [5], delegation: [3, 11, 25], 'proofs by draw': [3, 5, 8, 9], 'switched late': [25],
    // nobody registered: a stage alone, one before somebody registers, and one that takes instructions
    'empty-0': [3], 'empty-then-one': [3, 5], 'delegation-empty': [11],
  })
  assert.match(notes.join(), /held it open/)
  assert.match(notes.join(), /its totals are proven; how its breakdowns split them is the machines' word/)
  assert.match(notes.join(), /wrote every account down again/)
  assert.match(notes.join(), /votes could already be given to collectives by then: that nobody had is the word of the counting machine's code/)
})

test('one stage at a time reads the selections it goes on from, and no other stage\'s count', async () => {
  const r = prepared('two bills'), asked: string[] = []
  const c = checks(r)
  const out = await checkReceipts(r.entries, { ...c, manifests: [11], fetch: async (u) => { asked.push(u); return c.fetch(u) } })
  assert.deepEqual(out, [{ manifest: 11, problems: [], notes: ['A says it holds no matching half of 1 selected ballot(s), which were not counted'], proven: true }])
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
  const { witnessedAt: _, ...without } = checks(r)
  assert.match((await checkReceipts(r.entries, without))[0]!.problems.join(), /needs the times entries were witnessed/)
  assert.match((await said(r, { witnessedAt: async () => null }))[3]!, /its delegation is not the record's/)
  for (const e of r.entries) if (e.envelope.type === 'manifest') e.envelope.body.collectiveKeys = [{ keyId: 'adm-2', publicKey: 'A'.repeat(43) }]
  assert.match((await said(r))[3]!, /its delegation is not the record's/, 'a collective its keys don\'t admit')
})

/** The record as `proof-draw-v1` stages would leave it: results first, and their receipts in entries of their own. */
function later(r: Rec, rule: unknown = { when: 'always' }): Rec {
  let next = Math.max(...r.entries.map((e) => e.index)) + 1
  for (const e of [...r.entries]) {
    if (e.envelope.type === 'manifest') { e.envelope.schemes = { ...e.envelope.schemes, proof: 'proof-draw-v1' }; e.envelope.body.proof = rule }
    if (e.envelope.type !== 'tally') continue
    r.entries.push({ index: next++, envelope: { v: 1, type: 'proof', body: { manifest: e.envelope.body.manifest, receipts: e.envelope.body.receipts } } })
    e.envelope.body.receipts = []
  }
  return r
}
const proofOf = (r: Rec, m: number) => r.entries.find((e) => e.envelope.type === 'proof' && e.envelope.body.manifest === m)!.envelope.body
const drop = (r: Rec, m: number) => { r.entries = r.entries.filter((e) => !(e.envelope.type === 'proof' && e.envelope.body.manifest === m)) }
const soon = (r: Rec) => ({ now: Math.max(...r.entries.filter((e) => e.envelope.type === 'manifest').map((e) => Date.parse(e.envelope.body.closesAt))) + 86_400_000 })
/** Both aggregators' receipts as proofs of the totals alone would say it. */
async function totalsOnly(r: Rec, m: number, left: [string, string] = ['ab'.repeat(32), 'ab'.repeat(32)]) {
  for (const [n, x] of (proofOf(r, m).receipts as { role: string; uri: string; sha256: string }[]).filter((x) => x.role === 'aggregation').entries()) {
    const j = JSON.parse(r.receipts[x.uri]!)
    const bytes = journalBytes({ ...j, agg: { totals: j.agg.totals }, left: left[n] } as never)
    r.receipts[x.uri] = new TextDecoder().decode(bytes)
    x.sha256 = toHex(await sha256(bytes))
  }
}

test('results published before their proof: shown as proven only once it is there and holds', async () => {
  let r = later(prepared('two bills'))
  let out = await checkReceipts(r.entries, { ...checks(r), ...soon(r) })
  assert.deepEqual(out.map((x) => [x.problems, x.proven, x.proof!.state]), out.map(() => [[], true, 'published']))
  // one not proven yet is no problem, and isn't shown as proven either
  drop(r, 11)
  out = await checkReceipts(r.entries, { ...checks(r), ...soon(r) })
  assert.deepEqual(out.filter((x) => x.manifest === 11).map((x) => [x.problems, x.proven, x.proof!.state]), [[[], false, 'due']])
  // until its time is up
  out = await checkReceipts(r.entries, { ...checks(r), now: soon(r).now + 40 * 86_400_000 })
  assert.match(out.find((x) => x.manifest === 11)!.problems.join(), /was to be proven by .*, and isn't/)
  // a proof that doesn't hold is a problem at once
  r = later(prepared('two bills'))
  proofOf(r, 3).receipts[1].sha256 = 'cd'.repeat(32)
  out = await checkReceipts(r.entries, { ...checks(r), ...soon(r) })
  assert.deepEqual([out[0]!.proven, out[0]!.problems.length], [false, 1])
  // receipts in the result's own entry aren't that scheme's
  r = later(prepared('two bills'))
  tally(r, 3).receipts = proofOf(r, 3).receipts; drop(r, 3)
  assert.match((await said(r, soon(r)))[3]!, /its tally entry has receipts/)
})

test('a later stage\'s proof needs its bill\'s earlier ones, if only what they selected', async () => {
  const r = later(prepared('two bills'), { when: 'drawn', count: 1, percent: 0 })
  // stage 3 was passed over, and stage 5 of its bill goes on from it
  const mine = proofOf(r, 3).receipts
  drop(r, 3)
  assert.match((await said(r, soon(r)))[5]!, /goes on from a state no earlier receipt left/)
  r.entries.push({ index: 9999, envelope: { v: 1, type: 'proof', body: { manifest: 3, receipts: mine.filter((x: { role: string }) => x.role === 'selection') } } })
  const out = await checkReceipts(r.entries, { ...checks(r), ...soon(r) })
  assert.deepEqual(out.filter((x) => x.manifest <= 5).map((x) => [x.manifest, x.problems, x.proven]), [[3, [], false], [5, [], true]])
})

test('proofs of the totals alone', async () => {
  let r = later(prepared('two bills'))
  await totalsOnly(r, 3)
  let x = (await checkReceipts(r.entries, { ...checks(r), ...soon(r) }))[0]!
  assert.deepEqual([x.problems, x.proven], [[], true])
  assert.match(x.notes.join(), /its totals are proven; how its breakdowns split them is the machines' word/)
  // both must leave out the same ballots, for the same tables
  r = later(prepared('two bills')); await totalsOnly(r, 3, ['ab'.repeat(32), 'cd'.repeat(32)])
  assert.match((await said(r, soon(r)))[3]!, /don't cover the same/)
  // the totals' own share is still the record's
  r = later(prepared('two bills')); await totalsOnly(r, 3)
  const c = tally(r, 3).commitments!; c.tb.totals = 'ab'.repeat(32)
  assert.match((await said(r, soon(r)))[3]!, /B's aggregation: it states something else/)
  // and a stage that promised a proof of everything can't have this one
  r = prepared('two bills')
  for (const i of [1, 2]) await rewrite(r, 3, i, (j) => ({ agg: { totals: j['agg'].totals }, left: 'ab'.repeat(32) }))
  assert.match((await said(r))[3]!, /it needs them for every table/)
})
