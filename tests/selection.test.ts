// A `selection` receipt's journal, as a reader of the record checks it (SPEC.md 15.12). The registries, their stages and what the
// reference selects are in tests/vectors/selection-v1.json.gz; the journals are what proof/ in Rust writes for some of them.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { gunzipSync } from 'node:zlib'
import { checkSelection, delegationFacts, earlyInstructions, journalBytes, type DelegationFacts, type SelectionFacts, type SelectionJournal } from '../src/index.ts'

const at = (name: string) => readFileSync(new URL(`./vectors/${name}`, import.meta.url))
type Root = { root: string; shardBits: number; leafCount: number }
type Stage = {
  manifest: number; bill: string; stage: number; opens: number; closes: number; beacon: string; result: 'counted' | 'none'; csel?: string; count?: number
  received: Root; standing?: DelegationFacts & { delegations: Root }
}
type Standing = { index: number; billKey: string; opens: number | null; topics: string[]; choices: string[]; planKey: string; stanceLockAt: string; closesAt: string; counting: Record<string, { choice: string; carry: boolean }> }
const histories = JSON.parse(gunzipSync(at('selection-v1.json.gz')).toString()).histories as { published: { head: string }[]; stages: Stage[]; standing?: Standing[] }[]
const written = JSON.parse(at('selection-journals-v1.json').toString()) as Record<string, Record<string, string>>
const iso = (hour: number) => new Date(hour * 3_600_000).toISOString()

function world(n: number) {
  const { published, stages, standing = [] } = histories[n]!
  const journals = written[n]!
  const counting = new Map(standing.map((x) => [x.index, new Map(Object.entries(x.counting))]))
  const opened = standing.flatMap((x) => (x.opens === null ? [] : [x.opens]))
  const factsOf = (s: Stage): SelectionFacts => ({
    manifest: s.manifest, bill: s.bill, stage: s.stage, opensAt: iso(s.opens), closesAt: iso(s.closes), received: s.received,
    ...(s.standing ? { standing: { delegations: s.standing.delegations, facts: delegationFacts(s.manifest, standing, counting) } } : {}),
    standingSince: opened.length ? iso(Math.min(...opened)) : null,
    tally: s.result === 'counted'
      ? { result: 'counted', valid: s.count!, invalid: 0, beacon: s.beacon, commitments: { csel: s.csel!, verifyA: '', verifyB: '', ta: {}, tb: {} } }
      : { result: 'none', reason: 'flood', beacon: s.beacon },
  } as SelectionFacts)
  const heads = published.map((x) => x.head)
  const parsed = (s: Stage) => JSON.parse(journals[s.manifest]!) as SelectionJournal
  const seen = stages.map(parsed)
  const check = async (s: Stage, over: Partial<SelectionJournal> = {}, facts: Partial<SelectionFacts> = {}, hs = heads, earlier = seen) =>
    (await checkSelection(journalBytes({ ...parsed(s), ...over }), { ...factsOf(s), ...facts }, hs, earlier)).problems.join('; ')
  return { stages, journals, heads, factsOf, parsed, seen, check, bytes: (s: Stage) => new TextEncoder().encode(journals[s.manifest]!) }
}
type World = ReturnType<typeof world>
const [plain, mixed, all, switched] = Object.keys(written).map((n) => world(Number(n))) as [World, World, World, World]

test('every stage\'s journal checks, each going on from the ones before', async () => {
  const all_: SelectionJournal[] = []
  for (const w of [plain, mixed, all, switched]) {
    const seen: SelectionJournal[] = []
    for (const s of w.stages) {
      const r = await checkSelection(w.bytes(s), w.factsOf(s), w.heads, seen)
      assert.deepEqual(r.problems, [], `stage ${s.stage} of ${s.bill}`)
      seen.push(r.journal!)
    }
    all_.push(...seen)
  }
  assert.ok(all_.some((j) => j.stage > 1) && all_.some((j) => j.stage === 1 && j.from.accounts !== null) && all_.some((j) => j.from.accounts === null))
  assert.ok(all_.some((j) => j.from.accounts !== null && j.from.lanes === null && j.to.lanes !== null), 'one is the first to read instructions')
  assert.ok(all_.some((j) => j.from.lanes !== null) && all_.some((j) => j.to.lanes !== null && !j.delegation), 'one reads them beside a stage without delegation')
})

test('a journal that says anything else than the record is refused, and says why', async () => {
  const { stages, heads, factsOf, parsed, seen, check, journals } = plain
  const second = stages.find((s) => s.stage === 2 && s.result === 'counted')!
  const first = stages.find((s) => s.stage === 1 && s.result === 'counted')!
  assert.equal(await check(first), '')
  const f = factsOf(first)
  for (const [facts, why] of [
    [{ manifest: 999 }, /manifest/], [{ bill: 'another' }, /bill/], [{ closesAt: new Date((first.closes + 1) * 3_600_000).toISOString() }, /closes/],
    [{ opensAt: new Date(first.opens * 3_600_000 + 60_000).toISOString() }, /opens/], [{ received: { ...first.received, leafCount: first.received.leafCount + 1 } }, /received/],
    [{ tally: { ...f.tally, invalid: 1 } }, /count/], [{ tally: { ...f.tally, beacon: '00'.repeat(32) } }, /beacon/], [{ tally: { ...f.tally, commitments: undefined } }, /csel/],
    [{ tally: { result: 'none', reason: 'flood', beacon: first.beacon } }, /result/],
  ] as [Partial<SelectionFacts>, RegExp][]) assert.match(await check(first, {}, facts), why)
  // a head the record has and the proof didn't read, or the reverse
  const i = heads.indexOf(parsed(first).to.head)
  assert.match(await check(first, {}, {}, [...heads.slice(0, i - 1), 'ab'.repeat(32), ...heads.slice(i - 1)]), /heads/)
  assert.match(await check(first, {}, {}, heads.filter((_, k) => k !== i - 1)), /heads/)
  assert.match(await check(first, {}, {}, heads.slice(0, i)), /not the record's/)
  // where it starts
  const j2 = parsed(second)
  assert.match(await check(second, {}, {}, heads, []), /no earlier receipt/)
  assert.match(await check(second, { from: { accounts: null, bill: null, lanes: null, head: '0'.repeat(64) } }), /later stage must go on/)
  assert.match(await check(second, { from: { ...j2.from, bill: 'cd'.repeat(32) } }), /stage before it/)
  assert.match(await check(second, { from: { ...j2.from, bill: null } }), /stage before it/)
  assert.match(await check(first, { from: { accounts: null, bill: null, lanes: null, head: heads[0]! } }), /from nothing/)
  // not a journal, or one with something in it that no program writes
  assert.match((await checkSelection(new Uint8Array([0xff]), f, heads, seen)).problems[0]!, /not JSON/)
  assert.match((await checkSelection(new TextEncoder().encode('{}'), f, heads, seen)).problems[0]!, /not a selection's/)
  assert.match((await checkSelection(new TextEncoder().encode(journals[first.manifest]! + ' '), f, heads, seen)).problems[0]!, /canonical/)
  assert.match(await check(first, { extra: 1 } as Partial<SelectionJournal>), /extra/)
  // hours the registry held the stage open are the proof's own word for a reader to see
  assert.equal(await check(first, { held: 5 }), '')
})

test('what decides the instructions, and that they were read, is held to the record', async () => {
  const { stages, factsOf, parsed, seen, heads, check } = all
  const s = stages.find((x) => x.standing && x.stage === 1 && parsed(x).from.lanes === null)!
  const f = factsOf(s).standing!
  assert.equal(await check(s), '')
  const facts = (over: Partial<DelegationFacts>) => ({ standing: { ...f, facts: { ...f.facts, ...over } } })
  const other = Object.fromEntries([...Object.entries(f.facts.stances), ['blues', f.facts.choices[0]!]])
  for (const over of [{ stances: other }, { topics: [...f.facts.topics, '99'] }, { choices: [...f.facts.choices].reverse() }, { planKey: '00'.repeat(32) }, { stanceLockAt: iso(0) }, { carriers: [] }]) {
    assert.match(await check(s, {}, facts(over)), /^its delegation is not the record's$/)
  }
  assert.match(await check(s, {}, { standing: { ...f, delegations: { ...f.delegations, leafCount: 1 } } }), /^its delegations is not/)
  assert.match(await check(s, {}, { standing: undefined }), /its delegations? is not/)
  // a proof that read no instructions, at a stage that takes them, at one that doesn't, and before there were any
  const to = (x: Stage) => ({ to: { ...parsed(x).to, lanes: null } })
  assert.match(await check(s, to(s)), /leaves out the standing instructions/)
  const beside = stages.find((x) => !x.standing)!
  assert.match(await check(beside, to(beside)), /leaves out the standing instructions/)
  assert.equal(await check(beside, to(beside), { standingSince: iso(beside.closes + parsed(beside).held + 1) }), '')
  assert.match(await check(beside, to(beside), { standingSince: iso(beside.closes + parsed(beside).held) }), /leaves out/)
  // or one that goes on from the accounts another left, without the instructions it left with them
  const next = stages.find((x) => parsed(x).from.lanes !== null)!
  assert.match(await check(next, { from: { ...parsed(next).from, lanes: null } }), /no earlier receipt/)
  assert.match(await check(next, { from: { ...parsed(next).from, lanes: 'ab'.repeat(32) } }, {}, heads, seen), /no earlier receipt/)
})

test('a proof may start at the registry\'s restatement, once it has one, for stages that open after it', async () => {
  const { stages, parsed, check, heads } = switched
  const first = stages.find((s) => parsed(s).restated !== undefined)!
  const { from, restated } = parsed(first)
  assert.ok(from.accounts === null && from.head !== '0'.repeat(64) && restated! < first.opens)
  assert.equal(await check(first), '')
  assert.ok(stages.some((s) => parsed(s).from.accounts !== null && parsed(s).restated === undefined), 'others go on from it')
  // what it says of the restatement is read, not passed over
  assert.match(await check(first, { restated: undefined }), /from nothing/)
  assert.match(await check(first, { from: { ...from, head: '0'.repeat(64) } }), /from nothing/)
  assert.match(await check(first, { from: { ...from, head: 'ab'.repeat(32) } }), /heads are not the record's/)
  assert.match(await check(first, { restated: first.opens + 1 }), /opened before the restatement/)
  assert.equal(await check(first, { restated: first.opens }), '')
  for (const wrong of [1.5, '46', null]) assert.match(await check(first, { restated: wrong as number }), /not a selection's/)
  const next = stages.find((s) => parsed(s).from.accounts !== null)!
  assert.match(await check(next, { restated }), /not a selection's/)
  // a stage took instructions before the restatement: that nobody had given one is A's word, and the proof must read them from there on
  const lanes = { to: { ...parsed(first).to, lanes: 'ab'.repeat(32) } }
  assert.equal(await check(first, lanes, { standingSince: iso(restated!) }), '')
  assert.match(await check(first, { to: { ...parsed(first).to, lanes: null } }, { standingSince: iso(restated!) }), /leaves out the standing instructions/)
  assert.deepEqual([restated!, restated! + 1].map((h) => earlyInstructions(parsed(first), iso(h))), [true, false])
  assert.equal(earlyInstructions(parsed(first), null), false)
  assert.equal(earlyInstructions({ ...parsed(first), restated: undefined } as never, iso(0)), false)
  // one place to start for the whole record
  const elsewhere = [{ ...parsed(first), from: { ...from, head: heads[0]! } }]
  assert.match(await check(first, {}, {}, heads, elsewhere), /another place/)
  assert.match(await check(first, {}, {}, heads, [{ ...parsed(first), from: { ...from, head: '0'.repeat(64) } }]), /another place/)
})
