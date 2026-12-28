// A `selection` receipt's journal, as a reader of the record checks it (SPEC.md 15.12). The registry, its stages and what the
// reference selects are in tests/vectors/selection-v1.json.gz; the journals are what proof/ in Rust writes for the third of them.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { gunzipSync } from 'node:zlib'
import { checkSelection, journalBytes, type SelectionFacts, type SelectionJournal } from '../src/index.ts'

const at = (name: string) => readFileSync(new URL(`./vectors/${name}`, import.meta.url))
type Stage = { manifest: number; bill: string; stage: number; opens: number; closes: number; beacon: string; result: 'counted' | 'none'; csel?: string; count?: number; received: { root: string; shardBits: number; leafCount: number } }
const history = JSON.parse(gunzipSync(at('selection-v1.json.gz')).toString()).histories[2] as { published: { head: string }[]; stages: Stage[] }
const journals = JSON.parse(at('selection-journals-v1.json').toString()) as Record<string, string>
const heads = history.published.map((x) => x.head)
const bytes = (s: Stage) => new TextEncoder().encode(journals[s.manifest]!)
const factsOf = (s: Stage): SelectionFacts => ({
  manifest: s.manifest, bill: s.bill, stage: s.stage, opensAt: new Date(s.opens * 3_600_000).toISOString(), closesAt: new Date(s.closes * 3_600_000).toISOString(), received: s.received,
  tally: s.result === 'counted'
    ? { result: 'counted', valid: s.count!, invalid: 0, beacon: s.beacon, commitments: { csel: s.csel!, verifyA: '', verifyB: '', ta: {}, tb: {} } }
    : { result: 'none', reason: 'flood', beacon: s.beacon },
} as SelectionFacts)

test('every stage\'s journal checks, each going on from the ones before', async () => {
  const seen: SelectionJournal[] = []
  for (const s of history.stages) {
    const r = await checkSelection(bytes(s), factsOf(s), heads, seen)
    assert.deepEqual(r.problems, [], `stage ${s.stage} of ${s.bill}`)
    seen.push(r.journal!)
  }
  assert.ok(seen.some((j) => j.stage > 1) && seen.some((j) => j.stage === 1 && j.from.accounts !== null) && seen.some((j) => j.from.accounts === null))
})

test('a journal that says anything else than the record is refused, and says why', async () => {
  const seen = Object.values(journals).map((j) => JSON.parse(j) as SelectionJournal)
  const second = history.stages.find((s) => s.stage === 2 && s.result === 'counted')!
  const first = history.stages.find((s) => s.stage === 1 && s.result === 'counted')!
  const check = async (s: Stage, over: Partial<SelectionJournal> = {}, facts: Partial<SelectionFacts> = {}, hs = heads, earlier = seen) =>
    (await checkSelection(journalBytes({ ...(JSON.parse(journals[s.manifest]!) as SelectionJournal), ...over }), { ...factsOf(s), ...facts }, hs, earlier)).problems.join('; ')
  assert.equal(await check(first), '')
  const f = factsOf(first)
  for (const [facts, why] of [
    [{ manifest: 999 }, /manifest/], [{ bill: 'another' }, /bill/], [{ closesAt: new Date((first.closes + 1) * 3_600_000).toISOString() }, /closes/],
    [{ opensAt: new Date(first.opens * 3_600_000 + 60_000).toISOString() }, /opens/], [{ received: { ...first.received, leafCount: first.received.leafCount + 1 } }, /received/],
    [{ tally: { ...f.tally, invalid: 1 } }, /count/], [{ tally: { ...f.tally, beacon: '00'.repeat(32) } }, /beacon/], [{ tally: { ...f.tally, commitments: undefined } }, /csel/],
    [{ tally: { result: 'none', reason: 'flood', beacon: first.beacon } }, /result/],
  ] as [Partial<SelectionFacts>, RegExp][]) assert.match(await check(first, {}, facts), why)
  // a head the record has and the proof didn't read, or the reverse
  const i = heads.indexOf((JSON.parse(journals[first.manifest]!) as SelectionJournal).to.head)
  assert.match(await check(first, {}, {}, [...heads.slice(0, i - 1), 'ab'.repeat(32), ...heads.slice(i - 1)]), /heads/)
  assert.match(await check(first, {}, {}, heads.filter((_, k) => k !== i - 1)), /heads/)
  assert.match(await check(first, {}, {}, heads.slice(0, i)), /not the record's/)
  // where it starts
  const j2 = JSON.parse(journals[second.manifest]!) as SelectionJournal
  assert.match(await check(second, {}, {}, heads, []), /no earlier receipt/)
  assert.match(await check(second, { from: { accounts: null, bill: null, head: '0'.repeat(64) } }), /later stage must go on/)
  assert.match(await check(second, { from: { ...j2.from, bill: 'cd'.repeat(32) } }), /stage before it/)
  assert.match(await check(second, { from: { ...j2.from, bill: null } }), /stage before it/)
  assert.match(await check(first, { from: { accounts: null, bill: null, head: heads[0]! } }), /from nothing/)
  // not a journal, or one with something in it that no program writes
  assert.match((await checkSelection(new Uint8Array([0xff]), f, heads, seen)).problems[0]!, /not JSON/)
  assert.match((await checkSelection(new TextEncoder().encode('{}'), f, heads, seen)).problems[0]!, /not a selection's/)
  assert.match((await checkSelection(new TextEncoder().encode(journals[first.manifest]! + ' '), f, heads, seen)).problems[0]!, /canonical/)
  assert.match(await check(first, { extra: 1 } as Partial<SelectionJournal>), /extra/)
  // hours the registry held the stage open are the proof's own word for a reader to see
  assert.equal(await check(first, { held: 5 }), '')
})
