// Proofs by draw (SPEC.md section 22): the pool, the picks, and where every stage stands, on made-up records.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import type { CutoffSources } from '../src/cutoff_sources.ts'
import { drandRoundAt } from '../src/cutoff.ts'
import { buildDrawResult, checkDrawResult, checkDraws, checkProofField, drawnFrom, drawPool, drawSize, leastDraw, receiptsOf, type DrawResultBody, type ProofRule } from '../src/draw.ts'
import { validateEnvelope, type Envelope } from '../src/envelope.ts'
import type { LoggedEntry } from '../src/recount.ts'

const DRAWN: ProofRule = { when: 'drawn', count: 2, percent: 0 }
const vector = JSON.parse(readFileSync(new URL('./vectors/cutoff-v1.json', import.meta.url), 'utf8'))
/** Real blocks and a real signature: only the round is moved to the draw's time. */
const sources = (at: string): CutoffSources => ({
  drand: { round: drandRoundAt(Date.parse(at) / 1000), signature: vector.drand.signature },
  ethereum: { ...vector.ethereum, timestamp: Date.parse(at) / 1000 + 5 }, bitcoin: { ...vector.bitcoin, mediantime: Date.parse(at) / 1000 + 900 },
})
class Log {
  entries: LoggedEntry[] = []
  add(type: Envelope['type'], body: Record<string, unknown>, schemes?: Record<string, string>) {
    this.entries.push({ index: this.entries.length, envelope: { v: 1, type, ...(schemes ? { schemes } : {}), body } })
    return this.entries.length - 1
  }
  stage(proof: ProofRule | null = DRAWN, closesAt = '2027-01-10T14:00:00Z') { return this.add('manifest', { closesAt, ...(proof ? { proof } : {}) }, proof ? { proof: 'proof-draw-v1' } : {}) }
  tally(manifest: number, result: 'counted' | 'none' = 'counted', reason = 'below-k') { return this.add('tally', { manifest, result, ...(result === 'none' ? { reason } : {}), receipts: [] }) }
  draw(drawAt = '2027-02-03T12:00:00Z', count = 2, percent = 0) { return this.add('draw', { scheme: 'proof-draw-v1', drawAt, count, percent }) }
  async result(draw: number) {
    const body = await buildDrawResult(this.entries, draw, sources(this.entries[draw]!.envelope.body.drawAt))
    this.add('drawResult', body as never)
    return body
  }
}
const receipt = (role: string, n = 0) => ({ role, imageId: 'ab'.repeat(32), uri: `receipts/${role}-${n}.bin`, sha256: 'cd'.repeat(32) })
const FULL = [receipt('selection'), receipt('aggregation'), receipt('aggregation', 1), receipt('publish')]
const at = (s: string) => ({ now: Date.parse(s) })
const states = async (l: Log, now: string) => Object.fromEntries((await checkDraws(l.entries, at(now))).stages.map((s) => [s.manifest, s.state]))

test('a result belongs to the first draw after it, and to no other', async () => {
  const l = new Log()
  const [a, b, always, plain] = [l.stage(), l.stage(), l.stage({ when: 'always' }), l.stage(null)]
  for (const m of [a, always, plain]) l.tally(m)
  const first = l.draw()
  l.tally(b)
  l.tally(a) // a stage has one result: a second entry can't put it into another draw
  const second = l.draw('2027-03-03T12:00:00Z')
  assert.deepEqual(drawPool(l.entries, first).map((x) => x.manifest), [a])
  assert.deepEqual(drawPool(l.entries, second).map((x) => x.manifest), [b])
  assert.deepEqual(drawPool(l.entries, l.entries.length), [])
  assert.deepEqual((await l.result(first)).drawn, [a])
})

test('the beacon alone picks: as many as promised, from results and from missing results apart', async () => {
  const pool = [...Array.from({ length: 20 }, (_, i) => ({ manifest: i, result: 'counted' as const })), ...Array.from({ length: 30 }, (_, i) => ({ manifest: 100 + i, result: 'none' as const }))]
  const beacon = 'ab'.repeat(32)
  const five = await drawnFrom(pool, { count: 5, percent: 0 }, beacon)
  assert.deepEqual([five.filter((m) => m < 100).length, five.filter((m) => m >= 100).length], [5, 1])
  // the order they are given in says nothing, and taking more only adds
  assert.deepEqual(await drawnFrom([...pool].reverse(), { count: 5, percent: 0 }, beacon), five)
  const more = await drawnFrom(pool, { count: 5, percent: 50 }, beacon)
  assert.deepEqual([more.filter((m) => m < 100).length, more.filter((m) => m >= 100).length], [10, 15])
  assert.ok(five.every((m) => more.includes(m)))
  assert.notDeepEqual(await drawnFrom(pool, { count: 5, percent: 0 }, 'ac'.repeat(32)), five)
  assert.deepEqual([drawSize(3, 5, 0), drawSize(0, 1, 100), drawSize(201, 5, 10)], [3, 0, 21])
  // over many beacons every stage has the same chance
  const hits = new Map<number, number>()
  for (let i = 0; i < 400; i++) for (const m of await drawnFrom(pool.slice(0, 20), { count: 5, percent: 0 }, i.toString(16).padStart(64, '0'))) hits.set(m, (hits.get(m) ?? 0) + 1)
  for (let m = 0; m < 20; m++) assert.ok(Math.abs(hits.get(m)! - 100) < 45, `${m}: ${hits.get(m)}`)
})

// worked out apart from this package, in Python
test('a published vector: anyone gets the same picks from the same log and sources', async () => {
  const l = new Log()
  for (let i = 0; i < 12; i++) l.stage()
  for (let i = 0; i < 12; i++) l.tally(i, i % 4 === 3 ? 'none' : 'counted')
  const b = await l.result(l.draw('2027-02-03T12:00:00Z', 3))
  assert.equal(b.beacon, 'd822af9606129faa5caeb39f7633485ad6e96719b3974dbeea1b6e0070cb975a')
  assert.deepEqual(b.drawn, [0, 2, 8, 11])
})

test('a result entry that doesn\'t follow from its draw', async () => {
  const l = new Log()
  for (let i = 0; i < 6; i++) l.stage()
  for (let i = 0; i < 6; i++) l.tally(i)
  const b = await buildDrawResult(l.entries, l.draw(), sources('2027-02-03T12:00:00Z'))
  assert.deepEqual(await checkDrawResult(l.entries, b), [])
  const cases: [(x: DrawResultBody) => void, RegExp][] = [
    [(x) => { x.drawn = [0, 1, 2, 3, 4, 5].filter((m) => !b.drawn.includes(m)).slice(0, 2) }, /not the ones its beacon picks/],
    [(x) => { x.drawn = b.drawn.slice(1) }, /not the ones/],
    [(x) => { x.beacon = 'ab'.repeat(32) }, /beacon does not follow/],
    [(x) => { x.drand.round += 1 }, /the round at drawAt/],
    [(x) => { x.drand.randomness = 'ab'.repeat(32) }, /randomness/],
    [(x) => { x.drand.chain = 'ab'.repeat(32) }, /quicknet/],
    [(x) => { x.ethereum.hash = '0x' + 'ab'.repeat(32) }, /beacon does not follow/],
    [(x) => { x.ethereum.timestamp = 1 }, /ethereum: the block is before/],
    [(x) => { x.bitcoin.mediantime = 1 }, /bitcoin: the block/],
    [(x) => { x.draw = 0 }, /not a draw/],
  ]
  for (const [f, why] of cases) { const x = structuredClone(b); f(x); assert.match((await checkDrawResult(l.entries, x)).join(), why) }
  // the same sources give another draw another beacon
  const again = l.draw('2027-02-03T12:00:00Z')
  assert.notEqual((await buildDrawResult(l.entries, again, sources('2027-02-03T12:00:00Z'))).beacon, b.beacon)
})

test('where each stage stands, from its result to its proof', async () => {
  const l = new Log()
  const s = Array.from({ length: 4 }, () => l.stage()), always = l.stage({ when: 'always' }), open = l.stage(DRAWN, '2027-02-20T14:00:00Z')
  for (const m of [...s, always]) l.tally(m)
  assert.deepEqual(await states(l, '2027-01-12T00:00:00Z'), { ...Object.fromEntries(s.map((m) => [m, 'awaiting-draw'])), [always]: 'due' })
  const draw = l.draw()
  assert.deepEqual((await states(l, '2027-02-02T00:00:00Z'))[s[0]!], 'awaiting-draw')
  const { drawn } = await l.result(draw)
  assert.equal(drawn.length, 2)
  const over = s.filter((m) => !drawn.includes(m))
  let x = await checkDraws(l.entries, at('2027-02-05T00:00:00Z'))
  assert.deepEqual(x.problems, [])
  assert.deepEqual(x.stages.find((y) => y.manifest === drawn[0]), { manifest: drawn[0], state: 'due', because: 'drawn', draw: { index: draw, at: '2027-02-03T12:00:00Z' }, dueBy: '2027-03-03T12:00:00Z' })
  assert.deepEqual(x.stages.filter((y) => y.state === 'passed-over').map((y) => y.manifest), over)
  assert.equal(x.stages.find((y) => y.manifest === open), undefined)

  // a proof in two entries counts as one; one that lacks a receipt isn't there yet
  l.add('proof', { manifest: drawn[0]!, receipts: FULL.slice(0, 1) })
  assert.equal((await states(l, '2027-02-05T00:00:00Z'))[drawn[0]!], 'due')
  l.add('proof', { manifest: drawn[0]!, receipts: FULL.slice(1) })
  assert.equal(receiptsOf(l.entries, drawn[0]!).length, 4)
  l.add('proof', { manifest: always, receipts: FULL })
  // the other picked one never comes: from its last day on that is a problem, as plain as a proof that fails
  assert.deepEqual((await checkDraws(l.entries, at('2027-03-03T12:00:00Z'))).problems, [])
  x = await checkDraws(l.entries, at('2027-03-03T12:00:01Z'))
  assert.deepEqual(x.problems, [`stage ${drawn[1]} was to be proven by 2027-03-03T12:00:00Z and wasn't`])
  assert.deepEqual(x.stages.map((y) => [y.manifest, y.state]).sort(), [...over.map((m) => [m, 'passed-over']), [always, 'published'], [drawn[0], 'published'], [drawn[1], 'missed']].sort())
})

test('a publisher that puts off a result, a draw or what it draws', async () => {
  const said = async (l: Log, now: string, o = {}) => (await checkDraws(l.entries, { ...at(now), ...o })).problems.join('; ')
  // no result, and a result no draw takes
  const l = new Log(), m = l.stage()
  assert.equal(await said(l, '2027-02-19T00:00:00Z'), '')
  assert.match(await said(l, '2027-02-20T00:00:00Z'), /stage 0 has no result, 40 days/)
  l.tally(m)
  assert.match(await said(l, '2027-02-20T00:00:00Z'), /no draw has taken stage 0/)
  // a late draw doesn't mend it
  const d = l.draw('2027-02-22T12:00:00Z')
  assert.match(await said(l, '2027-02-22T00:00:00Z'), /draw came more than 40 days after/)
  assert.match(await said(l, '2027-03-02T00:00:00Z'), /draw 2 has no result/)
  await l.result(d)
  l.entries.push({ ...l.entries.at(-1)!, index: l.entries.length })
  assert.match(await said(l, '2027-02-23T00:00:00Z'), /draw 2 has two results/)

  // fewer than were promised before anyone voted
  const p = new Log()
  for (const rule of [{ ...DRAWN, count: 5, percent: 10 }, { ...DRAWN, count: 3, percent: 20 }]) p.tally(p.stage(rule))
  assert.deepEqual(leastDraw(drawPool(p.entries, 9)), { count: 5, percent: 20 })
  for (const [count, percent, bad] of [[4, 20, true], [5, 19, true], [5, 20, false], [9, 100, false]] as const) {
    const q = new Log(); q.entries = [...p.entries]; q.draw('2027-02-03T12:00:00Z', count, percent)
    assert.equal(/takes fewer/.test(await said(q, '2027-02-01T00:00:00Z')), bad, `${count} ${percent}`)
  }

  // the pool must have been fixed in public before the randomness was
  const f = new Log(); f.tally(f.stage()); f.draw()
  for (const [anchored, now, bad] of [['2027-02-01T18:00:00Z', '2027-02-04T00:00:00Z', false], ['2027-02-03T12:00:00Z', '2027-02-04T00:00:00Z', true], [null, '2027-02-04T00:00:00Z', true], [null, '2027-02-02T00:00:00Z', false]] as const) {
    assert.equal(/nothing in a public chain/.test(await said(f, now, { anchoredAt: async () => anchored })), bad, `${anchored} ${now}`)
  }
  assert.match((await checkDraws(f.entries, at('2027-02-04T00:00:00Z'))).notes.join(), /not checked/)
})

test('a stage without a result needs only its selection receipt, unless too few voted', async () => {
  const l = new Log(), [flood, few] = [l.stage({ when: 'always' }), l.stage({ when: 'always' })]
  l.tally(flood, 'none', 'flood'); l.tally(few, 'none')
  for (const m of [flood, few]) l.add('proof', { manifest: m, receipts: FULL.slice(0, 1) })
  assert.deepEqual(await states(l, '2027-01-12T00:00:00Z'), { [flood]: 'published', [few]: 'due' })
})

test('the manifest\'s promise, and the entries\' shapes', () => {
  const m = (proof: unknown, scheme: string | undefined = 'proof-draw-v1') => checkProofField({ schemes: scheme ? { proof: scheme } : {}, body: proof === undefined ? {} : { proof } }).length
  for (const ok of [{ when: 'always' }, DRAWN, { when: 'drawn', count: 1, percent: 100 }]) assert.equal(m(ok), 0)
  for (const bad of [undefined, {}, { when: 'never' }, { when: 'drawn' }, { when: 'drawn', count: 0, percent: 5 }, { when: 'drawn', count: 1.5, percent: 5 }, { when: 'drawn', count: 1, percent: 101 }]) assert.equal(m(bad), 1, JSON.stringify(bad))
  assert.equal(checkProofField({ schemes: {}, body: {} }).length, 0)
  assert.equal(checkProofField({ schemes: {}, body: { proof: DRAWN } }).length, 1)
  assert.equal(m(DRAWN, 'proof-draw-v2'), 1)

  const ok = (type: string, body: unknown) => validateEnvelope({ v: 1, type, body }).ok
  const draw = { scheme: 'proof-draw-v1', drawAt: '2027-02-03T12:00:00Z', count: 5, percent: 0 }
  const { drand, ethereum, bitcoin, beacon } = vector
  assert.ok(ok('draw', draw))
  assert.ok(ok('drawResult', { draw: 9, drand, ethereum, bitcoin, beacon, drawn: [1, 4] }) && ok('drawResult', { draw: 9, drand, ethereum, bitcoin, beacon, drawn: [] }))
  assert.ok(ok('proof', { manifest: 1, receipts: FULL }))
  for (const [t, b] of [['draw', { ...draw, count: 0 }], ['draw', { ...draw, drawAt: '2027-02-03T12:00:00.5Z' }], ['draw', { ...draw, pool: [] }], ['proof', { manifest: 1, receipts: [] }], ['drawResult', { draw: 9, drand, ethereum, bitcoin, beacon, drawn: [1, 1] }]] as const) assert.ok(!ok(t, b), t)
})
