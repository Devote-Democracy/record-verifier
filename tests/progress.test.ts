// Where each vote is up to, on made-up records.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { checkDraws, stageProgress, type EntryType, type LoggedEntry } from '../src/index.ts'

const entries: LoggedEntry[] = []
const add = (type: EntryType, body: Record<string, unknown>, schemes?: Record<string, string>) => entries.push({ index: entries.length, envelope: { v: 1, type, ...(schemes ? { schemes } : {}), body } }) - 1
const manifest = (closesAt: string, o: { schemes?: Record<string, string>; [k: string]: unknown } = {}) => {
  const { schemes = { cutoff: 'hidden-cutoff-v1', proof: 'proof-draw-v1' }, ...body } = o
  return add('manifest', { legislation: { title: 'A Bill' }, stage: { label: '2nd reading' }, opensAt: '2027-01-01T00:00:00Z', closesAt, proof: { when: 'always' }, ...body }, schemes)
}
const at = async (now: string) => {
  const ms = Date.parse(now)
  return new Map(stageProgress(entries, (await checkDraws(entries, { now: ms })).stages, ms).map((s) => [s.manifest, s]))
}

test('a vote is followed from before it opens to its proof', async () => {
  const m = manifest('2027-01-10T14:00:00Z', { stanceLockAt: '2027-01-07T14:00:00Z' })
  const other = manifest('2027-01-20T14:00:00Z')
  const state = async (now: string) => { const s = (await at(now)).get(m)!; return [s.state, s.waitingHours, s.proof?.state] }
  assert.deepEqual(await state('2026-12-31T00:00:00Z'), ['upcoming', undefined, undefined])
  assert.deepEqual(await state('2027-01-10T13:59:59Z'), ['open', undefined, undefined])
  assert.deepEqual(await state('2027-01-10T14:00:00Z'), ['cutoff', 0, undefined])
  assert.deepEqual(await state('2027-01-12T15:30:00Z'), ['cutoff', 49, undefined])
  add('cutoff', { manifest: m })
  assert.deepEqual(await state('2027-01-10T16:00:00Z'), ['received', 2, undefined])
  add('received', { manifest: m })
  assert.deepEqual(await state('2027-01-10T16:00:00Z'), ['tally', 2, undefined])
  const t = add('tally', { manifest: m, result: 'counted', receipts: [] })
  assert.deepEqual(await state('2027-01-10T16:00:00Z'), ['counted', undefined, 'due'])
  assert.deepEqual(await state('2027-03-10T16:00:00Z'), ['counted', undefined, 'missed'])
  const s = await at('2027-01-10T16:00:00Z')
  assert.deepEqual([s.get(m)!.entries.tally, s.get(m)!.stanceLockAt, s.get(other)!.state, s.get(other)!.entries], [t, '2027-01-07T14:00:00Z', 'open', {}])
})

test('a bound record from before proofs by draw waits for its proofs: held back, once everything before that is there', async () => {
  const old = { record: 'bound-record-v2', cutoff: 'hidden-cutoff-v1' }
  const m = manifest('2027-01-10T14:00:00Z', { schemes: old }), drawn = manifest('2027-01-10T14:00:00Z', { schemes: { ...old, proof: 'proof-draw-v1' } })
  const held = async (now = '2027-01-10T20:00:00Z') => { const s = await at(now); return [m, drawn].map((x) => [s.get(x)!.state, s.get(x)!.heldBack]) }
  assert.deepEqual(await held('2027-01-10T13:00:00Z'), [['open', undefined], ['open', undefined]])
  for (const x of [m, drawn]) add('cutoff', { manifest: x })
  assert.deepEqual(await held(), [['received', undefined], ['received', undefined]])
  for (const x of [m, drawn]) add('received', { manifest: x })
  assert.deepEqual(await held(), [['tally', true], ['tally', undefined]])
  for (const x of [m, drawn]) add('tally', { manifest: x, result: 'counted', receipts: [] })
  assert.deepEqual(await held(), [['counted', undefined], ['counted', undefined]])
})

test('a stage without a hidden cutoff waits for none, and one with no result says so', async () => {
  const plain = manifest('2027-01-10T14:00:00Z', { schemes: {} }), none = manifest('2027-01-10T14:00:00Z')
  add('tally', { manifest: none, result: 'none', reason: 'below-k', receipts: [] })
  const s = await at('2027-01-10T15:00:00Z')
  assert.deepEqual([s.get(plain)!.state, s.get(none)!.state, s.get(none)!.waitingHours], ['received', 'no-result', undefined])
})
