// The ballot halves (SPEC.md 15.9): an honest phone's halves pass both arrival checks; a bad signature, another
// stage, a stray member or a moved share are caught; B's half names nothing but the commitments and B's shares.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ballotDigest } from '../src/bound.ts'
import { toBase64Url } from '../src/bytes.ts'
import { canonicalize, utf8 } from '../src/canonical.ts'
import { commitment, type Commitments } from '../src/commitment.ts'
import { arriveA, arriveB, ballotSigPayload, deviceIdOf, encodeHalf, halfInfo, makeHalves, parseHalf, type HalfA } from '../src/halves.ts'
import { castShares, type TablePlan } from '../src/tally.ts'

const M = 7
const plan: TablePlan = {
  choices: ['aye', 'no', 'abstain'],
  tableFields: { area: [{ level: 'constituency', values: ['C1', 'C2', 'C3'], parents: [0, 0, 0] }, { level: 'nation', values: ['N1'] }] },
  tables: [{ id: 'totals', fields: [] }, { id: 'area', fields: ['area'] }],
}

async function votingKey() {
  const k = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', k.publicKey))
  const sign = async (m: Uint8Array) => new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, k.privateKey, m as BufferSource))
  return { spki, sign }
}

async function ballot(key: Awaited<ReturnType<typeof votingKey>>, choice = 'no', seq = 1) {
  const values = { choice: { value: choice }, area: { constituency: 'C2' } }
  const commitments: Commitments = {}
  for (const [f, levels] of Object.entries(values)) {
    commitments[f] = {}
    for (const [l, v] of Object.entries(levels)) commitments[f]![l] = await commitment(f, l, v, crypto.getRandomValues(new Uint8Array(32)))
  }
  const cast = await castShares(plan, M, choice, values)
  commitments.shares = cast.shares
  return makeHalves({ manifest: M, label: 'label-1', chainKey: new Uint8Array(32).fill(9), epoch: 2, seq, spki: key.spki, commitments, tables: cast.tables, sign: key.sign })
}

test('an honest phone\'s halves pass both arrival checks and name the same ballot', async () => {
  const key = await votingKey()
  const { a, b, digest } = await ballot(key)
  const ra = await arriveA(plan, M, encodeHalf(a))
  const rb = await arriveB(plan, M, encodeHalf(b))
  assert.equal(ra.kind, 'ok')
  assert.equal(rb.kind, 'ok')
  if (ra.kind !== 'ok' || rb.kind !== 'ok') return
  assert.equal(ra.digest, digest)
  assert.equal(rb.digest, digest)
  assert.equal(ra.sharesOk, true)
  assert.equal(rb.sharesOk, true)
  assert.equal(ra.device, await deviceIdOf(key.spki))
  assert.equal(ra.device, toBase64Url(new Uint8Array(await crypto.subtle.digest('SHA-256', key.spki))))
  assert.deepEqual(Object.keys(b).sort(), ['commitments', 'manifest', 'role', 'tables', 'v'], 'B\'s half names no label, key or device')
  assert.equal(JSON.stringify(b).includes('label-1'), false)
})

test('the signature binds label, epoch, sequence, stage and ballot; a bad one is dropped', async () => {
  const key = await votingKey()
  const { a } = await ballot(key)
  for (const change of [{ label: 'label-2' }, { epoch: 3 }, { seq: 2 }] as Partial<HalfA>[]) {
    const r = await arriveA(plan, M, encodeHalf({ ...a, ...change }))
    assert.deepEqual(r, { kind: 'drop', reason: 'bad signature' }, JSON.stringify(change))
  }
  const other = await votingKey()
  assert.equal((await arriveA(plan, M, encodeHalf({ ...a, spki: toBase64Url(other.spki) }))).kind, 'drop', 'another key')
  // a re-signed half with other commitments is another ballot, not this one
  const { a: a2 } = await ballot(key, 'aye')
  assert.equal((await arriveA(plan, M, encodeHalf({ ...a, commitments: a2.commitments }))).kind, 'drop')
  // the payload is exactly the spec's
  const digest = await ballotDigest(a.commitments)
  assert.deepEqual(ballotSigPayload({ manifest: M, label: 'label-1', epoch: 2, seq: 1, ballot: digest }),
    new Uint8Array([...utf8('devote-record/ballot-sig/v1'), 0, ...utf8(canonicalize({ ballot: digest, epoch: 2, label: 'label-1', manifest: M, seq: 1 }))]))
})

test('another stage, a stray member, a missing one or another role is dropped', async () => {
  const key = await votingKey()
  const { a, b } = await ballot(key)
  assert.deepEqual(await arriveA(plan, M + 1, encodeHalf(a)), { kind: 'drop', reason: 'sealed for another stage' })
  assert.deepEqual(await arriveB(plan, M + 1, encodeHalf(b)), { kind: 'drop', reason: 'sealed for another stage' })
  assert.equal(parseHalf(utf8(canonicalize({ ...b, label: 'label-1' })), 'b'), null, 'B\'s half carrying a label')
  const { sig: _, ...unsigned } = a
  assert.equal(parseHalf(utf8(canonicalize(unsigned)), 'a'), null)
  assert.equal(parseHalf(encodeHalf(a), 'b'), null)
  assert.equal(parseHalf(encodeHalf(b), 'a'), null)
  assert.equal(parseHalf(utf8('not json'), 'a'), null)
  assert.equal(parseHalf(utf8(canonicalize({ ...a, chainKey: toBase64Url(new Uint8Array(31)) })), 'a'), null, 'a short chain key')
  assert.equal(parseHalf(utf8(canonicalize({ ...a, seq: 0 })), 'a'), null, 'sequence starts at 1')
})

test('a moved share: signed, so A still has the ballot, but its shares fail', async () => {
  const key = await votingKey()
  const { a, b } = await ballot(key)
  const { a: other } = await ballot(key, 'aye')
  const moved = { ...a, tables: { ...a.tables, area: other.tables.area! } }
  const r = await arriveA(plan, M, encodeHalf(moved))
  assert.equal(r.kind, 'ok')
  assert.equal(r.kind === 'ok' && r.sharesOk, false)
  const rb = await arriveB(plan, M, encodeHalf({ ...b, tables: { totals: b.tables.totals! } }))
  assert.equal(rb.kind === 'ok' && rb.sharesOk, false, 'a missing table')
})

test('HPKE info names the role and the stage', () => {
  assert.deepEqual(halfInfo('a', 12), new Uint8Array([...utf8('devote-record/half-a/v1'), 0, ...utf8('12')]))
  assert.deepEqual(halfInfo('b', 12), new Uint8Array([...utf8('devote-record/half-b/v1'), 0, ...utf8('12')]))
})
