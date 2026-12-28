// The release of voters' records (SPEC.md section 18, `release-v1`): the V part in Intake's blob, its seal, V's clamp, the
// release request and its one-size answer, and the record kept under its own key.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { toBase64Url } from '../src/bytes.ts'
import { canonicalize, utf8 } from '../src/canonical.ts'
import { padTo } from '../src/halves.ts'
import { blobSize, encodeBlob, parseBlob, sealedHalfSize, sealedReleaseSize, wireSize, XWING_ENC_SIZE } from '../src/intake.ts'
import { BOUND_SCHEMES, checkBoundManifest } from '../src/manifest_bound.ts'
import type { Envelope } from '../src/envelope.ts'
import {
  RELEASE_ANSWER_SIZE, RELEASE_SEAL_SIZE, clampRelease, dayMs, dayOf, encodeReleaseSeal, openRecord, parseReleaseAnswer, parseReleaseRequest,
  parseReleaseSeal, releasable, releaseAnswer, releaseClaim, heldClaim, releaseId, releaseRequest, releaseSealInfo, sealRecord,
} from '../src/release.ts'
import type { TablePlan } from '../src/tally.ts'
import { testRoles } from './support/roles.ts'

const M = 7
const plan: TablePlan = {
  tally: 'prio3-bound-sha256-v1',
  choices: ['aye', 'no', 'abstain'],
  tableFields: { area: [{ level: 'constituency', values: ['C1', 'C2', 'C3'], parents: [0, 0, 0] }, { level: 'nation', values: ['N1'] }] },
  tables: [{ id: 'totals', fields: [] }, { id: 'area', fields: ['area'] }],
}
const DAY = 86_400_000
const b32 = (n: number) => new Uint8Array(32).fill(n)

test('the id hides the secret, and is fixed by it', async () => {
  const id = await releaseId(b32(1))
  assert.equal(id, await releaseId(b32(1)))
  assert.notEqual(id, await releaseId(b32(2)))
  assert.equal(id.length, 43)
  await assert.rejects(() => releaseId(new Uint8Array(31)))
  assert.deepEqual([...releaseSealInfo(M).slice(-2)], [0x00, 0x37], 'the info ends 0x00 || JCS(7)')
})

test('the seal: one size, exact shape, for its stage only', async () => {
  const s = { v: 1 as const, manifest: M, id: await releaseId(b32(1)), key: toBase64Url(b32(9)), releaseOn: '2027-02-01' }
  const plain = encodeReleaseSeal(s)
  assert.equal(plain.length, RELEASE_SEAL_SIZE)
  assert.deepEqual(parseReleaseSeal(plain, M), s)
  assert.equal(parseReleaseSeal(plain, M + 1), null, 'another stage')
  assert.equal(parseReleaseSeal(plain.subarray(1), M), null, 'wrong size')
  const bad = (x: Record<string, unknown>) => parseReleaseSeal(padTo(utf8(canonicalize(x)), RELEASE_SEAL_SIZE), M)
  assert.equal(bad({ ...s, releaseOn: '2027-2-1' }), null, 'a day in another form')
  assert.equal(bad({ ...s, key: 'AAAA' }), null, 'a short key')
  assert.equal(bad({ ...s, covered: true }), null, 'a stray member: nothing says covered')
  const noncanonical = padTo(utf8(JSON.stringify({ v: 1, manifest: M, id: s.id, key: s.key, releaseOn: s.releaseOn })), RELEASE_SEAL_SIZE)
  assert.equal(parseReleaseSeal(noncanonical, M), null, 'members out of order')
})

test('V clamps the day: never before the 90-day seal ends, never more than 180 days after arrival', () => {
  const closes = Date.parse('2027-01-10T18:00:00Z')
  const arrival = Date.parse('2027-01-08T12:00:00Z')
  const seal = '2027-04-09' // 8 Jan 12:00 + 90 days = 8 Apr 12:00, the next 00:00
  assert.equal(clampRelease('2027-01-11', closes, arrival), seal, 'an uncovered vote: the seal\'s end')
  assert.equal(clampRelease('2027-01-01', closes, arrival), seal, 'an early claim is moved up to the seal\'s end')
  assert.equal(clampRelease('2027-06-01', closes, arrival), '2027-06-01', 'a hold inside 180 days stands')
  assert.equal(clampRelease('2030-01-01', closes, arrival), dayOf(Math.ceil((arrival + 180 * DAY) / DAY) * DAY), 'a rooted phone\'s claim is capped')
  assert.equal(clampRelease('nonsense', closes, arrival), seal)
  const late = Date.parse('2027-06-01T00:00:00Z')
  assert.equal(clampRelease('2027-01-01', late, arrival), '2027-06-01', 'a stage open past the seal releases at close')
  assert.ok(!releasable('2027-01-11', dayMs('2027-01-11') - 1))
  assert.ok(releasable('2027-01-11', dayMs('2027-01-11')))
})

test('the request proves the secret; the answer is one size whatever it says', () => {
  assert.deepEqual(parseReleaseRequest(releaseRequest(b32(3))), b32(3))
  assert.equal(parseReleaseRequest(utf8('{"v":1}')), null)
  assert.equal(parseReleaseRequest(utf8(canonicalize({ v: 1, secret: 'AAAA' }))), null)
  const yes = releaseAnswer(b32(4))
  const no = releaseAnswer(null)
  assert.equal(yes.length, RELEASE_ANSWER_SIZE)
  assert.equal(no.length, RELEASE_ANSWER_SIZE)
  assert.deepEqual(parseReleaseAnswer(yes), b32(4))
  assert.equal(parseReleaseAnswer(no), null)
  assert.equal(parseReleaseAnswer(yes.subarray(1)), undefined)
})

test('the record under its key opens only with that key and stage', async () => {
  const record = { v: 1, scheme: 'bound-record-v1', manifest: M, epoch: 1, ballot: null }
  const sealed = await sealRecord(b32(5), M, record)
  assert.deepEqual(await openRecord(b32(5), M, sealed), record)
  assert.equal(await openRecord(b32(6), M, sealed), null)
  assert.equal(await openRecord(b32(5), M + 1, sealed), null)
})

test('the blob carries the V part exactly when the stage declares release-v1', () => {
  const part = (len: number, fill: number) => ({ enc: new Uint8Array(XWING_ENC_SIZE).fill(fill), ct: new Uint8Array(len - XWING_ENC_SIZE).fill(fill) })
  const a = part(sealedHalfSize(plan, 'a'), 1)
  const b = part(sealedHalfSize(plan, 'b'), 2)
  const r = part(sealedReleaseSize, 3)
  const plain = encodeBlob(plan, M, a, b, r)
  assert.equal(plain.length, blobSize(plan, true))
  assert.equal(wireSize(plan, true), XWING_ENC_SIZE + blobSize(plan, true) + 16)
  assert.deepEqual(parseBlob(plan, M, plain, true)?.r, r)
  assert.equal(parseBlob(plan, M, plain), null, 'a V part where the stage has none')
  assert.equal(parseBlob(plan, M, encodeBlob(plan, M, a, b), true), null, 'no V part where the stage needs one')
  assert.equal(parseBlob(plan, M, encodeBlob(plan, M, a, b, part(sealedReleaseSize - 1, 3)), true), null, 'a V part of the wrong size')
})

test('a stage with release-v1 names V\'s own keys', () => {
  const roles = testRoles()
  const k = toBase64Url(new Uint8Array(1216).fill(7))
  const m = (schemes: Record<string, unknown>, r: Record<string, unknown>): Envelope => ({
    v: 1, type: 'manifest', schemes,
    body: { opensAt: '2026-12-20T09:00:00Z', closesAt: '2026-12-27T18:00:00Z', tableFields: plan.tableFields, tables: plan.tables, choices: plan.choices, roles: r },
  })
  const with_ = { ...BOUND_SCHEMES, release: 'release-v1' }
  const problems = (e: Envelope) => checkBoundManifest(e).filter((p) => !/table plan/.test(p))
  assert.deepEqual(problems(m(with_, { ...roles, release: { hpke: k, ohttp: 'AAAA' } })), [])
  assert.ok(problems(m(with_, roles)).some((p) => /roles\.release\.hpke/.test(p)))
  assert.ok(problems(m(with_, { ...roles, release: { hpke: roles.a.hpke, ohttp: 'AAAA' } })).some((p) => /V has a key of its own/.test(p)))
  assert.ok(problems(m(BOUND_SCHEMES, { ...roles, release: { hpke: k, ohttp: 'AAAA' } })).some((p) => /needs schemes\.release/.test(p)))
  assert.ok(problems(m({ ...BOUND_SCHEMES, release: 'release-v2' }, roles)).some((p) => /must be release-v1/.test(p)))
})

test('the claims: an uncovered vote is kept exactly its 90-day seal, a covered one 30 to 90 days past it', () => {
  const D = 86_400_000
  const close = Date.parse('2027-01-05T14:00:00Z')
  assert.equal(releaseClaim(close), '2027-01-06', 'the normal release')
  for (const arrival of ['2026-12-17T15:00:00Z', '2027-01-01T00:00:00Z', '2027-01-05T13:59:59Z']) {
    const a = Date.parse(arrival)
    const seal = Math.ceil((a + 90 * D) / D) * D
    assert.equal(clampRelease(releaseClaim(close), close, a), dayOf(seal), arrival)
    // the phone's clock at cast is the arrival here; Intake's batching moves arrival by hours, never a day past the hold
    for (const hold of [30, 61, 90]) {
      const kept = dayMs(clampRelease(heldClaim(close, a, hold), close, a))
      assert.equal(kept, seal + hold * D, `${arrival} +${hold}`)
    }
  }
  assert.throws(() => heldClaim(close, close, 29))
  assert.throws(() => heldClaim(close, close, 91))
  assert.throws(() => heldClaim(close, close, 40.5))
})
