// The ballot halves (SPEC.md 15.9): an honest phone's halves pass both arrival checks; a bad signature, another
// stage, a stray member or a moved share are caught; B's half names nothing but the commitments and B's shares.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ballotDigest } from '../src/bound.ts'
import { toBase64Url } from '../src/bytes.ts'
import { canonicalize, utf8 } from '../src/canonical.ts'
import { commitment, type Commitments } from '../src/commitment.ts'
import { arriveA, arriveB, ballotSigPayload, deviceIdOf, encodeHalf, halfInfo, halfSize, makeHalves, padHalf, padTo, parseHalf, unpad, type HalfA } from '../src/halves.ts'
import { blobSize, encodeBlob, parseBlob, sealedHalfSize, verifyIntakeReceipt, intakeReceiptPayload, blobHash, intakeKeyId, blobManifest, DECOY_INFO, INTAKE_INFO, XWING_ENC_SIZE } from '../src/intake.ts'
import { releaseSealInfo } from '../src/release.ts'
import { castShares, type TablePlan } from '../src/tally.ts'

const M = 7
const plan: TablePlan = {
  tally: 'prio3-bound-sha256-v1',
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
  const ra = await arriveA(plan, M, padHalf(plan, a))
  const rb = await arriveB(plan, M, padHalf(plan, b))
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
    const r = await arriveA(plan, M, padHalf(plan, { ...a, ...change }))
    assert.deepEqual(r, { kind: 'drop', reason: 'bad signature' }, JSON.stringify(change))
  }
  const other = await votingKey()
  assert.equal((await arriveA(plan, M, padHalf(plan, { ...a, spki: toBase64Url(other.spki) }))).kind, 'drop', 'another key')
  // a re-signed half with other commitments is another ballot, not this one
  const { a: a2 } = await ballot(key, 'aye')
  assert.equal((await arriveA(plan, M, padHalf(plan, { ...a, commitments: a2.commitments }))).kind, 'drop')
  // the payload is exactly the spec's
  const digest = await ballotDigest(a.commitments)
  assert.deepEqual(ballotSigPayload({ manifest: M, label: 'label-1', epoch: 2, seq: 1, ballot: digest }),
    new Uint8Array([...utf8('devote-record/ballot-sig/v1'), 0, ...utf8(canonicalize({ ballot: digest, epoch: 2, label: 'label-1', manifest: M, seq: 1 }))]))
})

test('another stage, a stray member, a missing one or another role is dropped', async () => {
  const key = await votingKey()
  const { a, b } = await ballot(key)
  assert.deepEqual(await arriveA(plan, M + 1, padHalf(plan, a)), { kind: 'drop', reason: 'sealed for another stage' })
  assert.deepEqual(await arriveB(plan, M + 1, padHalf(plan, b)), { kind: 'drop', reason: 'sealed for another stage' })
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
  const r = await arriveA(plan, M, padHalf(plan, moved))
  assert.equal(r.kind, 'ok')
  assert.equal(r.kind === 'ok' && r.sharesOk, false)
  const rb = await arriveB(plan, M, padHalf(plan, { ...b, tables: { totals: b.tables.totals! } }))
  assert.equal(rb.kind === 'ok' && rb.sharesOk, false, 'a missing table')
})

test('a decoy\'s info is its own: no half, V part or blob is sealed under it (SPEC 15.10)', () => {
  assert.equal(new TextDecoder().decode(DECOY_INFO), 'devote-record/decoy/v1\0')
  for (const other of [halfInfo('a', M), halfInfo('b', M), releaseSealInfo(M), INTAKE_INFO]) assert.notDeepEqual(DECOY_INFO, other)
})

test('HPKE info names the role and the stage', () => {
  assert.deepEqual(halfInfo('a', 12), new Uint8Array([...utf8('devote-record/half-a/v1'), 0, ...utf8('12')]))
  assert.deepEqual(halfInfo('b', 12), new Uint8Array([...utf8('devote-record/half-b/v1'), 0, ...utf8('12')]))
})

test('padding: every half of a stage has one size, whatever the voter stated; bad padding is dropped', async () => {
  const key = await votingKey()
  const { a, b } = await ballot(key)
  const pa = padHalf(plan, a)
  const pb = padHalf(plan, b)
  assert.equal(pa.length, halfSize(plan, 'a'))
  assert.equal(pb.length, halfSize(plan, 'b'))
  assert.equal(pa.length % 4096, 0)
  // a longer label and a later sequence pad to the same size
  const longer = await makeHalves({ manifest: M, label: 'x'.repeat(128), chainKey: new Uint8Array(32), epoch: 2 ** 40, seq: 2 ** 40, spki: key.spki, commitments: a.commitments, tables: {}, sign: key.sign })
  assert.equal(padTo(encodeHalf({ ...longer.a, tables: a.tables }), halfSize(plan, 'a')).length, pa.length)
  assert.deepEqual(unpad(pa, pa.length), encodeHalf(a))
  const dirty = pa.slice()
  dirty[dirty.length - 1] = 1
  assert.deepEqual(await arriveA(plan, M, dirty), { kind: 'drop', reason: 'not a half of A' }, 'non-zero padding')
  assert.deepEqual(await arriveA(plan, M, encodeHalf(a)), { kind: 'drop', reason: 'not a half of A' }, 'unpadded')
  assert.deepEqual(await arriveB(plan, M, pb.subarray(0, pb.length - 1)), { kind: 'drop', reason: 'not a half of B' }, 'short')
  const lie = pb.slice()
  new DataView(lie.buffer).setUint32(0, lie.length)
  assert.equal(unpad(lie, lie.length), null, 'a length past the end')
  assert.throws(() => padTo(new Uint8Array(10), 13))
})

test('the Intake blob: one size per stage, exact shape, and receipts that need a quorum', async () => {
  const sealed = (role: 'a' | 'b', fill: number) => ({ enc: new Uint8Array(XWING_ENC_SIZE).fill(fill), ct: new Uint8Array(sealedHalfSize(plan, role) - XWING_ENC_SIZE).fill(fill) })
  const plain = encodeBlob(plan, M, sealed('a', 1), sealed('b', 2))
  assert.equal(plain.length, blobSize(plan))
  assert.equal(plain.length % 65536, 0)
  assert.equal(blobManifest(plain), M)
  const opened = parseBlob(plan, M, plain)
  assert.ok(opened)
  assert.deepEqual(opened!.a, sealed('a', 1))
  assert.deepEqual(opened!.b, sealed('b', 2))
  assert.equal(parseBlob(plan, M + 1, plain), null, 'another stage')
  assert.equal(parseBlob(plan, M, plain.subarray(0, plain.length - 1)), null, 'wrong size')
  const short = { enc: sealed('a', 1).enc, ct: sealed('a', 1).ct.subarray(1) }
  assert.equal(parseBlob(plan, M, encodeBlob(plan, M, short, sealed('b', 2))), null, 'a half of the wrong size')
  const extra = padTo(utf8(canonicalize({ v: 1, kind: 'ballot', manifest: M, a: {}, b: {}, label: 'x' })), blobSize(plan))
  assert.equal(parseBlob(plan, M, extra), null, 'a stray member')
  // app-builds-v1 (section 20): the build is there exactly when the stage has a list, and the size doesn't change
  const named = encodeBlob(plan, M, sealed('a', 1), sealed('b', 2), undefined, 7)
  assert.equal(named.length, plain.length)
  assert.equal(parseBlob(plan, M, named, false, true)?.build, 7)
  assert.equal(parseBlob(plan, M, named), null, 'a build where the stage has no list')
  assert.equal(parseBlob(plan, M, plain, false, true), null, 'no build where the stage has a list')
  for (const bad of [-1, 1.5, '7']) assert.equal(parseBlob(plan, M, encodeBlob(plan, M, sealed('a', 1), sealed('b', 2), undefined, bad as number), false, true), null, `build ${bad}`)

  const keys = await Promise.all([0, 1, 2].map(() => crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])))
  const spkis = await Promise.all(keys.map(async (k) => new Uint8Array(await crypto.subtle.exportKey('spki', k.publicKey))))
  const wire = new Uint8Array([1, 2, 3])
  const r = { manifest: M, blob: await blobHash(wire), at: 1_700_000_000_000 }
  const sigs = await Promise.all(keys.map(async (k, i) => ({
    key: await intakeKeyId(spkis[i]!),
    sig: toBase64Url(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, k.privateKey, intakeReceiptPayload(r) as BufferSource))),
  })))
  assert.equal(await verifyIntakeReceipt({ ...r, sigs }, wire, spkis, 3), true)
  assert.equal(await verifyIntakeReceipt({ ...r, sigs: [sigs[0]!, sigs[0]!] }, wire, spkis, 2), false, 'one key twice')
  assert.equal(await verifyIntakeReceipt({ ...r, sigs }, new Uint8Array([9]), spkis, 1), false, 'another blob')
  assert.equal(await verifyIntakeReceipt({ ...r, at: r.at + 1, sigs }, wire, spkis, 1), false, 'another time')
  assert.equal(await verifyIntakeReceipt({ ...r, sigs }, wire, spkis.slice(1), 3), false, 'an unpinned key')
  assert.deepEqual(intakeReceiptPayload(r), new Uint8Array([...utf8('devote-record/intake-receipt/v1'), 0, ...utf8(canonicalize({ at: r.at, blob: r.blob, manifest: M }))]))
})

test('no half makes arrival throw: text that is not Unicode, base64url that does not decode, counters past 32 bits, deep nesting', async () => {
  const wrap = (o: unknown, role: 'a' | 'b') => padTo(utf8(typeof o === 'string' ? o : JSON.stringify(o)), halfSize(plan, role))
  const c = { choice: { value: 'a'.repeat(64) } }
  const t = Object.fromEntries(plan.tables.map(({ id }) => [id, { nonce: 'AAAA', publicShare: 'AAAA', share: 'AAAA' }]))
  const a = { v: 1, role: 'a', manifest: 3, label: 'L', chainKey: 'A'.repeat(43), epoch: 0, seq: 1, spki: 'AAAA', commitments: c, tables: t, sig: 'A'.repeat(86) }
  const b = { v: 1, role: 'b', manifest: 3, commitments: c, tables: t }
  assert.deepEqual(await arriveA(plan, 3, wrap(a, 'a')), { kind: 'drop', reason: 'bad signature' })
  assert.equal((await arriveB(plan, 3, wrap(b, 'b'))).kind, 'ok')
  const shape = [
    { label: '\ud800' }, { label: 'x\udc00' }, { epoch: 2 ** 32 }, { seq: 2 ** 32 }, { seq: 0 }, { spki: 'A' }, { spki: 'AAAAA' }, { commitments: { '\ud800': c.choice } },
    { commitments: { choice: { '\udfff': 'a'.repeat(64) } } }, { tables: { ...t, totals: { ...t.totals, nonce: 'A' } } },
  ]
  for (const x of shape) assert.deepEqual(await arriveA(plan, 3, wrap({ ...a, ...x }, 'a')), { kind: 'drop', reason: 'not a half of A' }, JSON.stringify(x))
  assert.equal((await arriveA(plan, 3, wrap({ ...a, seq: 2 ** 32 - 1, epoch: 2 ** 32 - 1 }, 'a')) as { reason?: string }).reason, 'bad signature')
  assert.deepEqual(await arriveB(plan, 3, wrap({ ...b, tables: { ...t, totals: { ...t.totals, share: 'A' } } }, 'b')), { kind: 'drop', reason: 'not a half of B' })
  for (const x of ['['.repeat(5000), 'null', '1e999', '{"__proto__":1}', '']) {
    assert.equal((await arriveA(plan, 3, wrap(x, 'a'))).kind, 'drop')
    assert.equal((await arriveB(plan, 3, wrap(x, 'b'))).kind, 'drop')
  }
})
