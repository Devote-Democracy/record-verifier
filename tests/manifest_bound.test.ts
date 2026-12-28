// A bound-record stage's manifest (SPEC.md 15.11): built from Appendix A's ladders, with its roles' keys and no row-era
// fields; each departure is caught by the schema or by checkBoundManifest.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { Envelope } from '../src/envelope.ts'
import { validateEnvelope } from '../src/envelope.ts'
import { BOUND_SCHEMES, BOUND_SCHEMES_SHA256, DELEG_SCHEMES, DELEG_SCHEMES_SHA256, GB_LADDERS, checkBoundManifest } from '../src/manifest_bound.ts'
import { checkDelegationManifest, planKey } from '../src/deleg.ts'
import { blobSize } from '../src/intake.ts'
import { tablePlanOf } from '../src/tally.ts'
import { testRoles } from './support/roles.ts'

const area = [
  { level: 'constituency', values: ['E14000530', 'E14000531', 'S14000001', 'W07000041'], parents: [0, 0, 1, 2] },
  { level: 'region', values: ['E12000007', 'S92000003', 'W92000004'], parents: [0, 1, 2] },
  { level: 'nation', values: ['E92000001', 'S92000003', 'W92000004'] },
]
const manifest = (over: Record<string, unknown> = {}, schemes: Record<string, unknown> = BOUND_SCHEMES): Envelope => ({
  v: 1, type: 'manifest', schemes,
  body: {
    stageId: 's1', billKey: 'gb-hoc-bill-1', legislation: { id: 'b1', jurisdiction: 'gb', title: 'Example Bill' }, stage: { id: 's1', label: 'Second reading' },
    opensAt: '2026-12-20T09:00:00Z', closesAt: '2026-12-27T18:00:00Z', choices: ['aye', 'no', 'abstain'], franchises: ['gb-ukparl'],
    disclosure: { k: 100, l: 2, minChoiceSupport: 10, ladders: { area: ['constituency', 'region', 'nation'], age: ['5y', '10y', '20y'], sex: ['value'], ethnicity: ['detailed', 'broad'] } },
    carryFrom: [], retentionUntil: '2028-12-27T18:00:00Z',
    tableFields: { area, ...GB_LADDERS },
    tables: [{ id: 'totals', fields: [] }, { id: 'area', fields: ['area'] }, { id: 'age', fields: ['age'] }, { id: 'sex', fields: ['sex'] }, { id: 'ethnicity', fields: ['ethnicity'] }],
    roles: testRoles(),
    ...over,
  },
})

test('a v19 stage manifest validates and checks', () => {
  const m = manifest()
  const r = validateEnvelope(m)
  assert.ok(r.ok, JSON.stringify(r))
  assert.deepEqual(checkBoundManifest(m), [])
  assert.equal(GB_LADDERS.ethnicity[0]!.values.length, 19)
  assert.equal(GB_LADDERS.age[0]!.values.length, 15)
  // the whole plan fits one blob size class a phone can send
  assert.ok(blobSize(tablePlanOf(m)!) <= 256 * 1024)
})

test('row-era fields are refused, and roles are required', () => {
  assert.equal(validateEnvelope(manifest({ groupRoots: {} })).ok, false)
  assert.equal(validateEnvelope(manifest({ encryption: { keyId: 'k', publicKey: 'AAAA' } })).ok, false)
  assert.equal(validateEnvelope(manifest({ roles: undefined })).ok, false)
  assert.equal(validateEnvelope(manifest({ tables: undefined })).ok, false)
})

test('the checks: schemes, whole hours, a day at least, three different keys, a receipt quorum', () => {
  const has = (m: Envelope, re: RegExp) => assert.ok(checkBoundManifest(m).some((p) => re.test(p)), `${re}: ${checkBoundManifest(m).join('; ')}`)
  has(manifest({}, { ...BOUND_SCHEMES, cutoff: undefined }), /schemes\.cutoff/)
  has(manifest({ closesAt: '2026-12-27T18:30:00Z' }), /closesAt must be on the hour/)
  has(manifest({ opensAt: '2026-12-27T00:00:00Z' }), /at least the 24 hours/)
  const roles = testRoles()
  has(manifest({ roles: { ...roles, b: roles.a } }), /three different keys/)
  has(manifest({ roles: { ...roles, a: { hpke: 'AAAA' } } }), /roles\.a\.hpke/)
  has(manifest({ roles: { ...roles, intake: { ...roles.intake, quorum: 2 } } }), /quorum/)
  const badParents = { ...GB_LADDERS, age: [{ ...GB_LADDERS.age[0]!, parents: [9] }, GB_LADDERS.age[1]!, GB_LADDERS.age[2]!] }
  has(manifest({ tableFields: { area, ...badParents } }), /table plan/)
})

test('a standing-delegation stage (SPEC.md 17.1): six schemes, topics, its lock and plan key', async () => {
  const plan = tablePlanOf(manifest())!
  const deleg = { topics: ['economy', 'health'], stanceLockAt: '2026-12-24T18:00:00.000Z', planKey: await planKey(plan), collectiveKeys: [{ keyId: 'admission-1', publicKey: 'A'.repeat(43) }] }
  const m = manifest(deleg, DELEG_SCHEMES)
  const r = validateEnvelope(m)
  assert.ok(r.ok, JSON.stringify(r))
  assert.deepEqual(checkBoundManifest(m), [])
  assert.deepEqual(await checkDelegationManifest(m.body as never, plan), [])
  assert.equal(validateEnvelope(manifest({}, DELEG_SCHEMES)).ok, false, 'topics, stanceLockAt, planKey and collectiveKeys are required')
  const { collectiveKeys: _k, ...noKeys } = deleg
  assert.equal(validateEnvelope(manifest(noKeys, DELEG_SCHEMES)).ok, false, 'collectiveKeys is required')
  assert.equal(validateEnvelope(manifest(deleg, { ...DELEG_SCHEMES, tally: 'prio3-bound-v1' })).ok, false, 'delegation needs prio3-bound-v2')
  assert.ok(checkBoundManifest(manifest(deleg, { ...BOUND_SCHEMES, delegation: 'standing-v1' })).length > 0, 'all six schemes, together')
})

test('collective, stance and a v2 received entry validate', () => {
  const b64 = 'AAAA'
  assert.ok(validateEnvelope({ v: 1, type: 'collective', schemes: { stance: 'stance-v1' }, body: { collective: 'greens', status: 'active', keys: [{ keyId: b64, spki: b64 }], admission: { keyId: 'k1', sig: b64 } } }).ok)
  assert.ok(validateEnvelope({ v: 1, type: 'stance', schemes: { stance: 'stance-v1' }, body: { collective: 'greens', manifest: 3, choice: 'aye', carry: true, signedAt: '2026-12-21T10:00:00Z', keyId: b64, sig: b64 } }).ok)
  assert.equal(validateEnvelope({ v: 1, type: 'stance', body: { collective: 'greens', manifest: 3, choice: 'aye', carry: true, signedAt: '2026-12-21T10:00:00Z', keyId: b64, sig: b64, reason: 'x' } }).ok, false, 'reasons stay off the log')
  const root = '0'.repeat(64)
  assert.ok(validateEnvelope({ v: 1, type: 'received', body: { manifest: 3, root, shardBits: 0, leafCount: 5, delegations: { root, shardBits: 0, leafCount: 5 } } }).ok)
})

test('follows-v1 (17.5): the body A publishes, its floor, and its schema', async () => {
  const { followsBody, latestFollows, FOLLOWS_FLOOR } = await import('../src/index.ts')
  const counts = new Map([['greens', 240], ['reds', 95], ['blues', 0], ['tiny', 3]])
  const noise = (f: string, n: number) => (f === 'reds' ? 7 : f === 'greens' ? -4 : 0) + 0 * n
  const b = followsBody(12, '2027-01-10T18:00:00Z', counts, noise)
  assert.deepEqual(b.counts, { greens: 236, reds: 102 }, 'noised, below the floor left out, nobody-follows left out')
  assert.equal(b.floor, FOLLOWS_FLOOR)
  assert.ok(validateEnvelope({ v: 1, type: 'follows', body: b }).ok)
  assert.equal(validateEnvelope({ v: 1, type: 'follows', body: { ...b, counts: { greens: 0 } } }).ok, false, 'no zero counts')
  assert.equal(validateEnvelope({ v: 1, type: 'follows', body: { ...b, labels: ['x'] } }).ok, false, 'nothing else on the log')
  const later = followsBody(13, '2027-02-01T18:00:00Z', new Map([['greens', 300]]), () => 0)
  assert.equal(latestFollows([later, b])?.manifest, 13)
  assert.equal(latestFollows([]), null)
})

test('approved app builds: the list and its scheme come together (section 20)', () => {
  const on = { ...BOUND_SCHEMES, builds: 'app-builds-v1' }
  const m = manifest({ builds: [3, 7] }, on)
  assert.ok(validateEnvelope(m).ok, JSON.stringify(validateEnvelope(m)))
  assert.deepEqual(checkBoundManifest(m), [])
  assert.ok(checkBoundManifest(manifest({}, on)).some((p) => /builds lists/.test(p)))
  assert.ok(checkBoundManifest(manifest({ builds: [3] })).some((p) => /needs schemes\.builds/.test(p)))
  assert.equal(validateEnvelope(manifest({ builds: [] }, on)).ok, false)
})

test('either hash: a stage names one tally scheme, of the kind its record scheme needs', () => {
  assert.deepEqual(checkBoundManifest(manifest({}, BOUND_SCHEMES_SHA256)), [])
  assert.ok(validateEnvelope(manifest({}, BOUND_SCHEMES_SHA256)).ok)
  assert.equal(tablePlanOf(manifest({}, BOUND_SCHEMES_SHA256))!.tally, 'prio3-bound-sha256-v1')
  assert.equal(tablePlanOf(manifest())!.tally, 'prio3-bound-v1')
  for (const tally of ['prio3-bound-sha256-v2', 'prio3-bound-v3', undefined]) assert.match(checkBoundManifest(manifest({}, { ...BOUND_SCHEMES, tally })).join(), /schemes\.tally must be prio3-bound-v1 or prio3-bound-sha256-v1/)
  assert.equal(tablePlanOf(manifest({}, { ...BOUND_SCHEMES, tally: 'prio3-bound-v3' })), null, 'an unknown scheme has no plan to shard or count with')
  assert.ok(checkBoundManifest(manifest({}, { ...DELEG_SCHEMES_SHA256, tally: 'prio3-bound-sha256-v1' })).some((p) => /must be prio3-bound-v2 or prio3-bound-sha256-v2/.test(p)))
})
