import assert from 'node:assert/strict'
import { readFileSync, writeFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  auditReceivedTree, buildChainLeaf, buildReceivedTree, chainShardPath, chainSlot, checkBoundRecord, checkReceivedStage, deriveChainKey, dummyLeaf, maxShardBits, usesBoundRecord,
  openView, shardOf, type BoundRecord, type ChainLeaf, type ChainShard, type ReceivedBallot, type ReceivedBody,
} from '../src/bound.ts'
import { fromHex, toBase64Url, toHex } from '../src/bytes.ts'
import { testRoles } from './support/roles.ts'
import { commitment, type Commitments } from '../src/commitment.ts'
import { validateEnvelope, type Envelope } from '../src/envelope.ts'
import { recountStage } from '../src/recount.ts'

const M = 7
const CHOICES = ['aye', 'no', 'abstain']

type Sent = { commitments: Commitments; openings: NonNullable<BoundRecord['ballot']>['fields'] }

/** A ballot's salted commitments and their openings, as the phone makes them (SPEC.md section 6). */
async function makeBallot(choice: string, constituency = 'E14000530', salt?: (i: number) => Uint8Array): Promise<Sent> {
  const values: Record<string, Record<string, string | boolean>> = { choice: { value: choice }, area: { constituency, nation: 'E92000001' } }
  const commitments: Commitments = {}
  const openings: Sent['openings'] = {}
  let i = 0
  for (const [field, levels] of Object.entries(values)) {
    commitments[field] = {}
    openings[field] = {}
    for (const [level, value] of Object.entries(levels)) {
      const s = salt ? salt(i++) : crypto.getRandomValues(new Uint8Array(32))
      commitments[field]![level] = await commitment(field, level, value, s)
      openings[field]![level] = { value, salt: toBase64Url(s) }
    }
  }
  return { commitments, openings }
}

const recv = (s: Sent, epoch: number, seq: number, extra: Partial<ReceivedBallot> = {}): ReceivedBallot => ({ epoch, seq, commitments: s.commitments, late: false, coercion: false, ...extra })
const record = (epoch: number, ballot: { seq: number; sent: Sent } | null): BoundRecord => ({ v: 1, scheme: 'bound-record-v1', manifest: M, epoch, ballot: ballot && { seq: ballot.seq, fields: ballot.sent.openings } })
const key = () => crypto.getRandomValues(new Uint8Array(32))

/** A stage with some voters' chains plus dummies, in 4 shards. */
async function stage(chains: { key: Uint8Array; ballots: ReceivedBallot[]; keyEpoch?: number }[], dummies = 20) {
  const leaves: ChainLeaf[] = []
  for (const c of chains) if (c.ballots.length) leaves.push(await buildChainLeaf(c.key, c.ballots, c.keyEpoch ?? 0))
  for (let i = 0; i < dummies; i++) leaves.push(await dummyLeaf())
  const tree = await buildReceivedTree(M, leaves, 2)
  const shardFor = async (k: Uint8Array) => tree.shards[shardOf(await chainSlot(k), 2)]!
  const check = async (k: Uint8Array, r: unknown, opts: { deviceEpoch?: number } = {}) => checkBoundRecord({ record: r, chainKey: k, received: tree.body, shard: await shardFor(k), choices: CHOICES, ...opts })
  return { tree, shardFor, check }
}

test('an honest voter: the record is the last ballot received, before the cutoff', async () => {
  const alice = key()
  const aye = await makeBallot('aye')
  const s = await stage([{ key: alice, ballots: [recv(aye, 0, 1)] }])
  const r = await s.check(alice, record(0, { seq: 1, sent: aye }))
  assert.equal(r.verdict, 'received')
  assert.equal(r.pass, true)
  assert.equal(r.ballots, 1)
  assert.equal(r.choice, 'aye')
  assert.deepEqual(r.fields, { choice: { value: 'aye' }, area: { constituency: 'E14000530', nation: 'E92000001' } })
  // at a stage that takes delegation instructions the same record reads bound-record-v2 (17.7), and nothing else
  assert.equal((await s.check(alice, { ...record(0, { seq: 1, sent: aye }), scheme: 'bound-record-v2' })).verdict, 'received')
  assert.equal((await s.check(alice, { ...record(0, { seq: 1, sent: aye }), scheme: 'bound-record-v3' })).verdict, 'fail')
})

test('a voter who changed their mind: the last ballot passes and the count shows both', async () => {
  const k = key()
  const [aye, no] = [await makeBallot('aye'), await makeBallot('no')]
  const s = await stage([{ key: k, ballots: [recv(aye, 0, 1), recv(no, 0, 2)] }])
  const r = await s.check(k, record(0, { seq: 2, sent: no }))
  assert.equal(r.verdict, 'received')
  assert.equal(r.ballots, 2)
  assert.equal(r.choice, 'no')
})

test('no ballot sent and none received reads "none", not a pass', async () => {
  const k = key()
  const s = await stage([{ key: key(), ballots: [recv(await makeBallot('aye'), 0, 1)] }])
  const r = await s.check(k, record(0, null))
  assert.equal(r.verdict, 'none')
  assert.equal(r.pass, false)
  assert.equal(r.ballots, 0)
})

// Round 11 attacks: a bad app on the voter's phone, a clean reader after close.

test('attack: the record points at another key\'s ballot (level 1 is not enough)', async () => {
  const [alice, bob] = [key(), key()]
  const aliceSent = await makeBallot('no')
  const bobSent = await makeBallot('aye')
  const s = await stage([{ key: alice, ballots: [recv(aliceSent, 0, 1)] }, { key: bob, ballots: [recv(bobSent, 0, 1)] }])
  // A poisoned build sends "no" for Alice and writes Bob's "aye" ballot into Alice's record.
  const r = await s.check(alice, record(0, { seq: 1, sent: bobSent }))
  assert.equal(r.verdict, 'fail')
  assert.equal(r.pass, false)
  assert.equal(r.ballots, 1)
})

test('attack: a true ballot, then a flip (level 2 is not enough)', async () => {
  const k = key()
  const [aye, no] = [await makeBallot('aye'), await makeBallot('no')]
  const s = await stage([{ key: k, ballots: [recv(aye, 0, 1), recv(no, 0, 2)] }])
  const r = await s.check(k, record(0, { seq: 1, sent: aye }))
  assert.equal(r.verdict, 'fail')
  assert.equal(r.ballots, 2, 'the count also exposes the ballot the voter never made')
  // Claiming the true ballot is the second one doesn't help: its digest isn't the head's.
  assert.equal((await s.check(k, record(0, { seq: 2, sent: aye }))).verdict, 'fail')
})

test('attack: the ballot is dropped', async () => {
  const k = key()
  const aye = await makeBallot('aye')
  const nothing = await stage([])
  assert.equal((await nothing.check(k, record(0, { seq: 1, sent: aye }))).verdict, 'fail')
  // The first ballot arrives, the change of mind is dropped, and the record shows the change.
  const no = await makeBallot('no')
  const s = await stage([{ key: k, ballots: [recv(aye, 0, 1)] }])
  const r = await s.check(k, record(0, { seq: 2, sent: no }))
  assert.equal(r.verdict, 'fail')
  assert.equal(r.ballots, 1)
})

test('attack: the ballot is delayed past the cutoff', async () => {
  const k = key()
  const aye = await makeBallot('aye')
  const s = await stage([{ key: k, ballots: [recv(aye, 0, 1, { late: true })] }])
  const r = await s.check(k, record(0, { seq: 1, sent: aye }))
  assert.equal(r.verdict, 'late')
  assert.equal(r.pass, false)
})

test('attack: a fake record (an opening that does not match what was sent)', async () => {
  const k = key()
  const no = await makeBallot('no')
  const s = await stage([{ key: k, ballots: [recv(no, 0, 1)] }])
  const forged = structuredClone(no)
  forged.openings.choice!.value!.value = 'aye'
  assert.equal((await s.check(k, record(0, { seq: 1, sent: forged }))).verdict, 'fail')
  assert.equal((await s.check(k, { ...record(0, { seq: 1, sent: no }), manifest: M + 1 })).verdict, 'fail')
  assert.equal((await s.check(k, { nonsense: true })).verdict, 'fail')
  // A record never carries a chain key, so it can't name the chain it is checked against.
  assert.equal((await s.check(k, { ...record(0, { seq: 1, sent: no }), chainKey: toHex(k) })).verdict, 'fail')
})

test('coercion mode: the reader shows the note, and it stays after a later ballot', async () => {
  const k = key()
  const [aye, no] = [await makeBallot('aye'), await makeBallot('no')]
  const s = await stage([{ key: k, ballots: [recv(aye, 0, 1, { coercion: true }), recv(no, 0, 2)] }])
  const r = await s.check(k, record(0, { seq: 2, sent: no }))
  assert.equal(r.verdict, 'coercion-note')
  assert.equal(r.pass, false)
})

// Round 12, TLA12-2: a recovered phone's backup can miss the last ballot.

test('stale: a record from an older key epoch reads "stale", never a pass', async () => {
  const k = key()
  const [aye, no] = [await makeBallot('aye'), await makeBallot('no')]
  // She cast twice under epoch 0; the daily backup holds only the first; she recovered (epoch 1).
  const recovered = await stage([{ key: k, ballots: [recv(aye, 0, 1), recv(no, 0, 2)], keyEpoch: 1 }])
  const r = await recovered.check(k, record(0, { seq: 1, sent: aye }))
  assert.equal(r.verdict, 'stale')
  assert.equal(r.pass, false)
  // The same mismatch without a newer key epoch is a flip, so it fails.
  const same = await stage([{ key: k, ballots: [recv(aye, 0, 1), recv(no, 0, 2)], keyEpoch: 0 }])
  assert.equal((await same.check(k, record(0, { seq: 1, sent: aye }))).verdict, 'fail')
  // A recovery after close: only the reading device knows its newer epoch.
  assert.equal((await same.check(k, record(0, { seq: 1, sent: aye }), { deviceEpoch: 1 })).verdict, 'stale')
  // A record from the current epoch that matches still passes after a recovery.
  const after = await stage([{ key: k, ballots: [recv(aye, 0, 1), recv(no, 1, 1)], keyEpoch: 1 }])
  assert.equal((await after.check(k, record(1, { seq: 1, sent: no }))).verdict, 'received')
})

test('stale with a bad app: an old-epoch flipped record is never a pass', async () => {
  const k = key()
  const [aye, no] = [await makeBallot('aye'), await makeBallot('no')]
  const s = await stage([{ key: k, ballots: [recv(no, 1, 1)], keyEpoch: 1 }])
  const r = await s.check(k, record(0, { seq: 1, sent: aye }))
  assert.equal(r.verdict, 'stale')
  assert.equal(r.pass, false)
})

test('a record with no ballot exposes ballots the voter never made', async () => {
  const k = key()
  const s = await stage([{ key: k, ballots: [recv(await makeBallot('no'), 0, 1)] }])
  const r = await s.check(k, record(0, null))
  assert.equal(r.verdict, 'fail')
  assert.equal(r.ballots, 1)
  const recovered = await stage([{ key: k, ballots: [recv(await makeBallot('no'), 0, 1)], keyEpoch: 1 }])
  assert.equal((await recovered.check(k, record(0, null))).verdict, 'stale')
})

test('kill independence: the check says received, never counted; carried ballots are not counted in', async () => {
  const k = key()
  const aye = await makeBallot('aye')
  const ballots = [recv(aye, 0, 1)]
  // The leaf has no input for what counted, a kill or a carry, so a killed label's leaf is the same bytes.
  assert.deepEqual(await buildChainLeaf(k, ballots, 0), await buildChainLeaf(k, ballots, 0))
  const s = await stage([{ key: k, ballots }])
  const r = await s.check(k, record(0, { seq: 1, sent: aye }))
  assert.deepEqual(Object.keys(r).sort(), ['ballots', 'choice', 'fields', 'pass', 'reason', 'verdict'])
  assert.ok(!/count/i.test(r.reason))
  assert.equal(r.ballots, 1)
})

test('leaves: a dummy looks like a real leaf, and only its own chain key opens a view', async () => {
  const k = key()
  const real = await buildChainLeaf(k, [recv(await makeBallot('aye'), 0, 1)], 0)
  const dummy = await dummyLeaf()
  assert.equal(real.sealed.length, dummy.sealed.length)
  assert.equal(real.slot.length, dummy.slot.length)
  assert.ok(await openView(k, real.sealed))
  assert.equal(await openView(key(), real.sealed), null)
  assert.equal(await openView(k, dummy.sealed), null)
})

test('chain keys: derived per stage from the label secret', async () => {
  const secret = key()
  const a = await deriveChainKey(secret, 7)
  assert.deepEqual(a, await deriveChainKey(secret, 7))
  assert.notDeepEqual(a, await deriveChainKey(secret, 8))
  assert.notDeepEqual(a, await deriveChainKey(key(), 7))
  assert.equal(a.length, 32)
})

test('shards: tampering, the wrong shard and a wrong root are refused, not answered', async () => {
  const k = key()
  const aye = await makeBallot('aye')
  const s = await stage([{ key: k, ballots: [recv(aye, 0, 1)] }])
  const shard = await s.shardFor(k)
  const ok = (sh: unknown, body: ReceivedBody = s.tree.body) => checkBoundRecord({ record: record(0, { seq: 1, sent: aye }), chainKey: k, received: body, shard: sh })
  assert.equal((await ok(shard)).verdict, 'received')
  // The server hides another leaf in the shard: the shard no longer hashes to the root.
  const mine = await chainSlot(k)
  const dropped: ChainShard = structuredClone(shard)
  dropped.leaves.splice(dropped.leaves.findIndex((l) => l.slot !== mine), 1)
  await assert.rejects(ok(dropped), /root/)
  const edited: ChainShard = structuredClone(shard)
  edited.leaves[0]!.head = '00'.repeat(32)
  await assert.rejects(ok(edited), /root/)
  const other = s.tree.shards.find((x) => x.shard !== shard.shard)!
  await assert.rejects(ok(other), /shard/)
  await assert.rejects(ok(shard, { ...s.tree.body, root: 'ff'.repeat(32) }), /root/)
})

test('audit: all shards hash to the root and hold leafCount leaves', async () => {
  const s = await stage([{ key: key(), ballots: [recv(await makeBallot('aye'), 0, 1)] }], 30)
  assert.deepEqual(await auditReceivedTree(s.tree.shards, s.tree.body), ['shards are too small: at most 0 shard bits for 31 leaves'])
  const big = await buildReceivedTree(M, await Promise.all(Array.from({ length: 2100 }, () => dummyLeaf())))
  assert.equal(big.body.shardBits, 1)
  assert.deepEqual(await auditReceivedTree(big.shards, big.body), [])
  assert.match((await auditReceivedTree(big.shards.slice(1), big.body)).join(), /missing/)
  assert.match((await auditReceivedTree(big.shards, { ...big.body, leafCount: 2099 })).join(), /2100 leaves/)
  assert.equal(maxShardBits(1023), 0)
  assert.equal(maxShardBits(4096), 2)
  assert.equal(chainShardPath(M, 10, 12), 'chains/7/00a.json')
})

// Stage rules and the log.

const boundManifest = (tally = 'prio3-bound-v1'): Envelope => ({
  v: 1,
  type: 'manifest',
  schemes: { tally, record: 'bound-record-v1', cutoff: 'hidden-cutoff-v1', disclosure: 'sdc-kl-v1' },
  body: {
    stageId: 's1', billKey: 'gb-hoc-bill-1', legislation: { id: 'b1', jurisdiction: 'gb', title: 'Example Bill' }, stage: { id: 's1', label: 'Second reading' },
    opensAt: '2026-11-01T09:00Z', closesAt: '2026-11-08T09:00Z', choices: CHOICES, franchises: ['gb-ukparl'],
    disclosure: { k: 100, l: 2, ladders: {} }, carryFrom: [], retentionUntil: '2028-11-08T09:00Z',
    tableFields: {}, tables: [{ id: 'totals', fields: [] }], roles: testRoles(),
  },
})

test('stage rules: one received entry, nothing per ballot, no reveal-and-count', async () => {
  const s = await stage([{ key: key(), ballots: [recv(await makeBallot('aye'), 0, 1)] }])
  const received: Envelope = { v: 1, type: 'received', body: { ...s.tree.body, manifest: 0, shardBits: 0 } }
  assert.ok(validateEnvelope(received).ok)
  assert.ok(validateEnvelope(boundManifest()).ok)
  assert.equal(validateEnvelope({ ...received, body: { ...received.body, nullifiers: [] } }).ok, false)

  const good = checkReceivedStage([{ index: 0, envelope: boundManifest() }, { index: 1, envelope: received }], 0)
  assert.deepEqual(good.issues, [])
  assert.equal(good.received?.root, s.tree.body.root)

  const ballot: Envelope = { v: 1, type: 'ballot', body: { manifest: 0 } }
  const reveal: Envelope = { v: 1, type: 'reveal', body: { manifest: 0, rows: [] } }
  const bad = checkReceivedStage([{ index: 0, envelope: boundManifest('reveal-and-count-v1') }, { index: 1, envelope: ballot }, { index: 2, envelope: reveal }, { index: 3, envelope: received }, { index: 4, envelope: received }], 0)
  assert.equal(bad.received, null)
  assert.equal(bad.issues.filter((i) => i.severity === 'error').length, 4)

  const tiny = checkReceivedStage([{ index: 0, envelope: boundManifest() }, { index: 1, envelope: { ...received, body: { ...received.body, shardBits: 3 } } }], 0)
  assert.match(tiny.issues[0]!.message, /too small/)

  await assert.rejects(recountStage([{ index: 0, envelope: boundManifest() }], 0), /bound-record-v1/)
})

test('stage rules where collectives count too: the same, with the delegation tree\'s root', async () => {
  const s = await stage([{ key: key(), ballots: [recv(await makeBallot('aye'), 0, 1)] }])
  const v1 = boundManifest(), v2: Envelope = { ...v1, schemes: { ...v1.schemes, record: 'bound-record-v2', tally: 'prio3-bound-v2', delegation: 'standing-v1', stance: 'stance-v1' } }
  const { manifest: _m, ...delegations } = s.tree.body
  const received = (d?: object): Envelope => ({ v: 1, type: 'received', body: { ...s.tree.body, manifest: 0, shardBits: 0, ...(d ? { delegations: d } : {}) } })
  const check = (m: Envelope, r?: Envelope) => checkReceivedStage([{ index: 0, envelope: m }, ...(r ? [{ index: 1, envelope: r }] : [])], 0)
  assert.equal(usesBoundRecord(v2), true)
  const open = check(v2)
  assert.deepEqual([open.received, open.issues.map((i) => i.severity)], [null, ['warning']], 'an open stage')
  const good = check(v2, received({ ...delegations, shardBits: 0 }))
  assert.deepEqual([good.issues, good.received?.delegations?.root], [[], delegations.root])
  assert.match(check(v2, received()).issues[0]!.message, /has no delegations/)
  assert.match(check(v1, received({ ...delegations, shardBits: 0 })).issues[0]!.message, /can't have/)
  assert.match(check(v2, received({ ...delegations, shardBits: 3 })).issues[0]!.message, /Delegation shards are too small/)
  await assert.rejects(recountStage([{ index: 0, envelope: v2 }], 0), /bound-record-v2/)
})

// Fixed vectors, for other implementations (the selection role, the phone, the record site).

async function vectors() {
  const fixed = (b: number) => new Uint8Array(32).fill(b)
  const chainKey = await deriveChainKey(fixed(0x11), M)
  const aye = await makeBallot('aye', 'E14000530', (i) => fixed(0x20 + i))
  const no = await makeBallot('no', 'E14000530', (i) => fixed(0x30 + i))
  const leaf = await buildChainLeaf(chainKey, [recv(aye, 0, 1), recv(no, 0, 2, { late: false, coercion: false })], 0)
  const padding = [0x40, 0x41, 0x42].map((b) => ({ slot: 'aa'.repeat(31) + b.toString(16), head: 'bb'.repeat(32), sealed: toBase64Url(new Uint8Array(80).fill(b)) }))
  const tree = await buildReceivedTree(M, [leaf, ...padding], 1)
  return {
    note: 'bound-record-v1 vectors (SPEC.md section 14). Regenerate with UPDATE_VECTORS=1 npm test.',
    labelSecret: '11'.repeat(32),
    manifest: M,
    chainKey: toHex(chainKey),
    slot: leaf.slot,
    ballots: [{ epoch: 0, seq: 1, commitments: aye.commitments, openings: aye.openings }, { epoch: 0, seq: 2, commitments: no.commitments, openings: no.openings }],
    leaf,
    received: tree.body,
    shards: tree.shards,
    record: record(0, { seq: 2, sent: no }),
  }
}

test('vectors: fixed inputs give the published values', async () => {
  const url = new URL('./vectors/bound-record-v1.json', import.meta.url)
  const v = await vectors()
  if (process.env.UPDATE_VECTORS) writeFileSync(url, `${JSON.stringify(v, null, 2)}\n`)
  assert.deepEqual(v, JSON.parse(readFileSync(url, 'utf8')))
  const r = await checkBoundRecord({ record: v.record, chainKey: fromHex(v.chainKey), received: v.received, shard: v.shards[shardOf(v.slot, v.received.shardBits)], choices: CHOICES })
  assert.equal(r.verdict, 'received')
  assert.equal(r.ballots, 2)
})
