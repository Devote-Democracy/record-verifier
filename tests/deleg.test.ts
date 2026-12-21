import assert from 'node:assert/strict'
import { test } from 'node:test'
import { toBase64Url } from '../src/bytes.ts'
import { commitment, type Commitments } from '../src/commitment.ts'
import { dummyLeaf, type ChainShard } from '../src/bound.ts'
import {
  buildDelegLeaf, buildDelegTree, checkDelegationManifest, checkDelegationRecord, checkRule, collectivePayload, countingStances, delegShardPath,
  delegSlot, deriveDelegChainKey, keyIdOf, partSigPayload, planKey, ruleDigest, sameBillTopics, selectDelegation, stanceInForce, stanceLockAt,
  stancePayload, type CollectiveBody, type DelegStage, type DelegationRecord, type ReceivedInstruction, type Rule, type StanceBody, type Witnessed,
} from '../src/deleg.ts'
import { shardOf } from '../src/bound.ts'
import { recordShares, type TablePlan } from '../src/tally.ts'

const plan: TablePlan = {
  choices: ['aye', 'no', 'abstain'],
  tableFields: { area: [{ level: 'constituency', values: ['C1', 'C2', 'C3'], parents: [0, 0, 0] }, { level: 'nation', values: ['N1'] }] },
  tables: [{ id: 'totals', fields: [] }, { id: 'area', fields: ['area'] }],
}
const M = 11

async function ed25519() {
  const k = await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']) as CryptoKeyPair
  const publicKey = toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', k.publicKey)))
  const sign = async (m: Uint8Array) => toBase64Url(new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, k.privateKey, m as BufferSource)))
  return { publicKey, keyId: 'adm-1', sign }
}

async function p256() {
  const k = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', k.publicKey))
  const sign = async (m: Uint8Array) => toBase64Url(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, k.privateKey, m as BufferSource)))
  return { spki: toBase64Url(spki), keyId: await keyIdOf(spki), sign }
}

test('the stance lock is 72 hours before close, or the open if later, on the hour', () => {
  assert.equal(stanceLockAt('2027-01-01T00:00:00Z', '2027-01-10T12:00:00Z'), '2027-01-07T12:00:00.000Z')
  assert.equal(stanceLockAt('2027-01-09T00:00:00Z', '2027-01-10T12:00:00Z'), '2027-01-09T00:00:00.000Z', 'a short stage locks at its open')
})

test('a delegation manifest: sorted topics, its lock, its plan key; a bill keeps its topics', async () => {
  const body = { opensAt: '2027-01-01T00:00:00Z', closesAt: '2027-01-10T12:00:00Z', topics: ['economy', 'health'], stanceLockAt: '2027-01-07T12:00:00.000Z', planKey: await planKey(plan), collectiveKeys: [{ keyId: 'admission-1', publicKey: 'A'.repeat(43) }] }
  assert.deepEqual(await checkDelegationManifest(body, plan), [])
  assert.equal((await checkDelegationManifest({ ...body, collectiveKeys: [] }, plan)).length, 1, 'the keys that admit collectives are named')
  assert.equal((await checkDelegationManifest({ ...body, topics: ['health', 'economy'] }, plan)).length, 1)
  assert.equal((await checkDelegationManifest({ ...body, planKey: '00' }, plan)).length, 1)
  assert.notEqual(await planKey(plan), await planKey({ ...plan, choices: ['a', 'b'] }), 'the plan key names the number of choices')
  assert.equal(await planKey(plan), await planKey({ ...plan, choices: ['object', 'support', 'neutral'] }), 'but not the choice ids')
  assert.deepEqual(sameBillTopics([{ billKey: 'b', topics: ['a'] }, { billKey: 'b', topics: ['a'] }]), [])
  assert.equal(sameBillTopics([{ billKey: 'b', topics: ['a'] }, { billKey: 'b', topics: ['c'] }]).length, 1)
})

test('stances count only signed, admitted, active and witnessed by the lock; carry fills later stages of the bill', async () => {
  const admission = await ed25519()
  const admin = await p256()
  const reg = async (index: number, status: 'active' | 'closed', witnessedAt: string): Promise<Witnessed<CollectiveBody>> => {
    const body: CollectiveBody = { collective: 'greens', status, keys: [{ keyId: admin.keyId, spki: admin.spki }], admission: { keyId: admission.keyId, sig: '' } }
    body.admission.sig = await admission.sign(collectivePayload(body))
    return { index, witnessedAt, body }
  }
  const stance = async (index: number, manifest: number, choice: string, witnessedAt: string | null, carry = true): Promise<Witnessed<StanceBody>> => {
    const body: StanceBody = { collective: 'greens', manifest, choice, carry, signedAt: '2027-01-02T00:00:00Z', keyId: admin.keyId, sig: '' }
    body.sig = await admin.sign(stancePayload(body))
    return { index, witnessedAt, body }
  }
  const stages: DelegStage[] = [
    { index: 10, billKey: 'b', choices: plan.choices, stanceLockAt: '2027-01-07T12:00:00.000Z' },
    { index: 20, billKey: 'b', choices: plan.choices, stanceLockAt: '2027-02-07T12:00:00.000Z' },
    { index: 30, billKey: 'b', choices: plan.choices, stanceLockAt: '2027-03-07T12:00:00.000Z' },
  ]
  const forged = await stance(13, 10, 'no', '2027-01-03T00:00:00Z')
  forged.body.choice = 'abstain'
  const { counting, invalid } = await countingStances({
    admissionKeys: [{ keyId: admission.keyId, publicKey: admission.publicKey }], stages,
    collectives: [await reg(1, 'active', '2027-01-01T00:00:00Z')],
    stances: [
      await stance(11, 10, 'aye', '2027-01-03T00:00:00Z'),
      await stance(12, 10, 'no', '2027-01-08T00:00:00Z'), // witnessed after the lock: never counts
      forged,
    ],
  })
  assert.equal(counting.get(10)?.get('greens')?.choice, 'aye')
  assert.deepEqual(invalid.map((x) => x.index), [12, 13])
  assert.equal(stanceInForce(counting, stages, 'greens', 20), 'aye', 'stance carry to the next stage')
  const noCarry = await countingStances({
    admissionKeys: [{ keyId: admission.keyId, publicKey: admission.publicKey }], stages,
    collectives: [await reg(1, 'active', '2027-01-01T00:00:00Z')], stances: [await stance(11, 10, 'aye', '2027-01-03T00:00:00Z', false)],
  })
  assert.equal(stanceInForce(noCarry.counting, stages, 'greens', 20), null, 'carry: false stops it')
  const closed = await countingStances({
    admissionKeys: [{ keyId: admission.keyId, publicKey: admission.publicKey }], stages,
    collectives: [await reg(1, 'active', '2027-01-01T00:00:00Z'), await reg(2, 'closed', '2027-02-01T00:00:00Z')],
    stances: [await stance(21, 20, 'no', '2027-02-02T00:00:00Z')],
  })
  assert.equal(closed.counting.get(20), undefined, 'a closed collective signs nothing that counts')
})

test('rules: shape, digest, and the part signature differs from a ballot signature', async () => {
  const r: Rule = { follow: [{ collective: 'greens', topics: 'all' }], policy: 'collective' }
  assert.deepEqual(checkRule(r), [])
  assert.deepEqual(checkRule({ follow: [], policy: 'collective' }), [], 'a revoke')
  assert.ok(checkRule({ ...r, policy: 'topic' }).length > 0, 'topic policy needs topicOrder')
  assert.ok(checkRule({ follow: [r.follow[0]!, r.follow[0]!], policy: 'collective' }).length > 0, 'no collective twice')
  assert.notEqual(await ruleDigest(r), await ruleDigest({ ...r, follow: [] }))
  const payload = new TextDecoder().decode(partSigPayload({ ballot: 'ab', dseq: 1, epoch: 0, label: 'L', manifest: M, part: 0, parts: 3, plan: 'pk', rule: 'rd' }))
  assert.ok(payload.startsWith('devote-record/part-sig/v1\u0000'))
})

test('selection, step 3: eligible by topic and stance, ordered by policy, part by choice index', () => {
  const stage = { topics: ['economy', 'health'], choices: plan.choices, planKey: 'pk', lockAt: '2027-01-07T12:00:00.000Z' }
  const stances: Record<string, string> = { greens: 'no', reds: 'aye', blues: 'abstain' }
  const inForce = (c: string) => stances[c] ?? null
  const plans = new Set(['pk'])
  const rule: Rule = { follow: [{ collective: 'reds', topics: ['defence'] }, { collective: 'greens', topics: 'all' }, { collective: 'blues', topics: ['health'] }], policy: 'collective' }
  assert.deepEqual(selectDelegation(rule, stage, inForce, plans), { collective: 'greens', choice: 'no', part: 1 }, 'reds is off-topic')
  const byTopic: Rule = { ...rule, policy: 'topic', topicOrder: ['health', 'economy'] }
  assert.deepEqual(selectDelegation(byTopic, stage, inForce, plans), { collective: 'greens', choice: 'no', part: 1 }, 'greens holds health (all), and is earlier than blues')
  const byTopic2: Rule = { follow: [{ collective: 'greens', topics: ['economy'] }, { collective: 'blues', topics: ['health'] }], policy: 'topic', topicOrder: ['health', 'economy'] }
  assert.deepEqual(selectDelegation(byTopic2, stage, inForce, plans), { collective: 'blues', choice: 'abstain', part: 2 }, 'the higher-ranked topic wins')
  assert.equal(selectDelegation(rule, stage, () => null, plans), null, 'no stance in force: nothing')
  assert.equal(selectDelegation(rule, stage, inForce, new Set()), null, 'no parts for this plan: nothing')
  assert.equal(selectDelegation({ ...rule, until: '2027-01-01T00:00:00Z' }, stage, inForce, plans), null, 'expired before L')
  assert.equal(selectDelegation({ follow: [], policy: 'collective' }, stage, inForce, plans), null, 'a revoke selects nothing')
})

/** The parts of one instruction for the plan, with their openings, as the phone makes them. */
async function makeParts(pk: string, area = 'C2') {
  const out: { plan: string; part: number; commitments: Commitments; open: DelegationRecord['instruction'] extends infer I ? I extends { parts: (infer P)[] } ? P : never : never }[] = []
  for (const [j, choice] of plan.choices.entries()) {
    const values = { choice: { value: choice }, area: { constituency: area } }
    const commitments: Commitments = {}
    const fields: Record<string, Record<string, { value: string; salt: string }>> = {}
    for (const [f, levels] of Object.entries(values)) {
      commitments[f] = {}; fields[f] = {}
      for (const [l, v] of Object.entries(levels)) {
        const s = crypto.getRandomValues(new Uint8Array(32))
        commitments[f]![l] = await commitment(f, l, v, s)
        fields[f]![l] = { value: v, salt: toBase64Url(s) }
      }
    }
    const shareSeed = toBase64Url(crypto.getRandomValues(new Uint8Array(32)))
    const vals = Object.fromEntries(Object.entries(fields).map(([f, ls]) => [f, Object.fromEntries(Object.entries(ls).map(([l, o]) => [l, o.value]))]))
    commitments.shares = await recordShares(plan, M, shareSeed, vals)
    out.push({ plan: pk, part: j, commitments, open: { plan: pk, part: j, shareSeed, fields } })
  }
  return out
}

test('a delegation record reads received for the last instruction, never applied; tampering fails', async () => {
  const pk = await planKey(plan)
  const secret = crypto.getRandomValues(new Uint8Array(32))
  const dk = await deriveDelegChainKey(secret, M)
  const rule1: Rule = { follow: [{ collective: 'greens', topics: 'all' }], policy: 'collective' }
  const rule2: Rule = { follow: [{ collective: 'reds', topics: 'all' }], policy: 'collective' }
  const p1 = await makeParts(pk), p2 = await makeParts(pk)
  const ins = (dseq: number, rule: Rule, ps: typeof p1, extra: Partial<ReceivedInstruction> = {}): ReceivedInstruction =>
    ({ epoch: 0, dseq, rule, parts: ps.map(({ plan: p, part, commitments }) => ({ plan: p, part, commitments })), late: false, coercion: false, ...extra })
  const mine = await buildDelegLeaf(dk, [ins(1, rule1, p1), ins(2, rule2, p2)], 0)
  const leaves = [mine, ...Array.from({ length: 40 }, dummyLeaf)]
  const { delegations, shards } = await buildDelegTree(M, leaves, 1)
  const shard = shards[shardOf(await delegSlot(dk), 1)]! as ChainShard
  const rec = (dseq: number, rule: Rule, ps: typeof p1, epoch = 0): DelegationRecord =>
    ({ v: 1, scheme: 'bound-record-v2', kind: 'delegation', manifest: M, epoch, instruction: { dseq, rule, parts: ps.map((x) => x.open) } })
  const check = (record: unknown, deviceEpoch?: number) => checkDelegationRecord({ record, dchainKey: dk, manifest: M, delegations, shard, plans: { [pk]: plan }, ...(deviceEpoch === undefined ? {} : { deviceEpoch }) })

  const ok = await check(rec(2, rule2, p2))
  assert.equal(ok.verdict, 'received')
  assert.equal(ok.instructions, 2)
  assert.equal((await check(rec(1, rule1, p1))).verdict, 'fail', 'an earlier instruction is not the last')
  assert.equal((await check(rec(2, rule1, p2))).verdict, 'fail', 'another rule than the one sent')
  const swapped = rec(2, rule2, p2)
  swapped.instruction!.parts[0] = { ...swapped.instruction!.parts[0]!, part: 1 }
  assert.equal((await check(swapped)).verdict, 'fail', 'parts must cover each choice once')
  const short = rec(2, rule2, p2.slice(0, 2))
  assert.equal((await check(short)).verdict, 'fail', 'a missing part')
  const relabel = rec(2, rule2, p2)
  relabel.instruction!.parts[0] = { ...relabel.instruction!.parts[0]!, fields: p2[1]!.open.fields }
  assert.equal((await check(relabel)).verdict, 'fail', "a part opening another choice than its index")
  assert.equal((await check({ v: 1, scheme: 'bound-record-v2', kind: 'delegation', manifest: M, epoch: 0, instruction: null })).verdict, 'fail', 'instructions received but the record shows none')
  assert.equal((await check(rec(1, rule1, p1), 1)).verdict, 'stale', 'from an older key: never a pass')

  // late and coercion notes, and a label that sent nothing
  const lk = await deriveDelegChainKey(crypto.getRandomValues(new Uint8Array(32)), M)
  const late = await buildDelegLeaf(lk, [ins(1, rule1, p1, { coercion: true }), ins(2, rule2, p2, { late: true })], 0)
  const t2 = await buildDelegTree(M, [late, ...Array.from({ length: 10 }, dummyLeaf)], 0)
  const r2 = await checkDelegationRecord({ record: rec(2, rule2, p2), dchainKey: lk, manifest: M, delegations: t2.delegations, shard: t2.shards[0], plans: { [pk]: plan } })
  assert.equal(r2.verdict, 'late')
  const none = await checkDelegationRecord({ record: { v: 1, scheme: 'bound-record-v2', kind: 'delegation', manifest: M, epoch: 0, instruction: null }, dchainKey: await deriveDelegChainKey(secret, M + 1), manifest: M, delegations: t2.delegations, shard: t2.shards[0], plans: { [pk]: plan } })
  assert.equal(none.verdict, 'none')
  assert.equal(delegShardPath(M, 1, 1), `delegs/${M}/1.json`)
})
