// The version 2 A half (SPEC.md 17.3): an ordinary ballot's (kind "ballot") and a part's (kind "deleg-part"). A part passes
// arrival only for its carrier's plan, as one of n parts for the plan's n choices, signed over the part-sig domain; a ballot's
// signature can't make a part, nor a part's a ballot; B's half is 15.9's for both.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { commitment, type Commitments } from '../src/commitment.ts'
import { planKey, type Rule } from '../src/deleg.ts'
import { arriveA, arriveB, makeHalves, padHalf } from '../src/halves.ts'
import { arriveA2, makePartSet, parseHalfA2, toHalfA2, type HalfPart } from '../src/parts.ts'
import { canonicalize, utf8 } from '../src/canonical.ts'
import { castShares, type TablePlan } from '../src/tally.ts'

const M = 7
const plan: TablePlan = {
  tally: 'prio3-bound-sha256-v2',
  choices: ['aye', 'no', 'abstain'],
  tableFields: { area: [{ level: 'constituency', values: ['C1', 'C2', 'C3'], parents: [0, 0, 0] }, { level: 'nation', values: ['N1'] }] },
  tables: [{ id: 'totals', fields: [] }, { id: 'area', fields: ['area'] }],
}
const rule: Rule = { follow: [{ collective: 'Gr33ns_uid', topics: 'all' }, { collective: 'cyclists', topics: ['14'] }], policy: 'collective' }

async function votingKey() {
  const k = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', k.publicKey))
  const sign = async (m: Uint8Array) => new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, k.privateKey, m as BufferSource))
  return { spki, sign }
}

async function sharesOf(choice: string) {
  const values = { choice: { value: choice }, area: { constituency: 'C2' } }
  const commitments: Commitments = {}
  for (const [f, levels] of Object.entries(values)) {
    commitments[f] = {}
    for (const [l, v] of Object.entries(levels)) commitments[f]![l] = await commitment(f, l, v, crypto.getRandomValues(new Uint8Array(32)))
  }
  const cast = await castShares(plan, M, choice, values)
  commitments.shares = cast.shares
  return { commitments, tables: cast.tables }
}

let signs = 0
async function partSet(key: Awaited<ReturnType<typeof votingKey>>, extra: Partial<{ dseq: number; rule: Rule; plan: string; parts: number }> = {}) {
  const parts = await Promise.all(Array.from({ length: extra.parts ?? 3 }, (_, j) => sharesOf(plan.choices[j % 3]!)))
  return makePartSet({
    manifest: M, label: 'label-1', dchainKey: new Uint8Array(32).fill(5), epoch: 2, dseq: extra.dseq ?? 1, spki: key.spki,
    plan: extra.plan ?? await planKey(plan), rule: extra.rule ?? rule, parts, sign: (m) => { signs++; return key.sign(m) },
  })
}
const part = async (key: Awaited<ReturnType<typeof votingKey>>, j: number, extra: Parameters<typeof partSet>[1] = {}) => (await partSet(key, extra))[j]!

test('each part of a set arrives as a part, with its digest; B\'s half is an ordinary one; the set is signed once', async () => {
  const key = await votingKey()
  const pk = await planKey(plan)
  signs = 0
  const set = await partSet(key)
  assert.equal(signs, 1, 'one unlock for the whole set')
  for (let j = 0; j < 3; j++) {
    const { a, b, digest } = set[j]!
    assert.deepEqual(a.set, set.map((x) => x.digest))
    const r = await arriveA2(plan, pk, M, padHalf(plan, a))
    assert.equal(r.kind, 'part')
    if (r.kind !== 'part') return
    assert.equal(r.digest, digest)
    assert.equal(r.sharesOk, true)
    assert.equal(r.part.part, j)
    assert.deepEqual(r.part.rule, rule)
    const rb = await arriveB(plan, M, padHalf(plan, b))
    assert.equal(rb.kind === 'ok' && rb.digest, digest)
    assert.deepEqual(Object.keys(b).sort(), ['commitments', 'manifest', 'role', 'tables', 'v'], 'B\'s half says nothing of a part')
  }
})

test('the part signature binds the rule, the plan, the index, the set size and the lane; a ballot\'s can\'t pass for it', async () => {
  const key = await votingKey()
  const pk = await planKey(plan)
  const { a } = await part(key, 1)
  const tampered: Partial<HalfPart>[] = [
    { rule: { follow: [{ collective: 'Gr33ns_uid', topics: 'all' }], policy: 'collective' } }, { dseq: 2 }, { epoch: 3 }, { label: 'label-2' },
    { set: [a.set[0]!, a.set[1]!, 'cd'.repeat(32)] },
  ]
  for (const change of tampered) {
    assert.deepEqual(await arriveA2(plan, pk, M, padHalf(plan, { ...a, ...change })), { kind: 'drop', reason: 'bad signature' }, JSON.stringify(change))
  }
  assert.deepEqual(await arriveA2(plan, pk, M, padHalf(plan, { ...a, part: 2 })), { kind: 'drop', reason: 'the set does not name this part' })
  // a ballot signed by the same key, dressed as a part: the domains differ
  const { commitments, tables } = await sharesOf('no')
  const ballot = await makeHalves({ manifest: M, label: 'label-1', chainKey: new Uint8Array(32).fill(9), epoch: 2, seq: 1, spki: key.spki, commitments, tables, sign: key.sign })
  const set = [...a.set]; set[a.part] = ballot.digest
  const dressed = { ...a, commitments: ballot.a.commitments, tables: ballot.a.tables, set, sig: ballot.a.sig }
  assert.deepEqual(await arriveA2(plan, pk, M, padHalf(plan, dressed)), { kind: 'drop', reason: 'bad signature' })
})

test('a part for another plan, a set that does not match the choices, or a bad rule is dropped', async () => {
  const key = await votingKey()
  const pk = await planKey(plan)
  const other = await part(key, 0, { plan: 'ab'.repeat(32) })
  assert.deepEqual(await arriveA2(plan, pk, M, padHalf(plan, other.a)), { kind: 'drop', reason: 'a part for another plan' })
  const four = await part(key, 0, { parts: 4 })
  assert.deepEqual(await arriveA2(plan, pk, M, padHalf(plan, four.a)), { kind: 'drop', reason: 'a set of parts that does not match the plan\'s choices' })
  const { a } = await part(key, 0)
  const bad = (h: object) => parseHalfA2(utf8(canonicalize(h)))
  assert.equal(bad({ ...a, rule: { ...rule, note: 'x' } }), null, 'a rule with a stray member')
  assert.equal(bad({ ...a, rule: { follow: [{ collective: 'a b', topics: 'all' }], policy: 'collective' } }), null, 'a bad collective id')
  assert.equal(bad({ ...a, rule: { ...rule, policy: 'topic' } }), null, 'topic policy without topicOrder')
  assert.equal(bad({ ...a, part: 3 }), null, 'part beyond the set')
  assert.equal(bad({ ...a, chainKey: a.dchainKey }), null, 'a stray member')
  assert.equal(bad({ ...a, v: 1 }), null)
  const revoke = await part(key, 2, { rule: { follow: [], policy: 'collective' } })
  assert.equal((await arriveA2(plan, pk, M, padHalf(plan, revoke.a))).kind, 'part', 'a revoke is a full set like any instruction')
})

test('an ordinary ballot at a delegation stage is version 2; version 1 is malformed there, and version 2 elsewhere', async () => {
  const key = await votingKey()
  const pk = await planKey(plan)
  const { commitments, tables } = await sharesOf('aye')
  const { a, digest } = await makeHalves({ manifest: M, label: 'label-1', chainKey: new Uint8Array(32).fill(9), epoch: 2, seq: 4, spki: key.spki, commitments, tables, sign: key.sign })
  const r = await arriveA2(plan, pk, M, padHalf(plan, toHalfA2(a)))
  assert.equal(r.kind, 'ballot')
  assert.equal(r.kind === 'ballot' && r.digest, digest)
  assert.equal(r.kind === 'ballot' && r.half.seq, 4)
  assert.equal((await arriveA2(plan, pk, M, padHalf(plan, a))).kind, 'drop', 'version 1 at a standing-v1 stage')
  assert.equal((await arriveA(plan, M, padHalf(plan, toHalfA2(a)))).kind, 'drop', 'version 2 at a version 1 stage')
  assert.equal((await arriveA2(plan, pk, M, padHalf(plan, { ...toHalfA2(a), seq: 5 }))).kind, 'drop', 'signed as 15.9')
})

test('a rule that is not one is malformed, not an error: numbers for topics, a date that does not exist', async () => {
  const { checkRule } = await import('../src/deleg.ts')
  const topic = { follow: rule.follow, policy: 'topic' as const, topicOrder: ['14'] }
  assert.deepEqual(checkRule(topic), [])
  assert.ok(checkRule({ ...topic, topicOrder: [Infinity] as unknown as string[] }).length)
  assert.ok(checkRule({ ...topic, topicOrder: ['\ud800'] }).length)
  assert.ok(checkRule({ ...rule, follow: [{ collective: 'x', topics: [14] as unknown as string[] }] }).length)
  assert.ok(checkRule({ ...rule, until: '2027-99-99T99:00:00Z' }).length)
  assert.deepEqual(checkRule({ ...rule, until: '2027-01-05T14:00:00Z' }), [])
})
