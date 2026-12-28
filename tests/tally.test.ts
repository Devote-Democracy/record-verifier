// prio3-bound-v1 and prio3-bound-sha256-v1 (SPEC.md section 15) end to end, each run of the whole file under one of them: phones shard their ballots, A and B check the hashes on
// arrival, verify at T with the beacon's key, exchange verifier lists and sum; B publishes under the disclosure
// rules; anyone checks the entry; a voter's reader re-shards. Bad phones and a bad aggregator are planted.
import assert from 'node:assert/strict'
import { testRoles } from './support/roles.ts'
import { readFileSync, writeFileSync } from 'node:fs'
import { test } from 'node:test'
import { ballotDigest, buildChainLeaf, buildReceivedTree, chainSlot, checkBoundRecord, shardOf, type BoundRecord } from '../src/bound.ts'
import { concat, fromBase64Url, toBase64Url, toHex } from '../src/bytes.ts'
import { commitment, type Commitments } from '../src/commitment.ts'
import { validateEnvelope, type Envelope } from '../src/envelope.ts'
import { add, decodeVec, encodeVec, zeros, ENCODED_SIZE, type F } from '../src/prio3/field.ts'
import {
  sortSelected, TALLY_SCHEME, TALLY_SCHEME_SHA256, aggShareHash, castShares, checkHalf, checkTablePlan, checkTallyBody, checkTallyStage, cselHash, finishRole, measurementIndex, publishTally,
  shardBallot, shareHash, tableCtx, tableLength, tableVdaf, verifierList, verifierListHash, verifyKey,
  type DisclosureParams, type HalfTable, type Selected, type TablePlan, type TallyBody, type TallyScheme,
} from '../src/tally.ts'

const M0 = 3 // an earlier stage of the bill, whose ballots carry
const M = 7
const CHOICES = ['aye', 'no', 'abstain']
const planUnder = (tally: TallyScheme): TablePlan => ({
  tally,
  choices: CHOICES,
  tableFields: {
    area: [
      { level: 'constituency', values: ['C1', 'C2', 'C3', 'C4', 'C5', 'C6'], parents: [0, 0, 0, 1, 1, 1] },
      { level: 'region', values: ['R1', 'R2'], parents: [0, 0] },
      { level: 'nation', values: ['N1'] },
    ],
  },
  tables: [{ id: 'totals', fields: [] }, { id: 'area', fields: ['area'] }],
})
const LADDERS = { area: ['constituency', 'region', 'nation'] }
const disclosure: DisclosureParams = { k: 10, l: 2, minChoiceSupport: 1, maxWithheldShare: 0.1 }
const BEACON: Record<number, Uint8Array> = { [M0]: new Uint8Array(32).fill(0xb0), [M]: new Uint8Array(32).fill(0xb1) }

type Openings = NonNullable<BoundRecord['ballot']>['fields']
type Ballot = { stage: number; commitments: Commitments; openings: Openings; shareSeed: string; digest: string; a: Record<string, HalfTable>; b: Record<string, HalfTable> }

for (const scheme of [TALLY_SCHEME, TALLY_SCHEME_SHA256] as const) suite(scheme)

function suite(scheme: TallyScheme) {
const name = (what: string) => `${scheme}: ${what}`
const plan = planUnder(scheme)
/** The earlier stage always has the older hash, so under the new scheme every count with a carry mixes the two. */
const planAt = (stage: number) => (stage === M0 ? planUnder(TALLY_SCHEME) : plan)
const stages = (stage: number) => ({ beacon: BEACON[stage]!, tally: planAt(stage).tally })

/** An honest phone: salted commitments of choice and area, plus the shares commitment from a fresh shareSeed. */
async function phone(stage: number, choice: string, area?: string, seed?: Uint8Array): Promise<Ballot> {
  const values: Record<string, Record<string, string>> = { choice: { value: choice }, ...(area ? { area: { constituency: area } } : {}) }
  const commitments: Commitments = {}
  const openings: Openings = {}
  let i = 0
  for (const [field, levels] of Object.entries(values)) {
    commitments[field] = {}
    openings[field] = {}
    for (const [level, value] of Object.entries(levels)) {
      const salt = seed ? new Uint8Array(32).fill(0x60 + i++) : crypto.getRandomValues(new Uint8Array(32))
      commitments[field]![level] = await commitment(field, level, value, salt)
      openings[field]![level] = { value, salt: toBase64Url(salt) }
    }
  }
  const cast = await castShares(planAt(stage), stage, choice, values, seed)
  commitments.shares = cast.shares
  const half = (role: 'a' | 'b') => Object.fromEntries(Object.entries(cast.tables).map(([t, s]) => [t, { nonce: s.nonce, publicShare: s.publicShare, inputShare: role === 'a' ? s.a : s.b }]))
  return { stage, commitments, openings, shareSeed: cast.shareSeed, digest: await ballotDigest(commitments), a: half('a'), b: half('b') }
}

/** A bad phone, which controls everything: table t gets other shares (re-hashed, so the arrival checks pass). */
async function rewrite(b: Ballot, t: string, measurement: number, addToBucket?: number): Promise<Ballot> {
  const vdaf = tableVdaf(planAt(b.stage), t)
  const nonce = b.a[t]!.nonce
  const s = vdaf.shard(tableCtx(b.stage, t), measurement, nonce, crypto.getRandomValues(new Uint8Array(vdaf.RAND_SIZE)))
  let a = s.inputShares[0]!
  if (addToBucket !== undefined) {
    // a second vote: add 1 to another bucket of the leader's measurement share, leaving the proof as it was
    const n = vdaf.flp.MEAS_LEN * ENCODED_SIZE
    const meas = decodeVec(a.subarray(0, n))
    meas[addToBucket] = add(meas[addToBucket]!, 1n)
    a = concat(encodeVec(meas), a.subarray(n))
  }
  const bb = s.inputShares[1]!
  const shares = { ...b.commitments.shares, [t]: toHex(concat(await shareHash('a', nonce, s.publicShare, a), await shareHash('b', nonce, s.publicShare, bb))) }
  const commitments = { ...b.commitments, shares }
  return { ...b, commitments, digest: await ballotDigest(commitments), a: { ...b.a, [t]: { nonce, publicShare: s.publicShare, inputShare: a } }, b: { ...b.b, [t]: { nonce, publicShare: s.publicShare, inputShare: bb } } }
}

const receipts = (roles: ('selection' | 'aggregation' | 'publish')[] = ['selection', 'aggregation', 'aggregation', 'publish']) => roles.map((role) => ({ role, imageId: '00'.repeat(32), uri: `receipts/${M}/${role}.bin`, sha256: '00'.repeat(32) }))

/** A and B at T: the hash checks, the verifier lists, the exchange, the sums; then B publishes. */
async function count(ballots: Ballot[], p = disclosure, tamperB?: (list: Uint8Array) => Uint8Array) {
  const selected = async (role: 'a' | 'b'): Promise<Selected[]> => Promise.all(ballots.map(async (b) => ({ stage: b.stage, ballot: b.digest, half: (await checkHalf(plan, role, b.commitments.shares, b[role])) ? b[role] : null })))
  const a = await verifierList(plan, 'a', await selected('a'), stages)
  const b = await verifierList(plan, 'b', await selected('b'), stages)
  const fa = finishRole(plan, 'a', a, tamperB ? tamperB(b.list) : b.list)
  const fb = finishRole(plan, 'b', b, a.list)
  const valid = fb.valid.filter(Boolean).length
  const result = publishTally(plan, p, { valid, invalid: ballots.length - valid }, fa.agg, fb.agg)
  const hashes = async (role: 'a' | 'b', agg: Record<string, F[]>) => Object.fromEntries(await Promise.all(plan.tables.map(async ({ id }) => [id, await aggShareHash(plan, role, id, agg[id]!)])))
  const body: TallyBody = {
    manifest: M, scheme, beacon: toHex(BEACON[M]!), ...result,
    commitments: { csel: await cselHash(ballots.map((x) => ({ stage: x.stage, ballot: x.digest }))), verifyA: a.listHash, verifyB: b.listHash, ta: await hashes('a', fa.agg), tb: await hashes('b', fb.agg) },
    receipts: receipts(),
  }
  return { a, b, fa, fb, result, body }
}

const voters = async (spec: [string, string | undefined, number][], stage = M) => {
  const out: Ballot[] = []
  for (const [choice, area, n] of spec) for (let i = 0; i < n; i++) out.push(await phone(stage, choice, area))
  return out
}

test(name('the plan: valid, and the mistakes a manifest can make'), () => {
  assert.deepEqual(checkTablePlan(plan, LADDERS), [])
  assert.equal(tableLength(plan, plan.tables[1]!), 3 * 7)
  const bad = (p: Partial<TablePlan>, ladders: Record<string, string[]> = LADDERS) => checkTablePlan({ ...plan, ...p }, ladders).join(' | ')
  assert.match(bad({ tables: [{ id: 'area', fields: ['area'] }] }), /first table must be "totals"/)
  assert.match(bad({ tables: [{ id: 'totals', fields: [] }, { id: 'x', fields: ['area', 'area2'] }] }), /more than one field/)
  assert.match(bad({ tableFields: { area: [{ level: 'constituency', values: ['C1', 'unstated'] }] } }, { area: ['constituency'] }), /reserved/)
  assert.match(bad({ tableFields: { area: [{ level: 'constituency', values: ['C1'], parents: [3] }, { level: 'region', values: ['R1'] }] } }, { area: ['constituency', 'region'] }), /parent/)
  assert.match(bad({}, { area: ['constituency', 'nation'] }), /ladder/)
})

test(name('measurements: mixed radix, with unstated for a missing or unlisted value'), () => {
  assert.equal(measurementIndex(plan, 'totals', 'no', {}), 1)
  assert.equal(measurementIndex(plan, 'area', 'aye', { area: { constituency: 'C1' } }), 0)
  assert.equal(measurementIndex(plan, 'area', 'no', { area: { constituency: 'C3' } }), 7 + 2)
  assert.equal(measurementIndex(plan, 'area', 'abstain', {}), 14 + 6)
  assert.equal(measurementIndex(plan, 'area', 'abstain', { area: { constituency: 'Z9' } }), 14 + 6)
  assert.throws(() => measurementIndex(plan, 'totals', 'maybe', {}))
})

test(name('end to end: honest phones, carries, a malformed half and a double vote; B publishes under the rules'), async () => {
  const honest = await voters([['aye', 'C1', 12], ['no', 'C1', 4], ['aye', 'C2', 3], ['no', 'C4', 8], ['abstain', 'C5', 5]])
  const carried = await voters([['no', 'C4', 2]], M0) // cast in the earlier stage, verified with that stage's key
  const malformed = await phone(M, 'aye', 'C1')
  malformed.b = { ...malformed.b, area: { ...malformed.b.area!, inputShare: malformed.b.area!.inputShare.map((x, i) => (i === 0 ? x ^ 1 : x)) } }
  const double = await rewrite(await phone(M, 'aye', 'C2'), 'totals', 0, 1) // aye and no in one ballot
  assert.equal(await checkHalf(plan, 'b', malformed.commitments.shares, malformed.b), false, 'B catches the tampered half on arrival')
  assert.equal(await checkHalf(plan, 'a', double.commitments.shares, double.a), true, "a bad phone's hashes are its own, so they pass on arrival")

  const { fa, fb, result, body } = await count([...honest, ...carried, malformed, double])
  assert.deepEqual(fa.valid, fb.valid, 'A and B agree on which ballots are valid')
  assert.equal(result.valid, 34)
  assert.equal(result.invalid, 2)
  assert.deepEqual(result.totals, { aye: 15, no: 14, abstain: 5 })
  assert.equal(result.marginals, 'ok')
  // constituency would withhold C2, C4 and C5 (18 of 34 ballots, over the 10% limit), so B publishes by region
  assert.deepEqual(result.tables, [{ id: 'area', field: 'area', level: 'region', rows: [{ value: 'R1', counts: { aye: 15, no: 4, abstain: 0 } }, { value: 'R2', counts: { aye: 0, no: 10, abstain: 5 } }] }])
  assert.deepEqual(result.disclosureReport!.tables, [{ id: 'area', level: 'region', groupsWithheld: 0, rowsWithheld: 0 }])

  // the entry: its schema, the public checks, and the stage rules from a log
  const entry: Envelope = { v: 1, type: 'tally', body }
  assert.ok(validateEnvelope(entry).ok, JSON.stringify(validateEnvelope(entry)))
  assert.deepEqual(checkTallyBody(plan, disclosure, body), [])
  const log = stageLog(entry)
  for (const e of log) assert.ok(validateEnvelope(e.envelope).ok, `${e.envelope.type}: ${JSON.stringify(validateEnvelope(e.envelope))}`)
  const stage = checkTallyStage(log, M)
  assert.deepEqual(stage.issues.filter((i) => i.severity === 'error'), [])
  assert.match(stage.issues.map((i) => i.message).join(), /receipts are not verified here/)

  // with a looser withholding limit the constituency table stands, with one pooled remainder
  const loose = publishTally(plan, { ...disclosure, maxWithheldShare: 0.6 }, { valid: 34, invalid: 2 }, fa.agg, fb.agg)
  assert.deepEqual(loose.tables![0], { id: 'area', field: 'area', level: 'constituency', rows: [{ value: 'C1', counts: { aye: 12, no: 4, abstain: 0 } }], withheld: { rows: 18, counts: { aye: 3, no: 10, abstain: 5 } } })
  assert.deepEqual(checkTallyBody(plan, { ...disclosure, maxWithheldShare: 0.6 }, { ...body, ...loose, disclosureReport: { ...loose.disclosureReport! } }), [])
})

function stageLog(tally: Envelope, earlierPlan: TablePlan = plan): { index: number; envelope: Envelope }[] {
  const manifest = (stageId: string, carryFrom: string[], p: TablePlan): Envelope => ({
    v: 1,
    type: 'manifest',
    schemes: { tally: p.tally, record: 'bound-record-v1', cutoff: 'hidden-cutoff-v1', disclosure: 'sdc-kl-v1' },
    body: {
      stageId, billKey: 'gb-hoc-bill-1', legislation: { id: 'b1', jurisdiction: 'gb', title: 'Example Bill' }, stage: { id: stageId, label: stageId },
      opensAt: '2026-11-01T09:00Z', closesAt: '2026-11-08T09:00Z', choices: p.choices, franchises: ['gb-ukparl'],
      disclosure: { k: disclosure.k, l: disclosure.l, minChoiceSupport: 1, maxWithheldShare: disclosure.maxWithheldShare, ladders: LADDERS },
      carryFrom, retentionUntil: '2028-11-08T09:00Z', tableFields: p.tableFields, tables: p.tables, roles: testRoles(),
    },
  })
  const received = (m: number): Envelope => ({ v: 1, type: 'received', body: { manifest: m, root: 'ab'.repeat(32), shardBits: 0, leafCount: 40 } })
  return [
    { index: M0, envelope: manifest('s1', [], earlierPlan) },
    { index: 5, envelope: received(M0) },
    { index: M, envelope: manifest('s2', ['s1'], plan) },
    { index: 9, envelope: received(M) },
    { index: 10, envelope: tally },
  ]
}

test(name('public checks catch a tally that breaks the rules or does not add up'), async () => {
  const honest = await voters([['aye', 'C1', 12], ['no', 'C1', 4], ['no', 'C4', 10], ['abstain', 'C5', 5]])
  const { body } = await count(honest)
  assert.deepEqual(checkTallyBody(plan, disclosure, body), [])
  const t = body.tables![0]!
  const withRows = (rows: typeof t.rows, extra: Partial<typeof t> = {}): TallyBody => ({ ...body, tables: [{ ...t, rows, ...extra }] })
  assert.match(checkTallyBody(plan, disclosure, withRows(t.rows.map((r, i) => (i === 0 ? { ...r, counts: { ...r.counts, aye: r.counts.aye! - 1 } } : r)))).join(), /does not add up/)
  assert.match(checkTallyBody(plan, disclosure, { ...body, marginals: 'mismatch' }).join(), /marginals flag/)
  assert.match(checkTallyBody(plan, disclosure, withRows([...t.rows, { value: 'R9', counts: { aye: 0, no: 0, abstain: 0 } }])).join(), /not a value/)
  assert.match(checkTallyBody(plan, disclosure, { ...body, totals: { ...body.totals!, aye: body.totals!.aye! + 1 } }).join(), /totals do not add up/)
  assert.match(checkTallyBody(plan, disclosure, { ...body, receipts: receipts(['selection']) }).join(), /aggregation receipt is missing/)
  assert.match(checkTallyBody(plan, disclosure, { ...body, receipts: receipts(['selection', 'aggregation', 'publish']) }).join(), /needed from A and one from B/)
  // a published small group, as a B that skipped the rules would publish it
  const small: TallyBody = { ...body, tables: [{ id: 'area', field: 'area', level: 'constituency', rows: [{ value: 'C1', counts: { aye: 12, no: 4, abstain: 0 } }, { value: 'C5', counts: { aye: 0, no: 0, abstain: 5 } }], withheld: { rows: 10, counts: { aye: 0, no: 10, abstain: 0 } } }] }
  const problems = checkTallyBody(plan, disclosure, small).join(' | ')
  assert.match(problems, /group C5 breaks the disclosure rules/)
  assert.match(problems, /withheld remainder breaks the disclosure rules/)
  // the stage rules: a carried-from stage with another plan
  const other: TablePlan = { ...plan, tables: [{ id: 'totals', fields: [] }] }
  assert.match(checkTallyStage(stageLog({ v: 1, type: 'tally', body }, other), M).issues.map((i) => i.message).join(), /different choice list or table plan/)
})

test(name('secondary suppression: a lone small group is pooled with the next smallest, so it cannot be subtracted out'), () => {
  // C1 16, C2 12, C3 2: withholding only C3 would publish a remainder of 2 ballots (= totals minus the rest)
  const cells = zeros(21)
  cells[0] = 12n; cells[7] = 4n // C1: aye 12, no 4
  cells[1] = 6n; cells[8] = 6n // C2: aye 6, no 6
  cells[2] = 2n // C3: aye 2
  const totals = [20n, 10n, 0n]
  const r = publishTally(plan, { ...disclosure, maxWithheldShare: 1 }, { valid: 30, invalid: 0 }, { totals: totals, area: cells }, { totals: zeros(3), area: zeros(21) })
  assert.deepEqual(r.tables![0]!.rows, [{ value: 'C1', counts: { aye: 12, no: 4, abstain: 0 } }])
  assert.deepEqual(r.tables![0]!.withheld, { rows: 14, counts: { aye: 8, no: 6, abstain: 0 } })
  assert.equal(r.disclosureReport!.tables[0]!.groupsWithheld, 2)
})

test(name('below k: no totals, no tables, and the entry says why'), async () => {
  const { result, body } = await count(await voters([['aye', 'C1', 4], ['no', 'C2', 3]]))
  assert.equal(result.result, 'none')
  assert.equal(result.reason, 'below-k')
  assert.equal(result.totals, undefined)
  assert.ok(validateEnvelope({ v: 1, type: 'tally', body }).ok)
  assert.deepEqual(checkTallyBody(plan, disclosure, body), [])
  // too few voted is itself proved: B can't withhold a result on its word
  assert.match(checkTallyBody(plan, disclosure, { ...body, receipts: receipts(['selection']) }).join(), /aggregation receipt is missing.*publish receipt is missing/)
  assert.match(checkTallyBody(plan, disclosure, { ...body, commitments: undefined } as TallyBody).join(), /counts and commitments/)
  const flood: TallyBody = { manifest: M, scheme, beacon: body.beacon, result: 'none', reason: 'flood', receipts: receipts(['selection']) }
  assert.ok(validateEnvelope({ v: 1, type: 'tally', body: flood }).ok)
  assert.deepEqual(checkTallyBody(plan, disclosure, flood), [])
  assert.match(checkTallyBody(plan, disclosure, { ...flood, totals: { aye: 1, no: 0, abstain: 0 } }).join(), /no totals or tables/)
})

test(name("a phone whose tables disagree can't add a vote, but raises the marginals alarm"), async () => {
  const honest = await voters([['aye', 'C1', 12], ['no', 'C1', 4], ['no', 'C4', 10]])
  const split = await rewrite(await phone(M, 'aye', 'C1'), 'area', measurementIndex(plan, 'area', 'no', { area: { constituency: 'C1' } }))
  const { result, body } = await count([...honest, split])
  assert.equal(result.valid, 27)
  assert.equal(result.marginals, 'mismatch')
  assert.deepEqual(result.totals, { aye: 13, no: 14, abstain: 0 })
  assert.deepEqual(checkTallyBody(plan, disclosure, body), [], 'the flag matches what anyone can add up')
})

test(name("a bad phone's own public share: a wrong joint randomness part makes the ballot invalid in both roles"), async () => {
  const honest = await voters([['aye', 'C1', 12], ['no', 'C1', 4], ['no', 'C4', 10]])
  const b = await phone(M, 'aye', 'C2')
  const t = 'area'
  const ps = b.a[t]!.publicShare.slice()
  ps[40] ^= 1 // B's part (bytes 32..63) of the public share
  const nonce = b.a[t]!.nonce
  const shares = { ...b.commitments.shares, [t]: toHex(concat(await shareHash('a', nonce, ps, b.a[t]!.inputShare), await shareHash('b', nonce, ps, b.b[t]!.inputShare))) }
  const commitments = { ...b.commitments, shares }
  const bad: Ballot = { ...b, commitments, digest: await ballotDigest(commitments), a: { ...b.a, [t]: { ...b.a[t]!, publicShare: ps } }, b: { ...b.b, [t]: { ...b.b[t]!, publicShare: ps } } }
  const { fa, fb, result } = await count([...honest, bad])
  assert.deepEqual(fa.valid, fb.valid)
  assert.equal(result.valid, 26)
  assert.equal(result.invalid, 1)
})

test(name('a tampered verifier list: its committed hash no longer matches, and the sums refuse to combine'), async () => {
  const ballots = await voters([['aye', 'C1', 12]])
  const flip = (list: Uint8Array) => list.map((x, i) => (i === 5 ? x ^ 1 : x))
  // A would call every ballot invalid and B would not, so their sums cover different ballots: B's combine refuses
  await assert.rejects(count(ballots, disclosure, flip), /corrupt/)
  const sel: Selected[] = await Promise.all(ballots.map(async (x) => ({ stage: M, ballot: x.digest, half: x.b })))
  const b = await verifierList(plan, 'b', sel, stages)
  assert.notEqual(await verifierListHash('b', flip(b.list)), b.listHash, 'and the list is not the one whose hash B published')
})

test(name("the hash is the stage's own: a ballot made with the other one counts nowhere, and its record fails"), async () => {
  const other = planUnder(scheme === TALLY_SCHEME ? TALLY_SCHEME_SHA256 : TALLY_SCHEME)
  const honest = await voters([['aye', 'C1', 12]])
  const b = await phone(M, 'aye', 'C1')
  const cast = await castShares(other, M, 'aye', { choice: { value: 'aye' }, area: { constituency: 'C1' } }, fromBase64Url(b.shareSeed))
  const half = (role: 'a' | 'b') => Object.fromEntries(Object.entries(cast.tables).map(([t, s]) => [t, { nonce: s.nonce, publicShare: s.publicShare, inputShare: s[role] }]))
  const commitments = { ...b.commitments, shares: cast.shares }
  const { fa, fb, result } = await count([...honest, { ...b, commitments, digest: await ballotDigest(commitments), a: half('a'), b: half('b') }])
  assert.deepEqual(fa.valid, fb.valid)
  assert.deepEqual([result.valid, result.invalid], [12, 1])
  assert.notDeepEqual(cast.shares, b.commitments.shares)
})

test(name("the reader re-shards from the record's shareSeed: shares of another choice fail"), async () => {
  const chainKey = crypto.getRandomValues(new Uint8Array(32))
  const honest = await phone(M, 'aye', 'C1')
  const flipped = await rewrite(honest, 'totals', measurementIndex(plan, 'totals', 'no', {})) // records aye, sends no
  const check = async (b: Ballot, record: BoundRecord) => {
    const leaf = await buildChainLeaf(chainKey, [{ epoch: 0, seq: 1, commitments: b.commitments, late: false, coercion: false }], 0)
    const tree = await buildReceivedTree(M, [leaf], 0)
    const shard = tree.shards[shardOf(await chainSlot(chainKey), 0)]!
    return checkBoundRecord({ record, chainKey, received: tree.body, shard, choices: CHOICES, plan })
  }
  const record = (b: Ballot, withSeed = true): BoundRecord => ({ v: 1, scheme: 'bound-record-v1', manifest: M, epoch: 0, ballot: { seq: 1, ...(withSeed ? { shareSeed: b.shareSeed } : {}), fields: b.openings } })
  assert.equal((await check(honest, record(honest))).verdict, 'received')
  assert.equal((await check(flipped, record(flipped))).verdict, 'fail', 'a phone that sent shares of another choice is caught')
  assert.match((await check(honest, record(honest, false))).reason, /share seed/)
})

// Fixed vectors for other implementations: the phone (vote_crypto, Rust and Dart) and the aggregators.
async function vectors() {
  const seed = new Uint8Array(32).fill(0x5a)
  const values = { choice: { value: 'no' }, area: { constituency: 'C4' } }
  const { shares, tables } = await shardBallot(plan, M, seed, 'no', values)
  const perTable: Record<string, unknown> = {}
  for (const { id: t } of plan.tables) {
    const vdaf = tableVdaf(plan, t)
    const s = tables[t]!
    const vk = await verifyKey(BEACON[M]!, M, t)
    const a = vdaf.verifyInit(vk, tableCtx(M, t), 0, s.nonce, s.publicShare, s.a)
    const b = vdaf.verifyInit(vk, tableCtx(M, t), 1, s.nonce, s.publicShare, s.b)
    perTable[t] = {
      length: vdaf.flp.length, chunkLength: vdaf.flp.chunkLength, measurement: measurementIndex(plan, t, 'no', values), ctx: toHex(tableCtx(M, t)),
      nonce: toHex(s.nonce), publicShare: toHex(s.publicShare), inputShareA: toHex(s.a), inputShareB: toHex(s.b),
      verifyKey: toHex(vk), verifierShareA: toHex(a.verifierShare), verifierShareB: toHex(b.verifierShare), verifierMessage: toHex(vdaf.verifierSharesToMessage(tableCtx(M, t), [a.verifierShare, b.verifierShare])),
    }
  }
  const { tally: _, ...body } = plan
  return { note: `${scheme} vectors (SPEC.md section 15), Prio3Histogram of draft-irtf-cfrg-vdaf-22${scheme === TALLY_SCHEME ? '' : ' with XofSha256 (15.13)'}. Regenerate with UPDATE_VECTORS=1 npm test.`, manifest: M, plan: body, shareSeed: toBase64Url(seed), values, beacon: toHex(BEACON[M]!), shares, tables: perTable }
}

test(name('vectors: fixed inputs give the published values'), async () => {
  const url = new URL(`./vectors/${scheme}.json`, import.meta.url)
  const v = await vectors()
  if (process.env.UPDATE_VECTORS) writeFileSync(url, `${JSON.stringify(v, null, 2)}\n`)
  assert.deepEqual(v, JSON.parse(readFileSync(url, 'utf8')))
  assert.deepEqual(await shardBallot(plan, M, fromBase64Url(v.shareSeed), 'no', v.values).then((r) => r.shares), v.shares)
})
}

test('the selected list may hold one digest under two stages, never one entry twice', async () => {
  const d = 'ab'.repeat(32)
  assert.deepEqual(sortSelected([{ stage: 7, ballot: d }, { stage: 3, ballot: d }]).map((x) => x.stage), [3, 7])
  assert.throws(() => sortSelected([{ stage: 7, ballot: d }, { stage: 7, ballot: d }]), /twice/)
})
