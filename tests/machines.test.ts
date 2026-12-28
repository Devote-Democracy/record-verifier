// The machine list on Ethereum (SPEC.md 21), against pretend nodes: what counts when, and every way a node can mislead.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import { attestedImage, checkStageMachines, compareContract, leafHash, machineList, publishedMachineList, VOTE_MACHINES, machineProblem, MACHINE_ROLE_IDS, MACHINE_SELECTORS, rootHash, sha256, toHex, type MachineList } from '../src/index.ts'

const CODE = '6001600255'
const codeSha256 = createHash('sha256').update(Buffer.from(CODE, 'hex')).digest('hex')
const address = `0x${'ab'.repeat(20)}`
const image = '1'.repeat(64), log = '2'.repeat(64), root = '3'.repeat(64), evidence = '4'.repeat(64)
const w = (n: number) => n.toString(16).padStart(64, '0')
const DAY = 86_400, T0 = 1_798_000_000

type Node = { finalized: number; hash?: string; code?: string; answers: Record<string, string>; error?: string }
const good = (): Node => ({
  finalized: 100,
  answers: {
    [MACHINE_SELECTORS.machine + MACHINE_ROLE_IDS.a + image]: w(T0) + w(T0 + 14 * DAY) + w(0) + evidence,
    [MACHINE_SELECTORS.head + log]: w(57) + w(T0) + root,
    [MACHINE_SELECTORS.rootAt + log + w(57)]: root,
  },
})
function list(nodes: Node[], asked: string[] = [], need?: number) {
  const f = (async (url: string, init: { body: string }) => {
    const n = nodes[Number(new URL(url).hostname.slice(1, 2))]!
    const { method, params } = JSON.parse(init.body)
    if (n.error) return new Response(JSON.stringify({ error: { message: n.error } }))
    const words = (params[0]?.data ?? '').slice(2, 10) === MACHINE_SELECTORS.machine ? 4 : (params[0]?.data ?? '').slice(2, 10) === MACHINE_SELECTORS.head ? 3 : 1
    if (method !== 'eth_getBlockByNumber' || params[0] !== 'finalized') asked.push(method === 'eth_getBlockByNumber' ? params[0] : params[1])
    const result = method === 'eth_getBlockByNumber' ? { number: `0x${(params[0] === 'finalized' ? n.finalized : Number(params[0])).toString(16)}`, hash: n.hash ?? '0xaa' }
      : method === 'eth_getCode' ? `0x${n.code ?? CODE}` : `0x${n.answers[params[0].data.slice(2)] ?? '0'.repeat(64 * words)}`
    return new Response(JSON.stringify({ result }))
  }) as unknown as typeof fetch
  return machineList({ address, codeSha256, rpcs: nodes.map((_, i) => `https://n${i}.example`), fetch: f, ...(need === undefined ? {} : { need }) })
}

test('reads a listing and a log\'s fingerprints, all at the oldest block every node has finalised', async () => {
  const asked: string[] = []
  const l = list([good(), { ...good(), finalized: 90 }], asked)
  assert.deepEqual(await l.machine('a', `sha256:${image}`), { listedAt: T0, activeFrom: T0 + 14 * DAY, withdrawnAt: null, evidence })
  assert.equal(await l.machine('b', image), null, 'listed for one role only')
  assert.deepEqual(await l.head(log), { size: 57, at: T0, root })
  assert.equal(await l.rootAt(log, 57), root)
  assert.equal(await l.rootAt(log, 58), null)
  assert.equal(await l.head('5'.repeat(64)), null)
  assert.deepEqual([...new Set(asked)], ['0x5a'])
  await assert.rejects(l.machine('a', 'sha256:12'), /SHA-256 digest/)
})

test('nodes that disagree, another contract, an error or a malformed answer are refused', async () => {
  const changed = good()
  changed.answers[MACHINE_SELECTORS.machine + MACHINE_ROLE_IDS.a + image] = w(T0) + w(T0) + w(0) + evidence
  await assert.rejects(list([good(), changed]).machine('a', image), /disagree on the contract/)
  await assert.rejects(list([good(), { ...good(), hash: '0xbb' }]).machine('a', image), /disagree on a finalised block/)
  await assert.rejects(list([{ ...good(), code: '6001' }]).machine('a', image), /not the published contract/)
  await assert.rejects(list([{ ...good(), code: '' }]).machine('a', image), /not the published contract/)
  await assert.rejects(list([good(), { ...good(), error: 'busy' }]).machine('a', image), /busy/)
  const short = good()
  short.answers[MACHINE_SELECTORS.head + log] = w(57)
  await assert.rejects(list([short]).head(log), /wrong shape/)
  assert.throws(() => machineList({ address, codeSha256, rpcs: [] }), /endpoint/)
})

test('an image counts from its 14 days to its withdrawal', () => {
  const l = { listedAt: T0, activeFrom: T0 + 14 * DAY, withdrawnAt: T0 + 30 * DAY, evidence }
  assert.match(machineProblem(null, T0)!, /not on the list/)
  assert.match(machineProblem(l, l.activeFrom - 1)!, /counts only from/)
  assert.equal(machineProblem(l, l.activeFrom), null)
  assert.equal(machineProblem(l, l.withdrawnAt - 1), null)
  assert.match(machineProblem(l, l.withdrawnAt)!, /withdrawn/)
})

test('a stage\'s machines are checked by role at the moment it opened', async () => {
  const token = (d: unknown) => `h.${Buffer.from(JSON.stringify({ submods: { container: { image_digest: d } } })).toString('base64url')}.s`
  assert.equal(attestedImage(token(`sha256:${image}`)), `sha256:${image}`)
  for (const bad of ['', 'a.b.c', token('sha256:12'), token(7)]) assert.equal(attestedImage(bad), null)
  const asked: string[] = []
  const fake: MachineList = { machine: async (role, i) => { asked.push(role); return role === 'b' ? null : { listedAt: T0, activeFrom: T0 + 14 * DAY, withdrawnAt: null, evidence: i } } }
  const at = (t: number, roles: object) => checkStageMachines({ body: { opensAt: new Date(t * 1000).toISOString(), roles } }, fake)
  const named = { attestation: token(`sha256:${image}`) }
  const r = await at(T0 + 15 * DAY, { a: named, b: named, intake: {}, release: named })
  assert.deepEqual(r.map((x) => [x.role, x.problem]), [['a', null], ['b', 'is not on the list'], ['intake', 'has no attestation naming its image'], ['v', null]])
  assert.match((await at(T0 + 13 * DAY, { a: named }))[0]!.problem!, /counts only from/)
  assert.deepEqual((await at(T0, {})).map((x) => x.role), ['a', 'b', 'intake'], 'no V without release-v1')
})

test('nodes may be down as long as enough answer, and none may disagree', async () => {
  const urls = (nodes: Node[], need?: number) => list(nodes, [], need)
  const down = { ...good(), error: 'busy' }
  assert.deepEqual(await urls([good(), down, good()], 2).head(log), { size: 57, at: T0, root })
  await assert.rejects(urls([good(), down, down], 2).head(log), /only 1 of the 2 .*busy/)
  await assert.rejects(urls([good(), good(), { ...good(), hash: '0xbb' }], 2).head(log), /disagree/, 'two that agree don\'t outvote a third')
  const old = { ...good(), finalized: 3 }
  assert.deepEqual(await urls([{ ...good(), finalized: 200 }, { ...good(), finalized: 190 }, old], 2).head(log), { size: 57, at: T0, root }, 'an old node is left out')
  await assert.rejects(urls([{ ...good(), finalized: 200 }, old], 2).head(log), /up to date/)
  for (const need of [0, 3, 1.5]) assert.throws(() => urls([good(), good()], need), /need/)
})

test('a log is held to its fingerprint on Ethereum: the same, cut short, or rewritten', async () => {
  const origin = 'log.example/v1'
  const leaves = await Promise.all(Array.from({ length: 9 }, (_, i) => leafHash(new Uint8Array([i]))))
  const snapshot = (l: Uint8Array[]) => ({ checkpoint: { origin, size: l.length, rootHash: new Uint8Array(32), extensions: [] }, leafHashes: l })
  const at = async (size: number) => {
    const r = toHex(await rootHash(leaves.slice(0, size)))
    return { head: async (id: string) => (id === toHex(await sha256(new TextEncoder().encode(origin))) ? { size, at: T0, root: r } : null) }
  }
  assert.deepEqual(await compareContract(snapshot(leaves), await at(9)), { state: 'same', size: 9, at: T0 })
  assert.equal((await compareContract(snapshot(leaves), await at(6)) as { state: string }).state, 'same', 'an older fingerprint still holds')
  assert.equal((await compareContract(snapshot(leaves.slice(0, 5)), await at(6)) as { state: string }).state, 'ahead')
  const changed = [...leaves]; changed[2] = leaves[3]!
  assert.equal((await compareContract(snapshot(changed), await at(6)) as { state: string }).state, 'differs')
  assert.deepEqual(await compareContract(snapshot(leaves), { head: async () => null }), { state: 'none' })
})

test('no contract is published yet; once one is, most of the nodes must answer', async () => {
  assert.equal(VOTE_MACHINES, null)
  assert.equal(publishedMachineList(), null)
  const f = (up: number) => (async (url: string, init: { body: string }) => {
    if (Number(url.slice(1)) >= up) throw new Error('down')
    const { method, params } = JSON.parse(init.body)
    return new Response(JSON.stringify({ result: method === 'eth_getBlockByNumber' ? { number: '0x64', hash: '0xaa' } : method === 'eth_getCode' ? `0x${CODE}` : `0x${good().answers[params[0].data.slice(2)]}` }))
  }) as unknown as typeof fetch
  const l = (up: number) => publishedMachineList({ contract: { address, codeSha256 }, rpcs: ['n0', 'n1', 'n2', 'n3', 'n4'], fetch: f(up) })!
  assert.equal((await l(3).machine('a', image))!.listedAt, T0)
  await assert.rejects(l(2).machine('a', image), /only 2 of the 3/)
})
