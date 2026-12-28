// The hidden cutoff (SPEC.md 16), offline: a real entry (tests/vectors/cutoff-v1.json, built from drand, Ethereum and Bitcoin
// by tool/check-cutoff.mjs) checks; any changed input, a wrong round, a block before P, or a T that doesn't follow is caught.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  buildCutoff, checkCutoff, closesAtSeconds, cutoffHour, cutoffHoursBeforeLast, cutoffSeconds, drandRoundAt, drandRoundTime, DRAND_QUICKNET, type CutoffBody,
} from '../src/cutoff.ts'
import { validateEnvelope } from '../src/envelope.ts'

const real = JSON.parse(readFileSync(new URL('./vectors/cutoff-v1.json', import.meta.url), 'utf8')) as CutoffBody

test('a real cutoff entry checks, validates, and T lies in the 24 hours before P', async () => {
  assert.deepEqual(await checkCutoff(real.manifest, real.closesAt, real), [])
  const r = validateEnvelope({ v: 1, type: 'cutoff', body: real })
  assert.ok(r.ok, JSON.stringify(r))
  const p = closesAtSeconds(real.closesAt)!
  const t = Date.parse(real.cutoffAt) / 1000
  assert.ok(t >= p - 86_400 && t < p)
  // buildCutoff from the same sources gives the same entry
  assert.deepEqual(await buildCutoff({ manifest: real.manifest, closesAt: real.closesAt, drand: real.drand, ethereum: real.ethereum, bitcoin: real.bitcoin }), real)
})

test('T is a whole hour: k hours after P - 24 h, 23 - k before the last hour', () => {
  assert.equal(real.cutoffAt, '2026-12-12T10:00:00Z')
  assert.equal(cutoffHour(real.beacon), 16)
  assert.equal(cutoffHoursBeforeLast(real.beacon), 7)
  const p = closesAtSeconds(real.closesAt)!
  for (let i = 0; i < 48; i++) {
    const beacon = i.toString(16).padStart(64, '0')
    const t = cutoffSeconds(p, beacon)
    assert.equal((t - (p - 86_400)) % 3600, 0)
    assert.equal(t, p - 3600 - cutoffHoursBeforeLast(beacon) * 3600, 'the last hour starts at P - 1 h')
  }
})

test('the drand round is the first at or after P', () => {
  const p = closesAtSeconds(real.closesAt)!
  const r = drandRoundAt(p)
  assert.ok(drandRoundTime(r) >= p && drandRoundTime(r - 1) < p)
  assert.equal(drandRoundTime(1), DRAND_QUICKNET.genesis)
})

test('every change is caught', async () => {
  const bad = async (change: (b: CutoffBody) => CutoffBody, re: RegExp) => {
    const problems = await checkCutoff(real.manifest, real.closesAt, change(structuredClone(real)))
    assert.ok(problems.some((x) => re.test(x)), `${re}: ${problems.join('; ')}`)
  }
  await bad((b) => ({ ...b, manifest: b.manifest + 1 }), /another stage/)
  await bad((b) => ({ ...b, drand: { ...b.drand, round: b.drand.round + 1 } }), /round at P/)
  await bad((b) => ({ ...b, drand: { ...b.drand, randomness: '00'.repeat(32) } }), /SHA-256 of the signature/)
  await bad((b) => ({ ...b, ethereum: { ...b.ethereum, timestamp: closesAtSeconds(b.closesAt)! - 1 } }), /before P/)
  await bad((b) => ({ ...b, bitcoin: { ...b.bitcoin, mediantime: 1 } }), /median time past/)
  await bad((b) => ({ ...b, ethereum: { ...b.ethereum, hash: '0x' + '11'.repeat(32) } }), /beacon does not follow/)
  await bad((b) => ({ ...b, bitcoin: { ...b.bitcoin, hash: '22'.repeat(32) } }), /beacon does not follow/)
  await bad((b) => ({ ...b, cutoffAt: '2026-12-12T11:00:00Z' }), /cutoffAt does not follow/)
  await bad((b) => ({ ...b, cutoffAt: '2026-12-12T10:00:01Z' }), /cutoffAt does not follow/)
  assert.deepEqual(await checkCutoff(real.manifest, '2026-12-12T18:00:00.500Z', real), ['the manifest\'s closesAt is not a whole-second time'])
  // the same sources for another stage give another beacon, so stages closing together get independent cutoffs
  const other = await buildCutoff({ manifest: real.manifest + 1, closesAt: real.closesAt, drand: real.drand, ethereum: real.ethereum, bitcoin: real.bitcoin })
  assert.notEqual(other.beacon, real.beacon)
})

test('T is spread over the whole window', () => {
  const p = 1_800_000_000
  const offsets = new Set<number>()
  for (let i = 0; i < 64; i++) offsets.add(Math.floor((cutoffSeconds(p, i.toString(16).padStart(2, '0').repeat(32)) - (p - 86_400)) / 3600))
  assert.ok(offsets.size > 10)
  for (const h of offsets) assert.ok(h >= 0 && h < 24)
})

test('sources not yet settled report CutoffNotReady, never a substitute', async () => {
  const { cutoffSourceFetcher, CutoffNotReady } = await import('../src/cutoff_sources.ts')
  const future = new Date(Math.ceil(Date.now() / 1000 + 3600) * 1000).toISOString().replace('.000Z', 'Z')
  // a finalised block from before P, and explorers whose tip is before P
  const stub = (async (url: string, init?: RequestInit) => {
    if (init?.method === 'POST') return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { number: '0x10', hash: '0x' + '00'.repeat(32), timestamp: '0x1' } }))
    if (url.endsWith('/blocks/tip/height')) return new Response('100')
    if (url.includes('/block-height/')) return new Response('ab'.repeat(32))
    return new Response(JSON.stringify({ mediantime: 1 }))
  }) as typeof fetch
  await assert.rejects(cutoffSourceFetcher({ ethRpc: 'http://eth', fetch: stub }).at(future), CutoffNotReady)
})

test('the Ethereum block is the one most of the nodes name, whoever lies, lags or is down', async () => {
  const { cutoffSourceFetcher, CutoffNotReady } = await import('../src/cutoff_sources.ts')
  // a chain of 12-second blocks, finalised to `fin`; P falls between blocks 1000 and 1001
  const t = (n: number) => 1_700_000_000 + n * 12
  const closesAt = new Date((t(1000) + 5) * 1000).toISOString().replace('.000Z', 'Z')
  type Node = 'good' | 'lies' | 'other lie' | 'behind' | 'down' | 'broken'
  const at = (nodes: Node[]) => cutoffSourceFetcher({
    ethRpc: nodes.map((n, i) => `http://eth${i}/${encodeURIComponent(n)}`), drand: ['http://drand'], bitcoin: ['http://btc'],
    fetch: (async (input: string | URL, init?: RequestInit) => {
      const url = String(input)
      if (url.startsWith('http://drand')) return new Response(JSON.stringify({ signature: 'ab' }))
      if (url.endsWith('/blocks/tip/height')) return new Response('100')
      if (url.includes('/block-height/')) return new Response('ab'.repeat(32))
      if (url.startsWith('http://btc')) return new Response(JSON.stringify({ mediantime: t(5000) }))
      const kind = decodeURIComponent(url.split('/').at(-1)!) as Node
      if (kind === 'down') throw new Error('unreachable')
      if (kind === 'broken') return new Response('oops', { status: 502 })
      const [tag] = JSON.parse(init!.body as string).params as [string]
      const n = tag === 'finalized' ? (kind === 'behind' ? 900 : 2000) : Number(tag)
      const hash = '0x' + (n + (kind === 'lies' ? 7_000_000 : kind === 'other lie' ? 8_000_000 : 0)).toString(16).padStart(64, '0')
      return new Response(JSON.stringify({ result: { number: '0x' + n.toString(16), hash, timestamp: '0x' + t(n).toString(16) } }))
    }) as typeof fetch,
  }).at(closesAt).then((s) => s.ethereum)
  const right = { number: 1001, hash: '0x' + (1001).toString(16).padStart(64, '0'), timestamp: t(1001) }
  for (const nodes of [['good'], ['good', 'good', 'good'], ['lies', 'good', 'good'], ['down', 'good', 'good'], ['good', 'behind', 'good'], ['good', 'good', 'broken']] as Node[][]) {
    assert.deepEqual(await at(nodes), right, nodes.join(', '))
  }
  await assert.rejects(at(['good', 'lies', 'other lie']), /disagree/)
  await assert.rejects(at(['good', 'lies', 'down']), /disagree/)
  await assert.rejects(at(['good', 'down', 'broken']), /too few/, 'one node alone is not enough of three')
  await assert.rejects(at(['good', 'behind', 'down']), CutoffNotReady, 'may still agree later')
  await assert.rejects(at(['good', 'lies']), /disagree/)
  assert.throws(() => cutoffSourceFetcher({ ethRpc: [] }))
})
