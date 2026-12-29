// Anchors (SPEC.md section 7) on the public record's own first ones, with the Bitcoin headers and Ethereum transactions they name.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { anchorChecker, otsBlocks, publicChains, readBitcoinHeader, type PublicChains } from '../src/anchors.ts'
import { fromBase64Url, fromHex, toBase64Url, toHex } from '../src/bytes.ts'
import { entryBytes } from '../src/envelope.ts'
import { leafHash } from '../src/hash.ts'

const v = JSON.parse(readFileSync(new URL('./vectors/anchors-v1.json', import.meta.url), 'utf8'))
const chains = (change: Partial<PublicChains> = {}): PublicChains => ({
  bitcoinHeader: async (h) => fromHex(v.bitcoin[h]), ethereumTransaction: async (t) => v.ethereum[t] ?? null, ...change,
})
async function log(change?: (entries: any[]) => void) {
  const envelopes = structuredClone(v.entries)
  const leafHashes = await Promise.all(envelopes.map((e: any) => leafHash(entryBytes(e)))) as Uint8Array[]
  change?.(envelopes)
  return { origin: v.origin as string, entries: envelopes.map((envelope: any, index: number) => ({ index, envelope })), leafHashes }
}

test('the record\'s first anchors hold, in both chains', async () => {
  const c = anchorChecker(await log(), chains())
  assert.deepEqual(c.anchors, [9, 11, 12, 13])
  const got = await Promise.all(c.anchors.map(c.check))
  assert.deepEqual(got.map((a) => [a.size, a.at]), [[8, '2026-10-25T18:49:35Z'], [3, '2026-10-25T18:00:31Z'], [10, '2026-10-25T18:52:23Z'], [6, '2026-10-25T18:22:05Z']])
  // the earliest of those that cover it
  assert.deepEqual([await c.anchoredAt(0), await c.anchoredAt(5), await c.anchoredAt(9), await c.anchoredAt(10)], ['2026-10-25T18:00:31Z', '2026-10-25T18:22:05Z', '2026-10-25T18:52:23Z', null])
})

test('an anchor of anything but this log shows nothing, and never counts for anchoredAt', async () => {
  const problem = async (index: number, change?: (b: any) => void, ch?: Partial<PublicChains>, leaves?: (l: Uint8Array[]) => void) => {
    const l = await log((e) => change?.(e[index].body))
    leaves?.(l.leafHashes)
    const c = anchorChecker(l, chains(ch))
    const a = await c.check(index)
    assert.equal(a.at, undefined)
    return a.problem
  }
  assert.match((await problem(9, (b) => { b.checkpoint.size = 10 }))!, /comes after it/)
  assert.match((await problem(9, (b) => { b.checkpoint.size = 7 }))!, /isn't this log's at 7/)
  assert.match((await problem(9, undefined, {}, (l) => { l[2] = l[3]! }))!, /isn't this log's at 8/)
  assert.match((await problem(9, (b) => { b.checkpoint.noteSha256 = 'ab'.repeat(32) }))!, /fingerprint isn't/)
  assert.match((await problem(9, (b) => { b.ethereum.chainId = 11155111 }))!, /mainnet/)
  assert.match((await problem(9, (b) => { b.ethereum.blockNumber++ }))!, /another block/)
  assert.match((await problem(9, undefined, { ethereumTransaction: async () => null }))!, /not on Ethereum/)
  assert.match((await problem(9, undefined, { ethereumTransaction: async (t) => ({ ...v.ethereum[t], input: '0x' }) }))!, /doesn't carry/)
  // a proof of another checkpoint, of nothing, or against another block
  const other = v.entries[13].body.ots
  assert.match((await problem(11, (b) => { b.ots = other }))!, /something else/)
  assert.match((await problem(11, (b) => { b.ots = 'AAAA' }))!, /cut short|not an OpenTimestamps/)
  const wrong = Object.values(v.bitcoin).at(-1) as string
  assert.match((await problem(11, undefined, { bitcoinHeader: async () => fromHex(wrong) }))!, /doesn't hold it/)
  const l = await log((e) => { e[11].body.ots = other })
  assert.equal(await anchorChecker(l, chains()).anchoredAt(0), '2026-10-25T18:22:05Z')
})

test('a chain that can\'t be read is an error and not a verdict, and is asked again', async () => {
  let down = true
  const c = anchorChecker(await log(), chains({ bitcoinHeader: async (h) => { if (down) throw new Error('down'); return fromHex(v.bitcoin[h]) } }))
  await assert.rejects(c.check(11), /down/)
  await assert.rejects(c.anchoredAt(0), /down/)
  down = false
  assert.equal((await c.check(11)).at, '2026-10-25T18:00:31Z')
})

test('a made-up block header has no work behind it', async () => {
  const [height, hex] = Object.entries(v.bitcoin)[0] as [string, string]
  const header = fromHex(hex)
  const { root, time } = await readBitcoinHeader(header)
  assert.equal(root.length, 32)
  assert.ok(time > 1_790_000_000 && Number(height) > 900_000)
  for (const at of [0, 36, 68, 76]) { // its version, root, time and nonce are all under the hash
    const bad = header.slice(); bad[at]! ^= 1
    await assert.rejects(readBitcoinHeader(bad), /no work/)
  }
  await assert.rejects(readBitcoinHeader(header.slice(1)), /not a Bitcoin/)
})

test('a broken OpenTimestamps file is refused, wherever it breaks', async () => {
  const file = fromBase64Url(v.entries[11].body.ots)
  const { digest, blocks } = await otsBlocks(file)
  assert.equal(toHex(digest), v.entries[11].body.checkpoint.noteSha256)
  assert.ok(blocks.length >= 1)
  for (let n = 0; n < file.length; n++) await assert.rejects(otsBlocks(file.slice(0, n)))
  await assert.rejects(otsBlocks(fromBase64Url(toBase64Url(new Uint8Array([...file, 0])))), /after its end/)
})

test('the public chains: any explorer with the block, and two nodes with one account of a transaction', async () => {
  const [height, hex] = Object.entries(v.bitcoin)[0] as [string, string], [tx, facts] = Object.entries(v.ethereum)[0] as [string, any]
  const node = (lie = false): any => ({
    eth_getTransactionByHash: { blockNumber: '0x' + facts.blockNumber.toString(16), input: lie ? '0x00' : facts.input }, eth_getTransactionReceipt: { status: '0x1' }, eth_getBlockByNumber: { timestamp: '0x' + facts.time.toString(16) },
  })
  const server = (liars: string[], down: string[] = [], pruned: string[] = []) => (async (url: string, init?: RequestInit) => {
    const host = new URL(url).host
    if (down.includes(host)) return new Response('', { status: 503 })
    if (url.includes('/block-height/')) return new Response('hash')
    if (url.endsWith('/header')) return new Response(hex)
    if (pruned.includes(host)) return Response.json({ result: null })
    return Response.json({ result: node(liars.includes(host))[JSON.parse(String(init!.body)).method] })
  }) as typeof fetch
  const o = { bitcoin: ['https://x1', 'https://x2'], ethRpc: ['https://n1', 'https://n2', 'https://n3'] }
  const ask = (liars: string[], down: string[] = [], pruned: string[] = []) => publicChains({ ...o, fetch: server(liars, down, pruned) })
  assert.equal(toHex(await ask([], ['x1']).bitcoinHeader(Number(height))), hex)
  await assert.rejects(ask([], ['x1', 'x2']).bitcoinHeader(Number(height)), /no Bitcoin explorer/)
  assert.deepEqual(await ask([], ['n1']).ethereumTransaction(tx), facts)
  assert.deepEqual(await ask([], [], ['n1']).ethereumTransaction(tx), facts, 'a node that no longer has it says nothing')
  await assert.rejects(ask(['n1']).ethereumTransaction(tx), /disagree/)
  await assert.rejects(ask([], [], ['n1', 'n2']).ethereumTransaction(tx), /too few/, 'one node alone is not believed')
  assert.equal(await ask([], [], ['n1', 'n2', 'n3']).ethereumTransaction(tx), null)
  await assert.rejects(ask([], ['n1', 'n2'], ['n3']).ethereumTransaction(tx), /too few/)
  await assert.rejects(ask([], ['n1', 'n2']).ethereumTransaction(tx), /too few/)
})
