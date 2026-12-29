import { concat, equalBytes, fromBase64Url, fromHex, toBase64, toHex } from './bytes.ts'
import { DEFAULT_BITCOIN, DEFAULT_ETH_RPC, jsonRpc, retrying } from './cutoff_sources.ts'
import { nodeHash, sha256 } from './hash.ts'
import type { LoggedEntry } from './recount.ts'

/**
 * SPEC.md section 7: whether an `anchor` entry shows that the log stood as it does by a certain time. Three steps: the checkpoint it
 * names is this log's at that size, its proof leads from that checkpoint to a transaction or a block, and that is in the chain.
 */

export type AnchorBody = {
  scheme: 'ots-bitcoin-v1' | 'ethereum-l1-v1'
  checkpoint: { size: number; rootHash: string; noteSha256: string }
  ots?: string
  ethereum?: { chainId: number; txHash: string; blockNumber: number }
}
/** `at`: the time of the block that fixed the first `size` entries. `problem`: why the anchor shows nothing. */
export type AnchorCheck = { index: number; scheme: string; size: number } & ({ at: string; problem?: undefined } | { at?: undefined; problem: string })

/** What the public chains hold. */
export interface PublicChains {
  /** A Bitcoin block's 80-byte header. */
  bitcoinHeader(height: number): Promise<Uint8Array>
  /** A mainnet transaction that went through, or null. `time` is its block's, in seconds. */
  ethereumTransaction(txHash: string): Promise<{ input: string; blockNumber: number; time: number } | null>
}

const MAGIC = concat(new Uint8Array([0]), new TextEncoder().encode('OpenTimestamps'), new Uint8Array([0, 0]), new TextEncoder().encode('Proof'), new Uint8Array([0, 0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94]))
const BITCOIN_TAG = new Uint8Array([0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01])

/**
 * The Bitcoin blocks an OpenTimestamps proof leads to, and the Merkle root each must have (in the header's byte order). Branches that end
 * elsewhere, or use an operation Bitcoin proofs don't need, are passed over.
 */
export async function otsBlocks(file: Uint8Array): Promise<{ digest: Uint8Array; blocks: { height: number; root: Uint8Array }[] }> {
  let at = 0, steps = 0
  const bytes = (n: number) => {
    if (at + n > file.length) throw new Error('the proof is cut short')
    return file.slice(at, (at += n))
  }
  const byte = () => bytes(1)[0]!
  const uint = () => {
    let value = 0
    for (let shift = 0; shift <= 49; shift += 7) {
      const b = byte()
      value += (b & 0x7f) * 2 ** shift
      if (!(b & 0x80)) return value
    }
    throw new Error('a number in the proof is too long')
  }
  const sized = (max: number) => {
    const n = uint()
    if (n > max) throw new Error('a part of the proof is too long')
    return bytes(n)
  }
  if (!equalBytes(bytes(MAGIC.length), MAGIC) || uint() !== 1 || byte() !== 0x08) throw new Error('not an OpenTimestamps proof of a SHA-256 digest')
  const digest = bytes(32)
  const blocks: { height: number; root: Uint8Array }[] = []
  const walk = async (msg: Uint8Array | null, depth: number): Promise<void> => {
    if (depth > 256 || ++steps > 10_000) throw new Error('the proof goes on too long')
    for (;;) {
      let tag = byte()
      const more = tag === 0xff
      if (more) tag = byte()
      if (tag === 0) {
        const kind = bytes(8), payload = sized(8192)
        if (msg?.length === 32 && equalBytes(kind, BITCOIN_TAG)) {
          let height = 0
          payload.forEach((b, i) => { height += (b & 0x7f) * 2 ** (7 * i) })
          blocks.push({ height, root: msg })
        }
      } else {
        const arg = tag === 0xf0 || tag === 0xf1 ? sized(4096) : null
        if (!arg && ![0x02, 0x03, 0x08, 0x67, 0xf2, 0xf3].includes(tag)) throw new Error(`the proof has an unknown operation ${tag}`)
        await walk(!msg ? null : tag === 0xf0 ? concat(msg, arg!) : tag === 0xf1 ? concat(arg!, msg) : tag === 0x08 ? await sha256(msg) : null, depth + 1)
      }
      if (!more) return
    }
  }
  await walk(digest, 0)
  if (at !== file.length) throw new Error('the proof has something after its end')
  return { digest, blocks }
}

/**
 * The work a Bitcoin block's hash must show, whoever served its header: 76 leading zero bits. Every block since 2022 has more, and making
 * one costs about what mining one does, so a made-up header isn't worth anybody's while.
 */
const WORK = 76

/** A header's Merkle root and time, or why it isn't a Bitcoin block's. */
export async function readBitcoinHeader(header: Uint8Array): Promise<{ root: Uint8Array; time: number }> {
  if (header.length !== 80) throw new Error('not a Bitcoin block header')
  const hash = toHex((await sha256(await sha256(header))).reverse())
  if (!hash.startsWith('0'.repeat(WORK / 4))) throw new Error('the Bitcoin block header has no work behind it')
  return { root: header.slice(36, 68), time: new DataView(header.buffer, header.byteOffset).getUint32(68, true) }
}

const iso = (seconds: number) => new Date(seconds * 1000).toISOString().replace('.000Z', 'Z')

/** The log's root at each of `sizes`, in one pass over its leaves. */
async function rootsAt(leaves: Uint8Array[], sizes: Set<number>): Promise<Map<number, Uint8Array>> {
  const out = new Map<number, Uint8Array>()
  const peaks: { size: number; hash: Uint8Array }[] = []
  for (const [i, leaf] of leaves.entries()) {
    let top = { size: 1, hash: leaf }
    while (peaks.at(-1)?.size === top.size) top = { size: top.size * 2, hash: await nodeHash(peaks.pop()!.hash, top.hash) }
    peaks.push(top)
    if (!sizes.has(i + 1)) continue
    let root = peaks.at(-1)!.hash
    for (const p of peaks.slice(0, -1).reverse()) root = await nodeHash(p.hash, root)
    out.set(i + 1, root)
  }
  return out
}

export type AnchoredLog = { origin: string; entries: LoggedEntry[]; leafHashes: Uint8Array[] }

/** Checks anchors against the public chains, each once. */
export function anchorChecker(log: AnchoredLog, chains: PublicChains) {
  const anchors = log.entries.filter((e) => e.envelope.type === 'anchor').map((e) => ({ index: e.index, body: e.envelope.body as AnchorBody }))
  let roots: Promise<Map<number, Uint8Array>> | null = null
  const done = new Map<number, Promise<AnchorCheck>>()

  async function look({ index, body: b }: (typeof anchors)[number]): Promise<AnchorCheck> {
    const { size } = b.checkpoint, base = { index, scheme: b.scheme, size }
    const no = (problem: string): AnchorCheck => ({ ...base, problem })
    if (size > index) return no('it names a checkpoint that comes after it')
    const root = (await (roots ??= rootsAt(log.leafHashes, new Set(anchors.map((a) => a.body.checkpoint.size))))).get(size)
    if (!root || !equalBytes(root, fromBase64Url(b.checkpoint.rootHash))) return no(`its checkpoint isn't this log's at ${size} entries`)
    const note = await sha256(new TextEncoder().encode(`${log.origin}\n${size}\n${toBase64(root)}\n`))
    if (toHex(note) !== b.checkpoint.noteSha256) return no("its fingerprint isn't its checkpoint's")
    if (b.scheme === 'ethereum-l1-v1') {
      const e = b.ethereum
      if (e?.chainId !== 1) return no('it names no Ethereum mainnet transaction')
      const tx = await chains.ethereumTransaction(e.txHash)
      if (!tx) return no('its transaction is not on Ethereum')
      if (tx.input.toLowerCase() !== `0x${b.checkpoint.noteSha256}`) return no("its transaction doesn't carry the checkpoint's fingerprint")
      if (tx.blockNumber !== e.blockNumber) return no('its transaction is in another block than it says')
      return { ...base, at: iso(tx.time) }
    }
    if (b.scheme !== 'ots-bitcoin-v1' || !b.ots) return no('its scheme is unknown here')
    let proof: Awaited<ReturnType<typeof otsBlocks>>
    try { proof = await otsBlocks(fromBase64Url(b.ots)) } catch (e) { return no((e as Error).message) }
    if (!equalBytes(proof.digest, note)) return no('its proof is of something else')
    if (!proof.blocks.length) return no('its proof ends in no Bitcoin block')
    let why = '', first = Infinity
    for (const { height, root: wanted } of proof.blocks) {
      const h = await readBitcoinHeader(await chains.bitcoinHeader(height))
      if (equalBytes(h.root, wanted)) first = Math.min(first, h.time)
      else why = `Bitcoin block ${height} doesn't hold it`
    }
    return first === Infinity ? no(why) : { ...base, at: iso(first) }
  }
  const check = (index: number): Promise<AnchorCheck> => {
    const a = anchors.find((x) => x.index === index)
    if (!a) throw new RangeError(`entry ${index} is not an anchor`)
    if (!done.has(index)) {
      const p = look(a)
      done.set(index, p)
      p.catch(() => done.delete(index)) // a chain that couldn't be read says nothing about the anchor: ask again next time
    }
    return done.get(index)!
  }

  return {
    anchors: anchors.map((a) => a.index),
    check,
    /**
     * When entry `index` was first fixed in a public chain, or null. It takes the earliest time among the first few anchors after the
     * entry that hold (the two chains answer at different speeds), so it can be a little late and never early.
     */
    async anchoredAt(index: number): Promise<string | null> {
      const held: string[] = []
      for (const a of anchors) {
        if (a.body.checkpoint.size <= index) continue
        const c = await check(a.index)
        if (c.at) held.push(c.at)
        if (held.length === 4) break
      }
      return held.length ? held.sort((x, y) => Date.parse(x) - Date.parse(y))[0]! : null
    },
  }
}

/**
 * The public chains, over public endpoints. A Bitcoin header proves itself by its work, so one explorer is enough. An Ethereum transaction
 * takes two nodes with the same account of it, and none with another.
 */
export function publicChains(c: { bitcoin?: string[]; ethRpc?: string[]; fetch?: typeof fetch } = {}): PublicChains {
  const get = retrying(c.fetch ?? fetch), rpc = jsonRpc(get)
  const explorers = c.bitcoin ?? DEFAULT_BITCOIN, nodes = [...new Set(c.ethRpc ?? DEFAULT_ETH_RPC)]
  const text = async (url: string) => (await (await get(url)).text()).trim()
  return {
    async bitcoinHeader(height) {
      let last: unknown
      for (const b of explorers) {
        try { return fromHex(await text(`${b}/block/${await text(`${b}/block-height/${height}`)}/header`)) } catch (e) { last = e }
      }
      throw new Error(`no Bitcoin explorer gave block ${height}: ${(last as Error).message}`)
    },
    async ethereumTransaction(txHash) {
      const got = await Promise.allSettled(nodes.map(async (url) => {
        const [tx, receipt] = await Promise.all([rpc(url, 'eth_getTransactionByHash', [txHash]), rpc(url, 'eth_getTransactionReceipt', [txHash])])
        if (!tx?.blockNumber || receipt?.status !== '0x1') return 'null'
        const block = await rpc(url, 'eth_getBlockByNumber', [tx.blockNumber, false])
        return JSON.stringify({ input: String(tx.input).toLowerCase(), blockNumber: Number(tx.blockNumber), time: Number(block.timestamp) })
      }))
      const answers = got.flatMap((g) => (g.status === 'fulfilled' ? [g.value] : []))
      const facts = answers.filter((a) => a !== 'null')
      if (new Set(facts).size > 1) throw new Error('Ethereum nodes disagree')
      if (facts.length >= Math.min(2, nodes.length)) return JSON.parse(facts[0]!)
      // many nodes keep only recent transactions: one that has none is no witness against those that have it
      if (!facts.length && answers.length * 2 > nodes.length) return null
      throw new Error('too few Ethereum nodes have this transaction')
    },
  }
}
