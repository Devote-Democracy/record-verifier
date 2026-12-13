import { BITCOIN_DEPTH, DRAND_QUICKNET, closesAtSeconds, drandRoundAt, drandRoundTime, type CutoffBody } from './cutoff.ts'

/**
 * Fetches a stage's cutoff sources (SPEC.md 16) from public endpoints: drand quicknet from mirrors that must agree, Ethereum
 * mainnet over JSON-RPC, Bitcoin from explorers that must agree. The ledger uses it to write the `cutoff` entry and
 * `tool/check-cutoff.mjs` to check one. `fetch` only, so it runs anywhere.
 */

export type CutoffSourceConfig = {
  /** An Ethereum mainnet JSON-RPC endpoint. */
  ethRpc: string
  /** drand HTTP mirrors (at least one; all must agree). */
  drand?: string[]
  /** Esplora-style Bitcoin APIs (at least one; all must agree). */
  bitcoin?: string[]
  fetch?: typeof fetch
}

export type CutoffSources = Pick<CutoffBody, 'ethereum' | 'bitcoin'> & { drand: { round: number; signature: string } }

/** A source hasn't settled at or after P yet (a round not out, a block not finalised or not deep enough): try later. */
export class CutoffNotReady extends Error {}

export const DEFAULT_DRAND = ['https://api.drand.sh', 'https://drand.cloudflare.com']
export const DEFAULT_BITCOIN = ['https://mempool.space/api', 'https://blockstream.info/api']

export function cutoffSourceFetcher(c: CutoffSourceConfig) {
  const f = c.fetch ?? fetch
  const drandMirrors = c.drand ?? DEFAULT_DRAND
  const btcApis = c.bitcoin ?? DEFAULT_BITCOIN
  const get = async (url: string, init?: RequestInit) => {
    const res = await f(url, init)
    if (!res.ok) throw new Error(`${url}: ${res.status}`)
    return res
  }

  async function drand(round: number) {
    if (drandRoundTime(round) > Date.now() / 1000) throw new CutoffNotReady(`drand round ${round} isn't out yet`)
    const got = await Promise.all(drandMirrors.map(async (b) => (await (await get(`${b}/${DRAND_QUICKNET.chain}/public/${round}`)).json()) as { signature: string }))
    if (new Set(got.map((g) => g.signature)).size !== 1) throw new Error('drand mirrors disagree')
    return { round, signature: got[0]!.signature }
  }

  let id = 0
  async function rpc(method: string, params: unknown[]) {
    const r = (await (await get(c.ethRpc, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }) })).json()) as { result?: any; error?: { message: string } }
    if (r.error) throw new Error(`${method}: ${r.error.message}`)
    return r.result
  }
  async function ethBlock(n: number | 'finalized') {
    const b = await rpc('eth_getBlockByNumber', [typeof n === 'number' ? '0x' + n.toString(16) : n, false])
    return { number: Number(b.number), hash: String(b.hash), timestamp: Number(b.timestamp) }
  }
  /** The first mainnet block with timestamp ≥ p, once finalised. */
  async function ethereum(p: number) {
    const fin = await ethBlock('finalized')
    if (fin.timestamp < p) throw new CutoffNotReady('Ethereum hasn\'t finalised a block at or after P yet')
    let lo = Math.max(0, fin.number - Math.ceil((fin.timestamp - p) / 12) - 64)
    while (lo > 0 && (await ethBlock(lo)).timestamp >= p) lo = Math.max(0, lo - 256)
    let hi = fin.number
    while (hi - lo > 1) {
      const mid = Math.floor((lo + hi) / 2)
      if ((await ethBlock(mid)).timestamp >= p) hi = mid
      else lo = mid
    }
    return ethBlock(hi)
  }

  async function btcText(path: string) {
    const got = await Promise.all(btcApis.map(async (b) => (await (await get(b + path)).text()).trim()))
    if (new Set(got).size !== 1) throw new Error(`Bitcoin explorers disagree on ${path}`)
    return got[0]!
  }
  async function btcBlock(height: number) {
    const hash = await btcText(`/block-height/${height}`)
    const times = await Promise.all(btcApis.map(async (b) => ((await (await get(`${b}/block/${hash}`)).json()) as { mediantime: number }).mediantime))
    if (new Set(times).size !== 1) throw new Error(`Bitcoin explorers disagree on block ${height}`)
    return { height, hash, mediantime: times[0]! }
  }
  /** The first block whose median time past is ≥ p, once 6 deep. */
  async function bitcoin(p: number) {
    const tip = Number(await btcText('/blocks/tip/height'))
    if ((await btcBlock(tip)).mediantime < p) throw new CutoffNotReady('no Bitcoin block has a median time past at or after P yet')
    let lo = 0
    let hi = tip
    while (hi - lo > 1) {
      const mid = Math.floor((lo + hi) / 2)
      if ((await btcBlock(mid)).mediantime >= p) hi = mid
      else lo = mid
    }
    if (tip - hi + 1 < BITCOIN_DEPTH) throw new CutoffNotReady(`the Bitcoin block at P is ${tip - hi + 1} deep; it needs ${BITCOIN_DEPTH}`)
    return btcBlock(hi)
  }

  return {
    /** All three sources for P, or CutoffNotReady while any hasn't settled. */
    async at(closesAt: string): Promise<CutoffSources> {
      const p = closesAtSeconds(closesAt)
      if (p === null) throw new Error('closesAt must be a whole-second time')
      const [d, e, b] = await Promise.all([drand(drandRoundAt(p)), ethereum(p), bitcoin(p)])
      return { drand: d, ethereum: e, bitcoin: b }
    },
  }
}
