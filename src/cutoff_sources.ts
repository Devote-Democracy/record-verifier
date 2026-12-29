import { BITCOIN_DEPTH, DRAND_QUICKNET, closesAtSeconds, drandRoundAt, drandRoundTime, type CutoffBody } from './cutoff.ts'

/**
 * Fetches a stage's cutoff sources (SPEC.md 16) from public endpoints: drand quicknet from mirrors that must agree, Ethereum
 * mainnet over JSON-RPC from nodes of which most must agree, Bitcoin from explorers that must agree. The ledger uses it to write the `cutoff` entry and
 * `tool/check-cutoff.mjs` to check one. `fetch` only, so it runs anywhere.
 */

export type CutoffSourceConfig = {
  /**
   * Ethereum mainnet JSON-RPC endpoints, by different operators. More than half of those named must give the same block, so
   * with five, two can lie or be down. One alone is believed.
   */
  ethRpc: string | string[]
  /** drand HTTP mirrors (at least one; all must agree). */
  drand?: string[]
  /** Esplora-style Bitcoin APIs (at least one; all must agree). */
  bitcoin?: string[]
  fetch?: typeof fetch
}

export type CutoffSources = Pick<CutoffBody, 'ethereum' | 'bitcoin'> & { drand: { round: number; signature: string } }

/** A source hasn't settled at or after P yet (a round not out, a block not finalised or not deep enough): try later. */
export class CutoffNotReady extends Error {}

/** Five operators that answer a whole search without a key (checked 28 Dec 2026; several others refuse after one request). */
export const DEFAULT_ETH_RPC = [
  'https://ethereum-rpc.publicnode.com', 'https://cloudflare-eth.com', 'https://mainnet.gateway.tenderly.co',
  'https://ethereum.public.blockpi.network/v1/rpc/public', 'https://rpc.flashbots.net',
]
export const DEFAULT_DRAND = ['https://api.drand.sh', 'https://drand.cloudflare.com']
export const DEFAULT_BITCOIN = ['https://mempool.space/api', 'https://blockstream.info/api']

const REQUEST_MS = 20_000
const RETRY_MS = 500

type Get = (url: string, init?: RequestInit) => Promise<Response>
export const retrying = (f: typeof fetch): Get => async (url, init) => {
  // one that never answers must not hold up the others
  const once = async () => {
    const res = await f(url, { signal: AbortSignal.timeout(REQUEST_MS), ...init })
    if (!res.ok) throw new Error(`${url}: ${res.status}`)
    return res
  }
  // a search is a few dozen requests: one hiccup shouldn't lose a provider
  try { return await once() } catch { await new Promise((r) => setTimeout(r, RETRY_MS)) }
  return once()
}

let id = 0
export const jsonRpc = (get: Get) => async (url: string, method: string, params: unknown[]): Promise<any> => {
  const r = (await (await get(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }) })).json()) as { result?: any; error?: { message: string } }
  if (r.error) throw new Error(`${method}: ${r.error.message}`)
  return r.result
}

export function cutoffSourceFetcher(c: CutoffSourceConfig) {
  const f = c.fetch ?? fetch
  const ethRpcs = [...new Set(typeof c.ethRpc === 'string' ? [c.ethRpc] : c.ethRpc)]
  if (ethRpcs.length === 0) throw new TypeError('name at least one Ethereum endpoint')
  const drandMirrors = c.drand ?? DEFAULT_DRAND
  const btcApis = c.bitcoin ?? DEFAULT_BITCOIN
  const get = retrying(f)

  async function drand(round: number) {
    if (drandRoundTime(round) > Date.now() / 1000) throw new CutoffNotReady(`drand round ${round} isn't out yet`)
    const got = await Promise.all(drandMirrors.map(async (b) => (await (await get(`${b}/${DRAND_QUICKNET.chain}/public/${round}`)).json()) as { signature: string }))
    if (new Set(got.map((g) => g.signature)).size !== 1) throw new Error('drand mirrors disagree')
    return { round, signature: got[0]!.signature }
  }

  const rpc = jsonRpc(get)
  async function ethBlock(url: string, n: number | 'finalized') {
    const b = await rpc(url, 'eth_getBlockByNumber', [typeof n === 'number' ? '0x' + n.toString(16) : n, false])
    return { number: Number(b.number), hash: String(b.hash), timestamp: Number(b.timestamp) }
  }
  /** The first mainnet block with timestamp ≥ p, once finalised, by one node's account. */
  async function ethereumFrom(url: string, p: number) {
    const fin = await ethBlock(url, 'finalized')
    if (fin.timestamp < p) throw new CutoffNotReady('Ethereum hasn\'t finalised a block at or after P yet')
    let lo = Math.max(0, fin.number - Math.ceil((fin.timestamp - p) / 12) - 64)
    while (lo > 0 && (await ethBlock(url, lo)).timestamp >= p) lo = Math.max(0, lo - 256)
    let hi = fin.number
    while (hi - lo > 1) {
      const mid = Math.floor((lo + hi) / 2)
      if ((await ethBlock(url, mid)).timestamp >= p) hi = mid
      else lo = mid
    }
    return ethBlock(url, hi)
  }
  /** The block more than half of the nodes name. */
  async function ethereum(p: number) {
    const got = await Promise.allSettled(ethRpcs.map((url) => ethereumFrom(url, p)))
    const votes = new Map<string, number>()
    for (const g of got) {
      if (g.status !== 'fulfilled') continue
      const key = `${g.value.number} ${g.value.hash.toLowerCase()} ${g.value.timestamp}`
      votes.set(key, (votes.get(key) ?? 0) + 1)
      if (votes.get(key)! * 2 > ethRpcs.length) return g.value
    }
    const failed = got.filter((g) => g.status === 'rejected').map((g) => g.reason as Error)
    const waiting = failed.find((e) => e instanceof CutoffNotReady)
    if (waiting) throw waiting
    if (votes.size > 1) throw new Error('Ethereum nodes disagree')
    throw new Error(`too few Ethereum nodes answered: ${failed.map((e) => e.message).join('; ')}`)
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
