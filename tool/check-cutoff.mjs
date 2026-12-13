// Recomputes a stage's hidden cutoff (SPEC.md 16) from public sources, so anyone can check T without Devote:
//   node --experimental-strip-types tool/check-cutoff.mjs build <manifest leaf index> <closesAt>   prints the cutoff body
//   node --experimental-strip-types tool/check-cutoff.mjs check <cutoff.json>                      fetches every source and compares
// Sources: drand quicknet (api.drand.sh, drand.cloudflare.com), Ethereum mainnet over JSON-RPC (ETH_RPC, default a public
// node), Bitcoin from two independent explorers (mempool.space, blockstream.info) that must agree.
import { readFileSync } from 'node:fs'
import { BITCOIN_DEPTH, DRAND_QUICKNET, buildCutoff, checkCutoff, closesAtSeconds, drandRoundAt, drandRoundTime } from '../src/cutoff.ts'

const ETH_RPC = process.env.ETH_RPC ?? 'https://ethereum-rpc.publicnode.com'
const DRAND = ['https://api.drand.sh', 'https://drand.cloudflare.com']
const BITCOIN = ['https://mempool.space/api', 'https://blockstream.info/api']

const getJson = async (url, init) => {
  const res = await fetch(url, init)
  if (!res.ok) throw new Error(`${url}: ${res.status}`)
  return res.json()
}
const getText = async (url) => {
  const res = await fetch(url)
  if (!res.ok) throw new Error(`${url}: ${res.status}`)
  return (await res.text()).trim()
}

export async function drandRound(round) {
  if (drandRoundTime(round) > Date.now() / 1000) throw new Error(`drand round ${round} isn't out yet`)
  const got = await Promise.all(DRAND.map((b) => getJson(`${b}/${DRAND_QUICKNET.chain}/public/${round}`)))
  if (new Set(got.map((g) => g.signature)).size !== 1) throw new Error('drand mirrors disagree')
  return { round, signature: got[0].signature }
}

let rpcId = 0
const rpc = (method, params) => getJson(ETH_RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++rpcId, method, params }) })
  .then((r) => { if (r.error) throw new Error(`${method}: ${r.error.message}`); return r.result })
const ethBlock = async (n) => {
  const b = await rpc('eth_getBlockByNumber', [typeof n === 'number' ? '0x' + n.toString(16) : n, false])
  return { number: Number(b.number), hash: b.hash, timestamp: Number(b.timestamp) }
}

/** The first mainnet block with timestamp ≥ p, if it is finalised. */
export async function ethereumAt(p) {
  const finalized = await ethBlock('finalized')
  if (finalized.timestamp < p) throw new Error('Ethereum hasn\'t finalised a block at or after P yet')
  let lo = Math.max(0, finalized.number - Math.ceil((finalized.timestamp - p) / 12) - 64)
  while ((await ethBlock(lo)).timestamp >= p) lo = Math.max(0, lo - 256)
  let hi = finalized.number // timestamp ≥ p
  while (hi - lo > 1) {
    const mid = Math.floor((lo + hi) / 2)
    if ((await ethBlock(mid)).timestamp >= p) hi = mid
    else lo = mid
  }
  return ethBlock(hi)
}

const btc = async (path) => {
  const got = await Promise.all(BITCOIN.map((b) => (path.endsWith('height') || path.startsWith('/block-height') ? getText(b + path) : getJson(b + path))))
  if (new Set(got.map((g) => JSON.stringify(typeof g === 'object' ? { id: g.id, mediantime: g.mediantime, height: g.height } : g))).size !== 1) throw new Error(`Bitcoin explorers disagree on ${path}`)
  return got[0]
}
const btcAt = async (h) => {
  const hash = await btc(`/block-height/${h}`)
  const b = await btc(`/block/${hash}`)
  return { height: h, hash, mediantime: b.mediantime }
}

/** The first block whose median time past is ≥ p, if it is 6 deep. */
export async function bitcoinAt(p) {
  const tip = Number(await btc('/blocks/tip/height'))
  let lo = 0
  let hi = tip
  if ((await btcAt(hi)).mediantime < p) throw new Error('no Bitcoin block has a median time past at or after P yet')
  while (hi - lo > 1) {
    const mid = Math.floor((lo + hi) / 2)
    if ((await btcAt(mid)).mediantime >= p) hi = mid
    else lo = mid
  }
  if (tip - hi + 1 < BITCOIN_DEPTH) throw new Error(`the Bitcoin block at P is ${tip - hi + 1} deep; it needs ${BITCOIN_DEPTH}`)
  return btcAt(hi)
}

export async function sourcesAt(closesAt) {
  const p = closesAtSeconds(closesAt)
  if (p === null) throw new Error('closesAt must be a whole-second time')
  const [drand, ethereum, bitcoin] = await Promise.all([drandRound(drandRoundAt(p)), ethereumAt(p), bitcoinAt(p)])
  return { drand, ethereum, bitcoin }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const [cmd, a, b] = process.argv.slice(2)
  if (cmd === 'build') {
    const s = await sourcesAt(b)
    console.log(JSON.stringify(await buildCutoff({ manifest: Number(a), closesAt: b, ...s }), null, 2))
  } else if (cmd === 'check') {
    const body = JSON.parse(readFileSync(a, 'utf8'))
    const problems = await checkCutoff(body.manifest, body.closesAt, body)
    const s = await sourcesAt(body.closesAt)
    if (s.drand.signature !== body.drand.signature) problems.push('drand: not the signature the network gives for that round')
    if (s.ethereum.hash !== body.ethereum.hash || s.ethereum.number !== body.ethereum.number) problems.push('ethereum: not the first finalised block at or after P')
    if (s.bitcoin.hash !== body.bitcoin.hash || s.bitcoin.height !== body.bitcoin.height) problems.push('bitcoin: not the first block at or after P by median time past')
    console.log(problems.length ? `PROBLEMS:\n- ${problems.join('\n- ')}` : `ok: T = ${body.cutoffAt} for stage ${body.manifest} (P = ${body.closesAt})`)
    process.exit(problems.length ? 1 : 0)
  } else {
    console.error('usage: check-cutoff.mjs build <manifest> <closesAt> | check <cutoff.json>')
    process.exit(2)
  }
}
