// Recomputes a stage's hidden cutoff (SPEC.md 16) from public sources, so anyone can check T without Devote:
//   node --experimental-strip-types tool/check-cutoff.mjs build <manifest leaf index> <closesAt>   prints the cutoff body
//   node --experimental-strip-types tool/check-cutoff.mjs check <cutoff.json>                      fetches every source and compares
//   node --experimental-strip-types tool/check-cutoff.mjs draw <drawAt> <drawResult.json>          the same for a draw's randomness (SPEC.md 22.3)
// Sources: drand quicknet (api.drand.sh, drand.cloudflare.com), Ethereum mainnet over JSON-RPC (five public nodes,
// three of which must agree; ETH_RPC names others, separated by commas), Bitcoin from two independent explorers (mempool.space, blockstream.info) that must agree.
import { readFileSync } from 'node:fs'
import { buildCutoff, checkCutoff } from '../src/cutoff.ts'
import { cutoffSourceFetcher, DEFAULT_ETH_RPC } from '../src/cutoff_sources.ts'

const sources = cutoffSourceFetcher({ ethRpc: process.env.ETH_RPC?.split(',') ?? DEFAULT_ETH_RPC })
const sourcesAt = (closesAt) => sources.at(closesAt)

/** What an entry says of its sources that they don't say themselves, for time `at`. */
async function against(body, at) {
  const problems = [], s = await sourcesAt(at)
  if (s.drand.round !== body.drand.round || s.drand.signature !== body.drand.signature) problems.push('drand: not the signature the network gives for that round')
  if (s.ethereum.hash !== body.ethereum.hash || s.ethereum.number !== body.ethereum.number) problems.push(`ethereum: not the first finalised block at or after ${at}`)
  if (s.bitcoin.hash !== body.bitcoin.hash || s.bitcoin.height !== body.bitcoin.height) problems.push(`bitcoin: not the first block at or after ${at} by median time past`)
  return problems
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const [cmd, a, b] = process.argv.slice(2)
  if (cmd === 'build') {
    const s = await sourcesAt(b)
    console.log(JSON.stringify(await buildCutoff({ manifest: Number(a), closesAt: b, ...s }), null, 2))
  } else if (cmd === 'check') {
    const body = JSON.parse(readFileSync(a, 'utf8'))
    const problems = await checkCutoff(body.manifest, body.closesAt, body)
    problems.push(...await against(body, body.closesAt))
    console.log(problems.length ? `PROBLEMS:\n- ${problems.join('\n- ')}` : `ok: T = ${body.cutoffAt} for stage ${body.manifest} (P = ${body.closesAt})`)
    process.exit(problems.length ? 1 : 0)
  } else if (cmd === 'draw') {
    // who the beacon picks needs the whole log: `record-verify receipts` checks that
    const problems = await against(JSON.parse(readFileSync(b, 'utf8')), a)
    console.log(problems.length ? `PROBLEMS:\n- ${problems.join('\n- ')}` : `ok: these are the sources at ${a}`)
    process.exit(problems.length ? 1 : 0)
  } else {
    console.error('usage: check-cutoff.mjs build <manifest> <closesAt> | check <cutoff.json> | draw <drawAt> <drawResult.json>')
    process.exit(2)
  }
}
