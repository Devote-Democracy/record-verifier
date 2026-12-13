// Recomputes a stage's hidden cutoff (SPEC.md 16) from public sources, so anyone can check T without Devote:
//   node --experimental-strip-types tool/check-cutoff.mjs build <manifest leaf index> <closesAt>   prints the cutoff body
//   node --experimental-strip-types tool/check-cutoff.mjs check <cutoff.json>                      fetches every source and compares
// Sources: drand quicknet (api.drand.sh, drand.cloudflare.com), Ethereum mainnet over JSON-RPC (ETH_RPC, default a public
// node), Bitcoin from two independent explorers (mempool.space, blockstream.info) that must agree.
import { readFileSync } from 'node:fs'
import { buildCutoff, checkCutoff } from '../src/cutoff.ts'
import { cutoffSourceFetcher } from '../src/cutoff_sources.ts'

const sources = cutoffSourceFetcher({ ethRpc: process.env.ETH_RPC ?? 'https://ethereum-rpc.publicnode.com' })
const sourcesAt = (closesAt) => sources.at(closesAt)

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
