#!/usr/bin/env node
/**
 * record-verify: check the Devote Public Record from the command line.
 *
 *   record-verify log      --base <url> --key <verifier key>
 *   record-verify stages   --base <url> --key <verifier key> [--json]
 *   record-verify recount  --base <url> --key <verifier key> --manifest <leaf index>
 *   record-verify received --base <url> --key <verifier key> --manifest <leaf index> [--audit]
 *   record-verify check    --base <url> --key <verifier key> --manifest <leaf index> --record <file>
 *                          (--label-secret-file <file> | --chain-key-file <file>) [--device-epoch <n>]
 *   record-verify tally    --base <url> --key <verifier key> --manifest <leaf index>
 *   record-verify anchors  --base <url> --key <verifier key>
 *   record-verify receipts --base <url> --key <verifier key> --prover <path to count_prover> [--manifest <leaf index>] [--witness <witness key>]
 *
 * stages says where each vote is up to: open, closed and waiting for which entry, or its result and whether that is proven yet; with --json, for a program.
 * recount is for reveal-and-count-v1 stages. A bound-record stage publishes nothing per ballot:
 * received checks its rules (and with --audit fetches every shard and checks it against the root),
 * and check reads your own record against it (SPEC.md section 14). Keep the secret files private.
 * tally checks a bound-record stage's published result against its table plan and the disclosure rules
 * (SPEC.md section 15). receipts checks the proofs behind that result, or behind every stage's: that the right ballots were
 * selected, each was checked, and the published numbers are their sum. It needs a RISC Zero verifier: count_prover, which you
 * build from this repository (`cargo build --release` in proof/zkvm; proof/README.md says how to check the programs in it).
 *
 * anchors checks that the log's checkpoints are fixed in Bitcoin and Ethereum, and since when (section 7). It asks public explorers and nodes.
 *
 * A stage that takes collectives' choices (standing-v1) counts those a witness had seen by its lock: receipts then needs --witness, the
 * published key of the witness you trust.
 *
 * --base is where the log's tiles are served (the record's public bucket or a mirror).
 * --key is the log's published verifier key (name+keyid+base64).
 */
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { parseArgs } from 'node:util'
import { anchorChecker, auditReceivedTree, chainShardPath, chainSlot, checkBoundRecord, checkDraws, checkReceipts, checkReceivedStage, checkRegistryHeads, checkTallyStage, deriveChainKey, fromHex, LOG_ORIGIN, parseCosignatureKey, parseVerifierKey, publicChains, recountStage, shardOf, tablePlanOf, usesBoundRecord, witnessedTimes, stageProgress, type StageProof } from '../src/index.ts'
import { httpFetcher, readLog } from '../src/tiles.ts'

const { positionals, values } = parseArgs({
  allowPositionals: true,
  options: {
    base: { type: 'string' }, key: { type: 'string' }, manifest: { type: 'string' }, origin: { type: 'string' }, audit: { type: 'boolean' },
    record: { type: 'string' }, 'label-secret-file': { type: 'string' }, 'chain-key-file': { type: 'string' }, 'device-epoch': { type: 'string' }, prover: { type: 'string' }, witness: { type: 'string' },
    json: { type: 'boolean' },
  },
})
const command = positionals[0]
if (!command || !values.base || !values.key || !['log', 'stages', 'recount', 'received', 'check', 'tally', 'anchors', 'receipts'].includes(command)) {
  console.error('usage: record-verify <log|stages|recount|received|check|tally|anchors|receipts> --base <url> --key <verifier key> [--manifest <index>] [--origin <origin>] (see the file header)')
  process.exit(2)
}

const logKey = await parseVerifierKey(values.key)
const fetcher = httpFetcher(values.base)
const log = await readLog(fetcher, logKey, values.origin ?? LOG_ORIGIN)
const anchors = anchorChecker({ origin: log.checkpoint.origin, entries: log.entries, leafHashes: log.leafHashes }, publicChains())
console.log(`Checkpoint verified: ${log.checkpoint.origin}, ${log.checkpoint.size} entries; every entry is canonical, valid and hashes to the signed root.`)

if (command === 'log') {
  const counts: Record<string, number> = {}
  for (const e of log.entries) counts[e.envelope.type] = (counts[e.envelope.type] ?? 0) + 1
  console.log('Entries by type:', counts)
  for (const e of log.entries.filter((x) => x.envelope.type === 'manifest')) {
    const b = e.envelope.body
    console.log(`  manifest #${e.index}: ${b.legislation.title} · ${b.stage.label} · ${b.opensAt} to ${b.closesAt}`)
  }
  const heads = await checkRegistryHeads(log.entries)
  for (const p of heads) console.log(`  error (#${p.index}): ${p.message}`)
  if (heads.length) process.exit(1)
} else if (command === 'stages') {
  const draws = await checkDraws(log.entries, { anchoredAt: anchors.anchoredAt })
  const waits = { cutoff: 'for its cutoff', received: 'for what arrived to be committed to', tally: 'for its result' }
  const progress = stageProgress(log.entries, draws.stages)
  if (values.json) {
    console.log(JSON.stringify(progress))
    process.exit(draws.problems.length ? 1 : 0)
  }
  for (const s of progress) {
    const lock = s.stanceLockAt && Date.now() < Date.parse(s.stanceLockAt) ? `, collectives' choices until ${s.stanceLockAt}` : ''
    const said = s.state === 'upcoming' ? `opens ${s.opensAt}`
      : s.state === 'open' ? `open until ${s.closesAt}${lock}`
      : s.state === 'counted' || s.state === 'no-result' ? `${s.state === 'counted' ? 'counted' : 'no result'} (#${s.entries.tally})`
      : `closed ${s.waitingHours} hours ago, ${s.heldBack ? 'held back: its rules publish the result only with its proofs' : `waiting ${waits[s.state]}`}`
    console.log(`#${s.manifest} ${s.title} · ${s.stage}: ${said}${s.proof ? `; ${proofState(s.proof)}` : ''}`)
  }
  for (const p of draws.problems) console.log(`Draws: error: ${p}`)
  process.exit(draws.problems.length ? 1 : 0)
} else if (command === 'tally') {
  const { tally, issues } = checkTallyStage(log.entries, manifestIndex())
  for (const i of issues) console.log(`  ${i.severity}${i.entry !== undefined ? ` (#${i.entry})` : ''}: ${i.message}`)
  if (tally?.result === 'counted') console.log(`Counted: ${tally.valid} valid, ${tally.invalid} invalid. Totals: ${JSON.stringify(tally.totals)}. Marginals: ${tally.marginals}.`)
  else if (tally) console.log(`No result: ${tally.reason}.`)
  process.exit(issues.some((i) => i.severity === 'error') ? 1 : 0)
} else if (command === 'anchors') {
  let bad = 0, covered = 0
  for (const i of anchors.anchors) {
    const a = await anchors.check(i)
    if (a.problem) { bad++; console.log(`  error (#${i}, ${a.scheme}): ${a.problem}`) }
    else { covered = Math.max(covered, a.size); console.log(`  #${i}: the first ${a.size} entries are in ${a.scheme === 'ethereum-l1-v1' ? 'Ethereum' : 'Bitcoin'} since ${a.at}`) }
  }
  console.log(`${anchors.anchors.length - bad} of ${anchors.anchors.length} anchors hold. The first ${covered} of ${log.checkpoint.size} entries are fixed in a public chain.`)
  process.exit(bad ? 1 : 0)
} else if (command === 'receipts') {
  if (!values.prover) { console.error('receipts needs --prover <path to count_prover> (see the file header)'); process.exit(2) }
  const prover = values.prover
  const dir = mkdtempSync(join(tmpdir(), 'record-verify-'))
  let results
  try {
    results = await checkReceipts(log.entries, {
      anchoredAt: anchors.anchoredAt,
      ...(values.witness ? { witnessedAt: witnessedTimes({ fetcher, logKey, origin: log.checkpoint.origin, witness: await parseCosignatureKey(values.witness), leafHashes: log.leafHashes }) } : {}),
      ...(values.manifest ? { manifests: [manifestIndex()] } : {}),
      async fetch(uri) {
        if (!/^https:\/\//.test(uri)) return fetcher(uri)
        const res = await fetch(uri)
        if (!res.ok) throw new Error(`${uri}: ${res.status}`)
        return new Uint8Array(await res.arrayBuffer())
      },
      async open(statement, file) {
        const path = join(dir, 'receipt')
        writeFileSync(path, file)
        let said: string
        try { said = execFileSync(prover, ['check', statement, path], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }) } catch (e) { throw new Error(String((e as { stderr?: string }).stderr ?? e).trim()) }
        // the program it is a proof by, then its journal
        const [, imageId, journal] = /^([0-9a-f]{64})\n([^]*?)\n?$/.exec(said) ?? []
        if (!imageId) throw new Error('count_prover is from another version than this command: build it again')
        return { journal: new TextEncoder().encode(journal!), imageId }
      },
    })
  } finally { rmSync(dir, { recursive: true }) }
  if (!results.length) console.log('No stage has a tally entry yet.')
  for (const r of results) {
    const waiting = r.proof && proofState(r.proof)
    console.log(`Stage ${r.manifest}: ${r.problems.length ? 'its receipts do NOT show its result' : r.proven ? 'its receipts hold, and show its result' : waiting}.`)
    for (const p of r.problems) console.log(`  error: ${p}`)
    for (const n of r.notes) console.log(`  note: ${n}`)
  }
  const draws = await checkDraws(log.entries, { anchoredAt: anchors.anchoredAt })
  for (const p of draws.problems) console.log(`Draws: error: ${p}`)
  for (const n of draws.notes) console.log(`Draws: note: ${n}`)
  process.exit(results.some((r) => r.problems.length) || draws.problems.length ? 1 : 0)
} else if (command === 'received' || command === 'check') {
  const index = manifestIndex()
  const { received, issues } = checkReceivedStage(log.entries, index)
  for (const i of issues) console.log(`  ${i.severity}${i.entry !== undefined ? ` (#${i.entry})` : ''}: ${i.message}`)
  if (!received) process.exit(1)
  const fetchShard = async (shard: number) => JSON.parse(new TextDecoder().decode(await fetcher(chainShardPath(index, shard, received.shardBits))))
  if (command === 'received') {
    console.log(`Received root ${received.root}: ${received.leafCount} leaves in ${2 ** received.shardBits} shard(s).`)
    if (values.audit) {
      const shards = []
      for (let i = 0; i < 2 ** received.shardBits; i++) shards.push(await fetchShard(i))
      const problems = await auditReceivedTree(shards, received)
      console.log(problems.length ? `Audit found problems:\n  ${problems.join('\n  ')}` : 'Audit: every shard hashes to the root and they hold leafCount leaves.')
      if (problems.length) process.exit(1)
    }
    process.exit(issues.some((i) => i.severity === 'error') ? 1 : 0)
  }
  const readHex = (path: string) => fromHex(readFileSync(path, 'utf8').trim())
  let chainKey: Uint8Array
  if (values['chain-key-file']) chainKey = readHex(values['chain-key-file'])
  else if (values['label-secret-file']) chainKey = await deriveChainKey(readHex(values['label-secret-file']), index)
  else { console.error('check needs --label-secret-file or --chain-key-file'); process.exit(2) }
  if (!values.record) { console.error('check needs --record <file>'); process.exit(2) }
  const manifest = log.entries.find((e) => e.index === index)!.envelope
  const shard = await fetchShard(shardOf(await chainSlot(chainKey), received.shardBits))
  const deviceEpoch = values['device-epoch'] === undefined ? undefined : Number(values['device-epoch'])
  const plan = tablePlanOf(manifest)
  if (!plan && manifest.body.tables) { console.error(`cannot check: this version doesn't know the stage's tally scheme, ${manifest.schemes?.tally}`); process.exit(2) }
  const r = await checkBoundRecord({ record: JSON.parse(readFileSync(values.record, 'utf8')), chainKey, received, shard, choices: manifest.body.choices, ...(plan ? { plan } : {}), ...(deviceEpoch === undefined ? {} : { deviceEpoch }) })
  console.log(`${r.verdict}: ${r.reason}`)
  if (r.choice !== undefined) console.log(`Your record's choice: ${r.choice}`)
  console.log(`Ballots received from your key this stage: ${r.ballots}`)
  process.exit(r.pass || r.verdict === 'none' ? 0 : 1)
} else {
  const index = manifestIndex()
  if (usesBoundRecord(log.entries.find((e) => e.index === index)?.envelope)) {
    console.error(`manifest ${index} publishes one result: nothing is published per ballot, so there are no rows to recount. Use "received" or "check".`)
    process.exit(2)
  }
  let verifyProof: ((b: Record<string, any>) => Promise<boolean>) | undefined
  try {
    verifyProof = (await import('../src/semaphore.ts')).verifyBallotProof
  } catch {
    console.log('Membership proofs: install @semaphore-protocol/proof to check them as well.')
  }
  const r = await recountStage(log.entries, index, verifyProof ? { verifyProof } : {})
  console.log('Totals:', r.totals)
  console.log(`Counted rows: ${r.countedRows} (${r.carriedRows} carried from earlier stages)`)
  console.log('Published tally matches the recount:', r.tallyMatches === null ? 'no tally yet' : r.tallyMatches)
  for (const i of r.issues) console.log(`  ${i.severity}${i.entry !== undefined ? ` (#${i.entry})` : ''}: ${i.message}`)
  process.exit(r.issues.some((i) => i.severity === 'error') ? 1 : 0)
}

/** Where a proof stands, before its receipts are looked at. */
function proofState(p: StageProof): string {
  return {
    'awaiting-draw': 'not proven: no draw has taken it yet', 'passed-over': 'not proven: its draw didn\'t pick it', due: `not proven yet: due by ${p.dueBy}`,
    missed: 'NOT proven in time', published: command === 'stages' ? 'its proof is published' : 'its proof is incomplete',
  }[p.state]
}

function manifestIndex(): number {
  const index = Number(values.manifest)
  if (!values.manifest || !Number.isInteger(index)) { console.error('--manifest <leaf index> is required'); process.exit(2) }
  return index
}
