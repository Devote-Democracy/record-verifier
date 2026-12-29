import { toHex } from './bytes.ts'
import type { ReceivedBody } from './bound.ts'
import { checkCutoff, type CutoffBody } from './cutoff.ts'
import { checkDraws, receiptsOf, usesProofDraw, type StageProof } from './draw.ts'
import { countingStances, type CollectiveBody, type StanceBody, type Witnessed } from './deleg.ts'
import { sha256 } from './hash.ts'
import { checkSelection, delegationFacts, earlyInstructions, expectedJournals, journalBytes, type AggregationJournal, type SelectionFacts, type SelectionJournal } from './proofs.ts'
import type { LoggedEntry } from './recount.ts'
import { registryHeads } from './registry.ts'
import { disclosureOf, tablePlanOf, type TallyBody, type TallyReceipt, type TallyScheme } from './tally.ts'

/**
 * Checks the RISC Zero receipts of the stages on the record (SPEC.md 15.7, 15.12): each file is the one its entry names, its proof
 * holds, and it says what the record says. A `proof-draw-v1` stage (section 22) may have none, and then `proof` says why. A stage's `selection` proof goes on from an earlier stage's, so those are always read too.
 *
 * This package has no RISC Zero verifier: `open` is one. It must hold the receipt to a program built from public source, never to the
 * entry's own `imageId`, and throw if it doesn't hold.
 */
export type ReceiptChecks = {
  /** A receipt's file, by its `uri`. */
  fetch(uri: string): Promise<Uint8Array>
  open(statement: TallyReceipt['role'], file: Uint8Array): Promise<{ journal: Uint8Array; imageId: string }>
  /** Only these stages' `aggregation` and `publish` receipts; all of them by default. */
  manifests?: number[]
  /** For `standing-v1` stages: when an entry was first witnessed (17.2; `witnessedTimes`). */
  witnessedAt?(index: number): Promise<string | null>
  /** A stage's beacon. By default from its `cutoff` entry, checked (section 16). */
  beacon?(manifest: number): Promise<string>
  /** For `proof-draw-v1` stages: when an entry was first fixed in a public chain (`checkDraws`), and the time to judge by. */
  anchoredAt?(index: number): Promise<string | null>
  now?: number
}
export type StageReceipts = {
  manifest: number
  /** Why the stage's receipts don't show its result. None: they do. */
  problems: string[]
  /** What rests on somebody's word and not on a proof, for a person to read. */
  notes: string[]
  /** Whether its count is shown by receipts that hold. False with no problems: a `proof-draw-v1` result that rests on the machines' word so far. */
  proven: boolean
  /** A `proof-draw-v1` stage's standing. */
  proof?: StageProof
}

type Received = ReceivedBody & { delegations?: Omit<ReceivedBody, 'manifest'> }
type Stage = { index: number; bill: string; place: number; body: Record<string, any>; plan: NonNullable<ReturnType<typeof tablePlanOf>>; disclosure: ReturnType<typeof disclosureOf>; standing: boolean; draw: boolean }

export async function checkReceipts(entries: LoggedEntry[], o: ReceiptChecks): Promise<StageReceipts[]> {
  const places = new Map<string, number>()
  const stages = new Map<number, Stage>()
  for (const { index, envelope: e } of entries) {
    const plan = e.type === 'manifest' ? tablePlanOf(e) : null
    if (!plan) continue
    const bill = e.body.billKey as string, place = (places.get(bill) ?? 0) + 1
    places.set(bill, place)
    stages.set(index, { index, bill, place, body: e.body, plan, disclosure: disclosureOf(e), standing: e.schemes?.delegation === 'standing-v1', draw: usesProofDraw(e) })
  }
  const heads = registryHeads(entries).map((x) => x.body.head)
  const entry = (type: string, manifest: number) => entries.find((e) => e.envelope.type === type && e.envelope.body?.manifest === manifest)?.envelope.body
  const beacon = o.beacon ?? (async (manifest: number) => {
    const b = entry('cutoff', manifest) as CutoffBody | undefined
    if (!b) throw new Error(`stage ${manifest} has no cutoff entry`)
    const problems = await checkCutoff(manifest, stages.get(manifest)!.body.closesAt, b)
    if (problems.length) throw new Error(`stage ${manifest}'s cutoff doesn't check: ${problems.join('; ')}`)
    return b.beacon
  })
  const standing = [...stages.values()].filter((s) => s.standing)
  const since = standing.length ? new Date(Math.min(...standing.map((s) => Date.parse(s.body.opensAt)))).toISOString() : null
  let counting: Awaited<ReturnType<typeof countingStances>>['counting'] | undefined
  const standingFacts = async (s: Stage, received: Received): Promise<SelectionFacts['standing']> => {
    if (!s.standing) return undefined
    if (!o.witnessedAt) throw new Error('it takes standing instructions: checking it needs the times entries were witnessed')
    if (!received.delegations) throw new Error('its received entry has no delegations')
    const of = standing.map((x) => ({
      index: x.index, billKey: x.bill, choices: x.body.choices as string[], stanceLockAt: x.body.stanceLockAt as string, collectiveKeys: x.body.collectiveKeys as { keyId: string; publicKey: string }[],
      topics: x.body.topics as string[], planKey: x.body.planKey as string, closesAt: x.body.closesAt as string,
    }))
    if (!counting) {
      const seen = async <B>(type: string) => Promise.all(entries.filter((e) => e.envelope.type === type)
        .map(async (e): Promise<Witnessed<B>> => ({ index: e.index, witnessedAt: await o.witnessedAt!(e.index), body: e.envelope.body as B })))
      counting = (await countingStances({ collectives: await seen<CollectiveBody>('collective'), stances: await seen<StanceBody>('stance'), stages: of })).counting
    }
    return { delegations: received.delegations, facts: delegationFacts(s.index, of, counting) }
  }

  const proofs = new Map((await checkDraws(entries, { now: o.now, anchoredAt: o.anchoredAt })).stages.map((x) => [x.manifest, x]))
  const out: (StageReceipts & { stage: Stage; tally: TallyBody; receipts: TallyReceipt[]; selection?: Uint8Array; to: number; carriers: number[] })[] = []
  const opened = async (r: TallyReceipt) => {
    const file = await o.fetch(r.uri)
    if (toHex(await sha256(file)) !== r.sha256) throw new Error('the file is not the one the entry names')
    const x = await o.open(r.role, file)
    if (x.imageId !== r.imageId) throw new Error(`the entry names another program, ${r.imageId}`)
    return x.journal
  }
  const parsed = <T>(b: Uint8Array): T => JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(b)) as T
  const attempt = async (problems: string[], what: string, f: () => Promise<void>) => {
    try { await f() } catch (e) { problems.push(`${what}: ${(e as Error).message}`) }
  }

  for (const s of stages.values()) {
    const tally = entry('tally', s.index) as TallyBody | undefined
    if (!tally) continue
    const receipts = receiptsOf(entries, s.index), proof = proofs.get(s.index)
    const x: (typeof out)[number] = { manifest: s.index, problems: [], notes: [], proven: false, stage: s, tally, receipts, to: Infinity, carriers: [], ...(proof ? { proof } : {}) }
    out.push(x)
    if (s.draw && tally.receipts.length) x.problems.push('its tally entry has receipts, which this stage\'s doesn\'t')
    if (proof?.state === 'missed') x.problems.push(`it was to be proven by ${proof.dueBy}, and isn't`)
    const mine = receipts.filter((r) => r.role === 'selection')
    if (s.draw && receipts.length === 0) continue
    if (mine.length !== 1) { x.problems.push(`it has ${mine.length} selection receipts, not one`); continue }
    await attempt(x.problems, 'selection', async () => {
      x.selection = await opened(mine[0]!)
      x.to = heads.indexOf(parsed<SelectionJournal>(x.selection).to?.head)
    })
  }

  // a proof goes on from one that read less of the registry's log
  const earlier: SelectionJournal[] = []
  for (const x of [...out].sort((a, b) => a.to - b.to || a.manifest - b.manifest)) {
    if (!x.selection) continue
    await attempt(x.problems, 'selection', async () => {
      const { stage: s, tally } = x
      const received = entry('received', s.index) as Received | undefined
      if (!received) throw new Error('the stage has no received entry')
      if (tally.beacon !== await beacon(s.index)) throw new Error('the tally entry\'s beacon is not the stage\'s')
      const facts = await standingFacts(s, received)
      x.carriers = facts?.facts.carriers ?? []
      const r = await checkSelection(x.selection!, {
        manifest: s.index, bill: s.bill, stage: s.place, opensAt: s.body.opensAt, closesAt: s.body.closesAt, standingSince: since, received, tally, ...(facts ? { standing: facts } : {}),
      }, heads, earlier)
      if (!r.journal) throw new Error(r.problems.join('; '))
      earlier.push(r.journal)
      if (r.journal.held) x.notes.push(`the registry says it was down as the stage closed, and held it open ${r.journal.held} hour(s) more`)
      if (r.journal.restated !== undefined) x.notes.push('the proofs start where the registry wrote every account down again: what the accounts were then is its word')
      if (earlyInstructions(r.journal, since)) x.notes.push('votes could already be given to collectives by then: that nobody had is the word of the counting machine\'s code')
    })
  }

  for (const x of out) {
    const { stage: s, tally } = x
    if (o.manifests && !o.manifests.includes(s.index)) continue
    if (tally.result === 'none' && tally.reason === 'flood') { x.proven = !!x.selection && !x.problems.length; continue }
    const counts = x.receipts.filter((r) => r.role !== 'selection')
    // a selection alone is there for a later stage of its bill to go on from (22.5)
    if (s.draw && counts.length === 0) continue
    await attempt(x.problems, 'count', async () => {
      const journals = await Promise.all(counts.map(async (r) => ({ role: r.role, bytes: await opened(r) })))
      const publish = journals.filter((j) => j.role === 'publish')
      const halves = journals.filter((j) => j.role === 'aggregation').map((j) => ({ ...j, said: parsed<AggregationJournal>(j.bytes) }))
      const [a, b] = (['a', 'b'] as const).map((role) => halves.filter((h) => h.said.role === role))
      if (publish.length !== 1 || a!.length !== 1 || b!.length !== 1 || halves.length !== 2) throw new Error('it needs one publish receipt and one aggregation receipt from each of A and B')
      // where the selected ballots were cast is the proofs' to say: an earlier stage of the bill, or for an instruction any stage that could
      // carry it (17.3). Each such stage's beacon and scheme are the record's
      const cast: Record<string, { beacon: string; tally: TallyScheme }> = {}
      for (const k of Object.keys(a![0]!.said.stages ?? {})) {
        const c = stages.get(Number(k))
        if (!c || String(c.index) !== k || !((c.bill === s.bill && c.place <= s.place) || x.carriers.includes(c.index))) throw new Error(`it counts ballots of ${k}, which this stage can't take any from`)
        cast[k] = { beacon: await beacon(c.index), tally: c.plan.tally }
      }
      const missing = { a: a![0]!.said.missing, b: b![0]!.said.missing }
      const left = a![0]!.said.left
      if (left !== undefined && !s.draw) throw new Error('its proofs cover the totals alone, and it needs them for every table')
      if (left !== b![0]!.said.left) throw new Error('A\'s and B\'s proofs don\'t cover the same: other tables, or other ballots left out')
      const want = await expectedJournals(s.plan, s.disclosure, tally, cast, missing, left)
      for (const [name, j, w] of [['A\'s aggregation', a![0]!.bytes, want.a], ['B\'s aggregation', b![0]!.bytes, want.b], ['publish', publish[0]!.bytes, want.publish]] as const) {
        if (toHex(j) !== toHex(journalBytes(w))) x.problems.push(`${name}: it states something else than the record`)
      }
      if (left !== undefined && s.plan.tables.length > 1) x.notes.push('its totals are proven; how its breakdowns split them is the machines\' word')
      for (const role of ['a', 'b'] as const) if (missing[role]) x.notes.push(`${role.toUpperCase()} says it holds no matching half of ${missing[role]} selected ballot(s), which were not counted`)
      x.proven = !x.problems.length
    })
  }
  return out.filter((x) => !o.manifests || o.manifests.includes(x.manifest)).map(({ manifest, problems, notes, proven, proof }) => ({ manifest, problems, notes, proven, ...(proof ? { proof } : {}) }))
}
