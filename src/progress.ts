import { CUTOFF_SCHEME } from './cutoff.ts'
import { usesProofDraw, type StageProof } from './draw.ts'
import type { LoggedEntry } from './recount.ts'
import type { TallyBody } from './tally.ts'

/**
 * Where each vote on the record is up to, from its entries and the clock. It says what is there and what comes next. It checks nothing: whether an
 * entry is right is for the checks of its kind.
 */
export type StageProgress = {
  manifest: number
  title: string
  stage: string
  opensAt: string
  /** The last moment collectives' choices are taken, for a stage that takes them. */
  stanceLockAt?: string
  closesAt: string
  /**
   * `upcoming`, `open`; `cutoff`: closed, and the hidden cutoff isn't on the record yet; `received`: what arrived isn't committed to yet; `tally`:
   * the result isn't out yet; `counted`, `no-result`: it is.
   */
  state: 'upcoming' | 'open' | 'cutoff' | 'received' | 'tally' | 'counted' | 'no-result'
  /** The entries it has, by type. */
  entries: Partial<Record<'cutoff' | 'received' | 'tally' | 'proof', number>>
  /** Where its proof stands, once its result is out (section 22). */
  proof?: StageProof
  /**
   * It waits for its result, and its rules publish that only with its proofs: a bound-record stage from before proofs by draw (section 22). Without
   * them it never comes, and no deadline is broken.
   */
  heldBack?: true
  /** Closed for this many hours, with a state that waits for an entry. The record sets no deadline before the proof's: a reader judges. */
  waitingHours?: number
}

const HOUR = 3_600_000

/** `proofs`: `checkDraws(entries).stages`. */
export function stageProgress(entries: LoggedEntry[], proofs: StageProof[] = [], now = Date.now()): StageProgress[] {
  const of = new Map<number, StageProgress['entries']>()
  const bodies = new Map(entries.map((e) => [e.index, e.envelope.body]))
  for (const e of entries) {
    const type = e.envelope.type as keyof StageProgress['entries'], manifest = e.envelope.body['manifest'] as number
    if (!['cutoff', 'received', 'tally', 'proof'].includes(type)) continue
    const its = of.get(manifest) ?? {}
    its[type] ??= e.index
    of.set(manifest, its)
  }
  return entries.filter((e) => e.envelope.type === 'manifest').map(({ index, envelope: { body, schemes } }) => {
    const its = of.get(index) ?? {}
    const opensAt = body['opensAt'] as string, closesAt = body['closesAt'] as string
    const closed = now >= Date.parse(closesAt)
    const state = its.tally !== undefined ? ((bodies.get(its.tally) as TallyBody).result === 'counted' ? 'counted' : 'no-result')
      : now < Date.parse(opensAt) ? 'upcoming'
      : !closed ? 'open'
      : schemes?.['cutoff'] === CUTOFF_SCHEME && its.cutoff === undefined ? 'cutoff'
      : its.received === undefined ? 'received' : 'tally'
    const proof = proofs.find((p) => p.manifest === index)
    return {
      manifest: index,
      title: (body['legislation'] as { title: string }).title,
      stage: (body['stage'] as { label: string }).label,
      opensAt,
      ...(body['stanceLockAt'] ? { stanceLockAt: body['stanceLockAt'] as string } : {}),
      closesAt, state, entries: its,
      ...(proof && its.tally !== undefined ? { proof } : {}),
      ...(state === 'tally' && schemes?.['record'] && !usesProofDraw({ schemes }) ? { heldBack: true as const } : {}),
      ...(['cutoff', 'received', 'tally'].includes(state) ? { waitingHours: Math.floor((now - Date.parse(closesAt)) / HOUR) } : {}),
    }
  })
}
