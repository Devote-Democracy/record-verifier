import type { LoggedEntry } from './index.ts'

/**
 * Approved app builds (SPEC.md section 20, `app-builds-v1`). Every released build of the voting app has an `appBuild` entry. A
 * stage under this scheme lists the builds it takes ballots from, fixed when it opens; a `builds` entry is the only way to change
 * that list, in public and with a reason. A phone names its build in Intake's blob, and Intake refuses any other.
 *
 * What a build says of itself proves nothing: a tampered build can name an approved one. The list keeps old and withdrawn builds
 * out, and puts every build that may vote on the record before the vote.
 */
export const BUILDS_SCHEME = 'app-builds-v1'
/** The most builds a stage may list. */
export const MAX_STAGE_BUILDS = 32

export type BuildsBody = { scheme: 'app-builds-v1'; manifest: number; add: number[]; remove: number[]; reason: string }
export type AppBuildBody = { platform: string; version: string; build: string; sha256: string; sourceCommit?: string; repository?: string }

/** Whether a manifest uses the scheme. */
export const usesBuilds = (manifest: { schemes?: Record<string, unknown> }): boolean => manifest.schemes?.['builds'] === BUILDS_SCHEME

const PHONES = ['ios', 'android']
const ascending = (xs: unknown): xs is number[] => Array.isArray(xs) && xs.every((x, i) => Number.isSafeInteger(x) && x >= 0 && (i === 0 || x > xs[i - 1]))

/** Problems with a manifest's `builds` that its own body shows; `checkBuilds` checks them against the log. */
export function checkBuildsField(manifest: { schemes?: Record<string, unknown>; body: Record<string, any> }): string[] {
  const scheme = manifest.schemes?.['builds'], builds = manifest.body['builds']
  if (scheme === undefined) return builds === undefined ? [] : ['builds needs schemes.builds']
  if (scheme !== BUILDS_SCHEME) return [`schemes.builds, when present, must be ${BUILDS_SCHEME}`]
  return ascending(builds) && builds.length >= 1 && builds.length <= MAX_STAGE_BUILDS
    ? [] : [`builds lists 1 to ${MAX_STAGE_BUILDS} appBuild entries, by leaf index, in order`]
}

/**
 * The builds a stage takes ballots from, as leaf indexes of `appBuild` entries, given the log so far: the manifest's list with
 * every later `builds` entry for the stage applied in log order. Null when the stage doesn't use the scheme.
 */
export function approvedBuilds(entries: LoggedEntry[], manifest: number): Set<number> | null {
  const m = entries.find((e) => e.index === manifest)
  if (m?.envelope.type !== 'manifest' || !usesBuilds(m.envelope)) return null
  const out = new Set<number>(m.envelope.body['builds'] as number[])
  for (const e of entries) {
    if (e.index <= manifest || e.envelope.type !== 'builds' || e.envelope.body['manifest'] !== manifest) continue
    const b = e.envelope.body as BuildsBody
    for (const i of b.remove) out.delete(i)
    for (const i of b.add) out.add(i)
  }
  return out
}

/** The entry among `approved` for this phone's own build, or null: the phone's check before it casts, and what its blob names. */
export function buildIndexOf(entries: LoggedEntry[], approved: Set<number>, own: { platform: string; version: string; build: string }): number | null {
  let found: number | null = null
  for (const { index, envelope } of entries) {
    if (!approved.has(index) || envelope.type !== 'appBuild') continue
    const b = envelope.body as AppBuildBody
    if (b.platform === own.platform && b.version === own.version && b.build === own.build) found = index // the newest, if one was logged twice
  }
  return found
}

/**
 * What anyone can check over the log (section 20): every stage's list and every change names builds of the phone apps logged
 * before it, and each change changes something on a stage that has a list.
 */
export function checkBuilds(entries: LoggedEntry[]): { index: number; message: string }[] {
  const problems: { index: number; message: string }[] = []
  const phones = new Set<number>()
  const stages = new Map<number, Set<number>>()
  const known = (index: number, listed: number[]) => {
    for (const i of listed) if (!phones.has(i)) problems.push({ index, message: `entry ${i} is not an earlier appBuild of a phone app` })
  }
  for (const { index, envelope } of entries) {
    const b = envelope.body
    if (envelope.type === 'appBuild' && PHONES.includes(b['platform'])) phones.add(index)
    if (envelope.type === 'manifest' && usesBuilds(envelope)) {
      const field = checkBuildsField(envelope)
      if (field.length) { problems.push(...field.map((message) => ({ index, message }))); continue }
      known(index, b['builds'])
      stages.set(index, new Set(b['builds']))
    }
    if (envelope.type !== 'builds') continue
    const c = b as BuildsBody
    const list = stages.get(c.manifest)
    if (!list) { problems.push({ index, message: `stage ${c.manifest} has no list of builds to change` }); continue }
    known(index, c.add)
    if (!c.add.length && !c.remove.length) problems.push({ index, message: 'the change changes nothing' })
    for (const i of c.remove) if (!list.delete(i)) problems.push({ index, message: `build ${i} was not on the list` })
    for (const i of c.add) {
      if (list.has(i) || c.remove.includes(i)) problems.push({ index, message: `build ${i} is already on the list, or added and removed at once` })
      list.add(i)
    }
  }
  return problems
}
