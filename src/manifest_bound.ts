import { fromBase64Url } from './bytes.ts'
import { checkBuildsField } from './builds.ts'
import { CUTOFF_SCHEME } from './cutoff.ts'
import { checkProofField } from './draw.ts'
import type { Envelope } from './envelope.ts'
import { TALLY_SCHEME, TALLY_SCHEME_SHA256, checkTablePlan, tablePlanOf, type TableFieldLevel } from './tally.ts'

/**
 * SPEC.md 15.11: a stage's manifest under the bound record. It carries the table plan (15.1) and the keys of the roles the
 * phone seals to (A, B, Intake), and none of the row schemes' fields (groups, a row key, admission keys): eligibility is R's.
 * Appendix A's ladders other than `area` are fixed here, so every stage builds them from one definition.
 */

export const BOUND_SCHEMES = { record: 'bound-record-v1', tally: TALLY_SCHEME, cutoff: CUTOFF_SCHEME, disclosure: 'sdc-kl-v1' } as const
/** A stage with standing delegation (SPEC.md 17.1): all six, together. checkDelegationManifest checks its own fields. */
export const DELEG_SCHEMES = { record: 'bound-record-v2', tally: 'prio3-bound-v2', cutoff: CUTOFF_SCHEME, disclosure: 'sdc-kl-v1', delegation: 'standing-v1', stance: 'stance-v1' } as const
/** The same two with SHA-256 as the tally's hash (15.13). A stage has one or the other; a bill's stages may differ. */
export const BOUND_SCHEMES_SHA256 = { ...BOUND_SCHEMES, tally: TALLY_SCHEME_SHA256 } as const
export const DELEG_SCHEMES_SHA256 = { ...DELEG_SCHEMES, tally: 'prio3-bound-sha256-v2' } as const

/** X-Wing public keys are 1216 bytes. */
export const XWING_PUBLIC_KEY_SIZE = 1216

export type RoleKey = { hpke: string; attestation?: string }
export type IntakeKeys = RoleKey & { ohttp: string; receipts: string[]; quorum: number }
/** V, the release role (section 18): its seal key and the OHTTP key configuration release requests go to. */
export type ReleaseKeys = RoleKey & { ohttp: string }
export type StageRoles = { a: RoleKey; b: RoleKey; intake: IntakeKeys; release?: ReleaseKeys }

const level = (name: string, values: string[], parents?: number[]): TableFieldLevel => (parents ? { level: name, values, parents } : { level: name, values })

const AGE_5Y = ['16-19', '20-24', '25-29', '30-34', '35-39', '40-44', '45-49', '50-54', '55-59', '60-64', '65-69', '70-74', '75-79', '80-84', '85+']
const AGE_10Y = ['16-19', '20-29', '30-39', '40-49', '50-59', '60-69', '70-79', '80+']
const AGE_20Y = ['16-39', '40-59', '60-79', '80+']

/** The 19 ONS 2021 ethnic groups (England and Wales), in the ONS order, each with its broad group. */
const ETHNICITY: [string, string][] = [
  ['bangladeshi', 'asian'], ['chinese', 'asian'], ['indian', 'asian'], ['pakistani', 'asian'], ['asian-other', 'asian'],
  ['african', 'black'], ['caribbean', 'black'], ['black-other', 'black'],
  ['white-and-asian', 'mixed'], ['white-and-black-african', 'mixed'], ['white-and-black-caribbean', 'mixed'], ['mixed-other', 'mixed'],
  ['white-british', 'white'], ['irish', 'white'], ['gypsy-or-irish-traveller', 'white'], ['roma', 'white'], ['white-other', 'white'],
  ['arab', 'other'], ['other', 'other'],
]
const BROAD = ['asian', 'black', 'mixed', 'white', 'other']

/** Appendix A's ladders for Great Britain, as `tableFields` entries (area comes from the franchise's constituency set). */
export const GB_LADDERS: Record<'age' | 'sex' | 'ethnicity', TableFieldLevel[]> = {
  age: [
    level('5y', AGE_5Y, [0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7]),
    level('10y', AGE_10Y, [0, 0, 0, 1, 1, 2, 2, 3]),
    level('20y', AGE_20Y),
  ],
  sex: [level('value', ['female', 'male', 'other'])],
  ethnicity: [
    level('detailed', ETHNICITY.map(([v]) => v), ETHNICITY.map(([, b]) => BROAD.indexOf(b))),
    level('broad', BROAD),
  ],
}

/**
 * Problems with a bound-record stage's manifest beyond its schema (15.11): its schemes, its table plan, its roles' keys, and
 * whole-hour times (the account rules and the hidden cutoff run on an hourly clock). Empty when it is sound.
 */
export function checkBoundManifest(manifest: Envelope): string[] {
  const out: string[] = []
  const s = manifest.schemes ?? {}
  const [want, sha256] = s.delegation !== undefined || s.record === DELEG_SCHEMES.record ? [DELEG_SCHEMES, DELEG_SCHEMES_SHA256] : [BOUND_SCHEMES, BOUND_SCHEMES_SHA256]
  for (const [k, v] of Object.entries(want)) {
    if (k === 'tally' ? s.tally !== v && s.tally !== sha256.tally : s[k] !== v) out.push(`schemes.${k} must be ${v}${k === 'tally' ? ` or ${sha256.tally}` : ''}`)
  }
  if (s.release !== undefined && s.release !== 'release-v1') out.push('schemes.release, when present, must be release-v1')
  out.push(...checkBuildsField(manifest), ...checkProofField(manifest))
  const b = manifest.body
  const plan = tablePlanOf(manifest)
  if (!b?.tableFields || !b?.tables) out.push('a bound-record stage declares its tableFields and tables (15.1)')
  else if (!plan) out.push('the table plan needs a tally scheme this package knows')
  else for (const p of checkTablePlan(plan, b.disclosure?.ladders ?? {})) out.push(`table plan: ${p}`)
  for (const f of ['opensAt', 'closesAt']) {
    const ms = Date.parse(b[f])
    if (!Number.isFinite(ms) || ms % 3_600_000 !== 0) out.push(`${f} must be on the hour`)
  }
  if (Date.parse(b.closesAt) - Date.parse(b.opensAt) < 24 * 3_600_000) out.push('a stage runs at least the 24 hours its cutoff can fall in')
  const key = (x: unknown, what: string) => {
    let ok = false
    try { ok = typeof x === 'string' && fromBase64Url(x).length === XWING_PUBLIC_KEY_SIZE } catch { ok = false }
    if (!ok) out.push(`${what} must be an X-Wing public key (${XWING_PUBLIC_KEY_SIZE} bytes)`)
  }
  const r = b.roles as StageRoles | undefined
  if (!r) out.push('a bound-record stage names its roles\' keys')
  else {
    key(r.a?.hpke, 'roles.a.hpke')
    key(r.b?.hpke, 'roles.b.hpke')
    key(r.intake?.hpke, 'roles.intake.hpke')
    if (new Set([r.a?.hpke, r.b?.hpke, r.intake?.hpke]).size !== 3) out.push('A, B and Intake have three different keys')
    if (!r.intake?.receipts?.length || !(r.intake.quorum >= 1 && r.intake.quorum <= r.intake.receipts.length)) out.push('Intake needs receipt keys and a quorum between 1 and their number')
    if (s.release !== undefined) {
      key(r.release?.hpke, 'roles.release.hpke')
      if (typeof r.release?.ohttp !== 'string' || !r.release.ohttp) out.push('roles.release.ohttp is V\'s OHTTP key configuration')
      if (new Set([r.a?.hpke, r.b?.hpke, r.intake?.hpke, r.release?.hpke]).size !== 4) out.push('V has a key of its own')
    } else if (r.release !== undefined) out.push('roles.release needs schemes.release')
  }
  return out
}
