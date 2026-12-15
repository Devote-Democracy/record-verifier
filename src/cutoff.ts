import { concat, fromHex, toHex } from './bytes.ts'
import { canonicalize, utf8 } from './canonical.ts'
import { sha256 } from './hash.ts'

/**
 * SPEC.md 16: the hidden cutoff (`hidden-cutoff-v1`). A stage's manifest publishes P (`closesAt`), not T. After P, three
 * public sources nobody controls together give a beacon, and T is the moment in the 24 hours before P that the beacon picks:
 *
 *   beacon = SHA-256("devote-record/beacon/v1" || 0x00 || JCS(manifest leaf index) || 0x00 || drand || ethereum || bitcoin)
 *   T      = P − 24 h + (beacon as a big-endian integer mod 24) h
 *
 * T is a whole number of hours after P − 24 h, so it falls on the account rules' hourly clock (24 possible cutoffs).
 *
 * The same beacon gives the stage's Prio3 verify keys (15.5). This module recomputes and checks; fetching the sources
 * is the caller's (`tool/check-cutoff.mjs` does it from public endpoints).
 */

export const CUTOFF_SCHEME = 'hidden-cutoff-v1'
export const CUTOFF_WINDOW_SECONDS = 86_400
export const CUTOFF_WINDOW_HOURS = 24

/** drand's quicknet: unchained BLS on G1, a round every 3 s. A round's randomness is SHA-256 of its signature. */
export const DRAND_QUICKNET = {
  chain: '52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971',
  genesis: 1692803367,
  period: 3,
} as const

/** Bitcoin blocks must be this deep before the cutoff uses one. */
export const BITCOIN_DEPTH = 6

export type CutoffBody = {
  manifest: number
  scheme: typeof CUTOFF_SCHEME
  /** P, as the manifest's `closesAt` (whole seconds). */
  closesAt: string
  drand: { chain: string; round: number; signature: string; randomness: string }
  /** The first mainnet block with timestamp ≥ P, once finalised. */
  ethereum: { number: number; hash: string; timestamp: number }
  /** The first block whose median time past is ≥ P, once 6 deep. `hash` as block explorers show it. */
  bitcoin: { height: number; hash: string; mediantime: number }
  beacon: string
  /** T, ISO 8601 in UTC with whole seconds. */
  cutoffAt: string
}

const ZERO = new Uint8Array([0x00])

/** P in whole seconds, or null if `closesAt` isn't a whole-second time. */
export function closesAtSeconds(closesAt: string): number | null {
  const ms = Date.parse(closesAt)
  return Number.isFinite(ms) && ms % 1000 === 0 ? ms / 1000 : null
}

/** The first quicknet round at or after time `t` (seconds). */
export function drandRoundAt(t: number): number {
  return Math.max(1, Math.ceil((t - DRAND_QUICKNET.genesis) / DRAND_QUICKNET.period) + 1)
}

/** When a quicknet round is published (seconds). */
export const drandRoundTime = (round: number) => DRAND_QUICKNET.genesis + (round - 1) * DRAND_QUICKNET.period

export async function cutoffBeacon(manifest: number, drandRandomness: string, ethereumHash: string, bitcoinHash: string): Promise<string> {
  return toHex(await sha256(concat(
    utf8('devote-record/beacon/v1'), ZERO, utf8(canonicalize(manifest)), ZERO,
    fromHex(drandRandomness), fromHex(ethereumHash.replace(/^0x/, '')), fromHex(bitcoinHash),
  )))
}

/** k: T is k whole hours after P − 24 h (0..23), from the beacon. */
export const cutoffHour = (beacon: string): number => Number(BigInt('0x' + beacon) % BigInt(CUTOFF_WINDOW_HOURS))

/**
 * How many whole hours before the stage's last hour T falls (23 − k): 0 when T is the last hour, 23 when it is P − 24 h. The
 * account rules call this a stage's `dts` entry (vote_state), so A can mark late ballots by the real T.
 */
export const cutoffHoursBeforeLast = (beacon: string): number => CUTOFF_WINDOW_HOURS - 1 - cutoffHour(beacon)

/** T in seconds, from P and the beacon. */
export function cutoffSeconds(closesAt: number, beacon: string): number {
  return closesAt - CUTOFF_WINDOW_SECONDS + cutoffHour(beacon) * 3600
}

const iso = (seconds: number) => new Date(seconds * 1000).toISOString().replace('.000Z', 'Z')

/** Builds the entry from the three sources (what the ledger does after P). */
export async function buildCutoff(input: {
  manifest: number; closesAt: string
  drand: { round: number; signature: string }
  ethereum: CutoffBody['ethereum']; bitcoin: CutoffBody['bitcoin']
}): Promise<CutoffBody> {
  const p = closesAtSeconds(input.closesAt)
  if (p === null) throw new Error('closesAt must be a whole-second time')
  const randomness = toHex(await sha256(fromHex(input.drand.signature)))
  const beacon = await cutoffBeacon(input.manifest, randomness, input.ethereum.hash, input.bitcoin.hash)
  const body: CutoffBody = {
    manifest: input.manifest, scheme: CUTOFF_SCHEME, closesAt: input.closesAt,
    drand: { chain: DRAND_QUICKNET.chain, round: input.drand.round, signature: input.drand.signature, randomness },
    ethereum: input.ethereum, bitcoin: input.bitcoin, beacon, cutoffAt: iso(cutoffSeconds(p, beacon)),
  }
  const problems = await checkCutoff(input.manifest, input.closesAt, body)
  if (problems.length) throw new Error(problems.join('; '))
  return body
}

/**
 * Everything about a `cutoff` entry that can be checked from the entry and its manifest alone: the stage, P, the drand
 * round P names and its randomness, that the Ethereum and Bitcoin blocks are at or after P, the beacon and T. Whether those
 * blocks and that signature are the real ones is checked against the sources themselves (`tool/check-cutoff.mjs`).
 */
export async function checkCutoff(manifest: number, closesAt: string, b: CutoffBody): Promise<string[]> {
  const out: string[] = []
  const p = closesAtSeconds(closesAt)
  if (p === null) return ['the manifest\'s closesAt is not a whole-second time']
  if (b.manifest !== manifest) out.push('the cutoff names another stage')
  if (b.scheme !== CUTOFF_SCHEME) out.push(`the scheme is not ${CUTOFF_SCHEME}`)
  if (b.closesAt !== closesAt) out.push('closesAt differs from the manifest\'s')
  const hex = (s: unknown, n: number) => typeof s === 'string' && new RegExp(`^[0-9a-f]{${n}}$`).test(s)
  if (b.drand?.chain !== DRAND_QUICKNET.chain) out.push('drand: not quicknet')
  if (b.drand?.round !== drandRoundAt(p)) out.push(`drand: the round at P is ${drandRoundAt(p)}, not ${b.drand?.round}`)
  if (!hex(b.drand?.signature, 96)) out.push('drand: the signature is not 48 bytes of hex')
  else if (b.drand.randomness !== toHex(await sha256(fromHex(b.drand.signature)))) out.push('drand: randomness is not SHA-256 of the signature')
  if (!Number.isSafeInteger(b.ethereum?.number) || !hex(b.ethereum?.hash?.replace(/^0x/, ''), 64) || !b.ethereum.hash.startsWith('0x')) out.push('ethereum: a block number and 0x hash are needed')
  else if (!(b.ethereum.timestamp >= p)) out.push('ethereum: the block is before P')
  if (!Number.isSafeInteger(b.bitcoin?.height) || !hex(b.bitcoin?.hash, 64)) out.push('bitcoin: a height and hash are needed')
  else if (!(b.bitcoin.mediantime >= p)) out.push('bitcoin: the block\'s median time past is before P')
  if (out.length) return out
  const beacon = await cutoffBeacon(manifest, b.drand.randomness, b.ethereum.hash, b.bitcoin.hash)
  if (b.beacon !== beacon) out.push('the beacon does not follow from the sources')
  else if (b.cutoffAt !== iso(cutoffSeconds(p, beacon))) out.push('cutoffAt does not follow from the beacon')
  return out
}

/** T as a time (ms), from a checked entry. */
export const cutoffAtMs = (b: CutoffBody) => Date.parse(b.cutoffAt)
