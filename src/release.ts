import { concat, fromBase64Url, toBase64Url } from './bytes.ts'
import { canonicalize, utf8 } from './canonical.ts'
import { sha256 } from './hash.ts'
import { padTo, unpad } from './halves.ts'

/**
 * SPEC.md section 18: the release of voters' records (`release-v1`). Every ballot carries a part sealed to V, the release
 * role: the key its record is kept under on the phone, an id derived from the record's secret, and the day the phone asks V
 * to release it on. V clamps that day and hands the key back only after it, on its own clock, to a request that proves the
 * secret. Whether a vote was covered by the Privacy shield shows only as a later day. The HPKE sealing is the caller's
 * (this package uses WebCrypto only).
 */

const subtle = globalThis.crypto.subtle
const ZERO = new Uint8Array([0x00])
const domain = (name: string) => concat(utf8(`devote-record/${name}/v1`), ZERO)
const DAY = 86_400_000

export const RELEASE_SCHEME = 'release-v1'
/** The seal's padded plaintext, the same for every ballot of every stage. */
export const RELEASE_SEAL_SIZE = 512
/** V's answer to a release request, padded with spaces. */
export const RELEASE_ANSWER_SIZE = 256
/** Every record waits at least this long after its ballot reached Intake: the 90-day seal (section 18). */
export const RELEASE_SEAL_DAYS = 90
/** A covered vote is held a further 30..90 days past its seal, drawn by the phone per vote and kept hidden. */
export const RELEASE_HOLD_MIN_DAYS = 30
export const RELEASE_HOLD_MAX_DAYS = 90
/** The longest a record waits after its ballot reached Intake: the seal and the longest hold. */
export const RELEASE_MAX_DAYS = RELEASE_SEAL_DAYS + RELEASE_HOLD_MAX_DAYS

/** HPKE `info` for the V part: "devote-record/release-seal/v1" || 0x00 || JCS(manifest leaf index). */
export const releaseSealInfo = (manifest: number) => concat(domain('release-seal'), utf8(canonicalize(manifest)))

export type ReleaseSeal = { v: 1; manifest: number; id: string; key: string; releaseOn: string }

const DATE = /^\d{4}-\d{2}-\d{2}$/
const isB64u32 = (x: unknown) => {
  if (typeof x !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(x)) return false
  try { return fromBase64Url(x).length === 32 } catch { return false }
}
const dayStart = (ms: number) => Math.floor(ms / DAY) * DAY
const ceilDay = (ms: number) => Math.ceil(ms / DAY) * DAY
/** A UTC day as `YYYY-MM-DD`. */
export const dayOf = (ms: number) => new Date(dayStart(ms)).toISOString().slice(0, 10)
/** The start (00:00 UTC) of a `YYYY-MM-DD` day, or NaN. */
export const dayMs = (day: string) => (DATE.test(day) ? Date.parse(`${day}T00:00:00.000Z`) : Number.NaN)

/** The record's id: base64url(SHA-256("devote-record/release-id/v1" || 0x00 || secret)), secret 32 bytes. */
export async function releaseId(secret: Uint8Array): Promise<string> {
  if (secret.length !== 32) throw new RangeError('a record secret is 32 bytes')
  return toBase64Url(await sha256(concat(domain('release-id'), secret)))
}

/** The V part's plaintext, padded to RELEASE_SEAL_SIZE. */
export function encodeReleaseSeal(s: ReleaseSeal): Uint8Array {
  return padTo(utf8(canonicalize({ id: s.id, key: s.key, manifest: s.manifest, releaseOn: s.releaseOn, v: 1 })), RELEASE_SEAL_SIZE)
}

/** V's check of an opened part: exactly its size, zero padding, canonical JSON of exactly this shape, for this stage. */
export function parseReleaseSeal(plain: Uint8Array, manifest: number): ReleaseSeal | null {
  const json = unpad(plain, RELEASE_SEAL_SIZE)
  if (!json) return null
  let x: Record<string, unknown>
  try { x = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(json)) } catch { return null }
  if (!x || typeof x !== 'object' || Array.isArray(x) || canonicalize(x) !== new TextDecoder().decode(json)) return null
  if (Object.keys(x).sort().join() !== 'id,key,manifest,releaseOn,v' || x['v'] !== 1 || x['manifest'] !== manifest) return null
  if (!isB64u32(x['id']) || !isB64u32(x['key']) || !Number.isFinite(dayMs(x['releaseOn'] as string))) return null
  return x as unknown as ReleaseSeal
}

/**
 * The day V keeps: the phone's claim, never before the record's seal ends (the later of the stage's normal release, the
 * first 00:00 UTC at or after it closes, and the first 00:00 UTC at least 90 days after the ballot reached Intake), and never
 * after the first 00:00 UTC at least 180 days after it reached Intake.
 */
export function clampRelease(claim: string, closesAtMs: number, arrivalMs: number): string {
  const floor = Math.max(ceilDay(closesAtMs), ceilDay(arrivalMs + RELEASE_SEAL_DAYS * DAY))
  const cap = ceilDay(arrivalMs + RELEASE_MAX_DAYS * DAY)
  const c = dayMs(claim)
  return dayOf(Math.max(floor, Math.min(Number.isFinite(c) ? c : floor, cap)))
}

/**
 * The release day a phone claims for a vote the shield does not cover (SPEC 18): the stage's normal release, which V moves
 * up to the end of the record's 90-day seal.
 */
export const releaseClaim = (closesAtMs: number): string => dayOf(ceilDay(closesAtMs))

/**
 * The release day a phone claims for a vote cast while the shield is on (SPEC 18): the end of the record's seal, on the
 * phone's clock at cast, plus `holdDays` (RELEASE_HOLD_MIN_DAYS..RELEASE_HOLD_MAX_DAYS), drawn afresh for each vote.
 */
export function heldClaim(closesAtMs: number, castAtMs: number, holdDays: number): string {
  if (!Number.isInteger(holdDays) || holdDays < RELEASE_HOLD_MIN_DAYS || holdDays > RELEASE_HOLD_MAX_DAYS) {
    throw new RangeError(`a hold is ${RELEASE_HOLD_MIN_DAYS} to ${RELEASE_HOLD_MAX_DAYS} days`)
  }
  return dayOf(Math.max(ceilDay(closesAtMs), ceilDay(castAtMs + RELEASE_SEAL_DAYS * DAY)) + holdDays * DAY)
}

/** Whether V may release a record kept for `releaseOn` at `nowMs` on its own clock. */
export const releasable = (releaseOn: string, nowMs: number) => nowMs >= dayMs(releaseOn)

/** A release request's body (inside OHTTP): `{ "v": 1, "secret": <b64u, 32 bytes> }`. */
export const releaseRequest = (secret: Uint8Array) => utf8(canonicalize({ secret: toBase64Url(secret), v: 1 }))

/** The secret a request proves, or null if it isn't exactly that shape. */
export function parseReleaseRequest(body: Uint8Array): Uint8Array | null {
  let x: Record<string, unknown>
  try { x = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body)) } catch { return null }
  if (!x || typeof x !== 'object' || Array.isArray(x) || Object.keys(x).sort().join() !== 'secret,v' || x['v'] !== 1 || !isB64u32(x['secret'])) return null
  return fromBase64Url(x['secret'] as string)
}

/** V's answer: the key once it may be released, else null; the same size every time. */
export function releaseAnswer(key: Uint8Array | null): Uint8Array {
  return utf8(canonicalize({ key: key ? toBase64Url(key) : null, v: 1 }).padEnd(RELEASE_ANSWER_SIZE, ' '))
}

/** The key in an answer, null for "not yet or not known", undefined if the answer is malformed. */
export function parseReleaseAnswer(body: Uint8Array): Uint8Array | null | undefined {
  if (body.length !== RELEASE_ANSWER_SIZE) return undefined
  try {
    const x = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body).trimEnd())
    if (!x || x.v !== 1 || Object.keys(x).sort().join() !== 'key,v') return undefined
    if (x.key === null) return null
    return isB64u32(x.key) ? fromBase64Url(x.key) : undefined
  } catch { return undefined }
}

const recordAad = (manifest: number) => concat(domain('release-record'), utf8(canonicalize(manifest)))

/** The record kept under its key: nonce (12) || AES-256-GCM(key, nonce, JCS(record), aad). */
export async function sealRecord(key: Uint8Array, manifest: number, record: unknown): Promise<Uint8Array> {
  const nonce = globalThis.crypto.getRandomValues(new Uint8Array(12))
  const k = await subtle.importKey('raw', key as BufferSource, 'AES-GCM', false, ['encrypt'])
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: recordAad(manifest) as BufferSource }, k, utf8(canonicalize(record)) as BufferSource))
  return concat(nonce, ct)
}

/** The record under its key, or null if it doesn't open. */
export async function openRecord(key: Uint8Array, manifest: number, sealed: Uint8Array): Promise<unknown | null> {
  if (sealed.length < 12 + 16) return null
  try {
    const k = await subtle.importKey('raw', key as BufferSource, 'AES-GCM', false, ['decrypt'])
    const plain = await subtle.decrypt({ name: 'AES-GCM', iv: sealed.subarray(0, 12) as BufferSource, additionalData: recordAad(manifest) as BufferSource }, k, sealed.subarray(12) as BufferSource)
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plain))
  } catch { return null }
}
