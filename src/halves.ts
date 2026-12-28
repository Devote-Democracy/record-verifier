import { concat, fromBase64Url, toBase64Url } from './bytes.ts'
import { canonicalize, isText, utf8 } from './canonical.ts'
import type { Commitments } from './commitment.ts'
import { ballotDigest } from './bound.ts'
import { sha256 } from './hash.ts'
import { NONCE_SIZE } from './prio3/prio3.ts'
import { checkHalf, tableVdaf, type HalfTable, type TablePlan, type TableShares } from './tally.ts'

/**
 * SPEC.md 15.9: the two halves of a ballot under `prio3-bound-v1`. A's half carries the label, the chain key, the
 * key epoch and sequence, the voting key and its signature; B's half carries only the commitments and B's shares.
 * Both are canonical JSON, each sealed with `hpke-xwing-v1` to its aggregator (the sealing is the caller's: this
 * package uses WebCrypto only). Halves are never published.
 */

const subtle = globalThis.crypto.subtle
const ZERO = new Uint8Array([0x00])
const domain = (name: string) => concat(utf8(`devote-record/${name}/v1`), ZERO)

export type TableHalfWire = { nonce: string; publicShare: string; share: string }
export type HalfA = {
  v: 1; role: 'a'; manifest: number; label: string; chainKey: string; epoch: number; seq: number; spki: string
  commitments: Commitments; tables: Record<string, TableHalfWire>; sig: string
}
export type HalfB = { v: 1; role: 'b'; manifest: number; commitments: Commitments; tables: Record<string, TableHalfWire> }

/** HPKE `info` for sealing a half: "devote-record/half-a/v1" || 0x00 || JCS(manifest leaf index). */
export const halfInfo = (role: 'a' | 'b', manifest: number) => concat(domain(role === 'a' ? 'half-a' : 'half-b'), utf8(canonicalize(manifest)))

/** What the voting key signs: "devote-record/ballot-sig/v1" || 0x00 || JCS({ ballot, epoch, label, manifest, seq }). */
export const ballotSigPayload = (m: { manifest: number; label: string; epoch: number; seq: number; ballot: string }) =>
  concat(domain('ballot-sig'), utf8(canonicalize({ ballot: m.ballot, epoch: m.epoch, label: m.label, manifest: m.manifest, seq: m.seq })))

/** A voting device's id, as R names it: base64url(SHA-256(spki)). */
export const deviceIdOf = async (spki: Uint8Array) => toBase64Url(await sha256(spki))

/** Any half's canonical JSON: 15.9's, or 17.3's version 2 A halves. */
export const encodeHalf = (h: { role: 'a' | 'b' }): Uint8Array => utf8(canonicalize(h))

/** The bytes a stage's tables put into one half: each table's nonce, public share and that aggregator's input share. */
export function halfShareBytes(plan: TablePlan, role: 'a' | 'b'): number {
  return plan.tables.reduce((n, { id }) => {
    const s = tableVdaf(plan, id).sizes
    return n + NONCE_SIZE + s.publicShare + (role === 'a' ? s.leaderShare : s.helperShare)
  }, 0)
}

/**
 * A half's padded size for a stage (15.9): every half for one aggregator in one stage is this long before sealing, so its
 * length says nothing about the voter (which fields they stated, their label, their sequence).
 * `4096 × ⌈(⌈4S/3⌉ + 16384 + 512 × tables) / 4096⌉`, with S from `halfShareBytes`.
 */
export function halfSize(plan: TablePlan, role: 'a' | 'b'): number {
  const encoded = Math.ceil((4 * halfShareBytes(plan, role)) / 3) + 16384 + 512 * plan.tables.length
  return 4096 * Math.ceil(encoded / 4096)
}

/** `u32be(len) || bytes || 0x00…` to exactly `size` bytes; throws if it doesn't fit. */
export function padTo(bytes: Uint8Array, size: number): Uint8Array {
  if (bytes.length + 4 > size) throw new RangeError(`${bytes.length} bytes don't fit in ${size}`)
  const out = new Uint8Array(size)
  new DataView(out.buffer).setUint32(0, bytes.length)
  out.set(bytes, 4)
  return out
}

/** The inverse of `padTo`, or null unless `padded` is exactly `size` bytes with zero padding. */
export function unpad(padded: Uint8Array, size: number): Uint8Array | null {
  if (padded.length !== size || size < 4) return null
  const n = new DataView(padded.buffer, padded.byteOffset, padded.length).getUint32(0)
  if (n > size - 4) return null
  for (let i = 4 + n; i < size; i++) if (padded[i] !== 0) return null
  return padded.subarray(4, 4 + n)
}

/** What gets sealed for a half's aggregator: its canonical JSON, padded to `halfSize`. */
export const padHalf = (plan: TablePlan, h: { role: 'a' | 'b' }): Uint8Array => padTo(encodeHalf(h), halfSize(plan, h.role))

const B64U = /^[A-Za-z0-9_-]*$/
export const isUint = (x: unknown): x is number => Number.isSafeInteger(x) && (x as number) >= 0
/** A key epoch or a sequence: a leaf's view holds them in 32 bits (14.3), so a larger one could never be linked. */
export const isCounter = (x: unknown): x is number => isUint(x) && x <= 0xffffffff
export const isLabel = (x: unknown): x is string => isText(x) && x.length > 0 && x.length <= 128
/** Base64url that decodes (no length leaves one character over), to `len` bytes if given. */
export const isB64u = (x: unknown, len?: number): x is string =>
  typeof x === 'string' && B64U.test(x) && x.length % 4 !== 1 && (len === undefined || Math.floor((x.length * 3) / 4) === len)
export const keysAre = (o: object, keys: string[]) => {
  const k = Object.keys(o).sort()
  const want = [...keys].sort()
  return k.length === want.length && k.every((x, i) => x === want[i])
}
export function isCommitments(x: unknown): x is Commitments {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return false
  return Object.entries(x).every(([f, levels]) => isText(f) && levels && typeof levels === 'object' && !Array.isArray(levels)
    && Object.keys(levels).every(isText) && Object.values(levels).every((c) => typeof c === 'string' && /^[0-9a-f]{64}$|^[0-9a-f]{128}$/.test(c)))
}
export function isTables(x: unknown): x is Record<string, TableHalfWire> {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return false
  return Object.values(x).every((t) => t && typeof t === 'object' && keysAre(t, ['nonce', 'publicShare', 'share'])
    && isB64u((t as TableHalfWire).nonce) && isB64u((t as TableHalfWire).publicShare) && isB64u((t as TableHalfWire).share))
}

/** Parses an opened half, or null when its shape isn't exactly 15.9's. */
export function parseHalf(bytes: Uint8Array, role: 'a'): HalfA | null
export function parseHalf(bytes: Uint8Array, role: 'b'): HalfB | null
export function parseHalf(bytes: Uint8Array, role: 'a' | 'b'): HalfA | HalfB | null {
  let h: Record<string, unknown>
  try { h = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) } catch { return null }
  if (!h || typeof h !== 'object' || Array.isArray(h) || h['v'] !== 1 || h['role'] !== role) return null
  if (!isUint(h['manifest']) || !isCommitments(h['commitments']) || !isTables(h['tables'])) return null
  if (role === 'b') return keysAre(h, ['v', 'role', 'manifest', 'commitments', 'tables']) ? (h as HalfB) : null
  const ok = keysAre(h, ['v', 'role', 'manifest', 'label', 'chainKey', 'epoch', 'seq', 'spki', 'commitments', 'tables', 'sig'])
    && isLabel(h['label']) && isB64u(h['chainKey'], 32) && isCounter(h['epoch']) && isCounter(h['seq']) && (h['seq'] as number) >= 1
    && isB64u(h['spki']) && isB64u(h['sig'], 64)
  return ok ? (h as HalfA) : null
}

/** A half's tables as the tally functions take them. */
export function halfTables(h: { tables: Record<string, TableHalfWire> }): Record<string, HalfTable> {
  return Object.fromEntries(Object.entries(h.tables).map(([t, x]) => [t, { nonce: fromBase64Url(x.nonce), publicShare: fromBase64Url(x.publicShare), inputShare: fromBase64Url(x.share) }]))
}

async function verifySig(spki: Uint8Array, sig: Uint8Array, message: Uint8Array): Promise<boolean> {
  try {
    const key = await subtle.importKey('spki', spki as BufferSource, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
    return await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig as BufferSource, message as BufferSource)
  } catch {
    return false
  }
}

/** What arrival makes of a half (15.9): `drop` (unusable, never linked), or the ballot's digest and whether its shares pass. */
export type Arrival =
  | { kind: 'drop'; reason: string }
  | { kind: 'ok'; digest: string; sharesOk: boolean; device?: string }

/** No half may stop the ones behind it: whatever a check makes of bytes nobody expected, throwing included, they are dropped. */
export async function neverThrow<T>(check: () => Promise<T>): Promise<T | { kind: 'drop'; reason: string }> {
  try { return await check() } catch { return { kind: 'drop', reason: 'malformed' } }
}

/**
 * A's checks on arrival, on the opened (padded) plaintext: the padding, the shape, the manifest it was sealed for, the voting key's signature (a bad one is dropped),
 * then the hash checks. A signed half whose shares fail is still a ballot (`sharesOk: false`): A links and applies it,
 * and it never counts.
 */
export const arriveA = (plan: TablePlan, manifest: number, opened: Uint8Array): Promise<Arrival & { half?: HalfA }> => neverThrow(() => checkA(plan, manifest, opened))
async function checkA(plan: TablePlan, manifest: number, opened: Uint8Array): Promise<Arrival & { half?: HalfA }> {
  const json = unpad(opened, halfSize(plan, 'a'))
  const h = json && parseHalf(json, 'a')
  if (!h) return { kind: 'drop', reason: 'not a half of A' }
  if (h.manifest !== manifest) return { kind: 'drop', reason: 'sealed for another stage' }
  const digest = await ballotDigest(h.commitments)
  const spki = fromBase64Url(h.spki)
  const signed = ballotSigPayload({ manifest: h.manifest, label: h.label, epoch: h.epoch, seq: h.seq, ballot: digest })
  if (!(await verifySig(spki, fromBase64Url(h.sig), signed))) return { kind: 'drop', reason: 'bad signature' }
  const sharesOk = await checkHalf(plan, 'a', h.commitments['shares'], halfTables(h))
  return { kind: 'ok', digest, sharesOk, device: await deviceIdOf(spki), half: h }
}

/**
 * B's checks on arrival, on the opened (padded) plaintext: the padding, the shape, the manifest, and the hash checks. B can't tell a forged half from a real one; a half
 * whose digest A never selects is never used.
 */
export const arriveB = (plan: TablePlan, manifest: number, opened: Uint8Array): Promise<Arrival & { half?: HalfB }> => neverThrow(() => checkB(plan, manifest, opened))
async function checkB(plan: TablePlan, manifest: number, opened: Uint8Array): Promise<Arrival & { half?: HalfB }> {
  const json = unpad(opened, halfSize(plan, 'b'))
  const h = json && parseHalf(json, 'b')
  if (!h) return { kind: 'drop', reason: 'not a half of B' }
  if (h.manifest !== manifest) return { kind: 'drop', reason: 'sealed for another stage' }
  const digest = await ballotDigest(h.commitments)
  return { kind: 'ok', digest, sharesOk: await checkHalf(plan, 'b', h.commitments['shares'], halfTables(h)), half: h }
}

/**
 * The phone's side (reference): both halves of a ballot from its commitments (with `shares`) and its tables' shares.
 * `sign` signs with the voting key and returns raw r || s.
 */
export async function makeHalves(input: {
  manifest: number; label: string; chainKey: Uint8Array; epoch: number; seq: number; spki: Uint8Array
  commitments: Commitments; tables: Record<string, TableShares>; sign: (message: Uint8Array) => Promise<Uint8Array>
}): Promise<{ a: HalfA; b: HalfB; digest: string }> {
  const digest = await ballotDigest(input.commitments)
  const wire = (side: 'a' | 'b') => Object.fromEntries(Object.entries(input.tables).map(([t, x]) =>
    [t, { nonce: toBase64Url(x.nonce), publicShare: toBase64Url(x.publicShare), share: toBase64Url(side === 'a' ? x.a : x.b) }]))
  const sig = await input.sign(ballotSigPayload({ manifest: input.manifest, label: input.label, epoch: input.epoch, seq: input.seq, ballot: digest }))
  return {
    digest,
    a: {
      v: 1, role: 'a', manifest: input.manifest, label: input.label, chainKey: toBase64Url(input.chainKey), epoch: input.epoch, seq: input.seq,
      spki: toBase64Url(input.spki), commitments: input.commitments, tables: wire('a'), sig: toBase64Url(sig),
    },
    b: { v: 1, role: 'b', manifest: input.manifest, commitments: input.commitments, tables: wire('b') },
  }
}
