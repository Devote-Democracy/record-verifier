import { concat, fromBase64Url, toBase64Url, toHex } from './bytes.ts'
import { canonicalize, utf8 } from './canonical.ts'
import { sha256 } from './hash.ts'
import { halfSize, padTo, unpad } from './halves.ts'
import type { TablePlan } from './tally.ts'
import { RELEASE_SEAL_SIZE } from './release.ts'

/**
 * SPEC.md 15.10: Intake's sealed ballot. The phone puts its two sealed halves (15.9) into one blob of a fixed size per
 * stage, seals it with `hpke-xwing-v1` to Intake, and sends it through the OHTTP relay. Intake opens only this layer: it
 * keeps the arrival time, signs a receipt, and passes the halves on in batches. The HPKE sealing is the caller's (this
 * package uses WebCrypto only).
 */

const subtle = globalThis.crypto.subtle
const ZERO = new Uint8Array([0x00])
const domain = (name: string) => concat(utf8(`devote-record/${name}/v1`), ZERO)

/** X-Wing's encapsulated key, and the AEAD tag `hpke-xwing-v1` adds to a ciphertext. */
export const XWING_ENC_SIZE = 1120
export const AEAD_TAG_SIZE = 16

/** HPKE `info` for sealing a blob to Intake: "devote-record/intake/v1" || 0x00. */
export const INTAKE_INFO = domain('intake')

/** HPKE `info` for a decoy's halves and V part (15.10): "devote-record/decoy/v1" || 0x00. No role opens with it, so nobody can. */
export const DECOY_INFO = domain('decoy')

export type SealedWire = { enc: string; ct: string }
/** The blob's plaintext before padding. `kind` is "ballot"; other kinds come with their features, at the same size. A decoy is a "ballot" too. */
export type IntakeBlob = { v: 1; kind: 'ballot'; manifest: number; a: SealedWire; b: SealedWire; r?: SealedWire; build?: number }

/** A sealed half's length on the wire: X-Wing's `enc`, then the padded half and the tag. */
export const sealedHalfSize = (plan: TablePlan, role: 'a' | 'b') => XWING_ENC_SIZE + halfSize(plan, role) + AEAD_TAG_SIZE

/** The V part's length on the wire (section 18): X-Wing's `enc`, then the padded seal and the tag. */
export const sealedReleaseSize = XWING_ENC_SIZE + RELEASE_SEAL_SIZE + AEAD_TAG_SIZE

/**
 * The blob's plaintext size for a stage: `65536 × ⌈(⌈4N/3⌉ + 1024) / 65536⌉`, N the two sealed halves' bytes, and the V
 * part's when the stage declares `release-v1` (`release`). Every blob for the stage is this long, so the relay and Intake
 * see one size per stage.
 */
export function blobSize(plan: TablePlan, release = false): number {
  const n = sealedHalfSize(plan, 'a') + sealedHalfSize(plan, 'b') + (release ? sealedReleaseSize : 0)
  return 65536 * Math.ceil((Math.ceil((4 * n) / 3) + 1024) / 65536)
}

/** What goes on the wire for a stage: X-Wing's `enc` || the sealed, padded blob. */
export const wireSize = (plan: TablePlan, release = false) => XWING_ENC_SIZE + blobSize(plan, release) + AEAD_TAG_SIZE

const isB64u = (x: unknown, len: number) => {
  if (typeof x !== 'string' || !/^[A-Za-z0-9_-]*$/.test(x)) return false
  try { return fromBase64Url(x).length === len } catch { return false }
}
const isSealed = (x: unknown, len: number): x is SealedWire => !!x && typeof x === 'object' && !Array.isArray(x)
  && Object.keys(x).sort().join() === 'ct,enc' && isB64u((x as SealedWire).enc, XWING_ENC_SIZE) && isB64u((x as SealedWire).ct, len)

type Raw = { enc: Uint8Array; ct: Uint8Array }
const wire = (x: Raw): SealedWire => ({ enc: toBase64Url(x.enc), ct: toBase64Url(x.ct) })

/**
 * The blob's padded plaintext, ready to seal to Intake. `r`, the V part, goes in exactly when the stage declares `release-v1`;
 * `build`, the leaf index of the phone's `appBuild` entry, exactly when it declares `app-builds-v1` (section 20).
 */
export function encodeBlob(plan: TablePlan, manifest: number, a: Raw, b: Raw, r?: Raw, build?: number): Uint8Array {
  const blob: IntakeBlob = { v: 1, kind: 'ballot', manifest, a: wire(a), b: wire(b), ...(r ? { r: wire(r) } : {}), ...(build === undefined ? {} : { build }) }
  return padTo(utf8(canonicalize(blob)), blobSize(plan, !!r))
}

/** The manifest a blob's plaintext names, read before its size can be checked (the size depends on the stage). */
export function blobManifest(plain: Uint8Array): number | null {
  const json = unpad(plain, plain.length)
  if (!json) return null
  try {
    const m = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(json))?.manifest
    return Number.isSafeInteger(m) && m >= 0 ? m : null
  } catch { return null }
}

/**
 * Intake's check of an opened blob (15.10): exactly the stage's size, zero padding, canonical JSON of exactly this shape,
 * and each sealed half exactly its sealed size; with `release` (the stage declares `release-v1`), also the V part; with
 * `builds` (it declares `app-builds-v1`), also the build the phone names, which the caller holds to the stage's list. Null otherwise.
 */
export function parseBlob(plan: TablePlan, manifest: number, plain: Uint8Array, release = false, builds = false): { a: Raw; b: Raw; r?: Raw; build?: number } | null {
  const json = unpad(plain, blobSize(plan, release))
  if (!json) return null
  let x: Record<string, unknown>
  try { x = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(json)) } catch { return null }
  if (!x || typeof x !== 'object' || Array.isArray(x) || canonicalize(x) !== new TextDecoder().decode(json)) return null
  const keys = ['a', 'b', ...(builds ? ['build'] : []), 'kind', 'manifest', ...(release ? ['r'] : []), 'v'].join()
  if (Object.keys(x).sort().join() !== keys || x['v'] !== 1 || x['kind'] !== 'ballot' || x['manifest'] !== manifest) return null
  if (!isSealed(x['a'], halfSize(plan, 'a') + AEAD_TAG_SIZE) || !isSealed(x['b'], halfSize(plan, 'b') + AEAD_TAG_SIZE)) return null
  if (release && !isSealed(x['r'], RELEASE_SEAL_SIZE + AEAD_TAG_SIZE)) return null
  if (builds && !(Number.isSafeInteger(x['build']) && (x['build'] as number) >= 0)) return null
  const raw = (s: SealedWire) => ({ enc: fromBase64Url(s.enc), ct: fromBase64Url(s.ct) })
  return { a: raw(x['a']), b: raw(x['b']), ...(release ? { r: raw(x['r'] as SealedWire) } : {}), ...(builds ? { build: x['build'] as number } : {}) }
}

/** A receipt from Intake: the stage, SHA-256 of the wire blob, the arrival time (ms), and its instances' signatures. */
export type IntakeReceipt = { manifest: number; blob: string; at: number; sigs: { key: string; sig: string }[] }

/** What each Intake instance signs: "devote-record/intake-receipt/v1" || 0x00 || JCS({ at, blob, manifest }). */
export const intakeReceiptPayload = (r: { manifest: number; blob: string; at: number }) =>
  concat(domain('intake-receipt'), utf8(canonicalize({ at: r.at, blob: r.blob, manifest: r.manifest })))

/** The receipt's `blob`: hex SHA-256 of the bytes the phone sent (enc || ct). */
export const blobHash = async (wire: Uint8Array) => toHex(await sha256(wire))

/** An Intake instance's key id: base64url(SHA-256(spki)). */
export const intakeKeyId = async (spki: Uint8Array) => toBase64Url(await sha256(spki))

/**
 * Whether a receipt is for this blob and carries at least `quorum` valid signatures from distinct keys among `keys`
 * (SubjectPublicKeyInfo, P-256).
 */
export async function verifyIntakeReceipt(r: IntakeReceipt, wire: Uint8Array, keys: Uint8Array[], quorum: number): Promise<boolean> {
  if (quorum < 1 || !/^[0-9a-f]{64}$/.test(r.blob) || r.blob !== (await blobHash(wire))) return false
  const byId = new Map<string, Uint8Array>()
  for (const k of keys) byId.set(await intakeKeyId(k), k)
  const payload = intakeReceiptPayload(r)
  const good = new Set<string>()
  for (const { key, sig } of r.sigs) {
    const spki = byId.get(key)
    if (!spki || good.has(key)) continue
    try {
      const k = await subtle.importKey('spki', spki as BufferSource, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
      if (await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, k, fromBase64Url(sig) as BufferSource, payload as BufferSource)) good.add(key)
    } catch { /* a malformed signature counts for nothing */ }
  }
  return good.size >= quorum
}
