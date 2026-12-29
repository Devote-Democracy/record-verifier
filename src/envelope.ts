import { canonicalBytes } from './canonical.ts'
import { validate } from './validate.generated.ts'
import { leafHash } from './hash.ts'

/** A log entry. Bodies are typed loosely here; the schema is the authority (SPEC.md section 4). */
export type EntryType = 'manifest' | 'admission' | 'revocation' | 'ballot' | 'reveal' | 'tally' | 'snapshot' | 'query' | 'audit' | 'appBuild' | 'anchor' | 'received' | 'cutoff' | 'collective' | 'stance' | 'follows' | 'registry' | 'builds' | 'draw' | 'drawResult' | 'proof'
export type Envelope = { v: 1; type: EntryType; schemes?: Record<string, string | string[]>; body: Record<string, any> }

// Precompiled from schemas/record-v1.schema.json (npm run gen): no eval at runtime, so it works
// under a strict Content-Security-Policy.

export function validateEnvelope(value: unknown): { ok: true; envelope: Envelope } | { ok: false; errors: string[] } {
  if (validate(value)) return { ok: true, envelope: value as Envelope }
  return { ok: false, errors: ((validate as unknown as { errors?: { instancePath: string; message?: string }[] }).errors ?? []).map((e) => `${e.instancePath || '/'} ${e.message ?? 'is invalid'}`) }
}

/** The bytes stored as the log entry. */
export const entryBytes = (envelope: Envelope) => canonicalBytes(envelope)
export const entryLeafHash = (envelope: Envelope) => leafHash(entryBytes(envelope))

/** Parses entry bytes as stored in the log; they must already be canonical. */
export function parseEntry(bytes: Uint8Array): Envelope {
  const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
  const value = JSON.parse(text)
  const result = validateEnvelope(value)
  if (!result.ok) throw new Error(`invalid entry: ${result.errors.join('; ')}`)
  const again = new TextDecoder().decode(canonicalBytes(value))
  if (again !== text) throw new Error('entry is not in canonical form')
  return result.envelope
}
