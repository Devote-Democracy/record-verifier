import { fromBase64Url } from './bytes.ts'
import { canonicalize, utf8 } from './canonical.ts'
import { ed25519Verify } from './note.ts'
import type { LoggedEntry } from './index.ts'

/**
 * The registry's anchored heads (SPEC.md section 19, `registry-head-v1`). R, the service that keeps voting accounts, writes
 * its own hash-chained log. Once an hour the head of that chain goes into this record, so the anchors that fix the record fix
 * R's log too: R's history can't be rewritten or rolled back afterwards. The entry holds a hash and never a count.
 */
export const REGISTRY_HEAD_SCHEME = 'registry-head-v1'

export type RegistryHeadBody = { scheme: 'registry-head-v1'; head: string; at: string; keyId: string; publicKey: string; sig: string }

/** What R signs: "devote/vote-registry/head/v1" || 0x00 || JCS({ at, head, v: 1 }). */
export const registryHeadPayload = (h: { head: string; at: string }): Uint8Array =>
  utf8(`devote/vote-registry/head/v1\0${canonicalize({ v: 1, head: h.head, at: h.at })}`)

/** Whether R's key signed this head. `publicKey`: the key to hold it to (raw, base64url); by default the one the entry names. */
export async function registryHeadSigned(h: RegistryHeadBody, publicKey = h.publicKey): Promise<boolean> {
  if (h.publicKey !== publicKey) return false
  try {
    return await ed25519Verify(fromBase64Url(publicKey), fromBase64Url(h.sig), registryHeadPayload(h))
  } catch {
    return false
  }
}

/** The record's `registry` entries, in log order. */
export const registryHeads = (entries: LoggedEntry[]): { index: number; body: RegistryHeadBody }[] =>
  entries.filter((e) => e.envelope.type === 'registry').map((e) => ({ index: e.index, body: e.envelope.body as RegistryHeadBody }))

/** What anyone can check without R's log (section 19): every head is signed, by one key, and their times only move forward. */
export async function checkRegistryHeads(entries: LoggedEntry[]): Promise<{ index: number; message: string }[]> {
  const problems: { index: number; message: string }[] = []
  let last: RegistryHeadBody | null = null
  for (const { index, body } of registryHeads(entries)) {
    if (!(await registryHeadSigned(body))) problems.push({ index, message: 'the registry head is not signed by the key it names' })
    if (last && body.publicKey !== last.publicKey) problems.push({ index, message: 'the registry\'s key changed' })
    if (last && Date.parse(body.at) <= Date.parse(last.at)) problems.push({ index, message: 'the registry head is not later than the one before it' })
    last = body
  }
  return problems
}
