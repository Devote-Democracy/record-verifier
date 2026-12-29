import { concat, equalBytes, fromBase64, fromBase64Url, toBase64Url, toHex } from './bytes.ts'
import { canonicalBytes, utf8 } from './canonical.ts'
import type { Envelope } from './envelope.ts'
import { sha256 } from './hash.ts'
import { attestedImage, type MachineRole } from './machines.ts'

/**
 * SPEC.md 15.11: that the keys a stage's manifest names were made inside the image its `attestation` says, checked from the manifest alone
 * and one root certificate. The token is a JWT whose header carries its certificate chain (`x5c`: leaf, intermediate, root), so it can still
 * be checked years later, when whoever signed it has moved on to other keys.
 *
 * The token's own expiry isn't a fault: it limits how long the token stands for a machine's live state, and what is relied on here is a
 * statement about the past. The certificates must have been valid when the token was issued.
 */

export const ATTESTATION_ISSUER = 'https://confidentialcomputing.googleapis.com'

/** What a role's manifest entry shows of its keys: `ohttp` for Intake and V, `receipt` for Intake, one key of the manifest's `receipts`. */
export type ShownKeys = { role: MachineRole; hpke: string; ohttp?: string; receipt?: string }

/** The nonce that binds a token to those keys, hex: H("role-keys", keys). A role asks for its token with this. */
export const roleKeysNonce = async (k: ShownKeys): Promise<string> => toHex(await sha256(concat(utf8('devote-record/role-keys/v1'), new Uint8Array([0]), canonicalBytes(k))))

// ---- just enough DER and X.509 for one chain ----

type Der = { tag: number; body: Uint8Array; all: Uint8Array; next: number }

function der(b: Uint8Array, at = 0): Der {
  if (at + 2 > b.length) throw new Error('the certificate is cut short')
  let len = b[at + 1]!, head = 2
  if (len & 0x80) {
    const n = len & 0x7f
    if (n < 1 || n > 3 || at + 2 + n > b.length) throw new Error('the certificate has a bad length')
    len = 0
    for (let i = 0; i < n; i++) len = len * 256 + b[at + 2 + i]!
    if (len < 0x80 || (n > 1 && len < 256 ** (n - 1))) throw new Error('the certificate has a bad length')
    head += n
  }
  const next = at + head + len
  if (next > b.length) throw new Error('the certificate is cut short')
  return { tag: b[at]!, body: b.subarray(at + head, next), all: b.subarray(at, next), next }
}
function children(b: Uint8Array): Der[] {
  const out: Der[] = []
  for (let at = 0; at < b.length;) { const d = der(b, at); out.push(d); at = d.next }
  return out
}
const RSA_HASH: Record<string, 'SHA-256' | 'SHA-384' | 'SHA-512'> = {
  '2a864886f70d01010b': 'SHA-256', '2a864886f70d01010c': 'SHA-384', '2a864886f70d01010d': 'SHA-512',
}
function time(d: Der): number {
  const s = new TextDecoder().decode(d.body)
  const m = d.tag === 0x17 ? /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(s) : d.tag === 0x18 ? /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(s) : null
  if (!m) throw new Error('the certificate has a bad date')
  const y = d.tag === 0x17 ? Number(m[1]) + (Number(m[1]) < 50 ? 2000 : 1900) : Number(m[1])
  return Date.parse(`${y}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`)
}

type Certificate = { signed: Uint8Array; hash: 'SHA-256' | 'SHA-384' | 'SHA-512'; signature: Uint8Array; issuer: Uint8Array; subject: Uint8Array; from: number; to: number; spki: Uint8Array; ca: boolean }

function certificate(b: Uint8Array): Certificate {
  const cert = der(b)
  if (cert.tag !== 0x30 || cert.next !== b.length) throw new Error('not a certificate')
  const [tbs, alg, sig] = children(cert.body)
  const hash = alg && RSA_HASH[toHex(children(alg.body)[0]?.body ?? new Uint8Array())]
  if (!tbs || !hash || sig?.tag !== 0x03 || sig.body[0] !== 0) throw new Error('the certificate is not signed with RSA and SHA-2')
  const f = children(tbs.body)
  if (f[0]?.tag !== 0xa0) throw new Error('not a version 3 certificate')
  const [, , inner, issuer, validity, subject, spki] = f
  if (!inner || !issuer || !validity || !subject || !spki || !equalBytes(inner.all, alg.all)) throw new Error('the certificate is malformed')
  const [from, to] = children(validity.body)
  if (!from || !to) throw new Error('the certificate has no dates')
  let ca = false
  const extensions = f.find((x) => x.tag === 0xa3)
  for (const e of extensions ? children(children(extensions.body)[0]?.body ?? new Uint8Array()) : []) {
    const parts = children(e.body)
    if (toHex(parts[0]?.body ?? new Uint8Array()) !== '551d13') continue // basicConstraints
    const value = parts.at(-1)!
    const first = children(der(value.body).body)[0]
    ca = first?.tag === 0x01 && first.body[0] === 0xff
  }
  return { signed: tbs.all, hash, signature: sig.body.subarray(1), issuer: issuer.all, subject: subject.all, from: time(from), to: time(to), spki: spki.all, ca }
}

const rsaHolds = async (spki: Uint8Array, hash: string, signature: Uint8Array, message: Uint8Array): Promise<boolean> => {
  const key = await crypto.subtle.importKey('spki', spki as BufferSource, { name: 'RSASSA-PKCS1-v1_5', hash }, false, ['verify'])
  return crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, signature as BufferSource, message as BufferSource)
}

/** The claims of a token whose chain ends in `root` (DER), or throws with the first thing wrong. */
export async function attestationClaims(token: string, root: Uint8Array): Promise<Record<string, any>> {
  const parts = token.split('.')
  if (parts.length !== 3) throw new Error('the attestation is not a JWT')
  const [h, p, s] = parts as [string, string, string]
  const json = (x: string): Record<string, any> => JSON.parse(new TextDecoder().decode(fromBase64Url(x)))
  const header = json(h)
  if (header['alg'] !== 'RS256') throw new Error(`the attestation is signed with ${header['alg']}, not RS256`)
  const x5c = header['x5c']
  if (!Array.isArray(x5c)) throw new Error('the attestation carries no certificates, so who signed it can only be checked while the signer still lists its key')
  if (x5c.length < 2 || x5c.length > 5) throw new Error('the attestation has a bad certificate chain')
  const chain = x5c.map((x) => fromBase64(String(x)))
  if (!equalBytes(chain.at(-1)!, root)) throw new Error('the attestation does not end in the known root certificate')
  const certs = chain.map(certificate)
  if (!(await rsaHolds(certs[0]!.spki, 'SHA-256', fromBase64Url(s), utf8(`${h}.${p}`)))) throw new Error('the attestation signature is wrong')
  const claims = json(p)
  const at = Number(claims['iat']) * 1000
  if (!Number.isFinite(at)) throw new Error('the attestation has no date')
  for (const [i, c] of certs.entries()) {
    const by = certs[i + 1] ?? c
    if (i > 0 && !c.ca) throw new Error('a certificate in the chain may not sign others')
    if (!equalBytes(c.issuer, by.subject) || !(await rsaHolds(by.spki, c.hash, c.signature, c.signed))) throw new Error('a certificate in the chain is not signed by the next')
    if (at < c.from || at > c.to) throw new Error('a certificate in the chain was not valid when the attestation was made')
  }
  return claims
}

// ---- one copy of each certificate ----

/** The manifest's roles in the order their certificates are looked for. */
const NAMES = ['a', 'b', 'intake', 'release'] as const
type Tokens = { [name in (typeof NAMES)[number]]?: { attestation?: string } | undefined }
/** In a token's `x5c`, a certificate another role's token holds: `a/1` is the second of A's. */
const SHARED = /^(a|b|intake|release)\/([0-4])$/

const headerOf = (token: string): { text: string; x5c: unknown[]; rest: string } => {
  const dot = token.indexOf('.')
  const text = new TextDecoder('utf-8', { fatal: true }).decode(fromBase64Url(token.slice(0, dot)))
  const x5c = JSON.parse(text)?.x5c
  return { text, x5c: Array.isArray(x5c) ? x5c : [], rest: token.slice(dot) }
}

/** A role's token as it was issued, with the certificates it shares with other roles' tokens put back; throws when one isn't there. */
export function wholeAttestation(roles: Tokens, name: (typeof NAMES)[number]): string {
  const token = roles[name]?.attestation
  if (token === undefined) throw new Error('has no attestation')
  const h = headerOf(token)
  let text = h.text
  for (const c of h.x5c) {
    const m = typeof c === 'string' ? SHARED.exec(c) : null
    if (!m) continue
    const held = roles[m[1] as (typeof NAMES)[number]]?.attestation
    const cert = held === undefined ? undefined : headerOf(held).x5c[Number(m[2])]
    if (typeof cert !== 'string' || SHARED.test(cert)) throw new Error(`the attestation names a certificate that is not there (${c})`)
    text = text.replace(JSON.stringify(c), () => JSON.stringify(cert))
  }
  return text === h.text ? token : toBase64Url(utf8(text)) + h.rest
}

/**
 * SPEC.md 15.11: the roles with each certificate of their tokens kept once, since a manifest is one log entry and an entry holds at most
 * 65,535 bytes. A token that wouldn't come back exactly as it was issued stays whole.
 */
export function shareCertificates<T extends Tokens>(roles: T): T {
  const out = { ...roles }
  const seen = new Map<string, string>()
  for (const name of NAMES) {
    const role = roles[name]
    if (!role?.attestation) continue
    let h: ReturnType<typeof headerOf>
    try { h = headerOf(role.attestation) } catch { continue }
    let text = h.text
    for (const c of h.x5c) {
      const at = typeof c === 'string' ? seen.get(c) : undefined
      if (at) text = text.replace(JSON.stringify(c), () => JSON.stringify(at))
    }
    if (text !== h.text) {
      const shared = { ...out, [name]: { ...role, attestation: toBase64Url(utf8(text)) + h.rest } }
      let back: string | null
      try { back = wholeAttestation(shared, name) } catch { back = null }
      if (back === role.attestation) out[name] = shared[name] as T[typeof name]
    }
    const kept = headerOf(out[name]!.attestation!).x5c
    kept.forEach((c, i) => { if (typeof c === 'string' && i <= 4 && !SHARED.test(c) && !seen.has(c)) seen.set(c, `${name}/${i}`) })
  }
  return out
}

const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : v === undefined ? [] : [v])

/** That one role's token holds and is over these keys (any of them): the image that made them. Throws with the first thing wrong. */
export async function checkRoleAttestation(token: string, keys: ShownKeys[], root: Uint8Array): Promise<{ image: string; issuedAt: number }> {
  const c = await attestationClaims(token, root)
  if (c['iss'] !== ATTESTATION_ISSUER) throw new Error(`the attestation is from ${c['iss']}`)
  const nonces = list(c['eat_nonce'])
  if (!(await Promise.all(keys.map(roleKeysNonce))).some((n) => nonces.includes(n))) throw new Error('the attestation is over other keys')
  if (c['swname'] !== 'CONFIDENTIAL_SPACE' || c['secboot'] !== true || c['dbgstat'] !== 'disabled-since-boot') throw new Error('the attested machine was not locked')
  if (!list(c['submods']?.confidential_space?.support_attributes).includes('STABLE')) throw new Error('the attested machine did not run a production system image')
  if (typeof c['hwmodel'] !== 'string' || !c['hwmodel'].startsWith('GCP_') || c['hwmodel'] === 'GCP_SHIELDED_VM') throw new Error('the attested machine has no encrypted memory')
  const image = attestedImage(token)
  if (!image) throw new Error('the attestation names no image')
  return { image, issuedAt: Number(c['iat']) * 1000 }
}

export type AttestedRole = { role: ShownKeys['role']; image: string | null; problem: string | null }

/** Every role a stage's manifest names, with the image proven to have made its keys, or what is wrong. */
export async function checkStageAttestations(manifest: Pick<Envelope, 'body'>, root: Uint8Array): Promise<AttestedRole[]> {
  type Named = { hpke: string; ohttp?: string; receipts?: string[]; attestation?: string }
  const roles = (manifest.body['roles'] ?? {}) as Record<string, Named | undefined>
  const opens = Date.parse(String(manifest.body['opensAt']))
  const named: [MachineRole, Named | undefined][] = [['a', roles['a']], ['b', roles['b']], ['intake', roles['intake']]]
  if (roles['release']) named.push(['v', roles['release']])
  return Promise.all(named.map(async ([role, r]) => {
    if (!r?.attestation) return { role, image: null, problem: 'has no attestation' }
    const shown = { role, hpke: r.hpke, ...(r.ohttp ? { ohttp: r.ohttp } : {}) }
    try {
      const token = wholeAttestation(roles, role === 'v' ? 'release' : (role as 'a' | 'b' | 'intake'))
      const { image, issuedAt } = await checkRoleAttestation(token, r.receipts ? r.receipts.map((receipt) => ({ ...shown, receipt })) : [shown], root)
      if (!(issuedAt <= opens)) return { role, image: null, problem: 'was attested after the stage opened' }
      return { role, image, problem: null }
    } catch (e) {
      return { role, image: null, problem: (e as Error).message }
    }
  }))
}
