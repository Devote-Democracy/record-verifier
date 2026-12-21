import { fromBase64Url, toBase64Url } from './bytes.ts'
import { ballotDigest } from './bound.ts'
import type { Commitments } from './commitment.ts'
import { checkRule, partSigPayload, ruleDigest, type Rule } from './deleg.ts'
import {
  ballotSigPayload, deviceIdOf, halfSize, halfTables, unpad, type HalfA, type HalfB, type TableHalfWire,
} from './halves.ts'
import { checkHalf, type TablePlan, type TableShares } from './tally.ts'

/**
 * SPEC.md 17.3: A's half under `standing-v1` is version 2, of one of two kinds. An ordinary ballot's (`kind: "ballot"`) is
 * 15.9's with the kind added, signed as 15.9 says; a part of an instruction (`kind: "deleg-part"`) carries the delegation
 * chain key, the instruction's sequence, the plan, the part's index and the rule, signed over the part-sig domain, so a part
 * can't pass as a ballot or the reverse. B's half is 15.9's for both: B can't tell them apart.
 */

export type HalfA2 = Omit<HalfA, 'v'> & { v: 2; kind: 'ballot' }
export type HalfPart = {
  v: 2; role: 'a'; kind: 'deleg-part'; manifest: number; label: string; dchainKey: string; epoch: number; dseq: number
  spki: string; plan: string; part: number; parts: number; rule: Rule
  commitments: Commitments; tables: Record<string, TableHalfWire>; sig: string
}

const B64U = /^[A-Za-z0-9_-]*$/
const HEX64 = /^[0-9a-f]{64}$/
const isUint = (x: unknown): x is number => Number.isSafeInteger(x) && (x as number) >= 0
const isB64u = (x: unknown, len?: number): x is string => {
  if (typeof x !== 'string' || !B64U.test(x)) return false
  if (len === undefined) return true
  try { return fromBase64Url(x).length === len } catch { return false }
}
const keysAre = (o: object, keys: string[]) => {
  const k = Object.keys(o).sort()
  const want = [...keys].sort()
  return k.length === want.length && k.every((x, i) => x === want[i])
}
const isObject = (x: unknown): x is Record<string, unknown> => !!x && typeof x === 'object' && !Array.isArray(x)
function isCommitments(x: unknown): x is Commitments {
  return isObject(x) && Object.values(x).every((levels) => isObject(levels)
    && Object.values(levels).every((c) => typeof c === 'string' && /^[0-9a-f]{64}$|^[0-9a-f]{128}$/.test(c)))
}
function isTables(x: unknown): x is Record<string, TableHalfWire> {
  return isObject(x) && Object.values(x).every((t) => isObject(t) && keysAre(t, ['nonce', 'publicShare', 'share'])
    && isB64u(t['nonce']) && isB64u(t['publicShare']) && isB64u(t['share']))
}
/** A rule with exactly 17.3's members, and nothing else, that `checkRule` accepts. */
function isRule(x: unknown): x is Rule {
  if (!isObject(x)) return false
  if (!Object.keys(x).every((k) => ['follow', 'policy', 'topicOrder', 'until'].includes(k))) return false
  if (!Array.isArray(x['follow']) || !x['follow'].every((f) => isObject(f) && keysAre(f, ['collective', 'topics']))) return false
  return checkRule(x as Rule).length === 0
}
const isLabel = (x: unknown) => typeof x === 'string' && x.length > 0 && x.length <= 128

/** Parses an opened version 2 A half (17.3), or null when its shape isn't exactly one of the two kinds. */
export function parseHalfA2(bytes: Uint8Array): HalfA2 | HalfPart | null {
  let h: Record<string, unknown>
  try { h = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) } catch { return null }
  if (!isObject(h) || h['v'] !== 2 || h['role'] !== 'a') return null
  if (!isUint(h['manifest']) || !isLabel(h['label']) || !isUint(h['epoch']) || !isB64u(h['spki']) || !isB64u(h['sig'], 64)) return null
  if (!isCommitments(h['commitments']) || !isTables(h['tables'])) return null
  if (h['kind'] === 'ballot') {
    const ok = keysAre(h, ['v', 'role', 'kind', 'manifest', 'label', 'chainKey', 'epoch', 'seq', 'spki', 'commitments', 'tables', 'sig'])
      && isB64u(h['chainKey'], 32) && isUint(h['seq']) && (h['seq'] as number) >= 1
    return ok ? (h as HalfA2) : null
  }
  if (h['kind'] === 'deleg-part') {
    const ok = keysAre(h, ['v', 'role', 'kind', 'manifest', 'label', 'dchainKey', 'epoch', 'dseq', 'spki', 'plan', 'part', 'parts', 'rule', 'commitments', 'tables', 'sig'])
      && isB64u(h['dchainKey'], 32) && isUint(h['dseq']) && (h['dseq'] as number) >= 1
      && typeof h['plan'] === 'string' && HEX64.test(h['plan']) && isUint(h['part']) && isUint(h['parts'])
      && (h['part'] as number) < (h['parts'] as number) && isRule(h['rule'])
    return ok ? (h as HalfPart) : null
  }
  return null
}

/** What arrival makes of a version 2 A half: dropped, an ordinary ballot, or a part of an instruction. */
export type ArrivalA2 =
  | { kind: 'drop'; reason: string }
  | { kind: 'ballot'; digest: string; sharesOk: boolean; device: string; half: HalfA2 }
  | { kind: 'part'; digest: string; sharesOk: boolean; device: string; part: HalfPart }

/**
 * A's checks on arrival at a `standing-v1` stage (17.3), on the opened (padded) plaintext: the padding, the shape, the stage it
 * was sealed for, and the voting key's signature (a bad one is dropped); for a part also that its plan is the carrier stage's
 * `planKey` and that it is one of `n` parts for the plan's `n` choices. Then the hash checks: a signed half whose shares fail
 * is kept (`sharesOk: false`), linked and applied, and never counted. A version 1 half is malformed here.
 */
export async function arriveA2(plan: TablePlan, planKey: string, manifest: number, opened: Uint8Array): Promise<ArrivalA2> {
  const json = unpad(opened, halfSize(plan, 'a'))
  const h = json && parseHalfA2(json)
  if (!h) return { kind: 'drop', reason: 'not a version 2 half of A' }
  if (h.manifest !== manifest) return { kind: 'drop', reason: 'sealed for another stage' }
  const digest = await ballotDigest(h.commitments)
  const spki = fromBase64Url(h.spki)
  const sig = fromBase64Url(h.sig)
  if (h.kind === 'ballot') {
    if (!(await verifyP256Sig(spki, sig, ballotSigPayload({ manifest: h.manifest, label: h.label, epoch: h.epoch, seq: h.seq, ballot: digest })))) {
      return { kind: 'drop', reason: 'bad signature' }
    }
    return { kind: 'ballot', digest, sharesOk: await checkHalf(plan, 'a', h.commitments['shares'], halfTables(h)), device: await deviceIdOf(spki), half: h }
  }
  if (h.plan !== planKey) return { kind: 'drop', reason: 'a part for another plan' }
  if (h.parts !== plan.choices.length) return { kind: 'drop', reason: 'a set of parts that does not match the plan\'s choices' }
  const signed = partSigPayload({
    ballot: digest, dseq: h.dseq, epoch: h.epoch, label: h.label, manifest: h.manifest, part: h.part, parts: h.parts, plan: h.plan,
    rule: await ruleDigest(h.rule),
  })
  if (!(await verifyP256Sig(spki, sig, signed))) return { kind: 'drop', reason: 'bad signature' }
  return { kind: 'part', digest, sharesOk: await checkHalf(plan, 'a', h.commitments['shares'], halfTables(h)), device: await deviceIdOf(spki), part: h }
}

async function verifyP256Sig(spki: Uint8Array, sig: Uint8Array, message: Uint8Array): Promise<boolean> {
  try {
    const subtle = globalThis.crypto.subtle
    const key = await subtle.importKey('spki', spki as BufferSource, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
    return await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig as BufferSource, message as BufferSource)
  } catch {
    return false
  }
}

const wire = (tables: Record<string, TableShares>, side: 'a' | 'b') => Object.fromEntries(Object.entries(tables).map(([t, x]) =>
  [t, { nonce: toBase64Url(x.nonce), publicShare: toBase64Url(x.publicShare), share: toBase64Url(side === 'a' ? x.a : x.b) }]))

/** The phone's side (reference): A's half of an ordinary ballot at a `standing-v1` stage, from 15.9's. */
export const toHalfA2 = (h: HalfA): HalfA2 => ({ ...h, v: 2, kind: 'ballot' })

/**
 * The phone's side (reference): both halves of part `part` of an instruction, from its commitments (with `shares`, its choice
 * being choice `part` of the plan) and its tables' shares. `sign` signs with the voting key and returns raw r || s.
 */
export async function makePartHalves(input: {
  manifest: number; label: string; dchainKey: Uint8Array; epoch: number; dseq: number; spki: Uint8Array
  plan: string; part: number; parts: number; rule: Rule
  commitments: Commitments; tables: Record<string, TableShares>; sign: (message: Uint8Array) => Promise<Uint8Array>
}): Promise<{ a: HalfPart; b: HalfB; digest: string }> {
  const digest = await ballotDigest(input.commitments)
  const sig = await input.sign(partSigPayload({
    ballot: digest, dseq: input.dseq, epoch: input.epoch, label: input.label, manifest: input.manifest, part: input.part,
    parts: input.parts, plan: input.plan, rule: await ruleDigest(input.rule),
  }))
  return {
    digest,
    a: {
      v: 2, role: 'a', kind: 'deleg-part', manifest: input.manifest, label: input.label, dchainKey: toBase64Url(input.dchainKey),
      epoch: input.epoch, dseq: input.dseq, spki: toBase64Url(input.spki), plan: input.plan, part: input.part, parts: input.parts,
      rule: input.rule, commitments: input.commitments, tables: wire(input.tables, 'a'), sig: toBase64Url(sig),
    },
    b: { v: 1, role: 'b', manifest: input.manifest, commitments: input.commitments, tables: wire(input.tables, 'b') },
  }
}
