import { fromBase64Url, fromHex, toHex } from './bytes.ts'
import type { Envelope } from './envelope.ts'
import { sha256 } from './hash.ts'
import { DEFAULT_ETH_RPC } from './cutoff_sources.ts'
import { rootHash } from './merkle.ts'
import type { LogSnapshot } from './tiles.ts'

/**
 * The machine list on Ethereum (SPEC.md section 21): which images may run each role of a vote, and from when. An image counts
 * only 14 days after it is listed, and stops the moment it is withdrawn. This reads the contract over JSON-RPC, at the last
 * finalised block, from nodes that must agree. `fetch` only, so it runs anywhere.
 */

export type MachineRole = 'a' | 'b' | 'intake' | 'v' | 'r'

/** keccak-256 of each role's name, as the contract keys them. */
export const MACHINE_ROLE_IDS: Record<MachineRole, string> = {
  a: '3ac225168df54212a25c1c01fd35bebfea408fdac2e31ddd6f80a4bbf9a5f1cb',
  b: 'b5553de315e0edf504d9150af82dafa5c4667fa618ed0a6f19c69b41166c5510',
  intake: '813a370b2048e7ce770f602845c84a17799c6daa51abe6eca08fb5ed29d7750f',
  v: 'a147871e98dd2eddde100a3ea8cc6316a0d516adb61013ba565a9cd96e86f510',
  r: '414f72a4d550cad29f17d9d99a4af64b3776ec5538cd440cef0f03fef2e9e010',
}

/** The contract's function selectors: machine(bytes32,bytes32), head(bytes32), rootAt(bytes32,uint64). */
export const MACHINE_SELECTORS = { machine: 'f18fe0b1', head: 'f339e3b2', rootAt: '930b6ace' } as const

/** An image's listing for a role. Times are seconds since 1970; `withdrawnAt` is null while it stands. */
export type MachineListing = { listedAt: number; activeFrom: number; withdrawnAt: number | null; evidence: string }
export type LogHead = { size: number; at: number; root: string }

export type MachineListConfig = {
  /** The contract's address on mainnet. */
  address: string
  /** Ethereum JSON-RPC endpoints, at least one; every one that answers must give the same answer. Use several, run by different people. */
  rpcs: string[]
  /** How many must answer (default: all). The rest may be down; none may disagree. */
  need?: number
  /** SHA-256 (hex) of the contract's runtime code, as built from its public source: another contract at the address is refused. */
  codeSha256: string
  fetch?: typeof fetch
}

/** How far behind the newest a node's finalised block may be: three epochs, about 20 minutes. An older one would hide a withdrawal. */
const MAX_LAG = 96

const HEX32 = /^[0-9a-f]{64}$/
const word = (hex: string, i: number) => hex.slice(i * 64, i * 64 + 64)
const uint = (w: string) => {
  const n = BigInt(`0x${w}`)
  if (n > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('a number in the contract\'s answer is out of range')
  return Number(n)
}

/** `sha256:<hex>`, or the bare hex, as bare hex. */
export function imageHex(image: string): string {
  const h = image.replace(/^sha256:/, '').toLowerCase()
  if (!HEX32.test(h)) throw new Error('an image is a SHA-256 digest')
  return h
}

export function machineList(c: MachineListConfig) {
  if (!/^0x[0-9a-fA-F]{40}$/.test(c.address)) throw new Error('address: 0x and 40 hex digits')
  if (!c.rpcs.length) throw new Error('at least one Ethereum endpoint')
  const f = c.fetch ?? fetch
  async function rpc(url: string, method: string, params: unknown[]): Promise<any> {
    const res = await f(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) })
    if (!res.ok) throw new Error(`${url}: ${res.status}`)
    const r = (await res.json()) as { result?: unknown; error?: { message: string } }
    if (r.error || r.result === undefined || r.result === null) throw new Error(`${url}: ${method}: ${r.error?.message ?? 'no result'}`)
    return r.result
  }

  const need = c.need ?? c.rpcs.length
  if (!Number.isInteger(need) || need < 1 || need > c.rpcs.length) throw new Error('need: from 1 to the number of endpoints')

  /** The answers of the nodes that gave one: at least `need`, or an error naming why. */
  async function ask<T>(urls: string[], one: (url: string) => Promise<T>): Promise<{ url: string; value: T }[]> {
    const got = await Promise.allSettled(urls.map(one))
    const out = got.flatMap((g, i) => (g.status === 'fulfilled' ? [{ url: urls[i]!, value: g.value }] : []))
    if (out.length < need) {
      const why = got.flatMap((g) => (g.status === 'rejected' ? [(g.reason as Error).message] : []))
      throw new Error(`only ${out.length} of the ${need} Ethereum nodes needed answered: ${why.join('; ')}`)
    }
    return out
  }
  const same = <T,>(got: { value: T }[], problem: string): T => {
    if (new Set(got.map((g) => g.value)).size !== 1) throw new Error(problem)
    return got[0]!.value
  }

  /** The block every node is asked about: the oldest one they have all finalised, which they must all know by the same hash. */
  let settled: Promise<{ at: string; urls: string[] }> | undefined
  const block = () => (settled ??= (async () => {
    const heads = await ask(c.rpcs, async (u) => {
      const n = Number((await rpc(u, 'eth_getBlockByNumber', ['finalized', false])).number)
      if (!Number.isSafeInteger(n) || n < 0) throw new Error(`${u}: a bad block number`)
      return n
    })
    const newest = Math.max(...heads.map((h) => h.value))
    const current = heads.filter((h) => newest - h.value <= MAX_LAG)
    if (current.length < need) throw new Error(`only ${current.length} of the ${need} Ethereum nodes needed are up to date`)
    const at = `0x${Math.min(...current.map((h) => h.value)).toString(16)}`
    const hashes = await ask(current.map((h) => h.url), async (u) => String((await rpc(u, 'eth_getBlockByNumber', [at, false])).hash).toLowerCase())
    same(hashes, 'Ethereum nodes disagree on a finalised block')
    const codes = await ask(hashes.map((h) => h.url), async (u) => toHex(await sha256(fromHex(String(await rpc(u, 'eth_getCode', [c.address, at])).replace(/^0x/, '')))))
    if (codes.some((code) => code.value !== c.codeSha256)) throw new Error('the code at the contract\'s address is not the published contract')
    return { at, urls: codes.map((k) => k.url) }
  })().catch((e) => { settled = undefined; throw e }))

  async function call(data: string, words: number): Promise<string> {
    const { at, urls } = await block()
    const got = await ask(urls, async (u) => String(await rpc(u, 'eth_call', [{ to: c.address, data: `0x${data}` }, at])).toLowerCase().replace(/^0x/, ''))
    const answer = same(got, 'Ethereum nodes disagree on the contract\'s answer')
    if (answer.length !== words * 64 || !/^[0-9a-f]*$/.test(answer)) throw new Error('the contract\'s answer has the wrong shape')
    return answer
  }
  const b32 = (h: string) => { if (!HEX32.test(h)) throw new Error('32 bytes of hex'); return h }

  return {
    /** An image's listing for a role, or null when it was never listed. */
    async machine(role: MachineRole, image: string): Promise<MachineListing | null> {
      const r = await call(MACHINE_SELECTORS.machine + MACHINE_ROLE_IDS[role] + imageHex(image), 4)
      const listedAt = uint(word(r, 0))
      if (listedAt === 0) return null
      return { listedAt, activeFrom: uint(word(r, 1)), withdrawnAt: uint(word(r, 2)) || null, evidence: word(r, 3) }
    },
    /** The newest fingerprint written for a log (`log`: SHA-256 of its origin line, hex), or null. */
    async head(log: string): Promise<LogHead | null> {
      const r = await call(MACHINE_SELECTORS.head + b32(log), 3)
      const size = uint(word(r, 0))
      return size === 0 ? null : { size, at: uint(word(r, 1)), root: word(r, 2) }
    },
    /** The root written for a log at exactly this size, or null. */
    async rootAt(log: string, size: number): Promise<string | null> {
      const r = await call(MACHINE_SELECTORS.rootAt + b32(log) + size.toString(16).padStart(64, '0'), 1)
      return /^0+$/.test(r) ? null : r
    },
  }
}

export type MachineList = Pick<ReturnType<typeof machineList>, 'machine'>

/**
 * The published contract, or null: **it isn't deployed yet**. It is fixed here, in code everyone can read, so a program that checks
 * its peers against the list can't be pointed at another one by whoever runs it.
 */
export const VOTE_MACHINES: { address: string; codeSha256: string } | null = null

/** Reads the published contract through several operators' nodes, most of which must answer; null while there is no contract. */
export function publishedMachineList(o: { rpcs?: string[]; fetch?: typeof fetch; contract?: typeof VOTE_MACHINES } = {}) {
  const contract = o.contract === undefined ? VOTE_MACHINES : o.contract
  if (!contract) return null
  const rpcs = o.rpcs ?? DEFAULT_ETH_RPC
  return machineList({ ...contract, rpcs, need: Math.floor(rpcs.length / 2) + 1, ...(o.fetch ? { fetch: o.fetch } : {}) })
}

/** A log's name in the contract: SHA-256 (hex) of its origin line. */
export const contractLogId = async (origin: string): Promise<string> => toHex(await sha256(new TextEncoder().encode(origin)))

/**
 * A log against the newest fingerprint of it on Ethereum. `none`: none written yet. `same`: the log holds what was written, at
 * `size` entries. `ahead`: Ethereum has more entries than this copy of the log, so the copy is old or has been cut short.
 * `differs`: the log was rewritten.
 */
export type ContractComparison = { state: 'none' } | { state: 'same' | 'ahead' | 'differs'; size: number; at: number }
export async function compareContract(log: Pick<LogSnapshot, 'checkpoint' | 'leafHashes'>, contract: { head(log: string): Promise<LogHead | null> }): Promise<ContractComparison> {
  const h = await contract.head(await contractLogId(log.checkpoint.origin))
  if (!h) return { state: 'none' }
  const { size, at } = h
  if (size > log.checkpoint.size) return { state: 'ahead', size, at }
  return { state: toHex(await rootHash(log.leafHashes.slice(0, size))) === h.root ? 'same' : 'differs', size, at }
}

/** Why a listing doesn't allow an image at a time (seconds), or null when it does. */
export function machineProblem(l: MachineListing | null, at: number): string | null {
  const day = (s: number) => new Date(s * 1000).toISOString().replace('.000Z', 'Z')
  if (!l) return 'is not on the list'
  if (at < l.activeFrom) return `counts only from ${day(l.activeFrom)}`
  if (l.withdrawnAt !== null && at >= l.withdrawnAt) return `was withdrawn at ${day(l.withdrawnAt)}`
  return null
}

/** The image a role's attestation token names. It reads the token, it doesn't check who signed it. */
export function attestedImage(token: string): string | null {
  try {
    const digest = JSON.parse(new TextDecoder().decode(fromBase64Url(token.split('.')[1]!)))?.submods?.container?.image_digest
    return typeof digest === 'string' ? `sha256:${imageHex(digest)}` : null
  } catch {
    return null
  }
}

/**
 * Whether the machines a stage's manifest names were allowed when it opened: each role's image, from its attestation, listed for
 * that role at least 14 days before and not withdrawn.
 */
export async function checkStageMachines(manifest: Pick<Envelope, 'body'>, list: MachineList): Promise<{ role: MachineRole; image: string | null; problem: string | null }[]> {
  const roles = (manifest.body['roles'] ?? {}) as Record<string, { attestation?: string } | undefined>
  const at = Date.parse(String(manifest.body['opensAt'])) / 1000
  if (!Number.isFinite(at)) throw new Error('the manifest has no opensAt')
  const named: [MachineRole, { attestation?: string } | undefined][] = [['a', roles['a']], ['b', roles['b']], ['intake', roles['intake']]]
  if (roles['release']) named.push(['v', roles['release']])
  return Promise.all(named.map(async ([role, r]) => {
    const image = r?.attestation ? attestedImage(r.attestation) : null
    return { role, image, problem: image ? machineProblem(await list.machine(role, image), at) : 'has no attestation naming its image' }
  }))
}
