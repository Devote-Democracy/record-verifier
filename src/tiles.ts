import { fromBase64 } from './bytes.ts'
import { parseEntry, type Envelope } from './envelope.ts'
import { leafHash } from './hash.ts'
import { rootHash } from './merkle.ts'
import { verifyCheckpoint, type Checkpoint, type Verifier } from './note.ts'
import { equalBytes } from './bytes.ts'
import type { LoggedEntry } from './recount.ts'

/**
 * A reader for a C2SP tlog-tiles log served over HTTP(S): the checkpoint, and entry
 * bundles at tile/entries/<N>[.p/<W>], each a sequence of (uint16 big-endian length, entry).
 * Entries are fetched in full and the root recomputed; a reader that keeps its last snapshot
 * fetches only what is new. Hash tiles and partial proofs can come later without changing callers.
 */
export const TILE_WIDTH = 256

/** tlog-tiles index encoding: 1234067 -> x001/x234/067. */
export function tileIndexPath(n: number): string {
  const groups: string[] = []
  let rest = n
  do {
    groups.unshift(String(rest % 1000).padStart(3, '0'))
    rest = Math.floor(rest / 1000)
  } while (rest > 0)
  return groups.map((g, i) => (i < groups.length - 1 ? `x${g}` : g)).join('/')
}

export function entryBundlePath(tile: number, width: number): string {
  return `tile/entries/${tileIndexPath(tile)}${width < TILE_WIDTH ? `.p/${width}` : ''}`
}

export function parseEntryBundle(bytes: Uint8Array): Uint8Array[] {
  const out: Uint8Array[] = []
  let at = 0
  while (at < bytes.length) {
    if (at + 2 > bytes.length) throw new Error('truncated entry bundle')
    const len = (bytes[at]! << 8) | bytes[at + 1]!
    at += 2
    if (at + len > bytes.length) throw new Error('truncated entry in bundle')
    out.push(bytes.subarray(at, at + len))
    at += len
  }
  return out
}

export type Fetcher = (path: string) => Promise<Uint8Array>

/** The server answered, and has no such file. */
export class NotThere extends Error {}

/** A fetcher for a base URL (for example the log's own files, or a copy of them). A file that takes longer than `timeoutMs` fails. */
export function httpFetcher(baseUrl: string, timeoutMs = 30_000): Fetcher {
  const base = baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`
  return async (path) => {
    const res = await fetch(base + path, { signal: AbortSignal.timeout(timeoutMs) })
    if (!res.ok) throw new (res.status === 404 ? NotThere : Error)(`GET ${path}: ${res.status}`)
    return new Uint8Array(await res.arrayBuffer())
  }
}

export type LogSnapshot = { checkpoint: Checkpoint; noteText: string; entries: LoggedEntry[]; leafHashes: Uint8Array[] }

/** The log's signed history changed: entries read earlier are no longer in it. */
export class LogRewritten extends Error {}

/** How many tiles are fetched at once. */
const FETCHES = 8

async function fetchTiles(fetcher: Fetcher, paths: string[]): Promise<Uint8Array[]> {
  const out = new Array<Uint8Array>(paths.length)
  let next = 0
  await Promise.all(Array.from({ length: Math.min(FETCHES, paths.length) }, async () => {
    while (next < paths.length) { const i = next++; out[i] = await fetcher(paths[i]!) }
  }))
  return out
}

/**
 * Downloads the checkpoint and every entry up to its size, checks the signature, checks each
 * entry is canonical and valid, and checks the entries hash to the signed root.
 *
 * With `previous`, an earlier snapshot of the same log, the full tiles it covers aren't fetched again: their entries were
 * checked then, and their leaf hashes still go into the root checked now. If they don't fit the new root, the whole log is
 * read afresh; when that reads well, the log was rewritten rather than added to, and this throws `LogRewritten`.
 */
export async function readLog(fetcher: Fetcher, logKey: Verifier, origin: string, previous?: LogSnapshot): Promise<LogSnapshot> {
  const noteText = new TextDecoder().decode(await fetcher('checkpoint'))
  const checkpoint = await verifyCheckpoint(noteText, logKey, origin)
  // An older checkpoint than the last one read (a cache on the way): read on its own.
  const before = previous && previous.checkpoint.size <= checkpoint.size ? previous : undefined
  if (!before) return readFrom(fetcher, checkpoint, noteText)
  try {
    return await readFrom(fetcher, checkpoint, noteText, before)
  } catch (e) {
    if (!(e instanceof RootMismatch)) throw e
    await readFrom(fetcher, checkpoint, noteText)
    throw new LogRewritten(`the log of ${checkpoint.size} entries doesn't hold the ${before.checkpoint.size} read before`)
  }
}

/** A place that serves the log: its own files, or a copy of them. */
export type LogSource = { name: string; fetcher: Fetcher }
export type SourcedLog = { log: LogSnapshot; source: string; failed: { source: string; error: Error }[] }

/**
 * Reads the log from the first source that serves a valid one, whole: files of two sources are never mixed, since one may be
 * a few entries behind. The sources that failed are named, with why, and MUST be shown to whoever relies on the result: one
 * that serves a record its signature doesn't cover is not merely down.
 */
export async function readLogFrom(sources: LogSource[], logKey: Verifier, origin: string, previous?: LogSnapshot): Promise<SourcedLog> {
  const failed: SourcedLog['failed'] = []
  for (const { name, fetcher } of sources) {
    try {
      return { log: await readLog(fetcher, logKey, origin, previous), source: name, failed }
    } catch (e) {
      failed.push({ source: name, error: e instanceof Error ? e : new Error(String(e)) })
    }
  }
  throw new Error(failed.length ? failed.map((f) => `${f.source}: ${f.error.message}`).join('; ') : 'no source to read the log from', { cause: failed[0]?.error })
}

/**
 * How a copy of the log compares with a log read whole.
 * - `same`: its signed checkpoint covers the first `size` entries of `log`. Fewer than all is a copy a little behind.
 * - `ahead`: it is signed for more entries than `log` has. Normal for moments, since a checkpoint may be cached on the way;
 *   if it lasts, `log` came from somewhere that holds entries back.
 * - `differs`: the log's key signed two different records. Proof of a rewrite, never a delay.
 * Throws if the copy can't be read or its checkpoint isn't signed by the log. Only the checkpoint is fetched.
 */
export type CopyComparison = { state: 'same' | 'ahead' | 'differs'; size: number }
export async function compareCopy(copy: Fetcher, logKey: Verifier, origin: string, log: Pick<LogSnapshot, 'checkpoint' | 'leafHashes'>): Promise<CopyComparison> {
  const cp = await verifyCheckpoint(new TextDecoder().decode(await copy('checkpoint')), logKey, origin)
  if (cp.size > log.checkpoint.size) return { state: 'ahead', size: cp.size }
  const root = cp.size === log.checkpoint.size ? log.checkpoint.rootHash : await rootHash(log.leafHashes.slice(0, cp.size))
  return { state: equalBytes(root, cp.rootHash) ? 'same' : 'differs', size: cp.size }
}

class RootMismatch extends Error {}

async function readFrom(fetcher: Fetcher, checkpoint: Checkpoint, noteText: string, before?: LogSnapshot): Promise<LogSnapshot> {
  const { size } = checkpoint
  const keptTiles = before ? Math.floor(before.checkpoint.size / TILE_WIDTH) : 0
  const kept = keptTiles * TILE_WIDTH
  const paths: string[] = []
  for (let t = keptTiles; t * TILE_WIDTH < size; t++) paths.push(entryBundlePath(t, Math.min(TILE_WIDTH, size - t * TILE_WIDTH)))
  const raw = (await fetchTiles(fetcher, paths)).flatMap(parseEntryBundle)
  if (kept + raw.length !== size) throw new Error(`log has ${kept + raw.length} entries, checkpoint says ${size}`)
  const fresh = await Promise.all(raw.map((e) => leafHash(e)))
  // The previous snapshot's own last, part-filled tile was fetched again: its entries must be the same ones.
  const again = before?.leafHashes.slice(kept) ?? []
  if (!again.every((h, i) => equalBytes(h, fresh[i]!))) throw new RootMismatch('entries read before have changed')
  const leafHashes = [...(before?.leafHashes.slice(0, kept) ?? []), ...fresh]
  if (!equalBytes(await rootHash(leafHashes), checkpoint.rootHash)) throw new RootMismatch('entries do not hash to the signed root')
  const entries = [...(before?.entries.slice(0, kept) ?? []), ...raw.map((bytes, i) => ({ index: kept + i, envelope: parseEntry(bytes) as Envelope }))]
  return { checkpoint, noteText, entries, leafHashes }
}

export const decodeRootHash = (b64: string) => fromBase64(b64)

/** Builds an entry bundle (the inverse of parseEntryBundle); also used by tests and writers. */
export function buildEntryBundle(entries: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(entries.reduce((n, e) => n + 2 + e.length, 0))
  let at = 0
  for (const e of entries) {
    if (e.length > 0xffff) throw new RangeError('entry longer than 65535 bytes')
    out[at] = e.length >> 8
    out[at + 1] = e.length & 0xff
    out.set(e, at + 2)
    at += 2 + e.length
  }
  return out
}
