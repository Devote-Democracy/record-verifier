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

/** A fetcher for a base URL (for example the public bucket or an Arweave gateway mirror). */
export function httpFetcher(baseUrl: string): Fetcher {
  const base = baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`
  return async (path) => {
    const res = await fetch(base + path)
    if (!res.ok) throw new Error(`GET ${path}: ${res.status}`)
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
