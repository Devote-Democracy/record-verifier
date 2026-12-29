import { equalBytes } from './bytes.ts'
import { rootHash } from './merkle.ts'
import { cosignatureTime, verifyCheckpoint, witnessedAt, type Verifier } from './note.ts'
import { NotThere, type Fetcher } from './tiles.ts'

/**
 * When entries were first witnessed (SPEC.md 17.2), from the checkpoints the log keeps at `checkpoints/<size>` beside its tiles. One is used
 * only if the log signed it, `witness` cosigned it, and its root is this log's at that size, so a replayed or forked one can't move a time.
 *
 * A witness signs each checkpoint once, in order, so the smallest that holds an entry has its earliest time: sizes are tried upwards until
 * one passes. A server that leaves one out can only make an entry look later than it was. One that can't be read is an error, never "none".
 */
export function witnessedTimes(o: { fetcher: Fetcher; logKey: Verifier; origin: string; witness: Verifier; leafHashes: Uint8Array[] }): (index: number) => Promise<string | null> {
  const checked = new Map<number, Promise<number | null>>()
  const look = async (size: number): Promise<number | null> => {
    let note: string
    try { note = new TextDecoder().decode(await o.fetcher(`checkpoints/${size}`)) } catch (e) {
      if (e instanceof NotThere) return null
      throw e
    }
    const cp = await verifyCheckpoint(note, o.logKey, o.origin).catch(() => null)
    if (cp?.size !== size || !equalBytes(await rootHash(o.leafHashes.slice(0, size)), cp.rootHash)) return null
    return cosignatureTime(note, o.witness)
  }
  return async (index) => {
    for (let size = index + 1; size <= o.leafHashes.length; size++) {
      if (!checked.has(size)) {
        const p = look(size)
        checked.set(size, p)
        p.catch(() => checked.delete(size))
      }
      const time = await checked.get(size)!
      if (time !== null) return witnessedAt(index, [{ size, time }])
    }
    return null
  }
}
