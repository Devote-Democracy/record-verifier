import assert from 'node:assert/strict'
import { test } from 'node:test'
import { concat, toBase64 } from '../src/bytes.ts'
import { canonicalBytes, utf8 } from '../src/canonical.ts'
import { leafHash } from '../src/hash.ts'
import { rootHash } from '../src/merkle.ts'
import { noteKeyId, parseVerifierKey, verifierKeyString } from '../src/note.ts'
import { buildEntryBundle, compareCopy, entryBundlePath, httpFetcher, LogRewritten, readLog, readLogFrom, tileIndexPath, TILE_WIDTH, type Fetcher } from '../src/tiles.ts'

test('tile index paths follow tlog-tiles', () => {
  assert.equal(tileIndexPath(0), '000')
  assert.equal(tileIndexPath(5), '005')
  assert.equal(tileIndexPath(1000), 'x001/000')
  assert.equal(tileIndexPath(1234067), 'x001/x234/067')
  assert.equal(entryBundlePath(1, TILE_WIDTH), 'tile/entries/001')
  assert.equal(entryBundlePath(2, 17), 'tile/entries/002.p/17')
})

test('readLog downloads bundles, checks canonical entries and the signed root', async () => {
  const origin = 'record.devotedemocracy.com/log/v1'
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair
  const pub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey))
  const n = TILE_WIDTH + 3
  const entries = Array.from({ length: n }, (_, i) => canonicalBytes({ v: 1, type: 'appBuild', body: { platform: 'ios', version: '1.0.0', build: String(i), sha256: 'a'.repeat(64) } }))
  const root = await rootHash(await Promise.all(entries.map((e) => leafHash(e))))
  const text = `${origin}\n${n}\n${toBase64(root)}\n`
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, kp.privateKey, utf8(text)))
  const note = `${text}\n— ${origin} ${toBase64(concat(await noteKeyId(origin, pub), sig))}\n`
  const files: Record<string, Uint8Array> = {
    checkpoint: utf8(note),
    [entryBundlePath(0, TILE_WIDTH)]: buildEntryBundle(entries.slice(0, TILE_WIDTH)),
    [entryBundlePath(1, 3)]: buildEntryBundle(entries.slice(TILE_WIDTH)),
  }
  const fetcher = async (path: string) => { const f = files[path]; if (!f) throw new Error(`404 ${path}`); return f }
  const key = await parseVerifierKey(await verifierKeyString(origin, pub))
  const log = await readLog(fetcher, key, origin)
  assert.equal(log.entries.length, n)
  assert.equal(log.entries[TILE_WIDTH + 1]!.envelope.body.build, String(TILE_WIDTH + 1))
  files[entryBundlePath(1, 3)] = buildEntryBundle([...entries.slice(TILE_WIDTH, TILE_WIDTH + 2), canonicalBytes({ v: 1, type: 'appBuild', body: { platform: 'ios', version: '6.6.6', build: 'x', sha256: 'b'.repeat(64) } })])
  await assert.rejects(readLog(fetcher, key, origin), /signed root/)
})

/** A signed log that can grow or be rewritten, counting what is fetched. */
async function growingLog() {
  const origin = 'record.devotedemocracy.com/log/v1'
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair
  const pub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey))
  const files = new Map<string, Uint8Array>()
  const fetched: string[] = []
  let running = 0
  const w = { most: 0 }
  const entry = (i: number, mark = 'a') => canonicalBytes({ v: 1, type: 'appBuild', body: { platform: 'ios', version: '1.0.0', build: String(i), sha256: mark.repeat(64) } })
  const publish = async (entries: Uint8Array[]) => {
    const root = await rootHash(await Promise.all(entries.map((e) => leafHash(e))))
    const text = `${origin}\n${entries.length}\n${toBase64(root)}\n`
    const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, kp.privateKey, utf8(text)))
    files.set('checkpoint', utf8(`${text}\n— ${origin} ${toBase64(concat(await noteKeyId(origin, pub), sig))}\n`))
    for (let t = 0; t * TILE_WIDTH < entries.length; t++) {
      const part = entries.slice(t * TILE_WIDTH, (t + 1) * TILE_WIDTH)
      files.set(entryBundlePath(t, part.length), buildEntryBundle(part))
    }
  }
  const fetcher = async (path: string) => {
    fetched.push(path)
    w.most = Math.max(w.most, ++running)
    await new Promise((r) => setTimeout(r, 1))
    running--
    const f = files.get(path)
    if (!f) throw new Error(`404 ${path}`)
    return f
  }
  const key = await parseVerifierKey(await verifierKeyString(origin, pub))
  const read = async (previous?: Awaited<ReturnType<typeof readLog>>) => { fetched.length = 0; const log = await readLog(fetcher, key, origin, previous); return { log, fetched: [...fetched] } }
  /** What the log serves now, kept as it is. */
  const copy = (): Fetcher => { const kept = new Map(files); return async (path) => { const f = kept.get(path); if (!f) throw new Error(`404 ${path}`); return f } }
  return { entry, publish, read, files, w, key, origin, copy }
}

test('a reader that keeps its last snapshot fetches only the tiles that changed, and gets the same log', async () => {
  const g = await growingLog()
  const all = Array.from({ length: 12 * TILE_WIDTH + 9 }, (_, i) => g.entry(i))
  await g.publish(all.slice(0, 11 * TILE_WIDTH + 5))
  const first = await g.read()
  assert.equal(first.fetched.length, 1 + 12)
  assert.ok(g.w.most > 1 && g.w.most <= 8, `fetched ${g.w.most} at once`)

  const same = await g.read(first.log)
  assert.deepEqual(same.fetched, ['checkpoint', entryBundlePath(11, 5)])
  assert.deepEqual(same.log, first.log)

  await g.publish(all)
  const next = await g.read(first.log)
  assert.deepEqual(next.fetched, ['checkpoint', entryBundlePath(11, TILE_WIDTH), entryBundlePath(12, 9)])
  assert.deepEqual(next.log, (await g.read()).log)
  assert.ok(next.log.entries.every((e, i) => e.index === i && e.envelope.body.build === String(i)))
})

test('a log rewritten under a valid signature is refused by a reader that saw it before', async () => {
  const g = await growingLog()
  const all = Array.from({ length: 2 * TILE_WIDTH + 5 }, (_, i) => g.entry(i))
  await g.publish(all.slice(0, TILE_WIDTH + 4))
  const { log } = await g.read()
  // in a full tile, and in the tile that was part-filled when it was read
  for (const at of [3, TILE_WIDTH + 2]) {
    await g.publish(all.map((e, i) => (i === at ? g.entry(i, 'b') : e)))
    assert.equal((await g.read()).log.entries.length, all.length, 'a new reader has nothing to compare with')
    await assert.rejects(g.read(log), LogRewritten)
  }
})

test('with an earlier snapshot: an older checkpoint is read on its own, and entries the root doesn\'t cover are still refused', async () => {
  const g = await growingLog()
  const all = Array.from({ length: TILE_WIDTH + 8 }, (_, i) => g.entry(i))
  await g.publish(all)
  const { log } = await g.read()
  await g.publish(all.slice(0, TILE_WIDTH + 2))
  assert.equal((await g.read(log)).log.entries.length, TILE_WIDTH + 2)
  await g.publish(all)
  g.files.set(entryBundlePath(1, 8), buildEntryBundle([...all.slice(TILE_WIDTH, -1), g.entry(9, 'c')]))
  await assert.rejects(g.read(log), (e: Error) => !(e instanceof LogRewritten) && /signed root/.test(e.message))
})

test('the log is read whole from the first source that serves a valid one, and the ones that failed are named', async () => {
  const g = await growingLog()
  const all = Array.from({ length: TILE_WIDTH + 9 }, (_, i) => g.entry(i))
  await g.publish(all.slice(0, TILE_WIDTH + 4))
  const behind = g.copy()
  await g.publish(all)
  const own = g.copy()
  const down: Fetcher = async () => { throw new Error('503') }
  const lost: Fetcher = async (p) => { if (p === entryBundlePath(1, 9)) throw new Error('404'); return own(p) }
  const forged: Fetcher = async (p) => (p === entryBundlePath(0, TILE_WIDTH) ? buildEntryBundle([g.entry(0, 'b'), ...all.slice(1, TILE_WIDTH)]) : own(p))
  const from = (...f: Fetcher[]) => readLogFrom(f.map((fetcher, i) => ({ name: `s${i}`, fetcher })), g.key, g.origin)

  const both = await from(own, behind)
  assert.deepEqual([both.source, both.log.entries.length, both.failed], ['s0', TILE_WIDTH + 9, []])
  for (const [bad, why] of [[down, /503/], [lost, /404/], [forged, /signed root/]] as const) {
    const r = await from(bad, behind)
    assert.deepEqual([r.source, r.log.entries.length, r.failed.length], ['s1', TILE_WIDTH + 4, 1], 'whole from the copy, never mixed')
    assert.match(r.failed[0]!.error.message, why)
  }
  await assert.rejects(from(down, forged), /s0: 503; s1: .*signed root/)
  await assert.rejects(from(), /no source/)
})

test('a copy is the same record, ahead of this one, or proof that two were signed', async () => {
  const g = await growingLog()
  const all = Array.from({ length: TILE_WIDTH + 9 }, (_, i) => g.entry(i))
  await g.publish(all.slice(0, 7)); const early = g.copy()
  await g.publish(all.slice(0, TILE_WIDTH + 4)); const behind = g.copy()
  await g.publish(all.map((e, i) => (i === 5 ? g.entry(i, 'b') : e)).slice(0, TILE_WIDTH + 4)); const other = g.copy()
  await g.publish(all)
  const { log } = await g.read()
  const compare = (c: Fetcher, l = log) => compareCopy(c, g.key, g.origin, l)
  assert.deepEqual(await compare(g.copy()), { state: 'same', size: TILE_WIDTH + 9 })
  assert.deepEqual(await compare(behind), { state: 'same', size: TILE_WIDTH + 4 })
  assert.deepEqual(await compare(early), { state: 'same', size: 7 })
  assert.deepEqual(await compare(other), { state: 'differs', size: TILE_WIDTH + 4 })
  assert.deepEqual(await compare(g.copy(), await readLog(behind, g.key, g.origin)), { state: 'ahead', size: TILE_WIDTH + 9 })
  // same length, another history
  assert.equal((await compare(other, await readLog(behind, g.key, g.origin))).state, 'differs')
  const unsigned: Fetcher = async () => utf8(`${g.origin}\n1\n${toBase64(new Uint8Array(32))}\n\n— x y\n`)
  await assert.rejects(compare(unsigned))
})

test('a file that takes too long fails, so another source can be tried', async () => {
  const real = globalThis.fetch
  globalThis.fetch = ((_: string, init: RequestInit) => new Promise((_ok, no) => init.signal!.addEventListener('abort', () => no(init.signal!.reason)))) as typeof fetch
  // Node doesn't stay up for an abort timer alone
  const up = setInterval(() => {}, 1000)
  try { await assert.rejects(httpFetcher('https://log.example', 20)('checkpoint'), { name: 'TimeoutError' }) } finally { globalThis.fetch = real; clearInterval(up) }
})
