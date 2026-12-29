// When an entry was first witnessed (SPEC.md 17.2), from the checkpoints a log keeps.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { concat, toBase64 } from '../src/bytes.ts'
import { leafHash } from '../src/hash.ts'
import { rootHash } from '../src/merkle.ts'
import { noteKeyId, type Verifier } from '../src/note.ts'
import { sha256 } from '../src/hash.ts'
import { NotThere, type Fetcher } from '../src/tiles.ts'
import { witnessedTimes } from '../src/witnessed.ts'

const utf8 = (s: string) => new TextEncoder().encode(s)
const ORIGIN = 'test.example/log/v1'
async function signer(name: string, cosigns = false) {
  const k = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']) as CryptoKeyPair
  const publicKey = new Uint8Array(await crypto.subtle.exportKey('raw', k.publicKey))
  const keyId = cosigns ? (await sha256(concat(utf8(name), new Uint8Array([0x0a, 4]), publicKey))).subarray(0, 4) : await noteKeyId(name, publicKey)
  const sign = async (m: Uint8Array) => new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, k.privateKey, m as BufferSource))
  return { verifier: { name, keyId, publicKey } as Verifier, sign }
}
async function world() {
  const log = await signer(ORIGIN), witness = await signer('w', true), other = await signer('w', true)
  const leafHashes = await Promise.all([0, 1, 2, 3, 4, 5].map((i) => leafHash(utf8(`entry ${i}`))))
  const note = async (size: number, time: number, by = witness, leaves = leafHashes) => {
    const text = `${ORIGIN}\n${size}\n${toBase64(await rootHash(leaves.slice(0, size)))}\n`
    const t = new Uint8Array(8); new DataView(t.buffer).setBigUint64(0, BigInt(time))
    const line = (v: Verifier, sig: Uint8Array) => `— ${v.name} ${toBase64(concat(v.keyId, sig))}\n`
    return `${text}\n${line(log.verifier, await log.sign(utf8(text)))}${line(by.verifier, concat(t, await by.sign(utf8(`cosignature/v1\ntime ${time}\n${text}`))))}`
  }
  const files = new Map<string, string>()
  let down = false
  const asked: string[] = []
  const fetcher: Fetcher = async (path) => {
    asked.push(path)
    if (down) throw new Error('GET: 503')
    const f = files.get(path)
    if (f === undefined) throw new NotThere(path)
    return utf8(f)
  }
  const times = () => witnessedTimes({ fetcher, logKey: log.verifier, origin: ORIGIN, witness: witness.verifier, leafHashes })
  return { files, note, times, other, leafHashes, asked, setDown: (x: boolean) => { down = x } }
}
const at = (s: number) => new Date(s * 1000).toISOString()

test('the smallest kept checkpoint with the entry in it gives the time', async () => {
  const w = await world()
  w.files.set('checkpoints/2', await w.note(2, 1000)); w.files.set('checkpoints/5', await w.note(5, 2000))
  const t = w.times()
  assert.deepEqual(await Promise.all([0, 1, 2, 4, 5].map(t)), [at(1000), at(1000), at(2000), at(2000), null])
  const n = w.asked.length
  await t(0)
  assert.equal(w.asked.length, n, 'each is read once')
})

test('one another witness signed, of another log, or kept under the wrong size is passed over', async () => {
  const w = await world()
  w.files.set('checkpoints/1', await w.note(1, 1, w.other))
  w.files.set('checkpoints/2', await w.note(2, 2, undefined, [...w.leafHashes].reverse()))
  w.files.set('checkpoints/3', await w.note(4, 3))
  w.files.set('checkpoints/4', 'not a note')
  w.files.set('checkpoints/5', await w.note(5, 5))
  assert.equal(await w.times()(0), at(5))
})

test('a checkpoint that can\'t be read is an error, and is asked for again', async () => {
  const w = await world()
  w.files.set('checkpoints/1', await w.note(1, 7))
  const t = w.times()
  w.setDown(true)
  await assert.rejects(t(0), /503/)
  w.setDown(false)
  assert.equal(await t(0), at(7))
})
