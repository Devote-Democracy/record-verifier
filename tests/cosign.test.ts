// SPEC.md 17.2's witnessed time: a witness's cosignature/v1 on a checkpoint, and the earliest one that includes an entry.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { concat, toBase64, toHex } from '../src/bytes.ts'
import { cosignatureTime, parseCosignatureKey, witnessedAt } from '../src/note.ts'
import { sha256 } from '../src/hash.ts'

const utf8 = (s: string) => new TextEncoder().encode(s)

async function witness(name: string) {
  const k = await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']) as CryptoKeyPair
  const pub = new Uint8Array(await crypto.subtle.exportKey('raw', k.publicKey))
  const keyId = (await sha256(concat(utf8(name), new Uint8Array([0x0a, 0x04]), pub))).subarray(0, 4)
  const vkey = `${name}+${toHex(keyId)}+${toBase64(concat(new Uint8Array([0x04]), pub))}`
  const line = async (body: string, time: number) => {
    const t = new Uint8Array(8)
    new DataView(t.buffer).setBigUint64(0, BigInt(time))
    const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, k.privateKey, utf8(`cosignature/v1\ntime ${time}\n${body}`)))
    return `— ${name} ${toBase64(concat(keyId, t, sig))}`
  }
  return { vkey, line }
}

test('a cosignature/v1 gives its time; another body, witness or key gives none', async () => {
  const w = await witness('witness.example/w1')
  const body = 'log.example/record-v1\n12\nAAAA\n'
  const note = `${body}\n— log.example/record-v1 AAAAAAAA\n${await w.line(body, 1_766_300_000)}\n`
  const v = await parseCosignatureKey(w.vkey)
  assert.equal(await cosignatureTime(note, v), 1_766_300_000)
  const other = body.replace('12', '13')
  assert.equal(await cosignatureTime(note.replace(body, other), v), null, 'signed over another checkpoint')
  const w2 = await witness('witness.example/w1')
  assert.equal(await cosignatureTime(note, await parseCosignatureKey(w2.vkey)), null, 'another key under the same name')
  assert.equal(await cosignatureTime('no signatures', v), null)
  await assert.rejects(parseCosignatureKey(w.vkey.replace(/\+[0-9a-f]{8}\+/, '+00000000+')), /key id/)
})

test('an entry\'s witnessed time is the earliest witnessed checkpoint above its index', () => {
  const cps = [{ size: 10, time: 100 }, { size: 4, time: 50 }, { size: 20, time: 90 }]
  assert.equal(witnessedAt(3, cps), new Date(50_000).toISOString())
  assert.equal(witnessedAt(4, cps), new Date(90_000).toISOString(), 'size 4 holds entries 0 to 3 only')
  assert.equal(witnessedAt(20, cps), null)
})
