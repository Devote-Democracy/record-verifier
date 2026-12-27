// registry-head-v1 (SPEC.md section 19): R's hourly head, its signature and what anyone can check over the entries.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { checkRegistryHeads, registryHeadPayload, registryHeadSigned, toBase64Url, toHex, validateEnvelope, type LoggedEntry, type RegistryHeadBody } from '../src/index.ts'

const keyPair = () => crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']) as Promise<CryptoKeyPair>
async function signed(k: CryptoKeyPair, head: string, at: string): Promise<RegistryHeadBody> {
  const publicKey = toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', k.publicKey)))
  const sig = toBase64Url(new Uint8Array(await crypto.subtle.sign('Ed25519', k.privateKey, registryHeadPayload({ head, at }) as BufferSource)))
  return { scheme: 'registry-head-v1', head, at, keyId: 'r-1', publicKey, sig }
}
const log = (bodies: RegistryHeadBody[]) => bodies.map((body, i) => ({ index: i * 2, envelope: { v: 1, type: 'registry', body } })) as LoggedEntry[]

test('the payload R signs, byte for byte (vote_registry checks the same vector)', async () => {
  const p = registryHeadPayload({ head: 'ab'.repeat(32), at: '2027-01-05T14:02:11.000Z' })
  assert.equal(new TextDecoder().decode(p), `devote/vote-registry/head/v1\0{"at":"2027-01-05T14:02:11.000Z","head":"${'ab'.repeat(32)}","v":1}`)
  assert.equal(toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', p as BufferSource))), '511cb74d374b72673ecb433085890e0b8a6b29db6d3eeac4993f9cc99d03c708')
})

test('the entry validates, and has no room for a count', async () => {
  const b = await signed(await keyPair(), '1f'.repeat(32), '2027-01-05T14:02:00.000Z')
  assert.ok(validateEnvelope({ v: 1, type: 'registry', body: b }).ok)
  assert.equal(validateEnvelope({ v: 1, type: 'registry', body: { ...b, seq: 12 } }).ok, false)
  assert.equal(validateEnvelope({ v: 1, type: 'registry', body: { ...b, head: 'short' } }).ok, false)
})

test('heads: signed, by one key, with times that move forward', async () => {
  const k = await keyPair()
  const a = await signed(k, '01'.repeat(32), '2027-01-05T14:02:00.000Z')
  const b = await signed(k, '02'.repeat(32), '2027-01-05T15:02:00.000Z')
  assert.deepEqual(await checkRegistryHeads(log([a, b])), [])
  assert.ok(await registryHeadSigned(a))
  assert.equal(await registryHeadSigned(a, b.publicKey.replace(/^./, (c) => (c === 'A' ? 'B' : 'A'))), false, 'held to another key')
  const forged = { ...b, head: '03'.repeat(32) }
  assert.deepEqual((await checkRegistryHeads(log([a, forged]))).map((p) => p.index), [2])
  assert.match((await checkRegistryHeads(log([b, a])))[0]!.message, /not later/)
  const other = await signed(await keyPair(), '04'.repeat(32), '2027-01-05T16:02:00.000Z')
  assert.match((await checkRegistryHeads(log([a, other])))[0]!.message, /key changed/)
})
