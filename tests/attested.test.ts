// The proofs of which image made a stage's keys (SPEC.md 15.11). The certificates are OpenSSL's, made afresh for each run.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createPrivateKey, createSign } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { ATTESTATION_ISSUER, checkStageAttestations, roleKeysNonce, type ShownKeys } from '../src/attested.ts'

const dir = mkdtempSync(join(tmpdir(), 'attested-'))
after(() => rmSync(dir, { recursive: true }))
const ssl = (...a: string[]) => execFileSync('openssl', a, { cwd: dir, stdio: ['ignore', 'pipe', 'ignore'] })
/** A certificate `name` signed by `by` (itself when it is the root). */
function make(name: string, by: string, ca: boolean, hash = 'sha256') {
  ssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${name}.key`, '-subj', `/O=Test/CN=${name}`, '-out', `${name}.csr`)
  writeFileSync(join(dir, `${name}.ext`), `basicConstraints=critical,CA:${ca ? 'TRUE' : 'FALSE'}\nkeyUsage=critical,${ca ? 'keyCertSign,cRLSign' : 'digitalSignature'}\n`)
  ssl('x509', '-req', '-in', `${name}.csr`, ...(by === name ? ['-signkey', `${name}.key`] : ['-CA', `${by}.pem`, '-CAkey', `${by}.key`, '-set_serial', '7']), `-${hash}`, '-days', '30', '-extfile', `${name}.ext`, '-out', `${name}.pem`)
}
const pem = (n: string) => readFileSync(join(dir, `${n}.pem`), 'utf8').replace(/-----[^-]+-----|\s/g, '')
make('root', 'root', true); make('mid', 'root', true, 'sha384'); make('leaf', 'mid', false)
make('evil', 'evil', true); make('evilmid', 'evil', true); make('evilleaf', 'evilmid', false)
make('under', 'leaf', false) // signed by a certificate that may not sign others

const root = new Uint8Array(Buffer.from(pem('root'), 'base64'))
const IMAGE = `sha256:${'ab'.repeat(32)}`
const NOW = Math.floor(Date.now() / 1000)
const b64u = (x: unknown) => Buffer.from(JSON.stringify(x)).toString('base64url')
const claims = async (keys: ShownKeys, over: Record<string, unknown> = {}) => ({
  iss: ATTESTATION_ISSUER, iat: NOW, exp: NOW + 3600, eat_nonce: ['ff'.repeat(32), await roleKeysNonce(keys)], swname: 'CONFIDENTIAL_SPACE', secboot: true,
  dbgstat: 'disabled-since-boot', hwmodel: 'GCP_AMD_SEV', submods: { confidential_space: { support_attributes: ['LATEST', 'STABLE'] }, container: { image_digest: IMAGE } }, ...over,
})
function token(c: unknown, o: { chain?: string[]; signer?: string; header?: Record<string, unknown> } = {}) {
  const chain = o.chain ?? ['leaf', 'mid', 'root']
  const text = `${b64u({ alg: 'RS256', typ: 'JWT', x5c: chain.map(pem), ...o.header })}.${b64u(c)}`
  return `${text}.${createSign('sha256').update(text).sign(createPrivateKey(readFileSync(join(dir, `${o.signer ?? chain[0]}.key`)))).toString('base64url')}`
}
const A: ShownKeys = { role: 'a', hpke: 'AAAA' }, B: ShownKeys = { role: 'b', hpke: 'BBBB' }
const I: ShownKeys = { role: 'intake', hpke: 'CCCC', ohttp: 'OOOO', receipt: 'R2' }, V: ShownKeys = { role: 'v', hpke: 'DDDD', ohttp: 'PPPP' }
const manifest = async (a: string, v?: string) => ({
  body: {
    opensAt: new Date((NOW + 3600) * 1000).toISOString(),
    roles: {
      a: { hpke: A.hpke, attestation: a }, b: { hpke: B.hpke, attestation: token(await claims(B)) },
      intake: { hpke: I.hpke, ohttp: I.ohttp, receipts: ['R1', 'R2'], quorum: 1, attestation: token(await claims(I)) },
      ...(v ? { release: { hpke: V.hpke, ohttp: V.ohttp, attestation: v } } : {}),
    },
  },
})
const said = async (a: string) => (await checkStageAttestations(await manifest(a) as never, root))[0]!

test('every role\'s keys are tied to the image that made them', async () => {
  const out = await checkStageAttestations(await manifest(token(await claims(A)), token(await claims(V))) as never, root)
  assert.deepEqual(out, (['a', 'b', 'intake', 'v'] as const).map((role) => ({ role, image: IMAGE, problem: null })))
})

test('a token that expired long ago still shows what it said then', async () => {
  assert.equal((await said(token(await claims(A, { exp: NOW - 1 })))).problem, null)
})

test('what a dishonest publisher could try is refused', async () => {
  const c = await claims(A), good = token(c)
  const [h, , s] = good.split('.')
  const cases: [string, string, RegExp][] = [
    ['another role\'s token', token(await claims(B)), /over other keys/],
    ['other keys', token(await claims({ ...A, hpke: 'EEEE' })), /over other keys/],
    ['claims changed after signing', `${h}.${b64u({ ...c, iss: 'x' })}.${s}`, /signature is wrong/],
    ['a chain of their own', token(c, { chain: ['evilleaf', 'evilmid', 'evil'] }), /known root/],
    ['their chain with the real root put on the end', token(c, { chain: ['evilleaf', 'evilmid', 'root'] }), /not signed by the next/],
    ['the real chain, signed with another key', token(c, { signer: 'evilleaf' }), /signature is wrong/],
    ['a certificate made with a leaf\'s key', token(c, { chain: ['under', 'leaf', 'mid', 'root'] }), /may not sign others/],
    ['no certificates', token(c, { header: { x5c: undefined, kid: 'k' } }), /carries no certificates/],
    ['another algorithm', token(c, { header: { alg: 'none' } }), /not RS256/],
    ['certificates not yet valid when it was made', token(await claims(A, { iat: NOW - 86_400 * 3 })), /not valid when/],
    ['made after the stage opened', token(await claims(A, { iat: NOW + 7200 })), /after the stage opened/],
    ['another issuer', token(await claims(A, { iss: 'https://example.com' })), /is from https:\/\/example.com/],
    ['a machine someone could look into', token(await claims(A, { dbgstat: 'enabled' })), /not locked/],
    ['a debug system image', token(await claims(A, { submods: { confidential_space: { support_attributes: [] }, container: { image_digest: IMAGE } } })), /production system image/],
    ['ordinary memory', token(await claims(A, { hwmodel: 'GCP_SHIELDED_VM' })), /no encrypted memory/],
  ]
  for (const [name, t, why] of cases) {
    const r = await said(t)
    assert.match(r.problem ?? 'nothing wrong', why, name)
    assert.equal(r.image, null, name)
  }
})

test('a certificate cut short or with junk in it is refused, never a crash', async () => {
  const good = pem('leaf'), bytes = Buffer.from(good, 'base64'), c = await claims(A)
  for (const cut of [0, 1, 2, 3, 4, 40, 200, bytes.length - 1]) {
    const t = token(c, { header: { x5c: [bytes.subarray(0, cut).toString('base64'), pem('mid'), pem('root')] } })
    assert.notEqual((await said(t)).problem, null, `cut at ${cut}`)
  }
  for (let i = 0; i < bytes.length - 256; i += 7) {
    const b = Buffer.from(bytes); b[i]! ^= 0x41
    assert.notEqual((await said(token(c, { header: { x5c: [b.toString('base64'), pem('mid'), pem('root')] } }))).problem, null, `byte ${i}`)
  }
})
