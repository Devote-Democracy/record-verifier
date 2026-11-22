// Prio3Histogram against the test vectors of draft-irtf-cfrg-vdaf-22 (tag draft-irtf-cfrg-vdaf-22 of
// github.com/cfrg/draft-irtf-cfrg-vdaf, test_vec/), byte for byte at every step, plus TurboSHAKE128
// against RFC 9861 and the draft's XofTurboShake128 vector.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { fromHex, toHex } from '../src/bytes.ts'
import { turboShake128 } from '../src/prio3/keccak.ts'
import { Xof } from '../src/prio3/xof.ts'
import { decodeVec, encodeVec } from '../src/prio3/field.ts'
import { Prio3Histogram, chunkLengthFor, type VerifyState } from '../src/prio3/prio3.ts'

const dir = new URL('./vectors/vdaf-22/', import.meta.url)
const load = (name: string) => JSON.parse(readFileSync(new URL(name, dir), 'utf8'))

test('TurboSHAKE128 matches RFC 9861', () => {
  assert.equal(toHex(turboShake128(new Uint8Array(0), 0x1f, 32)), '1e415f1c5983aff2169217277d17bb538cd945a397ddec541f1ce41af2c1b74c')
  assert.equal(toHex(turboShake128(new Uint8Array(0), 0x1f, 10032).slice(10000)), 'a3b9b0385900ce761f22aed548e754da10a5242d62e8c658e3f3a923a7555607')
  // ptn(n): the RFC's repeating 00..FA pattern
  const ptn = (n: number) => Uint8Array.from({ length: n }, (_, i) => i % 0xfb)
  assert.equal(toHex(turboShake128(ptn(1), 0x1f, 32)), '55cedd6f60af7bb29a4042ae832ef3f58db7299f893ebb9247247d856958daa9')
  assert.equal(toHex(turboShake128(ptn(17), 0x1f, 32)), '9c97d036a3bac819db70ede0ca554ec6e4c2a1a4ffbfd9ec269ca6a111161233')
  assert.equal(toHex(turboShake128(ptn(17 ** 3), 0x1f, 32)), 'd4976eb56bcf118520582b709f73e1d6853e001fdaf80e1b13e0d0599d5fb372')
  assert.equal(toHex(turboShake128(new Uint8Array([0xff, 0xff, 0xff]), 0x01, 32)), 'bf323f940494e88ee1c540fe660be8a0c93f43d15ec006998462fa994eed5dab')
  assert.equal(toHex(turboShake128(new Uint8Array([0xff]), 0x06, 32)), '8ec9c66465ed0d4a6c35d13506718d687a25cb05c74cca1e42501abd83874a67')
})

test('XofTurboShake128 matches the draft vector', () => {
  const v = load('XofTurboShake128.json')
  const seed = fromHex(v.seed), dst = fromHex(v.dst), binder = fromHex(v.binder)
  assert.equal(toHex(Xof.deriveSeed(seed, dst, binder)), v.derived_seed)
  assert.equal(toHex(encodeVec(Xof.expandIntoVec(seed, dst, binder, v.length))), v.expanded_vec_field128)
})

type Vector = {
  ctx: string; length: number; chunk_length: number; shares: number; verify_key: string; agg_result: number[] | null; agg_shares: string[]
  operations: { operation: string; aggregator_id?: number; report_index?: number; success: boolean }[]
  reports: { measurement: number | null; nonce: string; rand: string; public_share: string; input_shares: string[]; verifier_shares: string[][]; verifier_messages: string[]; out_shares: string[] }[]
}

for (const file of readdirSync(dir).filter((f) => f.startsWith('Prio3Histogram')).sort()) {
  test(`Prio3Histogram vector ${file}`, () => {
    const v: Vector = load(file)
    const vdaf = new Prio3Histogram(v.length, v.chunk_length, v.shares)
    const ctx = fromHex(v.ctx), vk = fromHex(v.verify_key)
    const states = new Map<string, VerifyState>()
    const outs = new Map<string, bigint[]>()
    const aggs: bigint[][] = Array.from({ length: v.shares }, () => vdaf.aggInit())
    let checked = 0
    for (const op of v.operations) {
      const r = v.reports[op.report_index ?? 0]!
      const run = () => {
        switch (op.operation) {
          case 'shard': {
            const s = vdaf.shard(ctx, r.measurement!, fromHex(r.nonce), fromHex(r.rand))
            assert.equal(toHex(s.publicShare), r.public_share)
            assert.deepEqual(s.inputShares.map(toHex), r.input_shares)
            return
          }
          case 'verify_init': {
            const id = op.aggregator_id!
            const { state, verifierShare } = vdaf.verifyInit(vk, ctx, id, fromHex(r.nonce), fromHex(r.public_share), fromHex(r.input_shares[id]!))
            assert.equal(toHex(verifierShare), r.verifier_shares[0]![id])
            states.set(`${op.report_index}/${id}`, state)
            return
          }
          case 'verifier_shares_to_message': {
            const msg = vdaf.verifierSharesToMessage(ctx, r.verifier_shares[0]!.map(fromHex))
            assert.equal(toHex(msg), r.verifier_messages[0])
            return
          }
          case 'verify_next': {
            const id = op.aggregator_id!
            const out = vdaf.verifyNext(states.get(`${op.report_index}/${id}`)!, fromHex(r.verifier_messages[0]!))
            assert.equal(toHex(encodeVec(out)), r.out_shares[id])
            outs.set(`${op.report_index}/${id}`, out)
            return
          }
          case 'aggregate': {
            const id = op.aggregator_id!
            for (const [key, out] of outs) if (key.endsWith(`/${id}`)) aggs[id] = vdaf.aggUpdate(aggs[id]!, out)
            assert.equal(toHex(vdaf.encodeAggShare(aggs[id]!)), v.agg_shares[id])
            return
          }
          case 'unshard': {
            assert.deepEqual(vdaf.unshard(v.agg_shares.map((h) => decodeVec(fromHex(h)))).map(Number), v.agg_result)
            return
          }
          default: throw new Error(`unknown operation ${op.operation}`)
        }
      }
      if (op.success) run()
      else assert.throws(run, `${op.operation} must fail`)
      checked++
    }
    assert.equal(checked, v.operations.length)
  })
}

test('chunk length: the ceiling of the square root', () => {
  assert.deepEqual([1, 2, 4, 5, 9, 10, 100, 1950].map(chunkLengthFor), [1, 2, 2, 3, 3, 4, 10, 45])
})

test('a two-aggregator round trip of a large table, and a tampered share fails', () => {
  const vdaf = new Prio3Histogram(3 * 651, chunkLengthFor(3 * 651))
  const ctx = new TextEncoder().encode('round trip')
  const vk = crypto.getRandomValues(new Uint8Array(32))
  const counts = new Array(3 * 651).fill(0)
  const aggs = [vdaf.aggInit(), vdaf.aggInit()]
  for (const m of [5, 5, 1952]) {
    const nonce = crypto.getRandomValues(new Uint8Array(16))
    const { publicShare, inputShares } = vdaf.shard(ctx, m, nonce, crypto.getRandomValues(new Uint8Array(vdaf.RAND_SIZE)))
    const a = vdaf.verifyInit(vk, ctx, 0, nonce, publicShare, inputShares[0]!)
    const b = vdaf.verifyInit(vk, ctx, 1, nonce, publicShare, inputShares[1]!)
    const msg = vdaf.verifierSharesToMessage(ctx, [a.verifierShare, b.verifierShare])
    aggs[0] = vdaf.aggUpdate(aggs[0]!, vdaf.verifyNext(a.state, msg))
    aggs[1] = vdaf.aggUpdate(aggs[1]!, vdaf.verifyNext(b.state, msg))
    counts[m]++
    // a share that encodes two votes fails the check
    const bad = inputShares[0]!.slice()
    bad[16 * ((m + 1) % (3 * 651))] ^= 1
    const a2 = vdaf.verifyInit(vk, ctx, 0, nonce, publicShare, bad)
    assert.throws(() => vdaf.verifyNext(a2.state, vdaf.verifierSharesToMessage(ctx, [a2.verifierShare, b.verifierShare])))
  }
  assert.deepEqual(vdaf.unshard(aggs).map(Number), counts)
})
