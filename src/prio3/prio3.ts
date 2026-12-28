import { concat, equalBytes } from '../bytes.ts'
import { ENCODED_SIZE, decodeVec, encodeVec, vecAdd, vecSub, zeros, type F } from './field.ts'
import { HistogramFlp } from './flp.ts'
import { SEED_SIZE, Xof, formatDst, type XofName } from './xof.ts'

/**
 * Prio3Histogram of draft-irtf-cfrg-vdaf-22 (sections 7.2 and 7.4.4): Field128, XofTurboShake128, one
 * proof, joint randomness. Sharding, verification, aggregation and unsharding follow 7.2.1 to 7.2.5, and
 * every message is encoded as in 7.2.7. Aggregator 0 is the Leader (full vectors), the others Helpers
 * (one seed each).
 *
 * With `xof = 'sha256'` every hash is XofSha256 (SPEC.md 15.13) and the algorithm id is one of the draft's private ones; nothing
 * else differs.
 */

export const PRIO3_HISTOGRAM_ID = 0x00000004
export const PRIO3_HISTOGRAM_SHA256_ID = 0xffff0004
export const NONCE_SIZE = 16
export const VERIFY_KEY_SIZE = SEED_SIZE
const PROOFS = 1

const USAGE_MEAS_SHARE = 1
const USAGE_PROOF_SHARE = 2
const USAGE_JOINT_RANDOMNESS = 3
const USAGE_PROVE_RANDOMNESS = 4
const USAGE_QUERY_RANDOMNESS = 5
const USAGE_JOINT_RAND_SEED = 6
const USAGE_JOINT_RAND_PART = 7

const byte = (n: number) => new Uint8Array([n])

/** What an aggregator keeps between verify_init and verify_next. */
export type VerifyState = { outShare: F[]; correctedJointRandSeed: Uint8Array }

export class Prio3Histogram {
  readonly flp: HistogramFlp
  readonly shares: number
  readonly xof: XofName
  readonly RAND_SIZE: number

  constructor(length: number, chunkLength: number, shares = 2, xof: XofName = 'turboshake128') {
    if (!Number.isInteger(shares) || shares < 2 || shares > 255) throw new RangeError('SHARES must be in [2, 256)')
    this.flp = new HistogramFlp(length, chunkLength)
    this.shares = shares
    this.xof = xof
    this.RAND_SIZE = 2 * SEED_SIZE * shares
  }

  /** Byte lengths of the encoded messages of section 7.2.7. */
  get sizes() {
    const f = this.flp
    return {
      publicShare: SEED_SIZE * this.shares,
      leaderShare: ENCODED_SIZE * (f.MEAS_LEN + f.PROOF_LEN * PROOFS) + SEED_SIZE,
      helperShare: 2 * SEED_SIZE,
      verifierShare: ENCODED_SIZE * f.VERIFIER_LEN * PROOFS + SEED_SIZE,
      verifierMessage: SEED_SIZE,
      aggShare: ENCODED_SIZE * f.OUTPUT_LEN,
    }
  }

  private dst(usage: number, ctx: Uint8Array): Uint8Array {
    return concat(formatDst(0, this.xof === 'sha256' ? PRIO3_HISTOGRAM_SHA256_ID : PRIO3_HISTOGRAM_ID, usage), ctx)
  }

  private helperMeasShare(ctx: Uint8Array, aggId: number, share: Uint8Array): F[] {
    return Xof.expandIntoVec(this.xof, share, this.dst(USAGE_MEAS_SHARE, ctx), byte(aggId), this.flp.MEAS_LEN)
  }

  private helperProofsShare(ctx: Uint8Array, aggId: number, share: Uint8Array): F[] {
    return Xof.expandIntoVec(this.xof, share, this.dst(USAGE_PROOF_SHARE, ctx), concat(byte(PROOFS), byte(aggId)), this.flp.PROOF_LEN * PROOFS)
  }

  private proveRands(ctx: Uint8Array, proveSeed: Uint8Array): F[] {
    return Xof.expandIntoVec(this.xof, proveSeed, this.dst(USAGE_PROVE_RANDOMNESS, ctx), byte(PROOFS), this.flp.PROVE_RAND_LEN * PROOFS)
  }

  private queryRands(verifyKey: Uint8Array, ctx: Uint8Array, nonce: Uint8Array): F[] {
    return Xof.expandIntoVec(this.xof, verifyKey, this.dst(USAGE_QUERY_RANDOMNESS, ctx), concat(byte(PROOFS), nonce), this.flp.QUERY_RAND_LEN * PROOFS)
  }

  private jointRandPart(ctx: Uint8Array, aggId: number, blind: Uint8Array, measShare: F[], nonce: Uint8Array): Uint8Array {
    return Xof.deriveSeed(this.xof, blind, this.dst(USAGE_JOINT_RAND_PART, ctx), concat(byte(aggId), nonce, encodeVec(measShare)))
  }

  /** joint_rand_seed (7.2.6): the seed every aggregator's joint randomness comes from. */
  jointRandSeed(ctx: Uint8Array, parts: Uint8Array[]): Uint8Array {
    return Xof.deriveSeed(this.xof, new Uint8Array(SEED_SIZE), this.dst(USAGE_JOINT_RAND_SEED, ctx), concat(...parts))
  }

  private jointRands(ctx: Uint8Array, seed: Uint8Array): F[] {
    return Xof.expandIntoVec(this.xof, seed, this.dst(USAGE_JOINT_RANDOMNESS, ctx), byte(PROOFS), this.flp.JOINT_RAND_LEN * PROOFS)
  }

  /**
   * shard (7.2.1, with joint randomness 7.2.1.2): deterministic in (ctx, measurement, nonce, rand).
   * Returns the encoded public share and one encoded input share per aggregator.
   */
  shard(ctx: Uint8Array, measurement: number, nonce: Uint8Array, rand: Uint8Array): { publicShare: Uint8Array; inputShares: Uint8Array[] } {
    if (nonce.length !== NONCE_SIZE) throw new RangeError('incorrect nonce size')
    if (rand.length !== this.RAND_SIZE) throw new RangeError('incorrect size of random bytes argument')
    const seeds: Uint8Array[] = []
    for (let i = 0; i < this.RAND_SIZE; i += SEED_SIZE) seeds.push(rand.slice(i, i + SEED_SIZE))
    const meas = this.flp.encode(measurement)
    const helperSeeds = seeds.slice(0, (this.shares - 1) * 2)
    const helperShares = helperSeeds.filter((_, i) => i % 2 === 0)
    const helperBlinds = helperSeeds.filter((_, i) => i % 2 === 1)
    const leaderBlind = seeds[(this.shares - 1) * 2]!
    const proveSeed = seeds[(this.shares - 1) * 2 + 1]!

    let leaderMeasShare = meas
    const parts: Uint8Array[] = []
    for (let j = 0; j < this.shares - 1; j++) {
      const helperMeasShare = this.helperMeasShare(ctx, j + 1, helperShares[j]!)
      leaderMeasShare = vecSub(leaderMeasShare, helperMeasShare)
      parts.push(this.jointRandPart(ctx, j + 1, helperBlinds[j]!, helperMeasShare, nonce))
    }
    parts.unshift(this.jointRandPart(ctx, 0, leaderBlind, leaderMeasShare, nonce))

    const proveRands = this.proveRands(ctx, proveSeed)
    const jointRands = this.jointRands(ctx, this.jointRandSeed(ctx, parts))
    let leaderProofsShare = this.flp.prove(meas, proveRands.slice(0, this.flp.PROVE_RAND_LEN), jointRands.slice(0, this.flp.JOINT_RAND_LEN))
    for (let j = 0; j < this.shares - 1; j++) leaderProofsShare = vecSub(leaderProofsShare, this.helperProofsShare(ctx, j + 1, helperShares[j]!))

    const inputShares = [concat(encodeVec(leaderMeasShare), encodeVec(leaderProofsShare), leaderBlind)]
    for (let j = 0; j < this.shares - 1; j++) inputShares.push(concat(helperShares[j]!, helperBlinds[j]!))
    return { publicShare: concat(...parts), inputShares }
  }

  /** Splits an encoded public share into its joint randomness parts. */
  decodePublicShare(publicShare: Uint8Array): Uint8Array[] {
    if (publicShare.length !== SEED_SIZE * this.shares) throw new RangeError('public share has the wrong length')
    return Array.from({ length: this.shares }, (_, i) => publicShare.slice(i * SEED_SIZE, (i + 1) * SEED_SIZE))
  }

  /** expand_input_share (7.2.6) from the encoded input share of 7.2.7.2. Throws on a malformed share. */
  private expandInputShare(ctx: Uint8Array, aggId: number, inputShare: Uint8Array): { measShare: F[]; proofsShare: F[]; blind: Uint8Array } {
    const s = this.sizes
    if (aggId === 0) {
      if (inputShare.length !== s.leaderShare) throw new RangeError('leader input share has the wrong length')
      const measBytes = ENCODED_SIZE * this.flp.MEAS_LEN
      const proofBytes = ENCODED_SIZE * this.flp.PROOF_LEN * PROOFS
      return {
        measShare: decodeVec(inputShare.subarray(0, measBytes)),
        proofsShare: decodeVec(inputShare.subarray(measBytes, measBytes + proofBytes)),
        blind: inputShare.slice(measBytes + proofBytes),
      }
    }
    if (inputShare.length !== s.helperShare) throw new RangeError('helper input share has the wrong length')
    const share = inputShare.subarray(0, SEED_SIZE)
    return { measShare: this.helperMeasShare(ctx, aggId, share), proofsShare: this.helperProofsShare(ctx, aggId, share), blind: inputShare.slice(SEED_SIZE) }
  }

  /** verify_init (7.2.2). Returns the state to keep and the encoded verifier share to send. */
  verifyInit(verifyKey: Uint8Array, ctx: Uint8Array, aggId: number, nonce: Uint8Array, publicShare: Uint8Array, inputShare: Uint8Array): { state: VerifyState; verifierShare: Uint8Array } {
    if (verifyKey.length !== VERIFY_KEY_SIZE) throw new RangeError('verify key has the wrong length')
    if (nonce.length !== NONCE_SIZE) throw new RangeError('incorrect nonce size')
    if (!Number.isInteger(aggId) || aggId < 0 || aggId >= this.shares) throw new RangeError('aggregator id out of range')
    const parts = this.decodePublicShare(publicShare)
    const { measShare, proofsShare, blind } = this.expandInputShare(ctx, aggId, inputShare)
    const outShare = this.flp.truncate(measShare)
    const part = this.jointRandPart(ctx, aggId, blind, measShare, nonce)
    parts[aggId] = part
    const corrected = this.jointRandSeed(ctx, parts)
    const jointRand = this.jointRands(ctx, corrected)
    const queryRand = this.queryRands(verifyKey, ctx, nonce)
    const verifiersShare = this.flp.query(measShare, proofsShare.slice(0, this.flp.PROOF_LEN), queryRand.slice(0, this.flp.QUERY_RAND_LEN), jointRand.slice(0, this.flp.JOINT_RAND_LEN), this.shares)
    return { state: { outShare, correctedJointRandSeed: corrected }, verifierShare: concat(encodeVec(verifiersShare), part) }
  }

  /** verifier_shares_to_message (7.2.2): throws if the proof check fails; else the encoded verifier message. */
  verifierSharesToMessage(ctx: Uint8Array, verifierShares: Uint8Array[]): Uint8Array {
    if (verifierShares.length !== this.shares) throw new RangeError('one verifier share per aggregator is needed')
    const vBytes = ENCODED_SIZE * this.flp.VERIFIER_LEN * PROOFS
    let verifiers = zeros(this.flp.VERIFIER_LEN * PROOFS)
    const parts: Uint8Array[] = []
    for (const share of verifierShares) {
      if (share.length !== this.sizes.verifierShare) throw new RangeError('verifier share has the wrong length')
      verifiers = vecAdd(verifiers, decodeVec(share.subarray(0, vBytes)))
      parts.push(share.slice(vBytes))
    }
    if (!this.flp.decide(verifiers)) throw new Error('proof verifier check failed')
    return this.jointRandSeed(ctx, parts)
  }

  /** verify_next (7.2.2): the output share, or throws if the joint randomness check fails. */
  verifyNext(state: VerifyState, verifierMessage: Uint8Array): F[] {
    if (!equalBytes(verifierMessage, state.correctedJointRandSeed)) throw new Error('joint randomness check failed')
    return state.outShare
  }

  /**
   * Whether every aggregator's verify_next would accept, from public data only: the proof check passes on all
   * the verifier shares, and each aggregator's corrected joint randomness seed (the public share with its own
   * part replaced by the part in its verifier share) equals the verifier message. Any party computes the same.
   */
  allAccept(ctx: Uint8Array, publicShare: Uint8Array, verifierShares: Uint8Array[]): boolean {
    let message: Uint8Array
    try { message = this.verifierSharesToMessage(ctx, verifierShares) } catch { return false }
    const parts = this.decodePublicShare(publicShare)
    const n = this.sizes.verifierShare
    return verifierShares.every((s, j) => {
      const corrected = [...parts]
      corrected[j] = s.slice(n - SEED_SIZE)
      return equalBytes(this.jointRandSeed(ctx, corrected), message)
    })
  }

  aggInit(): F[] { return zeros(this.flp.OUTPUT_LEN) }
  aggUpdate(aggShare: F[], outShare: F[]): F[] { return vecAdd(aggShare, outShare) }
  merge(aggShares: F[][]): F[] { return aggShares.reduce((a, s) => vecAdd(a, s), this.aggInit()) }
  /** unshard (7.2.5): the count per bucket. */
  unshard(aggShares: F[][]): bigint[] { return this.flp.decode(this.merge(aggShares)) }

  encodeAggShare(aggShare: F[]): Uint8Array { return encodeVec(aggShare) }
  decodeAggShare(bytes: Uint8Array): F[] {
    if (bytes.length !== this.sizes.aggShare) throw new RangeError('aggregate share has the wrong length')
    return decodeVec(bytes)
  }
}

/** The chunk length Devote pins for a histogram of `length` buckets: the integer ceiling of its square root. */
export function chunkLengthFor(length: number): number {
  if (!Number.isInteger(length) || length < 1) throw new RangeError('length must be a positive integer')
  let c = Math.floor(Math.sqrt(length))
  while (c * c < length) c++
  while (c > 1 && (c - 1) * (c - 1) >= length) c--
  return c
}
