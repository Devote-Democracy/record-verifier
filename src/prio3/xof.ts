import { concat } from '../bytes.ts'
import { TurboShake128 } from './keccak.ts'
import { ENCODED_SIZE, MODULUS, fromLeBytes, type F } from './field.ts'
import { sha256Sync } from './sha256.ts'

/**
 * The extendable hashes a tally's Prio3 can use, both framed as draft-irtf-cfrg-vdaf-22 section 6.2 has it, and the helpers of
 * 6.2 and 6.2.3:
 * - `turboshake128`: the draft's own XofTurboShake128 (6.2.1);
 * - `sha256`: XofSha256, ours (SPEC.md 15.13), for a proof that has to recompute it.
 */
export type XofName = 'turboshake128' | 'sha256'

export const SEED_SIZE = 32
/** The draft's VERSION constant (section 2): 18 in draft -22. */
export const VERSION = 18

const le = (n: number, size: number) => { const b = new Uint8Array(size); for (let i = 0; i < size; i++) b[i] = (n >>> (8 * i)) & 0xff; return b }

const PAD = new Uint8Array(64)

/** root = SHA-256(64 zero bytes || message); the output is SHA-256(root || 0) || SHA-256(root || 1) || …, counters as 4 big-endian bytes. */
class Sha256Stream {
  private readonly input = new Uint8Array(36)
  private block = new Uint8Array(0)
  private counter = 0

  constructor(message: Uint8Array) { this.input.set(sha256Sync(concat(PAD, message))) }

  next(length: number): Uint8Array {
    const out = new Uint8Array(length)
    for (let at = 0; at < length;) {
      if (!this.block.length) {
        new DataView(this.input.buffer).setUint32(32, this.counter++)
        this.block = sha256Sync(this.input)
      }
      const n = Math.min(length - at, this.block.length)
      out.set(this.block.subarray(0, n), at)
      this.block = this.block.subarray(n)
      at += n
    }
    return out
  }
}

export class Xof {
  private readonly stream: { next(length: number): Uint8Array }

  constructor(name: XofName, seed: Uint8Array, dst: Uint8Array, binder: Uint8Array) {
    if (seed.length > 255) throw new RangeError('seed too long')
    if (dst.length > 65535) throw new RangeError('dst too long')
    const message = concat(le(dst.length, 2), dst, le(seed.length, 1), seed, binder)
    this.stream = name === 'sha256' ? new Sha256Stream(message) : new TurboShake128(message, 1)
  }

  next(length: number): Uint8Array { return this.stream.next(length) }

  /** Rejection-samples `length` field elements (the mask is a no-op for Field128). */
  nextVec(length: number): F[] {
    const out: F[] = []
    while (out.length < length) {
      const x = fromLeBytes(this.next(ENCODED_SIZE))
      if (x < MODULUS) out.push(x)
    }
    return out
  }

  static deriveSeed(name: XofName, seed: Uint8Array, dst: Uint8Array, binder: Uint8Array): Uint8Array {
    return new Xof(name, seed, dst, binder).next(SEED_SIZE)
  }

  static expandIntoVec(name: XofName, seed: Uint8Array, dst: Uint8Array, binder: Uint8Array, length: number): F[] {
    return new Xof(name, seed, dst, binder).nextVec(length)
  }
}

/** format_dst(algo_class, algo, usage): VERSION, class, algorithm id (4 bytes) and usage (2 bytes), big-endian. */
export function formatDst(algoClass: number, algo: number, usage: number): Uint8Array {
  return new Uint8Array([VERSION, algoClass, (algo >>> 24) & 0xff, (algo >>> 16) & 0xff, (algo >>> 8) & 0xff, algo & 0xff, (usage >>> 8) & 0xff, usage & 0xff])
}
