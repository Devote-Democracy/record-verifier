import { concat } from '../bytes.ts'
import { TurboShake128 } from './keccak.ts'
import { ENCODED_SIZE, MODULUS, fromLeBytes, type F } from './field.ts'

/** XofTurboShake128 of draft-irtf-cfrg-vdaf-22 section 6.2.1, and the helpers of 6.2 and 6.2.3. */

export const SEED_SIZE = 32
/** The draft's VERSION constant (section 2): 18 in draft -22. */
export const VERSION = 18

const le = (n: number, size: number) => { const b = new Uint8Array(size); for (let i = 0; i < size; i++) b[i] = (n >>> (8 * i)) & 0xff; return b }

export class Xof {
  private readonly sponge: TurboShake128

  constructor(seed: Uint8Array, dst: Uint8Array, binder: Uint8Array) {
    if (seed.length > 255) throw new RangeError('seed too long')
    if (dst.length > 65535) throw new RangeError('dst too long')
    this.sponge = new TurboShake128(concat(le(dst.length, 2), dst, le(seed.length, 1), seed, binder), 1)
  }

  next(length: number): Uint8Array { return this.sponge.next(length) }

  /** Rejection-samples `length` field elements (the mask is a no-op for Field128). */
  nextVec(length: number): F[] {
    const out: F[] = []
    while (out.length < length) {
      const x = fromLeBytes(this.next(ENCODED_SIZE))
      if (x < MODULUS) out.push(x)
    }
    return out
  }

  static deriveSeed(seed: Uint8Array, dst: Uint8Array, binder: Uint8Array): Uint8Array {
    return new Xof(seed, dst, binder).next(SEED_SIZE)
  }

  static expandIntoVec(seed: Uint8Array, dst: Uint8Array, binder: Uint8Array, length: number): F[] {
    return new Xof(seed, dst, binder).nextVec(length)
  }
}

/** format_dst(algo_class, algo, usage): VERSION, class, algorithm id (4 bytes) and usage (2 bytes), big-endian. */
export function formatDst(algoClass: number, algo: number, usage: number): Uint8Array {
  return new Uint8Array([VERSION, algoClass, (algo >>> 24) & 0xff, (algo >>> 16) & 0xff, (algo >>> 8) & 0xff, algo & 0xff, (usage >>> 8) & 0xff, usage & 0xff])
}
