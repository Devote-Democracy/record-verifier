/**
 * TurboSHAKE128 (RFC 9861): Keccak-p[1600, 12 rounds] in a sponge of rate 168 bytes, with a domain
 * separation byte D in 0x01..0x7f. Lanes are kept as (low, high) 32-bit halves, so this runs the same in
 * Node and browsers without BigInt.
 */

// Round constants of the last 12 rounds of Keccak-f[1600] (rounds 12..23), as [low, high] halves.
const RC: number[] = [
  0x8000808b, 0x00000000, 0x0000008b, 0x80000000, 0x00008089, 0x80000000, 0x00008003, 0x80000000,
  0x00008002, 0x80000000, 0x00000080, 0x80000000, 0x0000800a, 0x00000000, 0x8000000a, 0x80000000,
  0x80008081, 0x80000000, 0x00008080, 0x80000000, 0x80000001, 0x00000000, 0x80008008, 0x80000000,
]

// rho offsets by lane index x + 5y
const RHO = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14]
// pi: lane (x, y) moves to (y, 2x + 3y)
const PI = Array.from({ length: 25 }, (_, i) => { const x = i % 5, y = (i / 5) | 0; return y + 5 * ((2 * x + 3 * y) % 5) })

function keccakP12(s: Uint32Array): void {
  const c = new Uint32Array(10)
  const b = new Uint32Array(50)
  for (let round = 0; round < 12; round++) {
    // theta
    for (let x = 0; x < 5; x++) {
      c[2 * x] = s[2 * x]! ^ s[2 * x + 10]! ^ s[2 * x + 20]! ^ s[2 * x + 30]! ^ s[2 * x + 40]!
      c[2 * x + 1] = s[2 * x + 1]! ^ s[2 * x + 11]! ^ s[2 * x + 21]! ^ s[2 * x + 31]! ^ s[2 * x + 41]!
    }
    for (let x = 0; x < 5; x++) {
      const l1 = c[2 * ((x + 1) % 5)]!, h1 = c[2 * ((x + 1) % 5) + 1]!
      const dl = c[2 * ((x + 4) % 5)]! ^ ((l1 << 1) | (h1 >>> 31))
      const dh = c[2 * ((x + 4) % 5) + 1]! ^ ((h1 << 1) | (l1 >>> 31))
      for (let y = 0; y < 25; y += 5) { s[2 * (x + y)] ^= dl; s[2 * (x + y) + 1] ^= dh }
    }
    // rho and pi
    for (let i = 0; i < 25; i++) {
      const lo = s[2 * i]!, hi = s[2 * i + 1]!, n = RHO[i]!, d = PI[i]!
      let rl: number, rh: number
      if (n === 0) { rl = lo; rh = hi }
      else if (n < 32) { rl = (lo << n) | (hi >>> (32 - n)); rh = (hi << n) | (lo >>> (32 - n)) }
      else if (n === 32) { rl = hi; rh = lo }
      else { const m = n - 32; rl = (hi << m) | (lo >>> (32 - m)); rh = (lo << m) | (hi >>> (32 - m)) }
      b[2 * d] = rl; b[2 * d + 1] = rh
    }
    // chi
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x++) {
        const i = x + y, i1 = ((x + 1) % 5) + y, i2 = ((x + 2) % 5) + y
        s[2 * i] = b[2 * i]! ^ (~b[2 * i1]! & b[2 * i2]!)
        s[2 * i + 1] = b[2 * i + 1]! ^ (~b[2 * i1 + 1]! & b[2 * i2 + 1]!)
      }
    }
    // iota
    s[0] ^= RC[2 * round]!
    s[1] ^= RC[2 * round + 1]!
  }
}

const RATE = 168

/** An absorb-then-squeeze TurboSHAKE128 instance: the whole message is absorbed at construction. */
export class TurboShake128 {
  private readonly state = new Uint32Array(50)
  private readonly block = new Uint8Array(RATE)
  private offset = RATE

  constructor(message: Uint8Array, domain: number) {
    if (!Number.isInteger(domain) || domain < 0x01 || domain > 0x7f) throw new RangeError('TurboSHAKE domain byte must be in 0x01..0x7f')
    const padded = new Uint8Array((Math.floor(message.length / RATE) + 1) * RATE)
    padded.set(message)
    padded[message.length] ^= domain
    padded[padded.length - 1] ^= 0x80
    for (let at = 0; at < padded.length; at += RATE) {
      for (let i = 0; i < RATE / 4; i++) {
        const j = at + 4 * i
        this.state[i] ^= padded[j]! | (padded[j + 1]! << 8) | (padded[j + 2]! << 16) | (padded[j + 3]! << 24)
      }
      keccakP12(this.state)
    }
    this.fill()
  }

  private fill(): void {
    for (let i = 0; i < RATE / 4; i++) {
      const w = this.state[i]!
      this.block[4 * i] = w; this.block[4 * i + 1] = w >>> 8; this.block[4 * i + 2] = w >>> 16; this.block[4 * i + 3] = w >>> 24
    }
    this.offset = 0
  }

  /** The next `length` bytes of output. */
  next(length: number): Uint8Array {
    const out = new Uint8Array(length)
    let at = 0
    while (at < length) {
      if (this.offset === RATE) { keccakP12(this.state); this.fill() }
      const take = Math.min(RATE - this.offset, length - at)
      out.set(this.block.subarray(this.offset, this.offset + take), at)
      this.offset += take
      at += take
    }
    return out
  }
}

/** TurboSHAKE128(M, D, L) of RFC 9861 section 2.1. */
export const turboShake128 = (message: Uint8Array, domain: number, length: number): Uint8Array => new TurboShake128(message, domain).next(length)
