/**
 * SHA-256 (FIPS 180-4), synchronous: the ballot check hashes thousands of short inputs in a row, which WebCrypto's promises can't
 * serve. Everything else in this package hashes with WebCrypto.
 */

const K = new Uint32Array(64)
const INITIAL = new Uint32Array(8)
{
  // the first 32 bits of the fractional parts of the cube roots (K) and square roots (INITIAL) of the first primes
  const root = (n: bigint, k: bigint) => { // floor((n * 2^(32k))^(1/k)), whose low 32 bits are the wanted ones
    const x = n << (32n * k)
    let lo = 0n, hi = 1n << 40n
    while (lo < hi) { const m = (lo + hi + 1n) >> 1n; if (m ** k <= x) lo = m; else hi = m - 1n }
    return Number(lo & 0xffffffffn)
  }
  for (let n = 2, i = 0; i < 64; n++) {
    let prime = true
    for (let d = 2; d * d <= n; d++) if (n % d === 0) { prime = false; break }
    if (!prime) continue
    if (i < 8) INITIAL[i] = root(BigInt(n), 2n)
    K[i++] = root(BigInt(n), 3n)
  }
}

const W = new Uint32Array(64)
const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n))

/** The compression function: folds the 64 bytes of `data` at `at` into `state`. */
function compress(state: Uint32Array, data: Uint8Array, at: number): void {
  for (let i = 0; i < 16; i++, at += 4) W[i] = (data[at]! << 24) | (data[at + 1]! << 16) | (data[at + 2]! << 8) | data[at + 3]!
  for (let i = 16; i < 64; i++) {
    const x = W[i - 15]!, y = W[i - 2]!
    W[i] = W[i - 16]! + (rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3)) + W[i - 7]! + (rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10))
  }
  let a = state[0]!, b = state[1]!, c = state[2]!, d = state[3]!, e = state[4]!, f = state[5]!, g = state[6]!, h = state[7]!
  for (let i = 0; i < 64; i++) {
    const t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i]! + W[i]!) | 0
    const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0
    h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0
  }
  state[0]! += a; state[1]! += b; state[2]! += c; state[3]! += d; state[4]! += e; state[5]! += f; state[6]! += g; state[7]! += h
}

export function sha256Sync(data: Uint8Array): Uint8Array {
  const state = INITIAL.slice()
  const whole = data.length - (data.length % 64)
  for (let at = 0; at < whole; at += 64) compress(state, data, at)
  const left = data.length - whole
  const last = new Uint8Array(left < 56 ? 64 : 128)
  last.set(data.subarray(whole))
  last[left] = 0x80
  const bits = new DataView(last.buffer)
  bits.setUint32(last.length - 8, Math.floor(data.length / 0x20000000))
  bits.setUint32(last.length - 4, (data.length << 3) >>> 0)
  for (let at = 0; at < last.length; at += 64) compress(state, last, at)
  const out = new Uint8Array(32)
  const view = new DataView(out.buffer)
  state.forEach((w, i) => view.setUint32(4 * i, w))
  return out
}
