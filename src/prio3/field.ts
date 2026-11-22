/**
 * Field128 of draft-irtf-cfrg-vdaf-22 section 6.1: MODULUS = 2^66 * 4611686018427387897 + 1, elements
 * encoded as 16 little-endian bytes, generator 7^4611686018427387897 of order 2^66. Elements are bigints
 * in [0, MODULUS). Also the NTT (6.1.2) and the Lagrange-basis helpers (6.1.3.2).
 */

export const MODULUS = 2n ** 66n * 4611686018427387897n + 1n
export const ENCODED_SIZE = 16
const GEN_ORDER = 2n ** 66n

export type F = bigint

export const add = (a: F, b: F): F => { const s = a + b; return s >= MODULUS ? s - MODULUS : s }
export const sub = (a: F, b: F): F => { const s = a - b; return s < 0n ? s + MODULUS : s }
export const neg = (a: F): F => (a === 0n ? 0n : MODULUS - a)
export const mul = (a: F, b: F): F => (a * b) % MODULUS

export function pow(base: F, exp: bigint): F {
  let result = 1n
  let b = base % MODULUS
  let e = exp
  while (e > 0n) {
    if (e & 1n) result = (result * b) % MODULUS
    b = (b * b) % MODULUS
    e >>= 1n
  }
  return result
}

export function inv(a: F): F {
  if (a === 0n) throw new RangeError('inverse of zero')
  return pow(a, MODULUS - 2n)
}

/** Field(n) for an integer in (-MODULUS, MODULUS). */
export function fromInt(n: number | bigint): F {
  const v = BigInt(n)
  if (v <= -MODULUS || v >= MODULUS) throw new RangeError('integer out of field range')
  return v < 0n ? v + MODULUS : v
}

export const zeros = (length: number): F[] => new Array<F>(length).fill(0n)

export function vecAdd(left: F[], right: F[]): F[] {
  if (left.length !== right.length) throw new RangeError('mismatched vector sizes')
  return left.map((x, i) => add(x, right[i]!))
}

export function vecSub(left: F[], right: F[]): F[] {
  if (left.length !== right.length) throw new RangeError('mismatched vector sizes')
  return left.map((x, i) => sub(x, right[i]!))
}

export function encodeVec(vec: F[]): Uint8Array {
  const out = new Uint8Array(vec.length * ENCODED_SIZE)
  vec.forEach((x, i) => {
    let v = x
    for (let j = 0; j < ENCODED_SIZE; j++) { out[i * ENCODED_SIZE + j] = Number(v & 0xffn); v >>= 8n }
  })
  return out
}

/** Decodes a vector, refusing a length that isn't a whole number of elements or any value >= MODULUS. */
export function decodeVec(encoded: Uint8Array): F[] {
  if (encoded.length % ENCODED_SIZE !== 0) throw new RangeError('input length must be a multiple of the size of an encoded field element')
  const out: F[] = []
  for (let at = 0; at < encoded.length; at += ENCODED_SIZE) {
    const x = fromLeBytes(encoded.subarray(at, at + ENCODED_SIZE))
    if (x >= MODULUS) throw new RangeError('modulus overflow')
    out.push(x)
  }
  return out
}

export function fromLeBytes(bytes: Uint8Array): bigint {
  let x = 0n
  for (let j = bytes.length - 1; j >= 0; j--) x = (x << 8n) | BigInt(bytes[j]!)
  return x
}

// --- NTT (section 6.1.2) ---

const GENERATOR = pow(7n, 4611686018427387897n)

export const nextPowerOf2 = (n: number): number => { let p = 1; while (p < n) p *= 2; return p }
function assertPowerOf2(n: number): number {
  if (n < 1 || (n & (n - 1)) !== 0) throw new RangeError(`${n} is not a power of two`)
  return Math.log2(n)
}

const rootCache = new Map<number, F>()
/** The principal n-th root of unity, Wn = gen^(GEN_ORDER / n). */
export function nthRoot(n: number): F {
  assertPowerOf2(n)
  if (BigInt(n) > GEN_ORDER) throw new RangeError('root order too large')
  let w = rootCache.get(n)
  if (w === undefined) { w = pow(GENERATOR, GEN_ORDER / BigInt(n)); rootCache.set(n, w) }
  return w
}

const powersCache = new Map<number, F[]>()
export function nthRootPowers(n: number): F[] {
  let v = powersCache.get(n)
  if (!v) {
    const w = nthRoot(n)
    v = [1n]
    for (let i = 1; i < n; i++) v.push(mul(v[i - 1]!, w))
    powersCache.set(n, v)
  }
  return v
}

/** In-place iterative radix-2 transform: a[i] <- sum_j a[j] * w^(i*j), for n = a.length a power of two. */
function transform(a: F[], w: F): void {
  const n = a.length
  for (let i = 1, j = 0; i < n; i++) {
    let bit = n >> 1
    for (; j & bit; bit >>= 1) j ^= bit
    j ^= bit
    if (i < j) { const t = a[i]!; a[i] = a[j]!; a[j] = t }
  }
  for (let len = 2; len <= n; len <<= 1) {
    const wl = pow(w, BigInt(n / len))
    const half = len >> 1
    const tw: F[] = [1n]
    for (let k = 1; k < half; k++) tw.push(mul(tw[k - 1]!, wl))
    for (let i = 0; i < n; i += len) {
      for (let k = 0; k < half; k++) {
        const u = a[i + k]!
        const v = mul(a[i + k + half]!, tw[k]!)
        a[i + k] = add(u, v)
        a[i + k + half] = sub(u, v)
      }
    }
  }
}

/**
 * Field.ntt(p, n, set_s): evaluations of the polynomial with coefficients p at Wn^i, or at s * Wn^i with
 * s = W(2n) when setS.
 */
export function ntt(p: F[], n: number, setS = false): F[] {
  assertPowerOf2(n)
  if (p.length > n) throw new RangeError('polynomial longer than the transform')
  const a = zeros(n)
  for (let i = 0; i < p.length; i++) a[i] = p[i]!
  if (setS) {
    const s = nthRoot(2 * n)
    let si = 1n
    for (let i = 0; i < n; i++) { a[i] = mul(a[i]!, si); si = mul(si, s) }
  }
  transform(a, nthRoot(n))
  return a
}

/** Field.inv_ntt(v, n): the coefficients of the polynomial whose evaluations at Wn^i are v. */
export function invNtt(v: F[], n: number): F[] {
  assertPowerOf2(n)
  if (v.length !== n) throw new RangeError('evaluation count must equal the transform size')
  const a = v.slice()
  transform(a, inv(nthRoot(n)))
  const nInv = inv(BigInt(n))
  return a.map((x) => mul(x, nInv))
}

// --- Lagrange basis (section 6.1.3.2) ---

export function doubleEvaluations(p: F[]): F[] {
  const n = p.length
  assertPowerOf2(n)
  const odd = ntt(invNtt(p, n), n, true)
  const out: F[] = new Array(2 * n)
  for (let i = 0; i < n; i++) { out[2 * i] = p[i]!; out[2 * i + 1] = odd[i]! }
  return out
}

export function polyMul(p: F[], q: F[]): F[] {
  assertPowerOf2(p.length)
  if (p.length !== q.length) throw new RangeError('polynomials must have equal length')
  const p2 = doubleEvaluations(p)
  const q2 = doubleEvaluations(q)
  return p2.map((x, i) => mul(x, q2[i]!))
}

export function polyEvalBatched(polys: F[][], x: F): F[] {
  const n = polys[0]!.length
  if (polys.some((p) => p.length !== n)) throw new RangeError('polynomials must have equal length')
  assertPowerOf2(n)
  const nodes = nthRootPowers(n)
  let k = 1n
  const u = polys.map((p) => p[0]!)
  let d = sub(nodes[0]!, x)
  for (let i = 1; i < n; i++) {
    k = mul(k, d)
    d = sub(nodes[i]!, x)
    const t = mul(k, nodes[i]!)
    for (let j = 0; j < polys.length; j++) {
      u[j] = add(mul(u[j]!, d), mul(t, polys[j]![i]!))
    }
  }
  const factor = mul((n - 1) % 2 === 0 ? 1n : MODULUS - 1n, inv(BigInt(n)))
  return u.map((v) => mul(v, factor))
}

export const polyEval = (p: F[], x: F): F => polyEvalBatched([p], x)[0]!

/** Appends evaluations to p (in place) until it holds n of them, n a power of two. */
export function extendValuesToPowerOf2(p: F[], n: number): void {
  assertPowerOf2(n)
  if (p.length > n) throw new RangeError('too many evaluations')
  const x = nthRootPowers(n)
  const w = zeros(n)
  for (let i = 0; i < p.length; i++) {
    let prod = 1n
    for (let j = 0; j < p.length; j++) if (i !== j) prod = mul(prod, sub(x[i]!, x[j]!))
    w[i] = prod
  }
  for (let k = p.length; k < n; k++) {
    for (let i = 0; i < k; i++) w[i] = mul(w[i]!, sub(x[i]!, x[k]!))
    let yNum = 0n
    let yDen = 1n
    for (let i = 0; i < p.length; i++) {
      yNum = add(mul(yNum, w[i]!), mul(yDen, p[i]!))
      yDen = mul(yDen, w[i]!)
    }
    let prod = 1n
    for (let j = 0; j < k; j++) prod = mul(prod, sub(x[k]!, x[j]!))
    w[k] = prod
    p.push(neg(mul(mul(w[k]!, yNum), inv(yDen))))
  }
}
