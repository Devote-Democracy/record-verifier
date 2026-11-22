import {
  add, doubleEvaluations, extendValuesToPowerOf2, inv, mul, neg, nextPowerOf2, polyEval, polyEvalBatched, polyMul, pow, sub, zeros, type F,
} from './field.ts'

/**
 * The FLP of draft-irtf-cfrg-vdaf-22 section 7.3 for its one circuit Devote uses, Histogram (7.4.4), whose
 * only gadget is ParallelSum(Mul, chunk_length) (Appendix A.1, A.3). prove, query and decide follow
 * 7.3.3 to 7.3.5 and the shims of A.4 line by line.
 */

const wirePolyLen = (gadgetCalls: number) => nextPowerOf2(1 + gadgetCalls)
const gadgetPolyLen = (degree: number, wirePolyLength: number) => degree * (wirePolyLength - 1) + 1

const DEGREE = 2

export class HistogramFlp {
  readonly length: number
  readonly chunkLength: number
  readonly arity: number
  readonly calls: number
  readonly MEAS_LEN: number
  readonly OUTPUT_LEN: number
  readonly JOINT_RAND_LEN: number
  readonly PROVE_RAND_LEN: number
  readonly QUERY_RAND_LEN: number
  readonly PROOF_LEN: number
  readonly VERIFIER_LEN: number
  static readonly EVAL_OUTPUT_LEN = 2

  constructor(length: number, chunkLength: number) {
    if (!Number.isInteger(length) || length < 1) throw new RangeError('length must be a positive integer')
    if (!Number.isInteger(chunkLength) || chunkLength < 1) throw new RangeError('chunk_length must be a positive integer')
    this.length = length
    this.chunkLength = chunkLength
    this.arity = 2 * chunkLength
    this.calls = Math.ceil(length / chunkLength)
    this.MEAS_LEN = length
    this.OUTPUT_LEN = length
    this.JOINT_RAND_LEN = this.calls
    this.PROVE_RAND_LEN = this.arity
    this.QUERY_RAND_LEN = 1 + HistogramFlp.EVAL_OUTPUT_LEN
    this.PROOF_LEN = this.arity + gadgetPolyLen(DEGREE, wirePolyLen(this.calls))
    this.VERIFIER_LEN = 1 + this.arity + 1
  }

  encode(measurement: number): F[] {
    if (!Number.isInteger(measurement) || measurement < 0 || measurement >= this.length) throw new RangeError('measurement out of range')
    const encoded = zeros(this.length)
    encoded[measurement] = 1n
    return encoded
  }

  truncate(meas: F[]): F[] { return meas }

  decode(output: F[]): bigint[] { return output.slice() }

  /** ParallelSum(Mul, chunk_length).eval */
  private gadgetEval(inp: F[]): F {
    let out = 0n
    for (let i = 0; i < this.chunkLength; i++) out = add(out, mul(inp[2 * i]!, inp[2 * i + 1]!))
    return out
  }

  /** ParallelSum(Mul, chunk_length).eval_poly */
  private gadgetEvalPoly(inpPoly: F[][]): F[] {
    const outLen = nextPowerOf2(gadgetPolyLen(DEGREE, inpPoly[0]!.length))
    const outSum = zeros(outLen)
    for (let i = 0; i < this.chunkLength; i++) {
      const cur = polyMul(inpPoly[2 * i]!, inpPoly[2 * i + 1]!)
      for (let j = 0; j < outLen; j++) outSum[j] = add(outSum[j]!, cur[j]!)
    }
    return outSum
  }

  /** Histogram.eval, with every gadget call routed through `gadget` (the prove or query shim). */
  private eval(meas: F[], jointRand: F[], numShares: number, gadget: (inp: F[]) => F): F[] {
    if (meas.length !== this.MEAS_LEN) throw new RangeError('measurement has the wrong length')
    if (jointRand.length !== this.JOINT_RAND_LEN) throw new RangeError('joint randomness has the wrong length')
    let rangeCheck = 0n
    const sharesInv = inv(BigInt(numShares))
    for (let i = 0; i < this.calls; i++) {
      const r = jointRand[i]!
      let rPower = r
      const inputs: F[] = new Array(2 * this.chunkLength)
      for (let j = 0; j < this.chunkLength; j++) {
        const index = i * this.chunkLength + j
        const measElem = index < meas.length ? meas[index]! : 0n
        inputs[j * 2] = mul(rPower, measElem)
        inputs[j * 2 + 1] = sub(measElem, sharesInv)
        rPower = mul(rPower, r)
      }
      rangeCheck = add(rangeCheck, gadget(inputs))
    }
    let sumCheck = neg(sharesInv)
    for (const b of meas) sumCheck = add(sumCheck, b)
    return [rangeCheck, sumCheck]
  }

  prove(meas: F[], proveRand: F[], jointRand: F[]): F[] {
    if (proveRand.length !== this.PROVE_RAND_LEN) throw new RangeError('prover randomness has the wrong length')
    const p = wirePolyLen(this.calls)
    const wires = Array.from({ length: this.arity }, (_, j) => { const w = zeros(p); w[0] = proveRand[j]!; return w })
    let k = 0
    this.eval(meas, jointRand, 1, (inp) => {
      k++
      for (let j = 0; j < inp.length; j++) wires[j]![k] = inp[j]!
      return this.gadgetEval(inp)
    })
    const seeds = wires.map((w) => w[0]!)
    const gadgetPoly = this.gadgetEvalPoly(wires)
    return [...seeds, ...gadgetPoly.slice(0, gadgetPolyLen(DEGREE, p))]
  }

  query(meas: F[], proof: F[], queryRand: F[], jointRand: F[], numShares: number): F[] {
    if (proof.length !== this.PROOF_LEN) throw new RangeError('proof has the wrong length')
    if (queryRand.length !== this.QUERY_RAND_LEN) throw new RangeError('query randomness has the wrong length')
    const p = wirePolyLen(this.calls)
    const gpl = gadgetPolyLen(DEGREE, p)
    const seeds = proof.slice(0, this.arity)
    let poly = proof.slice(this.arity, this.arity + gpl)
    extendValuesToPowerOf2(poly, nextPowerOf2(gpl))
    const size = nextPowerOf2(gpl)
    while (poly.length < size) poly = doubleEvaluations(poly)
    const step = size / p
    const wires = seeds.map((s) => { const w = zeros(p); w[0] = s; return w })
    let k = 0
    const out = this.eval(meas, jointRand, numShares, (inp) => {
      k++
      for (let j = 0; j < inp.length; j++) wires[j]![k] = inp[j]!
      return poly[k * step]!
    })
    // EVAL_OUTPUT_LEN > 1: reduce the outputs with the first query randomness values.
    let v = 0n
    for (let i = 0; i < HistogramFlp.EVAL_OUTPUT_LEN; i++) v = add(v, mul(queryRand[i]!, out[i]!))
    const t = queryRand[HistogramFlp.EVAL_OUTPUT_LEN]!
    if (pow(t, BigInt(p)) === 1n) throw new Error('test point is a root of unity')
    const wireChecks = polyEvalBatched(wires, t)
    const gadgetCheck = polyEval(poly, t)
    return [v, ...wireChecks, gadgetCheck]
  }

  decide(verifier: F[]): boolean {
    if (verifier.length !== this.VERIFIER_LEN) throw new RangeError('verifier has the wrong length')
    if (verifier[0] !== 0n) return false
    const wireChecks = verifier.slice(1, 1 + this.arity)
    const gadgetCheck = verifier[1 + this.arity]!
    return this.gadgetEval(wireChecks) === gadgetCheck
  }
}
