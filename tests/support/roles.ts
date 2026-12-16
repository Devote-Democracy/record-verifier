// Shared by the tests: stand-ins for a bound-record stage's roles (SPEC.md 15.11).
import { toBase64Url } from '../../src/bytes.ts'

/** Three distinct X-Wing-sized public keys and an Intake receipt key, standing in for the roles'. */
export const testRoles = () => {
  const k = (n: number) => toBase64Url(new Uint8Array(1216).fill(n))
  return { a: { hpke: k(1) }, b: { hpke: k(2) }, intake: { hpke: k(3), ohttp: toBase64Url(new Uint8Array(1225).fill(4)), receipts: [toBase64Url(new Uint8Array(91).fill(5))], quorum: 1 } }
}
