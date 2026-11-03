/**
 * @devotedemocracy/record-verifier: check the Devote Public Record without trusting Devote.
 * See SPEC.md. Works in Node 22+ and modern browsers (WebCrypto, no Buffer).
 */
export { canonicalize, canonicalBytes } from './canonical.ts'
export { concat, toHex, fromHex, toBase64, fromBase64, toBase64Url, fromBase64Url, equalBytes } from './bytes.ts'
export { sha256, leafHash, nodeHash } from './hash.ts'
export { rootHash, inclusionProof, consistencyProof, verifyInclusion, verifyConsistency } from './merkle.ts'
export { parseVerifierKey, verifierKeyString, noteKeyId, parseNote, verifyNote, parseCheckpoint, verifyCheckpoint, ed25519Verify, anchorDigest, type Checkpoint, type Verifier, type SignedNote } from './note.ts'
export { commitment, ballotMessage, opensCommitment, signedPayload, verifySignedBody, type Commitments, type RevealedField, type FieldValue } from './commitment.ts'
export { validateEnvelope, entryBytes, entryLeafHash, parseEntry, type Envelope, type EntryType } from './envelope.ts'
export { checkDisclosure, type PublishedRow, type DisclosureViolation } from './disclosure.ts'
export { recountStage, type LoggedEntry, type StageRecount, type CountTable, type Issue } from './recount.ts'
export {
  BOUND_RECORD_SCHEME, MIN_SHARD_LEAVES, deriveChainKey, chainSlot, chainStart, ballotDigest, chainHead, sealView, openView, buildChainLeaf, dummyLeaf,
  shardOf, maxShardBits, chainShardPath, chainLeafHash, buildReceivedTree, verifyShard, auditReceivedTree, checkBoundRecord, checkReceivedStage, usesBoundRecord,
  type ReceivedBody, type ChainLeaf, type ChainShard, type BoundRecord, type ChainLink, type ChainView, type ReceivedBallot, type RecordVerdict, type RecordCheck,
} from './bound.ts'

export { readLog, httpFetcher, parseEntryBundle, buildEntryBundle, entryBundlePath, tileIndexPath, TILE_WIDTH, type Fetcher, type LogSnapshot } from './tiles.ts'

export const LOG_ORIGIN = 'record.devotedemocracy.com/log/v1'
