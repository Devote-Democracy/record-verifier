/**
 * @devotedemocracy/record-verifier: check the Devote Public Record without trusting Devote.
 * See SPEC.md. Works in Node 22+ and modern browsers (WebCrypto, no Buffer).
 */
export { canonicalize, canonicalBytes } from './canonical.ts'
export { concat, toHex, fromHex, toBase64, fromBase64, toBase64Url, fromBase64Url, equalBytes } from './bytes.ts'
export { sha256, leafHash, nodeHash } from './hash.ts'
export { rootHash, inclusionProof, consistencyProof, verifyInclusion, verifyConsistency } from './merkle.ts'
export { parseVerifierKey, verifierKeyString, noteKeyId, parseNote, verifyNote, parseCheckpoint, verifyCheckpoint, ed25519Verify, anchorDigest, parseCosignatureKey, cosignatureTime, witnessedAt, type Checkpoint, type Verifier, type SignedNote } from './note.ts'
export { commitment, ballotMessage, opensCommitment, signedPayload, verifySignedBody, type Commitments, type RevealedField, type FieldValue } from './commitment.ts'
export { validateEnvelope, entryBytes, entryLeafHash, parseEntry, type Envelope, type EntryType } from './envelope.ts'
export { checkDisclosure, type PublishedRow, type DisclosureViolation } from './disclosure.ts'
export { recountStage, type LoggedEntry, type StageRecount, type CountTable, type Issue } from './recount.ts'
export {
  BOUND_RECORD_SCHEME, MIN_SHARD_LEAVES, deriveChainKey, chainSlot, chainStart, ballotDigest, chainHead, sealView, openView, buildChainLeaf, dummyLeaf,
  shardOf, maxShardBits, chainShardPath, chainLeafHash, buildReceivedTree, verifyShard, auditReceivedTree, checkBoundRecord, checkReceivedStage, usesBoundRecord,
  type ReceivedBody, type ChainLeaf, type ChainShard, type BoundRecord, type ChainLink, type ChainView, type ReceivedBallot, type RecordVerdict, type RecordCheck,
} from './bound.ts'

export {
  DELEGATION_SCHEME, STANCE_SCHEME, BOUND_RECORD_V2, TALLY_V2, MAX_FOLLOW, MAX_TOPICS, STANCE_LOCK_LEAD_HOURS, planKey, stanceLockAt, checkDelegationManifest,
  sameBillTopics, collectivePayload, stancePayload, keyIdOf, verifyP256, countingStances, stanceInForce, checkRule, ruleDigest, partSigPayload,
  FOLLOWS_SCHEME, FOLLOWS_FLOOR, FOLLOWS_SIGMA, followsBody, latestFollows,
  selectDelegation, deriveDelegChainKey, delegSlot, delegStart, partsDigest, delegHead, buildDelegLeaf, buildDelegTree, delegShardPath,
  checkDelegationRecord,
  type StanceKey, type CollectiveBody, type StanceBody, type FollowsBody, type Witnessed, type DelegStage, type StanceStage, type FollowEntry, type Rule, type SelectionStage,
  type PartRef, type DelegLink, type ReceivedInstruction, type DelegationRecord, type DelegationCheck,
} from './deleg.ts'
export { BALLOT_CHAIN, DELEG_CHAIN, type ChainNames } from './bound.ts'

export { readLog, readLogFrom, compareCopy, LogRewritten, httpFetcher, NotThere, parseEntryBundle, buildEntryBundle, entryBundlePath, tileIndexPath, TILE_WIDTH, type Fetcher, type LogSnapshot, type LogSource, type SourcedLog, type CopyComparison } from './tiles.ts'

export const LOG_ORIGIN = 'record.devotedemocracy.com/log/v1'

export {
  TALLY_SCHEME, TALLY_SCHEME_SHA256, TALLY_SCHEMES, isTallyScheme, UNSTATED, MAX_TABLE_CELLS, DEFAULT_MAX_WITHHELD_SHARE, tablePlanOf, disclosureOf, checkTablePlan, samePlan, tableLength, tableVdaf, measurementIndex,
  tableCtx, shareHash, shardBallot, castShares, checkHalf, recordShares, verifyKey, cselHash, sortSelected, verifierList, verifierListHash, parseVerifierList,
  finishRole, partTables, aggShareHash, groupPasses, publishTally, checkTallyBody, checkTallyStage,
  type TableFieldLevel, type TableSpec, type TablePlan, type DisclosureParams, type BallotValues, type TableShares, type HalfTable, type Selected, type RoleInit, type LeftOut, type CastStage, type TallyScheme,
  type Counts, type PublishedTable, type DisclosureReport, type TallyResult, type TallyReceipt, type TallyCommitments, type TallyBody,
} from './tally.ts'
export {
  halfInfo, ballotSigPayload, deviceIdOf, encodeHalf, parseHalf, halfTables, arriveA, arriveB, makeHalves,
  halfShareBytes, halfSize, padTo, unpad, padHalf,
  type HalfA, type HalfB, type TableHalfWire, type Arrival,
} from './halves.ts'
export { parseHalfA2, arriveA2, toHalfA2, makePartSet, type HalfA2, type HalfPart, type ArrivalA2 } from './parts.ts'
export {
  XWING_ENC_SIZE, AEAD_TAG_SIZE, INTAKE_INFO, DECOY_INFO, sealedHalfSize, blobSize, wireSize, encodeBlob, blobManifest, parseBlob,
  intakeReceiptPayload, blobHash, intakeKeyId, verifyIntakeReceipt, sealedReleaseSize,
  type SealedWire, type IntakeBlob, type IntakeReceipt,
} from './intake.ts'
export { Prio3Histogram, chunkLengthFor, PRIO3_HISTOGRAM_ID, PRIO3_HISTOGRAM_SHA256_ID, NONCE_SIZE, VERIFY_KEY_SIZE, type VerifyState } from './prio3/prio3.ts'
export { turboShake128 } from './prio3/keccak.ts'
export { Xof, type XofName } from './prio3/xof.ts'
export {
  CUTOFF_SCHEME, CUTOFF_WINDOW_SECONDS, CUTOFF_WINDOW_HOURS, cutoffHour, cutoffHoursBeforeLast, DRAND_QUICKNET, BITCOIN_DEPTH, closesAtSeconds, drandRoundAt, drandRoundTime, cutoffBeacon, cutoffSeconds,
  buildCutoff, checkCutoff, cutoffAtMs, type CutoffBody,
} from './cutoff.ts'
export {
  PROOF_DRAW_SCHEME, PROOF_DAYS, DRAW_DAYS, usesProofDraw, checkProofField, drawBeacon, drawScore, drawSize, drawnFrom, drawPool, leastDraw, buildDrawResult, checkDrawResult, receiptsOf,
  hasAllReceipts, checkDraws, type ProofRule, type DrawBody, type DrawResultBody, type ProofBody, type Pooled, type StageProof, type DrawChecks,
} from './draw.ts'
export { ATTESTATION_ISSUER, attestationClaims, checkRoleAttestation, checkStageAttestations, roleKeysNonce, shareCertificates, wholeAttestation, type AttestedRole, type ShownKeys } from './attested.ts'
export { witnessedTimes } from './witnessed.ts'
export { anchorChecker, publicChains, otsBlocks, readBitcoinHeader, type AnchorBody, type AnchorCheck, type AnchoredLog, type PublicChains } from './anchors.ts'
export { cutoffSourceFetcher, CutoffNotReady, DEFAULT_DRAND, DEFAULT_BITCOIN, DEFAULT_ETH_RPC, type CutoffSourceConfig, type CutoffSources } from './cutoff_sources.ts'
export { BOUND_SCHEMES, BOUND_SCHEMES_SHA256, DELEG_SCHEMES, DELEG_SCHEMES_SHA256, XWING_PUBLIC_KEY_SIZE, GB_LADDERS, checkBoundManifest, type RoleKey, type IntakeKeys, type ReleaseKeys, type StageRoles } from './manifest_bound.ts'
export {
  RELEASE_SCHEME, RELEASE_SEAL_SIZE, RELEASE_ANSWER_SIZE, RELEASE_MAX_DAYS, RELEASE_SEAL_DAYS, RELEASE_HOLD_MIN_DAYS, RELEASE_HOLD_MAX_DAYS, releaseClaim, heldClaim, releaseSealInfo, releaseId, encodeReleaseSeal, parseReleaseSeal,
  clampRelease, releasable, dayOf, dayMs, releaseRequest, parseReleaseRequest, releaseAnswer, parseReleaseAnswer, sealRecord, openRecord,
  type ReleaseSeal,
} from './release.ts'
export {
  BUILDS_SCHEME, MAX_STAGE_BUILDS, usesBuilds, checkBuildsField, approvedBuilds, buildIndexOf, checkBuilds, type BuildsBody, type AppBuildBody,
} from './builds.ts'
export { REGISTRY_HEAD_SCHEME, registryHeadPayload, registryHeadSigned, registryHeads, checkRegistryHeads, type RegistryHeadBody } from './registry.ts'
export {
  machineList, machineProblem, attestedImage, checkStageMachines, contractLogId, compareContract, publishedMachineList, VOTE_MACHINES, imageHex, MACHINE_ROLE_IDS, MACHINE_SELECTORS,
  type MachineRole, type MachineListing, type ContractComparison, type LogHead, type MachineListConfig, type MachineList,
} from './machines.ts'
export {
  planHash, disclosureHash, resultHash, headsHash, delegationHash, delegationFacts, journalBytes, expectedJournals, leftHash, checkSelection, earlyInstructions,
  type AggregationJournal, type DelegationFacts, type PublishJournal, type SelectionFacts, type SelectionJournal, type SelectionPoint,
} from './proofs.ts'
export { checkReceipts, type ReceiptChecks, type StageReceipts } from './receipts.ts'
export { stageProgress, type StageProgress } from './progress.ts'
