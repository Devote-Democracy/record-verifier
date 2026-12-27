// app-builds-v1 (SPEC.md section 20): a stage's approved app builds, public changes to them, and the build a phone names.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { BUILDS_SCHEME, approvedBuilds, buildIndexOf, checkBuilds, checkBuildsField, validateEnvelope, type LoggedEntry } from '../src/index.ts'

const app = (platform: string, version: string, build: string) => ({ v: 1, type: 'appBuild', body: { platform, version, build, sha256: 'ab'.repeat(32) } })
const stage = (builds?: unknown, scheme: string | undefined = BUILDS_SCHEME) => ({ v: 1, type: 'manifest', schemes: scheme ? { builds: scheme } : {}, body: builds === undefined ? {} : { builds } })
const change = (manifest: number, add: number[], remove: number[], reason = 'a bad build') => ({ v: 1, type: 'builds', body: { scheme: BUILDS_SCHEME, manifest, add, remove, reason } })
const log = (...es: unknown[]) => es.map((envelope, index) => ({ index, envelope })) as LoggedEntry[]

test('a stage takes the builds its manifest lists, then public changes in log order, each for its own stage', () => {
  const l = log(app('ios', '1.0.0', '10'), app('android', '1.0.0', '10'), stage([0, 1]), stage([0]), app('ios', '1.0.1', '11'), change(2, [4], [0]), change(3, [4], []))
  assert.deepEqual([...approvedBuilds(l, 2)!].sort(), [1, 4])
  assert.deepEqual([...approvedBuilds(l, 3)!].sort(), [0, 4])
  assert.deepEqual([...approvedBuilds(l.slice(0, 5), 2)!].sort(), [0, 1], 'as the log stood before the change')
  assert.deepEqual(checkBuilds(l), [])
  assert.equal(approvedBuilds(log(stage(undefined, '')), 0), null, 'a stage without the scheme has no list')
  assert.equal(approvedBuilds(l, 0), null, 'not a manifest')
})

test('a phone finds its own build only by platform, version and build number, and only while it is approved', () => {
  const l = log(app('ios', '1.0.0', '10'), app('android', '1.0.0', '10'), app('ios', '1.0.0', '11'), stage([0, 1]), change(3, [], [0]))
  const at = (n: number) => approvedBuilds(l.slice(0, n), 3)!
  assert.equal(buildIndexOf(l, at(4), { platform: 'ios', version: '1.0.0', build: '10' }), 0)
  assert.equal(buildIndexOf(l, at(4), { platform: 'android', version: '1.0.0', build: '10' }), 1)
  assert.equal(buildIndexOf(l, at(4), { platform: 'ios', version: '1.0.0', build: '11' }), null, 'released, but not on the list')
  assert.equal(buildIndexOf(l, at(4), { platform: 'ios', version: '1.0.1', build: '10' }), null)
  assert.equal(buildIndexOf(l, at(5), { platform: 'ios', version: '1.0.0', build: '10' }), null, 'withdrawn')
})

test('anyone can see a list or a change that names something else', () => {
  const says = (l: LoggedEntry[], re: RegExp) => assert.ok(checkBuilds(l).some((p) => re.test(p.message)), JSON.stringify(checkBuilds(l)))
  const ok = [app('ios', '1', '1'), stage([0])]
  says(log(app('ledger', '1', '1'), stage([0])), /entry 0 is not an earlier appBuild of a phone app/)
  says(log(stage([1]), app('ios', '1', '1')), /entry 1 is not an earlier/)
  says(log(...ok, change(1, [3], []), app('ios', '1', '2')), /entry 3 is not an earlier/)
  says(log(...ok, change(0, [], [0])), /stage 0 has no list/)
  says(log(...ok, change(1, [], [])), /changes nothing/)
  says(log(...ok, change(1, [0], [])), /already on the list/)
  says(log(...ok, change(1, [0], [0])), /added and removed at once/)
  says(log(...ok, change(1, [], [5])), /was not on the list/)
})

test("the manifest's list: with its scheme only, in order, not empty; and the change entry validates", () => {
  const m = (builds: unknown, scheme?: string) => checkBuildsField(stage(builds, scheme) as never).length
  assert.equal(m([1, 2]), 0)
  assert.equal(checkBuildsField({ schemes: {}, body: {} }).length, 0)
  for (const bad of [undefined, [], [2, 1], [1, 1], [-1], ['1'], Array.from({ length: 33 }, (_, i) => i)]) assert.equal(m(bad), 1, JSON.stringify(bad))
  assert.equal(m([1], 'app-builds-v2'), 1)
  assert.equal(checkBuildsField({ schemes: {}, body: { builds: [1] } }).length, 1, 'a list without its scheme')
  assert.ok(validateEnvelope(change(2, [4], [0])).ok)
  assert.equal(validateEnvelope(change(2, [4], [0], '')).ok, false, 'a reason is required')
  assert.equal(validateEnvelope({ ...change(2, [4], []), body: { ...change(2, [4], []).body, refused: 3 } }).ok, false, 'no room for a count')
})
