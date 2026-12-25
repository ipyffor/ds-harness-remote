import { afterEach, beforeEach, expect, it } from 'vitest'
import { execFile, spawnSync } from 'node:child_process'
import { createRequire } from 'node:module'
import { promisify } from 'node:util'
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { acquireDataFileLock, dataFileLockPath } from '../src/data-file-lock.js'

const execFileAsync = promisify(execFile)
const lockModule = new URL('../src/data-file-lock.ts', import.meta.url).href
const tsxLoader = pathToFileURL(createRequire(import.meta.url).resolve('tsx')).href

let dir: string
let dataFile: string
let lockPath: string

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'data-file-lock-'))
  dataFile = join(dir, 'state.json')
  lockPath = dataFileLockPath(dataFile)
})
afterEach(() => { rmSync(dir, { recursive: true, force: true }) })

it('acquires, protects and releases a private ownership lock', () => {
  const lock = acquireDataFileLock(dataFile)
  expect(existsSync(lockPath)).toBe(true)
  expect(statSync(lockPath).mode & 0o777).toBe(0o600)
  expect(JSON.parse(readFileSync(lockPath, 'utf8'))).toMatchObject({ pid: process.pid })
  expect(() => acquireDataFileLock(dataFile)).toThrow(/live process/)
  lock.release()
  expect(existsSync(lockPath)).toBe(false)
  lock.release()
  const next = acquireDataFileLock(dataFile)
  next.release()
  expect(existsSync(lockPath)).toBe(false)
})

it('fails closed on empty or unreadable lock content without unlinking it', () => {
  for (const content of ['', 'not-json', '{"pid":"not-a-number"}']) {
    writeFileSync(lockPath, content, { mode: 0o600 })
    expect(() => acquireDataFileLock(dataFile)).toThrow(/unreadable/)
    expect(readFileSync(lockPath, 'utf8')).toBe(content)
  }
  const leftovers = readdirSync(dir).filter(name => name.endsWith('.tmp') || name.endsWith('.reclaim'))
  expect(leftovers).toEqual([])
  rmSync(lockPath)
  const lock = acquireDataFileLock(dataFile)
  lock.release()
  expect(existsSync(lockPath)).toBe(false)
})

it('reclaims a dead-owner lock but never unlinks another owner on release', () => {
  const first = acquireDataFileLock(dataFile)
  writeFileSync(lockPath, JSON.stringify({ pid: process.pid, token: 'someone-else' }), { mode: 0o600 })
  first.release()
  expect(existsSync(lockPath)).toBe(true)
  expect(JSON.parse(readFileSync(lockPath, 'utf8'))).toMatchObject({ token: 'someone-else' })
  rmSync(lockPath)

  const dead = spawnSync(process.execPath, ['-e', 'process.exit(0)'])
  expect(dead.pid).toBeTypeOf('number')
  writeFileSync(
    lockPath,
    JSON.stringify({ pid: dead.pid, token: 'stale-token', startedAt: new Date(0).toISOString() }),
    { mode: 0o600 },
  )
  const second = acquireDataFileLock(dataFile)
  const acquired = JSON.parse(readFileSync(lockPath, 'utf8')) as Record<string, unknown>
  expect(acquired).toMatchObject({ pid: process.pid })
  expect(acquired.token).not.toBe('stale-token')
  expect(typeof acquired.token).toBe('string')
  expect(typeof acquired.startedAt).toBe('string')
  second.release()
})

const contenderScript = `
const { acquireDataFileLock } = await import(process.env.LOCK_MODULE)
try {
  acquireDataFileLock(process.env.DATA_FILE)
  process.stdout.write('ACQUIRED\\n')
  // Hold the lock long enough for every sibling contender to observe it.
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2000)
} catch (error) {
  process.stdout.write('FAILED:' + (error instanceof Error ? error.message : String(error)) + '\\n')
}
`

async function raceAcquire(): Promise<string[]> {
  const results = await Promise.all(Array.from({ length: 4 }, () => execFileAsync(process.execPath, [
    '--import', tsxLoader, '--input-type=module', '-e', contenderScript,
  ], {
    env: { ...process.env, LOCK_MODULE: lockModule, DATA_FILE: dataFile },
  })))
  return results.map(result => result.stdout.trim().split('\n')[0] ?? '')
}

it('allows exactly one concurrent process to acquire a new lock', async () => {
  const results = await raceAcquire()
  expect(results.filter(line => line === 'ACQUIRED')).toHaveLength(1)
  expect(results.filter(line => line.startsWith('FAILED:'))).toHaveLength(3)
  expect(readdirSync(dir).filter(name => name.endsWith('.tmp') || name.endsWith('.reclaim'))).toEqual([])
}, 15_000)

it('allows exactly one concurrent process to reclaim a stale lock', async () => {
  const dead = spawnSync(process.execPath, ['-e', 'process.exit(0)'])
  expect(dead.pid).toBeTypeOf('number')
  writeFileSync(
    lockPath,
    JSON.stringify({ pid: dead.pid, token: 'stale-token', startedAt: new Date(0).toISOString() }),
    { mode: 0o600 },
  )
  const results = await raceAcquire()
  expect(results.filter(line => line === 'ACQUIRED')).toHaveLength(1)
  expect(results.filter(line => line.startsWith('FAILED:'))).toHaveLength(3)
  const lock = JSON.parse(readFileSync(lockPath, 'utf8')) as Record<string, unknown>
  expect(lock).toMatchObject({ pid: expect.any(Number) })
  expect(lock.token).not.toBe('stale-token')
  expect(readdirSync(dir).filter(name => name.endsWith('.tmp') || name.endsWith('.reclaim'))).toEqual([])
}, 15_000)
