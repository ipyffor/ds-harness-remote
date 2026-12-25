import { randomUUID } from 'node:crypto'
import { chmodSync, linkSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'

export interface DataFileLock {
  readonly path: string
  release(): void
}

export function dataFileLockPath(dataFile: string): string {
  return `${dataFile}.lock`
}

interface LockRecord {
  pid: number
  token: string
  startedAt: string
}

type LockRead =
  | { kind: 'missing' }
  | { kind: 'unreadable' }
  | { kind: 'found'; record: LockRecord }

type GuardAttempt =
  | { kind: 'acquired'; token: string }
  | { kind: 'missing' }
  | { kind: 'busy' }
  | { kind: 'dead' }
  | { kind: 'unreadable' }

const READ_RETRIES = 4
const RETRY_DELAY_MS = 5
const ACQUIRE_ATTEMPTS = 200
const waitBuffer = new Int32Array(new SharedArrayBuffer(4))

function sleep(ms: number): void {
  Atomics.wait(waitBuffer, 0, 0, ms)
}

function parseLock(raw: string): LockRecord | undefined {
  try {
    const value = JSON.parse(raw) as unknown
    if (value === null || typeof value !== 'object') return undefined
    const record = value as Record<string, unknown>
    if (typeof record.pid !== 'number' || !Number.isSafeInteger(record.pid) || record.pid <= 0) return undefined
    return {
      pid: record.pid,
      token: typeof record.token === 'string' ? record.token : '',
      startedAt: typeof record.startedAt === 'string' ? record.startedAt : '',
    }
  } catch {
    return undefined
  }
}

function readLock(path: string): LockRead {
  let raw: string
  try {
    raw = readFileSync(path, 'utf8')
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'ENOENT' ? { kind: 'missing' } : { kind: 'unreadable' }
  }
  const record = parseLock(raw)
  return record === undefined ? { kind: 'unreadable' } : { kind: 'found', record }
}

/**
 * A lock is published with `link(2)`, so it is always complete. Still retry
 * briefly before failing closed: this also covers a legacy writer that has
 * created the path but not finished writing its content yet.
 */
function readLockStable(path: string): LockRead {
  let result = readLock(path)
  for (let attempt = 0; attempt < READ_RETRIES && result.kind === 'unreadable'; attempt++) {
    sleep(RETRY_DELAY_MS)
    result = readLock(path)
  }
  return result
}

function processAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'EPERM'
  }
}

function unreadableLockError(path: string): Error {
  return new Error(
    `Data file lock at ${path} is unreadable. Remove it only after confirming no server process is using the data file.`,
  )
}

function reclaimGuardError(path: string): Error {
  return new Error(
    `Data file lock reclaim guard at ${path} is stale or unreadable. Remove it only after confirming no server process is using the data file.`,
  )
}

function removeQuietly(path: string): void {
  try {
    unlinkSync(path)
  } catch {
    // The path is already gone, or another failure must not mask the acquire result.
  }
}

function createTemp(path: string, payload: string): string {
  const temp = `${path}.${process.pid}.${randomUUID()}.tmp`
  try {
    writeFileSync(temp, payload, { encoding: 'utf8', mode: 0o600, flag: 'wx' })
    chmodSync(temp, 0o600)
    return temp
  } catch (error) {
    removeQuietly(temp)
    throw error
  }
}

function releaseOwned(path: string, token: string): void {
  const current = readLock(path)
  if (current.kind === 'found' && current.record.token === token) removeQuietly(path)
}

function tryAcquireReclaimGuard(guardPath: string): GuardAttempt {
  const token = randomUUID()
  const payload = JSON.stringify({ pid: process.pid, token, startedAt: new Date().toISOString() })
  const temp = createTemp(guardPath, payload)
  try {
    try {
      linkSync(temp, guardPath)
      return { kind: 'acquired', token }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
      const current = readLockStable(guardPath)
      if (current.kind === 'missing') return { kind: 'missing' }
      if (current.kind === 'unreadable') return { kind: 'unreadable' }
      return processAlive(current.record.pid) ? { kind: 'busy' } : { kind: 'dead' }
    }
  } finally {
    removeQuietly(temp)
  }
}

/**
 * Acquire the single-writer lock for a server data file.
 *
 * Publication writes the complete JSON record to a same-directory temporary
 * file and hard-links it into place, so readers never observe a partial lock.
 * A live owner is exclusive. A dead owner's lock may be removed only while
 * holding the reclaim guard, which keeps two simultaneous reclaimers from
 * unlinking each other's newly published lock. Unreadable lock content is
 * never deleted automatically.
 */
export function acquireDataFileLock(dataFile: string): DataFileLock {
  const path = dataFileLockPath(dataFile)
  const guardPath = `${path}.reclaim`
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const token = randomUUID()
  const payload = JSON.stringify({ pid: process.pid, token, startedAt: new Date().toISOString() })
  const temp = createTemp(path, payload)
  try {
    for (let attempt = 0; attempt < ACQUIRE_ATTEMPTS; attempt++) {
      try {
        linkSync(temp, path)
        return {
          path,
          release: () => { releaseOwned(path, token) },
        }
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
      }

      const current = readLockStable(path)
      if (current.kind === 'missing') continue
      if (current.kind === 'unreadable') throw unreadableLockError(path)
      if (processAlive(current.record.pid)) {
        throw new Error(`Data file is locked by another live process (pid ${current.record.pid}).`)
      }

      const guard = tryAcquireReclaimGuard(guardPath)
      if (guard.kind === 'acquired') {
        try {
          const recheck = readLockStable(path)
          if (recheck.kind === 'missing') continue
          if (recheck.kind === 'unreadable') throw unreadableLockError(path)
          if (processAlive(recheck.record.pid)) {
            throw new Error(`Data file is locked by another live process (pid ${recheck.record.pid}).`)
          }
          try {
            unlinkSync(path)
          } catch (error) {
            if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
          }
        } finally {
          releaseOwned(guardPath, guard.token)
        }
        continue
      }
      if (guard.kind === 'missing') continue
      if (guard.kind === 'busy') {
        sleep(RETRY_DELAY_MS)
        continue
      }
      if (guard.kind === 'dead' || guard.kind === 'unreadable') throw reclaimGuardError(guardPath)
      throw new Error('Could not acquire the data file lock.')
    }
    throw new Error('Could not acquire the data file lock.')
  } finally {
    // For a successful linkSync the lock survives at `path`; this only removes
    // the temporary hard-link name (or a leftover from a failed attempt).
    removeQuietly(temp)
  }
}
