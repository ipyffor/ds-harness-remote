import { appendFile, chmod, lstat, mkdir, rename, rm } from 'node:fs/promises'
import { dirname } from 'node:path'

export type AuthAuditEvent = 'register' | 'login' | 'logout' | 'change_password' | 'refresh_failed' | 'cli_reset_password' | 'online_reset_password'
export type AuthAuditOutcome = 'success' | 'failure'

export interface AuthAuditRecord {
  event: AuthAuditEvent
  outcome: AuthAuditOutcome
  account: string
  reason: string
  clientAddress: string
  source: string
}

export interface AuthAuditEntry extends AuthAuditRecord {
  ts: string
}

export interface AuthAuditOptions {
  file: string
  maxBytes?: number
  maxArchives?: number
  now?: () => number
}

export const AUTH_AUDIT_MAX_BYTES = 10 * 1024 * 1024
export const AUTH_AUDIT_MAX_ARCHIVES = 3

/** Append-only JSONL authentication audit trail with fixed-size rotation. */
export class AuthAuditLog {
  private readonly file: string
  private readonly maxBytes: number
  private readonly maxArchives: number
  private readonly now: () => number
  private queue: Promise<void> = Promise.resolve()

  constructor(options: AuthAuditOptions) {
    this.file = options.file
    this.maxBytes = options.maxBytes ?? AUTH_AUDIT_MAX_BYTES
    this.maxArchives = options.maxArchives ?? AUTH_AUDIT_MAX_ARCHIVES
    this.now = options.now ?? Date.now
    if (!this.file) throw new Error('Auth audit file path is required.')
    if (!Number.isSafeInteger(this.maxBytes) || this.maxBytes <= 0) throw new Error('Auth audit maxBytes must be a positive integer.')
    if (!Number.isSafeInteger(this.maxArchives) || this.maxArchives < 0) throw new Error('Auth audit maxArchives must be a non-negative integer.')
  }

  append(record: AuthAuditRecord): Promise<void> {
    const entry: AuthAuditEntry = {
      ts: new Date(this.now()).toISOString(),
      event: record.event,
      outcome: record.outcome,
      account: record.account,
      reason: record.reason,
      clientAddress: record.clientAddress,
      source: record.source,
    }
    const line = `${JSON.stringify(entry)}\n`
    const run = this.queue.then(() => this.write(line))
    this.queue = run.then(() => undefined, () => undefined)
    return run
  }

  private async write(line: string): Promise<void> {
    await mkdir(dirname(this.file), { recursive: true, mode: 0o700 })
    let size = 0
    const existingSize = await this.regularFileSize(this.file)
    if (existingSize !== undefined) {
      size = existingSize
      // Tighten a pre-existing file before appending to it; never write an
      // audit entry into a world-readable file.
      await chmod(this.file, 0o600)
    }
    if (size > 0 && size + Buffer.byteLength(line) > this.maxBytes) await this.rotate()
    await appendFile(this.file, line, { encoding: 'utf8', mode: 0o600 })
    await chmod(this.file, 0o600)
  }

  private async regularFileSize(path: string): Promise<number | undefined> {
    try {
      const info = await lstat(path)
      if (!info.isFile()) throw new Error('Auth audit path is not a regular file.')
      return info.size
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined
      throw error
    }
  }

  private async rotate(): Promise<void> {
    if (this.maxArchives === 0) {
      await rm(this.file, { force: true })
      return
    }
    const archive = (index: number) => `${this.file}.${index}`
    // Refuse to rename or chmod an archive path that is not a regular file;
    // chmod follows symlinks and would otherwise change another target.
    for (let index = 1; index <= this.maxArchives; index++) {
      await this.regularFileSize(archive(index))
    }
    await rm(archive(this.maxArchives), { force: true })
    for (let index = this.maxArchives - 1; index >= 1; index--) {
      try {
        await rename(archive(index), archive(index + 1))
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
      }
    }
    try {
      await rename(this.file, archive(1))
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
    }
    for (let index = 1; index <= this.maxArchives; index++) {
      try {
        await chmod(archive(index), 0o600)
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
      }
    }
  }
}
