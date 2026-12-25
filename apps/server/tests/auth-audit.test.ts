import { afterEach, beforeEach, expect, it } from 'vitest'
import { once } from 'node:events'
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { randomUUID } from 'node:crypto'
import { generateKeyPair } from '../../../packages/crypto/src/index.js'
import { AuthAuditLog } from '../src/auth-audit.js'
import { createRemoteServer } from '../src/server.js'

const bootstrapAccount = 'owner@example.com'
const bootstrapPassword = 'local-test-password'
const inviteCode = 'invite-code-123456'
const account = 'user@example.com'
const oldPassword = 'audit-old-password-123'
const newPassword = 'audit-new-password-456'

let app: ReturnType<typeof createRemoteServer> | undefined
let dir: string
let base: string

beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'auth-audit-')) })
afterEach(async () => {
  if (app) { await app.close(); app = undefined }
  rmSync(dir, { recursive: true, force: true })
})

async function start(authAuditFile: string) {
  app = createRemoteServer({
    account: bootstrapAccount,
    password: bootstrapPassword,
    dataFile: join(dir, 'state.json'),
    publicUrl: 'http://localhost:8080',
    registrationCode: inviteCode,
    authAuditFile,
  })
  app.server.listen(0, '127.0.0.1')
  await once(app.server, 'listening')
  base = `http://127.0.0.1:${(app.server.address() as { port: number }).port}`
}

async function request(path: string, method = 'GET', body?: unknown, token?: string) {
  const response = await fetch(`${base}/api/v1${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
  return { status: response.status, data: await response.json() }
}

it('rotates JSONL audit files with fixed archives and 0600 permissions', async () => {
  const file = join(dir, 'events', 'auth-audit.jsonl')
  const log = new AuthAuditLog({ file, maxBytes: 1, maxArchives: 2, now: () => 1_700_000_000_000 })
  for (const name of ['one@example.com', 'two@example.com', 'three@example.com', 'four@example.com']) {
    await log.append({ event: 'login', outcome: 'success', account: name, reason: 'ok', clientAddress: '127.0.0.1', source: 'test' })
  }
  expect(readFileSync(file, 'utf8')).toContain('four@example.com')
  expect(readFileSync(`${file}.1`, 'utf8')).toContain('three@example.com')
  expect(readFileSync(`${file}.2`, 'utf8')).toContain('two@example.com')
  expect(existsSync(`${file}.3`)).toBe(false)
  expect(readFileSync(file, 'utf8').trim().split('\n')).toHaveLength(1)
  expect(statSync(file).mode & 0o777).toBe(0o600)
  expect(statSync(`${file}.1`).mode & 0o777).toBe(0o600)
  expect(statSync(`${file}.2`).mode & 0o777).toBe(0o600)
  const entry = JSON.parse(readFileSync(file, 'utf8').trim())
  expect(Object.keys(entry).sort()).toEqual(['account', 'clientAddress', 'event', 'outcome', 'reason', 'source', 'ts'])
  expect(entry.ts).toBe(new Date(1_700_000_000_000).toISOString())
})

it('keeps only the current file when no archives are allowed', async () => {
  const file = join(dir, 'zero-archives.jsonl')
  const log = new AuthAuditLog({ file, maxBytes: 1, maxArchives: 0 })
  await log.append({ event: 'login', outcome: 'success', account: 'one@example.com', reason: 'ok', clientAddress: '127.0.0.1', source: 'test' })
  await log.append({ event: 'login', outcome: 'success', account: 'two@example.com', reason: 'ok', clientAddress: '127.0.0.1', source: 'test' })
  expect(readFileSync(file, 'utf8')).toContain('two@example.com')
  expect(readFileSync(file, 'utf8')).not.toContain('one@example.com')
  expect(existsSync(`${file}.1`)).toBe(false)
})

it('tightens a pre-existing world-readable audit file before appending', async () => {
  const file = join(dir, 'pre-existing.jsonl')
  writeFileSync(file, 'old-entry\n', { mode: 0o644 })
  chmodSync(file, 0o644)
  const log = new AuthAuditLog({ file })
  await log.append({ event: 'login', outcome: 'success', account: 'one@example.com', reason: 'ok', clientAddress: '127.0.0.1', source: 'test' })
  expect(statSync(file).mode & 0o777).toBe(0o600)
  expect(readFileSync(file, 'utf8').trim().split('\n')).toHaveLength(2)
})

it('tightens rotated audit archives to 0600', async () => {
  const file = join(dir, 'rotated.jsonl')
  writeFileSync(file, 'old-entry\n', { mode: 0o644 })
  chmodSync(file, 0o644)
  writeFileSync(`${file}.1`, 'older-entry\n', { mode: 0o644 })
  chmodSync(`${file}.1`, 0o644)
  const log = new AuthAuditLog({ file, maxBytes: 10, maxArchives: 2 })
  await log.append({ event: 'login', outcome: 'success', account: 'one@example.com', reason: 'ok', clientAddress: '127.0.0.1', source: 'test' })
  expect(statSync(file).mode & 0o777).toBe(0o600)
  expect(statSync(`${file}.1`).mode & 0o777).toBe(0o600)
  expect(statSync(`${file}.2`).mode & 0o777).toBe(0o600)
  expect(readFileSync(`${file}.1`, 'utf8')).toBe('old-entry\n')
  expect(readFileSync(`${file}.2`, 'utf8')).toBe('older-entry\n')
})

it('refuses directories and symlinks without changing permissions or writing', async () => {
  const directory = join(dir, 'audit-directory')
  mkdirSync(directory)
  chmodSync(directory, 0o750)
  const directoryLog = new AuthAuditLog({ file: directory })
  await expect(directoryLog.append({
    event: 'login', outcome: 'success', account: 'one@example.com', reason: 'ok', clientAddress: '127.0.0.1', source: 'test',
  })).rejects.toThrow('not a regular file')
  expect(lstatSync(directory).isDirectory()).toBe(true)
  expect(lstatSync(directory).mode & 0o777).toBe(0o750)
  expect(readdirSync(directory)).toEqual([])

  const target = join(dir, 'audit-target')
  writeFileSync(target, 'sentinel\n', { mode: 0o644 })
  chmodSync(target, 0o644)
  const link = join(dir, 'audit-link')
  symlinkSync(target, link)
  const linkLog = new AuthAuditLog({ file: link })
  await expect(linkLog.append({
    event: 'login', outcome: 'success', account: 'one@example.com', reason: 'ok', clientAddress: '127.0.0.1', source: 'test',
  })).rejects.toThrow('not a regular file')
  expect(lstatSync(link).isSymbolicLink()).toBe(true)
  expect(readFileSync(target, 'utf8')).toBe('sentinel\n')
  expect(statSync(target).mode & 0o777).toBe(0o644)
})

it('refuses to rotate when an archive path is not a regular file', async () => {
  const file = join(dir, 'archive-directory.jsonl')
  writeFileSync(file, 'old-entry\n', { mode: 0o600 })
  const archive = `${file}.1`
  mkdirSync(archive)
  chmodSync(archive, 0o750)
  const log = new AuthAuditLog({ file, maxBytes: 1, maxArchives: 1 })
  await expect(log.append({
    event: 'login', outcome: 'success', account: 'one@example.com', reason: 'ok', clientAddress: '127.0.0.1', source: 'test',
  })).rejects.toThrow('not a regular file')
  expect(lstatSync(archive).isDirectory()).toBe(true)
  expect(lstatSync(archive).mode & 0o777).toBe(0o750)
  expect(readdirSync(archive)).toEqual([])
  expect(readFileSync(file, 'utf8')).toBe('old-entry\n')
})

it('records authentication outcomes without passwords, tokens, invite codes or request bodies', async () => {
  const auditFile = join(dir, 'auth-audit.jsonl')
  await start(auditFile)

  const registered = await request('/auth/register', 'POST', { account, password: oldPassword, inviteCode })
  expect(registered.status).toBe(201)
  const token = registered.data.token as string

  const unknown = await request('/auth/login', 'POST', { email: 'nobody@example.com', password: oldPassword })
  const wrong = await request('/auth/login', 'POST', { email: account, password: 'definitely-wrong-password' })
  expect(unknown.status).toBe(401)
  expect(wrong.status).toBe(401)
  expect(unknown.data.error.code).toBe('AUTH_INVALID')
  expect(wrong.data.error.code).toBe('AUTH_INVALID')

  const login = await request('/auth/login', 'POST', { email: account, password: oldPassword })
  expect(login.status).toBe(200)
  const loginToken = login.data.token as string
  expect((await request('/auth/logout', 'POST', {}, loginToken)).status).toBe(200)

  const keys = generateKeyPair()
  const deviceId = randomUUID()
  const device = await request('/devices/register', 'POST', {
    v: 1,
    device: {
      deviceId,
      identityKey: keys.publicKey,
      name: 'audit-device',
      role: 'client',
      platform: 'linux',
      clientVersion: '0.4.15',
    },
  }, token)
  expect(device.status).toBe(200)

  const failedChange = await request('/auth/change-password', 'POST', {
    currentPassword: 'wrong-current-password',
    newPassword,
  }, token)
  expect(failedChange.status).toBe(400)
  expect((await request('/auth/change-password', 'POST', { currentPassword: oldPassword, newPassword }, token)).status).toBe(200)

  const refresh = await request('/auth/refresh', 'POST', {
    deviceId,
    refreshToken: device.data.refreshToken,
  })
  expect(refresh.status).toBe(401)

  const source = readFileSync(auditFile, 'utf8')
  const entries = source.trim().split('\n').map(line => JSON.parse(line) as Record<string, unknown>)
  expect(entries).toMatchObject([
    { event: 'register', outcome: 'success', account, reason: 'ok', source: 'http' },
    { event: 'login', outcome: 'failure', account: 'nobody@example.com', reason: 'unknown_account' },
    { event: 'login', outcome: 'failure', account, reason: 'wrong_password' },
    { event: 'login', outcome: 'success', account, reason: 'ok' },
    { event: 'logout', outcome: 'success', account, reason: 'ok' },
    { event: 'change_password', outcome: 'failure', account, reason: 'wrong_password' },
    { event: 'change_password', outcome: 'success', account, reason: 'ok' },
    { event: 'refresh_failed', outcome: 'failure', account, reason: 'auth_invalid' },
  ])
  for (const entry of entries) {
    expect(Object.keys(entry).sort()).toEqual(['account', 'clientAddress', 'event', 'outcome', 'reason', 'source', 'ts'])
    expect(typeof entry.clientAddress).toBe('string')
    expect(entry.clientAddress).not.toBe('')
  }
  for (const value of [
    oldPassword,
    newPassword,
    inviteCode,
    'definitely-wrong-password',
    'wrong-current-password',
    token,
    loginToken,
    device.data.accessToken,
    device.data.refreshToken,
    'currentPassword',
    'newPassword',
    'refreshToken',
    'accessToken',
    'inviteCode',
  ]) {
    expect(source).not.toContain(value)
  }
  expect(statSync(auditFile).mode & 0o777).toBe(0o600)
})

it('does not fail authentication when the audit file cannot be written', async () => {
  const auditFile = join(dir, 'audit-directory')
  mkdirSync(auditFile)
  chmodSync(auditFile, 0o755)
  await start(auditFile)
  const login = await request('/auth/login', 'POST', { email: bootstrapAccount, password: bootstrapPassword })
  expect(login.status).toBe(200)
  expect(typeof login.data.token).toBe('string')
  expect(lstatSync(auditFile).isDirectory()).toBe(true)
  expect(statSync(auditFile).mode & 0o777).toBe(0o755)
  expect(readdirSync(auditFile)).toEqual([])
})
