import { afterEach, beforeEach, expect, it } from 'vitest'
import { once } from 'node:events'
import {
  chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync,
} from 'node:fs'
import { createConnection } from 'node:net'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import { randomUUID } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { generateKeyPair } from '../../../packages/crypto/src/index.js'
import { runResetPassword, type ResetPasswordIO } from '../src/cli/reset-password.js'
import {
  requestControlReset,
  resolveControlSocketPath,
  startControlSocketServer,
  type ControlSocketServer,
} from '../src/control-socket.js'
import { createRemoteServer } from '../src/server.js'
import { hash, Store, stateSchema, verifyPasswordRecord } from '../src/store.js'

const bootstrapAccount = 'owner@example.com'
const bootstrapPassword = 'local-test-password'
const inviteCode = 'invite-code-123456'
const account = 'user@example.com'
const otherAccount = 'other@example.com'
const oldPassword = 'first-password-123'
const otherPassword = 'other-password-123'
const newPassword = 'second-password-456'

let dir: string
let app: ReturnType<typeof createRemoteServer> | undefined
let control: ControlSocketServer | undefined
let controlPath: string
let base: string

beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'online-reset-')) })
afterEach(async () => {
  if (control) { await control.close(); control = undefined }
  if (app) { await app.close(); app = undefined }
  rmSync(dir, { recursive: true, force: true })
})

function makeIO(options: { tty: boolean; hidden?: string[]; stdinLine?: string }) {
  const stdout: string[] = []
  const stderr: string[] = []
  const io: ResetPasswordIO = {
    stdout: text => stdout.push(text),
    stderr: text => stderr.push(text),
    stdinIsTTY: options.tty,
    readHidden: async () => {
      const next = options.hidden?.shift()
      if (next === undefined) throw new Error('unexpected hidden input')
      return next
    },
    readStdinLine: async () => options.stdinLine ?? '',
  }
  return {
    io,
    get stdout() { return stdout.join('\n') },
    get stderr() { return stderr.join('\n') },
  }
}

function deviceDescriptor(role: 'host' | 'client' = 'client') {
  return {
    deviceId: randomUUID(),
    identityKey: generateKeyPair().publicKey,
    name: 'test-device',
    role,
    platform: 'linux',
    clientVersion: '0.4.15',
  }
}

async function request(path: string, method = 'GET', body?: unknown, token?: string) {
  const response = await fetch(`${base}/api/v1${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
  return { status: response.status, data: await response.json(), headers: response.headers }
}

async function register(email = account, password = oldPassword) {
  const result = await request('/auth/register', 'POST', { account: email, password, inviteCode })
  expect(result.status).toBe(201)
  return result.data.token as string
}

async function login(email: string, password: string) {
  return await request('/auth/login', 'POST', { email, password })
}

async function registerDevice(token: string) {
  const descriptor = deviceDescriptor()
  const result = await request('/devices/register', 'POST', { v: 1, device: descriptor }, token)
  expect(result.status).toBe(200)
  return { descriptor, ...result.data }
}

async function startApp() {
  app = createRemoteServer({
    account: bootstrapAccount,
    password: bootstrapPassword,
    dataFile: join(dir, 'state.json'),
    publicUrl: 'http://localhost:8080',
    registrationCode: inviteCode,
    authAuditFile: join(dir, 'auth-audit.jsonl'),
  })
  app.server.listen(0, '127.0.0.1')
  await once(app.server, 'listening')
  base = `http://127.0.0.1:${(app.server.address() as { port: number }).port}`
  controlPath = join(dir, 'control.sock')
  control = await startControlSocketServer(controlPath, value => app!.controlResetPassword(value))
  return controlPath
}

async function rawExchange(path: string, payload: string, timeoutMs = 3000): Promise<string> {
  return await new Promise<string>((resolveExchange, rejectExchange) => {
    const socket = createConnection(path)
    let text = ''
    const timer = setTimeout(() => {
      socket.destroy()
      rejectExchange(new Error('raw control exchange timed out'))
    }, timeoutMs)
    socket.on('connect', () => { if (payload !== '') socket.write(payload) })
    socket.on('data', chunk => { text += chunk.toString('utf8') })
    socket.on('end', () => { clearTimeout(timer); resolveExchange(text) })
    socket.on('error', error => { clearTimeout(timer); rejectExchange(error) })
  })
}

function auditEntries(): Array<Record<string, unknown>> {
  const file = join(dir, 'auth-audit.jsonl')
  if (!existsSync(file)) return []
  return readFileSync(file, 'utf8').trim().split('\n').filter(line => line !== '').map(line => JSON.parse(line) as Record<string, unknown>)
}

it('derives the default control socket from the data file and requires an absolute override', () => {
  const dataFile = join(dir, 'state.json')
  const derived = resolveControlSocketPath(dataFile, {})
  expect(dirname(derived)).toBe(tmpdir())
  expect(basename(derived)).toMatch(/^dsh-remote-control-[0-9a-f]{16}\.sock$/)
  expect(resolveControlSocketPath(dataFile, {})).toBe(derived)
  expect(() => resolveControlSocketPath(dataFile, { DSH_SERVER_CONTROL_SOCKET: 'relative.sock' })).toThrow(/absolute/)
  expect(resolveControlSocketPath(dataFile, { DSH_SERVER_CONTROL_SOCKET: join(dir, 'custom.sock') })).toBe(join(dir, 'custom.sock'))
})

it('resets a normal account and revokes only the target account device tokens', async () => {
  const dataFile = join(dir, 'state.json')
  const store = new Store(dataFile, bootstrapAccount, bootstrapPassword, true)
  await store.createAccount(account, oldPassword)
  await store.createAccount(otherAccount, otherPassword)
  const target = deviceDescriptor()
  const other = deviceDescriptor()
  const targetTokens = await store.register(target, { ownerAccount: account })
  const otherTokens = await store.register(other, { ownerAccount: otherAccount })
  const invalidated: string[] = []
  store.onInvalidate = id => { invalidated.push(id) }

  const result = await store.resetPassword('  USER@Example.COM ', newPassword)
  expect(result.revokedDeviceIds).toEqual([target.deviceId])
  expect(invalidated).toEqual([target.deviceId])
  expect(store.verifyPassword(account, newPassword)).toBe(true)
  expect(store.verifyPassword(account, oldPassword)).toBe(false)
  expect(store.verifyPassword(otherAccount, otherPassword)).toBe(true)
  expect(store.verifyPassword(bootstrapAccount, bootstrapPassword)).toBe(true)

  const saved = stateSchema.parse(JSON.parse(readFileSync(dataFile, 'utf8')))
  expect(verifyPasswordRecord(saved.accounts[account], newPassword)).toBe(true)
  expect(saved.tokens[hash(targetTokens.accessToken)]).toBeUndefined()
  expect(saved.tokens[hash(targetTokens.refreshToken)]).toBeUndefined()
  expect(saved.tokens[hash(otherTokens.accessToken)]).toBeDefined()
  expect(saved.tokens[hash(otherTokens.refreshToken)]).toBeDefined()
})

it('rejects bootstrap, unknown accounts and invalid passwords in Store.resetPassword', async () => {
  const dataFile = join(dir, 'state.json')
  const store = new Store(dataFile, bootstrapAccount, bootstrapPassword, true)
  await store.createAccount(account, oldPassword)
  const target = deviceDescriptor()
  const tokens = await store.register(target, { ownerAccount: account })
  const source = readFileSync(dataFile, 'utf8')
  const invalidated: string[] = []
  store.onInvalidate = id => { invalidated.push(id) }

  await expect(store.resetPassword(bootstrapAccount, newPassword)).rejects.toMatchObject({ code: 'ACCOUNT_MANAGED_BY_ENV', status: 403 })
  await expect(store.resetPassword('nobody@example.com', newPassword)).rejects.toMatchObject({ code: 'ACCOUNT_NOT_FOUND', status: 404 })
  for (const password of ['too-short', 'x'.repeat(1025), 123, undefined, null]) {
    await expect(store.resetPassword(account, password as string)).rejects.toMatchObject({ code: 'INVALID_MESSAGE', status: 400 })
  }
  expect(invalidated).toEqual([])
  expect(readFileSync(dataFile, 'utf8')).toBe(source)
  expect(store.verifyPassword(account, oldPassword)).toBe(true)
  expect(store.verifyPassword(account, newPassword)).toBe(false)
  expect(stateSchema.parse(JSON.parse(source)).tokens[hash(tokens.accessToken)]).toBeDefined()
})

it('resets online through the local socket and CLI, invalidating sessions, tokens and old credentials', async () => {
  const socketPath = await startApp()
  const targetToken = await register()
  const targetLogin = await login(account, oldPassword)
  expect(targetLogin.status).toBe(200)
  const targetSecondToken = targetLogin.data.token as string
  const otherToken = await register(otherAccount, otherPassword)
  const targetDevice = await registerDevice(targetToken)
  const otherDevice = await registerDevice(otherToken)
  expect((await request('/auth/reset-password', 'POST', { account, newPassword })).status).toBe(404)

  const input = makeIO({ tty: false, stdinLine: newPassword })
  const env: NodeJS.ProcessEnv = {
    DSH_SERVER_DATA_FILE: join(dir, 'state.json'),
    DSH_SERVER_CONTROL_SOCKET: socketPath,
  }
  const code = await runResetPassword([account, '--online', '--password-stdin', '--yes'], { env, io: input.io })
  expect(code).toBe(0)
  expect(input.stderr).toBe('')
  expect(input.stdout).toContain(`Password reset for ${account}`)
  expect(input.stdout).toContain('Revoked device tokens: 1')
  for (const secret of [oldPassword, newPassword, targetDevice.refreshToken, targetDevice.accessToken]) {
    expect(input.stdout).not.toContain(secret)
    expect(input.stderr).not.toContain(secret)
  }

  expect((await request('/auth/me', 'GET', undefined, targetToken)).status).toBe(401)
  expect((await request('/auth/me', 'GET', undefined, targetSecondToken)).status).toBe(401)
  const oldLogin = await login(account, oldPassword)
  expect(oldLogin.status).toBe(401)
  expect(oldLogin.data.error.code).toBe('AUTH_INVALID')
  const newLogin = await login(account, newPassword)
  expect(newLogin.status).toBe(200)
  expect((await request('/auth/me', 'GET', undefined, newLogin.data.token)).status).toBe(200)

  expect((await request('/me', 'GET', undefined, targetDevice.accessToken)).status).toBe(401)
  const refresh = await request('/auth/refresh', 'POST', { deviceId: targetDevice.descriptor.deviceId, refreshToken: targetDevice.refreshToken })
  expect(refresh.status).toBe(401)
  expect(refresh.data.error.code).toBe('AUTH_INVALID')

  expect((await request('/auth/me', 'GET', undefined, otherToken)).status).toBe(200)
  expect((await request('/me', 'GET', undefined, otherDevice.accessToken)).status).toBe(200)
  expect((await login(otherAccount, otherPassword)).status).toBe(200)

  const entries = auditEntries()
  expect(entries.some(entry => entry.event === 'online_reset_password')).toBe(true)
  const entry = entries.find(value => value.event === 'online_reset_password')!
  expect(entry).toMatchObject({
    event: 'online_reset_password',
    outcome: 'success',
    account,
    reason: 'ok',
    clientAddress: 'local',
    source: 'local-socket',
  })
  const auditText = readFileSync(join(dir, 'auth-audit.jsonl'), 'utf8')
  for (const secret of [oldPassword, newPassword, targetDevice.refreshToken]) expect(auditText).not.toContain(secret)
})

it('rejects bootstrap, unknown accounts and malformed resets over the control socket and audits failures', async () => {
  const socketPath = await startApp()
  expect(await requestControlReset(socketPath, { account: bootstrapAccount, newPassword })).toMatchObject({
    ok: false,
    code: 'ACCOUNT_MANAGED_BY_ENV',
  })
  expect(await requestControlReset(socketPath, { account: 'nobody@example.com', newPassword })).toMatchObject({
    ok: false,
    code: 'ACCOUNT_NOT_FOUND',
  })
  expect(await requestControlReset(socketPath, { account, newPassword: 'too-short' })).toMatchObject({
    ok: false,
    code: 'INVALID_PASSWORD',
  })
  expect(await requestControlReset(socketPath, { account: '', newPassword })).toMatchObject({
    ok: false,
    code: 'INVALID_ACCOUNT',
  })
  const extra = await rawExchange(socketPath, `${JSON.stringify({ account, newPassword, extra: true })}\n`)
  expect(JSON.parse(extra)).toMatchObject({ ok: false, code: 'INVALID_REQUEST' })

  const bootstrapInput = makeIO({ tty: false, stdinLine: newPassword })
  expect(await runResetPassword([bootstrapAccount, '--online', '--password-stdin', '--yes'], {
    env: { DSH_SERVER_DATA_FILE: join(dir, 'state.json'), DSH_SERVER_CONTROL_SOCKET: socketPath },
    io: bootstrapInput.io,
  })).toBe(1)
  expect(bootstrapInput.stderr).toContain('bootstrap account')
  expect(bootstrapInput.stderr).not.toContain(newPassword)

  const failures = auditEntries().filter(entry => entry.event === 'online_reset_password' && entry.outcome === 'failure')
  expect(failures.map(entry => entry.reason)).toEqual([
    'account_managed_by_env',
    'unknown_account',
    'invalid_password',
    'invalid_account',
    'invalid_request',
    'account_managed_by_env',
  ])
  for (const entry of failures) {
    expect(entry).toMatchObject({ clientAddress: 'local', source: 'local-socket' })
  }
  const auditText = readFileSync(join(dir, 'auth-audit.jsonl'), 'utf8')
  expect(auditText).not.toContain(newPassword)
  expect(auditText).not.toContain('too-short')
})

it('creates a 0600 socket, replaces a stale socket and removes the socket on close', async () => {
  const socketPath = join(dir, 'control.sock')
  execFileSync(process.execPath, [
    '-e',
    'const net = require("node:net"); const server = net.createServer(); server.listen(process.argv[1], () => process.exit(0))',
    socketPath,
  ])
  expect(existsSync(socketPath)).toBe(true)
  const server = await startControlSocketServer(socketPath, async () => ({ ok: true, revokedDeviceIds: [] }))
  try {
    expect(statSync(socketPath).mode & 0o777).toBe(0o600)
  } finally {
    await server.close()
  }
  expect(existsSync(socketPath)).toBe(false)
  await expect(requestControlReset(socketPath, { account, newPassword })).rejects.toThrow()
})

it('refuses non-socket and symlink control paths and unsafe directories without deleting them', async () => {
  const regular = join(dir, 'regular')
  writeFileSync(regular, 'keep')
  await expect(startControlSocketServer(regular, async () => ({ ok: true, revokedDeviceIds: [] }))).rejects.toThrow(/non-socket/)
  expect(readFileSync(regular, 'utf8')).toBe('keep')

  const link = join(dir, 'control.sock')
  symlinkSync(regular, link)
  await expect(startControlSocketServer(link, async () => ({ ok: true, revokedDeviceIds: [] }))).rejects.toThrow(/non-socket/)
  expect(lstatSync(link).isSymbolicLink()).toBe(true)
  expect(readFileSync(regular, 'utf8')).toBe('keep')

  const unsafe = join(dir, 'open')
  mkdirSync(unsafe)
  chmodSync(unsafe, 0o777)
  await expect(startControlSocketServer(join(unsafe, 'control.sock'), async () => ({ ok: true, revokedDeviceIds: [] }))).rejects.toThrow(/unsafe directory/)
})

it('enforces request size, timeout, single-request framing and invalid JSON on the control socket', async () => {
  const socketPath = join(dir, 'limits.sock')
  const server = await startControlSocketServer(socketPath, async value => {
    return { ok: true, revokedDeviceIds: [String((value as { account?: string }).account ?? '')] }
  }, { maxRequestBytes: 96, timeoutMs: 200 })
  try {
    const invalidJson = await rawExchange(socketPath, 'not-json\n')
    expect(JSON.parse(invalidJson)).toMatchObject({ ok: false, code: 'INVALID_REQUEST' })

    const tooLarge = await rawExchange(socketPath, `${JSON.stringify({ account: 'a', newPassword: 'x'.repeat(200) })}\n`)
    expect(JSON.parse(tooLarge)).toMatchObject({ ok: false, code: 'REQUEST_TOO_LARGE' })
    expect(tooLarge).not.toContain('x'.repeat(200))

    const timedOut = await rawExchange(socketPath, '')
    expect(JSON.parse(timedOut)).toMatchObject({ ok: false, code: 'REQUEST_TIMEOUT' })

    const trailing = await rawExchange(socketPath, `${JSON.stringify({ account: 'a', newPassword })}${String.fromCharCode(10)}extra\n`)
    expect(JSON.parse(trailing)).toMatchObject({ ok: false, code: 'INVALID_REQUEST' })

    const accepted = await rawExchange(socketPath, `${JSON.stringify({ account: 'a', newPassword })}\n`)
    expect(JSON.parse(accepted)).toEqual({ ok: true, revokedDeviceIds: ['a'] })
  } finally {
    await server.close()
  }
})

it('validates --online CLI arguments and reports an unavailable server without touching state or locks', async () => {
  const dataFile = join(dir, 'state.json')
  const env: NodeJS.ProcessEnv = {
    DSH_SERVER_DATA_FILE: dataFile,
    DSH_SERVER_CONTROL_SOCKET: join(dir, 'missing.sock'),
  }
  const help = makeIO({ tty: false })
  expect(await runResetPassword(['--help'], { env, io: help.io })).toBe(0)
  expect(help.stdout).toContain('--online')

  const missingYes = makeIO({ tty: false, stdinLine: newPassword })
  expect(await runResetPassword([account, '--online', '--password-stdin'], { env, io: missingYes.io })).toBe(2)
  expect(missingYes.stderr).toContain('--yes')

  const notTTY = makeIO({ tty: false, stdinLine: newPassword })
  expect(await runResetPassword([account, '--online'], { env, io: notTTY.io })).toBe(2)
  expect(notTTY.stderr).toContain('--password-stdin')

  const missingSocket = makeIO({ tty: false, stdinLine: newPassword })
  expect(await runResetPassword([account, '--online', '--password-stdin', '--yes'], { env, io: missingSocket.io })).toBe(1)
  expect(missingSocket.stderr).toContain('not running')
  expect(missingSocket.stderr).toContain('offline')
  expect(missingSocket.stderr).not.toContain(newPassword)
  expect(missingSocket.stdout).not.toContain(newPassword)
  expect(existsSync(dataFile)).toBe(false)
  expect(existsSync(`${dataFile}.lock`)).toBe(false)
})
