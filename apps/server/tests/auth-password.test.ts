import { afterEach, beforeEach, expect, it } from 'vitest'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { randomUUID } from 'node:crypto'
import { WebSocket } from 'ws'
import { createControlFrame } from '@ds-harness-remote/protocol'
import { generateKeyPair } from '../../../packages/crypto/src/index.js'
import { createRemoteServer } from '../src/server.js'

const bootstrapAccount = 'owner@example.com'
const bootstrapPassword = 'local-test-password'
const inviteCode = 'invite-code-123456'
const account = 'user@example.com'
const oldPassword = 'first-password-123'
const newPassword = 'second-password-456'

let app: ReturnType<typeof createRemoteServer> | undefined
let dir: string
let base: string
const sockets: WebSocket[] = []

beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'auth-password-')) })
afterEach(async () => {
  for (const ws of sockets) ws.terminate()
  sockets.length = 0
  if (app) { await app.close(); app = undefined }
  rmSync(dir, { recursive: true, force: true })
})

async function start() {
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
}

async function request(path: string, method = 'GET', body?: unknown, token?: string) {
  const response = await fetch(`${base}/api/v1${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
  return { status: response.status, data: await response.json(), headers: response.headers }
}

async function rawPost(path: string, body: string, token?: string) {
  const response = await fetch(`${base}/api/v1${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body,
  })
  return { status: response.status, data: await response.json() }
}

async function register(email = account, password = oldPassword) {
  const result = await request('/auth/register', 'POST', { account: email, password, inviteCode })
  expect(result.status).toBe(201)
  return result.data.token as string
}

async function login(email: string, password: string) {
  return await request('/auth/login', 'POST', { email, password })
}

async function registerDevice(token: string, role: 'host' | 'client' = 'client') {
  const keys = generateKeyPair()
  const descriptor = {
    deviceId: randomUUID(),
    identityKey: keys.publicKey,
    name: 'test-device',
    role,
    platform: 'linux',
    clientVersion: '0.4.15',
  }
  const result = await request('/devices/register', 'POST', { v: 1, device: descriptor }, token)
  expect(result.status).toBe(200)
  return { descriptor, ...result.data }
}

class Wire {
  messages: Array<{ type: string; payload: any }> = []
  waiters: Array<() => void> = []
  constructor(readonly ws: WebSocket) {
    ws.on('message', raw => {
      this.messages.push(JSON.parse(raw.toString()))
      for (const notify of this.waiters.splice(0)) notify()
    })
  }
  send(type: Parameters<typeof createControlFrame>[0], payload: unknown) {
    this.ws.send(JSON.stringify(createControlFrame(type, payload)))
  }
  async next(type: string): Promise<any> {
    const until = Date.now() + 3000
    while (Date.now() < until) {
      const index = this.messages.findIndex(message => message.type === type)
      if (index >= 0) return this.messages.splice(index, 1)[0]!.payload
      await new Promise<void>(resolve => {
        const timer = setTimeout(resolve, 50)
        this.waiters.push(() => { clearTimeout(timer); resolve() })
      })
    }
    throw new Error(`Missing frame ${type}`)
  }
}

async function openSocket(device: Awaited<ReturnType<typeof registerDevice>>) {
  const ws = new WebSocket(base.replace('http:', 'ws:') + '/ws/v1/connect')
  sockets.push(ws)
  const wire = new Wire(ws)
  await once(ws, 'open')
  wire.send('hello', {
    role: device.descriptor.role,
    deviceId: device.descriptor.deviceId,
    accessToken: device.accessToken,
    protocols: [1],
    capabilities: ['transport.lan', 'transport.p2p', 'transport.turn', 'transport.relay'],
    clientVersion: device.descriptor.clientVersion,
  })
  return wire
}

it('invalidates every web session and device token for the account without affecting another account', async () => {
  await start()
  const tokenA1 = await register()
  const loginA = await login(account, oldPassword)
  expect(loginA.status).toBe(200)
  const tokenA2 = loginA.data.token as string
  const tokenB = await register('other@example.com', 'other-password-123')
  const deviceA = await registerDevice(tokenA1)
  const deviceB = await registerDevice(tokenB)

  const changed = await request('/auth/change-password', 'POST', { currentPassword: oldPassword, newPassword }, tokenA1)
  expect(changed.status).toBe(200)
  expect(changed.data).toEqual({ changed: true })
  expect(changed.headers.get('set-cookie')).toContain('Max-Age=0')

  expect((await request('/auth/me', 'GET', undefined, tokenA1)).status).toBe(401)
  expect((await request('/auth/me', 'GET', undefined, tokenA2)).status).toBe(401)
  expect((await login(account, oldPassword)).data.error.code).toBe('AUTH_INVALID')
  const relogin = await login(account, newPassword)
  expect(relogin.status).toBe(200)
  expect((await request('/auth/me', 'GET', undefined, relogin.data.token)).data.canChangePassword).toBe(true)

  expect((await request('/me', 'GET', undefined, deviceA.accessToken)).status).toBe(401)
  const refreshA = await request('/auth/refresh', 'POST', { deviceId: deviceA.descriptor.deviceId, refreshToken: deviceA.refreshToken })
  expect(refreshA.status).toBe(401)
  expect(refreshA.data.error.code).toBe('AUTH_INVALID')

  expect((await request('/me', 'GET', undefined, deviceB.accessToken)).status).toBe(200)
  const refreshB = await request('/auth/refresh', 'POST', { deviceId: deviceB.descriptor.deviceId, refreshToken: deviceB.refreshToken })
  expect(refreshB.status).toBe(200)
})

it('disconnects an active device websocket after a password change', async () => {
  await start()
  const token = await register()
  const device = await registerDevice(token)
  const wire = await openSocket(device)
  await wire.next('hello.ack')
  const closed = once(wire.ws, 'close')
  const changed = await request('/auth/change-password', 'POST', { currentPassword: oldPassword, newPassword }, token)
  expect(changed.status).toBe(200)
  const [code, reason] = await closed as [number, Buffer]
  expect(code).toBe(4001)
  expect(reason.toString()).toBe('AUTH_INVALID')
})

it('commits a password change when device invalidation throws and still attempts every device', async () => {
  await start()
  const token = await register()
  const deviceA = await registerDevice(token)
  const deviceB = await registerDevice(token)
  const previous = app!.store.onInvalidate
  const calls: string[] = []
  app!.store.onInvalidate = id => {
    calls.push(id)
    throw new Error('disconnect failed')
  }
  try {
    const changed = await request('/auth/change-password', 'POST', { currentPassword: oldPassword, newPassword }, token)
    expect(changed.status).toBe(200)
    expect(changed.data).toEqual({ changed: true })
    expect(changed.headers.get('set-cookie')).toContain('Max-Age=0')
    expect(calls.sort()).toEqual([deviceA.descriptor.deviceId, deviceB.descriptor.deviceId].sort())
  } finally {
    app!.store.onInvalidate = previous
  }
  expect((await request('/auth/me', 'GET', undefined, token)).status).toBe(401)
  expect((await request('/me', 'GET', undefined, deviceA.accessToken)).status).toBe(401)
  expect((await request('/me', 'GET', undefined, deviceB.accessToken)).status).toBe(401)
  expect((await login(account, newPassword)).status).toBe(200)
})

it('rejects bootstrap, unauthenticated, invalid and malformed password changes without mutating credentials', async () => {
  await start()
  const bootstrapToken = (await login(bootstrapAccount, bootstrapPassword)).data.token as string
  expect((await request('/auth/me', 'GET', undefined, bootstrapToken)).data.canChangePassword).toBe(false)
  const bootstrapChange = await request('/auth/change-password', 'POST', { currentPassword: bootstrapPassword, newPassword }, bootstrapToken)
  expect(bootstrapChange.status).toBe(403)
  expect(bootstrapChange.data.error.code).toBe('ACCOUNT_MANAGED_BY_ENV')
  expect((await login(bootstrapAccount, bootstrapPassword)).status).toBe(200)

  const token = await register()
  expect((await request('/auth/me', 'GET', undefined, token)).data.canChangePassword).toBe(true)
  const unauthenticated = await request('/auth/change-password', 'POST', { currentPassword: oldPassword, newPassword })
  expect(unauthenticated.status).toBe(401)
  expect(unauthenticated.data.error.code).toBe('ACCOUNT_AUTH_REQUIRED')

  const wrongCurrent = await request('/auth/change-password', 'POST', { currentPassword: 'wrong-current-password', newPassword }, token)
  expect(wrongCurrent.status).toBe(400)
  expect(wrongCurrent.data.error.code).toBe('CURRENT_PASSWORD_INVALID')
  expect((await request('/auth/me', 'GET', undefined, token)).status).toBe(200)

  const unchanged = await request('/auth/change-password', 'POST', { currentPassword: oldPassword, newPassword: oldPassword }, token)
  expect(unchanged.status).toBe(400)
  expect(unchanged.data.error.code).toBe('PASSWORD_UNCHANGED')

  const short = await request('/auth/change-password', 'POST', { currentPassword: oldPassword, newPassword: 'too-short' }, token)
  expect(short.status).toBe(400)
  expect(short.data.error.code).toBe('INVALID_MESSAGE')

  const tooLong = await request('/auth/change-password', 'POST', { currentPassword: oldPassword, newPassword: 'x'.repeat(1025) }, token)
  expect(tooLong.status).toBe(400)
  expect(tooLong.data.error.code).toBe('INVALID_MESSAGE')

  const duplicate = await rawPost(
    '/auth/change-password',
    `{"currentPassword":"${oldPassword}","currentPassword":"x","newPassword":"${newPassword}"}`,
    token,
  )
  expect(duplicate.status).toBe(400)
  expect(duplicate.data.error.code).toBe('INVALID_MESSAGE')

  const missing = await request('/auth/change-password', 'POST', { currentPassword: oldPassword }, token)
  expect(missing.status).toBe(400)
  expect(missing.data.error.code).toBe('INVALID_MESSAGE')

  expect((await login(account, oldPassword)).status).toBe(200)
  expect((await login(account, newPassword)).status).toBe(401)
})

it('rate limits password changes per client address', async () => {
  await start()
  const token = await register()
  for (let attempt = 0; attempt < 10; attempt++) {
    const result = await request('/auth/change-password', 'POST', { currentPassword: 'wrong-current-password', newPassword }, token)
    expect(result.status).toBe(400)
    expect(result.data.error.code).toBe('CURRENT_PASSWORD_INVALID')
  }
  const limited = await request('/auth/change-password', 'POST', { currentPassword: oldPassword, newPassword }, token)
  expect(limited.status).toBe(429)
  expect(limited.data.error.code).toBe('RATE_LIMITED')
  expect(limited.data.error.retryable).toBe(true)
  expect((await login(account, oldPassword)).status).toBe(200)
})

it('returns canChangePassword on login, register and /auth/me responses', async () => {
  await start()
  const bootstrapLogin = await login(bootstrapAccount, bootstrapPassword)
  expect(bootstrapLogin.status).toBe(200)
  expect(bootstrapLogin.data).toMatchObject({
    account: bootstrapAccount,
    profile: { displayName: bootstrapAccount },
    isAdmin: false,
    canChangePassword: false,
  })
  expect(typeof bootstrapLogin.data.token).toBe('string')
  expect(typeof bootstrapLogin.data.expiresAt).toBe('number')
  expect((await request('/auth/me', 'GET', undefined, bootstrapLogin.data.token)).data.canChangePassword).toBe(false)

  const registered = await request('/auth/register', 'POST', { account, password: oldPassword, inviteCode })
  expect(registered.status).toBe(201)
  expect(registered.data).toMatchObject({
    account,
    profile: { displayName: account },
    isAdmin: false,
    canChangePassword: true,
  })
  expect(typeof registered.data.token).toBe('string')
  expect(typeof registered.data.expiresAt).toBe('number')
  expect((await request('/auth/me', 'GET', undefined, registered.data.token)).data.canChangePassword).toBe(true)

  const normalLogin = await login(account, oldPassword)
  expect(normalLogin.status).toBe(200)
  expect(normalLogin.data).toMatchObject({
    account,
    profile: { displayName: account },
    isAdmin: false,
    canChangePassword: true,
  })
  expect((await request('/auth/me', 'GET', undefined, normalLogin.data.token)).data.canChangePassword).toBe(true)

  const failedLogin = await login(account, 'wrong-password-123')
  expect(failedLogin.status).toBe(401)
  expect(failedLogin.data.error.code).toBe('AUTH_INVALID')
  expect(failedLogin.data).not.toHaveProperty('canChangePassword')
})
