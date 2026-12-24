import { afterEach, beforeEach, expect, it } from 'vitest'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createCipheriv, randomBytes, randomUUID, scryptSync } from 'node:crypto'
import { generateKeyPair } from '../../../packages/crypto/src/index.js'
import { runScenarios } from '../../../scripts/test-scenarios.mjs'
import { computePairingProof, PairingService } from '../src/pairing.js'
import { createRemoteServer } from '../src/server.js'
import { Store } from '../src/store.js'

const bootstrapAccount = 'owner@example.com'
const secondAccount = 'second@example.com'
const password = 'local-test-password'
const inviteCode = 'invite-code-123456'

let app: ReturnType<typeof createRemoteServer> | undefined
let dir: string
let base: string

beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'multi-account-')) })
afterEach(async () => {
  if (app) { await app.close(); app = undefined }
  rmSync(dir, { recursive: true, force: true })
})

async function stop() {
  if (app) { await app.close(); app = undefined }
}

async function start(options: { registrationCode?: unknown; account?: string; password?: string; trustedProxyIps?: readonly string[] } = {}) {
  app = createRemoteServer({
    account: options.account ?? bootstrapAccount,
    password: options.password ?? password,
    dataFile: join(dir, 'state.json'),
    publicUrl: 'http://localhost:8080',
    ...(options.registrationCode === undefined ? {} : { registrationCode: options.registrationCode as string }),
    ...(options.trustedProxyIps === undefined ? {} : { trustedProxyIps: options.trustedProxyIps }),
  })
  app.server.listen(0, '127.0.0.1')
  await once(app.server, 'listening')
  base = `http://127.0.0.1:${(app.server.address() as { port: number }).port}`
}

async function request(path: string, method = 'GET', body?: unknown, token?: string, headers: Record<string, string> = {}) {
  const response = await fetch(`${base}/api/v1${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}), ...headers },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
  return { status: response.status, data: await response.json(), headers: response.headers }
}

async function rawPost(path: string, body: string | Uint8Array, token?: string) {
  const response = await fetch(`${base}/api/v1${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body,
  })
  return { status: response.status, data: await response.json() }
}

async function login(email: string, pass = password) {
  const result = await request('/auth/login', 'POST', { email, password: pass })
  expect(result.status).toBe(200)
  return result.data.token as string
}

function deviceInput(role: 'host' | 'client') {
  const { publicKey, privateKey } = generateKeyPair()
  return {
    descriptor: { deviceId: randomUUID(), identityKey: publicKey, name: `device-${role}`, role, platform: 'linux', clientVersion: 'test' },
    privateKey,
  }
}

async function registeredDevice(token: string, role: 'host' | 'client') {
  const { descriptor, privateKey } = deviceInput(role)
  const result = await request('/devices/register', 'POST', { v: 1, device: descriptor }, token)
  expect(result.status).toBe(200)
  return { descriptor, privateKey, ...result.data }
}

async function completePairingFor(
  service: PairingService,
  store: Store,
  host: ReturnType<typeof deviceInput>,
  mobile: ReturnType<typeof deviceInput>,
) {
  const created = await service.createSession({ v: 1, device: host.descriptor })
  const { sessionId, serverPublicKey, scanSecret } = created
  const claimPath = `/api/v1/device-pairing/sessions/${sessionId}/claim`
  const claimBody = { scanSecret, device: mobile.descriptor }
  const claimRaw = JSON.stringify(claimBody)
  const claimProof = computePairingProof(mobile.privateKey, serverPublicKey, sessionId, claimPath, claimRaw, 'mobile')
  const claim = await service.claim(sessionId, claimPath, claimRaw, claimBody, claimProof)
  const confirmPath = `/api/v1/device-pairing/sessions/${sessionId}/host/confirm`
  const confirmBody = { verificationCode: claim.verificationCode, submissionId: randomUUID() }
  const confirmRaw = JSON.stringify(confirmBody)
  const confirmProof = computePairingProof(host.privateKey, serverPublicKey, sessionId, confirmPath, confirmRaw, 'host')
  const confirmed = await service.confirm(sessionId, confirmPath, confirmRaw, confirmBody, confirmProof)
  const pairing = store.loadPairings().find(entry => entry.sessionId === sessionId)!
  return { created, claim, confirmed, pairing }
}

it('rejects invalid registration code configuration and treats absent or blank as disabled', async () => {
  await runScenarios([
    { name: 'non-string', code: 123 },
    { name: 'shorter than 12', code: '12345678901' },
    { name: 'longer than 256', code: 'x'.repeat(257) },
  ].map(({ name, code }) => ({ name, run: async () => {
    await stop()
    await expect(start({ registrationCode: code })).rejects.toThrow('DSH_SERVER_REGISTRATION_CODE')
  } })))
  await stop()
  for (const code of [undefined, '   ']) {
    await start({ registrationCode: code })
    expect((await request('/auth/registration')).data).toEqual({ enabled: false })
    const result = await request('/auth/register', 'POST', { account: 'new@example.com', password, inviteCode })
    expect(result.status).toBe(403)
    expect(result.data.error.code).toBe('REGISTRATION_DISABLED')
    expect((await request('/auth/login', 'POST', { email: 'new@example.com', password })).status).toBe(401)
    await stop()
  }
})

it('enforces the strict registration contract, normalized account identity and persistence', async () => {
  await start({ registrationCode: `  ${inviteCode}  ` })
  expect((await request('/auth/registration')).data).toEqual({ enabled: true })

  const wrongInvite = await request('/auth/register', 'POST', { account: 'new@example.com', password, inviteCode: 'valid-but-wrong' })
  expect(wrongInvite.status).toBe(403)
  expect(wrongInvite.data.error.code).toBe('INVITE_INVALID')

  const missingInvite = await request('/auth/register', 'POST', { account: 'new@example.com', password })
  expect(missingInvite.status).toBe(400)

  const extraField = await request('/auth/register', 'POST', { account: 'new@example.com', password, inviteCode, isAdmin: true })
  expect(extraField.status).toBe(400)

  const weakPassword = await request('/auth/register', 'POST', { account: 'new@example.com', password: 'too-short', inviteCode })
  expect(weakPassword.status).toBe(400)

  const invalidEmail = await request('/auth/register', 'POST', { account: 'not-an-email', password, inviteCode })
  expect(invalidEmail.status).toBe(400)

  const malformed = await rawPost('/auth/register', '{')
  expect(malformed.status).toBe(400)

  const duplicateJson = await rawPost('/auth/register', `{"account":"new@example.com","account":"other@example.com","password":"${password}","inviteCode":"${inviteCode}"}`)
  expect(duplicateJson.status).toBe(400)

  const longAccount = await request('/auth/register', 'POST', { account: `${'a'.repeat(250)}@example.com`, password, inviteCode })
  expect(longAccount.status).toBe(400)
  const longPassword = await request('/auth/register', 'POST', { account: 'long@example.com', password: 'x'.repeat(1025), inviteCode })
  expect(longPassword.status).toBe(400)
  const longInvite = await request('/auth/register', 'POST', { account: 'long@example.com', password, inviteCode: 'x'.repeat(513) })
  expect(longInvite.status).toBe(400)
  expect((await request('/auth/login', 'POST', { email: `${'a'.repeat(250)}@example.com`, password })).status).toBe(400)
  expect((await request('/auth/login', 'POST', { email: 'long@example.com', password: 'x'.repeat(1025) })).status).toBe(400)

  expect((await request('/auth/login', 'POST', { email: 'new@example.com', password })).status).toBe(401)
  // Failed validation attempts share the registration bucket; restart proves they
  // persisted no account while leaving valid registration assertions unaffected.
  await stop()
  await start({ registrationCode: inviteCode })

  const created = await request('/auth/register', 'POST', { account: '  NewUser@Example.com  ', password, inviteCode })
  expect(created.status).toBe(201)
  expect(created.data.account).toBe('newuser@example.com')
  expect(created.data.profile).toEqual({ displayName: 'newuser@example.com' })
  expect(created.data.token).toEqual(expect.any(String))
  expect(created.headers.get('set-cookie')).toContain('dsh_session=')
  expect((await request('/auth/me', 'GET', undefined, created.data.token)).data.account).toBe('newuser@example.com')

  const duplicate = await request('/auth/register', 'POST', { account: ' NEWUSER@example.com ', password, inviteCode })
  expect(duplicate.status).toBe(409)
  expect(duplicate.data.error.code).toBe('ACCOUNT_EXISTS')

  await stop()
  await start({ registrationCode: inviteCode })
  expect((await request('/auth/me', 'GET', undefined, created.data.token)).status).toBe(401)
  const relogin = await request('/auth/login', 'POST', { email: '  NEWUSER@example.com ', password })
  expect(relogin.status).toBe(200)
  expect(relogin.data.account).toBe('newuser@example.com')
  expect((await request('/auth/me', 'GET', undefined, relogin.data.token)).data.account).toBe('newuser@example.com')
  const owner = await request('/auth/login', 'POST', { email: bootstrapAccount.toUpperCase(), password })
  expect(owner.status).toBe(200)
  expect(owner.data.account).toBe(bootstrapAccount)
})

it('isolates profile, sessions, device management and device credentials between accounts', async () => {
  await start({ registrationCode: inviteCode })
  const ownerToken = await login('  OWNER@EXAMPLE.COM ')
  const created = await request('/auth/register', 'POST', { account: secondAccount, password, inviteCode })
  expect(created.status).toBe(201)
  const secondToken = created.data.token as string

  expect((await request('/auth/me', 'GET', undefined, ownerToken)).data.account).toBe(bootstrapAccount)
  expect((await request('/auth/me', 'GET', undefined, secondToken)).data.account).toBe(secondAccount)

  const hostA = await registeredDevice(ownerToken, 'host')
  const clientA = await registeredDevice(ownerToken, 'client')
  const hostB = await registeredDevice(secondToken, 'host')
  const clientB = await registeredDevice(secondToken, 'client')

  const devicesA = (await request('/account/devices', 'GET', undefined, ownerToken)).data.items.map((item: { deviceId: string }) => item.deviceId)
  const devicesB = (await request('/account/devices', 'GET', undefined, secondToken)).data.items.map((item: { deviceId: string }) => item.deviceId)
  expect(devicesA.sort()).toEqual([hostA.descriptor.deviceId, clientA.descriptor.deviceId].sort())
  expect(devicesB.sort()).toEqual([hostB.descriptor.deviceId, clientB.descriptor.deviceId].sort())

  const patchCross = await request(`/account/devices/${hostA.descriptor.deviceId}`, 'PATCH', { name: 'stolen-name' }, secondToken)
  expect(patchCross.status).toBe(404)
  expect(patchCross.data.error.code).toBe('DEVICE_NOT_FOUND')
  const renameCross = await request(`/devices/${hostA.descriptor.deviceId}/name`, 'POST', { name: 'stolen-name' }, secondToken)
  expect(renameCross.status).toBe(404)
  expect((await request(`/account/devices/${clientA.descriptor.deviceId}`, 'DELETE', undefined, secondToken)).status).toBe(404)

  const crossView = await request(`/devices/${hostB.descriptor.deviceId}`, 'GET', undefined, clientA.accessToken)
  expect(crossView.status).toBe(403)
  expect(crossView.data.error.code).toBe('MEMBERSHIP_REQUIRED')

  const crossReauthorize = await request('/devices/reauthorize', 'POST', { v: 1, device: clientB.descriptor }, ownerToken)
  expect(crossReauthorize.status).toBe(403)
  expect(crossReauthorize.data.error.code).toBe('DEVICE_SCOPE_REQUIRED')

  const crossRefresh = await request('/auth/refresh', 'POST', { deviceId: hostB.descriptor.deviceId, refreshToken: hostA.refreshToken })
  expect(crossRefresh.status).toBe(401)
  const ownRefresh = await request('/auth/refresh', 'POST', { deviceId: hostA.descriptor.deviceId, refreshToken: hostA.refreshToken })
  expect(ownRefresh.status).toBe(200)

  expect((await request('/auth/logout', 'POST', undefined, ownerToken)).status).toBe(200)
  expect((await request('/auth/me', 'GET', undefined, ownerToken)).status).toBe(401)
  expect((await request('/auth/me', 'GET', undefined, secondToken)).status).toBe(200)
})

it('rejects cross-account pairing and keeps deployment pairing encryption compatible with legacy state', async () => {
  const file = join(dir, 'state.json')
  const bootstrapStore = new Store(file, bootstrapAccount, password)
  await bootstrapStore.createAccount(secondAccount, password)
  const hostA = deviceInput('host')
  const clientA = deviceInput('client')
  const clientB = deviceInput('client')
  const hostARegistered = await bootstrapStore.register(hostA.descriptor, { ownerAccount: bootstrapAccount })
  await bootstrapStore.register(clientB.descriptor, { ownerAccount: secondAccount })
  const service = new PairingService(bootstrapStore)
  try {
    const pair = await service.createSession({ v: 1, device: hostA.descriptor })
    const path = `/api/v1/device-pairing/sessions/${pair.sessionId}/claim`
    const body = { scanSecret: pair.scanSecret, device: clientB.descriptor }
    const raw = JSON.stringify(body)
    const proof = computePairingProof(clientB.privateKey, pair.serverPublicKey, pair.sessionId, path, raw, 'mobile')
    await expect(service.claim(pair.sessionId, path, raw, body, proof)).rejects.toThrow('PAIRING_ACCOUNT_CONFLICT')
    await expect(bootstrapStore.refresh(clientB.descriptor.deviceId, hostARegistered.refreshToken))
      .rejects.toThrow('AUTH_INVALID')
    await bootstrapStore.register(clientA.descriptor, { ownerAccount: bootstrapAccount })
    await expect(bootstrapStore.refresh(clientA.descriptor.deviceId, hostARegistered.refreshToken))
      .rejects.toThrow('AUTH_INVALID')
  } finally {
    await service.close()
    await bootstrapStore.flush()
  }

  await stop()
  const legacyFile = join(dir, 'legacy.json')
  const salt = randomBytes(16).toString('hex')
  const verifier = scryptSync(password, salt, 32).toString('hex')
  const sessionId = randomUUID()
  const session = {
    sessionId,
    state: 'created',
    createdAt: Date.now(),
    expiresAt: Date.now() + 60_000,
    recoverUntil: Date.now() + 120_000,
    serverPrivateKey: 'key',
    serverPublicKey: 'public',
    scanSecretHash: 'scan',
    host: { ...hostA.descriptor, clientVersion: 'test', harnessVersion: null },
    mobile: null,
    claimBodyHash: null,
    verificationCode: undefined,
    attemptConsumed: false,
    submissionId: null,
    confirmBodyHash: null,
    failureReason: null,
    hostCredentials: null,
    mobileCredentials: null,
  }
  const legacyKey = scryptSync(password, JSON.stringify(['dsh-pairing-storage/v1', bootstrapAccount, salt]), 32)
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', legacyKey, iv)
  cipher.setAAD(Buffer.from(sessionId))
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(session)), cipher.final()])
  const sealed = Buffer.concat([iv, cipher.getAuthTag(), ciphertext]).toString('base64url')
  writeFileSync(legacyFile, JSON.stringify({
    version: 2,
    account: bootstrapAccount,
    salt,
    verifier,
    devices: {},
    tokens: {},
    pairings: { [sessionId]: sealed },
  }))
  const migrated = new Store(legacyFile, bootstrapAccount, password)
  expect(migrated.loadPairings()).toEqual([session])
  await migrated.flush()
  expect(JSON.parse(readFileSync(legacyFile, 'utf8')).pairingAccount).toBe(bootstrapAccount)
  const restarted = new Store(legacyFile, 'OWNER@EXAMPLE.COM', password)
  expect(restarted.loadPairings()).toEqual([session])
  await restarted.flush()
})

it('fails closed on configured account or device-owner mismatches in v3 state', async () => {
  await start()
  const ownerToken = await login(bootstrapAccount)
  await registeredDevice(ownerToken, 'host')
  await stop()
  const file = join(dir, 'state.json')
  const original = readFileSync(file, 'utf8')
  await runScenarios([
    {
      name: 'configured account mismatch',
      prepare: () => {},
      run: async () => {
        expect(() => new Store(file, 'different@example.com', password))
          .toThrow('Configured account does not match persisted store state.')
        expect(readFileSync(file, 'utf8')).toBe(original)
      },
    },
    {
      name: 'missing device owner',
      prepare: () => {
        const state = JSON.parse(readFileSync(file, 'utf8'))
        for (const device of Object.values(state.devices) as Record<string, unknown>[]) delete device.ownerAccount
        writeFileSync(file, JSON.stringify(state))
      },
      run: async () => {
        expect(() => new Store(file, bootstrapAccount, password))
          .toThrow('Invalid store state: device owner is missing.')
      },
    },
    {
      name: 'missing pairing account',
      prepare: () => {
        const state = JSON.parse(readFileSync(file, 'utf8'))
        delete state.pairingAccount
        writeFileSync(file, JSON.stringify(state))
      },
      run: async () => {
        expect(() => new Store(file, bootstrapAccount, password)).toThrow()
      },
    },
    {
      name: 'conflicting normalized account keys',
      prepare: () => {
        const state = JSON.parse(readFileSync(file, 'utf8'))
        state.accounts['OWNER@EXAMPLE.COM'] = state.accounts[bootstrapAccount]
        writeFileSync(file, JSON.stringify(state))
      },
      run: async () => {
        expect(() => new Store(file, bootstrapAccount, password))
          .toThrow('Invalid store state: conflicting normalized account.')
      },
    },
    {
      name: 'unknown standard device owner',
      prepare: () => {
        const state = JSON.parse(readFileSync(file, 'utf8'))
        for (const device of Object.values(state.devices) as Record<string, unknown>[]) {
          device.ownerAccount = 'ghost@example.com'
        }
        writeFileSync(file, JSON.stringify(state))
      },
      run: async () => {
        expect(() => new Store(file, bootstrapAccount, password))
          .toThrow('Invalid store state: device owner is unknown.')
      },
    },
  ].map(({ name, prepare, run }) => ({ name, run: async () => { writeFileSync(file, original); prepare(); await run() } })))
})

it('rejects new accounts after the 1024 account limit while keeping existing logins usable', async () => {
  const file = join(dir, 'state.json')
  const accounts: Record<string, { salt: string; verifier: string }> = {
    [bootstrapAccount]: { salt: 'seed-salt', verifier: '0'.repeat(64) },
  }
  for (let i = 1; i < 1024; i += 1) accounts[`user${i}@example.com`] = { salt: `salt-${i}`, verifier: '0'.repeat(64) }
  writeFileSync(file, JSON.stringify({
    version: 3,
    configuredAccount: bootstrapAccount,
    pairingAccount: bootstrapAccount,
    accounts,
    pairingSalt: 'seed-salt',
    devices: {},
    tokens: {},
  }))
  await start({ registrationCode: inviteCode })
  expect((await request('/auth/login', 'POST', { email: bootstrapAccount, password })).status).toBe(200)
  const wrongInvite = await request('/auth/register', 'POST', { account: 'overflow@example.com', password, inviteCode: 'wrong-invite-code' })
  expect(wrongInvite.status).toBe(403)
  const extraField = await request('/auth/register', 'POST', { account: 'overflow@example.com', password, inviteCode, isAdmin: true })
  expect(extraField.status).toBe(400)
  const result = await request('/auth/register', 'POST', { account: 'overflow@example.com', password, inviteCode })
  expect(result.status).toBe(429)
  expect(result.data.error.code).toBe('ACCOUNT_LIMIT_REACHED')
  expect((await request('/auth/login', 'POST', { email: 'overflow@example.com', password })).status).toBe(401)
  expect(JSON.parse(readFileSync(file, 'utf8')).accounts).not.toHaveProperty('overflow@example.com')
})

it('allows only one concurrent duplicate registration and never overwrites an existing account', async () => {
  await start({ registrationCode: inviteCode, trustedProxyIps: ['127.0.0.1'] })
  const file = join(dir, 'state.json')
  const before = JSON.parse(readFileSync(file, 'utf8'))
  const [first, second] = await Promise.all([
    request('/auth/register', 'POST', { account: 'Race@Example.com', password, inviteCode }, undefined, { 'X-Forwarded-For': '198.51.100.1' }),
    request('/auth/register', 'POST', { account: ' race@example.com ', password, inviteCode }, undefined, { 'X-Forwarded-For': '198.51.100.2' }),
  ])
  expect([first.status, second.status].sort()).toEqual([201, 409])
  const created = first.status === 201 ? first : second
  const rejected = first.status === 201 ? second : first
  expect(rejected.data.error.code).toBe('ACCOUNT_EXISTS')
  expect(created.data.account).toBe('race@example.com')
  const persisted = JSON.parse(readFileSync(file, 'utf8'))
  expect(Object.keys(persisted.accounts)).toEqual([...Object.keys(before.accounts), 'race@example.com'])
  const overwrite = await request('/auth/register', 'POST', { account: ' RACE@example.com ', password: 'other-password-1234', inviteCode }, undefined, { 'X-Forwarded-For': '198.51.100.3' })
  expect(overwrite.status).toBe(409)
  expect((await request('/auth/login', 'POST', { email: 'race@example.com', password }, undefined, { 'X-Forwarded-For': '198.51.100.4' })).status).toBe(200)
  expect((await request('/auth/login', 'POST', { email: 'race@example.com', password: 'other-password-1234' }, undefined, { 'X-Forwarded-For': '198.51.100.5' })).status).toBe(401)
  expect(JSON.parse(readFileSync(file, 'utf8')).accounts).toHaveProperty('race@example.com')
})

it('reserves Web session capacity before creating accounts and releases reservations on failure', async () => {
  await start({ registrationCode: inviteCode, trustedProxyIps: ['127.0.0.1'] })
  const file = join(dir, 'state.json')
  const forwarded = (i: number) => ({ 'X-Forwarded-For': `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}` })
  const tokens: string[] = []
  for (let i = 0; i < 256; i += 1) {
    const response = await request('/auth/login', 'POST', { email: bootstrapAccount, password }, undefined, forwarded(i + 1))
    expect(response.status).toBe(200)
    tokens.push(response.data.token as string)
  }
  const fullLogin = await request('/auth/login', 'POST', { email: bootstrapAccount, password }, undefined, forwarded(300))
  expect(fullLogin.status).toBe(429)
  expect(fullLogin.headers.get('set-cookie')).toBeNull()
  const fullRegister = await request('/auth/register', 'POST', { account: 'overflow@example.com', password, inviteCode }, undefined, forwarded(301))
  expect(fullRegister.status).toBe(429)
  expect(fullRegister.data.error.code).toBe('RATE_LIMITED')
  expect(app!.store.hasAccount('overflow@example.com')).toBe(false)
  expect(JSON.parse(readFileSync(file, 'utf8')).accounts).not.toHaveProperty('overflow@example.com')
  expect((await request('/auth/logout', 'POST', undefined, tokens[0], forwarded(311))).status).toBe(200)
  expect((await request('/auth/login', 'POST', { email: 'overflow@example.com', password }, undefined, forwarded(302))).status).toBe(401)
  const overflow = await request('/auth/register', 'POST', { account: 'overflow@example.com', password, inviteCode }, undefined, forwarded(303))
  expect(overflow.status).toBe(201)
  tokens[0] = overflow.data.token as string
  await request('/auth/logout', 'POST', undefined, tokens[1], forwarded(312))
  const duplicate = await request('/auth/register', 'POST', { account: 'OVERFLOW@example.com', password, inviteCode }, undefined, forwarded(304))
  expect(duplicate.status).toBe(409)
  expect((await request('/auth/register', 'POST', { account: 'after-duplicate@example.com', password, inviteCode }, undefined, forwarded(305))).status).toBe(201)
  await request('/auth/logout', 'POST', undefined, tokens[2], forwarded(313))
  mkdirSync(file + '.tmp')
  const failedSave = await request('/auth/register', 'POST', { account: 'persist-fail@example.com', password, inviteCode }, undefined, forwarded(306))
  expect(failedSave.status).toBe(500)
  expect(app!.store.hasAccount('persist-fail@example.com')).toBe(false)
  expect(JSON.parse(readFileSync(file, 'utf8')).accounts).not.toHaveProperty('persist-fail@example.com')
  expect((await request('/auth/login', 'POST', { email: 'persist-fail@example.com', password }, undefined, forwarded(307))).status).toBe(401)
  rmSync(file + '.tmp', { recursive: true })
  expect((await request('/auth/register', 'POST', { account: 'persist-fail@example.com', password, inviteCode }, undefined, forwarded(308))).status).toBe(201)
  await request('/auth/logout', 'POST', undefined, tokens[3], forwarded(314))
  const beforeRace = app!.store.accountCount()
  const [race1, race2] = await Promise.all([
    request('/auth/register', 'POST', { account: 'race1@example.com', password, inviteCode }, undefined, forwarded(309)),
    request('/auth/register', 'POST', { account: 'race2@example.com', password, inviteCode }, undefined, forwarded(310)),
  ])
  expect([race1.status, race2.status].sort()).toEqual([201, 429])
  expect(app!.store.accountCount()).toBe(beforeRace + 1)
  expect(app!.store.hasAccount('race1@example.com') !== app!.store.hasAccount('race2@example.com')).toBe(true)
  await request('/auth/logout', 'POST', undefined, tokens[4], forwarded(315))
  const beforeMixed = app!.store.accountCount()
  const [loginRace, registerRace] = await Promise.all([
    request('/auth/login', 'POST', { email: bootstrapAccount, password }, undefined, forwarded(316)),
    request('/auth/register', 'POST', { account: 'race3@example.com', password, inviteCode }, undefined, forwarded(317)),
  ])
  expect([loginRace.status, registerRace.status]).toContain(429)
  expect([loginRace.status === 200, registerRace.status === 201].filter(Boolean)).toHaveLength(1)
  expect(app!.store.accountCount()).toBe(beforeMixed + (registerRace.status === 201 ? 1 : 0))
  expect(app!.store.hasAccount('race3@example.com')).toBe(registerRace.status === 201)
}, 120_000)

it('keeps multi-account refresh rotation, lost-response recovery and persistence rollback independent after restart', async () => {
  const file = join(dir, 'state.json')
  const store = new Store(file, bootstrapAccount, password)
  await store.createAccount(secondAccount, password)
  const hostA = deviceInput('host')
  const hostB = deviceInput('host')
  const tokensA = await store.register(hostA.descriptor, { ownerAccount: bootstrapAccount })
  const tokensB = await store.register(hostB.descriptor, { ownerAccount: secondAccount })
  const beforeFailure = readFileSync(file, 'utf8')
  mkdirSync(file + '.tmp')
  await expect(store.refresh(hostA.descriptor.deviceId, tokensA.refreshToken)).rejects.toThrow()
  expect(readFileSync(file, 'utf8')).toBe(beforeFailure)
  rmSync(file + '.tmp', { recursive: true })
  const rotatedA = await store.refresh(hostA.descriptor.deviceId, tokensA.refreshToken)
  expect(await store.refresh(hostA.descriptor.deviceId, tokensA.refreshToken)).toEqual(rotatedA)
  await expect(store.refresh(hostB.descriptor.deviceId, tokensA.refreshToken)).rejects.toThrow('AUTH_INVALID')
  const rotatedB = await store.refresh(hostB.descriptor.deviceId, tokensB.refreshToken)
  expect(rotatedB.refreshToken).not.toBe(tokensB.refreshToken)
  await store.flush()
  const restarted = new Store(file, bootstrapAccount, password)
  expect(await restarted.refresh(hostA.descriptor.deviceId, tokensA.refreshToken)).toEqual(rotatedA)
  expect(await restarted.refresh(hostB.descriptor.deviceId, tokensB.refreshToken)).toEqual(rotatedB)
  const nextA = await restarted.refresh(hostA.descriptor.deviceId, rotatedA.refreshToken)
  expect(nextA.refreshToken).not.toBe(rotatedA.refreshToken)
  expect(await restarted.refresh(hostA.descriptor.deviceId, rotatedA.refreshToken)).toEqual(nextA)
  const nextB = await restarted.refresh(hostB.descriptor.deviceId, rotatedB.refreshToken)
  expect(nextB.refreshToken).not.toBe(rotatedB.refreshToken)
  await expect(restarted.refresh(hostA.descriptor.deviceId, tokensA.refreshToken)).rejects.toThrow('AUTH_INVALID')
  await restarted.flush()
})

it('completes and recovers a second-account pairing under its explicit owner without adopting the deployment owner', async () => {
  const file = join(dir, 'state.json')
  const store = new Store(file, bootstrapAccount, password)
  await store.createAccount(secondAccount, password)
  const hostB = deviceInput('host')
  const mobileB = deviceInput('client')
  await store.register(hostB.descriptor, { ownerAccount: secondAccount })
  await store.register(mobileB.descriptor, { ownerAccount: secondAccount })
  const service = new PairingService(store)
  let created: Awaited<ReturnType<PairingService['createSession']>>
  let confirmed: Awaited<ReturnType<PairingService['confirm']>>
  try {
    ({ created, confirmed } = await completePairingFor(service, store, hostB, mobileB))
  } finally {
    await service.close()
    await store.flush()
  }
  expect(confirmed.state).toBe('completed')
  expect(confirmed.credentials?.account).toBe(secondAccount)
  expect(confirmed.credentials?.accountKind).toBe('standard')
  expect(store.get(hostB.descriptor.deviceId).ownerAccount).toBe(secondAccount)
  expect(store.get(mobileB.descriptor.deviceId).ownerAccount).toBe(secondAccount)
  const membership = store.membershipFor(hostB.descriptor.deviceId, mobileB.descriptor.deviceId)
  expect(membership?.membershipId).toEqual(expect.any(String))
  await store.flush()
  const restoredStore = new Store(file, bootstrapAccount, password)
  const restoredService = new PairingService(restoredStore)
  try {
    const statusPath = `/api/v1/device-pairing/sessions/${created.sessionId}/host/status`
    const statusRaw = '{}'
    const statusProof = computePairingProof(hostB.privateKey, created.serverPublicKey, created.sessionId, statusPath, statusRaw, 'host')
    const status = restoredService.status(created.sessionId, 'host', statusPath, statusRaw, {}, statusProof)
    expect(status.state).toBe('completed')
    expect(status.credentials?.account).toBe(secondAccount)
    expect(status.credentials?.accountKind).toBe('standard')
    expect(restoredStore.get(hostB.descriptor.deviceId).ownerAccount).toBe(secondAccount)
    expect(restoredStore.get(mobileB.descriptor.deviceId).ownerAccount).toBe(secondAccount)
    expect(restoredStore.membershipFor(hostB.descriptor.deviceId, mobileB.descriptor.deviceId)?.membershipId)
      .toBe(membership?.membershipId)
  } finally {
    await restoredService.close()
    await restoredStore.flush()
  }
})

it('preserves owner, kind and pairing restrictions on re-registration and refuses cross-account takeover', async () => {
  const file = join(dir, 'state.json')
  const store = new Store(file, bootstrapAccount, password)
  await store.createAccount(secondAccount, password)
  const hostA = deviceInput('host')
  const pairedHost = deviceInput('host')
  const pairedMobile = deviceInput('client')
  await store.register(hostA.descriptor, { ownerAccount: bootstrapAccount })
  await store.register(pairedMobile.descriptor, { ownerAccount: secondAccount })
  const service = new PairingService(store)
  try {
    await completePairingFor(service, store, pairedHost, pairedMobile)
  } finally {
    await service.close()
    await store.flush()
  }
  expect(store.getRaw(pairedHost.descriptor.deviceId)).toMatchObject({
    ownerAccount: secondAccount,
    accountKind: 'standard',
    pairingRestricted: true,
    inboundOnly: true,
  })
  expect(store.getRaw(pairedMobile.descriptor.deviceId)).toMatchObject({
    ownerAccount: secondAccount,
    accountKind: 'standard',
  })
  expect(store.getRaw(pairedMobile.descriptor.deviceId)).not.toHaveProperty('pairingRestricted')
  expect(store.getRaw(pairedMobile.descriptor.deviceId)).not.toHaveProperty('inboundOnly')

  await expect(store.register(pairedHost.descriptor, { ownerAccount: secondAccount }))
    .rejects.toThrow('DEVICE_SCOPE_REQUIRED')
  expect(store.getRaw(pairedHost.descriptor.deviceId)).toMatchObject({
    ownerAccount: secondAccount,
    accountKind: 'standard',
    pairingRestricted: true,
    inboundOnly: true,
  })

  const reenrolled = await store.register(hostA.descriptor, { ownerAccount: bootstrapAccount })
  expect(reenrolled.refreshToken).not.toBe('')
  expect(store.getRaw(hostA.descriptor.deviceId)).toMatchObject({
    ownerAccount: bootstrapAccount,
    accountKind: 'standard',
  })
  expect(store.getRaw(hostA.descriptor.deviceId)).not.toHaveProperty('pairingRestricted')
  expect(store.getRaw(hostA.descriptor.deviceId)).not.toHaveProperty('inboundOnly')

  await expect(store.register(pairedHost.descriptor, { ownerAccount: bootstrapAccount }))
    .rejects.toThrow('DEVICE_SCOPE_REQUIRED')
  expect(store.getRaw(pairedHost.descriptor.deviceId)).toMatchObject({
    ownerAccount: secondAccount,
    accountKind: 'standard',
    pairingRestricted: true,
    inboundOnly: true,
  })

  const hijack = { ...deviceInput('client').descriptor, identityKey: hostA.descriptor.identityKey }
  await expect(store.register(hijack, { ownerAccount: secondAccount })).rejects.toThrow('PEER_IDENTITY_MISMATCH')
  expect(store.getRaw(hijack.deviceId)).toBeUndefined()
  expect(store.getRaw(hostA.descriptor.deviceId)?.ownerAccount).toBe(bootstrapAccount)
})

it('revokes only the changed account devices and clears every pairing on bootstrap password change', async () => {
  const file = join(dir, 'state.json')
  const store = new Store(file, bootstrapAccount, password)
  await store.createAccount(secondAccount, password)
  const hostA = deviceInput('host')
  const mobileA = deviceInput('client')
  const hostB = deviceInput('host')
  const mobileB = deviceInput('client')
  const tokensA = await store.register(hostA.descriptor, { ownerAccount: bootstrapAccount })
  const mobileTokensA = await store.register(mobileA.descriptor, { ownerAccount: bootstrapAccount })
  const tokensB = await store.register(hostB.descriptor, { ownerAccount: secondAccount })
  const mobileTokensB = await store.register(mobileB.descriptor, { ownerAccount: secondAccount })
  const service = new PairingService(store)
  try {
    await service.createSession({ v: 1, device: hostA.descriptor })
    await service.createSession({ v: 1, device: hostB.descriptor })
  } finally {
    await service.close()
    await store.flush()
  }
  expect(store.loadPairings()).toHaveLength(2)
  const changed = new Store(file, bootstrapAccount, 'replacement-password')
  expect(changed.verifyPassword(bootstrapAccount, password)).toBe(false)
  expect(changed.verifyPassword(bootstrapAccount, 'replacement-password')).toBe(true)
  expect(changed.loadPairings()).toEqual([])
  expect(JSON.parse(readFileSync(file, 'utf8')).pairings).toBeUndefined()
  await expect(changed.refresh(hostA.descriptor.deviceId, tokensA.refreshToken)).rejects.toThrow('AUTH_INVALID')
  await expect(changed.refresh(mobileA.descriptor.deviceId, mobileTokensA.refreshToken)).rejects.toThrow('AUTH_INVALID')
  const rotatedHostB = await changed.refresh(hostB.descriptor.deviceId, tokensB.refreshToken)
  expect(rotatedHostB.refreshToken).not.toBe(tokensB.refreshToken)
  const rotatedMobileB = await changed.refresh(mobileB.descriptor.deviceId, mobileTokensB.refreshToken)
  expect(rotatedMobileB.refreshToken).not.toBe(mobileTokensB.refreshToken)
  await changed.flush()
})

it('rolls back multi-account writes after persistence failure without disturbing existing credentials', async () => {
  const file = join(dir, 'state.json')
  const store = new Store(file, bootstrapAccount, password)
  await store.createAccount(secondAccount, password)
  const host = deviceInput('host')
  const issued = await store.register(host.descriptor, { ownerAccount: secondAccount })
  const original = readFileSync(file, 'utf8')
  mkdirSync(file + '.tmp')
  await expect(store.createAccount('third@example.com', password)).rejects.toThrow()
  expect(store.hasAccount('third@example.com')).toBe(false)
  expect(store.accountCount()).toBe(2)
  expect(readFileSync(file, 'utf8')).toBe(original)
  rmSync(file + '.tmp', { recursive: true })
  const rotated = await store.refresh(host.descriptor.deviceId, issued.refreshToken)
  expect(rotated.refreshToken).not.toBe(issued.refreshToken)

  const afterRefresh = readFileSync(file, 'utf8')
  const unused = deviceInput('host')
  mkdirSync(file + '.tmp')
  await expect(store.register(unused.descriptor, { ownerAccount: secondAccount })).rejects.toThrow()
  expect(store.getRaw(unused.descriptor.deviceId)).toBeUndefined()
  expect(store.accountCount()).toBe(2)
  expect(readFileSync(file, 'utf8')).toBe(afterRefresh)
  rmSync(file + '.tmp', { recursive: true })
  expect(await store.refresh(host.descriptor.deviceId, issued.refreshToken)).toEqual(rotated)
  await store.flush()
})

it('normalizes mixed-case owners on load for password revocation and membership checks', async () => {
  const file = join(dir, 'state.json')
  const store = new Store(file, bootstrapAccount, password)
  await store.createAccount(secondAccount, password)
  const hostA = deviceInput('host')
  const mobileA = deviceInput('client')
  const hostB = deviceInput('host')
  const tokensA = await store.register(hostA.descriptor, { ownerAccount: bootstrapAccount })
  const tokensB = await store.register(hostB.descriptor, { ownerAccount: secondAccount })
  const service = new PairingService(store)
  try {
    await completePairingFor(service, store, hostA, mobileA)
  } finally {
    await service.close()
    await store.flush()
  }
  const state = JSON.parse(readFileSync(file, 'utf8'))
  const membershipKey = Object.keys(state.memberships)[0]!
  const membershipId = state.memberships[membershipKey].membershipId
  state.devices[hostA.descriptor.deviceId].ownerAccount = ' OWNER@EXAMPLE.COM '
  state.devices[mobileA.descriptor.deviceId].ownerAccount = 'Owner@Example.com'
  state.devices[hostB.descriptor.deviceId].ownerAccount = ' SECOND@EXAMPLE.COM '
  state.memberships[membershipKey].ownerAccount = 'Owner@Example.com'
  writeFileSync(file, JSON.stringify(state))
  const restarted = new Store(file, bootstrapAccount, 'replacement-password')
  expect(restarted.get(hostA.descriptor.deviceId).ownerAccount).toBe(bootstrapAccount)
  expect(restarted.get(mobileA.descriptor.deviceId).ownerAccount).toBe(bootstrapAccount)
  expect(restarted.get(hostB.descriptor.deviceId).ownerAccount).toBe(secondAccount)
  expect(restarted.membershipFor(hostA.descriptor.deviceId, mobileA.descriptor.deviceId)?.membershipId)
    .toBe(membershipId)
  await expect(restarted.refresh(hostA.descriptor.deviceId, tokensA.refreshToken)).rejects.toThrow('AUTH_INVALID')
  const rotatedB = await restarted.refresh(hostB.descriptor.deviceId, tokensB.refreshToken)
  expect(rotatedB.refreshToken).not.toBe(tokensB.refreshToken)
  await restarted.flush()
  const persisted = JSON.parse(readFileSync(file, 'utf8'))
  expect(persisted.devices[hostA.descriptor.deviceId].ownerAccount).toBe(bootstrapAccount)
  expect(persisted.memberships[membershipKey].ownerAccount).toBe(bootstrapAccount)
})

it('migrates v1/v2 pairings using the original persisted account and survives v3 case changes', async () => {
  for (const version of [1, 2] as const) {
    const legacyFile = join(dir, `legacy-v${version}.json`)
    const salt = randomBytes(16).toString('hex')
    const verifier = scryptSync(password, salt, 32).toString('hex')
    const host = deviceInput('host')
    const sessionId = randomUUID()
    const session = {
      sessionId,
      state: 'created',
      createdAt: Date.now(),
      expiresAt: Date.now() + 60_000,
      recoverUntil: Date.now() + 120_000,
      serverPrivateKey: 'key',
      serverPublicKey: 'public',
      scanSecretHash: 'scan',
      host: { ...host.descriptor, clientVersion: 'test', harnessVersion: null },
      mobile: null,
      claimBodyHash: null,
      verificationCode: undefined,
      attemptConsumed: false,
      submissionId: null,
      confirmBodyHash: null,
      failureReason: null,
      hostCredentials: null,
      mobileCredentials: null,
    }
    const originalAccount = 'Owner@Example.com'
    const legacyKey = scryptSync(password, JSON.stringify(['dsh-pairing-storage/v1', originalAccount, salt]), 32)
    const iv = randomBytes(12)
    const cipher = createCipheriv('aes-256-gcm', legacyKey, iv)
    cipher.setAAD(Buffer.from(sessionId))
    const ciphertext = Buffer.concat([cipher.update(JSON.stringify(session)), cipher.final()])
    const sealed = Buffer.concat([iv, cipher.getAuthTag(), ciphertext]).toString('base64url')
    writeFileSync(legacyFile, JSON.stringify({
      version,
      account: originalAccount,
      salt,
      verifier,
      devices: {},
      tokens: {},
      pairings: { [sessionId]: sealed },
    }))
    const migrated = new Store(legacyFile, 'owner@example.com', password)
    expect(migrated.loadPairings()).toEqual([session])
    await migrated.flush()
    expect(JSON.parse(readFileSync(legacyFile, 'utf8')).pairingAccount).toBe(originalAccount)
    const restarted = new Store(legacyFile, 'OWNER@EXAMPLE.COM', password)
    expect(restarted.loadPairings()).toEqual([session])
    await restarted.flush()
  }

  const freshFile = join(dir, 'fresh-v3.json')
  const freshAccount = 'Original@Example.com'
  const fresh = new Store(freshFile, freshAccount, password)
  const freshHost = deviceInput('host')
  await fresh.register(freshHost.descriptor, { ownerAccount: freshAccount })
  const service = new PairingService(fresh)
  try {
    await service.createSession({ v: 1, device: freshHost.descriptor })
  } finally {
    await service.close()
    await fresh.flush()
  }
  const seeded = fresh.loadPairings()
  expect(seeded).toHaveLength(1)
  const restartedFresh = new Store(freshFile, 'original@example.com', password)
  expect(restartedFresh.loadPairings()).toEqual(seeded)
  await restartedFresh.flush()
})
