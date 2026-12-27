import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, randomUUID, scryptSync, timingSafeEqual } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { mkdir, rename, writeFile } from 'node:fs/promises'
import { dirname } from 'node:path'
import { accountDeviceDescriptorSchema, type AccountDeviceDescriptor } from '@ds-harness-remote/protocol'
import { z } from 'zod'
import type { PairingSession } from './pairing.js'

const TOKEN_SERIALIZE_CHUNK_SIZE = 512
const TOUCH_DEBOUNCE_MS = 250
export const MAX_ACCOUNTS = 1024
export const PASSWORD_MIN_LENGTH = 12
export const PASSWORD_MAX_LENGTH = 1024
const DUMMY_SALT = 'dsh-account-verifier-dummy-salt'
const SAFE_ERROR_NAME = /^[A-Za-z][A-Za-z0-9]{0,31}$/
const SAFE_ERROR_CODE = /^[A-Z0-9_]{1,32}$/

/** Account keys are normalized emails; the normalized value is immutable. */
export function normalizeAccount(account: string): string {
  return account.trim().toLowerCase()
}

export function redactPersistError(error: unknown): { errorName: string; errorCode?: string } {
  let errorName = 'Error'
  try {
    const name = error instanceof Error ? error.name : undefined
    if (typeof name === 'string' && SAFE_ERROR_NAME.test(name)) errorName = name
  } catch {
    errorName = 'Error'
  }
  let errorCode: string | undefined
  try {
    const code = (error as { code?: unknown } | null | undefined)?.code
    if (typeof code === 'string' && SAFE_ERROR_CODE.test(code)) errorCode = code
  } catch {
    errorCode = undefined
  }
  return errorCode !== undefined ? { errorName, errorCode } : { errorName }
}

export class ApiError extends Error {
  constructor(readonly code: string, readonly status = 400, readonly auditReason?: string) { super(code) }
}
export const hash = (value: string): string => createHash('sha256').update(value).digest('hex')
export const secret = (): string => randomBytes(32).toString('base64url')
export const equal = (left: string, right: string): boolean => timingSafeEqual(Buffer.from(hash(left)), Buffer.from(hash(right)))
const tokenSchema = z.object({
  kind: z.enum(['access', 'refresh']), deviceId: z.string(), expires: z.number(), used: z.boolean(),
  recovery: z.object({ nonce: z.string().regex(/^[A-Za-z0-9_-]{43}$/), accessExpires: z.number().int().positive() }).optional(),
})
const savedDeviceSchema = z.object({
  descriptor: accountDeviceDescriptorSchema,
  revoked: z.boolean(),
  lastSeenAt: z.number(),
  ownerAccount: z.string().min(1).max(320).optional(),
  accountKind: z.enum(['standard', 'device_only']).optional(),
  pairingRestricted: z.boolean().optional(),
  inboundOnly: z.boolean().optional(),
})
const savedMembershipSchema = z.object({
  membershipId: z.string().min(1).max(128),
  hostDeviceId: z.string().min(1).max(128),
  clientDeviceId: z.string().min(1).max(128),
  ownerAccount: z.string().min(1).max(320),
  authorizedAt: z.number().int().nonnegative().safe(),
  revoked: z.boolean(),
})
const accountRecordSchema = z.object({
  salt: z.string().min(1),
  verifier: z.string().min(1),
})
const legacyStateSchema = z.object({
  // V1 readers discard unknown fields on startup, including every access restriction.
  version: z.union([z.literal(1), z.literal(2)]),
  pairings: z.record(z.string().uuid(), z.string()).optional(),
  account: z.string(),
  salt: z.string(),
  verifier: z.string(),
  devices: z.record(z.string(), savedDeviceSchema),
  memberships: z.record(z.string(), savedMembershipSchema).optional(),
  tokens: z.record(z.string(), tokenSchema),
})
export const stateSchema = z.object({
  version: z.literal(3),
  configuredAccount: z.string().min(1),
  pairingAccount: z.string().min(1).max(320),
  accounts: z.record(z.string(), accountRecordSchema),
  pairingSalt: z.string().min(1),
  pairings: z.record(z.string().uuid(), z.string()).optional(),
  devices: z.record(z.string(), savedDeviceSchema),
  memberships: z.record(z.string(), savedMembershipSchema).optional(),
  tokens: z.record(z.string(), tokenSchema),
})
const persistedStateSchema = z.union([stateSchema, legacyStateSchema])
export type PersistedV3State = z.infer<typeof stateSchema>
export type AccountPasswordRecord = z.infer<typeof accountRecordSchema>
export type SavedDevice = z.infer<typeof savedDeviceSchema>
export type SavedMembership = z.infer<typeof savedMembershipSchema>
type SavedToken = z.infer<typeof tokenSchema>
type SaveSnapshot = {
  pairings?: Record<string, string>
  devices?: Record<string, SavedDevice>
  memberships?: Record<string, SavedMembership>
  tokens?: Record<string, SavedToken>
  accounts?: Record<string, z.infer<typeof accountRecordSchema>>
}
type SaveOptions = { fromTouchTimer?: boolean }
export type IssuedTokens = { accessToken: string; refreshToken: string; accessTokenExpiresAt: number; refreshTokenExpiresAt: number }

export function createPasswordRecord(password: string): AccountPasswordRecord {
  const salt = secret()
  return { salt, verifier: scryptSync(password, salt, 32).toString('hex') }
}

export function verifyPasswordRecord(record: AccountPasswordRecord | undefined, password: string): boolean {
  const actual = scryptSync(password, record?.salt ?? DUMMY_SALT, 32).toString('hex')
  return record !== undefined && equal(actual, record.verifier)
}

export type PasswordVerification =
  | { ok: true }
  | { ok: false; reason: 'unknown_account' | 'wrong_password' }


export interface PairingDeviceInput {
  deviceId: string
  name: string
  role: 'host' | 'client'
  platform: string
  identityKey: string
  clientVersion: string | null
  harnessVersion: string | null
}

export interface PairingSideCredentials {
  account: string
  accountKind: 'standard' | 'device_only'
  device: PairingDeviceInput
  inboundOnly: boolean
  pairingRestricted: boolean
  tokens: IssuedTokens
}

export type CompletePairingResult =
  | { ok: true; membershipId: string; hostCredentials: PairingSideCredentials; mobileCredentials: PairingSideCredentials }
  | { ok: false; failureReason: string }

function membershipKey(hostDeviceId: string, clientDeviceId: string): string {
  return `${hostDeviceId}:${clientDeviceId}`
}

// Domain-separated HMACs keyed by the presented bearer, NOT its stored digest.
// The nonce alone cannot recover credentials from a copy of state.json.
function successor(token: string, nonce: string, deviceId: string) {
  const derive = (kind: string) => createHmac('sha256', token)
    .update(JSON.stringify(['ds-harness-remote/refresh/v1', deviceId, nonce, kind])).digest('base64url')
  return { accessToken: derive('access'), refreshToken: derive('refresh') }
}

/** Single-process store. Pairing recovery records are sealed separately from token digests. */
export class Store {
  private state: z.infer<typeof stateSchema>
  private readonly pairingKey: Buffer
  readonly account: string
  private writeQueue: Promise<void> = Promise.resolve()
  private touchTimer: ReturnType<typeof setTimeout> | undefined
  private touchDirty = false
  onInvalidate: (id: string) => void = () => {}
  onRevokePair: (hostId: string, clientId: string) => void = () => {}
  onPersistError: (error: unknown) => void = error => {
    const { errorName, errorCode } = redactPersistError(error)
    console.error('Store background save failed:', errorCode ? `${errorName} (${errorCode})` : errorName)
  }
  constructor(private readonly file: string, account: string, password: string, pairingEnabled = true) {
    this.account = normalizeAccount(account)
    const previous = existsSync(file) ? persistedStateSchema.parse(JSON.parse(readFileSync(file, 'utf8'))) : undefined
    const pairingAccount = previous && previous.version !== 3 ? previous.account.trim() : account.trim()
    if (previous && previous.version === 3) {
      if (normalizeAccount(previous.configuredAccount) !== this.account) {
        throw new Error('Configured account does not match persisted store state.')
      }
      if (normalizeAccount(previous.pairingAccount) !== this.account) {
        throw new Error('Invalid store state: pairing account does not match configured account.')
      }
      const accounts: typeof previous.accounts = {}
      for (const [key, value] of Object.entries(previous.accounts)) {
        const normalized = normalizeAccount(key)
        if (Object.hasOwn(accounts, normalized)) {
          throw new Error('Invalid store state: conflicting normalized account.')
        }
        accounts[normalized] = value
      }
      const record = Object.hasOwn(accounts, this.account) ? accounts[this.account] : undefined
      if (!record) throw new Error('Invalid store state: configured account is missing.')
      const devices: Record<string, SavedDevice> = {}
      for (const [id, device] of Object.entries(previous.devices)) {
        if (!device.ownerAccount) throw new Error('Invalid store state: device owner is missing.')
        const owner = normalizeAccount(device.ownerAccount)
        if ((device.accountKind ?? 'device_only') === 'standard' && !Object.hasOwn(accounts, owner)) {
          throw new Error('Invalid store state: device owner is unknown.')
        }
        devices[id] = { ...device, ownerAccount: owner }
      }
      const memberships: Record<string, SavedMembership> = {}
      for (const [key, membership] of Object.entries(previous.memberships ?? {})) {
        const owner = normalizeAccount(membership.ownerAccount)
        if (!Object.hasOwn(accounts, owner)) {
          const host = devices[membership.hostDeviceId]
          const client = devices[membership.clientDeviceId]
          const legacyDeviceOnly = host !== undefined && client !== undefined
            && (host.accountKind ?? 'device_only') === 'device_only'
            && (client.accountKind ?? 'device_only') === 'device_only'
            && normalizeAccount(host.ownerAccount ?? '') === owner
            && normalizeAccount(client.ownerAccount ?? '') === owner
          if (!legacyDeviceOnly) throw new Error('Invalid store state: membership owner is unknown.')
        }
        memberships[key] = { ...membership, ownerAccount: owner }
      }
      const verifier = scryptSync(password, record.salt, 32).toString('hex')
      const passwordChanged = !equal(record.verifier, verifier)
      // The stored login verifier must not be sufficient to open recovery records.
      this.pairingKey = scryptSync(password, JSON.stringify(['dsh-pairing-storage/v1', previous.pairingAccount, previous.pairingSalt]), 32)
      this.state = {
        ...previous,
        configuredAccount: this.account,
        accounts,
        devices,
        ...(Object.keys(memberships).length > 0 ? { memberships } : {}),
      }
      if (Object.keys(memberships).length === 0) delete this.state.memberships
      if (passwordChanged) {
        this.state.accounts[this.account] = { salt: record.salt, verifier }
        this.revokeAccountTokens(this.account)
        delete this.state.pairings
      }
      if (!pairingEnabled) delete this.state.pairings
      this.saveSync()
      return
    }
    const salt = previous?.salt ?? secret()
    const verifier = scryptSync(password, salt, 32).toString('hex')
    const pairingSalt = previous?.salt ?? secret()
    this.pairingKey = scryptSync(password, JSON.stringify(['dsh-pairing-storage/v1', pairingAccount, pairingSalt]), 32)
    if (!previous) {
      this.state = {
        version: 3,
        configuredAccount: this.account,
        pairingAccount,
        accounts: { [this.account]: { salt, verifier } },
        pairingSalt,
        devices: {},
        tokens: {},
      }
      if (!pairingEnabled) delete this.state.pairings
      this.saveSync()
      return
    }
    if (normalizeAccount(previous.account) !== this.account) {
      throw new Error('Configured account does not match persisted store state.')
    }
    const passwordChanged = !equal(previous.verifier, verifier)
    const devices: Record<string, SavedDevice> = {}
    for (const [id, device] of Object.entries(previous.devices)) {
      const owner = device.ownerAccount ? normalizeAccount(device.ownerAccount) : this.account
      devices[id] = {
        ...device,
        ownerAccount: owner,
        accountKind: device.accountKind ?? (owner === this.account ? 'standard' : 'device_only'),
      }
    }
    const memberships: Record<string, SavedMembership> = {}
    for (const [key, membership] of Object.entries(previous.memberships ?? {})) {
      memberships[key] = { ...membership, ownerAccount: normalizeAccount(membership.ownerAccount) }
    }
    const tokens: Record<string, SavedToken> = {}
    for (const [key, token] of Object.entries(previous.tokens)) {
      if (passwordChanged && devices[token.deviceId]?.ownerAccount === this.account) continue
      tokens[key] = token
    }
    this.state = {
      version: 3,
      configuredAccount: this.account,
      pairingAccount,
      accounts: { [this.account]: { salt, verifier } },
      pairingSalt,
      devices,
      ...(Object.keys(memberships).length > 0 ? { memberships } : {}),
      tokens,
      ...(!passwordChanged && pairingEnabled && previous.pairings ? { pairings: previous.pairings } : {}),
    }
    this.saveSync()
  }
  private revokeAccountTokens(account: string): void {
    const owner = normalizeAccount(account)
    for (const key of Object.keys(this.state.tokens)) {
      const token = this.state.tokens[key]!
      const device = this.getRaw(token.deviceId)
      if (device?.ownerAccount && normalizeAccount(device.ownerAccount) === owner) delete this.state.tokens[key]
    }
  }
  private saveSync(): void {
    mkdirSync(dirname(this.file), { recursive: true, mode: 0o700 })
    const tmp = `${this.file}.tmp`
    writeFileSync(tmp, JSON.stringify(this.state), { mode: 0o600 })
    renameSync(tmp, this.file)
  }
  private save(snapshot?: SaveSnapshot, options?: SaveOptions): Promise<void> {
    return this.saveAsync(snapshot, options)
  }
  private enqueue<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.writeQueue.then(fn, fn)
    this.writeQueue = run.then(() => undefined, () => undefined)
    return run
  }
  private scheduleTouchFlush(): void {
    if (this.touchTimer) return
    this.touchTimer = setTimeout(() => {
      this.touchTimer = undefined
      if (!this.touchDirty) return
      this.enqueue(async () => {
        if (!this.touchDirty) return
        await this.save(undefined, { fromTouchTimer: true })
      }).catch(error => {
        this.onPersistError(error)
      })
    }, TOUCH_DEBOUNCE_MS)
    this.touchTimer.unref()
  }
  private async saveAsync(snapshot?: SaveSnapshot, options?: SaveOptions): Promise<void> {
    const hadPendingTouch = this.touchDirty
    const hadPendingTimer = this.touchTimer !== undefined
    if (this.touchTimer) {
      clearTimeout(this.touchTimer)
      this.touchTimer = undefined
    }
    this.touchDirty = false
    try {
      const devices = snapshot?.devices ?? this.state.devices
      const memberships = snapshot?.memberships ?? this.state.memberships
      const tokens = snapshot?.tokens ?? this.state.tokens
      const pairings = snapshot?.pairings ?? this.state.pairings
      const accounts = snapshot?.accounts ?? this.state.accounts
      const header = JSON.stringify({
        ...(pairings && Object.keys(pairings).length > 0 ? { pairings } : {}),
        version: 3,
        configuredAccount: this.state.configuredAccount,
        pairingAccount: this.state.pairingAccount,
        accounts,
        pairingSalt: this.state.pairingSalt,
        devices,
        ...(memberships && Object.keys(memberships).length > 0 ? { memberships } : {}),
      })
      const tokenKeys = Object.keys(tokens)
      const parts: string[] = [header.slice(0, -1), ',"tokens":{']
      for (let i = 0; i < tokenKeys.length; i += TOKEN_SERIALIZE_CHUNK_SIZE) {
        if (i > 0) await new Promise<void>(resolve => setImmediate(resolve))
        const end = Math.min(i + TOKEN_SERIALIZE_CHUNK_SIZE, tokenKeys.length)
        const chunk: string[] = []
        for (let j = i; j < end; j++) {
          const key = tokenKeys[j]!
          const value = tokens[key]
          if (value === undefined) continue
          chunk.push(`${JSON.stringify(key)}:${JSON.stringify(value)}`)
        }
        if (chunk.length > 0) {
          if (parts.length > 2) parts.push(',')
          parts.push(chunk.join(','))
        }
      }
      parts.push('}}')
      const payload = parts.join('')
      await mkdir(dirname(this.file), { recursive: true, mode: 0o700 })
      const tmp = `${this.file}.tmp`
      await writeFile(tmp, payload, { mode: 0o600 })
      await rename(tmp, this.file)
    } catch (error) {
      if (hadPendingTouch) {
        this.touchDirty = true
        if (hadPendingTimer && !options?.fromTouchTimer) this.scheduleTouchFlush()
      }
      throw error
    }
  }
  private sealPairing(session: PairingSession): string {
    const iv = randomBytes(12)
    const cipher = createCipheriv('aes-256-gcm', this.pairingKey, iv)
    cipher.setAAD(Buffer.from(session.sessionId))
    const ciphertext = Buffer.concat([cipher.update(JSON.stringify(session)), cipher.final()])
    return Buffer.concat([iv, cipher.getAuthTag(), ciphertext]).toString('base64url')
  }

  loadPairings(): PairingSession[] {
    return Object.entries(this.state.pairings ?? {}).map(([id, value]) => {
      const data = Buffer.from(value, 'base64url')
      const decipher = createDecipheriv('aes-256-gcm', this.pairingKey, data.subarray(0, 12))
      decipher.setAAD(Buffer.from(id))
      decipher.setAuthTag(data.subarray(12, 28))
      const plaintext = Buffer.concat([decipher.update(data.subarray(28)), decipher.final()])
      try {
        const session = JSON.parse(plaintext.toString()) as PairingSession
        if (session.sessionId !== id) throw new Error('Invalid pairing record')
        return session
      } finally {
        plaintext.fill(0)
      }
    })
  }

  async savePairings(updates: PairingSession[], removed: string[] = []): Promise<void> {
    await this.enqueue(async () => {
      const pairings = { ...this.state.pairings }
      for (const id of removed) delete pairings[id]
      for (const session of updates) pairings[session.sessionId] = this.sealPairing(session)
      await this.save({ pairings })
      this.state.pairings = pairings
    })
  }

  canRecoverPairing(credentials: PairingSideCredentials): boolean {
    if (credentials.accountKind !== 'standard') return false
    const owner = normalizeAccount(credentials.account)
    if (!this.hasAccount(owner)) return false
    const device = this.getRaw(credentials.device.deviceId)
    if (!device || device.revoked || this.standardOwner(device) !== owner) return false
    const token = this.state.tokens[hash(credentials.tokens.refreshToken)]
    return token?.kind === 'refresh' && token.deviceId === credentials.device.deviceId
      && !token.used && token.expires > Date.now()
  }

  hasAccount(account: string): boolean {
    return Object.hasOwn(this.state.accounts, normalizeAccount(account))
  }
  accountCount(): number {
    return Object.keys(this.state.accounts).length
  }
  verifyPasswordDetailed(account: string, password: string): PasswordVerification {
    const key = normalizeAccount(account)
    const record = Object.hasOwn(this.state.accounts, key) ? this.state.accounts[key] : undefined
    if (!verifyPasswordRecord(record, password)) {
      return { ok: false, reason: record === undefined ? 'unknown_account' : 'wrong_password' }
    }
    return { ok: true }
  }
  verifyPassword(account: string, password: string): boolean {
    return this.verifyPasswordDetailed(account, password).ok
  }
  async changePassword(account: string, currentPassword: string, newPassword: string): Promise<{ revokedDeviceIds: string[] }> {
    return this.enqueue(async () => {
      const key = normalizeAccount(account)
      if (key === this.account) throw new ApiError('ACCOUNT_MANAGED_BY_ENV', 403)
      if (typeof newPassword !== 'string' || newPassword.length < PASSWORD_MIN_LENGTH || newPassword.length > PASSWORD_MAX_LENGTH) {
        throw new ApiError('INVALID_MESSAGE', 400)
      }
      const verification = this.verifyPasswordDetailed(key, currentPassword)
      if (!verification.ok) throw new ApiError('CURRENT_PASSWORD_INVALID', 400, verification.reason)
      if (newPassword === currentPassword) throw new ApiError('PASSWORD_UNCHANGED', 400)
      return await this.replaceAccountPassword(key, newPassword)
    })
  }
  /**
   * Operator-initiated reset for a normal account. The bootstrap account is
   * always refused here; callers must treat this as a privileged local action.
   */
  async resetPassword(account: string, newPassword: string): Promise<{ revokedDeviceIds: string[] }> {
    return this.enqueue(async () => {
      const key = normalizeAccount(account)
      if (key === this.account) throw new ApiError('ACCOUNT_MANAGED_BY_ENV', 403)
      if (typeof newPassword !== 'string' || newPassword.length < PASSWORD_MIN_LENGTH || newPassword.length > PASSWORD_MAX_LENGTH) {
        throw new ApiError('INVALID_MESSAGE', 400)
      }
      if (!this.hasAccount(key)) throw new ApiError('ACCOUNT_NOT_FOUND', 404, 'unknown_account')
      return await this.replaceAccountPassword(key, newPassword)
    })
  }
  private async replaceAccountPassword(key: string, newPassword: string): Promise<{ revokedDeviceIds: string[] }> {
    const accounts = { ...this.state.accounts, [key]: createPasswordRecord(newPassword) }
    const tokens: Record<string, SavedToken> = {}
    const revokedDeviceIds = new Set<string>()
    for (const [tokenKey, token] of Object.entries(this.state.tokens)) {
      const device = this.getRaw(token.deviceId)
      if (device?.ownerAccount && normalizeAccount(device.ownerAccount) === key) {
        revokedDeviceIds.add(token.deviceId)
        continue
      }
      tokens[tokenKey] = token
    }
    await this.save({ accounts, tokens })
    this.state.accounts = accounts
    this.state.tokens = tokens
    for (const deviceId of revokedDeviceIds) {
      try {
        this.onInvalidate(deviceId)
      } catch {
        // Persistence already succeeded; keep trying the remaining devices.
      }
    }
    return { revokedDeviceIds: [...revokedDeviceIds] }
  }
  async createAccount(account: string, password: string): Promise<void> {
    return this.enqueue(async () => {
      const key = normalizeAccount(account)
      if (Object.hasOwn(this.state.accounts, key)) throw new ApiError('ACCOUNT_EXISTS', 409)
      if (Object.keys(this.state.accounts).length >= MAX_ACCOUNTS) throw new ApiError('ACCOUNT_LIMIT_REACHED', 429)
      const salt = secret()
      const accounts = {
        ...this.state.accounts,
        [key]: { salt, verifier: scryptSync(password, salt, 32).toString('hex') },
      }
      await this.save({ accounts })
      this.state.accounts = accounts
    })
  }
  get(id: string): SavedDevice {
    const d = Object.hasOwn(this.state.devices, id) ? this.state.devices[id] : undefined
    if (!d) throw new ApiError('DEVICE_NOT_FOUND', 404)
    if (d.revoked) throw new ApiError('DEVICE_REVOKED', 403)
    if (this.standardOwner(d) === undefined) throw new ApiError('DEVICE_SCOPE_REQUIRED', 403)
    return d
  }
  getRaw(id: string): SavedDevice | undefined {
    return Object.hasOwn(this.state.devices, id) ? this.state.devices[id] : undefined
  }
  private hasOtherDeviceWithKey(deviceId: string, identityKey: string): boolean {
    return Object.values(this.state.devices).some(d => d.descriptor.deviceId !== deviceId && d.descriptor.identityKey === identityKey)
  }
  // A standard device belongs only to an explicitly recorded, existing account.
  // Legacy device-only records are retained to prevent identity reuse but are
  // never silently transferred to a Web account.
  private standardOwner(d: SavedDevice): string | undefined {
    if (!d.ownerAccount || this.accountKindOf(d) !== 'standard') return undefined
    const owner = normalizeAccount(d.ownerAccount)
    return this.hasAccount(owner) ? owner : undefined
  }
  list(): SavedDevice[] {
    return Object.values(this.state.devices).filter(d => !d.revoked && this.standardOwner(d) !== undefined)
  }
  ownerOf(d: SavedDevice): string {
    if (!d.ownerAccount) throw new ApiError('DEVICE_SCOPE_REQUIRED', 403)
    return normalizeAccount(d.ownerAccount)
  }
  accountKindOf(d: SavedDevice): 'standard' | 'device_only' {
    return d.accountKind ?? 'device_only'
  }
  isPairingRestricted(d: SavedDevice): boolean { return d.pairingRestricted === true }
  isInboundOnly(d: SavedDevice): boolean { return d.inboundOnly === true }
  listForAccount(account: string): SavedDevice[] {
    const owner = normalizeAccount(account)
    return this.list().filter(d => this.standardOwner(d) === owner)
  }
  membershipFor(sourceId: string, targetId: string): { membershipId: string; authorizedAt: number } | undefined {
    const source = this.getRaw(sourceId)
    const target = this.getRaw(targetId)
    if (!source || !target || source.revoked || target.revoked) return undefined
    if (source.descriptor.role === target.descriptor.role) return undefined
    const owner = this.standardOwner(source)
    if (owner === undefined || this.standardOwner(target) !== owner) return undefined
    const hostId = source.descriptor.role === 'host' ? sourceId : targetId
    const clientId = source.descriptor.role === 'client' ? sourceId : targetId
    const key = membershipKey(hostId, clientId)
    const edge = this.state.memberships && Object.hasOwn(this.state.memberships, key)
      ? this.state.memberships[key]
      : undefined
    if (edge?.revoked) return undefined
    if (edge && !edge.revoked && normalizeAccount(edge.ownerAccount) === owner) {
      return { membershipId: edge.membershipId, authorizedAt: edge.authorizedAt }
    }
    if (!this.isPairingRestricted(source) && !this.isPairingRestricted(target)) {
      return { membershipId: `account:${hash(JSON.stringify([owner, hostId, clientId]))}`, authorizedAt: 0 }
    }
    return undefined
  }
  listVisibleHosts(clientId: string): Array<{ device: SavedDevice; membershipId: string }> {
    const client = this.get(clientId)
    if (client.descriptor.role !== 'client') throw new ApiError('MEMBERSHIP_REQUIRED', 403)
    const out: Array<{ device: SavedDevice; membershipId: string }> = []
    for (const d of this.list()) {
      if (d.descriptor.role !== 'host') continue
      const membership = this.membershipFor(clientId, d.descriptor.deviceId)
      if (membership) out.push({ device: d, membershipId: membership.membershipId })
    }
    return out
  }
  listMemberships(deviceId: string, limit = 50, cursor?: string): {
    items: Array<{ membershipId: string; authorizedAt: number; peer: PairingDeviceInput }>
    nextCursor: string | null
  } {
    const source = this.get(deviceId)
    const all: Array<{ membershipId: string; authorizedAt: number; peer: PairingDeviceInput }> = []
    for (const d of this.list()) {
      if (d.descriptor.deviceId === deviceId || d.descriptor.role === source.descriptor.role) continue
      const membership = this.membershipFor(deviceId, d.descriptor.deviceId)
      if (!membership) continue
      all.push({
        membershipId: membership.membershipId,
        authorizedAt: membership.authorizedAt,
        peer: {
          deviceId: d.descriptor.deviceId,
          name: d.descriptor.name,
          role: d.descriptor.role,
          platform: d.descriptor.platform,
          identityKey: d.descriptor.identityKey,
          clientVersion: d.descriptor.clientVersion ?? null,
          harnessVersion: d.descriptor.role === 'host' ? (d.descriptor.harnessVersion ?? null) : null,
        },
      })
    }
    all.sort((a, b) => a.membershipId < b.membershipId ? -1 : a.membershipId > b.membershipId ? 1 : 0)
    const filtered = cursor ? all.filter(item => item.membershipId > cursor) : all
    const items = filtered.slice(0, limit)
    const nextCursor = filtered.length > limit ? items.at(-1)!.membershipId : null
    return { items, nextCursor }
  }
  async revokeMembership(deviceId: string, peerDeviceId: string, options?: { authorize?: () => void }): Promise<void> {
    await this.enqueue(async () => {
      options?.authorize?.()
      const source = this.get(deviceId)
      const target = this.getRaw(peerDeviceId)
      if (!target || target.revoked) throw new ApiError('MEMBERSHIP_REQUIRED', 403)
      const existing = this.membershipFor(deviceId, peerDeviceId)
      if (!existing) throw new ApiError('MEMBERSHIP_REQUIRED', 403)
      const hostId = source.descriptor.role === 'host' ? deviceId : peerDeviceId
      const clientId = source.descriptor.role === 'client' ? deviceId : peerDeviceId
      const key = membershipKey(hostId, clientId)
      const candidateMemberships: Record<string, SavedMembership> = {
        ...(this.state.memberships ?? {}),
        [key]: {
          membershipId: existing.membershipId,
          hostDeviceId: hostId,
          clientDeviceId: clientId,
          ownerAccount: this.ownerOf(source),
          authorizedAt: existing.authorizedAt,
          revoked: true,
        },
      }
      await this.save({ memberships: candidateMemberships })
      this.state.memberships = candidateMemberships
      this.onRevokePair(hostId, clientId)
    })
  }

  pairingDeviceFailure(input: PairingDeviceInput) {
    const existing = this.getRaw(input.deviceId)
    if (this.hasOtherDeviceWithKey(input.deviceId, input.identityKey)) return 'PAIRING_DEVICE_CONFLICT'
    if (!existing) return undefined
    if (existing.revoked || existing.descriptor.role !== input.role || existing.descriptor.identityKey !== input.identityKey) {
      return 'PAIRING_DEVICE_CONFLICT'
    }
    if (this.standardOwner(existing) === undefined) return 'PAIRING_ACCOUNT_CONFLICT'
    return undefined
  }

  pairingFailure(host: PairingDeviceInput, mobile: PairingDeviceInput) {
    if (host.role !== 'host' || mobile.role !== 'client'
      || host.deviceId === mobile.deviceId || host.identityKey === mobile.identityKey) {
      return 'PAIRING_DEVICE_CONFLICT'
    }
    const conflict = this.pairingDeviceFailure(host) ?? this.pairingDeviceFailure(mobile)
    if (conflict) return conflict
    const existingHost = this.getRaw(host.deviceId)
    const existingMobile = this.getRaw(mobile.deviceId)
    if (!existingHost && !existingMobile) return 'PAIRING_REQUIRED'
    const hostOwner = existingHost ? this.standardOwner(existingHost) : undefined
    const mobileOwner = existingMobile ? this.standardOwner(existingMobile) : undefined
    if (hostOwner && mobileOwner && hostOwner !== mobileOwner) return 'PAIRING_ACCOUNT_CONFLICT'
    return undefined
  }

  async completePairing(session: PairingSession): Promise<CompletePairingResult> {
    return this.enqueue(async () => {
      if (session.state !== 'approved' || !session.mobile || Date.now() >= session.expiresAt) {
        throw new ApiError('PAIRING_CLOSED', 409)
      }
      const { host: hostInput, mobile: mobileInput } = session
      // Revalidate in the write queue, including approvals resumed after upgrade.
      const failureReason = this.pairingFailure(hostInput, mobileInput)
      if (failureReason) return { ok: false, failureReason }
      const existingHost = this.getRaw(hostInput.deviceId)
      const existingMobile = this.getRaw(mobileInput.deviceId)
      const ownerAccount = existingHost ? this.standardOwner(existingHost) : this.standardOwner(existingMobile!)
      if (!ownerAccount) return { ok: false, failureReason: 'PAIRING_ACCOUNT_CONFLICT' }
      const accountKind = 'standard' as const

      const newCount = (existingHost ? 0 : 1) + (existingMobile ? 0 : 1)
      if (this.list().length + newCount > 256) {
        return { ok: false, failureReason: 'HOST_DEVICE_LIMIT_REACHED' }
      }

      const now = Date.now()
      const hostDevice: SavedDevice = existingHost
        ? { ...existingHost }
        : {
            descriptor: {
              deviceId: hostInput.deviceId,
              name: hostInput.name,
              role: 'host',
              platform: hostInput.platform,
              identityKey: hostInput.identityKey,
              clientVersion: hostInput.clientVersion ?? 'unknown',
              ...(hostInput.harnessVersion ? { harnessVersion: hostInput.harnessVersion } : {}),
            },
            revoked: false,
            lastSeenAt: 0,
            ownerAccount,
            accountKind,
            pairingRestricted: true,
            inboundOnly: true,
          }
      const mobileDevice: SavedDevice = existingMobile
        ? { ...existingMobile }
        : {
            descriptor: {
              deviceId: mobileInput.deviceId,
              name: mobileInput.name,
              role: 'client',
              platform: mobileInput.platform,
              identityKey: mobileInput.identityKey,
              clientVersion: mobileInput.clientVersion ?? 'unknown',
            },
            revoked: false,
            lastSeenAt: 0,
            ownerAccount,
            accountKind,
            pairingRestricted: true,
            inboundOnly: false,
          }

      const candidateDevices: Record<string, SavedDevice> = {
        ...this.state.devices,
        [hostInput.deviceId]: hostDevice,
        [mobileInput.deviceId]: mobileDevice,
      }
      const key = membershipKey(hostInput.deviceId, mobileInput.deviceId)
      const prevEdge = this.state.memberships && Object.hasOwn(this.state.memberships, key)
        ? this.state.memberships[key]
        : undefined
      const candidateMemberships: Record<string, SavedMembership> = {
        ...(this.state.memberships ?? {}),
        [key]: {
          membershipId: prevEdge && !prevEdge.revoked ? prevEdge.membershipId : randomUUID(),
          hostDeviceId: hostInput.deviceId,
          clientDeviceId: mobileInput.deviceId,
          ownerAccount,
          authorizedAt: now,
          revoked: false,
        },
      }
      const hostPrep = this.prepareIssue(hostInput.deviceId, undefined, undefined, undefined, this.state.tokens)
      const mobilePrep = this.prepareIssue(mobileInput.deviceId, undefined, undefined, undefined, hostPrep.tokens)
      const credentials = {
        membershipId: candidateMemberships[key]!.membershipId,
        hostCredentials: {
          account: ownerAccount,
          accountKind,
          device: hostInput,
          inboundOnly: this.isInboundOnly(hostDevice),
          pairingRestricted: this.isPairingRestricted(hostDevice),
          tokens: hostPrep.issued,
        },
        mobileCredentials: {
          account: ownerAccount,
          accountKind,
          device: mobileInput,
          inboundOnly: this.isInboundOnly(mobileDevice),
          pairingRestricted: this.isPairingRestricted(mobileDevice),
          tokens: mobilePrep.issued,
        },
      }
      const pairings = {
        ...this.state.pairings,
        [session.sessionId]: this.sealPairing({ ...session, state: 'completed', ...credentials }),
      }
      // Publish both sides' recovery results in the same rename as the grant.
      await this.save({ pairings, devices: candidateDevices, memberships: candidateMemberships, tokens: mobilePrep.tokens })
      this.state.devices[hostInput.deviceId] = hostDevice
      this.state.devices[mobileInput.deviceId] = mobileDevice
      this.state.memberships = candidateMemberships
      this.state.tokens = mobilePrep.tokens

      this.state.pairings = pairings
      return { ok: true, ...credentials }
    })
  }
  /** Only replace credentials. The CLI's descriptor may predate a rename or Host upgrade. */
  async reauthorize(descriptor: AccountDeviceDescriptor, authorize: () => void, ownerAccount?: string): Promise<IssuedTokens> {
    return this.enqueue(async () => {
      authorize()
      const { deviceId, identityKey, role } = descriptor
      const current = this.get(deviceId)
      if (ownerAccount !== undefined && this.standardOwner(current) !== normalizeAccount(ownerAccount)) {
        throw new ApiError('DEVICE_SCOPE_REQUIRED', 403)
      }
      if (this.isPairingRestricted(current) || this.isInboundOnly(current)) throw new ApiError('DEVICE_SCOPE_REQUIRED', 403)
      if (current.descriptor.identityKey !== identityKey || current.descriptor.role !== role
        || this.hasOtherDeviceWithKey(deviceId, identityKey)) throw new ApiError('PEER_IDENTITY_MISMATCH', 409)
      const { tokens, issued } = this.prepareIssue(deviceId, undefined, undefined, deviceId)
      await this.save({ tokens })
      this.state.tokens = tokens
      this.onInvalidate(deviceId)
      return issued
    })
  }
  async register(descriptor: AccountDeviceDescriptor, options?: { allowExisting?: boolean; authorize?: () => void; ownerAccount?: string }): Promise<IssuedTokens> {
    return this.enqueue(async () => {
      options?.authorize?.()
      const allowExisting = options?.allowExisting ?? true
      const ownerAccount = normalizeAccount(options?.ownerAccount ?? this.account)
      if (!this.hasAccount(ownerAccount)) throw new ApiError('DEVICE_SCOPE_REQUIRED', 403)
      const old = Object.hasOwn(this.state.devices, descriptor.deviceId) ? this.state.devices[descriptor.deviceId] : undefined
      if (old?.revoked) throw new ApiError('DEVICE_REVOKED', 403)
      if (old && (this.isPairingRestricted(old) || this.standardOwner(old) !== ownerAccount)) {
        throw new ApiError('DEVICE_SCOPE_REQUIRED', 403)
      }
      if (old && !allowExisting) throw new ApiError('INVALID_MESSAGE', 409)
      if (old && (old.descriptor.identityKey !== descriptor.identityKey || old.descriptor.role !== descriptor.role)) throw new ApiError('PEER_IDENTITY_MISMATCH', 409)
      if (this.hasOtherDeviceWithKey(descriptor.deviceId, descriptor.identityKey)) {
        throw new ApiError(allowExisting ? 'PEER_IDENTITY_MISMATCH' : 'INVALID_MESSAGE', 409)
      }
      if (!old && this.list().length >= 256) throw new ApiError('RATE_LIMITED', 429)
      const oldLastSeenAt = old?.lastSeenAt ?? 0
      const oldClientVersion = old?.descriptor.clientVersion
      const oldHarnessVersion = old?.descriptor.role === 'host' ? old.descriptor.harnessVersion : undefined
      const candidateDevice: SavedDevice = old
        ? { ...old, descriptor: { ...descriptor }, revoked: false, lastSeenAt: oldLastSeenAt }
        : { descriptor: { ...descriptor }, revoked: false, lastSeenAt: oldLastSeenAt, ownerAccount, accountKind: 'standard' }
      const candidateDevices: Record<string, SavedDevice> = { ...this.state.devices, [descriptor.deviceId]: candidateDevice }
      // A login refreshes credentials only. Keep revoked edges until explicit re-pairing.
      const { tokens: candidateTokens, issued } = this.prepareIssue(
        descriptor.deviceId,
        undefined,
        undefined,
        old ? descriptor.deviceId : undefined,
      )
      await this.save({
        devices: candidateDevices,
        tokens: candidateTokens,
      })
      const committedDescriptor: AccountDeviceDescriptor = { ...descriptor }
      let committedLastSeenAt = oldLastSeenAt
      if (old) {
        committedLastSeenAt = Math.max(oldLastSeenAt, old.lastSeenAt)
        if (old.descriptor.clientVersion !== oldClientVersion) {
          committedDescriptor.clientVersion = old.descriptor.clientVersion
        }
        if (old.descriptor.role === 'host' && committedDescriptor.role === 'host' && old.descriptor.harnessVersion !== oldHarnessVersion) {
          committedDescriptor.harnessVersion = old.descriptor.harnessVersion
        }
      }
      this.state.devices[descriptor.deviceId] = old
        ? { ...old, descriptor: committedDescriptor, revoked: false, lastSeenAt: committedLastSeenAt }
        : { descriptor: committedDescriptor, revoked: false, lastSeenAt: committedLastSeenAt, ownerAccount, accountKind: 'standard' }
      this.state.tokens = candidateTokens
      if (old) this.onInvalidate(descriptor.deviceId)
      return issued
    })
  }
  private prepareIssue(
    deviceId: string,
    refreshTokenExpiresAt = Date.now() + 30 * 86400_000,
    previous?: { token: string; record: SavedToken },
    excludeDeviceId?: string,
    sourceTokens: Record<string, SavedToken> = this.state.tokens,
  ): { tokens: Record<string, SavedToken>; issued: IssuedTokens } {
    const now = Date.now()
    const tokens: Record<string, SavedToken> = {}
    let tokenCount = 0
    const spent: string[] = []
    let otherLiveChain = false
    for (const key in sourceTokens) {
      if (!Object.hasOwn(sourceTokens, key)) continue
      const value = sourceTokens[key]!
      if (value.expires <= now) continue
      if (excludeDeviceId && value.deviceId === excludeDeviceId) continue
      if (previous && value.kind === 'refresh' && value.deviceId === deviceId && value.expires === refreshTokenExpiresAt) {
        if (value.used) spent.push(key)
        else if (value !== previous.record) otherLiveChain = true
      }
      tokens[key] = value
      tokenCount++
    }
    // Once the sole live refresh rotates, none of its ancestors can recover
    // again. Legacy stores may have multiple chains with the same expiry.
    // Compact only this candidate snapshot, before checking the global cap.
    if (!otherLiveChain && spent.length > 0) {
      // Keep one rejection-only digest for the prior generation's expiry error.
      const rejected = spent.pop()!
      tokens[rejected] = { kind: 'refresh', deviceId, expires: refreshTokenExpiresAt, used: true }
      for (const key of spent) delete tokens[key]
      tokenCount -= spent.length
    }
    if (tokenCount + 2 > 16384) throw new ApiError('RATE_LIMITED', 429)
    const accessTokenExpiresAt = now + 60 * 60_000
    const nonce = secret()
    const { accessToken, refreshToken } = previous
      ? successor(previous.token, nonce, deviceId)
      : { accessToken: secret(), refreshToken: secret() }
    if (previous) tokens[hash(previous.token)] = {
      ...previous.record, used: true, recovery: { nonce, accessExpires: accessTokenExpiresAt },
    }
    tokens[hash(accessToken)] = { kind: 'access', deviceId, expires: accessTokenExpiresAt, used: false }
    tokens[hash(refreshToken)] = { kind: 'refresh', deviceId, expires: refreshTokenExpiresAt, used: false }
    return { tokens, issued: { accessToken, refreshToken, accessTokenExpiresAt, refreshTokenExpiresAt } }
  }
  authenticate(token: string): SavedDevice {
    const record = this.state.tokens[hash(token)]
    if (!record || record.kind !== 'access') throw new ApiError('AUTH_INVALID', 401)
    if (record.expires <= Date.now()) throw new ApiError('TOKEN_EXPIRED', 401)
    return this.get(record.deviceId)
  }
  async refresh(deviceId: string, token: string): Promise<IssuedTokens> {
    return this.enqueue(async () => {
      this.get(deviceId)
      const record = this.state.tokens[hash(token)]
      if (!record || record.kind !== 'refresh' || record.deviceId !== deviceId) throw new ApiError('AUTH_INVALID', 401)
      if (record.expires <= Date.now()) throw new ApiError('TOKEN_EXPIRED', 401)
      if (!record.used) {
        const { tokens: candidateTokens, issued } = this.prepareIssue(deviceId, record.expires, { token, record })
        // Commit consumption, recovery metadata and the successor together. A failed
        // write must leave the previous token usable both in memory and after restart.
        await this.save({ tokens: candidateTokens })
        this.state.tokens = candidateTokens
        return issued
      }
      // Legacy consumed tokens have no recovery record. Reject them without
      // invalidating credentials that may already be in use by this device.
      if (!record.recovery) throw new ApiError('AUTH_INVALID', 401)
      const pair = successor(token, record.recovery.nonce, deviceId)
      const next = this.state.tokens[hash(pair.refreshToken)]
      if (!next || next.kind !== 'refresh' || next.deviceId !== deviceId || next.expires !== record.expires) {
        throw new ApiError('INTERNAL_ERROR', 503)
      }
      if (next.used) throw new ApiError('AUTH_INVALID', 401)
      const access = this.state.tokens[hash(pair.accessToken)]
      if (access ? access.kind !== 'access' || access.deviceId !== deviceId || access.expires !== record.recovery.accessExpires
        : record.recovery.accessExpires > Date.now()) throw new ApiError('INTERNAL_ERROR', 503)
      // Return the original expiry, including an expired access bearer. The
      // recovered, still-valid refresh token can then rotate normally.
      return { ...pair, accessTokenExpiresAt: record.recovery.accessExpires, refreshTokenExpiresAt: next.expires }
    })
  }
  async invalidate(deviceId: string): Promise<void> {
    await this.enqueue(async () => {
      const candidateTokens: Record<string, SavedToken> = {}
      for (const key in this.state.tokens) {
        if (!Object.hasOwn(this.state.tokens, key)) continue
        const value = this.state.tokens[key]!
        if (value.deviceId !== deviceId) candidateTokens[key] = value
      }
      await this.save({ tokens: candidateTokens })
      this.state.tokens = candidateTokens
      this.onInvalidate(deviceId)
    })
  }
  async revoke(id: string, options?: { authorize?: () => void }): Promise<void> {
    await this.enqueue(async () => {
      options?.authorize?.()
      const device = this.get(id)
      const candidateDevices: Record<string, SavedDevice> = { ...this.state.devices, [id]: { ...device, revoked: true } }
      const candidateTokens: Record<string, SavedToken> = {}
      for (const key in this.state.tokens) {
        if (!Object.hasOwn(this.state.tokens, key)) continue
        const value = this.state.tokens[key]!
        if (value.deviceId !== id) candidateTokens[key] = value
      }
      await this.save({ devices: candidateDevices, tokens: candidateTokens })
      device.revoked = true
      this.state.tokens = candidateTokens
      this.onInvalidate(id)
    })
  }
  async rename(id: string, name: string, options?: { authorize?: () => void }): Promise<SavedDevice> {
    return this.enqueue(async () => {
      options?.authorize?.()
      const device = this.get(id)
      const candidateDevices: Record<string, SavedDevice> = {
        ...this.state.devices,
        [id]: { ...device, descriptor: { ...device.descriptor, name } },
      }
      await this.save({ devices: candidateDevices })
      device.descriptor.name = name
      return { ...device, descriptor: { ...device.descriptor } }
    })
  }
  touch(id: string, clientVersion?: string, harnessVersion?: string): void {
    const d = this.get(id)
    d.lastSeenAt = Date.now()
    if (clientVersion) d.descriptor.clientVersion = clientVersion.slice(0, 64)
    if (d.descriptor.role === 'host' && harnessVersion) d.descriptor.harnessVersion = harnessVersion.slice(0, 64)
    this.touchDirty = true
    this.scheduleTouchFlush()
  }
  async flush(): Promise<void> {
    while (true) {
      await this.writeQueue
      if (this.touchTimer) {
        clearTimeout(this.touchTimer)
        this.touchTimer = undefined
      }
      if (!this.touchDirty) return
      await this.enqueue(async () => {
        if (!this.touchDirty) return
        await this.save()
      })
    }
  }
}
