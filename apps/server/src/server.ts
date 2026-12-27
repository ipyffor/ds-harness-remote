import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { randomUUID } from 'node:crypto'
import { isIP } from 'node:net'
import { z } from 'zod'
import { MAX_DEVICE_NAME_LENGTH, deviceRegistrationRequestSchema, deviceRefreshRequestSchema, parseWireJson, registerOwnedRoleRequestSchema } from '@ds-harness-remote/protocol'
import { ApiError, PASSWORD_MAX_LENGTH, PASSWORD_MIN_LENGTH, Store, equal, hash, normalizeAccount, redactPersistError, secret } from './store.js'
import type { ControlResponse } from './control-socket.js'
import { Gateway } from './gateway.js'
import {
  PAIRING_PROTOCOL,
  PAIRING_QR_FORMAT,
  PAIR_PAGE_CSP,
  PAIR_PAGE_HTML,
  PairingService,
  readPairingJsonBody,
  readSinglePairingProofHeader,
} from './pairing.js'
import { P2pSignaling } from './p2p.js'
import { fileP2pHistory, type P2pHistory } from './p2p-history.js'
import { AttentionWebhookDispatcher, type AttentionWebhookOptions } from './attention-webhook.js'
import { buildIceServers, parseIceConfig, type IceConfig } from './ice.js'
import { Logger, type LogLevel } from './logger.js'
import { AuthAuditLog, type AuthAuditEvent, type AuthAuditOutcome } from './auth-audit.js'
import {
  FORCE_TERMINATE_GRACE_MS_RANGE,
  HEARTBEAT_DISCONNECT_MS_MAX,
  HELLO_TIMEOUT_MS_RANGE,
  HEARTBEAT_INTERVAL_MS_RANGE,
  MAX_FRAMES_PER_SEC_RANGE,
  normalizeForceTerminateGraceMs,
  normalizeGatewayOptions,
  normalizeHeartbeatDisconnectMs,
  normalizeHeartbeatIntervalMs,
  normalizeHelloTimeoutMs,
  normalizeMaxFramesPerSec,
  parseAttentionWebhookUrl,
  parseMaxUploadBytes,
  parseRegistrationCode,
} from './config.js'

export interface DevicePairingConfig {
  enabled?: boolean
  createRateLimit?: number
  resolveRateLimit?: number
  requestRateLimit?: number
  maxActiveSessions?: number
}

export interface Config {
  account: string
  password: string
  dataFile: string
  publicUrl: string
  trustedProxyIps?: readonly string[]
  helloTimeoutMs?: number
  webrtcFallbackTimeoutMs?: number
  maxUploadBytes?: number
  webrtcEnabled?: boolean
  heartbeatIntervalMs?: number
  heartbeatDisconnectMs?: number
  forceTerminateGraceMs?: number
  maxFramesPerSec?: number
  logLevel?: LogLevel
  ice?: IceConfig
  p2p?: { enabled: boolean; history?: P2pHistory }
  devicePairing?: boolean | DevicePairingConfig
  registrationCode?: string
  authAuditFile?: string
  attentionWebhookUrl?: string
  attentionWebhookOptions?: Omit<AttentionWebhookOptions, 'logger'>
}

/**
 * Timing configuration is normalized in one place (`config.ts`) so the CLI and
 * programmatic callers share the same bounds and fallbacks. These wrappers keep
 * the env-var parsing API used by `main.ts` and the tests, and never echo the
 * offending input in their warnings.
 */
export function parseHelloTimeout(val: string | undefined): number {
  return normalizeHelloTimeoutMs(val)
}

export function parseHeartbeatInterval(val: string | undefined): number {
  return normalizeHeartbeatIntervalMs(val)
}

export function parseHeartbeatDisconnect(val: string | undefined, heartbeatIntervalMs: number = HEARTBEAT_INTERVAL_MS_RANGE.fallback): number {
  return normalizeHeartbeatDisconnectMs(val, heartbeatIntervalMs)
}

export function parseForceTerminateGrace(val: string | undefined): number {
  return normalizeForceTerminateGraceMs(val)
}

export function parseMaxFramesPerSec(val: string | undefined): number {
  return normalizeMaxFramesPerSec(val)
}

export {
  normalizeGatewayOptions,
  normalizeHelloTimeoutMs,
  normalizeHeartbeatIntervalMs,
  normalizeHeartbeatDisconnectMs,
  normalizeForceTerminateGraceMs,
  normalizeMaxFramesPerSec,
  parseAttentionWebhookUrl,
  parseMaxUploadBytes,
  parseRegistrationCode,
  HELLO_TIMEOUT_MS_RANGE,
  HEARTBEAT_INTERVAL_MS_RANGE,
  HEARTBEAT_DISCONNECT_MS_MAX,
  FORCE_TERMINATE_GRACE_MS_RANGE,
  MAX_FRAMES_PER_SEC_RANGE,
}
export type { GatewayTimingOptions, NormalizedGatewayOptions } from './config.js'

const loginSchema = z.object({ email: z.string().min(1).max(254), password: z.string().min(1).max(1024) }).strict()
const registerSchema = z.object({
  account: z.string().trim().min(1).max(254).email(),
  password: z.string().min(12).max(1024),
  inviteCode: z.string().min(1).max(512),
}).strict()
const changePasswordSchema = z.object({
  currentPassword: z.string().min(1).max(1024),
  newPassword: z.string().min(12).max(1024),
}).strict()
class ControlRequestError extends Error {
  constructor(readonly code: string, readonly auditReason: string, message: string) { super(message) }
}
const publicDir = fileURLToPath(new URL('../dist/public/', import.meta.url))
function readAssets(): Map<string, Buffer> {
  if (!existsSync(publicDir)) return new Map()
  const assets = new Map<string, Buffer>()
  for (const entry of readdirSync(publicDir, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile()) continue
    const file = join(entry.parentPath, entry.name)
    const path = file.slice(publicDir.length).replaceAll('\\', '/')
    assets.set(path, readFileSync(file))
  }
  return assets
}
async function body(req: IncomingMessage): Promise<unknown> {
  if (!req.headers['content-type']?.toLowerCase().startsWith('application/json')) throw new ApiError('INVALID_MESSAGE', 415)
  let length = 0
  const chunks: Buffer[] = []
  for await (const chunk of req) {
    length += chunk.length
    if (length > 16384) throw new ApiError('FRAME_TOO_LARGE', 413)
    chunks.push(chunk)
  }
  try { return parseWireJson(Buffer.concat(chunks)) } catch { throw new ApiError('INVALID_MESSAGE') }
}
/**
 * Normalize one bare IPv4/IPv6 literal to a single canonical form. IPv4-mapped
 * IPv6 addresses (e.g. ::ffff:127.0.0.1) collapse to plain IPv4, so a peer
 * observed through a dual-stack socket and a config entry compare equal.
 * Returns null for anything that is not a single IP literal: hostnames, ports,
 * CIDR ranges, comma-separated lists, bracketed hosts and zone identifiers.
 */
export function normalizeIp(value: string): string | null {
  const family = isIP(value)
  if (family === 4) return value.toLowerCase()
  if (family !== 6) return null
  let canonical: string
  try {
    canonical = new URL(`http://[${value}]/`).hostname.slice(1, -1)
  } catch { return null }
  const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(canonical)
  if (!mapped) return canonical
  const high = Number.parseInt(mapped[1]!, 16), low = Number.parseInt(mapped[2]!, 16)
  return `${high >>> 8}.${high & 0xff}.${low >>> 8}.${low & 0xff}`
}
/** Validate and normalize the trusted proxy list at startup. Empty means disabled. */
export function normalizeTrustedProxyIps(values: readonly string[] = []): ReadonlySet<string> {
  const result = new Set<string>()
  for (const raw of values) {
    const value = raw.trim()
    const normalized = value === '' ? null : normalizeIp(value)
    if (normalized === null) throw new Error(`Invalid DSH_SERVER_TRUSTED_PROXY_IPS entry "${raw}": expected a bare IPv4/IPv6 address (no port, CIDR or hostname).`)
    result.add(normalized)
  }
  return result
}
function readSingleForwardedFor(req: IncomingMessage): string {
  let value: string | undefined
  let count = 0
  const raw = req.rawHeaders
  for (let i = 0; i + 1 < raw.length; i += 2) {
    if (raw[i]!.toLowerCase() !== 'x-forwarded-for') continue
    count++
    value = raw[i + 1]
  }
  if (count !== 1) throw new ApiError('INVALID_MESSAGE')
  return value!
}
/**
 * Resolve the address used for rate limiting. X-Forwarded-For is honored only
 * when the socket peer is a configured trusted proxy; that peer must send one
 * header holding exactly one IP literal, otherwise the request is rejected.
 */
export function clientAddress(req: IncomingMessage, trustedProxyIps: ReadonlySet<string>): string {
  const peer = normalizeIp(req.socket.remoteAddress ?? '')
  if (peer === null) throw new ApiError('INVALID_MESSAGE')
  if (!trustedProxyIps.has(peer)) return peer
  const forwarded = normalizeIp(readSingleForwardedFor(req))
  if (forwarded === null) throw new ApiError('INVALID_MESSAGE')
  return forwarded
}
export function createRemoteServer(config: Config) {
  if (!config.account.trim() || config.password.length < 12) throw new Error('DSH_SERVER_ACCOUNT and DSH_SERVER_PASSWORD (at least 12 characters) are required.')
  const url = new URL(config.publicUrl)
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.pathname !== '/' || url.search || url.hash) throw new Error('DSH_SERVER_PUBLIC_URL must be an HTTP(S) origin.')
  const trustedProxyIps = normalizeTrustedProxyIps(config.trustedProxyIps)
  const ice = config.ice ?? parseIceConfig({})
  const attentionWebhookUrl = parseAttentionWebhookUrl(config.attentionWebhookUrl)
  const registrationCode = parseRegistrationCode(config.registrationCode)
  const pairingCfg: DevicePairingConfig = typeof config.devicePairing === 'boolean'
    ? { enabled: config.devicePairing }
    : (config.devicePairing ?? {})
  const pairingEnabled = pairingCfg.enabled !== false
  const store = new Store(config.dataFile, config.account.trim(), config.password, pairingEnabled)
  const assets = readAssets()
  const sessions = new Map<string, { account: string; expiresAt: number }>()
  let pendingSessions = 0
  const limits = new Map<string, { count: number; until: number }>()
  function rate(key: string, max: number) {
    for (const [k, v] of limits) if (v.until < Date.now()) limits.delete(k)
    let entry = limits.get(key)
    if (!entry) { if (limits.size >= 4096) throw new ApiError('RATE_LIMITED', 429); entry = { count: 0, until: Date.now() + 60_000 }; limits.set(key, entry) }
    if (++entry.count > max) throw new ApiError('RATE_LIMITED', 429)
  }
  function token(req: IncomingMessage): string {
    const authorization = req.headers.authorization
    if (authorization) return authorization.startsWith('Bearer ') ? authorization.slice(7) : ''
    return /(?:^|;\s*)dsh_session=([A-Za-z0-9_-]+)/.exec(req.headers.cookie ?? '')?.[1] ?? ''
  }
  function accountAuth(req: IncomingMessage): string {
    const key = hash(token(req))
    const session = sessions.get(key)
    if (!session || session.expiresAt <= Date.now()) { sessions.delete(key); throw new ApiError('ACCOUNT_AUTH_REQUIRED', 401) }
    return session.account
  }
  function pruneSessions(): void {
    for (const [key, session] of sessions) if (session.expiresAt <= Date.now()) sessions.delete(key)
  }
  function reserveSession(): () => void {
    pruneSessions()
    if (sessions.size + pendingSessions >= 256) throw new ApiError('RATE_LIMITED', 429)
    pendingSessions += 1
    let released = false
    return () => {
      if (released) return
      released = true
      pendingSessions -= 1
    }
  }
  function issueSession(): { token: string; expiresAt: number } {
    const value = secret(), expiresAt = Date.now() + 8 * 3600_000
    return { token: value, expiresAt }
  }
  function commitSession(
    res: ServerResponse,
    account: string,
    issued: { token: string; expiresAt: number },
    release: () => void,
  ): void {
    release()
    sessions.set(hash(issued.token), { account, expiresAt: issued.expiresAt })
    res.setHeader('Set-Cookie', cookie(issued.token, 8 * 3600))
  }
  function createSession(res: ServerResponse, account: string): { token: string; expiresAt: number } {
    const release = reserveSession()
    try {
      const issued = issueSession()
      commitSession(res, account, issued, release)
      return issued
    } catch (error) {
      release()
      throw error
    }
  }
  function deviceAuth(req: IncomingMessage) {
    if (!req.headers.authorization?.startsWith('Bearer ')) throw new ApiError('AUTH_REQUIRED', 401)
    return store.authenticate(req.headers.authorization.slice(7))
  }
  function cookie(value: string, age: number): string { return `dsh_session=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${age}${url.protocol === 'https:' ? '; Secure' : ''}` }
  const profile = (account: string) => ({
    account,
    profile: { displayName: account },
    isAdmin: false,
    canChangePassword: normalizeAccount(account) !== store.account,
  })
  const server = createServer({ requestTimeout: 15000, headersTimeout: 10000 }, (req, res) => {
    res.setHeader('Cache-Control', 'no-store')
    res.setHeader('X-Content-Type-Options', 'nosniff')
    res.setHeader('Referrer-Policy', 'no-referrer')
    res.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
    void route(req, res).catch(error => {
      if (res.headersSent || res.destroyed) return
      const e = error instanceof ApiError ? error : error instanceof z.ZodError ? new ApiError('INVALID_MESSAGE') : new ApiError('INTERNAL_ERROR', 500)
      if (e.status === 429) res.setHeader('Retry-After', '60')
      json(res, e.status, { error: { code: e.code, message: e.code, requestId: randomUUID(), retryable: e.status === 429 || e.status >= 500 } })
    })
  })
  const logger = new Logger('server', config.logLevel ?? 'info')
  const authAudit = new AuthAuditLog({ file: config.authAuditFile || join(dirname(config.dataFile), 'auth-audit.jsonl') })
  store.onPersistError = error => logger.error('store_save_failed', redactPersistError(error))
  async function auditAuth(
    event: AuthAuditEvent,
    outcome: AuthAuditOutcome,
    account: string,
    reason: string,
    client: string,
  ): Promise<void> {
    try {
      await authAudit.append({ event, outcome, account, reason, clientAddress: client, source: 'http' })
    } catch (error) {
      logger.warn('auth_audit_failed', { event, outcome, ...redactPersistError(error) })
    }
  }
  function auditReason(error: unknown): string {
    if (error instanceof ApiError) return error.auditReason ?? error.code.toLowerCase()
    if (error instanceof z.ZodError) return 'invalid_request'
    return 'internal_error'
  }
  async function auditLocalReset(outcome: AuthAuditOutcome, account: string, reason: string): Promise<void> {
    try {
      await authAudit.append({
        event: 'online_reset_password',
        outcome,
        account,
        reason,
        clientAddress: 'local',
        source: 'local-socket',
      })
    } catch (error) {
      logger.warn('auth_audit_failed', { event: 'online_reset_password', outcome, ...redactPersistError(error) })
    }
  }
  /**
   * Reset a normal account through the local operator channel. The password
   * reset is committed first; clearing in-memory Web sessions is best-effort
   * cleanup that must not turn a committed reset into a failure.
   */
  async function resetPasswordOnline(account: string, newPassword: string): Promise<{ revokedDeviceIds: string[] }> {
    const key = normalizeAccount(account)
    const { revokedDeviceIds } = await store.resetPassword(key, newPassword)
    for (const [sessionKey, session] of [...sessions]) {
      if (normalizeAccount(session.account) !== key) continue
      try {
        sessions.delete(sessionKey)
      } catch {
        // Continue clearing the remaining sessions.
      }
    }
    await auditLocalReset('success', key, 'ok')
    return { revokedDeviceIds }
  }
  async function controlResetPassword(request: unknown): Promise<ControlResponse> {
    let account = ''
    try {
      if (request === null || typeof request !== 'object' || Array.isArray(request)) {
        throw new ControlRequestError('INVALID_REQUEST', 'invalid_request', 'Invalid reset request.')
      }
      const record = request as Record<string, unknown>
      if (Object.keys(record).length !== 2 || !Object.hasOwn(record, 'account') || !Object.hasOwn(record, 'newPassword')) {
        throw new ControlRequestError('INVALID_REQUEST', 'invalid_request', 'Invalid reset request.')
      }
      const rawAccount = record.account
      if (typeof rawAccount !== 'string') {
        throw new ControlRequestError('INVALID_ACCOUNT', 'invalid_account', 'A valid account is required.')
      }
      account = normalizeAccount(rawAccount).slice(0, 320)
      if (account === '' || rawAccount.trim().length > 320) {
        throw new ControlRequestError('INVALID_ACCOUNT', 'invalid_account', 'A valid account is required.')
      }
      const rawPassword = record.newPassword
      if (typeof rawPassword !== 'string' || rawPassword.length < PASSWORD_MIN_LENGTH || rawPassword.length > PASSWORD_MAX_LENGTH) {
        throw new ControlRequestError('INVALID_PASSWORD', 'invalid_password', `Password must be ${PASSWORD_MIN_LENGTH}-${PASSWORD_MAX_LENGTH} characters.`)
      }
      const result = await resetPasswordOnline(account, rawPassword)
      return { ok: true, revokedDeviceIds: result.revokedDeviceIds }
    } catch (error) {
      if (error instanceof ControlRequestError) {
        await auditLocalReset('failure', account, error.auditReason)
        return { ok: false, code: error.code, message: error.message }
      }
      if (error instanceof ApiError) {
        const reason = error.code === 'ACCOUNT_MANAGED_BY_ENV'
          ? 'account_managed_by_env'
          : error.code === 'ACCOUNT_NOT_FOUND'
            ? 'unknown_account'
            : error.code === 'INVALID_MESSAGE'
              ? 'invalid_password'
              : error.code.toLowerCase()
        await auditLocalReset('failure', account, reason)
        const message = error.code === 'ACCOUNT_MANAGED_BY_ENV'
          ? 'The bootstrap account is managed by DSH_SERVER_PASSWORD and cannot be reset.'
          : error.code === 'ACCOUNT_NOT_FOUND'
            ? 'Account not found.'
            : error.code === 'INVALID_MESSAGE'
              ? `Password must be ${PASSWORD_MIN_LENGTH}-${PASSWORD_MAX_LENGTH} characters.`
              : 'Password reset failed.'
        return { ok: false, code: error.code, message }
      }
      await auditLocalReset('failure', account, 'internal_error')
      return { ok: false, code: 'INTERNAL_ERROR', message: 'Password reset failed.' }
    }
  }
  const attentionWebhook = attentionWebhookUrl
    ? new AttentionWebhookDispatcher(attentionWebhookUrl, {
        ...config.attentionWebhookOptions,
        logger: logger.child('attention-webhook'),
      })
    : undefined
  // Normalize at this boundary as well: a programmatic caller may pass NaN,
  // Infinity or a negative value straight through the Config object.
  const timing = normalizeGatewayOptions({
    helloTimeoutMs: config.helloTimeoutMs,
    heartbeatIntervalMs: config.heartbeatIntervalMs,
    heartbeatDisconnectMs: config.heartbeatDisconnectMs,
    forceTerminateGraceMs: config.forceTerminateGraceMs,
  })
  const p2p = config.p2p?.enabled === true
    ? new P2pSignaling(ice.stunUrls, config.p2p.history ?? fileP2pHistory(config.dataFile), req => clientAddress(req, trustedProxyIps))
    : undefined
  const pairingCreateRateLimit = pairingCfg.createRateLimit ?? 5
  const pairingResolveRateLimit = pairingCfg.resolveRateLimit ?? 30
  const pairingRequestRateLimit = pairingCfg.requestRateLimit ?? 120
  const pairing = pairingEnabled
    ? new PairingService(store, { maxActiveSessions: pairingCfg.maxActiveSessions })
    : undefined
  const gateway = new Gateway(server, store, url.origin, {
    p2p,
    ...timing,
    webrtcFallbackTimeoutMs: config.webrtcFallbackTimeoutMs,
    maxUploadBytes: config.maxUploadBytes,
    webrtcEnabled: config.webrtcEnabled,
    maxFramesPerSec: normalizeMaxFramesPerSec(config.maxFramesPerSec),
    logLevel: config.logLevel,
    logger: logger.child('gateway'),
    turnEnabled: ice.turnUrls.length > 0,
    onAttentionSignal: attentionWebhook
      ? (hostId, hostName, digest) => attentionWebhook.notify(hostId, hostName, digest)
      : undefined,
    onAttentionClear: attentionWebhook
      ? hostId => attentionWebhook.cancel(hostId)
      : undefined,
  })
  function descriptor(d: ReturnType<Store['get']>, membershipId?: string) {
    const attentionDigest = gateway.attentionDigest(d.descriptor.deviceId)
    return {
      ...d.descriptor,
      membershipId: membershipId ?? `account:${hash(store.ownerOf(d)).slice(0, 16)}`,
      online: gateway.peers.has(d.descriptor.deviceId),
      lastSeenAt: d.lastSeenAt,
      ...(attentionDigest !== undefined ? { attentionDigest } : {}),
    }
  }
  async function route(req: IncomingMessage, res: ServerResponse) {
    const requestUrl = new URL(req.url ?? '/', url)
    const path = requestUrl.pathname
    const method = req.method
    if (req.headers.origin && req.headers.origin !== url.origin) throw new ApiError('AUTH_INVALID', 403)
    if (req.headers['sec-fetch-site'] === 'cross-site') throw new ApiError('AUTH_INVALID', 403)
    if (method === 'GET' && path === '/pair' && pairingEnabled) {
      res.setHeader('Content-Security-Policy', PAIR_PAGE_CSP)
      res.setHeader('Content-Type', 'text/html; charset=utf-8')
      res.end(PAIR_PAGE_HTML)
      return
    }
    const staticAsset = path.startsWith('/assets/') || ['/icon.png', '/brand-whale.webp', '/landing-atmosphere.webp'].includes(path)
    // SPA fallback: any GET that is not API / WebSocket / health-check returns index.html.
    // Without this, refreshing a client route such as /app/remote hits the unknown-method branch and yields METHOD_NOT_FOUND.
    const spaRoute = method === 'GET' && !staticAsset && !path.startsWith('/api/') && !path.startsWith('/ws/') && !['/health', '/healthz', '/ready'].includes(path)
    if (method === 'GET' && (spaRoute || staticAsset)) {
      const name = staticAsset ? path.slice(1) : 'index.html'
      const asset = assets.get(name)
      if (!asset) throw new ApiError('METHOD_NOT_FOUND', 404)
      const contentType = name.endsWith('.js') ? 'text/javascript; charset=utf-8' : name.endsWith('.css') ? 'text/css; charset=utf-8' : name.endsWith('.png') ? 'image/png' : name.endsWith('.webp') ? 'image/webp' : 'text/html; charset=utf-8'
      if (!staticAsset) res.setHeader('Cache-Control', 'no-cache')
      res.setHeader('Content-Type', contentType)
      res.end(asset); return
    }
    if (method === 'GET' && (path === '/health' || path === '/healthz' || path === '/ready')) { json(res, 200, { status: 'ok' }); return }
    const client = clientAddress(req, trustedProxyIps)
    rate(`api:${client}`, 240)
    if (method === 'GET' && path === '/api/v1/auth/oauth/providers') {
      json(res, 200, {
        items: [],
        capabilities: pairingEnabled
          ? { devicePairing: PAIRING_PROTOCOL, devicePairingQr: PAIRING_QR_FORMAT }
          : {},
      })
      return
    }
    if (pairing && method === 'POST' && path === '/api/v1/device-pairing/sessions') {
      rate(`pairing-create:${client}`, pairingCreateRateLimit)
      const { parsed } = await readPairingJsonBody(req)
      json(res, 200, await pairing.createSession(parsed))
      return
    }
    if (pairing && method === 'POST' && path === '/api/v1/device-pairing/resolve') {
      rate(`pairing-resolve:${client}`, pairingResolveRateLimit)
      const { parsed } = await readPairingJsonBody(req)
      json(res, 200, pairing.resolveTicket(parsed))
      return
    }
    const pairingActionMatch = pairing && method === 'POST'
      ? /^\/api\/v1\/device-pairing\/sessions\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\/(claim|host\/status|mobile\/status|host\/confirm|host\/cancel|mobile\/cancel)$/.exec(path)
      : null
    if (pairing && pairingActionMatch) {
      rate(`pairing-req:${client}`, pairingRequestRateLimit)
      const sessionId = pairingActionMatch[1]!
      const action = pairingActionMatch[2]!
      const { rootJsonText, parsed } = await readPairingJsonBody(req)
      const proof = readSinglePairingProofHeader(req)
      if (action === 'claim') {
        json(res, 200, await pairing.claim(sessionId, path, rootJsonText, parsed, proof))
        return
      }
      if (action === 'host/status' || action === 'mobile/status') {
        const side = action === 'host/status' ? 'host' : 'mobile'
        json(res, 200, pairing.status(sessionId, side, path, rootJsonText, parsed, proof))
        return
      }
      if (action === 'host/confirm') {
        json(res, 200, await pairing.confirm(sessionId, path, rootJsonText, parsed, proof))
        return
      }
      const side = action === 'host/cancel' ? 'host' : 'mobile'
      json(res, 200, await pairing.cancel(sessionId, side, path, rootJsonText, parsed, proof))
      return
    }
    if (method === 'GET' && path === '/api/v1/device-memberships') {
      const source = deviceAuth(req)
      const rawLimit = requestUrl.searchParams.get('limit')
      let limit = 50
      if (rawLimit !== null) {
        if (!/^\d+$/.test(rawLimit)) throw new ApiError('INVALID_MESSAGE', 422)
        limit = Number(rawLimit)
        if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) throw new ApiError('INVALID_MESSAGE', 422)
      }
      const rawCursor = requestUrl.searchParams.get('cursor') ?? undefined
      if (rawCursor !== undefined && (rawCursor.length === 0 || rawCursor.length > 256)) {
        throw new ApiError('INVALID_MESSAGE', 422)
      }
      json(res, 200, store.listMemberships(source.descriptor.deviceId, limit, rawCursor))
      return
    }
    const membershipDeleteMatch = /^\/api\/v1\/device-memberships\/([^/]+)$/.exec(path)
    if (method === 'DELETE' && membershipDeleteMatch) {
      const selfId = deviceAuth(req).descriptor.deviceId
      await store.revokeMembership(selfId, membershipDeleteMatch[1]!, {
        authorize: () => {
          if (deviceAuth(req).descriptor.deviceId !== selfId) throw new ApiError('AUTH_INVALID', 401)
        },
      })
      json(res, 200, { status: 'revoked' })
      return
    }
    if (method === 'GET' && path === '/api/v1/auth/registration') {
      json(res, 200, { enabled: registrationCode !== undefined })
      return
    }
    if (method === 'POST' && path === '/api/v1/auth/register') {
      let account = ''
      let recorded = false
      try {
        rate(`register:${client}`, 10)
        if (!registrationCode) throw new ApiError('REGISTRATION_DISABLED', 403)
        const credentials = registerSchema.parse(await body(req))
        account = normalizeAccount(credentials.account)
        if (!equal(credentials.inviteCode, registrationCode)) throw new ApiError('INVITE_INVALID', 403)
        if (store.hasAccount(account)) throw new ApiError('ACCOUNT_EXISTS', 409)
        const release = reserveSession()
        try {
          const issued = issueSession()
          await store.createAccount(account, credentials.password)
          commitSession(res, account, issued, release)
          await auditAuth('register', 'success', account, 'ok', client)
          recorded = true
          json(res, 201, { ...profile(account), token: issued.token, expiresAt: issued.expiresAt })
        } catch (error) {
          release()
          throw error
        }
      } catch (error) {
        if (!recorded) await auditAuth('register', 'failure', account, auditReason(error), client)
        throw error
      }
      return
    }
    if (method === 'POST' && path === '/api/v1/auth/login') {
      let account = ''
      let recorded = false
      try {
        rate(`login:${client}`, 20)
        const credentials = loginSchema.parse(await body(req))
        account = normalizeAccount(credentials.email)
        const verification = store.verifyPasswordDetailed(account, credentials.password)
        if (!verification.ok) throw new ApiError('AUTH_INVALID', 401, verification.reason)
        const { token: value, expiresAt } = createSession(res, account)
        await auditAuth('login', 'success', account, 'ok', client)
        recorded = true
        json(res, 200, { ...profile(account), token: value, expiresAt }); return
      } catch (error) {
        if (!recorded) await auditAuth('login', 'failure', account, auditReason(error), client)
        throw error
      }
    }
    if (method === 'POST' && path === '/api/v1/auth/change-password') {
      let account = ''
      let recorded = false
      try {
        rate(`change-password:${client}`, 10)
        account = accountAuth(req)
        const credentials = changePasswordSchema.parse(await body(req))
        await store.changePassword(account, credentials.currentPassword, credentials.newPassword)
        // The password change is already committed. Best-effort cleanup must
        // not turn that success into a 500, and one failure must not skip the
        // remaining sessions or devices.
        for (const [key, session] of [...sessions]) {
          if (session.account !== account) continue
          try {
            sessions.delete(key)
          } catch {
            // Continue clearing the remaining sessions.
          }
        }
        try {
          res.setHeader('Set-Cookie', cookie('', 0))
        } catch {
          // The password change already succeeded; the cookie may still be
          // rejected by the client, but the session entry above is gone.
        }
        await auditAuth('change_password', 'success', account, 'ok', client)
        recorded = true
        json(res, 200, { changed: true }); return
      } catch (error) {
        if (!recorded) await auditAuth('change_password', 'failure', account, auditReason(error), client)
        throw error
      }
    }
    if (method === 'GET' && path === '/api/v1/auth/me') {
      const account = accountAuth(req)
      json(res, 200, profile(account)); return
    }
    if (method === 'POST' && path === '/api/v1/auth/logout') {
      const key = hash(token(req))
      const session = sessions.get(key)
      sessions.delete(key)
      res.setHeader('Set-Cookie', cookie('', 0))
      await auditAuth('logout', 'success', session?.account ?? '', session ? 'ok' : 'no_session', client)
      json(res, 200, { status: 'ok' }); return
    }
    if (method === 'GET' && path === '/api/v1/account/devices') {
      const account = accountAuth(req)
      json(res, 200, { items: store.listForAccount(account).map(d => descriptor(d)), serverUrl: url.origin, transport: gateway.webrtcEnabled ? 'webrtc' : 'relay' }); return
    }
    const accountDeviceMatch = /^\/api\/v1\/account\/devices\/([^/]+)$/.exec(path)
    if (method === 'PATCH' && accountDeviceMatch) {
      const targetId = accountDeviceMatch[1]!
      const authorizePatch = () => {
        const session = sessions.get(hash(token(req)))
        if (!session || session.expiresAt <= Date.now()) {
          const source = deviceAuth(req)
          if (source.descriptor.role !== 'client'
            || store.isPairingRestricted(source)
            || store.accountKindOf(source) !== 'standard'
            || !store.membershipFor(source.descriptor.deviceId, targetId)) {
            throw new ApiError('MEMBERSHIP_REQUIRED', 403)
          }
        } else {
          const target = store.get(targetId)
          if (store.ownerOf(target) !== session.account) throw new ApiError('DEVICE_NOT_FOUND', 404)
        }
        if (store.get(targetId).descriptor.role !== 'host') throw new ApiError('MEMBERSHIP_REQUIRED', 403)
      }
      authorizePatch()
      const { name } = z.object({ name: z.string().trim().min(1)
        .refine(value => Buffer.byteLength(value) <= MAX_DEVICE_NAME_LENGTH) }).parse(await body(req))
      await store.rename(targetId, name, { authorize: authorizePatch })
      json(res, 200, { name }); return
    }
    if (method === 'DELETE' && accountDeviceMatch) {
      const targetId = accountDeviceMatch[1]!
      const authorizeDelete = () => {
        const account = accountAuth(req)
        if (store.ownerOf(store.get(targetId)) !== account) throw new ApiError('DEVICE_NOT_FOUND', 404)
      }
      authorizeDelete()
      await store.revoke(targetId, { authorize: authorizeDelete })
      json(res, 200, { status: 'revoked' }); return
    }
    if (method === 'POST' && (path === '/api/v1/devices/register' || path === '/api/v1/devices/register-owned-role')) {
      const isOwnedRole = path === '/api/v1/devices/register-owned-role'
      const account = isOwnedRole ? undefined : accountAuth(req)
      if (isOwnedRole) deviceAuth(req)
      const { device } = (isOwnedRole ? registerOwnedRoleRequestSchema : deviceRegistrationRequestSchema).parse(await body(req))
      const authorizeRegister = () => {
        if (isOwnedRole) {
          const source = deviceAuth(req)
          if (store.isPairingRestricted(source) || store.isInboundOnly(source) || store.accountKindOf(source) === 'device_only') {
            throw new ApiError('DEVICE_SCOPE_REQUIRED', 403)
          }
          if (source.descriptor.deviceId === device.deviceId || source.descriptor.role === device.role || source.descriptor.identityKey === device.identityKey) {
            throw new ApiError('INVALID_MESSAGE', 409)
          }
        } else {
          accountAuth(req)
        }
      }
      const ownerAccount = isOwnedRole ? store.ownerOf(deviceAuth(req)) : account!
      authorizeRegister()
      json(res, 200, await store.register(device, { allowExisting: !isOwnedRole, authorize: authorizeRegister, ownerAccount })); return
    }
    if (method === 'POST' && path === '/api/v1/devices/reauthorize') {
      const account = accountAuth(req)
      const { device } = deviceRegistrationRequestSchema.parse(await body(req))
      json(res, 200, await store.reauthorize(device, () => accountAuth(req), account)); return
    }
    if (method === 'POST' && path === '/api/v1/auth/refresh') {
      let deviceId = ''
      let succeeded = false
      try {
        const data = deviceRefreshRequestSchema.parse(await body(req))
        deviceId = data.deviceId
        const issued = await store.refresh(data.deviceId, data.refreshToken)
        succeeded = true
        json(res, 200, issued); return
      } catch (error) {
        if (!succeeded) {
          const device = deviceId ? store.getRaw(deviceId) : undefined
          const account = device?.ownerAccount ? normalizeAccount(device.ownerAccount) : ''
          await auditAuth('refresh_failed', 'failure', account, auditReason(error), client)
        }
        throw error
      }
    }
    if (method === 'DELETE' && path === '/api/v1/devices/self') {
      const selfId = deviceAuth(req).descriptor.deviceId
      await store.revoke(selfId, {
        authorize: () => {
          if (deviceAuth(req).descriptor.deviceId !== selfId) throw new ApiError('AUTH_INVALID', 401)
        },
      })
      json(res, 200, { status: 'revoked' }); return
    }
    if (method === 'GET' && path === '/api/v1/me') { json(res, 200, descriptor(deviceAuth(req))); return }
    if (method === 'GET' && path === '/api/v1/turn/credentials') {
      const source = deviceAuth(req)
      const connectionId = requestUrl.searchParams.get('connection_id') ?? ''
      if (!connectionId || connectionId.length > 128) throw new ApiError('INVALID_MESSAGE')
      if (!gateway.authorizeIce(source.descriptor.deviceId, connectionId)) throw new ApiError('CONNECTION_NOT_FOUND', 404)
      json(res, 200, { iceServers: buildIceServers(ice, source.descriptor.deviceId) }); return
    }
    if (method === 'GET' && path === '/api/v1/device-directory') {
      const source = deviceAuth(req)
      const items = store.listVisibleHosts(source.descriptor.deviceId)
        .map(({ device, membershipId }) => descriptor(device, membershipId))
      // Self-hosted memberships can be revoked, but cannot be temporarily suspended.
      json(res, 200, { items, unavailableDeviceIds: [] }); return
    }
    if (method === 'GET' && path === '/api/v1/devices') {
      const source = deviceAuth(req)
      const items = store.listVisibleHosts(source.descriptor.deviceId).map(({ device: d, membershipId }) => {
        const { identityKey: _key, ...item } = descriptor(d, membershipId)
        return item
      })
      json(res, 200, { items, nextCursor: null }); return
    }
    const renameMatch = /^\/api\/v1\/devices\/([^/]+)\/name$/.exec(path)
    if (method === 'POST' && renameMatch) {
      const targetId = renameMatch[1]!
      const authorizeRename = () => {
        const account = accountAuth(req)
        if (store.ownerOf(store.get(targetId)) !== account) throw new ApiError('DEVICE_NOT_FOUND', 404)
      }
      authorizeRename()
      const { name } = z.object({ name: z.string().trim().min(1).max(80) }).parse(await body(req))
      const updated = await store.rename(targetId, name, { authorize: authorizeRename })
      json(res, 200, descriptor(updated)); return
    }
    const match = /^\/api\/v1\/devices\/([^/]+)(\/presence)?$/.exec(path)
    if (method === 'GET' && match) {
      const source = deviceAuth(req), target = store.get(match[1]!)
      const membership = store.membershipFor(source.descriptor.deviceId, target.descriptor.deviceId)
      if (!membership) throw new ApiError('MEMBERSHIP_REQUIRED', 403)
      const d = descriptor(target, membership.membershipId)
      json(res, 200, match[2]
        ? {
            deviceId: d.deviceId,
            online: d.online,
            lastSeenAt: d.lastSeenAt,
            ...(d.attentionDigest !== undefined ? { attentionDigest: d.attentionDigest } : {}),
          }
        : d); return
    }
    throw new ApiError('METHOD_NOT_FOUND', 404)
  }
  return {
    server, store, gateway, logger, resetPasswordOnline, controlResetPassword,
    close: async () => {
      attentionWebhook?.close()
      gateway.close()
      const p2pClosed = p2p?.close()
      server.closeAllConnections()
      await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()))
      await pairing?.close()
      await Promise.all([store.flush(), p2pClosed])
    },
  }
}
function json(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(value))
}
