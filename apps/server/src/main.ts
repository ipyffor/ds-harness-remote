import { dirname, join, resolve } from 'node:path'
import {
  createRemoteServer,
  parseHelloTimeout,
  parseHeartbeatInterval,
  parseHeartbeatDisconnect,
  parseForceTerminateGrace,
  parseMaxFramesPerSec,
} from './server.js'
import { parseLogLevel } from './logger.js'
import { parseIceConfig } from './ice.js'
import { parseMaxUploadBytes, parseRegistrationCode, parseWebrtcFallbackTimeoutMs } from './config.js'
import { acquireDataFileLock } from './data-file-lock.js'
import {
  resolveControlSocketPath,
  resolveServerDataFile,
  startControlSocketServer,
  type ControlSocketServer,
} from './control-socket.js'

const port = Number(process.env.DSH_SERVER_PORT ?? '8080')
if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid DSH_SERVER_PORT.')

const heartbeatIntervalMs = parseHeartbeatInterval(process.env.DSH_SERVER_HEARTBEAT_INTERVAL_MS)
const heartbeatDisconnectMs = parseHeartbeatDisconnect(process.env.DSH_SERVER_HEARTBEAT_DISCONNECT_MS, heartbeatIntervalMs)
const helloTimeoutMs = parseHelloTimeout(process.env.DSH_SERVER_HELLO_TIMEOUT_MS)
const forceTerminateGraceMs = parseForceTerminateGrace(process.env.DSH_SERVER_FORCE_TERMINATE_GRACE_MS)
const maxFramesPerSec = parseMaxFramesPerSec(process.env.DSH_SERVER_MAX_FRAMES_PER_SEC)
const logLevel = parseLogLevel(process.env.DSH_SERVER_LOG_LEVEL)

const dataFile = resolveServerDataFile(process.env)
const controlSocketPath = resolveControlSocketPath(dataFile, process.env)
const authAuditFile = process.env.DSH_SERVER_AUTH_AUDIT_FILE?.trim()
  ? resolve(process.env.DSH_SERVER_AUTH_AUDIT_FILE)
  : join(dirname(dataFile), 'auth-audit.jsonl')
const dataLock = acquireDataFileLock(dataFile)
process.once('exit', () => dataLock.release())

const app = createRemoteServer({
  account: process.env.DSH_SERVER_ACCOUNT ?? '',
  password: process.env.DSH_SERVER_PASSWORD ?? '',
  publicUrl: process.env.DSH_SERVER_PUBLIC_URL ?? `http://localhost:${port}`,
  dataFile,
  trustedProxyIps: (process.env.DSH_SERVER_TRUSTED_PROXY_IPS ?? '').split(',').map(value => value.trim()).filter(Boolean),
  helloTimeoutMs,
  webrtcFallbackTimeoutMs: parseWebrtcFallbackTimeoutMs(process.env.DSH_SERVER_WEBRTC_FALLBACK_TIMEOUT_MS),
  maxUploadBytes: parseMaxUploadBytes(process.env.DSH_SERVER_MAX_UPLOAD_BYTES),
  webrtcEnabled: process.env.DSH_SERVER_WEBRTC_ENABLED !== '0',
  heartbeatIntervalMs,
  heartbeatDisconnectMs,
  forceTerminateGraceMs,
  maxFramesPerSec,
  logLevel,
  ice: parseIceConfig(process.env),
  p2p: { enabled: process.env.DSH_SERVER_P2P_ENABLED === '1' },
  devicePairing: { enabled: process.env.DSH_SERVER_DEVICE_PAIRING_ENABLED !== '0' },
  registrationCode: parseRegistrationCode(process.env.DSH_SERVER_REGISTRATION_CODE),
  authAuditFile,
  attentionWebhookUrl: process.env.DSH_SERVER_ATTENTION_WEBHOOK_URL,
})
let controlSocket: ControlSocketServer | undefined
try {
  controlSocket = await startControlSocketServer(controlSocketPath, request => app.controlResetPassword(request))
} catch {
  console.error('Remote Server could not start the local control socket.')
  dataLock.release()
  process.exitCode = 1
  app.gateway.close()
}
if (controlSocket !== undefined) {
  app.server.listen(port, process.env.DSH_SERVER_HOST ?? '127.0.0.1', () => console.info(`Remote Server listening on port ${port}`))
  app.server.on('error', () => {
    console.error('Remote Server could not listen. Check address and port.')
    process.exitCode = 1
    app.gateway.close()
    void controlSocket?.close().catch(() => undefined).finally(() => dataLock.release())
  })
}
let stopping = false
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => {
  if (stopping) return
  stopping = true
  void (async () => {
    let exitCode = 0
    try {
      await controlSocket?.close()
    } catch {
      exitCode = 1
    }
    try {
      await app.close()
    } catch {
      exitCode = 1
    } finally {
      dataLock.release()
    }
    process.exitCode = exitCode
  })()
})
