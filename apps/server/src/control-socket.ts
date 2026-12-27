import { createHash } from 'node:crypto'
import { chmodSync, lstatSync, statSync, unlinkSync } from 'node:fs'
import { createConnection, createServer, type Server, type Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, isAbsolute, join, resolve } from 'node:path'
import { z } from 'zod'

export const CONTROL_SOCKET_MAX_REQUEST_BYTES = 8 * 1024
export const CONTROL_SOCKET_MAX_RESPONSE_BYTES = 64 * 1024
export const CONTROL_SOCKET_TIMEOUT_MS = 5000

const controlResponseSchema = z.union([
  z.object({ ok: z.literal(true), revokedDeviceIds: z.array(z.string()) }).strict(),
  z.object({ ok: z.literal(false), code: z.string(), message: z.string() }).strict(),
])

export const controlResetRequestSchema = z.object({
  account: z.string(),
  newPassword: z.string(),
}).strict()

export type ControlResetRequest = z.infer<typeof controlResetRequestSchema>
export type ControlResponse =
  | { ok: true; revokedDeviceIds: string[] }
  | { ok: false; code: string; message: string }
export type ControlHandler = (request: unknown) => Promise<ControlResponse>

export interface ControlSocketOptions {
  maxRequestBytes?: number
  timeoutMs?: number
}

export interface ControlSocketServer {
  readonly path: string
  close(): Promise<void>
}

export function resolveServerDataFile(env: NodeJS.ProcessEnv = process.env): string {
  return resolve(env.DSH_SERVER_DATA_FILE ?? 'data/state.json')
}

/**
 * Derive the local control socket path from the resolved data file. The
 * default lives under the temporary directory so a data volume backup never
 * captures a live socket; DSH_SERVER_CONTROL_SOCKET may override it with an
 * absolute path.
 */
export function resolveControlSocketPath(dataFile: string, env: NodeJS.ProcessEnv = process.env): string {
  const configured = env.DSH_SERVER_CONTROL_SOCKET?.trim()
  if (configured) {
    if (!isAbsolute(configured)) throw new Error('DSH_SERVER_CONTROL_SOCKET must be an absolute path.')
    return configured
  }
  const digest = createHash('sha256').update(dataFile).digest('hex').slice(0, 16)
  return join(tmpdir(), `dsh-remote-control-${digest}.sock`)
}

function socketFailure(code: string, message: string): ControlResponse {
  return { ok: false, code, message }
}

function parentDirectoryIsSafe(path: string): boolean {
  const info = statSync(dirname(path))
  if (!info.isDirectory()) return false
  // A world-writable directory without the sticky bit lets another user
  // replace our socket path between checks. Shared temp directories are safe
  // because of the sticky bit.
  return (info.mode & 0o002) === 0 || (info.mode & 0o1000) !== 0
}

function probeSocket(path: string): Promise<'stale' | 'live'> {
  return new Promise(resolveProbe => {
    const socket = createConnection(path)
    const timer = setTimeout(() => {
      socket.destroy()
      resolveProbe('live')
    }, 500)
    socket.once('connect', () => {
      clearTimeout(timer)
      socket.destroy()
      resolveProbe('live')
    })
    socket.once('error', error => {
      clearTimeout(timer)
      socket.destroy()
      const code = (error as NodeJS.ErrnoException).code
      resolveProbe(code === 'ECONNREFUSED' || code === 'ENOENT' ? 'stale' : 'live')
    })
  })
}

async function removeStaleSocket(path: string): Promise<void> {
  let info
  try {
    info = lstatSync(path)
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return
    throw error
  }
  if (!info.isSocket()) throw new Error(`Refusing to replace a non-socket control path: ${path}`)
  if (typeof process.getuid === 'function' && info.uid !== process.getuid()) {
    throw new Error(`Refusing to replace another user's control socket: ${path}`)
  }
  if (await probeSocket(path) === 'live') throw new Error(`Control socket is already in use: ${path}`)
  // Re-check immediately before unlinking in case the path changed.
  let recheck
  try {
    recheck = lstatSync(path)
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return
    throw error
  }
  if (!recheck.isSocket() || recheck.dev !== info.dev || recheck.ino !== info.ino) {
    throw new Error(`Refusing to replace a changed control path: ${path}`)
  }
  unlinkSync(path)
}

function closeNetServer(server: Server, sockets: Set<Socket>): Promise<void> {
  for (const socket of sockets) socket.destroy()
  sockets.clear()
  return new Promise((resolveClose, rejectClose) => {
    server.close(error => error ? rejectClose(error) : resolveClose())
  })
}

export async function startControlSocketServer(
  path: string,
  handler: ControlHandler,
  options: ControlSocketOptions = {},
): Promise<ControlSocketServer> {
  if (!isAbsolute(path)) throw new Error('Control socket path must be absolute.')
  const maxRequestBytes = options.maxRequestBytes ?? CONTROL_SOCKET_MAX_REQUEST_BYTES
  const timeoutMs = options.timeoutMs ?? CONTROL_SOCKET_TIMEOUT_MS
  if (!Number.isSafeInteger(maxRequestBytes) || maxRequestBytes <= 0) {
    throw new Error('Control socket maxRequestBytes must be a positive integer.')
  }
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0) {
    throw new Error('Control socket timeoutMs must be a positive integer.')
  }
  if (!parentDirectoryIsSafe(path)) {
    throw new Error(`Refusing to create a control socket in an unsafe directory: ${dirname(path)}`)
  }
  await removeStaleSocket(path)

  const sockets = new Set<Socket>()
  const server = createServer(socket => {
    sockets.add(socket)
    void handleConnection(socket)
  })
  async function handleConnection(socket: Socket): Promise<void> {
    let finished = false
    let processing = false
    let timer: ReturnType<typeof setTimeout> | undefined
    const chunks: Buffer[] = []
    let total = 0
    const cleanup = () => {
      if (timer !== undefined) clearTimeout(timer)
      timer = undefined
      sockets.delete(socket)
    }
    const respond = (response: ControlResponse) => {
      if (finished) return
      finished = true
      cleanup()
      try {
        socket.end(`${JSON.stringify(response)}\n`)
      } catch {
        socket.destroy()
      }
    }
    const fail = (code: string, message: string) => respond(socketFailure(code, message))
    async function dispatch(text: string): Promise<void> {
      let parsed: unknown
      try {
        parsed = JSON.parse(text)
      } catch {
        fail('INVALID_REQUEST', 'Request must be a single JSON object.')
        return
      }
      try {
        respond(await handler(parsed))
      } catch {
        fail('INTERNAL_ERROR', 'Password reset failed.')
      }
    }
    timer = setTimeout(() => {
      fail('REQUEST_TIMEOUT', 'Request timed out.')
    }, timeoutMs)
    socket.on('data', chunk => {
      if (finished || processing) return
      total += chunk.length
      if (total > maxRequestBytes) {
        fail('REQUEST_TOO_LARGE', `Request exceeds ${maxRequestBytes} bytes.`)
        return
      }
      chunks.push(chunk)
      const buffer = Buffer.concat(chunks)
      const newline = buffer.indexOf(0x0a)
      if (newline < 0) return
      processing = true
      const trailing = buffer.subarray(newline + 1).toString('utf8')
      if (trailing.trim() !== '') {
        fail('INVALID_REQUEST', 'Only one request per connection is allowed.')
        return
      }
      void dispatch(buffer.subarray(0, newline).toString('utf8'))
    })
    socket.on('end', () => {
      if (finished || processing) return
      processing = true
      if (total === 0) {
        fail('INVALID_REQUEST', 'Request must be a single JSON object.')
        return
      }
      void dispatch(Buffer.concat(chunks).toString('utf8'))
    })
    socket.on('error', () => {
      finished = true
      cleanup()
      socket.destroy()
    })
    socket.on('close', cleanup)
  }

  let started = false
  let socketIdentity: { dev: number; ino: number } | undefined
  try {
    await new Promise<void>((resolveListen, rejectListen) => {
      const onError = (error: Error) => {
        server.off('listening', onListening)
        rejectListen(error)
      }
      const onListening = () => {
        server.off('error', onError)
        started = true
        resolveListen()
      }
      server.once('error', onError)
      server.once('listening', onListening)
      server.listen(path)
    })
    chmodSync(path, 0o600)
    const info = lstatSync(path)
    socketIdentity = { dev: info.dev, ino: info.ino }
  } catch (error) {
    await closeNetServer(server, sockets).catch(() => undefined)
    if (started) {
      try {
        const info = lstatSync(path)
        if (info.isSocket()) unlinkSync(path)
      } catch {
        // The socket is already gone.
      }
    }
    throw error
  }
  let closed = false
  return {
    path,
    async close() {
      if (closed) return
      closed = true
      await closeNetServer(server, sockets)
      try {
        const info = lstatSync(path)
        if (info.isSocket() && socketIdentity !== undefined && info.dev === socketIdentity.dev && info.ino === socketIdentity.ino) {
          unlinkSync(path)
        }
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
      }
    },
  }
}

export async function requestControlReset(
  path: string,
  request: ControlResetRequest,
  options: { timeoutMs?: number; maxResponseBytes?: number } = {},
): Promise<ControlResponse> {
  const timeoutMs = options.timeoutMs ?? CONTROL_SOCKET_TIMEOUT_MS
  const maxResponseBytes = options.maxResponseBytes ?? CONTROL_SOCKET_MAX_RESPONSE_BYTES
  const payload = `${JSON.stringify({ account: request.account, newPassword: request.newPassword })}\n`
  if (Buffer.byteLength(payload, 'utf8') > CONTROL_SOCKET_MAX_REQUEST_BYTES) {
    throw new Error('Control request is too large.')
  }
  return await new Promise<ControlResponse>((resolveRequest, rejectRequest) => {
    const socket = createConnection(path)
    let settled = false
    let total = 0
    const chunks: Buffer[] = []
    const finish = (error: Error | undefined, value?: ControlResponse) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.destroy()
      if (error) rejectRequest(error)
      else resolveRequest(value!)
    }
    const timer = setTimeout(() => finish(new Error('Control socket request timed out.')), timeoutMs)
    socket.on('connect', () => {
      socket.write(payload)
    })
    socket.on('data', chunk => {
      total += chunk.length
      if (total > maxResponseBytes) {
        finish(new Error('Control socket response is too large.'))
        return
      }
      chunks.push(chunk)
      const buffer = Buffer.concat(chunks)
      const newline = buffer.indexOf(0x0a)
      if (newline < 0) return
      let parsed: unknown
      try {
        parsed = JSON.parse(buffer.subarray(0, newline).toString('utf8'))
      } catch {
        finish(new Error('Control socket returned an invalid response.'))
        return
      }
      const result = controlResponseSchema.safeParse(parsed)
      if (!result.success) {
        finish(new Error('Control socket returned an invalid response.'))
        return
      }
      finish(undefined, result.data)
    })
    socket.on('error', error => finish(error))
    socket.on('close', () => {
      if (!settled) finish(new Error('Control socket closed before responding.'))
    })
  })
}
