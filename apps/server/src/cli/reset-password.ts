import { chmodSync, readFileSync, writeFileSync } from 'node:fs'
import { rename, rm, writeFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { AuthAuditLog } from '../auth-audit.js'
import {
  requestControlReset,
  resolveControlSocketPath,
  resolveServerDataFile,
  type ControlResponse,
} from '../control-socket.js'
import { acquireDataFileLock, dataFileLockPath, type DataFileLock } from '../data-file-lock.js'
import {
  PASSWORD_MAX_LENGTH,
  PASSWORD_MIN_LENGTH,
  createPasswordRecord,
  normalizeAccount,
  stateSchema,
} from '../store.js'

export interface ResetPasswordIO {
  stdout(text: string): void
  stderr(text: string): void
  stdinIsTTY: boolean
  readHidden(prompt: string): Promise<string>
  readStdinLine(): Promise<string>
}

export interface ResetPasswordOptions {
  env?: NodeJS.ProcessEnv
  io?: ResetPasswordIO
  now?: () => number
  atomicWrite?: (file: string, contents: string) => Promise<void>
  audit?: Pick<AuthAuditLog, 'append'>
}

const usage = [
  'Usage: reset-password <account> [--online] [--password-stdin] [--yes]',
  '',
  'Reset the password of a normal registered account.',
  'Offline mode edits the server state file and requires the server to be stopped.',
  'Online mode uses the local server control socket without stopping the server.',
  'The bootstrap account from DSH_SERVER_ACCOUNT cannot be reset.',
  '',
  '  --online          Reset through the running server\'s local control socket',
  '  --password-stdin  Read the new password from the first stdin line (requires --yes)',
  '  --yes             Confirm a non-interactive reset',
  '  --help            Show this help',
].join('\n')

function parseArgs(argv: string[]): { help: boolean; account: string; online: boolean; passwordStdin: boolean; yes: boolean; error?: string } {
  let help = false
  let online = false
  let passwordStdin = false
  let yes = false
  let account = ''
  for (const arg of argv) {
    if (arg === '--help' || arg === '-h') help = true
    else if (arg === '--online') online = true
    else if (arg === '--password-stdin') passwordStdin = true
    else if (arg === '--yes') yes = true
    else if (arg.startsWith('-')) return { help, account, online, passwordStdin, yes, error: 'Unknown option. Use --help for supported options.' }
    else if (account !== '') return { help, account, online, passwordStdin, yes, error: 'Only one account may be specified.' }
    else account = arg
  }
  if (!help && account.trim() === '') return { help, account, online, passwordStdin, yes, error: 'An account is required.' }
  return { help, account, online, passwordStdin, yes }
}

async function defaultAtomicWrite(file: string, contents: string): Promise<void> {
  const tmp = `${file}.tmp`
  try {
    await writeFile(tmp, contents, { encoding: 'utf8', mode: 0o600 })
    await rename(tmp, file)
  } catch (error) {
    await rm(tmp, { force: true }).catch(() => undefined)
    throw error
  }
}

async function readStdinLine(): Promise<string> {
  process.stdin.setEncoding('utf8')
  const chunks: string[] = []
  for await (const chunk of process.stdin) chunks.push(typeof chunk === 'string' ? chunk : chunk.toString('utf8'))
  return chunks.join('').split(/\r?\n/, 1)[0] ?? ''
}

async function readHidden(prompt: string): Promise<string> {
  const input = process.stdin
  const output = process.stderr
  if (!input.isTTY) throw new Error('Interactive input requires a TTY.')
  output.write(prompt)
  const previousRaw = input.isRaw === true
  input.setRawMode(true)
  input.resume()
  input.setEncoding('utf8')
  return await new Promise<string>((resolvePromise, rejectPromise) => {
    const chars: string[] = []
    const cleanup = () => {
      input.off('data', onData)
      input.off('end', onEnd)
      input.setRawMode(previousRaw)
      input.pause()
    }
    const onEnd = () => {
      cleanup()
      output.write('\n')
      rejectPromise(new Error('Input ended before a password was entered.'))
    }
    const onData = (chunk: string) => {
      for (const char of chunk) {
        if (char === '\r' || char === '\n') {
          cleanup()
          output.write('\n')
          resolvePromise(chars.join(''))
          return
        }
        if (char === '\u0003' || char === '\u0004') {
          cleanup()
          output.write('\n')
          rejectPromise(new Error('Password entry cancelled.'))
          return
        }
        if (char === '\u007f' || char === '\b') {
          chars.pop()
          continue
        }
        if (char >= ' ') chars.push(char)
      }
    }
    input.on('data', onData)
    input.once('end', onEnd)
  })
}

function defaultIO(): ResetPasswordIO {
  return {
    stdout: text => process.stdout.write(`${text}\n`),
    stderr: text => process.stderr.write(`${text}\n`),
    stdinIsTTY: process.stdin.isTTY === true,
    readHidden,
    readStdinLine,
  }
}

function auditFilePath(env: NodeJS.ProcessEnv, dataFile: string): string {
  const configured = env.DSH_SERVER_AUTH_AUDIT_FILE?.trim()
  return configured ? resolve(configured) : join(dirname(dataFile), 'auth-audit.jsonl')
}

async function readNewPassword(passwordStdin: boolean, io: ResetPasswordIO): Promise<{ password: string } | { error: string }> {
  let password: string
  try {
    if (passwordStdin) {
      password = (await io.readStdinLine()).replace(/\r?\n$/, '')
    } else {
      const first = await io.readHidden('New password: ')
      const second = await io.readHidden('Confirm new password: ')
      if (first !== second) return { error: 'Passwords do not match.' }
      password = first
    }
  } catch {
    return { error: 'Password entry was cancelled.' }
  }
  if (password.length < PASSWORD_MIN_LENGTH || password.length > PASSWORD_MAX_LENGTH) {
    return { error: `Password must be ${PASSWORD_MIN_LENGTH}-${PASSWORD_MAX_LENGTH} characters.` }
  }
  return { password }
}

async function resetPasswordOnline(
  account: string,
  passwordStdin: boolean,
  io: ResetPasswordIO,
  env: NodeJS.ProcessEnv,
): Promise<number> {
  const dataFile = resolveServerDataFile(env)
  let socketPath: string
  try {
    socketPath = resolveControlSocketPath(dataFile, env)
  } catch {
    io.stderr('DSH_SERVER_CONTROL_SOCKET must be an absolute path.')
    return 2
  }
  const password = await readNewPassword(passwordStdin, io)
  if ('error' in password) {
    io.stderr(password.error)
    return 2
  }
  let response: ControlResponse
  try {
    response = await requestControlReset(socketPath, { account, newPassword: password.password })
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code
    const suffix = typeof code === 'string' && code !== '' ? ` (${code})` : ''
    io.stderr(`The server is not running or the local control socket is unavailable${suffix}. Stop the server and use offline mode if needed.`)
    return 1
  }
  if (!response.ok) {
    io.stderr(response.message)
    return 1
  }
  io.stdout(`Password reset for ${account}. Revoked device tokens: ${response.revokedDeviceIds.length}`)
  return 0
}

export async function runResetPassword(argv: string[], options: ResetPasswordOptions = {}): Promise<number> {
  const io = options.io ?? defaultIO()
  const env = options.env ?? process.env
  const parsed = parseArgs(argv)
  if (parsed.help) {
    io.stdout(usage)
    return 0
  }
  if (parsed.error !== undefined) {
    io.stderr(parsed.error)
    return 2
  }
  if (parsed.passwordStdin && io.stdinIsTTY) {
    io.stderr('Interactive resets use the hidden prompt; --password-stdin is for non-interactive input.')
    return 2
  }
  if (parsed.passwordStdin && !parsed.yes) {
    io.stderr('Non-interactive password input requires --yes.')
    return 2
  }
  if (!parsed.passwordStdin && !io.stdinIsTTY) {
    io.stderr('A TTY is required for the hidden prompt; use --password-stdin --yes in scripts.')
    return 2
  }
  if (parsed.online) {
    const onlineAccount = normalizeAccount(parsed.account)
    if (onlineAccount === '') {
      io.stderr('An account is required.')
      return 2
    }
    return await resetPasswordOnline(onlineAccount, parsed.passwordStdin, io, env)
  }
  const bootstrapRaw = env.DSH_SERVER_ACCOUNT?.trim() ?? ''
  if (bootstrapRaw === '') {
    io.stderr('DSH_SERVER_ACCOUNT is required so the bootstrap account can be protected.')
    return 2
  }
  const account = normalizeAccount(parsed.account)
  if (account === '') {
    io.stderr('An account is required.')
    return 2
  }
  const bootstrap = normalizeAccount(bootstrapRaw)
  const dataFile = resolve(env.DSH_SERVER_DATA_FILE ?? 'data/state.json')
  let dataLock: DataFileLock
  try {
    dataLock = acquireDataFileLock(dataFile)
  } catch (error) {
    const reason = error instanceof Error ? error.message : 'unknown error'
    io.stderr(`Could not acquire the data file lock (${dataFileLockPath(dataFile)}): ${reason}`)
    return 1
  }
  try {
    return await resetPasswordLocked(account, dataFile, parsed.passwordStdin, bootstrap, io, env, options)
  } finally {
    dataLock.release()
  }
}

async function resetPasswordLocked(
  account: string,
  dataFile: string,
  passwordStdin: boolean,
  bootstrap: string,
  io: ResetPasswordIO,
  env: NodeJS.ProcessEnv,
  options: ResetPasswordOptions,
): Promise<number> {
  let source: string
  try {
    source = readFileSync(dataFile, 'utf8')
  } catch {
    io.stderr('Unable to read the server state file.')
    return 1
  }
  let state: ReturnType<typeof stateSchema.parse>
  try {
    state = stateSchema.parse(JSON.parse(source))
  } catch {
    io.stderr('The server state file is not a valid v3 state.')
    return 1
  }
  const configuredAccount = normalizeAccount(state.configuredAccount)
  if (configuredAccount !== bootstrap) {
    io.stderr('DSH_SERVER_ACCOUNT does not match the server state configured account. The state file was not modified.')
    return 1
  }
  if (account === configuredAccount) {
    io.stderr('The bootstrap account is managed by DSH_SERVER_PASSWORD and cannot be reset offline.')
    return 1
  }
  const matchingKeys = Object.keys(state.accounts).filter(key => normalizeAccount(key) === account)
  if (matchingKeys.length !== 1) {
    io.stderr(matchingKeys.length > 1 ? 'The server state contains conflicting account records.' : 'Account not found in server state.')
    return 1
  }
  const accountKey = matchingKeys[0]!

  const password = await readNewPassword(passwordStdin, io)
  if ('error' in password) {
    io.stderr(password.error)
    return 2
  }

  const now = options.now ?? Date.now
  const backupPath = `${dataFile}.bak.${new Date(now()).toISOString().replace(/[:.]/g, '-')}`
  try {
    writeFileSync(backupPath, source, { encoding: 'utf8', mode: 0o600, flag: 'wx' })
    chmodSync(backupPath, 0o600)
  } catch {
    io.stderr('Could not create a password reset backup; the state file was not modified.')
    return 1
  }
  const accounts = { ...state.accounts, [accountKey]: createPasswordRecord(password.password) }
  const tokens = { ...state.tokens }
  for (const [tokenKey, token] of Object.entries(state.tokens)) {
    const device = state.devices[token.deviceId]
    if (device?.ownerAccount && normalizeAccount(device.ownerAccount) === account) delete tokens[tokenKey]
  }
  const next = { ...state, accounts, tokens }
  try {
    await (options.atomicWrite ?? defaultAtomicWrite)(dataFile, JSON.stringify(next))
  } catch {
    io.stderr('Could not write the server state file; the original state was left in place.')
    return 1
  }

  const audit = options.audit ?? new AuthAuditLog({ file: auditFilePath(env, dataFile), now })
  try {
    await audit.append({
      event: 'cli_reset_password',
      outcome: 'success',
      account,
      reason: 'ok',
      clientAddress: 'local',
      source: 'cli',
    })
  } catch {
    io.stderr('Warning: the password was reset, but the authentication audit entry could not be written.')
  }
  io.stdout(`Password reset for ${account}. Backup: ${backupPath}`)
  return 0
}

const entry = process.argv[1]
if (entry !== undefined && resolve(entry) === fileURLToPath(import.meta.url)) {
  void runResetPassword(process.argv.slice(2)).then(code => { process.exitCode = code })
}
