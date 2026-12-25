import { afterEach, beforeEach, expect, it } from 'vitest'
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { randomUUID } from 'node:crypto'
import { generateKeyPair } from '../../../packages/crypto/src/index.js'
import { runResetPassword, type ResetPasswordIO } from '../src/cli/reset-password.js'
import { hash, Store, stateSchema, verifyPasswordRecord } from '../src/store.js'

const bootstrapAccount = 'owner@example.com'
const bootstrapPassword = 'local-test-password'
const account = 'user@example.com'
const otherAccount = 'other@example.com'
const oldPassword = 'cli-old-password-123'
const newPassword = 'cli-new-password-456'
const fixedNow = Date.UTC(2025, 0, 1, 1, 2, 3)
const fixedBackup = 'state.json.bak.2025-01-01T01-02-03-000Z'

let dir: string

beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'reset-password-cli-')) })
afterEach(() => { rmSync(dir, { recursive: true, force: true }) })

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

function cliEnv(dataFile: string, auditFile: string): NodeJS.ProcessEnv {
  return {
    DSH_SERVER_ACCOUNT: bootstrapAccount,
    DSH_SERVER_DATA_FILE: dataFile,
    DSH_SERVER_AUTH_AUDIT_FILE: auditFile,
  }
}

async function createState() {
  const dataFile = join(dir, 'state.json')
  const store = new Store(dataFile, bootstrapAccount, bootstrapPassword, true)
  await store.createAccount(account, oldPassword)
  await store.createAccount(otherAccount, 'other-password-123')
  const targetKeys = generateKeyPair()
  const targetDevice = {
    deviceId: randomUUID(),
    identityKey: targetKeys.publicKey,
    name: 'target-device',
    role: 'client' as const,
    platform: 'linux',
    clientVersion: '0.4.15',
  }
  const otherKeys = generateKeyPair()
  const otherDevice = {
    deviceId: randomUUID(),
    identityKey: otherKeys.publicKey,
    name: 'other-device',
    role: 'client' as const,
    platform: 'linux',
    clientVersion: '0.4.15',
  }
  const targetTokens = await store.register(targetDevice, { ownerAccount: account })
  const otherTokens = await store.register(otherDevice, { ownerAccount: otherAccount })
  const pairingId = randomUUID()
  const persisted = JSON.parse(readFileSync(dataFile, 'utf8')) as Record<string, unknown>
  persisted.pairings = { [pairingId]: 'sealed-pairing' }
  writeFileSync(dataFile, JSON.stringify(persisted), { mode: 0o600 })
  const before = stateSchema.parse(persisted)
  const source = readFileSync(dataFile, 'utf8')
  return { dataFile, targetTokens, otherTokens, before, source, auditFile: join(dir, 'audit', 'cli-audit.jsonl') }
}

it('resets a normal account, revokes only its tokens, preserves pairings, writes a backup and audits', async () => {
  const { dataFile, targetTokens, otherTokens, before, source, auditFile } = await createState()
  const input = makeIO({ tty: true, hidden: [newPassword, newPassword] })
  const code = await runResetPassword([account], {
    env: cliEnv(dataFile, auditFile),
    io: input.io,
    now: () => fixedNow,
  })
  expect(code).toBe(0)
  expect(input.stderr).toBe('')
  const after = stateSchema.parse(JSON.parse(readFileSync(dataFile, 'utf8')))
  expect(verifyPasswordRecord(after.accounts[account], newPassword)).toBe(true)
  expect(verifyPasswordRecord(after.accounts[account], oldPassword)).toBe(false)
  expect(verifyPasswordRecord(after.accounts[bootstrapAccount], bootstrapPassword)).toBe(true)
  expect(after.tokens[hash(targetTokens.accessToken)]).toBeUndefined()
  expect(after.tokens[hash(targetTokens.refreshToken)]).toBeUndefined()
  expect(after.tokens[hash(otherTokens.accessToken)]).toBeDefined()
  expect(after.tokens[hash(otherTokens.refreshToken)]).toBeDefined()
  expect(after.pairings).toEqual(before.pairings)
  expect(after.devices).toEqual(before.devices)
  expect(after.accounts[bootstrapAccount]).toEqual(before.accounts[bootstrapAccount])

  const backups = readdirSync(dir).filter(name => name.startsWith('state.json.bak.'))
  expect(backups).toEqual([fixedBackup])
  const backupPath = join(dir, fixedBackup)
  expect(readFileSync(backupPath, 'utf8')).toBe(source)
  expect(statSync(backupPath).mode & 0o777).toBe(0o600)

  const auditText = readFileSync(auditFile, 'utf8')
  const entry = JSON.parse(auditText.trim())
  expect(entry).toMatchObject({
    event: 'cli_reset_password',
    outcome: 'success',
    account,
    reason: 'ok',
    clientAddress: 'local',
    source: 'cli',
  })
  expect(statSync(auditFile).mode & 0o777).toBe(0o600)
  for (const secretValue of [oldPassword, newPassword]) {
    expect(input.stdout).not.toContain(secretValue)
    expect(input.stderr).not.toContain(secretValue)
    expect(auditText).not.toContain(secretValue)
  }
})

it('supports non-interactive password input only with --password-stdin and --yes', async () => {
  const { dataFile, auditFile } = await createState()
  const input = makeIO({ tty: false, stdinLine: newPassword })
  const code = await runResetPassword([account, '--password-stdin', '--yes'], {
    env: cliEnv(dataFile, auditFile),
    io: input.io,
    now: () => fixedNow,
  })
  expect(code).toBe(0)
  const after = stateSchema.parse(JSON.parse(readFileSync(dataFile, 'utf8')))
  expect(verifyPasswordRecord(after.accounts[account], newPassword)).toBe(true)
  expect(input.stdout).not.toContain(newPassword)
  expect(input.stderr).not.toContain(newPassword)

  const secondDir = mkdtempSync(join(tmpdir(), 'reset-password-cli-second-'))
  try {
    const secondData = join(secondDir, 'state.json')
    const secondStore = new Store(secondData, bootstrapAccount, bootstrapPassword, true)
    await secondStore.createAccount(account, oldPassword)
    const missingYes = makeIO({ tty: false, stdinLine: newPassword })
    expect(await runResetPassword([account, '--password-stdin'], {
      env: cliEnv(secondData, join(secondDir, 'audit.jsonl')),
      io: missingYes.io,
    })).toBe(2)
    const nonTTY = makeIO({ tty: false, stdinLine: newPassword })
    expect(await runResetPassword([account], {
      env: cliEnv(secondData, join(secondDir, 'audit.jsonl')),
      io: nonTTY.io,
    })).toBe(2)
    const ttyWithStdin = makeIO({ tty: true, hidden: [newPassword, newPassword], stdinLine: newPassword })
    expect(await runResetPassword([account, '--password-stdin', '--yes'], {
      env: cliEnv(secondData, join(secondDir, 'audit.jsonl')),
      io: ttyWithStdin.io,
    })).toBe(2)
    expect(verifyPasswordRecord(stateSchema.parse(JSON.parse(readFileSync(secondData, 'utf8'))).accounts[account], oldPassword)).toBe(true)
  } finally {
    rmSync(secondDir, { recursive: true, force: true })
  }
})

it('rejects mismatched, weak and argument-supplied passwords without changing state', async () => {
  const { dataFile, source, auditFile } = await createState()
  const mismatch = makeIO({ tty: true, hidden: [newPassword, 'different-password-123'] })
  expect(await runResetPassword([account], {
    env: cliEnv(dataFile, auditFile),
    io: mismatch.io,
    now: () => fixedNow,
  })).toBe(2)
  expect(mismatch.stderr).toContain('do not match')

  const weak = makeIO({ tty: true, hidden: ['too-short', 'too-short'] })
  expect(await runResetPassword([account], {
    env: cliEnv(dataFile, auditFile),
    io: weak.io,
    now: () => fixedNow,
  })).toBe(2)
  expect(weak.stderr).toContain('12-1024')

  const argumentPassword = makeIO({ tty: true, hidden: [newPassword, newPassword] })
  expect(await runResetPassword([account, newPassword], {
    env: cliEnv(dataFile, auditFile),
    io: argumentPassword.io,
    now: () => fixedNow,
  })).toBe(2)
  expect(argumentPassword.stderr).not.toContain(newPassword)
  expect(readFileSync(dataFile, 'utf8')).toBe(source)
  expect(readdirSync(dir).some(name => name.startsWith('state.json.bak.'))).toBe(false)
})

it('rejects the bootstrap account, unknown accounts and a locked data file', async () => {
  const { dataFile, source, auditFile } = await createState()
  const bootstrap = makeIO({ tty: true, hidden: [newPassword, newPassword] })
  expect(await runResetPassword([bootstrapAccount], {
    env: cliEnv(dataFile, auditFile),
    io: bootstrap.io,
    now: () => fixedNow,
  })).toBe(1)
  expect(bootstrap.stderr).toContain('bootstrap account')

  const unknown = makeIO({ tty: true, hidden: [newPassword, newPassword] })
  expect(await runResetPassword(['nobody@example.com'], {
    env: cliEnv(dataFile, auditFile),
    io: unknown.io,
    now: () => fixedNow,
  })).toBe(1)
  expect(unknown.stderr).toContain('not found')

  writeFileSync(`${dataFile}.lock`, JSON.stringify({ pid: process.pid, token: 'held', startedAt: new Date(0).toISOString() }), { mode: 0o600 })
  const locked = makeIO({ tty: true, hidden: [newPassword, newPassword] })
  expect(await runResetPassword([account], {
    env: cliEnv(dataFile, auditFile),
    io: locked.io,
    now: () => fixedNow,
  })).toBe(1)
  expect(locked.stderr).toContain('locked')
  expect(readFileSync(dataFile, 'utf8')).toBe(source)
})

it('rejects DSH_SERVER_ACCOUNT that does not match the state configured account without changing files', async () => {
  const { dataFile, source, auditFile } = await createState()
  const input = makeIO({ tty: true, hidden: [newPassword, newPassword] })
  const code = await runResetPassword([account], {
    env: { ...cliEnv(dataFile, auditFile), DSH_SERVER_ACCOUNT: 'different-owner@example.com' },
    io: input.io,
    now: () => fixedNow,
  })
  expect(code).toBe(1)
  expect(input.stderr).toContain('does not match')
  expect(readFileSync(dataFile, 'utf8')).toBe(source)
  expect(readdirSync(dir).some(name => name.startsWith('state.json.bak.'))).toBe(false)
  expect(existsSync(auditFile)).toBe(false)
  expect(existsSync(`${dataFile}.lock`)).toBe(false)
})

it('keeps the original state when the atomic write or a dependency fails', async () => {
  const { dataFile, source, auditFile } = await createState()
  const input = makeIO({ tty: true, hidden: [newPassword, newPassword] })
  const code = await runResetPassword([account], {
    env: cliEnv(dataFile, auditFile),
    io: input.io,
    now: () => fixedNow,
    atomicWrite: async () => { throw new Error('disk full') },
  })
  expect(code).toBe(1)
  expect(input.stderr).toContain('Could not write')
  expect(readFileSync(dataFile, 'utf8')).toBe(source)
  expect(readFileSync(join(dir, fixedBackup), 'utf8')).toBe(source)

  const second = makeIO({ tty: true, hidden: [newPassword, newPassword] })
  const secondCode = await runResetPassword([account], {
    env: cliEnv(dataFile, auditFile),
    io: second.io,
    now: () => fixedNow + 1000,
  })
  expect(secondCode).toBe(0)
  expect(verifyPasswordRecord(stateSchema.parse(JSON.parse(readFileSync(dataFile, 'utf8'))).accounts[account], newPassword)).toBe(true)
})

it('does not roll back a successful reset when the audit append fails', async () => {
  const { dataFile, source } = await createState()
  const input = makeIO({ tty: true, hidden: [newPassword, newPassword] })
  const code = await runResetPassword([account], {
    env: cliEnv(dataFile, join(dir, 'audit.jsonl')),
    io: input.io,
    now: () => fixedNow,
    audit: { append: async () => { throw new Error('audit disk full') } },
  })
  expect(code).toBe(0)
  expect(input.stderr).toContain('audit entry could not be written')
  expect(verifyPasswordRecord(stateSchema.parse(JSON.parse(readFileSync(dataFile, 'utf8'))).accounts[account], newPassword)).toBe(true)
  expect(readFileSync(join(dir, fixedBackup), 'utf8')).toBe(source)
})

it('refuses to overwrite an existing backup', async () => {
  const { dataFile, source, auditFile } = await createState()
  writeFileSync(join(dir, fixedBackup), 'existing backup')
  const input = makeIO({ tty: true, hidden: [newPassword, newPassword] })
  const code = await runResetPassword([account], {
    env: cliEnv(dataFile, auditFile),
    io: input.io,
    now: () => fixedNow,
  })
  expect(code).toBe(1)
  expect(input.stderr).toContain('backup')
  expect(readFileSync(dataFile, 'utf8')).toBe(source)
  expect(readFileSync(join(dir, fixedBackup), 'utf8')).toBe('existing backup')
})
