import { describe, expect, it } from 'vitest'
import type { AggregateSessionSource, AggregateWorkspace } from '../src/remote-aggregate.js'
import { AGGREGATE_TTL_MS, RemoteAggregateStore } from '../src/remote-aggregate-store.js'
import { RpcError } from '../src/safe-error.js'

interface ReadCall {
  hostId: string
  backend: string
  workspaceId: string
}

interface SourceOptions {
  workspaces?: (hostId: string) => AggregateWorkspace[]
  sessions?: (hostId: string) => Promise<Array<{ sessionId: string; title?: string; updatedAt: number }>>
  calls?: ReadCall[]
  discoveries?: string[]
}

function createSource(options: SourceOptions = {}): AggregateSessionSource {
  const workspaces = options.workspaces ?? (hostId => [{
    backend: 'harness', workspaceId: `w-${hostId}`, path: `/ws/${hostId}`, title: hostId,
  }])
  const sessions = options.sessions ?? (async () => [])
  return {
    async discoverToolWorkspaces(hostId) {
      options.discoveries?.push(hostId)
      return { workspaces: workspaces(hostId), unavailable: [] }
    },
    async runSessionTool(operation, input) {
      expect(operation).toBe('remote_list_sessions')
      const args = input as { hostId: string; backend: string; workspaceId: string }
      options.calls?.push({ hostId: args.hostId, backend: args.backend, workspaceId: args.workspaceId })
      return { sessions: await sessions(args.hostId), nextOffset: null }
    },
  }
}

const signal = new AbortController().signal

describe('RemoteAggregateStore', () => {
  it('serves a fresh snapshot from cache until the TTL expires', async () => {
    let now = 1_000
    const store = new RemoteAggregateStore(() => now)
    const calls: ReadCall[] = []
    const source = createSource({ calls, sessions: async () => [{ sessionId: 's1', updatedAt: 10 }] })

    const first = await store.refresh('h1', source, signal)
    expect(first).toMatchObject({ hostId: 'h1', status: 'online', stale: false })
    expect(first.sessions.map(row => row.sessionId)).toEqual(['s1'])

    await store.refresh('h1', source, signal)
    expect(calls).toHaveLength(1)

    now += AGGREGATE_TTL_MS
    await store.refresh('h1', source, signal)
    expect(calls).toHaveLength(2)
  })

  it('bypasses the cache when a refresh is forced', async () => {
    const store = new RemoteAggregateStore()
    const calls: ReadCall[] = []
    const source = createSource({ calls, sessions: async () => [{ sessionId: 's1', updatedAt: 10 }] })

    await store.refresh('h1', source, signal)
    await store.refresh('h1', source, signal, { force: true })
    expect(calls).toHaveLength(2)
  })

  it('de-duplicates concurrent reads for one Host', async () => {
    let release!: () => void
    const gate = new Promise<void>((resolve) => { release = resolve })
    let reads = 0
    const source = createSource({
      sessions: async () => {
        reads += 1
        await gate
        return [{ sessionId: 's1', updatedAt: 1 }]
      },
    })

    const store = new RemoteAggregateStore()
    const first = store.refresh('h1', source, signal)
    const second = store.refresh('h1', source, signal)
    release()
    const [left, right] = await Promise.all([first, second])

    expect(reads).toBe(1)
    expect(left.sessions.map(row => row.sessionId)).toEqual(['s1'])
    expect(right.sessions).toEqual(left.sessions)
    expect(store.snapshot()).toHaveLength(1)
  })

  it('keeps the last good snapshot when a later read fails', async () => {
    let failing = false
    const store = new RemoteAggregateStore()
    const source = createSource({
      sessions: async () => {
        if (failing) throw new RpcError('REMOTE_UNAVAILABLE', 'host went away')
        return [{ sessionId: 'keep', updatedAt: 5 }]
      },
    })

    await store.refresh('h1', source, signal)
    failing = true
    const failed = await store.refresh('h1', source, signal, { force: true })

    expect(failed).toMatchObject({ hostId: 'h1', status: 'error', stale: true, error: 'REMOTE_UNAVAILABLE' })
    expect(failed.sessions.map(row => row.sessionId)).toEqual(['keep'])
  })

  it('does not fabricate a snapshot for a Host that never answered', async () => {
    const store = new RemoteAggregateStore()
    const source = createSource({
      sessions: async () => { throw new RpcError('REMOTE_UNAVAILABLE', 'unreachable') },
    })

    const failed = await store.refresh('h1', source, signal)
    expect(failed).toMatchObject({ status: 'error', sessions: [], truncated: false, stale: true })
    expect(failed.error).toBe('REMOTE_UNAVAILABLE')
  })

  it('marks an offline Host stale and retries on the next read', async () => {
    const calls: ReadCall[] = []
    const store = new RemoteAggregateStore()
    const source = createSource({
      calls,
      sessions: async () => [{ sessionId: 's1', updatedAt: 1 }],
    })

    await store.refresh('h1', source, signal)
    store.markOffline(['h1', 'never-seen'])

    const offline = store.snapshot().find(snapshot => snapshot.hostId === 'h1')
    expect(offline).toMatchObject({ status: 'offline', stale: true })
    expect(offline?.sessions.map(row => row.sessionId)).toEqual(['s1'])
    expect(store.snapshot()).toHaveLength(1)

    await store.refresh('h1', source, signal)
    expect(calls).toHaveLength(2)
  })

  it('isolates failures between Hosts', async () => {
    const store = new RemoteAggregateStore()
    const source = createSource({
      sessions: async (hostId) => {
        if (hostId === 'bad') throw new RpcError('REMOTE_UNAVAILABLE', 'bad host')
        return [{ sessionId: 'ok', updatedAt: 1 }]
      },
    })

    const [bad, good] = await Promise.all([
      store.refresh('bad', source, signal),
      store.refresh('good', source, signal),
    ])

    expect(bad.status).toBe('error')
    expect(good.status).toBe('online')
    expect(good.sessions.map(row => row.sessionId)).toEqual(['ok'])
  })
})
