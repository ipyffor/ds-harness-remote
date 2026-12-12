import { describe, expect, it, vi } from 'vitest'
import { type RemoteDiscoveryClient, remoteDiscoveryTools } from '../src/remote-tools.js'

const discovery = (client: RemoteDiscoveryClient, onHostsFound?: (agent: object) => void) =>
  remoteDiscoveryTools(() => client, onHostsFound)
const aggregate = (client: RemoteDiscoveryClient, onHostsFound?: (agent: object) => void) =>
  discovery(client, onHostsFound).find(tool => tool.name === 'remote_aggregate_sessions')!

const device = (deviceId: string, online = true) => ({
  deviceId, name: `Name ${deviceId}`, platform: 'linux', membershipId: `member-${deviceId}`, online,
})

describe('remote_aggregate_sessions', () => {
  it('merges Harness and ACP sessions across hosts, sorted by recency, and activates tools', async () => {
    const onHostsFound = vi.fn()
    const client: RemoteDiscoveryClient = {
      devices: vi.fn(async () => [device('host-a'), device('host-b'), device('offline', false)]),
      discoverToolWorkspaces: vi.fn(async (hostId: string) => ({
        workspaces: [
          { backend: 'harness', workspaceId: `${hostId}:harness`, path: `/${hostId}`, title: 'Harness' },
          { backend: 'codex', workspaceId: `${hostId}:codex`, path: `/${hostId}/codex`, title: 'Codex' },
          { backend: 'antigravity', workspaceId: `${hostId}:acp`, path: `/${hostId}/acp`, title: 'ACP' },
        ],
        unavailable: [],
      })),
      discoverToolWebServices: vi.fn(),
      runSessionTool: vi.fn(async (name, args) => {
        expect(name).toBe('remote_list_sessions')
        const input = args as { hostId: string; backend: string; workspaceId: string; limit: number }
        if (input.backend === 'harness') {
          return {
            sessions: [
              { sessionId: `${input.hostId}:h-old`, title: 'Old', updatedAt: 1000, running: false },
              { sessionId: `${input.hostId}:h-new`, title: 'New', updatedAt: 5000, running: true, agentPreset: 'p' },
            ],
            nextOffset: 2,
          }
        }
        return {
          sessions: [{ sessionId: `${input.hostId}:acp`, title: 'ACP', updatedAt: 3000 }],
          nextOffset: null,
        }
      }),
    }
    const agent = {}
    const result = await aggregate(client, onHostsFound).execute({}, { signal: new AbortController().signal, agent }) as {
      hosts: Array<{ hostId: string; sessions: Array<{ sessionId: string; updatedAt: number }> }>
      unavailable: unknown[]
      truncated: boolean
    }
    expect(result.hosts).toHaveLength(2)
    expect(result.hosts.map(host => host.hostId)).toEqual(['host-a', 'host-b'])
    for (const host of result.hosts) {
      expect(host.sessions.map(session => session.sessionId)).toEqual([
        `${host.hostId}:h-new`, `${host.hostId}:acp`, `${host.hostId}:h-old`,
      ])
    }
    expect(result.unavailable).toEqual([])
    expect(result.truncated).toBe(true)
    expect(client.runSessionTool).toHaveBeenCalledWith('remote_list_sessions',
      expect.objectContaining({ hostId: 'host-a', backend: 'harness', limit: 10 }), expect.any(AbortSignal))
    expect(onHostsFound).toHaveBeenCalledWith(agent)
  })

  it('isolates per-host catalog failures and restricts targets by hostIds', async () => {
    const client: RemoteDiscoveryClient = {
      devices: vi.fn(async () => [device('host-a'), device('host-b')]),
      discoverToolWorkspaces: vi.fn(async (hostId: string) => {
        if (hostId === 'host-a') throw new Error('token=secret')
        return {
          workspaces: [{ backend: 'harness', workspaceId: 'b:h', path: '/b', title: 'B' }],
          unavailable: [],
        }
      }),
      discoverToolWebServices: vi.fn(),
      runSessionTool: vi.fn(async () => ({ sessions: [], nextOffset: null })),
    }
    const result = await aggregate(client).execute({ hostIds: ['host-a', 'host-b'] }, { signal: new AbortController().signal }) as {
      hosts: Array<{ hostId: string; sessions: unknown[] }>
      unavailable: Array<{ hostId: string; code: string }>
    }
    expect(result.hosts.map(host => host.hostId)).toEqual(['host-a', 'host-b'])
    expect(result.hosts[0]!.sessions).toEqual([])
    expect(result.unavailable).toEqual([{ hostId: 'host-a', code: 'INTERNAL_ERROR' }])
    expect(client.discoverToolWorkspaces).toHaveBeenCalledTimes(2)
  })

  it('rejects mutation-shaped input and oversized bounds before discovery', async () => {
    const client: RemoteDiscoveryClient = {
      devices: vi.fn(),
      discoverToolWorkspaces: vi.fn(),
      discoverToolWebServices: vi.fn(),
      runSessionTool: vi.fn(),
    }
    const tool = aggregate(client)
    const exec = { signal: new AbortController().signal }
    for (const args of [{ hostIds: [] }, { hostIds: ['x'], limit: 51 }, { hostIds: ['x'], backend: 'harness' }]) {
      expect(() => tool.execute(args, exec)).toThrow()
    }
    expect(client.devices).not.toHaveBeenCalled()
  })

  it('aggregates at most eight hosts even when more are online', async () => {
    const hostIds = Array.from({ length: 9 }, (_, index) => `host-${index}`)
    const client: RemoteDiscoveryClient = {
      devices: vi.fn(async () => hostIds.map(id => device(id))),
      discoverToolWorkspaces: vi.fn(async () => ({
        workspaces: [{ backend: 'harness', workspaceId: 'w', path: '/w', title: 'W' }],
        unavailable: [],
      })),
      discoverToolWebServices: vi.fn(),
      runSessionTool: vi.fn(async () => ({ sessions: [], nextOffset: null })),
    }
    const result = await aggregate(client).execute({}, { signal: new AbortController().signal }) as {
      hosts: Array<{ hostId: string }>
      truncated: boolean
    }
    expect(result.hosts.map(host => host.hostId)).toEqual(hostIds.slice(0, 8))
    expect(result.truncated).toBe(true)
    expect(client.runSessionTool).toHaveBeenCalledTimes(8)
  })

  it('caps sessions at 100 per host and 500 overall', async () => {
    const hostIds = Array.from({ length: 6 }, (_, index) => `host-${index}`)
    const client: RemoteDiscoveryClient = {
      devices: vi.fn(async () => hostIds.map(id => device(id))),
      discoverToolWorkspaces: vi.fn(async () => ({
        workspaces: [{ backend: 'harness', workspaceId: 'w', path: '/w', title: 'W' }],
        unavailable: [],
      })),
      discoverToolWebServices: vi.fn(),
      runSessionTool: vi.fn(async (_name, args) => {
        const { hostId } = args as { hostId: string }
        return {
          sessions: Array.from({ length: 120 }, (_, index) => ({
            sessionId: `${hostId}:s${index}`, title: '', updatedAt: index,
          })),
          nextOffset: null,
        }
      }),
    }
    const result = await aggregate(client).execute({}, { signal: new AbortController().signal }) as {
      hosts: Array<{ sessions: unknown[] }>
      truncated: boolean
    }
    expect(result.hosts.map(host => host.sessions.length)).toEqual([100, 100, 100, 100, 100])
    expect(result.truncated).toBe(true)
  })
})
