import { z } from 'zod'
import type { SessionToolOperation } from './remote-session-tools.js'

/**
 * Shared read-only session aggregation for the `remote_aggregate_sessions`
 * model tool and the Desktop Remote panel. Reads are independent per Host and
 * never fail the whole result because one Host or workspace is unavailable.
 */
export const AGGREGATE_HOSTS = 8
export const AGGREGATE_WORKSPACES_PER_HOST = 12
export const AGGREGATE_SESSIONS_PER_HOST = 100
export const AGGREGATE_SESSIONS_TOTAL = 500

/** One workspace catalog row, already filtered to session-tool backends. */
export interface AggregateWorkspace {
  backend: string
  workspaceId: string
  path: string
  title: string
}

/** One session row normalized across Harness and ACP backends. */
export interface AggregatedSession {
  backend: string
  workspaceId: string
  path: string
  sessionId: string
  title: string
  updatedAt: number
  running?: boolean
  blank?: boolean
  agentPreset?: string
}

export interface AggregateWorkspaceCatalog {
  workspaces: AggregateWorkspace[]
  unavailable: Array<{ backend: string; code: string }>
}

/**
 * The two reads aggregation needs. `ClientModeRuntime` satisfies this through
 * its non-foreground tool leases, so aggregation never switches the active
 * device.
 */
export interface AggregateSessionSource {
  discoverToolWorkspaces(hostId: string, signal: AbortSignal): Promise<AggregateWorkspaceCatalog>
  runSessionTool(operation: SessionToolOperation, input: unknown, signal: AbortSignal): Promise<unknown>
}

export const aggregatePageSchema = z.object({
  sessions: z.array(z.object({
    sessionId: z.string().min(1).max(290),
    title: z.string().max(500).default(''),
    running: z.boolean().optional(),
    blank: z.boolean().optional(),
    updatedAt: z.number().int(),
    agentPreset: z.string().nullish(),
  })),
  nextOffset: z.number().int().nullable().optional(),
})

export interface AggregateHostOptions {
  /** Sessions requested from each workspace. */
  limit: number
  /** Cap on sessions for this Host. */
  sessionLimit?: number
  /** Cap on workspaces read for this Host. */
  workspaceLimit?: number
}

export interface AggregateHostResult {
  sessions: AggregatedSession[]
  /** True when a workspace or session cap cut this Host's result. */
  truncated: boolean
}

/** Reads at most one page per eligible workspace of one Host. */
export async function aggregateHostSessions(
  source: AggregateSessionSource,
  hostId: string,
  options: AggregateHostOptions,
  signal: AbortSignal,
): Promise<AggregateHostResult> {
  const workspaceLimit = options.workspaceLimit ?? AGGREGATE_WORKSPACES_PER_HOST
  const sessionLimit = options.sessionLimit ?? AGGREGATE_SESSIONS_PER_HOST
  signal.throwIfAborted()
  const catalog = await source.discoverToolWorkspaces(hostId, signal)
  signal.throwIfAborted()
  const eligible = catalog.workspaces.filter(workspace => workspace.backend !== 'codex')
  const workspaces = eligible.slice(0, workspaceLimit)
  let truncated = eligible.length > workspaces.length
  const sessions: AggregatedSession[] = []
  for (const workspace of workspaces) {
    signal.throwIfAborted()
    const page = aggregatePageSchema.parse(await source.runSessionTool('remote_list_sessions', {
      hostId,
      backend: workspace.backend,
      workspaceId: workspace.workspaceId,
      offset: 0,
      limit: options.limit,
    }, signal))
    for (const row of page.sessions) {
      sessions.push({
        backend: workspace.backend,
        workspaceId: workspace.workspaceId,
        path: workspace.path,
        sessionId: row.sessionId,
        title: row.title,
        updatedAt: row.updatedAt,
        ...(row.running === undefined ? {} : { running: row.running }),
        ...(row.blank === undefined ? {} : { blank: row.blank }),
        ...(row.agentPreset == null ? {} : { agentPreset: row.agentPreset }),
      })
    }
    truncated ||= page.nextOffset !== null && page.nextOffset !== undefined
  }
  sessions.sort((a, b) => b.updatedAt - a.updatedAt || a.sessionId.localeCompare(b.sessionId))
  if (sessions.length > sessionLimit) {
    truncated = true
    sessions.length = sessionLimit
  }
  return { sessions, truncated }
}
