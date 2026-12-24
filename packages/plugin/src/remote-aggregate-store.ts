import {
  AGGREGATE_SESSIONS_PER_HOST, aggregateHostSessions,
  type AggregateSessionSource, type AggregatedSession,
} from './remote-aggregate.js'
import { safeErrorCode } from './safe-error.js'

/** A snapshot older than this is refreshed on the next aggregate request. */
export const AGGREGATE_TTL_MS = 30_000
/** Sessions requested from each workspace for the panel overview. */
export const AGGREGATE_PANEL_SESSIONS_PER_WORKSPACE = 10

export type AggregateHostStatus = 'online' | 'offline' | 'error'

export interface AggregateHostSnapshot {
  hostId: string
  status: AggregateHostStatus
  sessions: AggregatedSession[]
  truncated: boolean
  fetchedAt: number
  stale: boolean
  error?: string
}

export interface AggregateHostView extends AggregateHostSnapshot {
  name: string
  platform: string
  online: boolean
}

export interface AggregateHostsResult {
  hosts: AggregateHostView[]
  truncated: boolean
}

export interface AggregateQuery {
  hostIds?: string[]
  refresh?: boolean
}

/**
 * Process-wide read cache for the Desktop Remote panel. It keeps the last
 * snapshot per Host (across panel opens and browser reloads), de-duplicates
 * in-flight reads, and isolates Host failures from each other. Aggregation is
 * read-only and never changes the foreground device: it uses the runtime's
 * background tool leases.
 */
export class RemoteAggregateStore {
  private readonly byHost = new Map<string, AggregateHostSnapshot>()
  private readonly inFlight = new Map<string, Promise<AggregateHostSnapshot>>()

  constructor(private readonly now: () => number = () => Date.now()) {}

  /** Keep the last snapshot but mark it stale after the Host goes offline. */
  markOffline(hostIds: Iterable<string>): void {
    const fetchedAt = this.now()
    for (const hostId of hostIds) {
      const snapshot = this.byHost.get(hostId)
      if (snapshot === undefined) continue
      this.byHost.set(hostId, { ...snapshot, status: 'offline', stale: true, fetchedAt })
    }
  }

  snapshot(): AggregateHostSnapshot[] {
    return [...this.byHost.values()].map(snapshot => ({ ...snapshot }))
  }

  /** Refresh one Host unless a fresh snapshot exists and `force` is false. */
  refresh(
    hostId: string,
    source: AggregateSessionSource,
    signal: AbortSignal,
    options: { force?: boolean; limit?: number } = {},
  ): Promise<AggregateHostSnapshot> {
    const cached = this.byHost.get(hostId)
    if (options.force !== true && cached !== undefined && !cached.stale
      && this.now() - cached.fetchedAt < AGGREGATE_TTL_MS) {
      return Promise.resolve({ ...cached })
    }
    const pending = this.inFlight.get(hostId)
    if (pending !== undefined) return pending
    const job = this.load(hostId, source, signal, options.limit).finally(() => {
      if (this.inFlight.get(hostId) === job) this.inFlight.delete(hostId)
    })
    this.inFlight.set(hostId, job)
    return job
  }

  private async load(
    hostId: string,
    source: AggregateSessionSource,
    signal: AbortSignal,
    limit: number | undefined,
  ): Promise<AggregateHostSnapshot> {
    try {
      const result = await aggregateHostSessions(source, hostId, {
        limit: limit ?? AGGREGATE_PANEL_SESSIONS_PER_WORKSPACE,
        sessionLimit: AGGREGATE_SESSIONS_PER_HOST,
      }, signal)
      signal.throwIfAborted()
      const snapshot: AggregateHostSnapshot = {
        hostId,
        status: 'online',
        sessions: result.sessions,
        truncated: result.truncated,
        fetchedAt: this.now(),
        stale: false,
      }
      this.byHost.set(hostId, snapshot)
      return { ...snapshot }
    } catch (error) {
      signal.throwIfAborted()
      const previous = this.byHost.get(hostId)
      // Never erase the last good snapshot: the panel shows it as stale.
      const failed: AggregateHostSnapshot = previous === undefined
        ? { hostId, status: 'error', sessions: [], truncated: false, fetchedAt: this.now(), stale: true, error: safeErrorCode(error) }
        : { ...previous, status: 'error', stale: true, error: safeErrorCode(error) }
      this.byHost.set(hostId, failed)
      return { ...failed }
    }
  }
}
