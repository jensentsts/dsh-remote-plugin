/**
 * The controller half of the remote LLM bridge: each peer becomes one local
 * provider route (`remote:<peer>`) backed by a structural `LlmAdapter` whose
 * catalog and streams are served by the peer's own llm kernel.
 *
 * ## Why structural, not a subclass
 *
 * `registerAdapter` accepts any object with the adapter surface, so this module
 * never imports `@deepseek-ai/dsh-llm` at module scope: a machine that has not
 * linked the package can still load the plugin, and a failure here degrades to
 * "no remote provider" instead of "no plugin" — the same quarantine the subagent
 * provider uses.
 *
 * ## Streaming
 *
 * `llm.stream` is a long exchange: the server relays each chunk as a peer
 * event frame (`kind: "llm.chunk"`) and answers the request when the stream
 * ends. The {@link LlmChunkRouter} owns those event frames per link, because a
 * `LinkClient` carries ONE event handler and the pooled links share it with
 * nothing else today. A local abort fires `llm.cancel` and ends the generator
 * with an `AbortError`, which the local llm service turns into the terminal
 * aborted chunk.
 *
 * @module dsh-remote/remote-llm
 */

import { randomUUID } from 'node:crypto'
import type { LinkClient } from './link.ts'
import { raceAbort } from './async.ts'
import {
  LLM_CANCEL_OP,
  LLM_CHUNK_KIND,
  LLM_MODELS_OP,
  LLM_PROVIDERS_OP,
  LLM_RESOLVE_OP,
  LLM_STREAM_OP,
  composeModelRoute,
  fromWireChunk,
  parseModelRoute,
  sanitizeRequestMessages,
} from './llm-wire.ts'
import type { WireChunk, WireProviderInfo } from './llm-wire.ts'

// ------------------------------------------------------------------- naming

/**
 * The local provider route one peer's models live under.
 *
 * The id is LOWERCASED on purpose. Third-party consumers key data by provider
 * id and normalize it (dsh-cost-meter lowercases the provider when building its
 * `provider:model` price-override key, while its settings UI writes the raw
 * id). A capitalised route therefore reads as one provider and stores as
 * another, so a price binding silently never matches. The DISPLAY name keeps
 * the peer's real spelling.
 */
export function remoteProviderId(peerName: string): string {
  return `remote:${peerName.toLowerCase()}`
}

/** The peer a local provider route addresses (lowercased), when it is one of ours. */
export function peerOfRemoteProvider(provider: string): string | undefined {
  if (typeof provider !== 'string' || !provider.startsWith('remote:')) return undefined
  const peer = provider.slice('remote:'.length)
  return peer === '' ? undefined : peer
}

// ------------------------------------------------------------------- router

/** One parked stream: queued wire chunks plus a terminal state. */
interface PendingStream {
  chunks: WireChunk[]
  /** Wakes one waiting reader after a chunk arrives, the stream closes, or the link fails. */
  wake: Array<{ resolve: () => void, reject: (error: Error) => void }>
  done: boolean
  failed?: Error
}

const STREAM_ID = /^[0-9a-fA-F-]{8,128}$/u
const MAX_QUEUED_CHUNKS = 8192

/**
 * Route peer `llm.chunk` frames to the caller streaming one `llm.stream`.
 *
 * One router instance serves every pooled link: `attach()` installs the link's
 * single event/disconnect handlers (idempotent), and stream ids are globally
 * unique so a chunk can be routed without asking which link it arrived on.
 */
export class LlmChunkRouter {
  private readonly waiting = new Map<string, PendingStream>()
  private readonly attached = new WeakSet<LinkClient>()
  private readonly log: (message: string) => void

  constructor(log: (message: string) => void) {
    this.log = log
  }

  /** Install the router's handlers on a link; safe to call once per link. */
  attach(link: LinkClient): void {
    if (this.attached.has(link)) return
    this.attached.add(link)
    link.onEvent(frame => this.event(frame))
    link.onDisconnect(error => this.disconnect(error))
  }

  /** Handle one peer-initiated frame; anything but a chunk is dropped, as before. */
  event(frame: Record<string, unknown>): void {
    if (frame.kind !== LLM_CHUNK_KIND) return
    const streamId = typeof frame.streamId === 'string' ? frame.streamId : undefined
    if (streamId === undefined || !STREAM_ID.test(streamId)) {
      this.log('dsh-remote-client: dropped a malformed llm.chunk frame')
      return
    }
    const pending = this.waiting.get(streamId)
    if (pending === undefined) return
    const chunk = frame.chunk
    if (chunk === null || typeof chunk !== 'object' || typeof chunk.type !== 'string') {
      this.fail(streamId, new Error('dsh-remote: the peer sent a malformed model chunk'))
      return
    }
    if (pending.done || pending.failed !== undefined) return
    if (pending.chunks.length >= MAX_QUEUED_CHUNKS) {
      this.fail(streamId, new Error('dsh-remote: model chunk queue exceeded'))
      return
    }
    pending.chunks.push(chunk as WireChunk)
    for (const waiter of pending.wake.splice(0)) waiter.resolve()
  }

  /** Fail every stream when the connection that carried them dies. */
  disconnect(error: Error): void {
    for (const streamId of [...this.waiting.keys()]) this.fail(streamId, error)
  }

  /** Fail one stream with a terminal error. */
  fail(streamId: string, error: Error): void {
    const pending = this.waiting.get(streamId)
    if (pending === undefined || pending.done) return
    pending.done = true
    pending.failed = error
    for (const waiter of pending.wake.splice(0)) waiter.reject(error)
    this.waiting.delete(streamId)
  }

  /** End one stream cleanly (a finish chunk or a local abort already arrived). */
  close(streamId: string): void {
    const pending = this.waiting.get(streamId)
    if (pending === undefined) return
    pending.done = true
    for (const waiter of pending.wake.splice(0)) waiter.resolve()
    this.waiting.delete(streamId)
  }

  /**
   * Park on one stream's chunks; resolves with `done` on close.
   *
   * The chunk queue is the ONLY delivery path: a wake merely tells the reader
   * to look again. Resolving a waiter with the chunk itself would double-deliver
   * it once the queue pointer caught up with the same entry.
   */
  open(streamId: string): { chunks(): AsyncIterable<WireChunk>, close(): void } {
    const pending: PendingStream = { chunks: [], wake: [], done: false }
    this.waiting.set(streamId, pending)
    return {
      chunks: () => {
        let at = 0
        const take = async (): Promise<IteratorResult<WireChunk>> => {
          for (;;) {
            if (at < pending.chunks.length) {
              const value = pending.chunks[at]!
              at += 1
              // Keep the backlog bounded for a reader that falls behind the peer.
              if (at > 1024) { pending.chunks.splice(0, at); at = 0 }
              return { done: false, value }
            }
            if (pending.done) {
              if (pending.failed !== undefined) throw pending.failed
              return { done: true, value: undefined }
            }
            await new Promise<void>((resolve, reject) => {
              pending.wake.push({ resolve, reject })
            })
          }
        }
        return {
          [Symbol.asyncIterator](): AsyncIterator<WireChunk> {
            return { next: take }
          },
        }
      },
      close: () => { this.close(streamId) },
    }
  }
}

// -------------------------------------------------------------------- deps

/** The small facade of the local `llm` service this module needs. */
export interface RemoteLlmService {
  registerAdapter(providers: string[], adapter: unknown): { (): void, replace(providers: string[]): void }
}

/** Everything the adapter does not own: peers, links, and timeouts. */
export interface RemoteLlmDeps {
  /** Declared peer names. */
  peers(): string[]
  /** The pooled link for one peer (created on first use, reused afterwards). */
  linkFor(peerName: string): LinkClient
  /** One-line logger; never throws. */
  log(message: string): void
  /** Catalog request timeout (default 30 s). */
  catalogTimeoutMs?: number
  /** Provider-list cache lifetime (default 30 s). */
  providersTtlMs?: number
  /** `llm.stream` exchange timeout (default 1 h; the agent's own signal aborts sooner). */
  streamTimeoutMs?: number
  /** `llm.cancel` request timeout (default 15 s). */
  cancelTimeoutMs?: number
}

interface EffectiveDeps extends RemoteLlmDeps {
  catalogTimeoutMs: number
  providersTtlMs: number
  streamTimeoutMs: number
  cancelTimeoutMs: number
}

/** An abort error the local llm service maps onto its terminal aborted chunk. */
function abortError(): Error {
  const error = new Error('dsh-remote: model call aborted')
  error.name = 'AbortError'
  return error
}

// ---------------------------------------------------------------- adapter

const asRecord = (value: unknown): Record<string, unknown> | undefined =>
  value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined

const asText = (value: unknown): string => typeof value === 'string' ? value : ''

/** A model-call request, structurally `GenerateOptions`. */
interface StreamRequest {
  provider: string
  model: string
  reasoningEffort?: unknown
  messages: unknown
  system?: string
  tools?: unknown
  toolHistory?: unknown
  temperature?: number
  maxTokens?: number
  stop?: string[]
  sessionId?: unknown
  signal?: AbortSignal
}

/** Cached peer provider list, for the picker's repeated calls. */
interface ProviderCache {
  at: number
  rows: WireProviderInfo[]
}

/**
 * The adapter one peer set is served by. Routes come from
 * {@link installRemoteLlm}; every call resolves its peer from the provider id,
 * so a peer edit takes effect on the next call without a restart.
 */
function createAdapter(deps: EffectiveDeps, router: LlmChunkRouter, cache: Map<string, ProviderCache>): Record<string, unknown> {
  const linkFor = (peer: string): LinkClient => {
    const link = deps.linkFor(peer)
    router.attach(link)
    return link
  }

  /** The peer's provider routes, with a short cache so the picker is cheap. */
  const remoteProviders = async (link: LinkClient, peer: string): Promise<WireProviderInfo[]> => {
    const cached = cache.get(peer)
    if (cached !== undefined && Date.now() - cached.at <= deps.providersTtlMs) return cached.rows
    const reply = await link.request(LLM_PROVIDERS_OP, {}, deps.catalogTimeoutMs)
    const rows: WireProviderInfo[] = []
    for (const raw of Array.isArray(reply.providers) ? reply.providers : []) {
      const row = asRecord(raw)
      const id = asText(row?.id)
      const name = asText(row?.name)
      if (row !== undefined && id !== '' && name !== '') rows.push({ id, name })
    }
    cache.set(peer, { at: Date.now(), rows })
    return rows
  }

  /**
   * Display name for one peer model. Two peer providers can advertise the same
   * model name (an official and an account route commonly do), so when the peer
   * exposes more than one provider every name is prefixed with the provider's
   * own display name. A single-provider peer keeps the model's name untouched.
   */
  const modelName = (model: string, remoteProvider: WireProviderInfo, multipleProviders: boolean): string =>
    multipleProviders ? `${remoteProvider.name} · ${model}` : model

  /**
   * The declared peer behind one provider route. The route id is lowercased, so
   * the real peer name is recovered case-insensitively; a route whose peer was
   * removed from the declarations resolves to nothing.
   */
  const declaredPeer = (provider: string): string | undefined => {
    const route = peerOfRemoteProvider(provider)
    if (route === undefined) return undefined
    const declared = deps.peers()
    return declared.find(name => name.toLowerCase() === route)
  }

  // The adapter surface is structural (no dsh-llm import), so it must carry the
  // FULL `LlmAdapter` baseline: `registerAdapter` snapshots
  // `providerRetryPolicy` at registration and the runtime reads the image hooks
  // per measurement. A missing method aborts the whole registration.
  const adapter: Record<string, unknown> = {
    providerInfo(provider: string): { id: string, name: string } {
      const peer = declaredPeer(provider)
      return { id: provider, name: peer === undefined ? provider : `remote · ${peer}` }
    },

    async listModels(provider: string): Promise<Record<string, unknown>[]> {
      const peer = declaredPeer(provider)
      if (peer === undefined) return []
      const link = linkFor(peer)
      let remoteRows: WireProviderInfo[]
      try {
        remoteRows = await remoteProviders(link, peer)
      } catch (error) {
        deps.log(`dsh-remote-client: llm.models for ${provider} failed (${String(error)})`)
        return []
      }
      const models: Record<string, unknown>[] = []
      for (const remoteProvider of remoteRows) {
        let listed: Record<string, unknown>
        try {
          listed = await link.request(LLM_MODELS_OP, { provider: remoteProvider.id }, deps.catalogTimeoutMs)
        } catch (error) {
          deps.log(`dsh-remote-client: llm.models ${remoteProvider.id} on ${provider} failed (${String(error)})`)
          continue
        }
        for (const raw of Array.isArray(listed.models) ? listed.models : []) {
          const row = asRecord(raw)
          const id = asText(row?.id)
          const name = asText(row?.name)
          if (row === undefined || id === '' || name === '') continue
          models.push({
            provider,
            id: composeModelRoute(remoteProvider.id, id),
            name: modelName(name, remoteProvider, remoteRows.length > 1),
            ...(asText(row.description) === '' ? {} : { description: asText(row.description) }),
            ...(Array.isArray(row.inputModalities)
              ? { inputModalities: row.inputModalities.filter((mod): mod is string => typeof mod === 'string') }
              : {}),
          })
        }
      }
      return models
    },

    async resolveModel(provider: string, model: string, signal?: AbortSignal): Promise<Record<string, unknown>> {
      const peer = declaredPeer(provider)
      const route = parseModelRoute(model)
      const fallback = { provider, id: model, name: model }
      if (peer === undefined || route === undefined) return fallback
      try {
        const link = linkFor(peer)
        const pending = link.request(LLM_RESOLVE_OP, { provider: route.remoteProvider, model: route.model }, deps.catalogTimeoutMs)
        const reply = await (signal === undefined ? pending : raceAbort(pending, signal))
        const row = asRecord(reply.model)
        const resolved: Record<string, unknown> = {
          provider,
          id: model,
          name: asText(row?.name) || route.model,
        }
        if (asText(row?.description) !== '') resolved.description = asText(row?.description)
        if (Array.isArray(row?.inputModalities)) {
          resolved.inputModalities = row.inputModalities.filter((mod): mod is string => typeof mod === 'string')
        }
        const contextWindow = typeof row?.contextWindow === 'number' && Number.isFinite(row.contextWindow) && row.contextWindow > 0
          ? row.contextWindow
          : undefined
        if (contextWindow !== undefined) resolved.context = { contextWindow }
        const defaultMaxTokens = typeof row?.defaultMaxTokens === 'number' && Number.isFinite(row.defaultMaxTokens) && row.defaultMaxTokens > 0
          ? row.defaultMaxTokens
          : undefined
        if (defaultMaxTokens !== undefined) resolved.defaultMaxTokens = defaultMaxTokens
        const reasoning = asRecord(row?.reasoning)
        if (reasoning !== undefined) {
          const efforts: Array<Record<string, unknown>> = []
          for (const raw of Array.isArray(reasoning.efforts) ? reasoning.efforts : []) {
            const effort = asRecord(raw)
            const id = asText(effort?.id)
            if (effort === undefined || id === '') continue
            const effortRow: Record<string, unknown> = { id, name: asText(effort.name) || id }
            if (asText(effort.description) !== '') effortRow.description = asText(effort.description)
            efforts.push(effortRow)
          }
          if (efforts.length > 0) {
            resolved.reasoning = {
              efforts,
              ...(asText(reasoning.defaultEffort) === '' ? {} : { defaultEffort: asText(reasoning.defaultEffort) }),
            }
          }
        }
        return resolved
      } catch (error) {
        deps.log(`dsh-remote-client: llm.resolve ${provider}/${model} failed (${String(error)})`)
        return fallback
      }
    },

    async *stream(options: StreamRequest): AsyncGenerator<Record<string, unknown>> {
      const peer = declaredPeer(options.provider)
      if (peer === undefined) throw new Error(`dsh-remote: provider ${JSON.stringify(options.provider)} is not a declared remote peer route`)
      const route = parseModelRoute(options.model)
      if (route === undefined) throw new Error(`dsh-remote: model ${JSON.stringify(options.model)} is not a remote model route (<provider>/<model>)`)
      const signal = options.signal
      if (signal !== undefined && signal.aborted) throw abortError()
      const link = linkFor(peer)
      const streamId = randomUUID()
      const open = router.open(streamId)
      let cancelAsked = false
      const onAbort = (): void => {
        if (cancelAsked) return
        cancelAsked = true
        void link.request(LLM_CANCEL_OP, { streamId }, deps.cancelTimeoutMs, { retries: 0 }).catch(() => {})
        // Ending the generator here makes the local llm service append the
        // terminal aborted chunk; the peer settles on its own.
        router.close(streamId)
      }
      if (signal !== undefined) signal.addEventListener('abort', onAbort, { once: true })
      try {
        const exchange = link.request(LLM_STREAM_OP, {
          streamId,
          provider: route.remoteProvider,
          model: route.model,
          ...(options.reasoningEffort === undefined ? {} : { reasoningEffort: options.reasoningEffort }),
          messages: sanitizeRequestMessages(options.messages),
          ...(options.system === undefined ? {} : { system: options.system }),
          ...(options.tools === undefined ? {} : { tools: options.tools }),
          ...(options.toolHistory === undefined ? {} : { toolHistory: options.toolHistory }),
          ...(options.temperature === undefined ? {} : { temperature: options.temperature }),
          ...(options.maxTokens === undefined ? {} : { maxTokens: options.maxTokens }),
          ...(options.stop === undefined ? {} : { stop: options.stop }),
          ...(options.sessionId === undefined ? {} : { sessionId: String(options.sessionId) }),
        }, deps.streamTimeoutMs, { retries: 0 })
        let finished = false
        // The exchange settles only AFTER the last chunk; if it fails first (the
        // peer's stream threw before a finish chunk), wake the iterator with the
        // same error instead of parking it on a dead connection.
        void exchange.then(
          () => { if (!finished && !cancelAsked) router.fail(streamId, new Error('dsh-remote: the peer ended the model stream without a finish chunk')) },
          (error: unknown) => { if (!finished && !cancelAsked) router.fail(streamId, error instanceof Error ? error : new Error(String(error))) },
        )
        for await (const wire of open.chunks()) {
          const chunk = fromWireChunk(wire)
          yield chunk
          if (chunk.type === 'finish') { finished = true; return }
        }
        if (cancelAsked) throw abortError()
        await exchange
        throw new Error('dsh-remote: the peer ended the model stream without a finish chunk')
      } finally {
        if (signal !== undefined) signal.removeEventListener('abort', onAbort)
        router.close(streamId)
      }
    },
  }

  // Baseline hooks the runtime reads outside the stream itself. Kept after the
  // literal so they can close over the very methods above without `this`.
  const resolveModel = adapter.resolveModel as
    (provider: string, model: string, signal?: AbortSignal) => Promise<Record<string, unknown>>
  const streamOf = adapter.stream as (options: StreamRequest) => AsyncGenerator<Record<string, unknown>>
  adapter.providerRetryPolicy = (_provider: string): undefined => undefined
  adapter.imageRequestPricing = (_provider: string, _model: string): undefined => undefined
  adapter.imageRequestTarget = (
    _provider: string,
    _model: string,
    image: { width?: number, height?: number, bytes?: number },
  ): { width: number, height: number, maxBytes: number } => ({
    width: typeof image?.width === 'number' ? image.width : 0,
    height: typeof image?.height === 'number' ? image.height : 0,
    maxBytes: typeof image?.bytes === 'number' ? image.bytes : 0,
  })
  adapter.prepareCall = async (
    provider: string,
    model: string,
    signal?: AbortSignal,
  ): Promise<Record<string, unknown>> => ({
    model: await resolveModel(provider, model, signal),
    stream: (options: StreamRequest): AsyncGenerator<Record<string, unknown>> => streamOf(options),
  })
  return adapter
}

// -------------------------------------------------------------- install

/** Registration outcome: a disposer plus a refresh that follows peer edits. */
export interface RemoteLlmInstall {
  dispose(): void
  refresh(): void
}

/**
 * Register the `remote:<peer>` provider routes on the local llm service.
 *
 * Registration is all-or-nothing per refresh: a provider name a local plugin
 * already owns fails the whole call, which the caller logs. With no peers
 * declared nothing is registered; `refresh()` picks the declarations up later.
 *
 * @param llm - the local llm service (`ctx.llm`).
 * @param deps - peers, pooled links, logging and timeouts.
 */
export function installRemoteLlm(llm: RemoteLlmService, deps: RemoteLlmDeps): RemoteLlmInstall {
  const effective: EffectiveDeps = {
    ...deps,
    catalogTimeoutMs: deps.catalogTimeoutMs ?? 30_000,
    providersTtlMs: deps.providersTtlMs ?? 30_000,
    streamTimeoutMs: deps.streamTimeoutMs ?? 3_600_000,
    cancelTimeoutMs: deps.cancelTimeoutMs ?? 15_000,
  }
  const router = new LlmChunkRouter(message => deps.log(message))
  const cache = new Map<string, ProviderCache>()
  const adapter = createAdapter(effective, router, cache)
  const providerIds = (): string[] => deps.peers().map(remoteProviderId)
  let handle: { (): void, replace(providers: string[]): void } | undefined
  const refresh = (): void => {
    const ids = providerIds()
    if (handle === undefined) {
      if (ids.length === 0) return
      handle = llm.registerAdapter(ids, adapter)
      return
    }
    if (ids.length === 0) {
      handle()
      handle = undefined
      return
    }
    handle.replace(ids)
  }
  refresh()
  return {
    dispose: () => { handle?.(); handle = undefined },
    refresh,
  }
}
