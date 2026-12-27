/**
 * Wire vocabulary for the remote LLM bridge.
 *
 * The controller presents each peer as one local provider route (`remote:<peer>`)
 * whose catalog and model calls live on the peer. Four read/execute ops plus one
 * cancel op carry that over the DSHR2 link:
 *
 *   llm.providers            -> the peer's configured provider routes
 *   llm.models {provider}    -> the models one peer provider advertises
 *   llm.resolve {provider,model} -> exact model metadata (context, reasoning)
 *   llm.stream {streamId,…}  -> one model call; chunks stream back as
 *                               `llm.chunk` event frames, the op reply closes it
 *   llm.cancel {streamId}    -> stop a running stream
 *
 * A local model id is the composite `<remoteProvider>/<modelId>`, so the picker
 * can list every peer provider's models under one `remote:<peer>` route without
 * the two sides ever sharing credential material: the peer executes the call
 * with its own adapter, keys and network path.
 *
 * This module has no imports on purpose: it is bundled into the standalone
 * `link` build, whose event whitelist must name the chunk kind.
 *
 * @module dsh-remote/llm-wire
 */

/** Peer-initiated frame kind carrying one streamed model-call chunk. */
export const LLM_CHUNK_KIND = 'llm.chunk'

/** Op names, in one place so the client, server and tests cannot drift. */
export const LLM_PROVIDERS_OP = 'llm.providers'
export const LLM_MODELS_OP = 'llm.models'
export const LLM_RESOLVE_OP = 'llm.resolve'
export const LLM_STREAM_OP = 'llm.stream'
export const LLM_CANCEL_OP = 'llm.cancel'

/** One peer provider route, as `llm.providers` answers. */
export interface WireProviderInfo {
  id: string
  name: string
}

/** One model row, as `llm.models` answers. */
export interface WireModelInfo {
  id: string
  name: string
  description?: string
  inputModalities?: string[]
}

/** One reasoning effort, as `llm.resolve` reports it. */
export interface WireReasoningEffort {
  id: string
  name: string
  description?: string
}

/** Exact model metadata, as `llm.resolve` answers. */
export interface WireResolvedModel {
  id: string
  name: string
  description?: string
  inputModalities?: string[]
  contextWindow?: number
  defaultMaxTokens?: number
  reasoning?: { efforts: WireReasoningEffort[], defaultEffort?: string }
}

/** One streamed chunk on the wire; the peer is untrusted, so every read is defensive. */
export type WireChunk = Record<string, unknown> & { type: string }

/** Chunk types that may cross the wire. */
const WIRE_CHUNK_TYPES = new Set([
  'block-start', 'text-delta', 'reasoning-delta', 'tool-call-delta', 'block-end', 'usage', 'finish',
])

/** Block types a block-end may carry; anything else degrades to a text note. */
const WIRE_BLOCK_TYPES = new Set(['text', 'reasoning', 'tool-call'])

// ------------------------------------------------------------ model routes

/**
 * The local model id for one peer provider/model pair.
 * @param remoteProvider - the provider route ON THE PEER.
 * @param model - the exact model id ON THE PEER.
 */
export function composeModelRoute(remoteProvider: string, model: string): string {
  return `${remoteProvider}/${model}`
}

/** Split a composite local model id back into the peer's provider/model pair. */
export function parseModelRoute(route: string): { remoteProvider: string, model: string } | undefined {
  if (typeof route !== 'string' || route === '') return undefined
  const split = route.indexOf('/')
  if (split <= 0 || split === route.length - 1) return undefined
  const remoteProvider = route.slice(0, split)
  const model = route.slice(split + 1)
  if (remoteProvider.length > 128 || model.length > 512 || model.includes('/')) return undefined
  return { remoteProvider, model }
}

// ------------------------------------------------------------------ chunks

const asRecord = (value: unknown): Record<string, unknown> | undefined =>
  value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined

const asText = (value: unknown): string => typeof value === 'string' ? value : ''

/**
 * Sanitize one stream chunk for the wire.
 *
 * The chunk vocabulary is structural JSON both sides; the only content that
 * cannot cross is an attachment reference, because attachment ids are local to
 * the machine that stored them. A `block-end` whose block is not text/reasoning/
 * tool-call (an image or file the peer produced) degrades to a text note.
 */
export function toWireChunk(chunk: unknown): WireChunk {
  const row = asRecord(chunk)
  if (row === undefined || !WIRE_CHUNK_TYPES.has(asText(row.type))) {
    return { type: 'text-delta', index: 0, text: '' }
  }
  const type = asText(row.type)
  const copy: Record<string, unknown> = { type }
  const index = typeof row.index === 'number' && Number.isFinite(row.index) ? row.index : 0
  copy.index = index
  if (type === 'block-start') {
    const blockType = asText(row.blockType)
    copy.blockType = WIRE_BLOCK_TYPES.has(blockType) || blockType === 'tool-call' || blockType === 'text' || blockType === 'reasoning'
      ? blockType : 'text'
  } else if (type === 'text-delta' || type === 'reasoning-delta') {
    copy.text = asText(row.text)
  } else if (type === 'tool-call-delta') {
    copy.id = asText(row.id)
    if (row.name !== undefined) copy.name = asText(row.name)
    copy.argumentsDelta = asText(row.argumentsDelta)
  } else if (type === 'block-end') {
    const block = asRecord(row.block)
    if (block !== undefined && WIRE_BLOCK_TYPES.has(asText(block.type))) {
      const blockType = asText(block.type)
      const clean: Record<string, unknown> = { type: blockType }
      if (blockType === 'text' || blockType === 'reasoning') clean.text = asText(block.text)
      else {
        clean.id = asText(block.id)
        clean.name = asText(block.name)
        clean.arguments = asText(block.arguments)
      }
      copy.block = clean
    } else {
      copy.block = { type: 'text', text: '[remote attachment block]' }
    }
  } else if (type === 'usage') {
    const usage = asRecord(row.usage) ?? {}
    copy.usage = usage
  } else {
    // finish: reason rides through untouched, as the local service re-reads it.
    copy.reason = row.reason
  }
  return copy
}

/** A wire chunk IS a stream chunk; this documents the boundary rather than transforming. */
export function fromWireChunk(wire: WireChunk): Record<string, unknown> {
  return wire
}

// ------------------------------------------------------- request messages

/**
 * Admit one message set for a remote call.
 *
 * Local attachment ids (images, files) mean nothing on the peer, so a message
 * carrying one fails fast with a message the model can read, instead of a
 * provider-side 400 after a full round trip.
 *
 * @param messages - the `GenerateOptions.messages` value.
 * @returns a deep copy safe to put on the wire.
 * @throws on attachment blocks or shapes nothing can serialize.
 */
export function sanitizeRequestMessages(messages: unknown): unknown[] {
  if (!Array.isArray(messages)) throw new Error('dsh-remote: 远端模型桥需要 messages 数组')
  const rows: unknown[] = []
  for (const raw of messages) {
    const message = asRecord(raw)
    if (message === undefined) throw new Error('dsh-remote: 远端模型桥收到无法序列化的消息')
    const role = asText(message.role)
    if (!['system', 'developer', 'user', 'assistant', 'tool'].includes(role)) {
      throw new Error(`dsh-remote: 远端模型桥不支持消息角色 ${JSON.stringify(role)}`)
    }
    const row: Record<string, unknown> = { ...message }
    const content = message.content
    if (typeof content === 'string') {
      rows.push(row)
      continue
    }
    if (Array.isArray(content)) {
      const cleaned: unknown[] = []
      for (const rawBlock of content) {
        const block = asRecord(rawBlock)
        if (block === undefined) continue
        if (block.type === 'image' || block.type === 'file') {
          throw new Error('dsh-remote: 远端模型桥暂不支持图片/文件输入（本地附件 id 无法跨桥解析）')
        }
        cleaned.push(block)
      }
      row.content = cleaned
      rows.push(row)
      continue
    }
    if (content === null || content === undefined) {
      rows.push(row)
      continue
    }
    throw new Error('dsh-remote: 远端模型桥收到无法序列化的消息内容')
  }
  return rows
}

// ----------------------------------------------------- server-side options

const boundedNumber = (value: unknown): number | undefined => {
  const number = Number(value)
  return Number.isFinite(number) ? number : undefined
}

/**
 * Build the `GenerateOptions` the PEER's llm service executes.
 *
 * Provider/model are required and validated here so a malformed frame cannot
 * reach the peer's adapter; everything else is passed through and validated by
 * the peer's own llm kernel. The supplied signal aborts the peer-side provider
 * call when the controller cancels or disconnects.
 */
export function buildRemoteStreamOptions(args: Record<string, unknown>, signal: AbortSignal): Record<string, unknown> {
  const provider = asText(args.provider).trim()
  const model = asText(args.model).trim()
  if (provider === '' || provider.length > 128) throw new Error('dsh-remote: llm.stream 需要远端 provider')
  if (model === '' || model.length > 512) throw new Error('dsh-remote: llm.stream 需要远端 model')
  const options: Record<string, unknown> = {
    provider,
    model,
    messages: sanitizeRequestMessages(args.messages),
    signal,
  }
  const reasoningEffort = asText(args.reasoningEffort)
  if (reasoningEffort !== '') options.reasoningEffort = reasoningEffort
  if (args.system !== undefined) options.system = String(args.system)
  if (args.tools !== undefined) options.tools = args.tools
  if (args.toolHistory !== undefined) options.toolHistory = args.toolHistory
  const temperature = boundedNumber(args.temperature)
  if (temperature !== undefined) options.temperature = temperature
  const maxTokens = boundedNumber(args.maxTokens)
  if (maxTokens !== undefined) options.maxTokens = maxTokens
  if (Array.isArray(args.stop)) options.stop = args.stop.filter((part): part is string => typeof part === 'string')
  if (args.sessionId !== undefined) options.sessionId = String(args.sessionId)
  return options
}
