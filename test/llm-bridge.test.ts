/**
 * Self-test for the remote LLM bridge: the wire vocabulary, the server ops, and
 * the controller adapter that turns one peer into a `remote:<peer>` provider.
 *
 * Three layers, because they fail in different ways:
 *
 *  1. the pure helpers (`src/llm-wire.ts`) — model-route composition, chunk
 *     sanitising, and the message admission that refuses local attachments;
 *  2. a REAL loopback pair — the actual `server.apply()` listener and the wire
 *     ops `llm.providers` / `llm.models` / `llm.resolve` / `llm.stream` /
 *     `llm.cancel` against a fake peer llm kernel;
 *  3. the controller adapter (`src/remote-llm.ts`) over a real `LinkClient`
 *     against the same listener, with a fake LOCAL llm registry capturing the
 *     adapter — proving the catalog, the streamed chunks, and the cancel path
 *     end to end without any real provider.
 *
 * Run from the harness checkout so `tsx` resolves:
 *   node --import tsx/esm E:/path/to/dsh-remote/test/llm-bridge.test.ts
 */

import { connect } from 'node:net'
import type { AddressInfo, Socket } from 'node:net'
import { createServer } from 'node:net'
import { mkdtempSync, readFileSync } from 'node:fs'
import { createPublicKey, randomUUID } from 'node:crypto'
import type { KeyObject } from 'node:crypto'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const home = mkdtempSync(join(tmpdir(), 'dshr-llm-'))
process.env.DSH_HOME = home

const wire = await import('../src/llm-wire.ts')
const { clientHandshake, generateKeyPair, parsePrivateKey, privateToPem, publicToPem } = await import('../src/protocol.ts')
const { LinkClient } = await import('../src/link.ts')
const { LlmChunkRouter, installRemoteLlm, remoteProviderId, peerOfRemoteProvider } = await import('../src/remote-llm.ts')

let failures = 0
function check(label: string, ok: boolean, detail?: string): void {
  if (!ok) failures += 1
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}${ok || detail === undefined ? '' : `  <- ${detail}`}`)
}

const wait = (ms: number): Promise<void> => new Promise(resolve => { setTimeout(resolve, ms) })

/** Poll until the probe answers true, or the deadline expires. */
async function until(probe: () => boolean, timeoutMs = 5000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (probe()) return true
    await wait(25)
  }
  return probe()
}

async function freePort(): Promise<number> {
  const probe = createServer()
  await new Promise<void>(resolve => probe.listen(0, '127.0.0.1', resolve))
  const port = (probe.address() as AddressInfo).port
  await new Promise<void>(resolve => probe.close(() => resolve()))
  return port
}

// ---------------------------------------------------------------------------
// 1. the pure helpers
// ---------------------------------------------------------------------------

console.log('\n== 1. wire vocabulary ==')
{
  const route = wire.composeModelRoute('deepseek', 'deepseek-chat')
  check('model routes compose', route === 'deepseek/deepseek-chat', route)
  const parsed = wire.parseModelRoute(route)
  check('and parse back', parsed?.remoteProvider === 'deepseek' && parsed?.model === 'deepseek-chat', JSON.stringify(parsed))
  check('a bare id is not a route', wire.parseModelRoute('deepseek-chat') === undefined)
  check('an empty route is not a route', wire.parseModelRoute('') === undefined)

  check('text deltas pass through',
    wire.toWireChunk({ type: 'text-delta', index: 0, text: 'hi' }).text === 'hi')
  const imageEnd = wire.toWireChunk({ type: 'block-end', index: 0, block: { type: 'image', attachment: { attachmentId: 'local-1' } } })
  check('an attachment block degrades to a text note',
    imageEnd.block !== undefined && String(imageEnd.block.type) === 'text', JSON.stringify(imageEnd))
  const toolCallEnd = wire.toWireChunk({ type: 'block-end', index: 0, block: { type: 'tool-call', id: 'c1', name: 'read', arguments: '{"x":1}' } })
  const keptBlock = toolCallEnd.block as Record<string, unknown> | undefined
  check('a tool-call block keeps its arguments',
    keptBlock?.type === 'tool-call' && keptBlock?.name === 'read' && keptBlock?.arguments === '{"x":1}',
    JSON.stringify(toolCallEnd.block))
  check('an unknown chunk type degrades to an empty delta',
    wire.toWireChunk({ type: 'nonsense' }).type === 'text-delta')

  const admitted = wire.sanitizeRequestMessages([
    { role: 'user', content: [{ type: 'text', text: 'hi' }] },
    { role: 'assistant', content: [{ type: 'tool-call', id: 'c1', name: 'read', arguments: '{}' }] },
    { role: 'tool', content: 'done' },
  ])
  check('plain messages are admitted', admitted.length === 3, JSON.stringify(admitted))
  let attachmentFailed = false
  try {
    wire.sanitizeRequestMessages([{ role: 'user', content: [{ type: 'image', attachment: { attachmentId: 'a1' } }] }])
  } catch { attachmentFailed = true }
  check('an image block is refused', attachmentFailed)
  let roleFailed = false
  try {
    wire.sanitizeRequestMessages([{ role: 'ghost', content: 'boo' }])
  } catch { roleFailed = true }
  check('an unknown role is refused', roleFailed)

  const controller = new AbortController()
  const options = wire.buildRemoteStreamOptions({ provider: 'deepseek', model: 'chat', messages: [{ role: 'user', content: 'hi' }], reasoningEffort: 'high', temperature: 0.5 }, controller.signal)
  check('stream options carry the route, messages, controls and signal',
    options.provider === 'deepseek' && options.model === 'chat'
    && options.reasoningEffort === 'high' && options.temperature === 0.5
    && options.signal === controller.signal, JSON.stringify(Object.keys(options)))
  let emptyProviderFailed = false
  try { wire.buildRemoteStreamOptions({ provider: '', model: 'x', messages: [] }, controller.signal) } catch { emptyProviderFailed = true }
  check('an empty provider is refused', emptyProviderFailed)

  check('provider ids name their peer',
    remoteProviderId('nas') === 'remote:nas' && peerOfRemoteProvider('remote:nas') === 'nas')
  check('provider ids are lowercased so third-party keys match',
    remoteProviderId('DESKTOP-N12MDMM') === 'remote:desktop-n12mdmm'
    && peerOfRemoteProvider('remote:desktop-n12mdmm') === 'desktop-n12mdmm',
    remoteProviderId('DESKTOP-N12MDMM'))
  check('a foreign provider id is not ours',
    peerOfRemoteProvider('deepseek') === undefined && peerOfRemoteProvider('remote:') === undefined)
}

// ---------------------------------------------------------------------------
// 2. the real loopback pair: server ops against a fake peer llm kernel
// ---------------------------------------------------------------------------

const controllerKeys = generateKeyPair()
const pin = { peerPublicKey: publicToPem(controllerKeys.publicKey) }

/** The fake peer llm kernel plus the harness surfaces the server half reads. */
function peerHarness(streamMode: 'finish' | 'wait', singleProvider = false) {
  const abortedSignals: AbortSignal[] = []
  const services: Record<string, unknown> = {
    llm: {
      listProviders() {
        return singleProvider
          ? [{ id: 'deepseek', name: 'DeepSeek' }]
          : [{ id: 'deepseek', name: 'DeepSeek' }, { id: 'groq', name: 'Groq' }]
      },
      async listModels(provider: string) {
        if (provider !== 'deepseek') throw new Error(`no such provider ${provider}`)
        return [{ id: 'deepseek-chat', name: 'deepseek-chat', description: 'chat model' }]
      },
      async resolveModelInfo(provider: string, model: string) {
        if (provider !== 'deepseek' || model !== 'deepseek-chat') throw new Error('no such model')
        return {
          id: model, name: 'deepseek-chat', provider,
          context: { contextWindow: 128000 },
          defaultMaxTokens: 8192,
          reasoning: { efforts: [{ id: 'high', name: 'High' }], defaultEffort: 'high' },
        }
      },
      async *stream(options: Record<string, unknown>) {
        const signal = options.signal as AbortSignal | undefined
        if (signal !== undefined) abortedSignals.push(signal)
        yield { type: 'text-delta', index: 0, text: 'hel' }
        if (streamMode === 'wait') {
          await new Promise<void>(resolve => {
            if (signal?.aborted) { resolve(); return }
            signal?.addEventListener('abort', () => resolve(), { once: true })
          })
          if (signal?.aborted) return
        }
        yield { type: 'text-delta', index: 0, text: 'lo' }
        yield { type: 'usage', index: 0, usage: { inputTokens: 3, outputTokens: 2 } }
        yield { type: 'finish', index: 0, reason: { kind: 'stop' } }
      },
    },
  }
  const handlers = new Map<string, Array<(...args: unknown[]) => void>>()
  const ctx: Record<string, unknown> = {
    logger: { info() {}, warn() {}, debug() {}, error() {} },
    effect(fn: () => unknown) { const stop = fn(); return typeof stop === 'function' ? stop : () => {} },
    on(event: string, handler: (...args: unknown[]) => void) {
      const list = handlers.get(event) ?? []
      list.push(handler)
      handlers.set(event, list)
      return () => {}
    },
    get(name: string) { return services[name] },
  }
  return { ctx, abortedSignals }
}

interface Running { port: number, stop: () => void }

const server = await import('../src/server.ts')

async function startServer(fake: ReturnType<typeof peerHarness>, config: Record<string, unknown> = {}): Promise<Running> {
  const port = await freePort()
  const disposers: Array<() => void> = []
  const ctx = fake.ctx as Record<string, unknown>
  const previousEffect = ctx.effect
  ctx.effect = (fn: () => unknown) => {
    const stop = fn()
    if (typeof stop === 'function') disposers.push(stop as () => void)
    return previousEffect === undefined ? () => {} : () => {}
  }
  server.apply(ctx as never, server.Config({
    host: '127.0.0.1',
    port,
    audit: false,
    allowLegacyHandshake: true,
    ...pin,
    journalFile: join(home, `journal-${port}.jsonl`),
    heartbeatFile: join(home, `heartbeat-${port}.json`),
    ...config,
  }) as never)
  const deadline = Date.now() + 5000
  for (;;) {
    const reachable = await new Promise<boolean>((resolve) => {
      const probe = connect(port, '127.0.0.1')
      probe.once('connect', () => { probe.destroy(); resolve(true) })
      probe.once('error', () => { probe.destroy(); resolve(false) })
    })
    if (reachable || Date.now() > deadline) break
    await wait(50)
  }
  return { port, stop: () => { for (const dispose of disposers) { try { dispose() } catch { /* gone */ } } } }
}

function serverPublicKey(): KeyObject {
  return createPublicKey(parsePrivateKey(readFileSync(join(home, 'dsh-remote', 'server.key'), 'utf8')))
}

/** One authenticated controller connection with id-routed replies. */
async function dial(port: number) {
  const socket: Socket = connect(port, '127.0.0.1')
  await new Promise<void>((resolve, reject) => {
    socket.once('connect', resolve)
    socket.once('error', reject)
  })
  const session = await clientHandshake(socket, controllerKeys.privateKey, serverPublicKey())
  let counter = 0
  const waiting = new Map<number, (reply: Record<string, unknown>) => void>()
  const pushed: Array<Record<string, unknown>> = []
  void (async () => {
    for (;;) {
      const frame = await session.recv()
      if (frame === null) break
      const id = typeof frame.id === 'number' ? frame.id : undefined
      if (id !== undefined) waiting.get(id)?.(frame)
      else pushed.push(frame)
    }
  })().catch(() => { socket.destroy() })
  const request = (op: string, args: Record<string, unknown> = {}, timeoutMs = 20_000) =>
    new Promise<Record<string, unknown>>((resolve, reject) => {
      counter += 1
      const id = counter
      const timer = setTimeout(() => { waiting.delete(id); reject(new Error(`${op} timed out`)) }, timeoutMs)
      waiting.set(id, (reply) => { clearTimeout(timer); waiting.delete(id); resolve(reply) })
      void session.send({ id, op, ...args }).catch((error) => { clearTimeout(timer); waiting.delete(id); reject(error) })
    })
  const next = async (timeoutMs = 4000): Promise<Record<string, unknown> | undefined> => {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      const frame = pushed.shift()
      if (frame !== undefined) return frame
      await wait(25)
    }
    return undefined
  }
  return { request, next, close: () => { socket.destroy() } }
}

console.log('\n== 2. server ops: catalog ==')
{
  const fake = peerHarness('finish')
  const running = await startServer(fake)
  const link = await dial(running.port)
  const providers = await link.request('llm.providers')
  check('llm.providers lists the peer routes',
    providers.ok === true && Array.isArray(providers.providers) && providers.providers.length === 2
    && String((providers.providers as unknown[])[0]?.id ?? '').includes('deepseek'),
    JSON.stringify(providers))
  const models = await link.request('llm.models', { provider: 'deepseek' })
  check('llm.models lists one provider\'s models',
    models.ok === true && String((models.models as unknown[])[0]?.name ?? '') === 'deepseek-chat', JSON.stringify(models))
  const missing = await link.request('llm.models', { provider: 'nope' })
  check('an unknown provider fails the op, not the link', missing.ok === false)
  const resolved = await link.request('llm.resolve', { provider: 'deepseek', model: 'deepseek-chat' })
  const row = resolved.model as Record<string, unknown> | undefined
  check('llm.resolve carries context and reasoning',
    resolved.ok === true && row?.contextWindow === 128000
    && JSON.stringify(row?.reasoning).includes('high'), JSON.stringify(resolved))
  link.close()
  running.stop()
}

console.log('\n== 3. server ops: streaming ==')
{
  const fake = peerHarness('finish')
  const running = await startServer(fake)
  const link = await dial(running.port)
  const streamId = randomUUID()
  const exchange = link.request('llm.stream', {
    streamId,
    provider: 'deepseek',
    model: 'deepseek-chat',
    messages: [{ role: 'user', content: [{ type: 'text', text: 'hi' }] }],
  })
  const frames: Array<Record<string, unknown>> = []
  let settled = false
  void exchange.then(reply => { frames.push(reply); settled = true }, () => { settled = true })
  const deadline = Date.now() + 8000
  while (Date.now() < deadline) {
    const frame = await link.next(settled ? 100 : 500)
    if (frame !== undefined) { frames.push(frame); continue }
    if (settled) break
  }
  check('the exchange settles', settled)
  const chunks = frames.filter(frame => frame.kind === 'llm.chunk')
  const texts = chunks.map(chunk => String((chunk.chunk as Record<string, unknown>)?.type))
  check('chunks stream as llm.chunk frames in order',
    texts.join(',') === 'text-delta,text-delta,usage,finish', texts.join(','))
  const reply = frames.find(frame => frame.ok === true)
  check('the terminal reply reports the finish',
    reply?.ok === true && reply.aborted === false
    && JSON.stringify((reply.finish as Record<string, unknown> | undefined)?.reason).includes('stop'),
    JSON.stringify(reply))
  link.close()
  running.stop()
}

console.log('\n== 4. server ops: cancel ==')
{
  const fake = peerHarness('wait')
  const running = await startServer(fake)
  const link = await dial(running.port)
  const streamId = randomUUID()
  const exchange = link.request('llm.stream', {
    streamId,
    provider: 'deepseek',
    model: 'deepseek-chat',
    messages: [{ role: 'user', content: 'hi' }],
  })
  const first = await link.next(4000)
  check('the first chunk arrives while the call waits',
    first?.kind === 'llm.chunk' && String((first.chunk as Record<string, unknown>)?.type) === 'text-delta',
    JSON.stringify(first))
  const cancelled = await link.request('llm.cancel', { streamId })
  check('llm.cancel admits a running stream', cancelled.ok === true && cancelled.cancelled === true, JSON.stringify(cancelled))
  const reply = await exchange
  check('the aborted stream reports aborted',
    reply.ok === true && reply.aborted === true, JSON.stringify(reply))
  check('the peer-side provider signal was aborted',
    fake.abortedSignals.some(signal => signal.aborted))
  const again = await link.request('llm.cancel', { streamId })
  check('a cancel after the fact is a no-op', again.ok === true && again.cancelled === false, JSON.stringify(again))
  link.close()
  running.stop()
}

console.log('\n== 4b. a controller disconnect aborts the peer stream ==')
{
  const fake = peerHarness('wait')
  const running = await startServer(fake)
  const link = await dial(running.port)
  const streamId = randomUUID()
  void link.request('llm.stream', {
    streamId,
    provider: 'deepseek',
    model: 'deepseek-chat',
    messages: [{ role: 'user', content: 'hi' }],
  }).catch(() => { /* the reply cannot arrive after the socket dies */ })
  const first = await link.next(4000)
  check('the first chunk arrives before the disconnect',
    first?.kind === 'llm.chunk' && String((first.chunk as Record<string, unknown>)?.type) === 'text-delta',
    JSON.stringify(first))
  link.close()
  check('the peer-side provider signal was aborted by the disconnect',
    await until(() => fake.abortedSignals.some(signal => signal.aborted), 5000),
    JSON.stringify(fake.abortedSignals.map(signal => signal.aborted)))
  running.stop()
}

// ---------------------------------------------------------------------------
// 5. the controller adapter over a real LinkClient
// ---------------------------------------------------------------------------

console.log('\n== 5. controller adapter ==')
{
  const fake = peerHarness('finish')
  const running = await startServer(fake)
  const linkClient = new LinkClient(() => ({
    host: '127.0.0.1',
    port: running.port,
    privateKey: privateToPem(controllerKeys.privateKey),
    peerPublicKey: publicToPem(serverPublicKey()),
    timeoutMs: 20_000,
  }), () => {}, 'llm-test')
  const messages: string[] = []
  let capturedAdapter: Record<string, unknown> | undefined
  /** Mirror the runtime's registration checks, so a missing baseline hook fails here. */
  function assertAdapterSurface(adapter: unknown): void {
    const surface = adapter as Record<string, unknown> | undefined
    for (const name of ['providerInfo', 'providerRetryPolicy', 'imageRequestPricing', 'imageRequestTarget',
      'listModels', 'resolveModel', 'prepareCall', 'stream']) {
      if (surface === undefined || typeof surface[name] !== 'function') {
        throw new Error(`adapter.${name} is not a function`)
      }
    }
  }
  const localLlm = {
    registerAdapter(providers: string[], adapter: unknown) {
      assertAdapterSurface(adapter)
      messages.push(`registered ${providers.join(',')}`)
      capturedAdapter = adapter as Record<string, unknown>
      const handle = (() => {}) as { (): void, replace(providers: string[]): void }
      handle.replace = () => {}
      return handle
    },
  }
  const install = installRemoteLlm(localLlm as never, {
    peers: () => ['demo'],
    linkFor: () => linkClient,
    log: () => {},
  })
  check('the adapter registers one route per peer', messages.join(';') === 'registered remote:demo', messages.join(';'))
  check('refresh replaces the route set without error', (() => { try { install.refresh(); return true } catch { return false } })())

  const listModels = capturedAdapter?.listModels as (provider: string) => Promise<Array<Record<string, unknown>>>
  const models = await listModels('remote:demo')
  check('listModels flattens peer providers into composite ids',
    models.some(model => model.id === 'deepseek/deepseek-chat' && model.provider === 'remote:demo'
      && String(model.name).includes('deepseek-chat')),
    JSON.stringify(models))
  check('a multi-provider peer prefixes model names to keep them distinct',
    models.every(model => String(model.name).includes(' · ')),
    JSON.stringify(models.map(model => model.name)))

  const resolveModel = capturedAdapter?.resolveModel as (provider: string, model: string) => Promise<Record<string, unknown>>
  const resolved = await resolveModel('remote:demo', 'deepseek/deepseek-chat')
  check('resolveModel restores context and reasoning',
    resolved.context?.contextWindow === 128000 && JSON.stringify(resolved.reasoning).includes('high'),
    JSON.stringify(resolved))

  const prepareCall = capturedAdapter?.prepareCall as (provider: string, model: string) => Promise<Record<string, unknown>>
  const prepared = await prepareCall('remote:demo', 'deepseek/deepseek-chat')
  const preparedModel = prepared.model as Record<string, unknown> | undefined
  check('prepareCall pairs the exact model with a stream entry point',
    preparedModel?.id === 'deepseek/deepseek-chat' && typeof prepared.stream === 'function',
    JSON.stringify(Object.keys(prepared)))
  const retryPolicy = capturedAdapter?.providerRetryPolicy as (provider: string) => unknown
  check('providerRetryPolicy answers the registration snapshot', retryPolicy('remote:demo') === undefined)
  const imageTarget = capturedAdapter?.imageRequestTarget as (provider: string, model: string, image: Record<string, number>) => Record<string, number>
  const target = imageTarget('remote:demo', 'deepseek/deepseek-chat', { width: 640, height: 480, bytes: 1024 })
  check('imageRequestTarget preserves the declared image',
    target.width === 640 && target.height === 480 && target.maxBytes === 1024, JSON.stringify(target))

  const stream = capturedAdapter?.stream as (options: Record<string, unknown>) => AsyncGenerator<Record<string, unknown>>
  const collected: Array<Record<string, unknown>> = []
  for await (const chunk of stream({ provider: 'remote:demo', model: 'deepseek/deepseek-chat', messages: [{ role: 'user', content: 'hi' }] })) {
    collected.push(chunk)
  }
  const kinds = collected.map(chunk => String(chunk.type))
  check('the stream replays chunks and the finish',
    kinds.join(',') === 'text-delta,text-delta,usage,finish'
    && JSON.stringify(collected[3]?.reason).includes('stop'),
    kinds.join(','))
  const text = collected.filter(chunk => chunk.type === 'text-delta').map(chunk => String(chunk.text)).join('')
  check('the streamed text reassembles', text === 'hello', text)

  install.dispose()
  linkClient.dispose()
  running.stop()
}

console.log('\n== 5b. a single-provider peer keeps model names untouched ==')
{
  const fake = peerHarness('finish', true)
  const running = await startServer(fake)
  const linkClient = new LinkClient(() => ({
    host: '127.0.0.1',
    port: running.port,
    privateKey: privateToPem(controllerKeys.privateKey),
    peerPublicKey: publicToPem(serverPublicKey()),
    timeoutMs: 20_000,
  }), () => {}, 'llm-test-single')
  let capturedAdapter: Record<string, unknown> | undefined
  const localLlm = {
    registerAdapter(_providers: string[], adapter: unknown) {
      capturedAdapter = adapter as Record<string, unknown>
      const handle = (() => {}) as { (): void, replace(providers: string[]): void }
      handle.replace = () => {}
      return handle
    },
  }
  const install = installRemoteLlm(localLlm as never, {
    peers: () => ['demo'],
    linkFor: () => linkClient,
    log: () => {},
  })
  const listModels = capturedAdapter?.listModels as (provider: string) => Promise<Array<Record<string, unknown>>>
  const models = await listModels('remote:demo')
  check('one peer provider leaves every model name unprefixed',
    models.length === 1 && models.every(model => String(model.name) === 'deepseek-chat'),
    JSON.stringify(models.map(model => model.name)))
  install.dispose()
  linkClient.dispose()
  running.stop()
}

console.log('\n== 5c. a capitalised peer name still resolves ==')
{
  const fake = peerHarness('finish', true)
  const running = await startServer(fake)
  const linkClient = new LinkClient(() => ({
    host: '127.0.0.1',
    port: running.port,
    privateKey: privateToPem(controllerKeys.privateKey),
    peerPublicKey: publicToPem(serverPublicKey()),
    timeoutMs: 20_000,
  }), () => {}, 'llm-test-caps')
  let capturedAdapter: Record<string, unknown> | undefined
  let registeredRoutes = ''
  const linkedPeers: string[] = []
  const localLlm = {
    registerAdapter(providers: string[], adapter: unknown) {
      registeredRoutes = providers.join(',')
      capturedAdapter = adapter as Record<string, unknown>
      const handle = (() => {}) as { (): void, replace(providers: string[]): void }
      handle.replace = () => {}
      return handle
    },
  }
  const install = installRemoteLlm(localLlm as never, {
    peers: () => ['DESKTOP-N12MDMM'],
    linkFor: (peerName: string) => { linkedPeers.push(peerName); return linkClient },
    log: () => {},
  })
  check('the registered route is lowercased', registeredRoutes === 'remote:desktop-n12mdmm', registeredRoutes)
  const listModels = capturedAdapter?.listModels as (provider: string) => Promise<Array<Record<string, unknown>>>
  const models = await listModels('remote:desktop-n12mdmm')
  check('the lowercase route reaches the real peer', models.length === 1 && linkedPeers.every(name => name === 'DESKTOP-N12MDMM'),
    `${models.length} models, linked ${linkedPeers.join(',')}`)
  const providerInfo = capturedAdapter?.providerInfo as (provider: string) => { id: string, name: string }
  check('providerInfo keeps the peer spelling for display',
    providerInfo('remote:desktop-n12mdmm').name === 'remote · DESKTOP-N12MDMM',
    JSON.stringify(providerInfo('remote:desktop-n12mdmm')))
  install.dispose()
  linkClient.dispose()
  running.stop()
}

console.log('\n== 6. controller abort ==')
{
  const fake = peerHarness('wait')
  const running = await startServer(fake)
  const linkClient = new LinkClient(() => ({
    host: '127.0.0.1',
    port: running.port,
    privateKey: privateToPem(controllerKeys.privateKey),
    peerPublicKey: publicToPem(serverPublicKey()),
    timeoutMs: 20_000,
  }), () => {}, 'llm-test-abort')
  let capturedAdapter: Record<string, unknown> | undefined
  const localLlm = {
    registerAdapter(_providers: string[], adapter: unknown) {
      capturedAdapter = adapter as Record<string, unknown>
      const handle = (() => {}) as { (): void, replace(providers: string[]): void }
      handle.replace = () => {}
      return handle
    },
  }
  const install = installRemoteLlm(localLlm as never, {
    peers: () => ['demo'],
    linkFor: () => linkClient,
    log: () => {},
  })
  const stream = capturedAdapter?.stream as (options: Record<string, unknown>) => AsyncGenerator<Record<string, unknown>>
  const abort = new AbortController()
  const seen: string[] = []
  const done = (async () => {
    for await (const chunk of stream({ provider: 'remote:demo', model: 'deepseek/deepseek-chat', messages: [{ role: 'user', content: 'hi' }], signal: abort.signal })) {
      seen.push(String(chunk.type))
      if (seen.length === 1) abort.abort()
    }
  })().then(
    () => { seen.push('ended-cleanly') },
    (error: Error) => { seen.push(`threw:${error.name}`) },
  )
  await done
  check('a local abort ends the generator with an AbortError',
    seen.includes('text-delta') && seen.some(entry => entry.startsWith('threw:AbortError')),
    seen.join(','))
  check('the abort reached the peer-side provider signal',
    await until(() => fake.abortedSignals.some(signal => signal.aborted), 3000))
  install.dispose()
  linkClient.dispose()
  running.stop()
}

console.log('\n== 6b. a dead link fails the stream in flight ==')
{
  const fake = peerHarness('wait')
  const running = await startServer(fake)
  const linkClient = new LinkClient(() => ({
    host: '127.0.0.1',
    port: running.port,
    privateKey: privateToPem(controllerKeys.privateKey),
    peerPublicKey: publicToPem(serverPublicKey()),
    timeoutMs: 20_000,
  }), () => {}, 'llm-test-dead-link')
  let capturedAdapter: Record<string, unknown> | undefined
  const localLlm = {
    registerAdapter(_providers: string[], adapter: unknown) {
      capturedAdapter = adapter as Record<string, unknown>
      const handle = (() => {}) as { (): void, replace(providers: string[]): void }
      handle.replace = () => {}
      return handle
    },
  }
  const install = installRemoteLlm(localLlm as never, {
    peers: () => ['demo'],
    linkFor: () => linkClient,
    log: () => {},
  })
  const stream = capturedAdapter?.stream as (options: Record<string, unknown>) => AsyncGenerator<Record<string, unknown>>
  const seen: string[] = []
  const done = (async () => {
    for await (const chunk of stream({
      provider: 'remote:demo',
      model: 'deepseek/deepseek-chat',
      messages: [{ role: 'user', content: [{ type: 'text', text: 'hi' }] }],
    })) {
      seen.push(String(chunk.type))
      if (seen.length === 1) linkClient.dispose()
    }
  })().then(
    () => { seen.push('ended-cleanly') },
    (error: Error) => { seen.push(`threw:${error.message}`) },
  )
  await done
  check('a disposed link ends the in-flight stream with an error',
    seen.includes('text-delta') && seen.some(entry => entry.startsWith('threw:')),
    seen.join(','))
  install.dispose()
  running.stop()
}

console.log('\n== 7. chunk router ==')
{
  const router = new LlmChunkRouter(() => {})
  const open = router.open('11111111-2222-3333-4444-555555555555')
  const collected: string[] = []
  const reading = (async () => {
    for await (const chunk of open.chunks()) collected.push(String(chunk.text ?? ''))
  })().then(() => collected.push('done'), (error: Error) => collected.push(`failed:${error.message}`))
  router.event({ kind: 'llm.chunk', streamId: '11111111-2222-3333-4444-555555555555', chunk: { type: 'text-delta', index: 0, text: 'a' } })
  router.event({ kind: 'ask' }) // dropped, not fatal
  router.event({ kind: 'llm.chunk', streamId: '11111111-2222-3333-4444-555555555555', chunk: { type: 'text-delta', index: 0, text: 'b' } })
  open.close()
  await reading
  check('the router delivers chunks in order and ends on close', collected.join(',') === 'a,b,done', collected.join(','))
  const failed = router.open('aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee')
  const failing = (async () => {
    for await (const _chunk of failed.chunks()) { /* never */ }
  })().then(() => 'done', (error: Error) => `failed:${error.message}`)
  router.fail('aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee', new Error('link died'))
  const outcome = await failing
  check('a failed stream rejects its reader', outcome === 'failed:link died', outcome)
}

console.log(`\n${failures === 0 ? 'ALL PASS' : `${failures} FAILURES`}`)
if (failures > 0) process.exitCode = 1
