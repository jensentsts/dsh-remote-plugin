/**
 * Read one peer's registered subagent providers across DSH service generations.
 *
 * DSH 0.2.2 exposed the provider names through `ctx.subagents.list()`. DSH
 * 0.2.3-alpha.2 removed that method: the registry is still a `Map<string,
 * SubagentProvider>` on the Service instance, but its public face only offers
 * `getProvider(name)`, so a caller that wants the roster has to read the map.
 *
 * `caps.list` must never fail on that service-shape difference, so this module
 * reads the public method first and falls back to the registry. Every access is
 * guarded: the value crosses a plugin boundary and may be an older generation,
 * a test double, a cross-realm `Map` (where `instanceof Map` is false), or
 * absent entirely.
 *
 * @module dsh-remote/subagent-providers
 */

/** A provider row on the wire, before only its usable name is kept. */
function providerName(value: unknown): string[] {
  if (typeof value === 'string') return value === '' ? [] : [value]
  if (value === null || typeof value !== 'object') return []
  const name = (value as { name?: unknown }).name
  return typeof name === 'string' && name !== '' ? [name] : []
}

/** Collect names from `[name, provider]` pairs, provider rows, or plain names. */
function collect(rows: Iterable<unknown>): string[] {
  const names: string[] = []
  for (const row of rows) {
    // `Map` iteration yields `[name, provider]`; accept that shape so a
    // cross-realm map still contributes its keys, not its provider objects.
    const candidate = Array.isArray(row) && row.length === 2 && typeof row[0] === 'string'
      ? row[0]
      : row
    names.push(...providerName(candidate))
  }
  return [...new Set(names)]
}

/** Names inside a registry value: a Map (same or cross realm), array, or other iterable. */
function registryNames(value: unknown): string[] {
  if (value === null || typeof value !== 'object') return []
  // Arrays first: `Array.prototype.keys` exists but would report indices.
  if (Array.isArray(value)) {
    try { return collect(value) } catch { return [] }
  }
  const keys = (value as { keys?: unknown }).keys
  if (typeof keys === 'function') {
    try { return collect((keys as () => Iterable<unknown>).call(value)) } catch { /* try iterating below */ }
  }
  const iterator = (value as { [Symbol.iterator]?: unknown })[Symbol.iterator]
  if (typeof iterator === 'function') {
    try { return collect(value as Iterable<unknown>) } catch { return [] }
  }
  return []
}

/**
 * Enumerate the subagent providers a peer exposes.
 *
 * @param service - whatever `ctx.get('subagents')` returned, if anything.
 * @returns provider names in registry order, or an empty list when the service
 *   is absent or of a generation this helper cannot read.
 */
export function subagentProviderNames(service: unknown): string[] {
  if (service === null || typeof service !== 'object') return []
  const candidate = service as { list?: unknown, providers?: unknown }
  if (typeof candidate.list === 'function') {
    try {
      const listed = registryNames((candidate.list as () => unknown).call(service))
      if (listed.length > 0) return listed
    } catch {
      // An older or throwing implementation must not take the catalog down;
      // the provider registry below is still worth reading.
    }
  }
  return registryNames(candidate.providers)
}
