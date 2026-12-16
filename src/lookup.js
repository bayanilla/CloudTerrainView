// The shared lookup runner behind reverse DNS and Shodan: a bounded pool of
// workers, each fetching one JSON reply with a timeout. The fetch function
// is passed in, so tests need no network.
//
// Interface:
//   fetchJson(url, init, { fetch, timeoutMs, signal }) -> Promise<{ status, json }>
//       Rejects with Error('Timed out') or the fetch's own error. json is
//       null when the body isn't JSON.
//   runAll(items, work, { concurrency, intervalMs, signal, onProgress }) -> Promise<Map item -> result>
//       Stopping through `signal` drops unfinished items: they are absent
//       from the map, not reported as failures. intervalMs spaces out the
//       start of each piece of work, for APIs with a per-second limit.
(function (root) {
  'use strict';

  async function fetchJson(url, init, { fetch: fetchFn, timeoutMs = 5000, signal } = {}) {
    const controller = new AbortController();
    const stop = () => controller.abort();
    if (signal) signal.addEventListener('abort', stop);
    let timer;
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => { controller.abort(); reject(new Error('Timed out')); }, timeoutMs);
    });
    try {
      const response = await Promise.race([fetchFn(url, {
        ...init, signal: controller.signal, credentials: 'omit', referrerPolicy: 'no-referrer',
      }), timeout]);
      let json = null;
      try { json = await Promise.race([response.json(), timeout]); } catch (err) {
        if (err && err.message === 'Timed out') throw err;
      }
      return { status: response.status, ok: response.ok, json };
    } finally {
      clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', stop);
    }
  }

  // Resolves after ms, or as soon as signal aborts.
  function wait(ms, signal) {
    return new Promise((resolve) => {
      if (signal && signal.aborted) { resolve(); return; }
      const done = () => { clearTimeout(timer); if (signal) signal.removeEventListener('abort', done); resolve(); };
      const timer = setTimeout(done, ms);
      if (signal) signal.addEventListener('abort', done);
    });
  }

  async function runAll(items, work, { concurrency = 6, intervalMs = 0, signal, onProgress } = {}) {
    const results = new Map();
    let next = 0;
    let nextStart = 0;
    const stopped = () => Boolean(signal && signal.aborted);

    async function worker() {
      while (next < items.length && !stopped()) {
        const item = items[next++];
        if (intervalMs) {
          const now = Date.now();
          const at = Math.max(now, nextStart);
          nextStart = at + intervalMs;
          if (at > now) await wait(at - now, signal);
          if (stopped()) return;
        }
        const result = await work(item);
        if (stopped()) return;
        results.set(item, result);
        if (onProgress) onProgress(results.size, items.length);
      }
    }
    await Promise.all(Array.from({ length: Math.min(concurrency, items.length) }, worker));
    return results;
  }

  const api = { fetchJson, runAll };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else (root.CTV = root.CTV || {}).lookup = api;
})(this);
