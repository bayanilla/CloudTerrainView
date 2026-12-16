// The shared lookup runner behind reverse DNS and Shodan: a bounded pool of
// workers, each fetching one JSON reply with a timeout. The fetch function
// is passed in, so tests need no network.
//
// Interface:
//   fetchJson(url, init, { fetch, timeoutMs, signal }) -> Promise<{ status, json }>
//       Rejects with Error('Timed out') or the fetch's own error. json is
//       null when the body isn't JSON.
//   runAll(items, work, { concurrency, signal, onProgress }) -> Promise<Map item -> result>
//       Stopping through `signal` drops unfinished items: they are absent
//       from the map, not reported as failures.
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

  async function runAll(items, work, { concurrency = 6, signal, onProgress } = {}) {
    const results = new Map();
    let next = 0;
    const stopped = () => Boolean(signal && signal.aborted);

    async function worker() {
      while (next < items.length && !stopped()) {
        const item = items[next++];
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
