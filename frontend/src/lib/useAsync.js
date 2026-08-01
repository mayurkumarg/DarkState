/**
 * Data-fetching hook.
 *
 * Every analysis page needs the same three states and the same guard against a
 * slow response landing after the inputs changed. Centralising it here keeps
 * pages down to a single call and removes a class of stale-render bug.
 */

import { useCallback, useEffect, useRef, useState } from "react";

/**
 * @param {Function|null} fetcher  async function, or null to stay idle
 * @param {Array} deps             re-runs when these change
 * @param {Object} options         { immediate: boolean }
 */
export function useAsync(fetcher, deps = [], { immediate = true } = {}) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  // Incremented per run; a resolved promise whose id is stale is discarded, so
  // switching scenarios quickly can never show the previous one's results.
  const runId = useRef(0);

  // The fetcher is read through a ref rather than captured by the callback.
  //
  // `run` is memoised on `deps` so the effect re-fires when they change, but a
  // caller holding a reference to `reload` holds whichever `run` existed when
  // their own callback was created. Capturing the fetcher there meant a
  // component that changed a dependency and then called reload() re-ran the
  // *previous* fetcher — which, on the dashboard, resolved to null for the
  // no-scenario case and won the id race against the real request, blanking a
  // page whose network calls had all succeeded.
  const fetcherRef = useRef(fetcher);
  fetcherRef.current = fetcher;

  const run = useCallback(async () => {
    const current = fetcherRef.current;
    if (!current) {
      setData(null);
      setError(null);
      return null;
    }

    const id = ++runId.current;
    setLoading(true);
    setError(null);

    try {
      const result = await current();
      if (runId.current === id) setData(result);
      return result;
    } catch (err) {
      if (runId.current === id) {
        setError(err);
        setData(null);
      }
      return null;
    } finally {
      if (runId.current === id) setLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  useEffect(() => {
    if (immediate) run();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [run, immediate]);

  return { data, error, loading, reload: run, setData };
}
