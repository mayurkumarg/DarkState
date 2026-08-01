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

  const run = useCallback(async () => {
    if (!fetcher) {
      setData(null);
      setError(null);
      return null;
    }

    const id = ++runId.current;
    setLoading(true);
    setError(null);

    try {
      const result = await fetcher();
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
