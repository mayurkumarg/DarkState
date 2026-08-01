/**
 * The active scenario.
 *
 * Every analysis page is scoped to one scenario, so the selection lives here
 * and persists across reloads. If the stored selection no longer exists (it was
 * deleted, or the database was cleared) it is dropped rather than left dangling
 * and producing empty results with no explanation.
 */

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";

import * as api from "../lib/api";

const ScenarioContext = createContext(null);
const STORAGE_KEY = "darkstate_scenario";

export function ScenarioProvider({ children }) {
  const [scenarios, setScenarios] = useState([]);
  const [selected, setSelectedState] = useState(() => localStorage.getItem(STORAGE_KEY) || "");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const setSelected = useCallback((name) => {
    setSelectedState(name);
    if (name) localStorage.setItem(STORAGE_KEY, name);
    else localStorage.removeItem(STORAGE_KEY);
  }, []);

  const reload = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const { scenarios: list } = await api.listScenarios();
      setScenarios(list || []);

      setSelectedState((current) => {
        if (!current) return current;
        const stillExists = (list || []).some((entry) => entry.name === current);
        if (!stillExists) localStorage.removeItem(STORAGE_KEY);
        return stillExists ? current : "";
      });

      return list;
    } catch (err) {
      setError(err);
      setScenarios([]);
      return [];
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    reload();
  }, [reload]);

  const value = useMemo(
    () => ({ scenarios, selected, setSelected, reload, loading, error }),
    [scenarios, selected, setSelected, reload, loading, error]
  );

  return <ScenarioContext.Provider value={value}>{children}</ScenarioContext.Provider>;
}

export function useScenario() {
  const context = useContext(ScenarioContext);
  if (!context) throw new Error("useScenario must be used inside a ScenarioProvider");
  return context;
}
