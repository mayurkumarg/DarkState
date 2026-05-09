import { createContext, useContext, useState, useEffect, useCallback } from "react";
import { getScenarios, getScenarioDetail } from "./api";

const DEFAULT = { scenarios: [], selected: "", setSelected: () => {}, scenarioUsers: [], reload: () => {} };
const ScenarioContext = createContext(DEFAULT);

export function ScenarioProvider({ children }) {
  const [scenarios, setScenarios]         = useState([]);   // [{name, nodes, relationships}]
  const [selected, setSelected]           = useState("");    // scenario name
  const [scenarioUsers, setScenarioUsers] = useState([]);   // user names in selected scenario

  const reload = useCallback(() => {
    getScenarios()
      .then((r) => setScenarios(r.data.value || []))
      .catch(() => {});
  }, []);

  useEffect(() => { reload(); }, [reload]);

  // When scenario changes, load its users
  useEffect(() => {
    if (!selected) { setScenarioUsers([]); return; }
    getScenarioDetail(selected)
      .then((r) => {
        const users = (r.data.nodes || [])
          .filter((n) => (n.labels || []).includes("User"))
          .map((n) => n.name);
        setScenarioUsers(users);
      })
      .catch(() => setScenarioUsers([]));
  }, [selected]);

  return (
    <ScenarioContext.Provider
      value={{ scenarios, selected, setSelected, scenarioUsers, reload }}
    >
      {children}
    </ScenarioContext.Provider>
  );
}

export function useScenario() {
  return useContext(ScenarioContext) || DEFAULT;
}
