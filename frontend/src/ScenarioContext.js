import { createContext, useContext, useState, useEffect, useCallback } from "react";
import { getScenarios, getScenarioDetail } from "./api";

const DEFAULT = { scenarios: [], selected: "", setSelected: () => {}, scenarioUsers: [], scenarioRoles: [], reload: () => {} };
const ScenarioContext = createContext(DEFAULT);

export function ScenarioProvider({ children }) {
  const [scenarios, setScenarios]         = useState([]);
  const [selected, setSelected]           = useState("");
  const [scenarioUsers, setScenarioUsers] = useState([]);
  const [scenarioRoles, setScenarioRoles] = useState([]);

  const [neo4jError, setNeo4jError] = useState(null);

  const reload = useCallback(() => {
    getScenarios()
      .then((r) => {
        if (r.data.error) {
          setNeo4jError(r.data.error);
          setScenarios([]);
        } else {
          setNeo4jError(null);
          setScenarios(r.data.value || []);
        }
      })
      .catch(() => { setNeo4jError("Cannot reach backend"); });
  }, []);

  useEffect(() => { reload(); }, [reload]);

  // When scenario changes, load its users and roles
  useEffect(() => {
    if (!selected) { setScenarioUsers([]); setScenarioRoles([]); return; }
    getScenarioDetail(selected)
      .then((r) => {
        const nodes = r.data.nodes || [];
        setScenarioUsers(nodes.filter((n) => (n.labels || []).includes("User")).map((n) => n.name));
        setScenarioRoles(nodes.filter((n) => (n.labels || []).includes("Role")).map((n) => n.name));
      })
      .catch(() => { setScenarioUsers([]); setScenarioRoles([]); });
  }, [selected]);

  return (
    <ScenarioContext.Provider
      value={{ scenarios, selected, setSelected, scenarioUsers, scenarioRoles, reload, neo4jError }}
    >
      {children}
    </ScenarioContext.Provider>
  );
}

export function useScenario() {
  return useContext(ScenarioContext) || DEFAULT;
}
