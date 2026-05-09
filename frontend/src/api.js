import axios from "axios";

const BASE = "http://localhost:8000";

const api = axios.create({ baseURL: BASE });

// Scenarios
export const getScenarios = () => api.get("/scenarios");
export const buildScenario = (scenario_name) =>
  api.post("/scenario/build", { name: scenario_name });
export const deleteScenario = (scenario_name) =>
  api.delete(`/scenario/${encodeURIComponent(scenario_name)}`);
export const getScenarioDetail = (scenario_name) =>
  api.get(`/scenario/${encodeURIComponent(scenario_name)}`);

// Cloud / IAM collection
export const getUsers = () => api.get("/cloud/users");
export const getRoles = () => api.get("/cloud/roles");
export const collectCloud = (scenario_name) =>
  api.post(`/cloud/collect${scenario_name ? `?scenario_name=${encodeURIComponent(scenario_name)}` : ""}`);

// Analysis — path params + optional scenario_name query param
export const getAttackPaths = (username, scenario_name) => {
  const q = scenario_name ? `?scenario_name=${encodeURIComponent(scenario_name)}` : "";
  return api.get(`/attack-path/${encodeURIComponent(username)}${q}`);
};

export const getBlastRadius = (username, scenario_name) => {
  const q = scenario_name ? `?scenario_name=${encodeURIComponent(scenario_name)}` : "";
  return api.get(`/blast-radius/${encodeURIComponent(username)}${q}`);
};

export const getMinCut = (target = "AdminRole", scenario_name) => {
  let q = `?target=${encodeURIComponent(target)}`;
  if (scenario_name) q += `&scenario_name=${encodeURIComponent(scenario_name)}`;
  return api.get(`/minimum-cut${q}`);
};

// Policy parser
export const parsePolicy = (policy_document, permission_boundary = null, scp = null) =>
  api.post("/parse-policy", { policy_document, permission_boundary, scp });

// Graph
export const getGraphData = (scenario_name) =>
  api.get(`/graph${scenario_name ? `?scenario_name=${encodeURIComponent(scenario_name)}` : ""}`);
