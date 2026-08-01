import axios from "axios";

const BASE = process.env.REACT_APP_API_URL || "http://localhost:8000";

const api = axios.create({ baseURL: BASE });

// Attach JWT token to every request if present in localStorage
api.interceptors.request.use((config) => {
  const token = localStorage.getItem("ds_token");
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

// Scenarios
export const getScenarios = () => api.get("/scenarios");
export const loadDemoScenario = () => api.post("/scenario/demo/load");
export const buildScenario = (scenario) =>
  api.post("/scenario/build", scenario);
export const deleteScenario = (scenario_name) =>
  api.delete(`/scenario/${encodeURIComponent(scenario_name)}`);
export const getScenarioDetail = (scenario_name) =>
  api.get(`/scenario/${encodeURIComponent(scenario_name)}`);

// Cloud / IAM collection
export const getUsers = () => api.get("/cloud/users");
export const getRoles = () => api.get("/cloud/roles");
export const collectCloud = (scenario_name) =>
  api.post(`/cloud/collect${scenario_name ? `?scenario_name=${encodeURIComponent(scenario_name)}` : ""}`);

export const collectAllSources = (scenario_name) =>
  api.post(`/cloud/collect-all${scenario_name ? `?scenario_name=${encodeURIComponent(scenario_name)}` : ""}`);

// Analysis — path params + optional scenario_name query param
export const getAttackPaths = (username, scenario_name, target_node, page = 1, page_size = 20) => {
  const params = new URLSearchParams();
  if (scenario_name) params.set("scenario_name", scenario_name);
  if (target_node)   params.set("target_node", target_node);
  params.set("page",      page);
  params.set("page_size", page_size);
  return api.get(`/api/analysis/attack-path/${encodeURIComponent(username)}?${params.toString()}`);
};

export const getBlastRadius = (username, scenario_name) => {
  const q = scenario_name ? `?scenario_name=${encodeURIComponent(scenario_name)}` : "";
  return api.get(`/api/analysis/blast-radius/${encodeURIComponent(username)}${q}`);
};

export const getMinCut = (target = "AdminRole", scenario_name) => {
  let q = `?target=${encodeURIComponent(target)}`;
  if (scenario_name) q += `&scenario_name=${encodeURIComponent(scenario_name)}`;
  return api.get(`/api/analysis/minimum-cut${q}`);
};

// Policy parser
export const parsePolicy = (policy_document, permission_boundary = null, scp = null) =>
  api.post("/parse-policy", { policy_document, permission_boundary, scp });

// Graph
export const getGraphData = (scenario_name) =>
  api.get(`/api/graph/${scenario_name ? `?scenario_name=${encodeURIComponent(scenario_name)}` : ""}`);

// Advanced analysis — three novelties
export const getTrustLoops = (scenario_name) => {
  const q = scenario_name ? `?scenario_name=${encodeURIComponent(scenario_name)}` : "";
  return api.get(`/api/analysis/trust-loops${q}`);
};

export const getShadowAdmins = (scenario_name) => {
  const q = scenario_name ? `?scenario_name=${encodeURIComponent(scenario_name)}` : "";
  return api.get(`/api/analysis/shadow-admins${q}`);
};

export const getParetoRemediation = (target = "AdminRole", scenario_name) => {
  let q = `?target=${encodeURIComponent(target)}`;
  if (scenario_name) q += `&scenario_name=${encodeURIComponent(scenario_name)}`;
  return api.get(`/api/analysis/pareto-remediation${q}`);
};

export default api;
