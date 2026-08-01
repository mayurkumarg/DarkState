/**
 * API client.
 *
 * One place that knows the backend's URL shape, its auth scheme, and its error
 * envelope. Components call the named functions and never build URLs.
 */

import axios from "axios";

const BASE_URL = process.env.REACT_APP_API_URL || "http://localhost:8000";
export const TOKEN_KEY = "darkstate_token";

const client = axios.create({
  baseURL: `${BASE_URL}/api`,
  timeout: 60_000,
});

client.interceptors.request.use((config) => {
  const token = localStorage.getItem(TOKEN_KEY);
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

/**
 * Normalise every failure into an Error with a readable message.
 *
 * The backend returns {error: {code, message, details}}; network failures and
 * timeouts have no response at all. Components should never have to dig
 * through error.response.data.error.message themselves.
 */
client.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response) {
      const envelope = error.response.data?.error;
      const detail = envelope?.details?.length
        ? ` (${envelope.details.map((d) => `${d.field}: ${d.message}`).join("; ")})`
        : "";

      const normalised = new Error(
        (envelope?.message || error.response.statusText || "Request failed") + detail
      );
      normalised.status = error.response.status;
      normalised.code = envelope?.code;
      normalised.details = envelope?.details;

      // An expired or invalid token should drop the session rather than leave
      // the UI in a half-authenticated state.
      if (normalised.status === 401) localStorage.removeItem(TOKEN_KEY);

      return Promise.reject(normalised);
    }

    const offline = new Error(
      error.code === "ECONNABORTED"
        ? "The request timed out. The analysis may be running on a very large graph."
        : `Cannot reach the API at ${BASE_URL}. Is the backend running?`
    );
    offline.code = "network_error";
    return Promise.reject(offline);
  }
);

const query = (params) => {
  const search = new URLSearchParams();
  Object.entries(params || {}).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== "") search.set(key, value);
  });
  const string = search.toString();
  return string ? `?${string}` : "";
};

const unwrap = (promise) => promise.then((response) => response.data);

/* ── Health ─────────────────────────────────────────────────────────────── */

export const getHealth = () => unwrap(axios.get(`${BASE_URL}/health/detailed`));

/* ── Auth ───────────────────────────────────────────────────────────────── */

export const signup = (email, password, name) =>
  unwrap(client.post("/auth/signup", { email, password, name }));

export const login = (email, password) =>
  unwrap(client.post("/auth/login", { email, password }));

export const getProfile = () => unwrap(client.get("/auth/me"));

export const listAwsConnections = () => unwrap(client.get("/auth/aws-connections"));

export const saveAwsCredentials = (payload) =>
  unwrap(client.post("/auth/aws-credentials", payload));

export const activateAwsConnection = (id) =>
  unwrap(client.post(`/auth/aws-connections/${encodeURIComponent(id)}/activate`));

export const deleteAwsConnection = (id) =>
  unwrap(client.delete(`/auth/aws-connections/${encodeURIComponent(id)}`));

export const deleteAllAwsCredentials = () => unwrap(client.delete("/auth/aws-credentials"));

/* ── Scenarios ──────────────────────────────────────────────────────────── */

export const listScenarios = () => unwrap(client.get("/scenarios"));

export const listSamples = () => unwrap(client.get("/scenarios/samples"));

export const loadSample = (sampleId) =>
  unwrap(client.post(`/scenarios/samples/${encodeURIComponent(sampleId)}/load`));

export const buildScenario = (scenario) => unwrap(client.post("/scenarios", scenario));

export const getScenario = (name) =>
  unwrap(client.get(`/scenarios/${encodeURIComponent(name)}`));

export const deleteScenario = (name) =>
  unwrap(client.delete(`/scenarios/${encodeURIComponent(name)}`));

/* ── Cloud collection ───────────────────────────────────────────────────── */

export const getCloudStatus = () => unwrap(client.get("/cloud/status"));

export const listIdentities = () => unwrap(client.get("/cloud/identities"));

export const collectCloud = (scenarioName) =>
  unwrap(client.post(`/cloud/collect${query({ scenario_name: scenarioName })}`));

/* ── Graph ──────────────────────────────────────────────────────────────── */

export const getGraph = (scenarioName, limit = 1500) =>
  unwrap(client.get(`/graph${query({ scenario_name: scenarioName, limit })}`));

export const getGraphStats = (scenarioName) =>
  unwrap(client.get(`/graph/stats${query({ scenario_name: scenarioName })}`));

export const clearGraph = () => unwrap(client.delete("/graph/clear"));

/* ── Analysis ───────────────────────────────────────────────────────────── */

export const getSummary = (scenarioName) =>
  unwrap(client.get(`/analysis/summary${query({ scenario_name: scenarioName })}`));

export const getAttackPaths = (username, scenarioName, options = {}) =>
  unwrap(
    client.get(
      `/analysis/attack-paths/${encodeURIComponent(username)}` +
        query({
          scenario_name: scenarioName,
          target_node: options.target,
          page: options.page || 1,
          page_size: options.pageSize || 20,
        })
    )
  );

export const getBlastRadius = (username, scenarioName) =>
  unwrap(
    client.get(
      `/analysis/blast-radius/${encodeURIComponent(username)}` +
        query({ scenario_name: scenarioName })
    )
  );

export const getMinimumCut = (target, scenarioName) =>
  unwrap(client.get(`/analysis/minimum-cut${query({ target, scenario_name: scenarioName })}`));

export const getCutRecommendations = (target, scenarioName, groupBy = "severity") =>
  unwrap(
    client.get(
      `/analysis/cut-recommendations${query({
        target,
        scenario_name: scenarioName,
        group_by: groupBy,
      })}`
    )
  );

export const compareMinCuts = (target, baseline, updated) =>
  unwrap(
    client.get(
      `/analysis/minimum-cut-comparison${query({
        target,
        baseline_scenario: baseline,
        updated_scenario: updated,
      })}`
    )
  );

export const getParetoRemediation = (target, scenarioName) =>
  unwrap(
    client.get(`/analysis/pareto-remediation${query({ target, scenario_name: scenarioName })}`)
  );

export const getTrustLoops = (scenarioName) =>
  unwrap(client.get(`/analysis/trust-loops${query({ scenario_name: scenarioName })}`));

export const getShadowAdmins = (scenarioName) =>
  unwrap(client.get(`/analysis/shadow-admins${query({ scenario_name: scenarioName })}`));

export const simulateChange = (payload) => unwrap(client.post("/analysis/simulate", payload));

export const computeDelta = (baseline, updated) =>
  unwrap(
    client.post("/analysis/delta", {
      baseline_scenario: baseline,
      updated_scenario: updated,
    })
  );

/* ── Security findings ──────────────────────────────────────────────────── */

export const getFindings = (scenarioName, filters = {}) =>
  unwrap(
    client.get(
      `/findings${query({
        scenario_name: scenarioName,
        severity: filters.severity,
        category: filters.category,
        entity: filters.entity,
        framework: filters.framework,
        search: filters.search,
        limit: filters.limit || 100,
        offset: filters.offset || 0,
      })}`
    )
  );

export const getRuleCatalogue = () => unwrap(client.get("/findings/rules"));

export const getRuleEntities = (ruleId, scenarioName) =>
  unwrap(
    client.get(
      `/findings/${encodeURIComponent(ruleId)}/entities${query({ scenario_name: scenarioName })}`
    )
  );

/* ── Posture ────────────────────────────────────────────────────────────── */

export const getPosture = (scenarioName) =>
  unwrap(client.get(`/posture${query({ scenario_name: scenarioName })}`));

export const getPostureTrend = (scenarioName, limit = 30) =>
  unwrap(client.get(`/posture/trend${query({ scenario_name: scenarioName, limit })}`));

export const getPostureComparison = (scenarioName) =>
  unwrap(client.get(`/posture/comparison${query({ scenario_name: scenarioName })}`));

export const captureSnapshot = (scenarioName, label = "") =>
  unwrap(client.post(`/snapshots${query({ scenario_name: scenarioName, label })}`));

export const listSnapshots = (scenarioName, limit = 30) =>
  unwrap(client.get(`/snapshots${query({ scenario_name: scenarioName, limit })}`));

/* ── Compliance ─────────────────────────────────────────────────────────── */

export const getCompliance = (scenarioName) =>
  unwrap(client.get(`/compliance${query({ scenario_name: scenarioName })}`));

/* ── Reports ────────────────────────────────────────────────────────────── */

/** Absolute URL for a report export, for opening in a new tab or downloading. */
export const reportUrl = (format, scenarioName, organisation = "") =>
  `${BASE_URL}/api/reports/${format}${query({
    scenario_name: scenarioName,
    organisation,
  })}`;

/**
 * Download a report.
 *
 * Reports are authenticated, so a plain link would 401 — the token lives in
 * localStorage, not a cookie. Fetching as a blob keeps the Authorization
 * header and lets the browser save the result.
 */
export async function downloadReport(format, scenarioName, organisation = "") {
  const response = await client.get(
    `/reports/${format}${query({ scenario_name: scenarioName, organisation })}`,
    { responseType: "blob" }
  );

  const extension = format === "csv" ? "csv" : format === "json" ? "json" : "html";
  const filename = `darkstate-${scenarioName || "all"}-report.${extension}`;
  const href = URL.createObjectURL(new Blob([response.data]));

  const link = document.createElement("a");
  link.href = href;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(href);

  return filename;
}

/* ── Search ─────────────────────────────────────────────────────────────── */

export const search = (term, scenarioName, includeFindings = true) =>
  unwrap(
    client.get(
      `/search${query({
        q: term,
        scenario_name: scenarioName,
        include_findings: includeFindings,
      })}`
    )
  );

/* ── Policies ───────────────────────────────────────────────────────────── */

export const parsePolicy = (policyDocument, permissionBoundary, scp) =>
  unwrap(
    client.post("/policies/parse", {
      policy_document: policyDocument,
      permission_boundary: permissionBoundary || null,
      scp: scp || null,
    })
  );

export const getEscalationMethods = () => unwrap(client.get("/policies/escalation-methods"));

export default client;
