import { useState } from "react";
import { deleteScenario, collectCloud } from "../api";
import { useScenario } from "../ScenarioContext";
import { useAuth } from "../AuthContext";
import axios from "axios";
import { useNavigate } from "react-router-dom";

const BASE = process.env.REACT_APP_API_URL || "http://localhost:8000";



const PLACEHOLDER_JSON = `{
  "nodes": [
    { "type": "User", "name": "DevUser" },
    { "type": "Role", "name": "DevRole",
      "permissions": ["iam:CreatePolicyVersion", "iam:AttachRolePolicy"] },
    { "type": "Role", "name": "AdminRole" }
  ],
  "relationships": [
    { "from": "DevUser", "to": "DevRole",    "type": "CAN_ASSUME" },
    { "from": "DevRole",  "to": "AdminRole", "type": "CAN_ESCALATE", "method_id": 1 }
  ]
}

// permissions on a node = IAM actions that identity actually holds.
// CAN_ESCALATE edges are only valid if the source node has all required permissions.
// Omit permissions to skip the check (edge is always treated as valid).`;

export default function Dashboard() {
  const { scenarios, selected, setSelected, reload } = useScenario();
  const { user } = useAuth();
  const navigate  = useNavigate();

  const [scenarioName, setScenarioName] = useState("");
  const [jsonText, setJsonText]         = useState("");
  const [jsonError, setJsonError]       = useState(null);
  const [building, setBuilding]         = useState(false);
  const [loadingDemo, setLoadingDemo]   = useState(false);
  const [collecting, setCollecting]     = useState(false);
  const [msg, setMsg]                   = useState(null);

  const handleLoadDemo = async () => {
    setLoadingDemo(true);
    setMsg(null);
    try {
      await axios.post(`${BASE}/scenario/demo/load`);
      setMsg({ type: "ok", text: "EnterpriseAttack demo loaded — 100 nodes, 11 attack paths." });
      reload();
      setSelected("EnterpriseAttack");
    } catch (e) {
      setMsg({ type: "err", text: e?.response?.data?.detail || e.message });
    } finally {
      setLoadingDemo(false);
    }
  };

  const handleBuild = async () => {
    const name = scenarioName.trim();
    if (!name) { setMsg({ type: "err", text: "Scenario name is required." }); return; }

    let parsed;
    try {
      parsed = JSON.parse(jsonText);
      setJsonError(null);
    } catch (e) {
      setJsonError("Invalid JSON: " + e.message);
      return;
    }

    if (!Array.isArray(parsed.nodes) || parsed.nodes.length === 0) {
      setJsonError('JSON must have a "nodes" array with at least one entry.');
      return;
    }
    if (!Array.isArray(parsed.relationships)) {
      setJsonError('"relationships" must be an array (can be empty).');
      return;
    }

    setBuilding(true);
    setMsg(null);
    try {
      await axios.post(`${BASE}/scenario/build`, {
        scenario_name: name,
        nodes: parsed.nodes,
        relationships: parsed.relationships,
      });
      setMsg({ type: "ok", text: `Scenario "${name}" built successfully.` });
      setScenarioName("");
      setJsonText("");
      reload();
    } catch (e) {
      setMsg({ type: "err", text: e?.response?.data?.detail || e.message });
    } finally {
      setBuilding(false);
    }
  };

  const handleCollectAll = async () => {
    // Auto-generate a scenario name tied to the AWS account ID + profile name
    const accountId   = user?.aws_account_id;
    const profileName = user?.aws_profile_name;
    const ts          = new Date().toISOString().slice(0, 10);
    const autoName    = accountId
      ? (profileName && profileName !== accountId ? `AWS-${accountId}-${profileName}` : `AWS-${accountId}`)
      : `AWSLive-${ts}`;
    // Never use the currently-selected scenario as the collection target —
    // always derive the name from the AWS account (backend does this too,
    // but we pass it explicitly so the UI message is accurate).
    const name = scenarioName.trim() || autoName;
    setCollecting(true);
    setMsg(null);
    try {
      const r = await collectCloud(name);   // uses JWT → tenant credentials
      const d = r.data;
      if (d.error) throw new Error(d.error);
      // Use the canonical name the backend resolved (may differ from autoName)
      const collectedName = d.scenario_name || name;
      setMsg({
        type: "ok",
        text: `Collected into "${collectedName}" — ${d.users} users, ${d.roles} roles, `
            + `${d.can_assume_edges} trust edges, ${d.can_escalate_edges} escalation edges.`,
      });
      reload();
      setSelected(collectedName);   // auto-select the scenario returned by backend
    } catch (e) {
      setMsg({ type: "err", text: e?.response?.data?.detail || e.message });
    } finally {
      setCollecting(false);
    }
  };

  const handleDelete = async (name) => {
    if (!window.confirm(`Delete scenario "${name}"?`)) return;
    setMsg(null);
    try {
      await deleteScenario(name);
      if (selected === name) setSelected("");
      reload();
    } catch (e) {
      setMsg({ type: "err", text: e?.response?.data?.detail || e.message });
    }
  };

  return (
    <div>
      <h1>Dashboard</h1>
      <p className="subtitle">
        Build custom scenarios. Select the active scenario in the sidebar to scope all analysis pages.
      </p>

      {msg && (
        <div
          className={msg.type === "err" ? "error-box" : "card"}
          style={msg.type === "ok" ? { color: "#3fb950", marginBottom: 16, padding: "12px 16px" } : {}}
        >
          {msg.text}
        </div>
      )}

      {/* ── Demo scenario ── */}
      <div className="card" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 12 }}>
        <div>
          <div style={{ fontWeight: 600, marginBottom: 4 }}>Enterprise Attack Demo</div>
          <div style={{ fontSize: 12, color: "#8b949e" }}>
            100-node synthetic scenario — 12 users, 62 roles, 26 resources, 11 attack paths (Methods 1–27)
          </div>
        </div>
        <button className="btn-blue" onClick={handleLoadDemo} disabled={loadingDemo}>
          {loadingDemo ? "Loading…" : "Load Demo Scenario"}
        </button>
      </div>

      {/* ── Builder ── */}
      <div className="card">
        <h3>Build Scenario</h3>

        <div style={{ marginBottom: 12 }}>
          <input
            type="text"
            placeholder="Scenario name  (e.g. MyPrivEscLab)"
            value={scenarioName}
            onChange={e => setScenarioName(e.target.value)}
            style={{ width: "100%", maxWidth: 340 }}
          />
        </div>

        <textarea
          value={jsonText}
          onChange={e => { setJsonText(e.target.value); setJsonError(null); }}
          placeholder={PLACEHOLDER_JSON}
          rows={16}
          style={{
            width: "100%",
            background: "#0d1117",
            border: `1px solid ${jsonError ? "#ff7b72" : "#30363d"}`,
            borderRadius: 6,
            color: "#e6edf3",
            fontFamily: "monospace",
            fontSize: 12,
            padding: "10px 12px",
            resize: "vertical",
            outline: "none",
            boxSizing: "border-box",
            lineHeight: 1.6,
          }}
        />

        {jsonError && (
          <div style={{ color: "#ff7b72", fontSize: 12, marginTop: 6 }}>{jsonError}</div>
        )}

        <div style={{ marginTop: 12, display: "flex", gap: 10, alignItems: "center" }}>
          <button
            className="btn-primary"
            onClick={handleBuild}
            disabled={building || !scenarioName.trim() || !jsonText.trim()}
          >
            {building ? "Building…" : "Build Scenario"}
          </button>
          <span style={{ fontSize: 11, color: "#8b949e" }}>
            Supported edge types: CAN_ASSUME · CAN_ESCALATE (+ method_id) · HAS_ACCESS
          </span>
        </div>
      </div>

      {/* ── Live collection ── */}
      <div className="card">
        <h3>Collect Live IAM</h3>
        <p style={{ fontSize: 13, color: "#8b949e", marginBottom: 12 }}>
          Pull real IAM state into the graph. Uses your connected AWS account credentials.
          A scenario is auto-created from your AWS account ID. Override by typing a name above.
        </p>

        {/* AWS status banner */}
        {user?.aws_configured ? (
          <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 12, padding: "8px 12px", background: "#0d1117", border: "1px solid #3fb950", borderRadius: 6 }}>
            <span style={{ color: "#3fb950", fontSize: 13 }}>● AWS connected</span>
            <span style={{ fontSize: 12, color: "#8b949e" }}>
              Account <strong style={{ color: "#e6edf3" }}>{user.aws_account_id}</strong>
              &nbsp;·&nbsp;{user.aws_region}
            </span>
            <button onClick={() => navigate("/aws-setup")} style={{ marginLeft: "auto", background: "none", border: "1px solid #30363d", borderRadius: 4, color: "#8b949e", fontSize: 11, padding: "2px 8px", cursor: "pointer" }}>
              Change
            </button>
          </div>
        ) : (
          <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 12, padding: "8px 12px", background: "#0d1117", border: "1px solid #e3b341", borderRadius: 6 }}>
            <span style={{ color: "#e3b341", fontSize: 13 }}>● Using LocalStack</span>
            <span style={{ fontSize: 12, color: "#8b949e" }}>No AWS account connected</span>
            <button onClick={() => navigate("/aws-setup")} style={{ marginLeft: "auto", background: "#1c2a1e", border: "1px solid #3fb950", borderRadius: 4, color: "#3fb950", fontSize: 11, padding: "2px 8px", cursor: "pointer" }}>
              Connect AWS
            </button>
          </div>
        )}

        <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
          <button className="btn-blue" onClick={handleCollectAll} disabled={collecting}>
            {collecting ? "Collecting…" : `Collect from ${user?.aws_configured ? "AWS" : "LocalStack"}`}
          </button>
          <span style={{ fontSize: 11, color: "#8b949e" }}>
            {scenarioName.trim()
              ? <>Into: <strong style={{ color: "#58a6ff" }}>{scenarioName.trim()}</strong></>
              : <span style={{ color: "#8b949e" }}>Will auto-create: <strong style={{ color: "#58a6ff" }}>{
                  user?.aws_account_id
                    ? (user?.aws_profile_name && user.aws_profile_name !== user.aws_account_id
                        ? `AWS-${user.aws_account_id}-${user.aws_profile_name}`
                        : `AWS-${user.aws_account_id}`)
                    : `AWSLive-${new Date().toISOString().slice(0, 10)}`
                }</strong></span>}
          </span>
        </div>
      </div>

      {/* ── Scenarios table ── */}
      <div className="card">
        <h3>Scenarios</h3>
        {scenarios.length === 0 ? (
          <div className="empty">No scenarios yet. Build one above.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Nodes</th>
                  <th>Relationships</th>
                  <th>Status</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {scenarios.map((s) => (
                  <tr key={s.name}>
                    <td>
                      <button
                        style={{
                          background: "none", border: "none", padding: 0,
                          color: selected === s.name ? "#58a6ff" : "#e6edf3",
                          fontWeight: selected === s.name ? 700 : 400,
                          cursor: "pointer", fontSize: 13,
                        }}
                        onClick={() => setSelected(selected === s.name ? "" : s.name)}
                      >
                        {s.name}
                      </button>
                    </td>
                    <td>{s.nodes}</td>
                    <td>{s.relationships}</td>
                    <td>
                      {selected === s.name
                        ? <span className="badge badge-low">active</span>
                        : <span style={{ color: "#8b949e", fontSize: 11 }}>—</span>}
                    </td>
                    <td>
                      <button
                        className="btn-danger"
                        style={{ padding: "4px 10px", fontSize: 11 }}
                        onClick={() => handleDelete(s.name)}
                      >
                        Delete
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="card">
        <h3>Workflow</h3>
        <div style={{ fontSize: 13, color: "#8b949e", lineHeight: 2 }}>
          <div><span style={{ color: "#58a6ff" }}>1. Dashboard</span> — build a scenario</div>
          <div><span style={{ color: "#58a6ff" }}>2. Sidebar</span> — select the active scenario</div>
          <div><span style={{ color: "#ffa657" }}>3. Graph View</span> — visualize the IAM privilege graph</div>
          <div><span style={{ color: "#ffa657" }}>4. Attack Paths</span> — pick a user, find paths to AdminRole</div>
          <div><span style={{ color: "#ff7b72" }}>5. Blast Radius</span> — pick a user, see compromise score 0–100</div>
          <div><span style={{ color: "#3fb950" }}>6. Min Cut</span> — find the minimum set of edges to remove</div>
          <div><span style={{ color: "#e3b341" }}>7. Policy Parser</span> — paste any IAM policy to detect escalation risks</div>
        </div>
      </div>
    </div>
  );
}
