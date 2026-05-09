import { useState } from "react";
import { deleteScenario } from "../api";
import { useScenario } from "../ScenarioContext";
import axios from "axios";

const BASE = "http://localhost:8000";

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

  const [scenarioName, setScenarioName] = useState("");
  const [jsonText, setJsonText]         = useState("");
  const [jsonError, setJsonError]       = useState(null);
  const [building, setBuilding]         = useState(false);
  const [msg, setMsg]                   = useState(null);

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
