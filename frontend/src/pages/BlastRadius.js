import { useState } from "react";
import { getBlastRadius } from "../api";
import { useScenario } from "../ScenarioContext";

const RISK_COLOR = { CRITICAL: "#ff7b72", HIGH: "#ffa657", MEDIUM: "#e3b341", LOW: "#3fb950" };

function ScoreCircle({ score, risk }) {
  const color = RISK_COLOR[(risk || "").toUpperCase()] || "#3fb950";
  return (
    <div style={{
      width: 110, height: 110, borderRadius: "50%",
      border: `4px solid ${color}`, color,
      display: "flex", flexDirection: "column",
      alignItems: "center", justifyContent: "center", flexShrink: 0,
    }}>
      <span style={{ fontSize: 34, fontWeight: 700, lineHeight: 1 }}>{score}</span>
      <span style={{ fontSize: 11, fontWeight: 700, marginTop: 3, letterSpacing: 0.5 }}>{risk}</span>
    </div>
  );
}

function Bar({ label, value, max, color }) {
  const pct = max > 0 ? Math.min(100, Math.round((value / max) * 100)) : 0;
  return (
    <div className="breakdown-row">
      <span className="breakdown-label">{label}</span>
      <div className="breakdown-bar-bg">
        <div className="breakdown-bar-fill" style={{ width: `${pct}%`, background: color }} />
      </div>
      <span className="breakdown-val">{value}/{max}</span>
    </div>
  );
}

export default function BlastRadius() {
  const { selected: scenario, scenarioUsers } = useScenario();

  const [username, setUsername] = useState("");
  const [result, setResult]     = useState(null);
  const [loading, setLoading]   = useState(false);
  const [error, setError]       = useState(null);

  const run = async (user) => {
    const u = (user || username).trim();
    if (!u) return;
    setUsername(u);
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const r = await getBlastRadius(u, scenario || undefined);
      setResult(r.data);
    } catch (e) {
      setError(e?.response?.data?.detail || e.message || "Request failed");
    } finally {
      setLoading(false);
    }
  };

  const bd = result?.score_breakdown;

  return (
    <div>
      <h1>Blast Radius</h1>
      <p className="subtitle">How dangerous is a compromised identity? Score 0–100.</p>

      {!scenario ? (
        <div className="card" style={{ color: "#e3b341", fontSize: 13, borderColor: "#3d2e00" }}>
          No scenario selected. Pick one from the sidebar to load available users.
        </div>
      ) : (
        <div className="card" style={{ paddingBottom: 16 }}>
          <div style={{ fontSize: 11, color: "#8b949e", marginBottom: 8, textTransform: "uppercase", letterSpacing: "0.5px" }}>
            Users in <strong style={{ color: "#58a6ff" }}>{scenario}</strong>
          </div>
          {scenarioUsers.length === 0 ? (
            <p style={{ color: "#8b949e", fontSize: 12 }}>No users found in this scenario.</p>
          ) : (
            <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
              {scenarioUsers.map((u) => (
                <button
                  key={u}
                  className={username === u ? "btn-blue" : "btn-secondary"}
                  style={{ padding: "5px 12px", fontSize: 12 }}
                  onClick={() => run(u)}
                  disabled={loading}
                >
                  {u}
                </button>
              ))}
            </div>
          )}
        </div>
      )}

      <div className="card">
        <div style={{ fontSize: 11, color: "#8b949e", marginBottom: 8 }}>Or enter any username manually</div>
        <div className="input-row">
          <input
            type="text"
            placeholder="IAM username  (e.g. DevUser)"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && run()}
          />
          <button className="btn-blue" onClick={() => run()} disabled={loading || !username.trim()}>
            {loading ? "Calculating…" : "Calculate"}
          </button>
        </div>
      </div>

      {error && <div className="error-box">{error}</div>}

      {result && (
        <>
          <div className="card">
            <div className="score-display">
              <ScoreCircle score={result.blast_radius_score} risk={result.risk_level} />
              <div>
                <div style={{ fontSize: 22, fontWeight: 700, marginBottom: 6 }}>{result.identity}</div>
                <div style={{ color: "#8b949e", fontSize: 13, lineHeight: 1.8 }}>
                  <div>Reachable nodes: <strong style={{ color: "#e6edf3" }}>{result.total_reachable_nodes}</strong></div>
                  <div>
                    {result.hops_to_admin != null
                      ? <>Hops to AdminRole: <strong style={{ color: "#ff7b72" }}>{result.hops_to_admin}</strong></>
                      : <span>AdminRole: <strong style={{ color: "#3fb950" }}>unreachable</strong></span>}
                  </div>
                </div>
              </div>
            </div>
            {bd && (
              <>
                <hr className="divider" />
                <h3 style={{ marginBottom: 14 }}>Score Breakdown</h3>
                <Bar label="A · Reach Breadth"     value={bd.breadth_score}   max={45} color="#58a6ff" />
                <Bar label="B · Admin Proximity"   value={bd.proximity_score} max={45} color="#ff7b72" />
                <Bar label="C · Resource Exposure" value={bd.resource_score}  max={10} color="#e3b341" />
                <div style={{ fontSize: 11, color: "#8b949e", marginTop: 8 }}>
                  {bd.breadth_score} + {bd.proximity_score} + {bd.resource_score} ={" "}
                  <strong style={{ color: "#e6edf3" }}>{result.blast_radius_score}</strong> / 100
                </div>
              </>
            )}
          </div>

          <div className="two-col">
            <div className="card">
              <h3>Reachable Roles ({result.reachable_roles?.length ?? 0})</h3>
              {!result.reachable_roles?.length ? (
                <p style={{ color: "#8b949e", fontSize: 12 }}>None</p>
              ) : (
                <div className="tag-list">
                  {result.reachable_roles.map((r, i) => (
                    <span key={i} className={r === "AdminRole" ? "badge badge-critical" : "tag"}>{r}</span>
                  ))}
                </div>
              )}
            </div>
            <div className="card">
              <h3>Reachable Resources ({result.reachable_resources?.length ?? 0})</h3>
              {!result.reachable_resources?.length ? (
                <p style={{ color: "#8b949e", fontSize: 12 }}>None</p>
              ) : (
                <div className="tag-list">
                  {result.reachable_resources.map((r, i) => (
                    <span key={i} className="tag">{r}</span>
                  ))}
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
