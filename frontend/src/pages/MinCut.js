import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { getMinCut } from "../api";
import { useScenario } from "../ScenarioContext";

const RISK_CLASS = {
  CRITICAL: "badge-critical",
  HIGH:     "badge-high",
  MEDIUM:   "badge-medium",
  LOW:      "badge-low",
};

function CutCard({ cut, index }) {
  const isEscalation = cut.relationship === "CAN_ESCALATE";
  return (
    <div className="path-box">
      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", marginBottom: 8 }}>
        <span style={{ color: "#8b949e", fontSize: 12, minWidth: 22 }}>#{index + 1}</span>
        <span style={{ fontWeight: 600, color: "#e6edf3" }}>{cut.from}</span>
        <span style={{ color: "#8b949e" }}>→</span>
        <span style={{ fontWeight: 600, color: "#e6edf3" }}>{cut.to}</span>
        <span className={`badge ${isEscalation ? "badge-high" : "badge-info"}`}>
          {cut.relationship}
        </span>
        {cut.severity && (
          <span className={`badge ${RISK_CLASS[(cut.severity || "").toUpperCase()] || "badge-info"}`}>
            {cut.severity}
          </span>
        )}
        <span style={{ marginLeft: "auto", fontSize: 11, color: isEscalation ? "#3fb950" : "#e3b341" }}>
          remediation cost: {cut.cut_cost}
        </span>
      </div>

      {cut.method_name && (
        <div style={{ fontSize: 12, marginBottom: 6, color: "#e6edf3" }}>
          Method: <strong>{cut.method_name}</strong>
          {cut.method_id != null && (
            <span style={{ color: "#8b949e" }}> · id {cut.method_id}</span>
          )}
        </div>
      )}

      {cut.permissions?.length > 0 && (
        <div className="tag-list" style={{ marginBottom: 8 }}>
          {cut.permissions.map((p, i) => <span key={i} className="tag">{p}</span>)}
        </div>
      )}

      {cut.aws_fix && (
        <div className="fix-cmd">{cut.aws_fix}</div>
      )}
    </div>
  );
}

export default function MinCut() {
  const { selected: scenario, scenarioRoles } = useScenario();
  const navigate = useNavigate();

  const [target,  setTarget]  = useState("");
  const [result,  setResult]  = useState(null);
  const [loading, setLoading] = useState(false);
  const [error,   setError]   = useState(null);

  const effectiveTarget = target.trim() || (scenarioRoles[0] || "AdminRole");

  const run = async () => {
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const r = await getMinCut(effectiveTarget, scenario || undefined);
      setResult(r.data);
    } catch (e) {
      setError(e?.response?.data?.detail || e.message || "Request failed");
    } finally {
      setLoading(false);
    }
  };

  const esc   = result?.escalation_cuts || [];
  const assum = result?.assume_cuts     || [];
  const noPaths = result && (result.cut_size === 0 || result.total_attack_paths === 0);

  return (
    <div>
      <h1>Minimum Cut</h1>
      <p className="subtitle">
        Exact minimum-cost remediation set (Edmonds-Karp max-flow).
        Escalation permission revocations preferred over trust-policy changes.
      </p>

      <div className="card">
        <div style={{ marginBottom: 10 }}>
          {/* Role picker from scenario */}
          {scenarioRoles.length > 0 && (
            <>
              <div style={{ fontSize: 11, color: "#8b949e", marginBottom: 6 }}>
                Pick a target role from <strong style={{ color: "#58a6ff" }}>{scenario}</strong>
              </div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 10 }}>
                {scenarioRoles.slice(0, 20).map(r => (
                  <button
                    key={r}
                    className={target === r ? "btn-blue" : "btn-secondary"}
                    style={{ padding: "4px 10px", fontSize: 11 }}
                    onClick={() => setTarget(r)}
                  >
                    {r}
                  </button>
                ))}
                {scenarioRoles.length > 20 && (
                  <span style={{ fontSize: 11, color: "#8b949e", alignSelf: "center" }}>
                    +{scenarioRoles.length - 20} more — type below
                  </span>
                )}
              </div>
            </>
          )}
        </div>

        <div className="input-row">
          <input
            type="text"
            placeholder={`Target role (selected: ${effectiveTarget})`}
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && run()}
          />
          <button className="btn-blue" onClick={run} disabled={loading}>
            {loading ? "Computing…" : "Compute Min Cut"}
          </button>
        </div>
      </div>

      {error && <div className="error-box">{error}</div>}

      {result && (
        <>
          <div className="stat-grid">
            <div className="stat-card">
              <div className="stat-value">{result.total_attack_paths}</div>
              <div className="stat-label">Attack Sources</div>
            </div>
            <div className="stat-card">
              <div className="stat-value" style={{ color: "#3fb950" }}>{result.cut_size}</div>
              <div className="stat-label">Cuts Needed</div>
            </div>
            <div className="stat-card">
              <div className="stat-value" style={{ color: "#ffa657" }}>{esc.length}</div>
              <div className="stat-label">Permission Revocations</div>
            </div>
            <div className="stat-card">
              <div className="stat-value" style={{ color: "#58a6ff" }}>{result.min_cut_cost ?? "—"}</div>
              <div className="stat-label">Total Remediation Cost</div>
            </div>
          </div>

          {/* Visualize buttons */}
          {!noPaths && (
            <div style={{ marginBottom: 16, display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
              <button className="btn-secondary" onClick={() => navigate("/graph")}>
                ◎ Before Cut
              </button>
              <button
                className="btn-secondary"
                onClick={() => navigate("/graph", {
                  state: {
                    applyCuts: true,
                    cutEdges: result.minimum_cut?.map(c => ({ from: c.from, to: c.to, type: c.relationship })) || [],
                    label: `After Min-Cut (${result.cut_size} edge${result.cut_size !== 1 ? "s" : ""} removed)`,
                  },
                })}
              >
                ◎ After Cut
              </button>
              <button
                className="btn-blue"
                onClick={() => navigate("/graph", {
                  state: {
                    applyCuts: true, compare: true,
                    cutEdges: result.minimum_cut?.map(c => ({ from: c.from, to: c.to, type: c.relationship })) || [],
                    label: `After Min-Cut (${result.cut_size} edge${result.cut_size !== 1 ? "s" : ""} removed)`,
                  },
                })}
              >
                ⬛⬛ Compare Side by Side
              </button>
            </div>
          )}

          {result.explanation && (
            <div className="card" style={{ color: "#8b949e", fontSize: 13, lineHeight: 1.6 }}>
              {result.explanation}
            </div>
          )}

          {noPaths ? (
            <div className="empty">No attack paths found to <strong>{result.target}</strong>.</div>
          ) : (
            <>
              {esc.length > 0 && (
                <div className="card">
                  <div className="phase-label">
                    Phase 1 — Permission Revocations (cost 1 each)
                  </div>
                  {esc.map((cut, i) => <CutCard key={i} cut={cut} index={i} />)}
                </div>
              )}
              {assum.length > 0 && (
                <div className="card">
                  <div className="phase-label">
                    Phase 2 — Trust Policy Changes (cost 3 each)
                  </div>
                  {assum.map((cut, i) => <CutCard key={i} cut={cut} index={i} />)}
                </div>
              )}
            </>
          )}
        </>
      )}
    </div>
  );
}
