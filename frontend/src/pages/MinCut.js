import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { getMinCut } from "../api";
import { useScenario } from "../ScenarioContext";

// actual response:
// { target, total_attack_paths, cut_size, explanation,
//   escalation_cuts: [{ from, to, relationship, paths_eliminated,
//                        method_id, method_name, permissions, severity, aws_fix }],
//   assume_cuts:     [{ from, to, relationship, paths_eliminated, aws_fix }] }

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
      {/* header row */}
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
        <span style={{ marginLeft: "auto", color: "#8b949e", fontSize: 11 }}>
          eliminates {cut.paths_eliminated} path(s)
        </span>
      </div>

      {/* method info (escalation only) */}
      {cut.method_name && (
        <div style={{ fontSize: 12, marginBottom: 6, color: "#e6edf3" }}>
          Method: <strong>{cut.method_name}</strong>
          {cut.method_id != null && (
            <span style={{ color: "#8b949e" }}> · id {cut.method_id}</span>
          )}
        </div>
      )}

      {/* permissions */}
      {cut.permissions?.length > 0 && (
        <div className="tag-list" style={{ marginBottom: 8 }}>
          {cut.permissions.map((p, i) => <span key={i} className="tag">{p}</span>)}
        </div>
      )}

      {/* AWS CLI fix */}
      {cut.aws_fix && (
        <div className="fix-cmd">{cut.aws_fix}</div>
      )}
    </div>
  );
}

export default function MinCut() {
  const { selected: scenario } = useScenario();
  const navigate = useNavigate();

  const [target, setTarget]   = useState("AdminRole");
  const [result, setResult]   = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError]     = useState(null);

  const run = async () => {
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const r = await getMinCut(target.trim() || "AdminRole", scenario || undefined);
      setResult(r.data);
    } catch (e) {
      setError(e?.response?.data?.detail || e.message || "Request failed");
    } finally {
      setLoading(false);
    }
  };

  const esc   = result?.escalation_cuts || [];
  const assum = result?.assume_cuts     || [];

  return (
    <div>
      <h1>Minimum Cut</h1>
      <p className="subtitle">
        Fewest edges to remove to eliminate all attack paths. Phase 1 revokes IAM permissions;
        Phase 2 updates trust policies.
      </p>

      <div className="card">
        <div className="input-row">
          <input
            type="text"
            placeholder="Target role  (default: AdminRole)"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && run()}
          />
          <button className="btn-blue" onClick={run} disabled={loading}>
            {loading ? "Computing…" : "Compute"}
          </button>
        </div>
      </div>

      {error && <div className="error-box">{error}</div>}

      {result && (
        <>
          {/* stats */}
          <div className="stat-grid">
            <div className="stat-card">
              <div className="stat-value">{result.total_attack_paths}</div>
              <div className="stat-label">Attack Paths</div>
            </div>
            <div className="stat-card">
              <div className="stat-value" style={{ color: "#3fb950" }}>{result.cut_size}</div>
              <div className="stat-label">Cuts Needed</div>
            </div>
            <div className="stat-card">
              <div className="stat-value" style={{ color: "#ffa657" }}>{esc.length}</div>
              <div className="stat-label">Escalation Cuts</div>
            </div>
            <div className="stat-card">
              <div className="stat-value" style={{ color: "#58a6ff" }}>{assum.length}</div>
              <div className="stat-label">Trust Policy Cuts</div>
            </div>
          </div>

          {/* Visualize buttons */}
          {(() => {
            const cutEdges = result.minimum_cut?.map(c => ({
              from: c.from,
              to:   c.to,
              type: c.relationship,
            })) || [];
            const label = `After Min-Cut (${result.cut_size} edge${result.cut_size !== 1 ? "s" : ""} removed)`;
            return (
              <div style={{ marginBottom: 16, display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
                <button
                  className="btn-secondary"
                  onClick={() => navigate("/graph")}
                >
                  ◎ Before Cut
                </button>
                <button
                  className="btn-secondary"
                  onClick={() => navigate("/graph", {
                    state: { applyCuts: true, cutEdges, label },
                  })}
                >
                  ◎ After Cut
                </button>
                <button
                  className="btn-blue"
                  style={{ display: "flex", alignItems: "center", gap: 6 }}
                  onClick={() => navigate("/graph", {
                    state: { applyCuts: true, compare: true, cutEdges, label },
                  })}
                >
                  <span style={{ fontSize: 14 }}>⬛⬛</span>
                  Compare Side by Side
                </button>
              </div>
            );
          })()}

          {/* explanation */}
          {result.explanation && (
            <div className="card" style={{ color: "#8b949e", fontSize: 13, lineHeight: 1.6 }}>
              {result.explanation}
            </div>
          )}

          {result.total_attack_paths === 0 ? (
            <div className="empty">No attack paths found to <strong>{result.target}</strong>.</div>
          ) : (
            <>
              {/* Phase 1 */}
              {esc.length > 0 && (
                <div className="card">
                  <div className="phase-label">
                    Phase 1 — Surgical: revoke dangerous IAM permissions
                  </div>
                  {esc.map((cut, i) => <CutCard key={i} cut={cut} index={i} />)}
                </div>
              )}

              {/* Phase 2 */}
              {assum.length > 0 && (
                <div className="card">
                  <div className="phase-label">
                    Phase 2 — Fallback: update trust policies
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
