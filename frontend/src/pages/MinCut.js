import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { getMinCut } from "../api";
import { useScenario } from "../ScenarioContext";

const RISK_CLASS = {
  CRITICAL: "badge-critical",
  HIGH: "badge-high",
  MEDIUM: "badge-medium",
  LOW: "badge-low",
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
          cost: {cut.cut_cost}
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

function ComparisonView({ baseline, updated }) {
  if (!baseline || !updated) return null;

  const { delta } = updated;
  if (!delta) return null;

  const pathsEliminated = delta.paths_eliminated > 0;
  const cutsReduced = delta.cuts_reduced > 0;

  return (
    <div className="card" style={{ borderLeft: "4px solid " + (pathsEliminated ? "#3fb950" : "#ffa657") }}>
      <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 12 }}>
        📊 Before vs After Comparison
      </div>

      <div className="stat-grid" style={{ marginBottom: 16 }}>
        <div className="stat-card">
          <div style={{ fontSize: 12, color: "#8b949e", marginBottom: 4 }}>Attack Paths</div>
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <div>
              <div style={{ color: "#ffa657", fontSize: 18, fontWeight: 600 }}>
                {baseline.baseline?.attack_paths || 0}
              </div>
              <div style={{ fontSize: 10, color: "#8b949e" }}>Before</div>
            </div>
            <span style={{ color: "#8b949e" }}>→</span>
            <div>
              <div style={{ color: pathsEliminated ? "#3fb950" : "#ffa657", fontSize: 18, fontWeight: 600 }}>
                {updated.updated?.attack_paths || 0}
              </div>
              <div style={{ fontSize: 10, color: "#8b949e" }}>After</div>
            </div>
          </div>
        </div>

        <div className="stat-card">
          <div style={{ fontSize: 12, color: "#8b949e", marginBottom: 4 }}>Cuts Required</div>
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <div>
              <div style={{ color: "#ffa657", fontSize: 18, fontWeight: 600 }}>
                {baseline.baseline?.cuts_required || 0}
              </div>
              <div style={{ fontSize: 10, color: "#8b949e" }}>Before</div>
            </div>
            <span style={{ color: "#8b949e" }}>→</span>
            <div>
              <div style={{ color: cutsReduced ? "#3fb950" : "#ffa657", fontSize: 18, fontWeight: 600 }}>
                {updated.updated?.cuts_required || 0}
              </div>
              <div style={{ fontSize: 10, color: "#8b949e" }}>After</div>
            </div>
          </div>
        </div>

        <div className="stat-card">
          <div style={{ fontSize: 12, color: "#8b949e", marginBottom: 4 }}>Impact</div>
          <div>
            {pathsEliminated && (
              <div style={{ color: "#3fb950", fontSize: 16, fontWeight: 600, marginBottom: 4 }}>
                ✓ {delta.paths_eliminated} paths eliminated
              </div>
            )}
            {cutsReduced && (
              <div style={{ color: "#3fb950", fontSize: 14, fontWeight: 600 }}>
                {delta.cuts_reduced} fewer cuts
              </div>
            )}
            {!pathsEliminated && !cutsReduced && (
              <div style={{ color: "#8b949e", fontSize: 14 }}>
                No improvement detected
              </div>
            )}
          </div>
        </div>
      </div>

      {updated.assessment?.summary && (
        <div style={{ fontSize: 12, color: "#8b949e", lineHeight: 1.6, padding: "8px 0" }}>
          {updated.assessment.summary}
        </div>
      )}

      {delta.removed_cuts?.length > 0 && (
        <div style={{ marginTop: 12, padding: "8px 0", borderTop: "1px solid #30363d" }}>
          <div style={{ fontSize: 11, color: "#3fb950", fontWeight: 600, marginBottom: 8 }}>
            ✓ Removed Cuts ({delta.removed_cuts.length})
          </div>
          {delta.removed_cuts.slice(0, 5).map((cut, i) => (
            <div key={i} style={{ fontSize: 10, color: "#8b949e", marginBottom: 4 }}>
              {cut.from} → {cut.to}
            </div>
          ))}
          {delta.removed_cuts.length > 5 && (
            <div style={{ fontSize: 10, color: "#8b949e" }}>
              +{delta.removed_cuts.length - 5} more...
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default function MinCut() {
  const { selected: scenario, scenarioRoles } = useScenario();
  const navigate = useNavigate();

  const [target, setTarget] = useState("");
  const [baselineScenario, setBaselineScenario] = useState("");
  const [updatedScenario, setUpdatedScenario] = useState("");
  
  const [result, setResult] = useState(null);
  const [comparisonResult, setComparisonResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [compLoading, setCompLoading] = useState(false);
  const [error, setError] = useState(null);
  const [mode, setMode] = useState("single"); // "single" or "comparison"

  const effectiveTarget = target.trim() || (scenarioRoles[0] || "AdminRole");

  const runMinCut = async () => {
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

  const runComparison = async () => {
    if (!baselineScenario || !updatedScenario) {
      setError("Please select both baseline and updated scenarios");
      return;
    }

    setCompLoading(true);
    setError(null);
    setComparisonResult(null);
    try {
      const api = (await import("../api")).default;
      const r = await api.get(`/api/analysis/minimum-cut-comparison?target=${encodeURIComponent(effectiveTarget)}&baseline_scenario=${encodeURIComponent(baselineScenario)}&updated_scenario=${encodeURIComponent(updatedScenario)}`);
      setComparisonResult(r.data);
    } catch (e) {
      setError(e?.response?.data?.detail || e.message || "Request failed");
    } finally {
      setCompLoading(false);
    }
  };

  const esc = result?.escalation_cuts || [];
  const assum = result?.assume_cuts || [];
  const noPaths = result && (result.cut_size === 0 || result.total_attack_paths === 0);

  return (
    <div>
      <h1>Minimum Cut Analysis</h1>
      <p className="subtitle">
        Compute and compare optimal remediation strategies using exact minimum-cost cuts (Edmonds-Karp max-flow).
      </p>

      {/* Mode selector */}
      <div className="card" style={{ marginBottom: 16, display: "flex", gap: 12 }}>
        <button
          className={mode === "single" ? "btn-blue" : "btn-secondary"}
          onClick={() => setMode("single")}
          style={{ padding: "6px 16px", fontSize: 12 }}
        >
          Single Analysis
        </button>
        <button
          className={mode === "comparison" ? "btn-blue" : "btn-secondary"}
          onClick={() => setMode("comparison")}
          style={{ padding: "6px 16px", fontSize: 12 }}
        >
          Before vs After Comparison
        </button>
      </div>

      {/* Single Min Cut Analysis */}
      {mode === "single" && (
        <>
          <div className="card">
            <div style={{ marginBottom: 10 }}>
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
                onKeyDown={(e) => e.key === "Enter" && runMinCut()}
              />
              <button className="btn-blue" onClick={runMinCut} disabled={loading}>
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

              {!noPaths && (
                <div style={{ marginBottom: 16, display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
                  <button className="btn-secondary" onClick={() => navigate("/graph")}>
                    ◎ Visualize Graph
                  </button>
                  <button
                    className="btn-blue"
                    onClick={() => navigate("/graph", {
                      state: {
                        applyCuts: true,
                        cutEdges: result.minimum_cut?.map(c => ({ from: c.from, to: c.to, type: c.relationship })) || [],
                        label: `After Min-Cut (${result.cut_size} edge${result.cut_size !== 1 ? "s" : ""} removed)`,
                      },
                    })}
                  >
                    ✂ Show After Cut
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
        </>
      )}

      {/* Before/After Comparison Mode */}
      {mode === "comparison" && (
        <>
          <div className="card">
            <div style={{ fontSize: 11, color: "#8b949e", marginBottom: 8, textTransform: "uppercase", letterSpacing: "0.5px" }}>
              Select two scenarios for comparison
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16, marginBottom: 12 }}>
              <div>
                <label style={{ fontSize: 11, color: "#8b949e", display: "block", marginBottom: 6 }}>
                  Baseline Scenario (Before)
                </label>
                <select
                  value={baselineScenario}
                  onChange={(e) => setBaselineScenario(e.target.value)}
                  style={{
                    width: "100%", background: "#161b22", border: "1px solid #30363d",
                    color: "#e6edf3", borderRadius: 6, padding: "8px 10px", fontSize: 12
                  }}
                >
                  <option value="">— Select scenario —</option>
                  {/* Will be populated from available scenarios */}
                </select>
              </div>
              <div>
                <label style={{ fontSize: 11, color: "#8b949e", display: "block", marginBottom: 6 }}>
                  Updated Scenario (After)
                </label>
                <select
                  value={updatedScenario}
                  onChange={(e) => setUpdatedScenario(e.target.value)}
                  style={{
                    width: "100%", background: "#161b22", border: "1px solid #30363d",
                    color: "#e6edf3", borderRadius: 6, padding: "8px 10px", fontSize: 12
                  }}
                >
                  <option value="">— Select scenario —</option>
                  {/* Will be populated from available scenarios */}
                </select>
              </div>
            </div>

            <div className="input-row">
              <input
                type="text"
                placeholder={`Target role (default: ${effectiveTarget})`}
                value={target}
                onChange={(e) => setTarget(e.target.value)}
              />
              <button
                className="btn-blue"
                onClick={runComparison}
                disabled={compLoading || !baselineScenario || !updatedScenario}
              >
                {compLoading ? "Comparing…" : "Compare Scenarios"}
              </button>
            </div>
          </div>

          {error && <div className="error-box">{error}</div>}

          {comparisonResult && (
            <>
              <ComparisonView baseline={comparisonResult.baseline} updated={comparisonResult} />

              {comparisonResult.baseline?.cuts && comparisonResult.baseline.cuts.length > 0 && (
                <div className="card" style={{ marginTop: 16 }}>
                  <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 12 }}>
                    Baseline Cuts (Before Remediation)
                  </div>
                  {comparisonResult.baseline.cuts.slice(0, 10).map((cut, i) => (
                    <CutCard key={i} cut={cut} index={i} />
                  ))}
                </div>
              )}

              {comparisonResult.updated?.cuts && comparisonResult.updated.cuts.length > 0 && (
                <div className="card" style={{ marginTop: 16 }}>
                  <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 12 }}>
                    Updated Cuts (After Remediation)
                  </div>
                  {comparisonResult.updated.cuts.slice(0, 10).map((cut, i) => (
                    <CutCard key={i} cut={cut} index={i} />
                  ))}
                </div>
              )}
            </>
          )}
        </>
      )}
    </div>
  );
}
