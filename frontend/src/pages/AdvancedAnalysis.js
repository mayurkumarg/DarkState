import { useState } from "react";
import { getTrustLoops, getShadowAdmins, getParetoRemediation } from "../api";
import { useScenario } from "../ScenarioContext";

const RISK_COLOR = { CRITICAL: "#ff7b72", HIGH: "#ffa657", MEDIUM: "#e3b341", LOW: "#3fb950", NONE: "#3fb950" };
const RISK_BADGE = { CRITICAL: "badge-critical", HIGH: "badge-high", MEDIUM: "badge-medium", LOW: "badge-low" };

export default function AdvancedAnalysis() {
  const { selected: scenario, scenarioRoles } = useScenario();

  // Trust Loops
  const [loopsResult, setLoopsResult]   = useState(null);
  const [loopsLoading, setLoopsLoading] = useState(false);
  const [loopsError, setLoopsError]     = useState(null);

  // Shadow Admins
  const [shadowResult, setShadowResult]   = useState(null);
  const [shadowLoading, setShadowLoading] = useState(false);
  const [shadowError, setShadowError]     = useState(null);

  // Pareto
  const [paretoResult, setParetoResult]   = useState(null);
  const [paretoLoading, setParetoLoading] = useState(false);
  const [paretoError, setParetoError]     = useState(null);
  const [paretoTarget, setParetoTarget]   = useState("");

  const runLoops = async () => {
    setLoopsLoading(true); setLoopsError(null);
    try {
      const r = await getTrustLoops(scenario || undefined);
      setLoopsResult(r.data);
    } catch (e) {
      setLoopsError(e?.response?.data?.detail || e.message);
    } finally { setLoopsLoading(false); }
  };

  const runShadow = async () => {
    setShadowLoading(true); setShadowError(null);
    try {
      const r = await getShadowAdmins(scenario || undefined);
      setShadowResult(r.data);
    } catch (e) {
      setShadowError(e?.response?.data?.detail || e.message);
    } finally { setShadowLoading(false); }
  };

  const runPareto = async () => {
    setParetoLoading(true); setParetoError(null);
    try {
      const r = await getParetoRemediation(paretoTarget || "AdminRole", scenario || undefined);
      setParetoResult(r.data);
    } catch (e) {
      setParetoError(e?.response?.data?.detail || e.message);
    } finally { setParetoLoading(false); }
  };

  return (
    <div>
      <h1>Advanced Analysis</h1>
      <p className="subtitle">Three novel algorithms beyond standard attack path detection.</p>

      {/* ── 1. Trust Loop Detection ── */}
      <div className="card">
        <h3 style={{ marginBottom: 6 }}>Circular Trust Loop Detection</h3>
        <p style={{ fontSize: 12, color: "#8b949e", marginBottom: 12 }}>
          Finds strongly connected components (SCCs) — cycles where Role A trusts Role B which trusts Role A back.
          Any identity reaching a loop node gains control of all nodes in the loop.
        </p>
        <button className="btn-blue" onClick={runLoops} disabled={loopsLoading}>
          {loopsLoading ? "Detecting…" : "Detect Trust Loops"}
        </button>

        {loopsError && <div className="error-box" style={{ marginTop: 10 }}>{loopsError}</div>}

        {loopsResult && (
          <div style={{ marginTop: 14 }}>
            <div className="stat-grid">
              <div className="stat-card">
                <div className="stat-value">{loopsResult.total_loops}</div>
                <div className="stat-label">Trust Loops</div>
              </div>
              <div className="stat-card">
                <div className="stat-value">{loopsResult.total_affected_nodes ?? loopsResult.affected_nodes?.length ?? 0}</div>
                <div className="stat-label">Affected Nodes</div>
              </div>
              <div className="stat-card">
                <div className="stat-value" style={{ color: RISK_COLOR[loopsResult.risk_level] || "#e6edf3", fontSize: 18 }}>
                  {loopsResult.risk_level}
                </div>
                <div className="stat-label">Risk Level</div>
              </div>
            </div>
            <div style={{ fontSize: 12, color: "#8b949e", marginBottom: 10 }}>{loopsResult.message}</div>
            {loopsResult.loops?.map((loop, i) => (
              <div className="path-box" key={i}>
                <div className="path-chain">Loop {i + 1}: {loop.nodes.join(" ⟲ ")}</div>
                <div className="path-meta">
                  <span className={`badge ${RISK_BADGE[loop.risk] || "badge-info"}`}>{loop.risk}</span>
                  <span className="badge badge-info">Size: {loop.size}</span>
                  {loop.has_user_node && <span className="badge badge-high">Contains User</span>}
                  {loop.has_admin_node && <span className="badge badge-critical">Contains Admin</span>}
                </div>
                {loop.entry_points?.length > 0 && (
                  <div style={{ fontSize: 11, color: "#8b949e", marginTop: 6 }}>
                    Entry points: {loop.entry_points.slice(0, 5).join(", ")}
                    {loop.entry_points.length > 5 && ` +${loop.entry_points.length - 5} more`}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* ── 2. Shadow Admin Discovery ── */}
      <div className="card">
        <h3 style={{ marginBottom: 6 }}>Shadow Admin Discovery</h3>
        <p style={{ fontSize: 12, color: "#8b949e", marginBottom: 12 }}>
          Uses eigenvector centrality (PageRank) to find identities that are structurally admin-equivalent
          even without an explicit admin label — the ones security teams don't watch.
        </p>
        <button className="btn-blue" onClick={runShadow} disabled={shadowLoading}>
          {shadowLoading ? "Analyzing…" : "Find Shadow Admins"}
        </button>

        {shadowError && <div className="error-box" style={{ marginTop: 10 }}>{shadowError}</div>}

        {shadowResult && (
          <div style={{ marginTop: 14 }}>
            <div className="stat-grid">
              <div className="stat-card">
                <div className="stat-value">{shadowResult.total_shadow_admins}</div>
                <div className="stat-label">Shadow Admins</div>
              </div>
              <div className="stat-card">
                <div className="stat-value">{shadowResult.centrality_threshold}</div>
                <div className="stat-label">Score Threshold</div>
              </div>
              <div className="stat-card">
                <div className="stat-value" style={{ color: RISK_COLOR[shadowResult.risk_level] || "#e6edf3", fontSize: 18 }}>
                  {shadowResult.risk_level}
                </div>
                <div className="stat-label">Risk Level</div>
              </div>
            </div>
            <div style={{ fontSize: 12, color: "#8b949e", marginBottom: 10 }}>{shadowResult.message}</div>

            {shadowResult.shadow_admins?.length > 0 && (
              <>
                <div style={{ fontSize: 11, color: "#8b949e", marginBottom: 6, textTransform: "uppercase", letterSpacing: "0.5px" }}>
                  Shadow Admins — high structural influence, not labelled as admin
                </div>
                {shadowResult.shadow_admins.map((n, i) => (
                  <div className="path-box" key={i}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <span className="path-chain" style={{ fontSize: 13 }}>{n.name}</span>
                      <span className="badge badge-high">score: {n.centrality_score}</span>
                    </div>
                    <div className="path-meta">
                      <span className="badge badge-info">In: {n.in_degree}</span>
                      <span className="badge badge-info">Out: {n.out_degree}</span>
                      {(n.labels || []).map(l => (
                        <span key={l} className="badge badge-info">{l}</span>
                      ))}
                    </div>
                  </div>
                ))}
              </>
            )}
          </div>
        )}
      </div>

      {/* ── 3. Pareto Remediation ── */}
      <div className="card">
        <h3 style={{ marginBottom: 6 }}>Pareto-Optimized Remediation</h3>
        <p style={{ fontSize: 12, color: "#8b949e", marginBottom: 12 }}>
          Generates a Pareto frontier of remediation options trading off risk reduction vs business disruption.
          Choose Aggressive (max security), Conservative (min disruption), or Balanced (optimal trade-off).
        </p>
        <div className="input-row" style={{ gap: 8, marginBottom: 12 }}>
          <select
            value={paretoTarget}
            onChange={e => setParetoTarget(e.target.value)}
            style={{ background: "#161b22", border: "1px solid #30363d", color: "#e6edf3", borderRadius: 6, padding: "6px 10px", fontSize: 13 }}
          >
            <option value="">AdminRole (default)</option>
            {scenarioRoles.map(r => <option key={r} value={r}>{r}</option>)}
          </select>
          <button className="btn-blue" onClick={runPareto} disabled={paretoLoading}>
            {paretoLoading ? "Computing…" : "Generate Pareto Frontier"}
          </button>
        </div>

        {paretoError && <div className="error-box">{paretoError}</div>}

        {paretoResult && (
          <div style={{ marginTop: 14 }}>
            <div className="stat-grid">
              <div className="stat-card">
                <div className="stat-value">{paretoResult.total_attack_paths}</div>
                <div className="stat-label">Attack Paths</div>
              </div>
              <div className="stat-card">
                <div className="stat-value">{paretoResult.pareto_frontier_size}</div>
                <div className="stat-label">Pareto Options</div>
              </div>
              <div className="stat-card">
                <div className="stat-value">{paretoResult.total_candidate_edges}</div>
                <div className="stat-label">Candidate Cuts</div>
              </div>
            </div>
            <div style={{ fontSize: 12, color: "#8b949e", marginBottom: 14 }}>{paretoResult.message}</div>

            {paretoResult.strategies && Object.keys(paretoResult.strategies).length > 0 && (
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 10, marginBottom: 16 }}>
                {Object.entries(paretoResult.strategies).map(([name, opt]) => (
                  <div key={name} className="stat-card" style={{ textAlign: "left" }}>
                    <div style={{ textTransform: "uppercase", fontSize: 10, color: "#8b949e", marginBottom: 6, letterSpacing: "0.5px" }}>{name} strategy</div>
                    <div style={{ fontSize: 12, marginBottom: 4 }}>
                      <strong>{opt.from}</strong> → <strong>{opt.to}</strong>
                    </div>
                    <div className="path-meta" style={{ marginTop: 4 }}>
                      <span className="badge badge-low">Risk ↓ {opt.risk_reduction}%</span>
                      <span className="badge badge-info">Disruption: {opt.disruption_cost}</span>
                    </div>
                    <div style={{ fontSize: 11, color: "#8b949e", marginTop: 6, wordBreak: "break-all" }}>
                      {opt.aws_fix}
                    </div>
                  </div>
                ))}
              </div>
            )}

            {paretoResult.pareto_frontier?.length > 0 && (
              <>
                <div style={{ fontSize: 11, color: "#8b949e", marginBottom: 6, textTransform: "uppercase", letterSpacing: "0.5px" }}>
                  Full Pareto Frontier ({paretoResult.pareto_frontier.length} options)
                </div>
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>From</th><th>To</th><th>Type</th><th>Risk Reduction</th><th>Disruption</th><th>Severity</th>
                      </tr>
                    </thead>
                    <tbody>
                      {paretoResult.pareto_frontier.map((opt, i) => (
                        <tr key={i}>
                          <td>{opt.from}</td>
                          <td>{opt.to}</td>
                          <td><span className={`badge ${opt.edge_type === "CAN_ESCALATE" ? "badge-high" : "badge-info"}`}>{opt.edge_type}</span></td>
                          <td><span className="badge badge-low">{opt.risk_reduction}%</span></td>
                          <td>{opt.disruption_cost}</td>
                          <td><span className={`badge ${RISK_BADGE[(opt.severity || "").toUpperCase()] || "badge-info"}`}>{opt.severity}</span></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
