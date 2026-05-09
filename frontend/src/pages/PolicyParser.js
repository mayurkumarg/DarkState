import { useState } from "react";
import { parsePolicy } from "../api";

const SAMPLE_POLICY = {
  Version: "2012-10-17",
  Statement: [
    {
      Effect: "Allow",
      Action: [
        "iam:CreatePolicyVersion",
        "iam:PassRole",
        "lambda:CreateFunction",
        "lambda:InvokeFunction"
      ],
      Resource: "*"
    }
  ]
};

function severityClass(s) {
  switch ((s || "").toUpperCase()) {
    case "CRITICAL": return "badge-critical";
    case "HIGH":     return "badge-high";
    case "MEDIUM":   return "badge-medium";
    case "LOW":      return "badge-low";
    default:         return "badge-info";
  }
}

export default function PolicyParser() {
  const [policyText, setPolicyText]       = useState(JSON.stringify(SAMPLE_POLICY, null, 2));
  const [boundaryText, setBoundaryText]   = useState("");
  const [scpText, setScpText]             = useState("");
  const [showAdvanced, setShowAdvanced]   = useState(false);
  const [result, setResult]               = useState(null);
  const [loading, setLoading]             = useState(false);
  const [error, setError]                 = useState(null);

  const run = async () => {
    setLoading(true);
    setError(null);
    setResult(null);

    let doc, boundary = null, scp = null;
    try {
      doc = JSON.parse(policyText);
    } catch {
      setError("Invalid JSON in policy document.");
      setLoading(false);
      return;
    }
    if (boundaryText.trim()) {
      try { boundary = JSON.parse(boundaryText); } catch { setError("Invalid JSON in permission boundary."); setLoading(false); return; }
    }
    if (scpText.trim()) {
      try { scp = JSON.parse(scpText); } catch { setError("Invalid JSON in SCP."); setLoading(false); return; }
    }

    try {
      const r = await parsePolicy(doc, boundary, scp);
      setResult(r.data);
    } catch (e) {
      setError(e?.response?.data?.detail || e.message);
    } finally {
      setLoading(false);
    }
  };

  const methods = result?.escalation_methods || [];
  const effective = result?.effective_actions || [];

  return (
    <div>
      <h1>Policy Parser</h1>
      <p className="subtitle">Paste an IAM policy document to detect privilege escalation paths.</p>

      <div className="card">
        <h3>Policy Document</h3>
        <textarea
          rows={12}
          value={policyText}
          onChange={(e) => setPolicyText(e.target.value)}
          placeholder="Paste IAM policy JSON…"
        />

        <div style={{ marginTop: 10, display: "flex", alignItems: "center", gap: 12 }}>
          <button className="btn-blue" onClick={run} disabled={loading}>
            {loading ? "Parsing…" : "Parse Policy"}
          </button>
          <button
            className="btn-secondary"
            onClick={() => setPolicyText(JSON.stringify(SAMPLE_POLICY, null, 2))}
          >
            Load Sample
          </button>
          <button
            className="btn-secondary"
            onClick={() => setShowAdvanced(!showAdvanced)}
          >
            {showAdvanced ? "Hide" : "Advanced"} (Boundary / SCP)
          </button>
        </div>

        {showAdvanced && (
          <div className="two-col" style={{ marginTop: 16 }}>
            <div>
              <label style={{ fontSize: 12, color: "#8b949e", display: "block", marginBottom: 6 }}>
                Permission Boundary (optional)
              </label>
              <textarea
                rows={6}
                value={boundaryText}
                onChange={(e) => setBoundaryText(e.target.value)}
                placeholder='{"Version":"2012-10-17","Statement":[...]}'
              />
            </div>
            <div>
              <label style={{ fontSize: 12, color: "#8b949e", display: "block", marginBottom: 6 }}>
                Service Control Policy / SCP (optional)
              </label>
              <textarea
                rows={6}
                value={scpText}
                onChange={(e) => setScpText(e.target.value)}
                placeholder='{"Version":"2012-10-17","Statement":[...]}'
              />
            </div>
          </div>
        )}
      </div>

      {error && <div className="error-box">{error}</div>}

      {result && (
        <>
          <div className="stat-grid">
            <div className="stat-card">
              <div className="stat-value" style={{ color: methods.length > 0 ? "#ff7b72" : "#3fb950" }}>
                {methods.length}
              </div>
              <div className="stat-label">Escalation Methods</div>
            </div>
            <div className="stat-card">
              <div className="stat-value">{effective.length}</div>
              <div className="stat-label">Effective Actions</div>
            </div>
          </div>

          {methods.length === 0 ? (
            <div className="empty">No privilege escalation methods detected in this policy.</div>
          ) : (
            <div className="card">
              <h3>Detected Escalation Methods</h3>
              {methods.map((m, i) => (
                <div className="path-box" key={i}>
                  <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 8 }}>
                    <span style={{ color: "#8b949e", fontSize: 12 }}>#{i + 1}</span>
                    <span style={{ fontWeight: 700 }}>{m.name || m.method_id}</span>
                    <span className={`badge ${severityClass(m.severity)}`}>{m.severity}</span>
                    {m.method_id && (
                      <span className="badge badge-info">ID: {m.method_id}</span>
                    )}
                  </div>
                  {m.description && (
                    <p style={{ color: "#8b949e", fontSize: 12, marginBottom: 8 }}>{m.description}</p>
                  )}
                  {m.permissions_found && m.permissions_found.length > 0 && (
                    <div style={{ marginBottom: 6 }}>
                      <span style={{ fontSize: 11, color: "#8b949e", marginRight: 6 }}>Permissions found:</span>
                      <div className="tag-list" style={{ display: "inline-flex" }}>
                        {m.permissions_found.map((p, j) => <span key={j} className="tag">{p}</span>)}
                      </div>
                    </div>
                  )}
                  {m.condition_note && (
                    <div style={{ fontSize: 11, color: "#e3b341", marginTop: 4 }}>
                      Condition: {m.condition_note}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}

          {effective.length > 0 && (
            <div className="card">
              <h3>Effective Allow Actions ({effective.length})</h3>
              <div className="tag-list">
                {effective.map((a, i) => <span key={i} className="tag">{a}</span>)}
              </div>
            </div>
          )}

          {result.notes && result.notes.length > 0 && (
            <div className="card">
              <h3>Parser Notes</h3>
              {result.notes.map((n, i) => (
                <div key={i} style={{ color: "#8b949e", fontSize: 12, marginBottom: 4 }}>• {n}</div>
              ))}
            </div>
          )}
        </>
      )}
    </div>
  );
}
