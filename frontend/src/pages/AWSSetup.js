import { useState, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../AuthContext";

export default function AWSSetup() {
  const { saveAWSCredentials, listConnections, activateConnection, deleteConnection, user } = useAuth();
  const navigate   = useNavigate();

  const [connections, setConnections] = useState([]);
  const [activeId,    setActiveId]    = useState("");
  // Don't auto-open form if user already has AWS configured
  const [showForm,    setShowForm]    = useState(!(user?.aws_configured));

  // Form fields
  const [mode,        setMode]        = useState("keys");
  const [profileName, setProfileName] = useState("");
  const [keyId,       setKeyId]       = useState("");
  const [secret,      setSecret]      = useState("");
  const [roleArn,     setRoleArn]     = useState("");
  const [region,      setRegion]      = useState("us-east-1");

  const [error,    setError]    = useState(null);
  const [saving,   setSaving]   = useState(false);
  const [verified, setVerified] = useState(null);
  const [switching, setSwitching] = useState(null);  // connection id being switched
  const [deleting,  setDeleting]  = useState(null);  // connection id being deleted

  const REGIONS = [
    "us-east-1","us-east-2","us-west-1","us-west-2",
    "eu-west-1","eu-west-2","eu-central-1",
    "ap-south-1","ap-southeast-1","ap-southeast-2","ap-northeast-1",
  ];

  // Load connections on mount
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { loadConnections(); }, []);

  const loadConnections = async () => {
    try {
      const data = await listConnections();
      const conns = data.connections || [];
      setConnections(conns);
      setActiveId(data.active_id || "");
      // Only auto-open form if truly no connections exist
      if (!conns.length) setShowForm(true);
    } catch {
      // API failed — fall back to what the user object already knows
      // Don't wipe the list or force the form open
      if (!user?.aws_configured) setShowForm(true);
    }
  };

  const resetForm = () => {
    setKeyId(""); setSecret(""); setRoleArn(""); setProfileName("");
    setRegion("us-east-1"); setMode("keys");
    setError(null); setVerified(null);
  };

  const handleSave = async (e) => {
    e.preventDefault();
    setSaving(true); setError(null); setVerified(null);
    try {
      const result = await saveAWSCredentials({
        aws_access_key_id:     mode === "keys" ? keyId   : "",
        aws_secret_access_key: mode === "keys" ? secret  : "",
        aws_region:            region,
        aws_role_arn:          mode === "role" ? roleArn : "",
        profile_name:          profileName,
      });
      setVerified({ account_id: result.account_id, arn: result.arn, profile_name: result.profile_name });
      await loadConnections();
      resetForm();
      setTimeout(() => { setShowForm(false); setVerified(null); }, 2500);
    } catch (err) {
      setError(err?.response?.data?.detail || "Failed to save credentials");
    } finally {
      setSaving(false);
    }
  };

  const handleActivate = async (connId) => {
    setSwitching(connId);
    try {
      await activateConnection(connId);
      setActiveId(connId);
      await loadConnections();
    } catch {
      // ignore
    } finally {
      setSwitching(null);
    }
  };

  const handleDelete = async (connId) => {
    if (!window.confirm("Remove this AWS connection?")) return;
    setDeleting(connId);
    try {
      await deleteConnection(connId);
      await loadConnections();
    } catch {
      // ignore
    } finally {
      setDeleting(null);
    }
  };

  return (
    <div style={styles.cardEmbedded}>
      <h2 style={styles.heading}>AWS Connections</h2>

      {/* ── Fallback: show active connection from user object while API loads ── */}
      {connections.length === 0 && user?.aws_configured && (
        <div style={{ ...styles.connRow, ...styles.connRowActive, marginBottom: 20 }}>
          <div style={{ flex: 1 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
              <span style={{ fontWeight: 600, fontSize: 13, color: "#e6edf3" }}>Connected Account</span>
              <span style={styles.activeBadge}>● Active</span>
            </div>
            {user.aws_account_id && (
              <div style={{ fontSize: 20, fontWeight: 700, color: "#58a6ff", fontFamily: "monospace", letterSpacing: 2, marginBottom: 6 }}>
                {user.aws_account_id}
              </div>
            )}
            <div style={{ fontSize: 11, color: "#8b949e", display: "flex", gap: 12, flexWrap: "wrap" }}>
              <span>Region: <code style={{ color: "#e6edf3" }}>{user.aws_region || "us-east-1"}</code></span>
              {user.aws_access_key_id && <span>Key: <code style={{ color: "#e6edf3" }}>{user.aws_access_key_id}</code></span>}
            </div>
            {user.aws_identity_arn && (
              <div style={{ fontSize: 10, color: "#6e7681", marginTop: 2 }}>{user.aws_identity_arn}</div>
            )}
          </div>
        </div>
      )}

      {/* ── Saved connections list ───────────────────────────────────────── */}
      {connections.length > 0 && (
        <div style={{ marginBottom: 20 }}>
          {connections.map(conn => {
            const isActive = conn.id === activeId;
            return (
              <div key={conn.id} style={{ ...styles.connRow, ...(isActive ? styles.connRowActive : {}) }}>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
                    <span style={{ fontWeight: 600, fontSize: 13, color: "#e6edf3" }}>
                      {conn.profile_name || conn.aws_account_id}
                    </span>
                    {isActive && (
                      <span style={styles.activeBadge}>● Active</span>
                    )}
                  </div>
                  {/* Big account number */}
                  <div style={{ fontSize: 20, fontWeight: 700, color: "#58a6ff", fontFamily: "monospace", letterSpacing: 2, marginBottom: 6 }}>
                    {conn.aws_account_id}
                  </div>
                  <div style={{ fontSize: 11, color: "#8b949e", display: "flex", gap: 12, flexWrap: "wrap" }}>
                    <span>Region: <code style={{ color: "#e6edf3" }}>{conn.aws_region}</code></span>
                    {conn.aws_access_key_id && (
                      <span>Key: <code style={{ color: "#e6edf3" }}>{conn.aws_access_key_id}</code></span>
                    )}
                  </div>
                  {conn.aws_role_arn && (
                    <div style={{ fontSize: 11, color: "#8b949e", marginTop: 2 }}>
                      Role: <code style={{ color: "#e6edf3", wordBreak: "break-all" }}>{conn.aws_role_arn}</code>
                    </div>
                  )}
                  {conn.aws_identity_arn && (
                    <div style={{ fontSize: 10, color: "#6e7681", marginTop: 2, wordBreak: "break-all" }}>
                      {conn.aws_identity_arn}
                    </div>
                  )}
                </div>

                <div style={{ display: "flex", flexDirection: "column", gap: 6, flexShrink: 0 }}>
                  {!isActive && (
                    <button
                      onClick={() => handleActivate(conn.id)}
                      disabled={switching === conn.id}
                      style={styles.switchBtn}
                    >
                      {switching === conn.id ? "…" : "Switch"}
                    </button>
                  )}
                  <button
                    onClick={() => handleDelete(conn.id)}
                    disabled={deleting === conn.id}
                    style={styles.deleteBtn}
                  >
                    {deleting === conn.id ? "…" : "Delete"}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* ── Add New Connection ────────────────────────────────────────────── */}
      {!showForm ? (
        <button onClick={() => { resetForm(); setShowForm(true); }} style={styles.addBtn}>
          + Add New Connection
        </button>
      ) : (
        <div style={styles.formBox}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
            <span style={{ fontWeight: 600, fontSize: 14, color: "#e6edf3" }}>New Connection</span>
            {connections.length > 0 && (
              <button onClick={() => { setShowForm(false); resetForm(); }} style={styles.cancelBtn}>✕ Cancel</button>
            )}
          </div>

          <p style={styles.desc}>
            DarkState needs read-only IAM access to detect privilege escalation paths.
            Credentials are validated via AWS STS before saving.
          </p>

          <div style={styles.tabs}>
            <button style={{ ...styles.tab, ...(mode === "keys" ? styles.tabActive : {}) }}
              onClick={() => setMode("keys")} type="button">Access Keys</button>
            <button style={{ ...styles.tab, ...(mode === "role" ? styles.tabActive : {}) }}
              onClick={() => setMode("role")} type="button">Cross-Account Role</button>
          </div>

          <form onSubmit={handleSave}>
            <div style={styles.field}>
              <label style={styles.label}>Profile Name (optional)</label>
              <input
                value={profileName}
                onChange={e => setProfileName(e.target.value)}
                placeholder="e.g. Production, Dev-Sandbox"
                style={styles.input}
              />
            </div>

            {mode === "keys" ? (
              <>
                <div style={styles.infoBox}>
                  Create an IAM user with <strong>SecurityAudit</strong> or <strong>IAMReadOnlyAccess</strong> policy,
                  then generate an access key.
                </div>
                <div style={styles.field}>
                  <label style={styles.label}>AWS Access Key ID</label>
                  <input
                    value={keyId}
                    onChange={e => setKeyId(e.target.value)}
                    placeholder="AKIAIOSFODNN7EXAMPLE"
                    required
                    style={styles.input}
                    autoComplete="off"
                  />
                </div>
                <div style={styles.field}>
                  <label style={styles.label}>AWS Secret Access Key</label>
                  <input
                    type="password"
                    value={secret}
                    onChange={e => setSecret(e.target.value)}
                    placeholder="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
                    required
                    style={styles.input}
                  />
                </div>
              </>
            ) : (
              <>
                <div style={styles.infoBox}>
                  Deploy a Cross-Account IAM Role with <strong>SecurityAudit</strong> trust policy and paste the Role ARN below.
                </div>
                <div style={styles.field}>
                  <label style={styles.label}>Cross-Account Role ARN</label>
                  <input
                    value={roleArn}
                    onChange={e => setRoleArn(e.target.value)}
                    placeholder="arn:aws:iam::123456789012:role/DarkStateReadOnly"
                    required
                    style={styles.input}
                  />
                </div>
              </>
            )}

            <div style={styles.field}>
              <label style={styles.label}>AWS Region</label>
              <select value={region} onChange={e => setRegion(e.target.value)} style={styles.select}>
                {REGIONS.map(r => <option key={r} value={r}>{r}</option>)}
              </select>
            </div>

            {error && (
              <div style={styles.error}><strong>Error:</strong> {error}</div>
            )}

            {verified && (
              <div style={styles.success}>
                ✓ Verified — <strong>{verified.profile_name}</strong> (Account {verified.account_id})<br />
                <span style={{ fontSize: 11, opacity: 0.8 }}>{verified.arn}</span>
              </div>
            )}

            <button type="submit" disabled={saving || !!verified} style={styles.btn}>
              {saving ? "Verifying with AWS…" : "Verify & Save"}
            </button>
          </form>
        </div>
      )}

      <button onClick={() => navigate("/")} style={styles.backBtn}>← Back to Dashboard</button>
    </div>
  );
}

const styles = {
  cardEmbedded: { background: "transparent", padding: "24px 0", width: "100%", maxWidth: 580 },
  heading:      { fontSize: 18, fontWeight: 600, color: "#e6edf3", marginBottom: 20, marginTop: 0 },
  desc:         { fontSize: 13, color: "#8b949e", marginBottom: 16, lineHeight: 1.6 },

  connRow: {
    display: "flex", alignItems: "flex-start", gap: 12,
    background: "#0d1117", border: "1px solid #30363d", borderRadius: 8,
    padding: "12px 14px", marginBottom: 10,
  },
  connRowActive: { border: "1px solid #3fb950", background: "#0d1b0f" },
  activeBadge:  { fontSize: 11, color: "#3fb950", background: "#1a2e1a", borderRadius: 10, padding: "2px 8px" },
  switchBtn:    { background: "#1f3a5c", border: "1px solid #58a6ff", borderRadius: 4, color: "#58a6ff", fontSize: 11, padding: "4px 12px", cursor: "pointer", whiteSpace: "nowrap" },
  deleteBtn:    { background: "none", border: "1px solid #3d1c1c", borderRadius: 4, color: "#ff7b72", fontSize: 11, padding: "4px 12px", cursor: "pointer", whiteSpace: "nowrap" },

  addBtn:    { width: "100%", background: "#0d1117", border: "1px dashed #30363d", borderRadius: 8, color: "#58a6ff", fontSize: 13, padding: "12px", cursor: "pointer", marginBottom: 16 },
  formBox:   { background: "#161b22", border: "1px solid #30363d", borderRadius: 8, padding: "20px", marginBottom: 16 },
  cancelBtn: { background: "none", border: "none", color: "#8b949e", fontSize: 12, cursor: "pointer", padding: "2px 6px" },
  backBtn:   { background: "none", border: "none", color: "#8b949e", fontSize: 12, cursor: "pointer", padding: "8px 0", marginTop: 4 },

  tabs:      { display: "flex", gap: 8, marginBottom: 16 },
  tab:       { flex: 1, padding: "8px", background: "#0d1117", border: "1px solid #30363d", borderRadius: 6, color: "#8b949e", cursor: "pointer", fontSize: 13 },
  tabActive: { background: "#1f3a5c", border: "1px solid #58a6ff", color: "#58a6ff" },
  infoBox:   { background: "#0d1117", border: "1px solid #30363d", borderRadius: 6, padding: "10px 12px", fontSize: 12, color: "#8b949e", marginBottom: 14, lineHeight: 1.6 },
  field:     { marginBottom: 14 },
  label:     { display: "block", fontSize: 12, color: "#8b949e", marginBottom: 5 },
  input:     { width: "100%", background: "#0d1117", border: "1px solid #30363d", borderRadius: 6, padding: "8px 12px", color: "#e6edf3", fontSize: 14, boxSizing: "border-box", outline: "none" },
  select:    { width: "100%", background: "#0d1117", border: "1px solid #30363d", borderRadius: 6, padding: "8px 12px", color: "#e6edf3", fontSize: 14 },
  error:     { background: "#2d1b1e", border: "1px solid #ff7b72", borderRadius: 6, padding: "10px 12px", color: "#ff7b72", fontSize: 13, marginBottom: 12, lineHeight: 1.5 },
  success:   { background: "#1a2e1a", border: "1px solid #3fb950", borderRadius: 6, padding: "10px 12px", color: "#3fb950", fontSize: 13, marginBottom: 12, lineHeight: 1.6 },
  btn:       { width: "100%", background: "#238636", border: "none", borderRadius: 6, padding: "10px", color: "#fff", fontSize: 14, fontWeight: 600, cursor: "pointer", marginTop: 4 },
};
