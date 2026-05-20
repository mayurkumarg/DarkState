import { useState } from "react";
import { useNavigate, Link } from "react-router-dom";
import { useAuth } from "../AuthContext";

export default function Signup() {
  const { signup } = useAuth();
  const navigate   = useNavigate();

  const [name, setName]         = useState("");
  const [email, setEmail]       = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm]   = useState("");
  const [error, setError]       = useState(null);
  const [loading, setLoading]   = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (password !== confirm) { setError("Passwords do not match"); return; }
    if (password.length < 6)  { setError("Password must be at least 6 characters"); return; }
    setLoading(true); setError(null);
    try {
      await signup(email, password, name);
      navigate("/aws-setup");
    } catch (err) {
      setError(err?.response?.data?.detail || "Signup failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={styles.page}>
      <div style={styles.card}>
        <div style={styles.brand}>DARKSTATE</div>
        <div style={styles.subtitle}>Cloud Security Engine</div>

        <h2 style={styles.heading}>Create account</h2>

        <form onSubmit={handleSubmit}>
          <div style={styles.field}>
            <label style={styles.label}>Full name</label>
            <input type="text" value={name} onChange={e => setName(e.target.value)}
              placeholder="Krishna Kapale" style={styles.input} />
          </div>
          <div style={styles.field}>
            <label style={styles.label}>Email</label>
            <input type="email" value={email} onChange={e => setEmail(e.target.value)}
              placeholder="you@example.com" required style={styles.input} />
          </div>
          <div style={styles.field}>
            <label style={styles.label}>Password</label>
            <input type="password" value={password} onChange={e => setPassword(e.target.value)}
              placeholder="Min. 6 characters" required style={styles.input} />
          </div>
          <div style={styles.field}>
            <label style={styles.label}>Confirm password</label>
            <input type="password" value={confirm} onChange={e => setConfirm(e.target.value)}
              placeholder="••••••••" required style={styles.input} />
          </div>

          {error && <div style={styles.error}>{error}</div>}

          <button type="submit" disabled={loading} style={styles.btn}>
            {loading ? "Creating account…" : "Create account"}
          </button>
        </form>

        <div style={styles.footer}>
          Already have an account?{" "}
          <Link to="/login" style={{ color: "#58a6ff" }}>Sign in</Link>
        </div>
      </div>
    </div>
  );
}

const styles = {
  page:     { minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", background: "#0d1117" },
  card:     { background: "#161b22", border: "1px solid #30363d", borderRadius: 12, padding: "40px 36px", width: "100%", maxWidth: 400 },
  brand:    { fontSize: 22, fontWeight: 800, color: "#58a6ff", letterSpacing: 2, textAlign: "center", marginBottom: 4 },
  subtitle: { fontSize: 12, color: "#8b949e", textAlign: "center", marginBottom: 28 },
  heading:  { fontSize: 18, fontWeight: 600, color: "#e6edf3", marginBottom: 20, marginTop: 0 },
  field:    { marginBottom: 16 },
  label:    { display: "block", fontSize: 12, color: "#8b949e", marginBottom: 6 },
  input:    { width: "100%", background: "#0d1117", border: "1px solid #30363d", borderRadius: 6, padding: "8px 12px", color: "#e6edf3", fontSize: 14, boxSizing: "border-box", outline: "none" },
  error:    { background: "#2d1b1e", border: "1px solid #ff7b72", borderRadius: 6, padding: "8px 12px", color: "#ff7b72", fontSize: 13, marginBottom: 14 },
  btn:      { width: "100%", background: "#238636", border: "none", borderRadius: 6, padding: "10px", color: "#fff", fontSize: 14, fontWeight: 600, cursor: "pointer", marginTop: 4 },
  footer:   { fontSize: 13, color: "#8b949e", textAlign: "center", marginTop: 20 },
};
