import { useState } from "react";
import { Link } from "react-router-dom";

import PasswordInput from "../components/PasswordInput";
import { Alert, Button, Field } from "../components/ui";
import { useAuth } from "../context/AuthContext";
import { errorMessage } from "../lib/format";

export default function Login() {
  const { signIn } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (event) => {
    event.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      await signIn(email, password);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="auth-screen">
      <form className="auth-card" onSubmit={handleSubmit}>
        <div className="auth-brand">
          <div className="sidebar-mark">D</div>
          <h1>DARKSTATE</h1>
          <p>IAM attack path analysis</p>
        </div>

        {error && <Alert tone="error">{error}</Alert>}

        <Field label="Email">
          <input
            className="input"
            type="email"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            autoComplete="email"
            required
            autoFocus
          />
        </Field>

        <Field label="Password">
          <PasswordInput
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            autoComplete="current-password"
            required
          />
        </Field>

        <Button variant="primary" type="submit" loading={submitting} className="btn-block">
          Sign in
        </Button>

        <div className="auth-footer">
          New here? <Link to="/signup">Create an account</Link>
        </div>
      </form>
    </div>
  );
}
