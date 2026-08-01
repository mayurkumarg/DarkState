import { useState } from "react";
import { Link } from "react-router-dom";

import PasswordInput from "../components/PasswordInput";
import { Alert, Button, Field } from "../components/ui";
import { useAuth } from "../context/AuthContext";
import { errorMessage } from "../lib/format";

const MIN_PASSWORD_LENGTH = 8;

export default function Signup() {
  const { register } = useAuth();
  const [form, setForm] = useState({ name: "", email: "", password: "" });
  const [error, setError] = useState(null);
  const [submitting, setSubmitting] = useState(false);

  const update = (key) => (event) => setForm({ ...form, [key]: event.target.value });

  const passwordTooShort = form.password.length > 0 && form.password.length < MIN_PASSWORD_LENGTH;

  const handleSubmit = async (event) => {
    event.preventDefault();
    if (passwordTooShort) return;

    setSubmitting(true);
    setError(null);
    try {
      await register(form.email, form.password, form.name);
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
          <p>Create your account</p>
        </div>

        {error && <Alert tone="error">{error}</Alert>}

        <Field label="Name">
          <input
            className="input"
            value={form.name}
            onChange={update("name")}
            autoComplete="name"
            autoFocus
          />
        </Field>

        <Field label="Email">
          <input
            className="input"
            type="email"
            value={form.email}
            onChange={update("email")}
            autoComplete="email"
            required
          />
        </Field>

        <Field
          label="Password"
          hint={`At least ${MIN_PASSWORD_LENGTH} characters.`}
          error={passwordTooShort ? `Use at least ${MIN_PASSWORD_LENGTH} characters.` : null}
        >
          <PasswordInput
            value={form.password}
            onChange={update("password")}
            autoComplete="new-password"
            invalid={passwordTooShort}
            required
          />
        </Field>

        <Button
          variant="primary"
          type="submit"
          loading={submitting}
          disabled={passwordTooShort}
          className="btn-block"
        >
          Create account
        </Button>

        <div className="auth-footer">
          Already registered? <Link to="/login">Sign in</Link>
        </div>
      </form>
    </div>
  );
}
