/**
 * Cloud Source — which account DarkState reads IAM state from.
 *
 * LocalStack is the default and needs no configuration. Connecting real AWS is
 * optional; credentials are verified against STS before being stored, and the
 * secret access key is encrypted at rest.
 */

import { useState } from "react";

import {
  Alert,
  Button,
  Card,
  EmptyState,
  ErrorState,
  Field,
  Loading,
  PageHeader,
} from "../components/ui";
import { useAuth } from "../context/AuthContext";
import * as api from "../lib/api";
import { errorMessage } from "../lib/format";
import { useAsync } from "../lib/useAsync";

const EMPTY_FORM = {
  aws_access_key_id: "",
  aws_secret_access_key: "",
  aws_region: "us-east-1",
  aws_role_arn: "",
  profile_name: "",
};

export default function CloudSource() {
  const { user, refresh } = useAuth();
  const [form, setForm] = useState(EMPTY_FORM);
  const [showForm, setShowForm] = useState(false);
  const [notice, setNotice] = useState(null);
  const [busy, setBusy] = useState(null);

  const status = useAsync(() => api.getCloudStatus(), []);
  const connections = useAsync(() => api.listAwsConnections(), []);

  const update = (key) => (event) => setForm({ ...form, [key]: event.target.value });

  const act = async (key, work, message) => {
    setBusy(key);
    setNotice(null);
    try {
      const result = await work();
      setNotice({ tone: "success", text: message(result) });
      await Promise.all([connections.reload(), status.reload(), refresh()]);
      return result;
    } catch (error) {
      setNotice({ tone: "error", text: errorMessage(error) });
      return null;
    } finally {
      setBusy(null);
    }
  };

  const handleConnect = (event) => {
    event.preventDefault();
    return act(
      "connect",
      () => api.saveAwsCredentials(form),
      (result) => {
        setForm(EMPTY_FORM);
        setShowForm(false);
        return `Connected to AWS account ${result.account_id} as ${result.arn}.`;
      }
    );
  };

  return (
    <>
      <PageHeader
        title="Cloud Source"
        description="Where DarkState reads IAM state from. The bundled LocalStack lab needs no configuration; connecting a real AWS account is optional."
      />

      {notice && (
        <Alert tone={notice.tone} onDismiss={() => setNotice(null)}>
          {notice.text}
        </Alert>
      )}

      {/* ── Current source ── */}
      <Card title="Active source">
        {status.loading ? (
          <Loading label="Checking connectivity..." />
        ) : status.error ? (
          <ErrorState error={status.error} onRetry={status.reload} />
        ) : (
          <div className="flex items-center gap-3 wrap">
            <span
              className="legend-swatch"
              style={{
                width: 12,
                height: 12,
                background: status.data.reachable ? "var(--low)" : "var(--critical)",
              }}
            />
            <div style={{ flex: 1, minWidth: 240 }}>
              <div style={{ fontWeight: 600 }}>
                {status.data.using_real_aws ? "Real AWS account" : "LocalStack (simulated AWS)"}
              </div>
              <div className="text-sm text-secondary">
                {status.data.reachable
                  ? `Reachable. Collections land in "${status.data.default_scenario_name}".`
                  : `Not reachable${status.data.endpoint ? ` at ${status.data.endpoint}` : ""}.`}
              </div>
            </div>
            <Button size="sm" onClick={status.reload}>
              Recheck
            </Button>
          </div>
        )}

        {status.data && !status.data.reachable && !status.data.using_real_aws && (
          <Alert tone="warning" title="LocalStack is not responding">
            Start it with <code className="mono">docker compose up -d localstack</code>, then seed
            the demo lab with <code className="mono">python scripts/seed_localstack.py</code>.
          </Alert>
        )}
      </Card>

      {/* ── Saved AWS connections ── */}
      <Card
        title="AWS connections"
        subtitle="Optional — only needed to analyse a real account"
        actions={
          <Button size="sm" onClick={() => setShowForm((open) => !open)}>
            {showForm ? "Cancel" : "Connect an account"}
          </Button>
        }
      >
        {showForm && (
          <form onSubmit={handleConnect} style={{ marginBottom: "var(--space-5)" }}>
            <Alert tone="info">
              DarkState only needs read access. An <code className="mono">IAMReadOnlyAccess</code>{" "}
              policy is enough. Your secret key is verified against STS, then encrypted before
              storage, and is never returned by the API.
            </Alert>

            <div className="grid-2">
              <Field label="Access key ID">
                <input
                  className="input mono"
                  value={form.aws_access_key_id}
                  onChange={update("aws_access_key_id")}
                  placeholder="AKIAIOSFODNN7EXAMPLE"
                  autoComplete="off"
                  required
                />
              </Field>

              <Field label="Secret access key">
                <input
                  className="input mono"
                  type="password"
                  value={form.aws_secret_access_key}
                  onChange={update("aws_secret_access_key")}
                  autoComplete="off"
                  required
                />
              </Field>

              <Field label="Region">
                <input className="input" value={form.aws_region} onChange={update("aws_region")} />
              </Field>

              <Field label="Profile name" hint="A label for this connection. Defaults to the account ID.">
                <input
                  className="input"
                  value={form.profile_name}
                  onChange={update("profile_name")}
                  placeholder="production"
                />
              </Field>
            </div>

            <Field
              label="Role ARN (optional)"
              hint="For cross-account access — DarkState will assume this role instead of using the key directly."
            >
              <input
                className="input mono"
                value={form.aws_role_arn}
                onChange={update("aws_role_arn")}
                placeholder="arn:aws:iam::123456789012:role/DarkStateAudit"
              />
            </Field>

            <Button variant="primary" type="submit" loading={busy === "connect"}>
              Verify and connect
            </Button>
          </form>
        )}

        {connections.loading ? (
          <Loading label="Loading connections..." />
        ) : connections.error ? (
          <ErrorState error={connections.error} onRetry={connections.reload} />
        ) : connections.data.connections.length === 0 ? (
          <EmptyState icon="☁" title="No AWS accounts connected">
            DarkState is reading from the local LocalStack lab. That is the intended setup for
            development and demos — connect a real account only when you want to analyse one.
          </EmptyState>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Profile</th>
                  <th>Account</th>
                  <th>Identity</th>
                  <th>Region</th>
                  <th style={{ width: 170 }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {connections.data.connections.map((connection) => {
                  const active = connection.id === connections.data.active_id;
                  return (
                    <tr key={connection.id} className={active ? "row-active" : ""}>
                      <td>
                        {connection.profile_name}
                        {active && (
                          <span className="badge badge-accent" style={{ marginLeft: 8 }}>
                            active
                          </span>
                        )}
                      </td>
                      <td className="mono">{connection.aws_account_id}</td>
                      <td className="mono text-sm truncate" style={{ maxWidth: 220 }}>
                        {connection.aws_identity_arn}
                      </td>
                      <td>{connection.aws_region}</td>
                      <td>
                        <div className="flex gap-2">
                          {!active && (
                            <Button
                              size="sm"
                              loading={busy === `activate-${connection.id}`}
                              onClick={() =>
                                act(
                                  `activate-${connection.id}`,
                                  () => api.activateAwsConnection(connection.id),
                                  (result) => `Switched to ${result.profile_name}.`
                                )
                              }
                            >
                              Use
                            </Button>
                          )}
                          <Button
                            size="sm"
                            variant="danger"
                            loading={busy === `delete-${connection.id}`}
                            onClick={() =>
                              act(
                                `delete-${connection.id}`,
                                () => api.deleteAwsConnection(connection.id),
                                () => `Removed ${connection.profile_name}.`
                              )
                            }
                          >
                            Remove
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {user?.aws_configured && (
          <div style={{ marginTop: "var(--space-4)" }}>
            <Button
              variant="danger"
              size="sm"
              loading={busy === "delete-all"}
              onClick={() => {
                if (!window.confirm("Remove every stored AWS credential?")) return;
                return act(
                  "delete-all",
                  () => api.deleteAllAwsCredentials(),
                  () => "All AWS credentials removed. Falling back to LocalStack."
                );
              }}
            >
              Disconnect all accounts
            </Button>
          </div>
        )}
      </Card>
    </>
  );
}
