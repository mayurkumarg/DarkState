/**
 * Advanced — the analyses that go beyond one-directional path finding:
 * circular trust, structural shadow admins, and what-if simulation.
 */

import { useState } from "react";

import {
  Alert,
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorState,
  Field,
  Loading,
  NoScenario,
  PageHeader,
  Tags,
} from "../components/ui";
import { useScenario } from "../context/ScenarioContext";
import * as api from "../lib/api";
import { pluralise } from "../lib/format";
import { useAsync } from "../lib/useAsync";

function TrustLoops({ scenario }) {
  const { data, error, loading, reload } = useAsync(
    () => (scenario ? api.getTrustLoops(scenario) : null),
    [scenario]
  );

  if (loading) return <Loading label="Detecting trust cycles..." />;
  if (error) return <ErrorState error={error} onRetry={reload} />;
  if (!data) return null;

  return (
    <Card
      title="Circular trust"
      subtitle="Identities that mutually grant each other access — compromising any one yields all of them"
    >
      {data.total_loops === 0 ? (
        <EmptyState icon="✓" title="No trust cycles">
          {data.message}
        </EmptyState>
      ) : (
        <>
          <Alert tone="warning">{data.message}</Alert>
          {data.loops.map((loop, index) => (
            <div key={index} className="path-card" data-severity={loop.risk}>
              <div className="path-head">
                <strong>{pluralise(loop.size, "identity", "identities")} in a cycle</strong>
                <Badge level={loop.risk} />
              </div>

              <div className="path-chain" style={{ marginBottom: 10 }}>
                {loop.nodes.map((node) => (
                  <span key={node} className="path-node is-role">
                    {node}
                  </span>
                ))}
              </div>

              <p className="text-sm text-secondary" style={{ margin: "0 0 8px" }}>
                {loop.explanation}
              </p>

              {loop.total_entry_points > 0 && (
                <div>
                  <div className="label" style={{ marginBottom: 4 }}>
                    Reachable from {loop.total_entry_points} external identity(ies)
                  </div>
                  <Tags items={loop.entry_points} max={8} />
                </div>
              )}
            </div>
          ))}
        </>
      )}
    </Card>
  );
}

function ShadowAdmins({ scenario }) {
  const { data, error, loading, reload } = useAsync(
    () => (scenario ? api.getShadowAdmins(scenario) : null),
    [scenario]
  );

  if (loading) return <Loading label="Ranking structural influence..." />;
  if (error) return <ErrorState error={error} onRetry={reload} />;
  if (!data) return null;

  return (
    <Card
      title="Shadow admins"
      subtitle="Identities with administrative influence but no administrative naming — the ones nobody is watching"
    >
      {data.total_shadow_admins === 0 ? (
        <EmptyState icon="✓" title="No shadow admins">
          {data.message}
        </EmptyState>
      ) : (
        <>
          <Alert tone="warning">{data.message}</Alert>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Identity</th>
                  <th>Type</th>
                  <th className="num">Influence</th>
                  <th className="num">Reaches</th>
                  <th className="num">Reachable by</th>
                </tr>
              </thead>
              <tbody>
                {data.shadow_admins.map((entry) => (
                  <tr key={entry.name}>
                    <td className="mono">{entry.name}</td>
                    <td>
                      <span className="badge badge-neutral">{entry.node_type}</span>
                    </td>
                    <td className="num">{entry.centrality_score}</td>
                    <td className="num">{entry.reaches}</td>
                    <td className="num">{entry.reachable_by}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="text-sm text-muted" style={{ marginTop: 12 }}>
            Influence is eigenvector centrality on the reversed privilege graph, normalised to
            0-100. Threshold for this scenario: {data.centrality_threshold}.
          </p>
        </>
      )}
    </Card>
  );
}

function Simulator({ scenario }) {
  const [form, setForm] = useState({ from: "", to: "" });
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  const graph = useAsync(() => (scenario ? api.getGraph(scenario, 400) : null), [scenario]);
  const identities = (graph.data?.nodes || [])
    .filter((node) => node.type !== "Resource")
    .map((node) => node.id);

  const handleSimulate = async (event) => {
    event.preventDefault();
    setLoading(true);
    setError(null);
    try {
      setResult(
        await api.simulateChange({
          from: form.from.trim(),
          to: form.to.trim(),
          type: "CAN_ASSUME",
          scenario_name: scenario,
        })
      );
    } catch (err) {
      setError(err);
      setResult(null);
    } finally {
      setLoading(false);
    }
  };

  return (
    <Card
      title="What-if simulation"
      subtitle="Measure the attack surface a proposed trust relationship would add, before you grant it"
    >
      <form onSubmit={handleSimulate}>
        <div className="input-row">
          <Field label="Grant this identity">
            <input
              className="input"
              list="sim-identities"
              value={form.from}
              onChange={(event) => setForm({ ...form, from: event.target.value })}
              placeholder="DevUser"
              required
            />
          </Field>
          <Field label="Access to">
            <input
              className="input"
              list="sim-identities"
              value={form.to}
              onChange={(event) => setForm({ ...form, to: event.target.value })}
              placeholder="AdminRole"
              required
            />
          </Field>
          <Button variant="primary" type="submit" loading={loading}>
            Simulate
          </Button>
        </div>
        <datalist id="sim-identities">
          {identities.map((name) => (
            <option key={name} value={name} />
          ))}
        </datalist>
      </form>

      <p className="hint">
        Runs entirely in memory — the stored graph is never modified.
      </p>

      {error && <ErrorState error={error} />}

      {result && (
        <div style={{ marginTop: "var(--space-4)" }}>
          <Alert
            tone={
              result.risk_introduced === "NONE"
                ? "success"
                : result.risk_introduced === "CRITICAL"
                  ? "error"
                  : "warning"
            }
            title={`Risk introduced: ${result.risk_introduced}`}
          >
            {result.recommendation}
          </Alert>

          {result.new_exposures?.length > 0 && (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Privileged role</th>
                    <th>Newly exposed users</th>
                    <th className="num">Before</th>
                    <th className="num">After</th>
                  </tr>
                </thead>
                <tbody>
                  {result.new_exposures.map((exposure) => (
                    <tr key={exposure.target}>
                      <td className="mono">{exposure.target}</td>
                      <td>
                        <Tags items={exposure.newly_exposed_users} max={6} />
                      </td>
                      <td className="num">{exposure.users_before}</td>
                      <td className="num">{exposure.users_after}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {result.newly_exposed_resources?.length > 0 && (
            <div style={{ marginTop: "var(--space-4)" }}>
              <div className="label">Newly exposed resources</div>
              <Tags items={result.newly_exposed_resources} max={20} />
            </div>
          )}
        </div>
      )}
    </Card>
  );
}

export default function AdvancedAnalysis() {
  const { selected } = useScenario();

  if (!selected) {
    return (
      <>
        <PageHeader title="Advanced" description="Cycle detection, shadow admins, and simulation." />
        <NoScenario />
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="Advanced Analysis"
        description="Findings that one-directional path search misses: mutual trust cycles, identities that are administrative in structure rather than in name, and the impact of a change before it ships."
      />

      <TrustLoops scenario={selected} />
      <ShadowAdmins scenario={selected} />
      <Simulator scenario={selected} />
    </>
  );
}
