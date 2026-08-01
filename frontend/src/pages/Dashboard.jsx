/**
 * Dashboard — the security posture of the active scenario at a glance, plus
 * the controls that get data into the graph in the first place.
 */

import { useCallback, useState } from "react";
import { useNavigate } from "react-router-dom";

import {
  Alert,
  Button,
  Card,
  EmptyState,
  ErrorState,
  Field,
  Loading,
  PageHeader,
  ScoreRing,
  StatCard,
} from "../components/ui";
import { useAuth } from "../context/AuthContext";
import { useScenario } from "../context/ScenarioContext";
import * as api from "../lib/api";
import { errorMessage, pluralise } from "../lib/format";
import { useAsync } from "../lib/useAsync";

const SAMPLE_JSON = `{
  "scenario_name": "MyLab",
  "nodes": [
    { "type": "User", "name": "DevUser" },
    { "type": "Role", "name": "DevRole" },
    { "type": "Role", "name": "AdminRole" }
  ],
  "relationships": [
    { "from": "DevUser", "to": "DevRole", "type": "CAN_ASSUME" },
    { "from": "DevRole", "to": "AdminRole", "type": "CAN_ESCALATE", "method_id": 1 }
  ]
}`;

function PostureSummary({ scenario }) {
  const { data, error, loading, reload } = useAsync(
    () => (scenario ? api.getSummary(scenario) : null),
    [scenario]
  );

  if (!scenario) return null;
  if (loading) return <Loading label="Computing security posture..." />;
  if (error) return <ErrorState error={error} onRetry={reload} />;
  if (!data) return null;

  const { graph, riskiest_identities: riskiest, trust_loops, shadow_admins } = data;

  return (
    <>
      <Card
        title="Security posture"
        subtitle={`Scenario: ${scenario}`}
        actions={
          <Button size="sm" onClick={reload}>
            Refresh
          </Button>
        }
      >
        <div className="score-display">
          <ScoreRing
            score={riskiest[0]?.score ?? 0}
            level={data.overall_risk}
            caption="worst identity"
          />
          <div style={{ flex: 1, minWidth: 260 }}>
            <div style={{ fontSize: "var(--text-lg)", fontWeight: 600, marginBottom: 8 }}>
              Overall risk: <span data-severity={data.overall_risk} style={{ color: "var(--severity)" }}>
                {data.overall_risk}
              </span>
            </div>
            <p className="text-secondary" style={{ margin: 0 }}>
              {riskiest.length > 0 ? (
                <>
                  <strong>{riskiest[0].identity}</strong> is the most dangerous identity to lose,
                  reaching {pluralise(riskiest[0].reachable_roles, "role")}
                  {riskiest[0].closest_highpriv_role
                    ? ` including ${riskiest[0].closest_highpriv_role}`
                    : ""}
                  . {data.critical_escalations} critical escalation
                  {data.critical_escalations === 1 ? "" : "s"} exist in this account.
                </>
              ) : (
                "No user in this scenario can reach another identity."
              )}
            </p>
          </div>
        </div>
      </Card>

      <div className="stat-grid">
        <StatCard label="Identities" value={graph.users + graph.roles} hint={`${graph.users} users · ${graph.roles} roles`} />
        <StatCard label="Resources" value={graph.resources} tone="low" />
        <StatCard label="Trust edges" value={graph.can_assume_edges} tone="accent" />
        <StatCard
          label="Escalations"
          value={graph.can_escalate_edges}
          tone={graph.can_escalate_edges > 0 ? "critical" : "low"}
        />
        <StatCard
          label="Trust loops"
          value={trust_loops.count}
          tone={trust_loops.count > 0 ? "high" : "low"}
        />
        <StatCard
          label="Shadow admins"
          value={shadow_admins.count}
          tone={shadow_admins.count > 0 ? "high" : "low"}
        />
      </div>

      {riskiest.length > 0 && (
        <Card title="Riskiest identities" subtitle="Ranked by blast radius score">
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Identity</th>
                  <th className="num">Score</th>
                  <th>Risk</th>
                  <th className="num">Roles reached</th>
                  <th>Nearest privileged role</th>
                </tr>
              </thead>
              <tbody>
                {riskiest.map((entry) => (
                  <tr key={entry.identity}>
                    <td className="mono">{entry.identity}</td>
                    <td className="num">{entry.score}</td>
                    <td>
                      <span className="badge" data-severity={entry.risk_level}>
                        {entry.risk_level}
                      </span>
                    </td>
                    <td className="num">{entry.reachable_roles}</td>
                    <td className="mono text-secondary">
                      {entry.closest_highpriv_role || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </>
  );
}

export default function Dashboard() {
  const { scenarios, selected, setSelected, reload } = useScenario();
  const { user } = useAuth();
  const navigate = useNavigate();

  const [notice, setNotice] = useState(null);
  const [busy, setBusy] = useState(null);
  const [showBuilder, setShowBuilder] = useState(false);
  const [jsonText, setJsonText] = useState("");
  const [jsonError, setJsonError] = useState(null);

  const samples = useAsync(() => api.listSamples(), []);

  const act = useCallback(
    async (key, work, describe) => {
      setBusy(key);
      setNotice(null);
      try {
        const result = await work();
        setNotice({ tone: "success", text: describe(result) });
        await reload();
        return result;
      } catch (error) {
        setNotice({ tone: "error", text: errorMessage(error) });
        return null;
      } finally {
        setBusy(null);
      }
    },
    [reload]
  );

  const handleLoadSample = (sample) =>
    act(
      `sample-${sample.id}`,
      () => api.loadSample(sample.id),
      (result) => {
        setSelected(result.scenario_name);
        return `Loaded "${result.scenario_name}" — ${result.nodes} nodes, ${result.total_relationships} relationships.`;
      }
    );

  const handleCollect = () =>
    act(
      "collect",
      () => api.collectCloud(),
      (result) => {
        setSelected(result.scenario_name);
        return (
          `Collected from ${result.source} into "${result.scenario_name}" — ` +
          `${result.users} users, ${result.roles} roles, ${result.can_assume_edges} trust edges, ` +
          `${result.can_escalate_edges} escalation edges.`
        );
      }
    );

  const handleBuild = () => {
    let parsed;
    try {
      parsed = JSON.parse(jsonText);
      setJsonError(null);
    } catch (error) {
      setJsonError(`Invalid JSON: ${error.message}`);
      return;
    }

    return act(
      "build",
      () => api.buildScenario(parsed),
      (result) => {
        setSelected(result.scenario_name);
        setJsonText("");
        setShowBuilder(false);
        return `Built "${result.scenario_name}" — ${result.nodes} nodes.`;
      }
    );
  };

  const handleDelete = (name) => {
    if (!window.confirm(`Delete scenario "${name}"? This cannot be undone.`)) return;
    return act(`delete-${name}`, () => api.deleteScenario(name), () => `Deleted "${name}".`);
  };

  return (
    <>
      <PageHeader
        title="Dashboard"
        description="Load IAM data into the graph, then use the analysis pages to find how an attacker would move through it."
        actions={
          <Button variant="primary" onClick={handleCollect} loading={busy === "collect"}>
            Collect from {user?.aws_configured ? "AWS" : "LocalStack"}
          </Button>
        }
      />

      {notice && (
        <Alert tone={notice.tone} onDismiss={() => setNotice(null)}>
          {notice.text}
        </Alert>
      )}

      {!user?.aws_configured && (
        <Alert tone="info">
          Reading from the local LocalStack lab. To analyse a real account,{" "}
          <button
            className="btn btn-ghost btn-sm"
            style={{ padding: 0, textDecoration: "underline" }}
            onClick={() => navigate("/aws-setup")}
          >
            connect AWS credentials
          </button>
          .
        </Alert>
      )}

      <PostureSummary scenario={selected} />

      {!selected && (
        <Card title="Get started">
          <EmptyState icon="◇" title="No scenario selected">
            Load a bundled sample below, or collect the LocalStack lab, then pick the scenario in
            the sidebar to scope every analysis page to it.
          </EmptyState>
        </Card>
      )}

      {/* ── Samples ── */}
      <Card
        title="Sample scenarios"
        subtitle="Pre-built graphs for demonstrating and verifying the analysis engine"
      >
        {samples.loading ? (
          <Loading label="Loading samples..." />
        ) : samples.error ? (
          <ErrorState error={samples.error} onRetry={samples.reload} />
        ) : (
          <div className="grid-2">
            {(samples.data?.samples || []).map((sample) => (
              <div
                key={sample.id}
                className="card card-compact"
                style={{ marginBottom: 0, background: "var(--surface-sunken)" }}
              >
                <div style={{ fontWeight: 600, marginBottom: 4 }}>{sample.scenario_name}</div>
                <p className="text-sm text-secondary" style={{ margin: "0 0 12px" }}>
                  {sample.description ||
                    `${sample.nodes} nodes and ${sample.relationships} relationships.`}
                </p>
                <Button
                  size="sm"
                  onClick={() => handleLoadSample(sample)}
                  loading={busy === `sample-${sample.id}`}
                >
                  Load scenario
                </Button>
              </div>
            ))}
          </div>
        )}
      </Card>

      {/* ── Scenario list ── */}
      <Card
        title="Scenarios"
        subtitle={`${scenarios.length} in the graph`}
        actions={
          <Button size="sm" onClick={() => setShowBuilder((open) => !open)}>
            {showBuilder ? "Cancel" : "Build from JSON"}
          </Button>
        }
      >
        {showBuilder && (
          <div style={{ marginBottom: "var(--space-4)" }}>
            <Field
              label="Scenario definition"
              error={jsonError}
              hint="Edge types: CAN_ASSUME, CAN_ESCALATE (with method_id), HAS_ACCESS. Every relationship endpoint must name a declared node."
            >
              <textarea
                className={`textarea${jsonError ? " input-error" : ""}`}
                value={jsonText}
                onChange={(event) => {
                  setJsonText(event.target.value);
                  setJsonError(null);
                }}
                placeholder={SAMPLE_JSON}
                spellCheck={false}
              />
            </Field>
            <Button
              variant="primary"
              onClick={handleBuild}
              loading={busy === "build"}
              disabled={!jsonText.trim()}
            >
              Build scenario
            </Button>
          </div>
        )}

        {scenarios.length === 0 ? (
          <EmptyState icon="◇" title="No scenarios yet">
            Load a sample above or run a collection to populate the graph.
          </EmptyState>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th className="num">Nodes</th>
                  <th className="num">Relationships</th>
                  <th style={{ width: 160 }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {scenarios.map((scenario) => (
                  <tr key={scenario.name} className={selected === scenario.name ? "row-active" : ""}>
                    <td>
                      <span className="mono">{scenario.name}</span>
                      {selected === scenario.name && (
                        <span className="badge badge-accent" style={{ marginLeft: 8 }}>
                          active
                        </span>
                      )}
                    </td>
                    <td className="num">{scenario.nodes}</td>
                    <td className="num">{scenario.relationships}</td>
                    <td>
                      <div className="flex gap-2">
                        <Button
                          size="sm"
                          onClick={() =>
                            setSelected(selected === scenario.name ? "" : scenario.name)
                          }
                        >
                          {selected === scenario.name ? "Deselect" : "Select"}
                        </Button>
                        <Button
                          size="sm"
                          variant="danger"
                          onClick={() => handleDelete(scenario.name)}
                          loading={busy === `delete-${scenario.name}`}
                        >
                          Delete
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </>
  );
}
