/** Blast Radius — what a single compromise would actually cost. */

import { useState } from "react";

import {
  Button,
  Card,
  ErrorState,
  Field,
  Loading,
  Meter,
  NoScenario,
  PageHeader,
  ScoreRing,
  Tags,
} from "../components/ui";
import { useScenario } from "../context/ScenarioContext";
import * as api from "../lib/api";
import { useAsync } from "../lib/useAsync";

const COMPONENTS = [
  {
    key: "breadth_score",
    max: 50,
    label: "Reach",
    tone: "var(--accent)",
    explain: "How many identities are reachable, weighted by their privilege and by how cheap they are to reach.",
  },
  {
    key: "proximity_score",
    max: 40,
    label: "Admin proximity",
    tone: "var(--critical)",
    explain: "How little effort separates this identity from the nearest administrative role.",
  },
  {
    key: "resource_score",
    max: 10,
    label: "Data exposure",
    tone: "var(--low)",
    explain: "Resources reachable through those identities.",
  },
];

export default function BlastRadius() {
  const { selected } = useScenario();
  const [username, setUsername] = useState("");
  const [submitted, setSubmitted] = useState(null);

  const { data, error, loading, reload } = useAsync(
    () => (submitted && selected ? api.getBlastRadius(submitted, selected) : null),
    [submitted, selected]
  );

  const graph = useAsync(() => (selected ? api.getGraph(selected, 400) : null), [selected]);
  const users = (graph.data?.nodes || []).filter((node) => node.type === "User").map((n) => n.id);

  if (!selected) {
    return (
      <>
        <PageHeader title="Blast Radius" description="Measure the cost of a single compromise." />
        <NoScenario />
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="Blast Radius"
        description="If this identity is compromised, how much of the account goes with it? Scored 0-100 across reach, proximity to admin, and data exposure."
      />

      <Card>
        <form
          onSubmit={(event) => {
            event.preventDefault();
            if (username.trim()) setSubmitted(username.trim());
          }}
        >
          <div className="input-row">
            <Field label="Identity">
              <input
                className="input"
                list="blast-identities"
                value={username}
                onChange={(event) => setUsername(event.target.value)}
                placeholder="DevUser"
                required
              />
              <datalist id="blast-identities">
                {users.map((name) => (
                  <option key={name} value={name} />
                ))}
              </datalist>
            </Field>
            <Button variant="primary" type="submit" loading={loading}>
              Analyse
            </Button>
          </div>
        </form>

        {users.length > 0 && !submitted && (
          <div className="flex gap-2 wrap" style={{ marginTop: 12 }}>
            <span className="text-sm text-muted">Try:</span>
            {users.slice(0, 8).map((name) => (
              <button
                key={name}
                className="tag"
                style={{ cursor: "pointer" }}
                onClick={() => {
                  setUsername(name);
                  setSubmitted(name);
                }}
              >
                {name}
              </button>
            ))}
          </div>
        )}
      </Card>

      {error && <ErrorState error={error} onRetry={reload} />}
      {loading && <Loading label="Computing blast radius..." />}

      {data && !loading && (
        <>
          <Card>
            <div className="score-display">
              <ScoreRing score={data.blast_radius_score} level={data.risk_level} />
              <div style={{ flex: 1, minWidth: 280 }}>
                <div style={{ fontSize: "var(--text-lg)", fontWeight: 600, marginBottom: 6 }}>
                  {data.identity}
                  <span
                    className="badge"
                    data-severity={data.risk_level}
                    style={{ marginLeft: 10, verticalAlign: "middle" }}
                  >
                    {data.risk_level}
                  </span>
                </div>
                <p className="text-secondary" style={{ margin: 0 }}>
                  {data.explanation}
                </p>
              </div>
            </div>
          </Card>

          <Card title="Score breakdown" subtitle="How the total is composed">
            {COMPONENTS.map((component) => (
              <div key={component.key} style={{ marginBottom: 14 }}>
                <Meter
                  label={component.label}
                  value={data.score_breakdown[component.key]}
                  max={component.max}
                  tone={component.tone}
                />
                <div className="text-sm text-muted" style={{ marginLeft: 182 }}>
                  {component.explain}
                </div>
              </div>
            ))}
          </Card>

          <div className="grid-2">
            <Card
              title={`Reachable identities (${data.reachable_roles.length})`}
              subtitle={
                data.closest_highpriv_role
                  ? `Nearest privileged role: ${data.closest_highpriv_role} at effort ${data.min_effort_to_highpriv}`
                  : "No administrative identity is reachable"
              }
            >
              <Tags items={data.reachable_roles} max={40} />
            </Card>

            <Card
              title={`Exposed resources (${data.reachable_resources.length})`}
              subtitle="Data reachable through those identities"
            >
              <Tags items={data.reachable_resources} max={40} />
            </Card>
          </div>
        </>
      )}
    </>
  );
}
