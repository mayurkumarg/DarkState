/** Attack Paths — how a given identity reaches privilege, hop by hop. */

import { useState } from "react";

import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorState,
  Field,
  Loading,
  NoScenario,
  PageHeader,
  StatCard,
  Tags,
} from "../components/ui";
import { useScenario } from "../context/ScenarioContext";
import * as api from "../lib/api";
import { pluralise } from "../lib/format";
import { useAsync } from "../lib/useAsync";

function PathChain({ path, types }) {
  return (
    <div className="path-chain">
      {path.map((node, index) => (
        <span key={`${node}-${index}`} style={{ display: "contents" }}>
          {index > 0 && (
            <span
              className={`path-arrow${types[index - 1] === "CAN_ESCALATE" ? " is-escalation" : ""}`}
              title={types[index - 1] === "CAN_ESCALATE" ? "privilege escalation" : "role assumption"}
            >
              {types[index - 1] === "CAN_ESCALATE" ? "⇛" : "→"}
            </span>
          )}
          <span className={`path-node${index === 0 ? " is-user" : " is-role"}`}>{node}</span>
        </span>
      ))}
    </div>
  );
}

function PathCard({ path }) {
  const [expanded, setExpanded] = useState(false);
  const stepTypes = path.steps.map((step) => step.type);

  return (
    <article className="path-card" data-severity={path.risk}>
      <div className="path-head">
        <PathChain path={path.path} types={stepTypes} />
        <div className="flex gap-2 items-center">
          <Badge level={path.risk} />
          <span className="text-xs text-muted">
            {pluralise(path.hops, "hop")} · effort {path.effort_score}
          </span>
        </div>
      </div>

      {path.uses_escalation && (
        <div className="text-sm text-secondary">
          Uses{" "}
          {path.steps
            .filter((step) => step.type === "CAN_ESCALATE")
            .map((step) => step.method_name)
            .join(", ")}
          .
        </div>
      )}

      <button
        className="btn btn-ghost btn-sm"
        style={{ paddingLeft: 0, marginTop: 4 }}
        onClick={() => setExpanded((open) => !open)}
        aria-expanded={expanded}
      >
        {expanded ? "Hide steps" : `Show all ${path.steps.length} steps`}
      </button>

      {expanded && (
        <div className="path-steps">
          {path.steps.map((step, index) => (
            <div className="step" key={`${step.from}-${step.to}-${index}`}>
              <span className="step-index">{index + 1}.</span>
              <div style={{ flex: 1 }}>
                <div>{step.explanation}</div>
                {step.type === "CAN_ESCALATE" && (
                  <div className="flex gap-2 items-center wrap" style={{ marginTop: 6 }}>
                    <Badge level={step.severity} />
                    <Tags items={step.permissions} max={4} />
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </article>
  );
}

export default function AttackPaths() {
  const { selected } = useScenario();

  const [username, setUsername] = useState("");
  const [target, setTarget] = useState("");
  const [page, setPage] = useState(1);
  const [submitted, setSubmitted] = useState(null);

  const { data, error, loading, reload } = useAsync(
    () =>
      submitted && selected
        ? api.getAttackPaths(submitted.username, selected, {
            target: submitted.target || undefined,
            page,
            pageSize: 10,
          })
        : null,
    [submitted, selected, page]
  );

  // Identity list for the picker, so the user does not have to guess names.
  const identities = useAsync(
    () => (selected ? api.getGraph(selected, 400) : null),
    [selected]
  );

  const users = (identities.data?.nodes || [])
    .filter((node) => node.type === "User")
    .map((node) => node.id);

  const roles = (identities.data?.nodes || [])
    .filter((node) => node.type === "Role")
    .map((node) => node.id);

  const handleAnalyse = (event) => {
    event.preventDefault();
    if (!username.trim()) return;
    setPage(1);
    setSubmitted({ username: username.trim(), target: target.trim() });
  };

  if (!selected) {
    return (
      <>
        <PageHeader title="Attack Paths" description="Trace how an identity reaches privileged roles." />
        <NoScenario />
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="Attack Paths"
        description="Every route from a starting identity to the roles it can reach, ranked by how much effort the attacker needs rather than raw hop count."
      />

      <Card>
        <form onSubmit={handleAnalyse}>
          <div className="input-row">
            <Field label="Starting identity">
              <input
                className="input"
                list="identity-options"
                value={username}
                onChange={(event) => setUsername(event.target.value)}
                placeholder="DevUser"
                required
              />
              <datalist id="identity-options">
                {users.map((name) => (
                  <option key={name} value={name} />
                ))}
              </datalist>
            </Field>

            <Field label="Target role (optional)">
              <input
                className="input"
                list="role-options"
                value={target}
                onChange={(event) => setTarget(event.target.value)}
                placeholder="any reachable role"
              />
              <datalist id="role-options">
                {roles.map((name) => (
                  <option key={name} value={name} />
                ))}
              </datalist>
            </Field>

            <Button variant="primary" type="submit" loading={loading}>
              Find paths
            </Button>
          </div>
        </form>

        {users.length > 0 && !submitted && (
          <div className="flex gap-2 wrap" style={{ marginTop: 12 }}>
            <span className="text-sm text-muted">Users in this scenario:</span>
            {users.slice(0, 8).map((name) => (
              <button
                key={name}
                className="tag"
                style={{ cursor: "pointer" }}
                onClick={() => {
                  setUsername(name);
                  setPage(1);
                  setSubmitted({ username: name, target: "" });
                }}
              >
                {name}
              </button>
            ))}
          </div>
        )}
      </Card>

      {error && <ErrorState error={error} onRetry={reload} />}
      {loading && <Loading label="Searching for attack paths..." />}

      {data && !loading && (
        <>
          <div className="stat-grid">
            <StatCard label="Paths found" value={data.total_paths} />
            <StatCard
              label="Highest risk"
              value={data.risk_level}
              tone={data.risk_level === "CRITICAL" ? "critical" : data.risk_level === "HIGH" ? "high" : "low"}
            />
            <StatCard
              label="Using escalation"
              value={data.escalation_paths}
              tone={data.escalation_paths > 0 ? "critical" : "low"}
              hint="paths that abuse an IAM permission"
            />
          </div>

          {data.paths.length === 0 ? (
            <EmptyState icon="✓" title="No attack paths found">
              {data.message || `${data.username} cannot reach any other identity in this scenario.`}
            </EmptyState>
          ) : (
            <Card
              title={`Paths from ${data.username}`}
              subtitle="Ordered by attacker effort — the first is the most likely route"
            >
              {data.paths.map((path) => (
                <PathCard key={`${path.target}-${path.hops}`} path={path} />
              ))}

              {data.total_pages > 1 && (
                <div className="flex items-center gap-3" style={{ marginTop: 16 }}>
                  <Button size="sm" disabled={page <= 1} onClick={() => setPage(page - 1)}>
                    Previous
                  </Button>
                  <span className="text-sm text-secondary">
                    Page {data.page} of {data.total_pages}
                  </span>
                  <Button
                    size="sm"
                    disabled={page >= data.total_pages}
                    onClick={() => setPage(page + 1)}
                  >
                    Next
                  </Button>
                </div>
              )}
            </Card>
          )}
        </>
      )}
    </>
  );
}
