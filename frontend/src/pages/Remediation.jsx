/**
 * Remediation — the minimum cut (cheapest complete fix) alongside the Pareto
 * frontier (best-value single changes when a complete fix cannot ship yet).
 */

import { useState } from "react";

import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorState,
  Loading,
  NoScenario,
  PageHeader,
  StatCard,
  Tags,
} from "../components/ui";
import { useScenario } from "../context/ScenarioContext";
import * as api from "../lib/api";
import { copyToClipboard, pluralise } from "../lib/format";
import { useAsync } from "../lib/useAsync";

function FixCommand({ command }) {
  const [copied, setCopied] = useState(false);

  return (
    <div>
      <div className="fix-command">{command}</div>
      <button
        className="btn btn-ghost btn-sm"
        style={{ paddingLeft: 0 }}
        onClick={async () => {
          if (await copyToClipboard(command)) {
            setCopied(true);
            setTimeout(() => setCopied(false), 1800);
          }
        }}
      >
        {copied ? "Copied" : "Copy command"}
      </button>
    </div>
  );
}

function CutEntry({ entry, index }) {
  const isEscalation = entry.relationship === "CAN_ESCALATE";

  return (
    <div className="path-card" data-severity={entry.severity || (isEscalation ? "HIGH" : "MEDIUM")}>
      <div className="path-head">
        <div className="path-chain">
          <span className="step-index">{index + 1}.</span>
          <span className="path-node is-role">{entry.from}</span>
          <span className={`path-arrow${isEscalation ? " is-escalation" : ""}`}>
            {isEscalation ? "⇛" : "→"}
          </span>
          <span className="path-node is-role">{entry.to}</span>
        </div>
        <div className="flex gap-2 items-center">
          {entry.severity && <Badge level={entry.severity} />}
          <span className="badge badge-neutral">cost {entry.cut_cost}</span>
        </div>
      </div>

      <div className="text-sm text-secondary">
        {isEscalation
          ? `Revoke the permissions enabling ${entry.method_name}.`
          : `Remove ${entry.from} from the trust policy of ${entry.to}.`}
      </div>

      {isEscalation && entry.permissions?.length > 0 && (
        <div style={{ marginTop: 8 }}>
          <Tags items={entry.permissions} max={6} />
        </div>
      )}

      <FixCommand command={entry.aws_fix} />
    </div>
  );
}

function ParetoStrategy({ name, option, description }) {
  if (!option) return null;

  return (
    <div className="card card-compact" style={{ marginBottom: 0, background: "var(--surface-sunken)" }}>
      <div className="flex items-center justify-between" style={{ marginBottom: 6 }}>
        <strong style={{ textTransform: "capitalize" }}>{name}</strong>
        <span className="badge badge-accent">{option.risk_reduction}% risk cut</span>
      </div>
      <p className="text-sm text-secondary" style={{ margin: "0 0 10px" }}>
        {description}
      </p>
      <div className="path-chain" style={{ marginBottom: 8 }}>
        <span className="path-node is-role">{option.from}</span>
        <span className={`path-arrow${option.edge_type === "CAN_ESCALATE" ? " is-escalation" : ""}`}>
          {option.edge_type === "CAN_ESCALATE" ? "⇛" : "→"}
        </span>
        <span className="path-node is-role">{option.to}</span>
      </div>
      <div className="text-sm text-secondary">
        Severs {pluralise(option.users_severed, "user")} · disruption cost {option.disruption_cost}
      </div>
    </div>
  );
}

export default function Remediation() {
  const { selected } = useScenario();
  const [target, setTarget] = useState("AdminRole");
  const [applied, setApplied] = useState("AdminRole");

  const cut = useAsync(
    () => (selected && applied ? api.getMinimumCut(applied, selected) : null),
    [selected, applied]
  );

  const pareto = useAsync(
    () => (selected && applied ? api.getParetoRemediation(applied, selected) : null),
    [selected, applied]
  );

  const graph = useAsync(() => (selected ? api.getGraph(selected, 400) : null), [selected]);
  const roles = (graph.data?.nodes || []).filter((node) => node.type === "Role").map((n) => n.id);

  if (!selected) {
    return (
      <>
        <PageHeader title="Remediation" description="The cheapest way to close every attack path." />
        <NoScenario />
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="Remediation"
        description="The minimum cut is the provably cheapest set of IAM changes that severs every user from a target role. The Pareto frontier ranks individual changes when a complete fix cannot ship at once."
      />

      <Card>
        <form
          onSubmit={(event) => {
            event.preventDefault();
            setApplied(target.trim());
          }}
        >
          <div className="input-row">
            <div className="field" style={{ marginBottom: 0, flex: 1, minWidth: 220 }}>
              <label className="label">Role to protect</label>
              <input
                className="input"
                list="remediation-roles"
                value={target}
                onChange={(event) => setTarget(event.target.value)}
                required
              />
              <datalist id="remediation-roles">
                {roles.map((name) => (
                  <option key={name} value={name} />
                ))}
              </datalist>
            </div>
            <Button variant="primary" type="submit" loading={cut.loading}>
              Compute
            </Button>
          </div>
        </form>
      </Card>

      {cut.error && <ErrorState error={cut.error} onRetry={cut.reload} />}
      {cut.loading && <Loading label="Solving the minimum cut..." />}

      {cut.data && !cut.loading && (
        <>
          <div className="stat-grid">
            <StatCard
              label="Exposed users"
              value={cut.data.total_attack_paths}
              tone={cut.data.total_attack_paths > 0 ? "critical" : "low"}
            />
            <StatCard label="Changes required" value={cut.data.cut_size} />
            <StatCard label="Remediation cost" value={cut.data.min_cut_cost} tone="medium" />
            <StatCard
              label="Permission revocations"
              value={cut.data.escalation_cuts.length}
              tone="low"
              hint="cheapest fixes"
            />
            <StatCard
              label="Trust policy edits"
              value={cut.data.assume_cuts.length}
              tone="high"
              hint="need coordination"
            />
          </div>

          <Card title="Minimum cut" subtitle={cut.data.explanation}>
            {cut.data.minimum_cut.length === 0 ? (
              <EmptyState icon="✓" title="Nothing to cut">
                {cut.data.explanation}
              </EmptyState>
            ) : (
              cut.data.minimum_cut.map((entry, index) => (
                <CutEntry key={`${entry.from}-${entry.to}`} entry={entry} index={index} />
              ))
            )}
          </Card>
        </>
      )}

      {pareto.data?.pareto_frontier_size > 0 && (
        <Card
          title="Best-value single changes"
          subtitle={pareto.data.message}
        >
          <div className="grid-3" style={{ marginBottom: "var(--space-4)" }}>
            <ParetoStrategy
              name="aggressive"
              option={pareto.data.strategies.aggressive}
              description="Removes the most risk, accepting more operational disruption."
            />
            <ParetoStrategy
              name="balanced"
              option={pareto.data.strategies.balanced}
              description="Best security return per unit of disruption."
            />
            <ParetoStrategy
              name="conservative"
              option={pareto.data.strategies.conservative}
              description="Least disruptive change that still reduces risk."
            />
          </div>

          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Change</th>
                  <th>Type</th>
                  <th className="num">Risk reduction</th>
                  <th className="num">Users severed</th>
                  <th className="num">Disruption</th>
                </tr>
              </thead>
              <tbody>
                {pareto.data.pareto_frontier.map((option) => (
                  <tr key={`${option.from}-${option.to}`}>
                    <td className="mono text-sm">
                      {option.from} → {option.to}
                    </td>
                    <td>
                      <span className="badge badge-neutral">
                        {option.edge_type === "CAN_ESCALATE" ? "permission" : "trust policy"}
                      </span>
                    </td>
                    <td className="num">{option.risk_reduction}%</td>
                    <td className="num">{option.users_severed}</td>
                    <td className="num">{option.disruption_cost}</td>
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
