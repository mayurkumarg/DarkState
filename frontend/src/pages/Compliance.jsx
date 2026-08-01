/**
 * Compliance — control-by-control status against CIS and NIST.
 *
 * Three states are shown, never two. A control no detection covers is marked
 * "not assessed" rather than folded into the pass count, and coverage is stated
 * next to the pass rate. Reporting an untested control as compliant is the most
 * damaging thing this view could do: it tells a team they are covered where
 * nothing has been checked.
 */

import { useState } from "react";

import { ComplianceRing } from "../components/charts";
import {
  Badge,
  Card,
  ErrorState,
  Loading,
  NoScenario,
  PageHeader,
  Tags,
} from "../components/ui";
import { useScenario } from "../context/ScenarioContext";
import * as api from "../lib/api";
import { useAsync } from "../lib/useAsync";

const STATUS_LABEL = {
  fail: "Fail",
  pass: "Pass",
  not_assessed: "Not assessed",
};

function ControlRow({ control, expanded, onToggle }) {
  const hasDetail = control.status === "fail" && control.affected_entities.length > 0;

  return (
    <>
      <tr
        className={`control-row status-${control.status}${hasDetail ? " is-clickable" : ""}`}
        onClick={hasDetail ? onToggle : undefined}
      >
        <td className="mono">{control.control}</td>
        <td>
          <div>{control.title}</div>
          <div className="text-sm text-muted">{control.description}</div>
        </td>
        <td>
          <span className={`status-pill status-${control.status}`}>
            {STATUS_LABEL[control.status]}
          </span>
        </td>
        <td className="num">
          {control.status === "not_assessed" ? "—" : control.finding_count}
        </td>
        <td>
          {control.worst_severity ? <Badge level={control.worst_severity} /> : <span className="text-muted">—</span>}
        </td>
      </tr>

      {expanded && hasDetail && (
        <tr className="control-detail">
          <td />
          <td colSpan={4}>
            <div className="text-sm text-secondary" style={{ marginBottom: 6 }}>
              Affected entities
            </div>
            <Tags items={control.affected_entities} max={12} />
          </td>
        </tr>
      )}
    </>
  );
}

function FrameworkSection({ framework }) {
  const [showAll, setShowAll] = useState(false);
  const [expanded, setExpanded] = useState(null);

  const visible = showAll
    ? framework.controls
    : framework.controls.filter((control) => control.status !== "not_assessed");

  return (
    <Card
      title={framework.framework}
      subtitle={
        `${framework.compliance_rate}% of assessed controls passing · ` +
        `${framework.coverage_rate}% of the framework is covered by a detection ` +
        `(${framework.assessed_controls} of ${framework.total_controls})`
      }
      actions={
        <button className="btn btn-ghost btn-sm" onClick={() => setShowAll((value) => !value)}>
          {showAll ? "Hide not-assessed" : `Show all ${framework.total_controls}`}
        </button>
      }
    >
      <div className="compliance-summary">
        <ComplianceRing rate={framework.compliance_rate} label={framework.framework} size={72} />
        <div className="compliance-counts">
          <div>
            <strong className="stat-critical">{framework.failed_controls}</strong>
            <span>failing</span>
          </div>
          <div>
            <strong className="stat-low">{framework.passed_controls}</strong>
            <span>passing</span>
          </div>
          <div>
            <strong className="text-muted">{framework.not_assessed_controls}</strong>
            <span>not assessed</span>
          </div>
        </div>
      </div>

      {framework.not_assessed_controls > 0 && !showAll && (
        <p className="text-sm text-muted" style={{ marginBottom: 12 }}>
          {framework.not_assessed_controls} control
          {framework.not_assessed_controls === 1 ? " is" : "s are"} hidden because no detection
          covers {framework.not_assessed_controls === 1 ? "it" : "them"} yet. These are neither
          passing nor failing — they have not been tested.
        </p>
      )}

      <div className="table-wrap">
        <table className="table">
          <thead>
            <tr>
              <th style={{ width: 90 }}>Control</th>
              <th>Requirement</th>
              <th style={{ width: 120 }}>Status</th>
              <th className="num" style={{ width: 90 }}>
                Findings
              </th>
              <th style={{ width: 110 }}>Worst</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((control) => (
              <ControlRow
                key={control.id}
                control={control}
                expanded={expanded === control.id}
                onToggle={() => setExpanded(expanded === control.id ? null : control.id)}
              />
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

export default function Compliance() {
  const { selected } = useScenario();

  const { data, error, loading, reload } = useAsync(
    () => (selected ? api.getCompliance(selected) : null),
    [selected]
  );

  if (!selected) {
    return (
      <>
        <PageHeader title="Compliance" description="Control status against CIS and NIST." />
        <NoScenario />
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="Compliance"
        description="Control-by-control status against the frameworks organisations are audited on. A control is only marked passing when a detection actually tested it."
      />

      {error && <ErrorState error={error} onRetry={reload} />}
      {loading && <Loading label="Evaluating compliance controls..." />}

      {data &&
        !loading &&
        data.frameworks.map((framework) => (
          <FrameworkSection key={framework.framework} framework={framework} />
        ))}

      {data && !loading && (
        <Card className="card-compact">
          <p className="text-sm text-muted" style={{ margin: 0 }}>
            Control text is paraphrased for readability. Cite the published wording from CIS or
            NIST in a formal audit. Coverage reflects the detections DarkState implements today —
            it is not a statement that the uncovered controls are met.
          </p>
        </Card>
      )}
    </>
  );
}
