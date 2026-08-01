/**
 * Findings — every detected security problem, ranked by what to fix first.
 *
 * Each finding explains itself: what is wrong, why it matters, how exposed the
 * affected identity is, which compliance controls it fails, and what to run to
 * fix it. Someone who is not a cloud security specialist should be able to read
 * one of these and act on it.
 */

import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";

import { ExposureMeter, SeverityBar } from "../components/charts";
import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorState,
  Loading,
  NoScenario,
  PageHeader,
  Tags,
} from "../components/ui";
import { useToast } from "../components/Toast";
import { useScenario } from "../context/ScenarioContext";
import * as api from "../lib/api";
import { copyToClipboard, pluralise } from "../lib/format";
import { useAsync } from "../lib/useAsync";

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

const BAND_HELP = {
  P1: "Fix now — severe and widely reachable",
  P2: "Fix this sprint",
  P3: "Schedule",
  P4: "Track",
};

function FindingCard({ finding, expanded, onToggle }) {
  const toast = useToast();

  const copyCommand = async () => {
    if (await copyToClipboard(finding.remediation_command)) {
      toast.success("Remediation command copied");
    } else {
      toast.error("Could not copy to the clipboard");
    }
  };

  return (
    <article className="finding-card" data-severity={finding.severity}>
      <button
        className="finding-head"
        onClick={onToggle}
        aria-expanded={expanded}
        aria-controls={`finding-${finding.rule_id}-${finding.entity}`}
      >
        <span className="finding-band" title={BAND_HELP[finding.priority_band]}>
          {finding.priority_band}
        </span>

        <span className="finding-headline">
          <span className="finding-title">{finding.title}</span>
          <span className="finding-sub">{finding.summary}</span>
        </span>

        <span className="finding-meta">
          <Badge level={finding.severity} />
          <ExposureMeter value={finding.exposure} severity={finding.severity} />
          <span className="finding-chevron" aria-hidden="true">
            {expanded ? "▴" : "▾"}
          </span>
        </span>
      </button>

      {expanded && (
        <div className="finding-body" id={`finding-${finding.rule_id}-${finding.entity}`}>
          <div className="finding-section">
            <h4>Why this matters</h4>
            <p>{finding.rationale}</p>
          </div>

          <div className="finding-grid">
            <div>
              <span className="finding-label">Affected</span>
              <span className="mono">{finding.entity}</span>
              <span className="text-muted text-sm"> ({finding.entity_type})</span>
            </div>
            <div>
              <span className="finding-label">Reachable by</span>
              {pluralise(finding.reachable_by, "identity", "identities")}
            </div>
            <div>
              <span className="finding-label">Blast radius</span>
              {finding.blast_radius}/100
            </div>
            <div>
              <span className="finding-label">On attack path</span>
              {finding.on_attack_path ? "yes" : "no"}
            </div>
            <div>
              <span className="finding-label">Detection</span>
              <span className="mono text-sm">{finding.rule_id}</span>
            </div>
            <div>
              <span className="finding-label">Category</span>
              {finding.category}
            </div>
          </div>

          {Object.keys(finding.evidence || {}).length > 0 && (
            <div className="finding-section">
              <h4>Evidence</h4>
              <dl className="evidence-list">
                {Object.entries(finding.evidence).map(([key, value]) => (
                  <div key={key}>
                    <dt>{key.replace(/_/g, " ")}</dt>
                    <dd className="mono">
                      {Array.isArray(value) ? value.join(", ") || "—" : String(value)}
                    </dd>
                  </div>
                ))}
              </dl>
            </div>
          )}

          {finding.compliance?.length > 0 && (
            <div className="finding-section">
              <h4>Fails these controls</h4>
              <Tags items={finding.compliance.map((control) => control.reference)} max={8} />
            </div>
          )}

          <div className="finding-section">
            <h4>Remediation</h4>
            <p>{finding.remediation}</p>
            {finding.remediation_command && (
              <>
                <pre className="code">{finding.remediation_command}</pre>
                <Button size="sm" onClick={copyCommand}>
                  Copy command
                </Button>
              </>
            )}
          </div>
        </div>
      )}
    </article>
  );
}

export default function Findings() {
  const { selected } = useScenario();
  const [params, setParams] = useSearchParams();

  const [severity, setSeverity] = useState(() => params.get("severity") || "");
  const [search, setSearch] = useState(() => params.get("entity") || "");
  const [category, setCategory] = useState("");
  const [expanded, setExpanded] = useState(null);

  const filters = useMemo(
    () => ({ severity: severity || undefined, search: search || undefined, category: category || undefined, limit: 200 }),
    [severity, search, category]
  );

  const { data, error, loading, reload } = useAsync(
    () => (selected ? api.getFindings(selected, filters) : null),
    [selected, filters]
  );

  const catalogue = useAsync(() => api.getRuleCatalogue(), []);

  // Keep the URL in step so a filtered view can be shared or bookmarked.
  useEffect(() => {
    const next = new URLSearchParams();
    if (severity) next.set("severity", severity);
    if (search) next.set("entity", search);
    setParams(next, { replace: true });
  }, [severity, search, setParams]);

  if (!selected) {
    return (
      <>
        <PageHeader title="Findings" description="Every detected security problem." />
        <NoScenario />
      </>
    );
  }

  const summary = data?.summary;

  return (
    <>
      <PageHeader
        title="Findings"
        description="Security problems detected across this environment, ranked by remediation priority — severity combined with how reachable the affected identity actually is."
        actions={
          <Button size="sm" onClick={reload} loading={loading}>
            Rescan
          </Button>
        }
      />

      {error && <ErrorState error={error} onRetry={reload} />}

      {summary && (
        <Card>
          <div className="flex items-center justify-between wrap gap-4" style={{ marginBottom: 14 }}>
            <div>
              <div style={{ fontSize: "var(--text-xl)", fontWeight: 700 }}>
                {summary.total} {summary.total === 1 ? "finding" : "findings"}
              </div>
              <div className="text-sm text-secondary">
                across {pluralise(summary.affected_entities, "entity", "entities")}
              </div>
            </div>

            <div className="flex gap-2 wrap">
              {Object.entries(summary.by_priority_band).map(([band, count]) => (
                <div key={band} className="band-chip" title={BAND_HELP[band]}>
                  <strong>{band}</strong>
                  <span>{count}</span>
                </div>
              ))}
            </div>
          </div>

          <SeverityBar
            counts={summary.by_severity}
            total={summary.total}
            onSelect={(level) => setSeverity(severity === level ? "" : level)}
          />
        </Card>
      )}

      <Card>
        <div className="input-row">
          <div className="field" style={{ marginBottom: 0, flex: 2, minWidth: 200 }}>
            <label className="label" htmlFor="finding-search">
              Search
            </label>
            <input
              id="finding-search"
              className="input"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Identity, rule, or title"
            />
          </div>

          <div className="field" style={{ marginBottom: 0, minWidth: 150 }}>
            <label className="label" htmlFor="finding-severity">
              Severity
            </label>
            <select
              id="finding-severity"
              className="select"
              value={severity}
              onChange={(event) => setSeverity(event.target.value)}
            >
              <option value="">All</option>
              {SEVERITIES.map((level) => (
                <option key={level} value={level}>
                  {level}
                </option>
              ))}
            </select>
          </div>

          <div className="field" style={{ marginBottom: 0, minWidth: 190 }}>
            <label className="label" htmlFor="finding-category">
              Category
            </label>
            <select
              id="finding-category"
              className="select"
              value={category}
              onChange={(event) => setCategory(event.target.value)}
            >
              <option value="">All</option>
              {(catalogue.data?.categories || []).map((name) => (
                <option key={name} value={name}>
                  {name}
                </option>
              ))}
            </select>
          </div>

          {(severity || search || category) && (
            <Button
              size="sm"
              onClick={() => {
                setSeverity("");
                setSearch("");
                setCategory("");
              }}
            >
              Clear
            </Button>
          )}
        </div>
      </Card>

      {loading && <Loading label="Evaluating detection rules..." />}

      {data && !loading && (
        <>
          {data.findings.length === 0 ? (
            <EmptyState
              icon={data.unfiltered_total === 0 ? "✓" : "⌕"}
              title={
                data.unfiltered_total === 0
                  ? "No findings in this environment"
                  : "No findings match these filters"
              }
            >
              {data.unfiltered_total === 0
                ? `All ${catalogue.data?.total ?? ""} detection rules ran and found nothing to report. Collect fresh IAM state to re-check.`
                : `${data.unfiltered_total} findings exist — adjust or clear the filters to see them.`}
            </EmptyState>
          ) : (
            <Card
              title={`${data.total} shown`}
              subtitle={
                data.total !== data.unfiltered_total
                  ? `filtered from ${data.unfiltered_total}`
                  : "highest priority first"
              }
            >
              {data.findings.map((finding) => {
                const key = `${finding.rule_id}-${finding.entity}`;
                return (
                  <FindingCard
                    key={key}
                    finding={finding}
                    expanded={expanded === key}
                    onToggle={() => setExpanded(expanded === key ? null : key)}
                  />
                );
              })}
            </Card>
          )}
        </>
      )}
    </>
  );
}
