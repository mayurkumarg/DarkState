/**
 * Dashboard — the security posture of an environment at a glance.
 *
 * Answers three questions in order: how are we doing, what should we fix first,
 * and is it getting better? Everything below the fold is supporting detail.
 */

import { useState } from "react";
import { useNavigate } from "react-router-dom";

import { CategoryBars, PostureGauge, SeverityBar, TrendChart } from "../components/charts";
import { useToast } from "../components/Toast";
import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorState,
  Loading,
  PageHeader,
  StatCard,
} from "../components/ui";
import { useAuth } from "../context/AuthContext";
import { useScenario } from "../context/ScenarioContext";
import * as api from "../lib/api";
import { errorMessage, pluralise } from "../lib/format";
import { useAsync } from "../lib/useAsync";

function Onboarding({ onLoadSample, onCollect, busy }) {
  const samples = useAsync(() => api.listSamples(), []);

  return (
    <Card>
      <EmptyState icon="◇" title="Start by loading an environment">
        DarkState analyses an AWS account's IAM configuration as a graph. Load the bundled
        LocalStack lab to see it working, or collect from a connected account.
      </EmptyState>

      <div className="onboarding-actions">
        <Button variant="primary" onClick={onCollect} loading={busy === "collect"}>
          Collect from LocalStack
        </Button>

        {(samples.data?.samples || []).map((sample) => (
          <Button
            key={sample.id}
            onClick={() => onLoadSample(sample)}
            loading={busy === `sample-${sample.id}`}
          >
            Load {sample.scenario_name}
          </Button>
        ))}
      </div>
    </Card>
  );
}

export default function Dashboard() {
  const { selected, setSelected, reload: reloadScenarios } = useScenario();
  const { user } = useAuth();
  const navigate = useNavigate();
  const toast = useToast();

  const [busy, setBusy] = useState(null);

  const posture = useAsync(() => (selected ? api.getPosture(selected) : null), [selected]);
  const trend = useAsync(() => (selected ? api.getPostureTrend(selected) : null), [selected]);

  const run = async (key, work, describe) => {
    setBusy(key);
    try {
      const result = await work();
      toast.success(describe(result));
      await reloadScenarios();
      posture.reload();
      return result;
    } catch (error) {
      toast.error(errorMessage(error));
      return null;
    } finally {
      setBusy(null);
    }
  };

  const collect = () =>
    run(
      "collect",
      () => api.collectCloud(),
      (result) => {
        setSelected(result.scenario_name);
        return `Collected ${result.users} users and ${result.roles} roles into "${result.scenario_name}".`;
      }
    );

  const loadSample = (sample) =>
    run(
      `sample-${sample.id}`,
      () => api.loadSample(sample.id),
      (result) => {
        setSelected(result.scenario_name);
        return `Loaded "${result.scenario_name}" — ${result.nodes} nodes.`;
      }
    );

  const snapshot = () =>
    run(
      "snapshot",
      () => api.captureSnapshot(selected),
      (result) => {
        trend.reload();
        return `Snapshot captured at ${result.score}/100 (grade ${result.grade}).`;
      }
    );

  if (!selected) {
    return (
      <>
        <PageHeader
          title="Security overview"
          description="Load an environment to begin analysis."
        />
        <Onboarding onLoadSample={loadSample} onCollect={collect} busy={busy} />
      </>
    );
  }

  const data = posture.data;

  return (
    <>
      <PageHeader
        title="Security overview"
        description={`Posture assessment for ${selected}.`}
        actions={
          <>
            <Button size="sm" onClick={snapshot} loading={busy === "snapshot"}>
              Capture snapshot
            </Button>
            <Button size="sm" onClick={() => navigate("/reports")}>
              Export report
            </Button>
            <Button
              size="sm"
              variant="primary"
              onClick={collect}
              loading={busy === "collect"}
            >
              Rescan {user?.aws_configured ? "AWS" : "LocalStack"}
            </Button>
          </>
        }
      />

      {posture.error && <ErrorState error={posture.error} onRetry={posture.reload} />}
      {posture.loading && <Loading label="Assessing security posture..." />}

      {data && !posture.loading && (
        <>
          {/* ── Headline ── */}
          <Card className="posture-hero">
            <PostureGauge
              score={data.posture.score}
              grade={data.posture.grade}
              label={data.posture.grade_label}
            />

            <div className="posture-hero-body">
              <h3 className="posture-headline">{data.posture.headline}</h3>

              <SeverityBar
                counts={data.summary.by_severity}
                total={data.summary.total}
                onSelect={(level) => navigate(`/findings?severity=${level}`)}
              />

              <div className="posture-hero-actions">
                <Button size="sm" onClick={() => navigate("/findings")}>
                  View all {pluralise(data.summary.total, "finding")}
                </Button>
                <Button size="sm" onClick={() => navigate("/compliance")}>
                  Compliance
                </Button>
              </div>
            </div>
          </Card>

          {/* ── Environment ── */}
          <div className="stat-grid">
            <StatCard
              label="Identities"
              value={(data.posture.graph.users || 0) + (data.posture.graph.roles || 0)}
              hint={`${data.posture.graph.users || 0} users · ${data.posture.graph.roles || 0} roles`}
            />
            <StatCard label="Resources" value={data.posture.graph.resources || 0} tone="low" />
            <StatCard
              label="Escalation paths"
              value={data.posture.graph.can_escalate_edges || 0}
              tone={data.posture.graph.can_escalate_edges ? "critical" : "low"}
              hint="privilege boundary bypasses"
            />
            <StatCard
              label="Critical & reachable"
              value={data.posture.critical_reachable}
              tone={data.posture.critical_reachable ? "critical" : "low"}
              hint="severe and exploitable today"
            />
            <StatCard
              label="Affected entities"
              value={data.summary.affected_entities}
              tone="high"
            />
          </div>

          <div className="grid-2">
            {/* ── Priorities ── */}
            <Card
              title="Fix these first"
              subtitle="Ranked by severity and how reachable each identity is"
              actions={
                <Button size="sm" onClick={() => navigate("/findings")}>
                  All findings
                </Button>
              }
            >
              {data.top_risks.length === 0 ? (
                <EmptyState icon="✓" title="Nothing to fix">
                  No findings were detected in this environment.
                </EmptyState>
              ) : (
                <ol className="priority-list">
                  {data.top_risks.map((finding) => (
                    <li key={`${finding.rule_id}-${finding.entity}`}>
                      <button
                        className="priority-item"
                        onClick={() =>
                          navigate(`/findings?entity=${encodeURIComponent(finding.entity)}`)
                        }
                      >
                        <span className="finding-band">{finding.priority_band}</span>
                        <span className="priority-body">
                          <span className="priority-title">{finding.title}</span>
                          <span className="priority-sub">
                            reachable by {pluralise(finding.reachable_by, "identity", "identities")}
                            {finding.on_attack_path ? " · on an attack path" : ""}
                          </span>
                        </span>
                        <Badge level={finding.severity} />
                      </button>
                    </li>
                  ))}
                </ol>
              )}
            </Card>

            {/* ── Categories ── */}
            <Card title="Posture by category" subtitle="Weakest area first">
              <CategoryBars
                categories={data.posture.categories}
                onSelect={(category) =>
                  navigate(`/findings?category=${encodeURIComponent(category)}`)
                }
              />
            </Card>
          </div>

          {/* ── Trend ── */}
          <Card
            title="Posture over time"
            subtitle={trend.data?.message || "Capture snapshots to track progress"}
            actions={
              <Button size="sm" onClick={snapshot} loading={busy === "snapshot"}>
                Capture snapshot
              </Button>
            }
          >
            <TrendChart points={trend.data?.points || []} />
          </Card>

          {data.collection_metadata?.unavailable?.length > 0 && (
            <Card className="card-compact">
              <p className="text-sm text-muted" style={{ margin: 0 }}>
                Some checks could not run against this source:{" "}
                {data.collection_metadata.unavailable.join(", ")}. LocalStack implements part of
                the IAM API, so credential and password-policy findings may be incomplete here —
                they run fully against a real AWS account.
              </p>
            </Card>
          )}
        </>
      )}
    </>
  );
}
