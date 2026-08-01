/**
 * Reports — export the assessment for people who will not open the tool.
 *
 * The executive HTML report is the one that matters: it is what gets attached
 * to an email or handed to an auditor, and it has to stand on its own without
 * the reader knowing what a min-cut is.
 */

import { useState } from "react";

import { useToast } from "../components/Toast";
import {
  Button,
  Card,
  ErrorState,
  Field,
  Loading,
  NoScenario,
  PageHeader,
  StatCard,
} from "../components/ui";
import { useScenario } from "../context/ScenarioContext";
import * as api from "../lib/api";
import { errorMessage } from "../lib/format";
import { useAsync } from "../lib/useAsync";

const FORMATS = [
  {
    id: "html",
    name: "Executive report",
    extension: "HTML",
    description:
      "A self-contained report with the posture grade, prioritised findings, and compliance status. Open it and print to PDF — no extra tooling needed.",
    audience: "Leadership, auditors",
  },
  {
    id: "csv",
    name: "Findings export",
    extension: "CSV",
    description:
      "One row per finding with severity, exposure, compliance mapping, and remediation. Import into a ticketing system or spreadsheet.",
    audience: "Engineering, ticketing",
  },
  {
    id: "json",
    name: "Full assessment",
    extension: "JSON",
    description:
      "The complete assessment including every finding, control status, and graph statistic. For pipelines and for diffing two scans.",
    audience: "Automation, CI",
  },
];

export default function Reports() {
  const { selected } = useScenario();
  const toast = useToast();

  const [organisation, setOrganisation] = useState("");
  const [busy, setBusy] = useState(null);

  const posture = useAsync(() => (selected ? api.getPosture(selected) : null), [selected]);
  const snapshots = useAsync(() => (selected ? api.listSnapshots(selected, 10) : null), [selected]);

  const download = async (format) => {
    setBusy(format);
    try {
      const filename = await api.downloadReport(format, selected, organisation);
      toast.success(`Downloaded ${filename}`);
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setBusy(null);
    }
  };

  const preview = () => {
    // Opened in a tab rather than downloaded, so the layout can be checked
    // before it is sent to anyone.
    const url = api.reportUrl("html", selected, organisation);
    window.open(url, "_blank", "noopener");
  };

  if (!selected) {
    return (
      <>
        <PageHeader title="Reports" description="Export the security assessment." />
        <NoScenario />
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="Reports"
        description="Export this environment's assessment for people who will not open the tool — leadership, auditors, or a ticketing pipeline."
      />

      {posture.error && <ErrorState error={posture.error} onRetry={posture.reload} />}
      {posture.loading && <Loading label="Preparing assessment..." />}

      {posture.data && !posture.loading && (
        <>
          <div className="stat-grid">
            <StatCard
              label="Posture grade"
              value={posture.data.posture.grade}
              hint={`${posture.data.posture.score}/100`}
              tone={
                posture.data.posture.score >= 80
                  ? "low"
                  : posture.data.posture.score >= 60
                    ? "medium"
                    : "critical"
              }
            />
            <StatCard label="Findings" value={posture.data.summary.total} />
            <StatCard
              label="Critical"
              value={posture.data.summary.by_severity.CRITICAL || 0}
              tone="critical"
            />
            <StatCard
              label="High"
              value={posture.data.summary.by_severity.HIGH || 0}
              tone="high"
            />
          </div>

          <Card title="Report options">
            <Field
              label="Organisation name"
              hint="Appears on the cover of the executive report. Optional."
            >
              <input
                className="input"
                value={organisation}
                onChange={(event) => setOrganisation(event.target.value)}
                placeholder="Acme Corporation"
                maxLength={120}
              />
            </Field>
          </Card>

          <div className="grid-3">
            {FORMATS.map((format) => (
              <Card key={format.id} className="report-card">
                <div className="report-format">{format.extension}</div>
                <h3 className="card-title">{format.name}</h3>
                <p className="text-sm text-secondary" style={{ flex: 1 }}>
                  {format.description}
                </p>
                <div className="text-xs text-muted" style={{ marginBottom: 12 }}>
                  For: {format.audience}
                </div>

                <div className="flex gap-2 wrap">
                  <Button
                    variant={format.id === "html" ? "primary" : "secondary"}
                    size="sm"
                    onClick={() => download(format.id)}
                    loading={busy === format.id}
                  >
                    Download
                  </Button>
                  {format.id === "html" && (
                    <Button size="sm" onClick={preview}>
                      Preview
                    </Button>
                  )}
                </div>
              </Card>
            ))}
          </div>

          <Card
            title="Snapshot history"
            subtitle="Point-in-time records, used for the posture trend"
          >
            {snapshots.loading ? (
              <Loading label="Loading snapshots..." />
            ) : !snapshots.data?.snapshots?.length ? (
              <p className="text-secondary" style={{ margin: 0 }}>
                No snapshots captured yet. Capture one from the dashboard before and after
                remediating — the difference is the evidence that the work mattered.
              </p>
            ) : (
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Captured</th>
                      <th>Label</th>
                      <th className="num">Score</th>
                      <th>Grade</th>
                      <th className="num">Findings</th>
                      <th className="num">Critical</th>
                    </tr>
                  </thead>
                  <tbody>
                    {snapshots.data.snapshots.map((snapshot) => (
                      <tr key={snapshot.captured_at}>
                        <td className="text-sm">
                          {new Date(snapshot.captured_at).toLocaleString()}
                        </td>
                        <td className="text-sm text-secondary">{snapshot.label || "—"}</td>
                        <td className="num">{snapshot.score}</td>
                        <td>{snapshot.grade}</td>
                        <td className="num">{snapshot.total_findings}</td>
                        <td className="num">{snapshot.by_severity?.CRITICAL || 0}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </>
      )}
    </>
  );
}
