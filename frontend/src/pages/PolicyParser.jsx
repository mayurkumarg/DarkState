/** Policy Parser — paste an IAM policy, see what an attacker could do with it. */

import { useState } from "react";

import {
  Alert,
  Badge,
  Button,
  Card,
  ErrorState,
  Field,
  Loading,
  PageHeader,
  StatCard,
  Tags,
} from "../components/ui";
import * as api from "../lib/api";

const EXAMPLES = {
  escalation: {
    label: "Privilege escalation",
    document: {
      Version: "2012-10-17",
      Statement: [
        {
          Effect: "Allow",
          Action: ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"],
          Resource: "*",
        },
      ],
    },
  },
  passrole: {
    label: "PassRole to compute",
    document: {
      Version: "2012-10-17",
      Statement: [
        { Effect: "Allow", Action: "iam:PassRole", Resource: "arn:aws:iam::*:role/EC2InstanceRole" },
        { Effect: "Allow", Action: ["ec2:RunInstances"], Resource: "*" },
      ],
    },
  },
  admin: {
    label: "Full administrator",
    document: {
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }],
    },
  },
  benign: {
    label: "Read-only (safe)",
    document: {
      Version: "2012-10-17",
      Statement: [
        {
          Effect: "Allow",
          Action: ["s3:GetObject", "s3:ListBucket"],
          Resource: "arn:aws:s3:::reports/*",
        },
      ],
    },
  },
};

export default function PolicyParser() {
  const [text, setText] = useState("");
  const [boundaryText, setBoundaryText] = useState("");
  const [showBoundary, setShowBoundary] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [parseError, setParseError] = useState(null);
  const [loading, setLoading] = useState(false);

  const loadExample = (key) => {
    setText(JSON.stringify(EXAMPLES[key].document, null, 2));
    setParseError(null);
    setResult(null);
    setError(null);
  };

  const handleAnalyse = async (event) => {
    event.preventDefault();

    let document;
    let boundary = null;

    try {
      document = JSON.parse(text);
      if (showBoundary && boundaryText.trim()) boundary = JSON.parse(boundaryText);
      setParseError(null);
    } catch (err) {
      setParseError(`Invalid JSON: ${err.message}`);
      return;
    }

    setLoading(true);
    setError(null);
    try {
      setResult(await api.parsePolicy(document, boundary));
    } catch (err) {
      setError(err);
      setResult(null);
    } finally {
      setLoading(false);
    }
  };

  return (
    <>
      <PageHeader
        title="Policy Parser"
        description="Analyse an IAM policy document against 28 known privilege escalation techniques, accounting for explicit Deny, NotAction expansion, and permission boundaries."
      />

      <Card
        title="Policy document"
        actions={
          <div className="flex gap-2 wrap">
            {Object.entries(EXAMPLES).map(([key, example]) => (
              <Button key={key} size="sm" onClick={() => loadExample(key)}>
                {example.label}
              </Button>
            ))}
          </div>
        }
      >
        <form onSubmit={handleAnalyse}>
          <Field error={parseError}>
            <textarea
              className={`textarea${parseError ? " input-error" : ""}`}
              value={text}
              onChange={(event) => {
                setText(event.target.value);
                setParseError(null);
              }}
              placeholder={JSON.stringify(EXAMPLES.escalation.document, null, 2)}
              spellCheck={false}
            />
          </Field>

          {showBoundary && (
            <Field
              label="Permission boundary"
              hint="Effective permissions are the intersection of the policy and its boundary."
            >
              <textarea
                className="textarea"
                style={{ minHeight: 140 }}
                value={boundaryText}
                onChange={(event) => setBoundaryText(event.target.value)}
                placeholder='{"Version": "2012-10-17", "Statement": [...]}'
                spellCheck={false}
              />
            </Field>
          )}

          <div className="flex gap-2 items-center wrap">
            <Button variant="primary" type="submit" loading={loading} disabled={!text.trim()}>
              Analyse policy
            </Button>
            <Button size="sm" onClick={() => setShowBoundary((show) => !show)} type="button">
              {showBoundary ? "Remove boundary" : "Add permission boundary"}
            </Button>
          </div>
        </form>
      </Card>

      {error && <ErrorState error={error} />}
      {loading && <Loading label="Analysing policy..." />}

      {result && !loading && (
        <>
          <div className="stat-grid">
            <StatCard
              label="Risk level"
              value={result.risk_level}
              tone={
                result.risk_level === "CRITICAL"
                  ? "critical"
                  : result.risk_level === "HIGH"
                    ? "high"
                    : "low"
              }
            />
            <StatCard label="Statements" value={result.statement_count} />
            <StatCard
              label="Escalation methods"
              value={result.escalation_methods?.length || 0}
              tone={result.escalation_methods?.length ? "critical" : "low"}
            />
            <StatCard
              label="Risky patterns"
              value={result.dangerous_patterns?.length || 0}
              tone={result.dangerous_patterns?.length ? "high" : "low"}
            />
          </div>

          {result.escalation_methods?.length > 0 ? (
            <Card
              title="Privilege escalation detected"
              subtitle="This policy grants permissions that let its holder gain rights it was never intended to have"
            >
              {result.escalation_methods.map((method) => (
                <div
                  key={method.method_id}
                  className="path-card"
                  data-severity={method.severity}
                >
                  <div className="path-head">
                    <strong>{method.name}</strong>
                    <Badge level={method.severity} />
                  </div>
                  {method.description && (
                    <p className="text-sm text-secondary" style={{ margin: "0 0 10px" }}>
                      {method.description}
                    </p>
                  )}
                  <Tags items={method.permissions_found || method.permissions} max={8} />
                </div>
              ))}
            </Card>
          ) : (
            <Alert tone="success" title="No escalation techniques detected">
              This policy does not grant any of the 28 known privilege escalation combinations.
            </Alert>
          )}

          {result.dangerous_patterns?.length > 0 && (
            <Card title="Risky patterns" subtitle="Not escalation on their own, but worth reviewing">
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Pattern</th>
                      <th>Detail</th>
                      <th>Severity</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.dangerous_patterns.map((pattern, index) => (
                      <tr key={index}>
                        <td>{pattern.pattern || pattern.type || "Wildcard"}</td>
                        <td className="mono text-sm">
                          {pattern.detail || pattern.description || pattern.action || "—"}
                        </td>
                        <td>
                          <Badge level={pattern.severity} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          )}

          {result.resource_names?.length > 0 && (
            <Card title="Referenced resources">
              <Tags items={result.resource_names} max={30} />
            </Card>
          )}
        </>
      )}
    </>
  );
}
