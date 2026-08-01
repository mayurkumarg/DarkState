/** Graph View — the IAM privilege graph, rendered with Cytoscape. */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import CytoscapeComponent from "react-cytoscapejs";

import {
  Alert,
  Button,
  Card,
  ErrorState,
  Loading,
  NoScenario,
  PageHeader,
  StatCard,
  Tags,
} from "../components/ui";
import { useScenario } from "../context/ScenarioContext";
import * as api from "../lib/api";
import { useAsync } from "../lib/useAsync";

/**
 * Cytoscape styling.
 *
 * Node colour encodes type, edge colour encodes relationship. Escalation edges
 * are deliberately the only red element on the canvas — they are what the user
 * is looking for, and everything else should recede.
 */
const STYLESHEET = [
  {
    selector: "node",
    style: {
      label: "data(label)",
      color: "#e8eef6",
      "font-size": 9,
      "font-family": "JetBrains Mono, Consolas, monospace",
      "text-valign": "bottom",
      "text-margin-y": 5,
      "text-wrap": "ellipsis",
      "text-max-width": 90,
      width: 22,
      height: 22,
      "border-width": 1.5,
      "border-color": "#0b0f16",
    },
  },
  { selector: 'node[type="User"]', style: { "background-color": "#4a9eff", shape: "ellipse" } },
  { selector: 'node[type="Role"]', style: { "background-color": "#b07cf0", shape: "round-rectangle" } },
  {
    selector: 'node[type="Resource"]',
    style: { "background-color": "#3fcf6d", shape: "round-diamond", width: 18, height: 18 },
  },
  {
    selector: "node.privileged",
    style: { "border-color": "#ff6b63", "border-width": 3, width: 30, height: 30 },
  },
  {
    selector: "node:selected",
    style: { "border-color": "#ffffff", "border-width": 3 },
  },
  {
    selector: "edge",
    style: {
      width: 1.2,
      "line-color": "#48566b",
      "target-arrow-color": "#48566b",
      "target-arrow-shape": "triangle",
      "arrow-scale": 0.7,
      "curve-style": "bezier",
      opacity: 0.75,
    },
  },
  {
    selector: 'edge[type="CAN_ESCALATE"]',
    style: {
      width: 2.4,
      "line-color": "#ff6b63",
      "target-arrow-color": "#ff6b63",
      "line-style": "dashed",
      opacity: 1,
    },
  },
  {
    selector: 'edge[type="HAS_ACCESS"]',
    style: {
      "line-color": "#2f7a4d",
      "target-arrow-color": "#2f7a4d",
      "line-style": "dotted",
      opacity: 0.5,
    },
  },
  { selector: ".dimmed", style: { opacity: 0.08 } },
  { selector: ".highlighted", style: { opacity: 1, "z-index": 20 } },
];

const LAYOUTS = {
  hierarchy: {
    name: "breadthfirst",
    directed: true,
    spacingFactor: 1.3,
    padding: 40,
    animate: true,
    animationDuration: 400,
  },
  organic: {
    name: "cose",
    idealEdgeLength: 90,
    nodeRepulsion: 9000,
    padding: 40,
    animate: true,
    animationDuration: 600,
    randomize: false,
  },
  circle: { name: "circle", padding: 40, animate: true, animationDuration: 400 },
};

const PRIVILEGE_HINTS = ["admin", "root", "power", "owner", "privileged", "superadmin"];

const isPrivileged = (name) =>
  PRIVILEGE_HINTS.some((hint) => name.toLowerCase().includes(hint));

export default function GraphView() {
  const { selected } = useScenario();
  const cyRef = useRef(null);

  const [layout, setLayout] = useState("hierarchy");
  const [showResources, setShowResources] = useState(true);
  const [focused, setFocused] = useState(null);

  const { data, error, loading, reload } = useAsync(
    () => (selected ? api.getGraph(selected, 1500) : null),
    [selected]
  );

  const elements = useMemo(() => {
    if (!data) return [];

    const nodes = data.nodes.filter((node) => showResources || node.type !== "Resource");
    const visible = new Set(nodes.map((node) => node.id));

    return [
      ...nodes.map((node) => ({
        data: { id: node.id, label: node.label, type: node.type },
        classes: node.type === "Role" && isPrivileged(node.id) ? "privileged" : "",
      })),
      ...data.edges
        .filter((edge) => visible.has(edge.from) && visible.has(edge.to))
        .map((edge) => ({
          data: {
            id: `${edge.from}->${edge.to}-${edge.type}`,
            source: edge.from,
            target: edge.to,
            type: edge.type,
            method: edge.method_name || "",
          },
        })),
    ];
  }, [data, showResources]);

  /** Dim everything not connected to the clicked node. */
  const focusNode = useCallback((cy, nodeId) => {
    const node = cy.getElementById(nodeId);
    const neighbourhood = node.closedNeighborhood();

    cy.elements().addClass("dimmed");
    neighbourhood.removeClass("dimmed").addClass("highlighted");
  }, []);

  const clearFocus = useCallback(() => {
    setFocused(null);
    cyRef.current?.elements().removeClass("dimmed highlighted");
  }, []);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;

    const handleTap = (event) => {
      const node = event.target;
      setFocused({
        id: node.id(),
        type: node.data("type"),
        outgoing: node.outgoers("node").map((n) => n.id()),
        incoming: node.incomers("node").map((n) => n.id()),
      });
      focusNode(cy, node.id());
    };

    const handleBackground = (event) => {
      if (event.target === cy) clearFocus();
    };

    cy.on("tap", "node", handleTap);
    cy.on("tap", handleBackground);

    return () => {
      cy.removeListener("tap", "node", handleTap);
      cy.removeListener("tap", handleBackground);
    };
  }, [elements, focusNode, clearFocus]);

  // Re-run the layout whenever the visible element set or layout choice changes.
  useEffect(() => {
    if (cyRef.current && elements.length > 0) {
      cyRef.current.layout(LAYOUTS[layout]).run();
    }
  }, [elements, layout]);

  if (!selected) {
    return (
      <>
        <PageHeader title="Graph" description="Visualise the IAM privilege graph." />
        <NoScenario />
      </>
    );
  }

  const counts = data
    ? {
        users: data.nodes.filter((n) => n.type === "User").length,
        roles: data.nodes.filter((n) => n.type === "Role").length,
        resources: data.nodes.filter((n) => n.type === "Resource").length,
        escalations: data.edges.filter((e) => e.type === "CAN_ESCALATE").length,
      }
    : null;

  return (
    <>
      <PageHeader
        title="Graph"
        description="Identities, the roles they can assume, and the escalation edges between them. Click any node to isolate its neighbourhood."
        actions={
          <>
            <select
              className="select"
              style={{ width: "auto" }}
              value={layout}
              onChange={(event) => setLayout(event.target.value)}
              aria-label="Layout"
            >
              <option value="hierarchy">Hierarchy</option>
              <option value="organic">Organic</option>
              <option value="circle">Circle</option>
            </select>
            <Button onClick={() => setShowResources((show) => !show)}>
              {showResources ? "Hide resources" : "Show resources"}
            </Button>
            <Button onClick={reload}>Refresh</Button>
          </>
        }
      />

      {error && <ErrorState error={error} onRetry={reload} />}
      {loading && <Loading label="Loading graph..." />}

      {data && !loading && (
        <>
          {data.truncated && (
            <Alert tone="warning">
              Showing {data.nodes.length} of {data.total_nodes} nodes. The graph is capped for
              readability — use the analysis pages for complete results.
            </Alert>
          )}

          <div className="stat-grid">
            <StatCard label="Users" value={counts.users} />
            <StatCard label="Roles" value={counts.roles} tone="accent" />
            <StatCard label="Resources" value={counts.resources} tone="low" />
            <StatCard
              label="Escalation edges"
              value={counts.escalations}
              tone={counts.escalations > 0 ? "critical" : "low"}
            />
          </div>

          <div className="graph-canvas">
            <div className="graph-toolbar">
              {focused && (
                <Button size="sm" onClick={clearFocus}>
                  Clear focus
                </Button>
              )}
              <Button size="sm" onClick={() => cyRef.current?.fit(undefined, 40)}>
                Fit
              </Button>
            </div>

            {focused && (
              <div className="node-inspector">
                <div style={{ fontWeight: 600, marginBottom: 4 }} className="mono">
                  {focused.id}
                </div>
                <span className="badge badge-neutral">{focused.type}</span>

                <div style={{ marginTop: 12 }}>
                  <div className="label" style={{ marginBottom: 4 }}>
                    Can reach ({focused.outgoing.length})
                  </div>
                  <Tags items={focused.outgoing} max={6} />
                </div>

                <div style={{ marginTop: 12 }}>
                  <div className="label" style={{ marginBottom: 4 }}>
                    Reachable by ({focused.incoming.length})
                  </div>
                  <Tags items={focused.incoming} max={6} />
                </div>
              </div>
            )}

            {elements.length > 0 ? (
              <CytoscapeComponent
                elements={elements}
                stylesheet={STYLESHEET}
                layout={LAYOUTS[layout]}
                style={{ width: "100%", height: "100%" }}
                cy={(cy) => {
                  cyRef.current = cy;
                }}
                minZoom={0.15}
                maxZoom={3}
              />
            ) : (
              <div className="loading-state">This scenario contains no nodes to display.</div>
            )}

            <div className="graph-legend">
              <div className="legend-item">
                <span className="legend-swatch" style={{ background: "var(--node-user)" }} />
                User
              </div>
              <div className="legend-item">
                <span className="legend-swatch" style={{ background: "var(--node-role)" }} />
                Role
              </div>
              <div className="legend-item">
                <span className="legend-swatch" style={{ background: "var(--node-resource)" }} />
                Resource
              </div>
              <div className="legend-item">
                <span className="legend-line" style={{ background: "var(--edge-assume)" }} />
                Can assume
              </div>
              <div className="legend-item">
                <span className="legend-line" style={{ background: "var(--edge-escalate)" }} />
                Can escalate
              </div>
              <div className="legend-item">
                <span
                  className="legend-swatch"
                  style={{ background: "transparent", border: "2px solid var(--critical)" }}
                />
                Privileged role
              </div>
            </div>
          </div>

          <Card className="card-compact" style={{ marginTop: "var(--space-4)" }}>
            <p className="text-sm text-secondary" style={{ margin: 0 }}>
              Dashed red edges are privilege escalations — an identity abusing an IAM permission to
              gain rights it was never granted. Solid edges are legitimate <code className="mono">sts:AssumeRole</code>{" "}
              trust relationships.
            </p>
          </Card>
        </>
      )}
    </>
  );
}
