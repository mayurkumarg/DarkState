/**
 * Graph — the IAM privilege graph as an investigation surface.
 *
 * The graph is DarkState's most distinctive view, and a static picture of one
 * is close to useless: a real account has hundreds of identities and any
 * unfiltered rendering is a hairball. What makes it valuable is being able to
 * ask questions of it — isolate one identity, filter to escalation edges only,
 * search for a role by name, and watch an attack path unfold hop by hop.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import CytoscapeComponent from "react-cytoscapejs";

import Minimap from "../components/graph/Minimap";
import { LAYOUTS, useGraphController } from "../components/graph/useGraphController";
import {
  Alert,
  Badge,
  Button,
  Card,
  ErrorState,
  Loading,
  NoScenario,
  PageHeader,
  Tags,
} from "../components/ui";
import { useToast } from "../components/Toast";
import { useScenario } from "../context/ScenarioContext";
import * as api from "../lib/api";
import { errorMessage, pluralise } from "../lib/format";
import { useAsync } from "../lib/useAsync";

const PRIVILEGE_HINTS = ["admin", "root", "power", "owner", "privileged", "superadmin"];
const isPrivileged = (name) => PRIVILEGE_HINTS.some((hint) => name.toLowerCase().includes(hint));

const RISK_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, NONE: 0 };

/** The worst outcome reachable, by the easiest route that reaches it. */
function pickMostDangerous(paths) {
  return [...paths].sort((a, b) => {
    const risk = (RISK_RANK[b.risk] || 0) - (RISK_RANK[a.risk] || 0);
    if (risk) return risk;

    const privilege = Number(isPrivileged(b.target)) - Number(isPrivileged(a.target));
    if (privilege) return privilege;

    const escalation = Number(b.uses_escalation) - Number(a.uses_escalation);
    if (escalation) return escalation;

    return a.effort_score - b.effort_score;
  })[0];
}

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
      "text-max-width": 92,
      width: 22,
      height: 22,
      "border-width": 1.5,
      "border-color": "#0b0f16",
      "transition-property": "opacity, width, height, border-width, background-color",
      "transition-duration": "180ms",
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
    selector: "edge",
    style: {
      width: 1.2,
      "line-color": "#48566b",
      "target-arrow-color": "#48566b",
      "target-arrow-shape": "triangle",
      "arrow-scale": 0.75,
      "curve-style": "bezier",
      opacity: 0.7,
      "transition-property": "opacity, width, line-color",
      "transition-duration": "180ms",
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
      opacity: 0.45,
    },
  },
  { selector: ".dimmed", style: { opacity: 0.06, "text-opacity": 0 } },
  { selector: "node.highlighted", style: { "border-color": "#e8eef6", "border-width": 2.5 } },
  {
    selector: ".path-step",
    style: {
      opacity: 1,
      "text-opacity": 1,
      "line-color": "#ffd60a",
      "target-arrow-color": "#ffd60a",
      "border-color": "#ffd60a",
      "border-width": 3,
      width: 3.4,
      "z-index": 30,
    },
  },
  { selector: "node.path-step", style: { width: 32, height: 32 } },
  { selector: "node:selected", style: { "border-color": "#ffffff", "border-width": 3 } },
];

function NodePanel({ selection, onExpand, onTracePaths, onClear, busy }) {
  return (
    <aside className="graph-panel" aria-label="Selected identity">
      <div className="graph-panel-head">
        <div>
          <div className="graph-panel-title mono">{selection.id}</div>
          <div className="flex gap-2 items-center" style={{ marginTop: 4 }}>
            <span className="badge badge-neutral">{selection.resourceType || selection.type}</span>
            {selection.privileged && <Badge level="CRITICAL">privileged</Badge>}
          </div>
        </div>
        <button className="graph-panel-close" onClick={onClear} aria-label="Close panel">
          ×
        </button>
      </div>

      {selection.escalations.length > 0 && (
        <div className="graph-panel-section">
          <h4>Escalates to</h4>
          {selection.escalations.map((escalation) => (
            <div key={escalation.to} className="escalation-row">
              <span className="mono">{escalation.to}</span>
              <span className="text-xs text-muted">{escalation.method}</span>
            </div>
          ))}
        </div>
      )}

      <div className="graph-panel-section">
        <h4>Can reach ({selection.outgoing.length})</h4>
        <Tags items={selection.outgoing} max={8} />
      </div>

      <div className="graph-panel-section">
        <h4>Reachable by ({selection.incoming.length})</h4>
        <Tags items={selection.incoming} max={8} />
      </div>

      <div className="graph-panel-actions">
        {selection.type === "User" && (
          <Button size="sm" variant="primary" onClick={onTracePaths} loading={busy}>
            Trace attack paths
          </Button>
        )}
        <Button size="sm" onClick={onExpand}>
          Expand neighbours
        </Button>
      </div>
    </aside>
  );
}

function EdgePanel({ edge, onClear }) {
  const label =
    edge.type === "CAN_ESCALATE"
      ? "Privilege escalation"
      : edge.type === "HAS_ACCESS"
        ? "Resource access"
        : "Role assumption";

  return (
    <aside className="graph-panel" aria-label="Selected relationship">
      <div className="graph-panel-head">
        <div>
          <div className="graph-panel-title">{label}</div>
          <div className="text-sm mono" style={{ marginTop: 4 }}>
            {edge.source} → {edge.target}
          </div>
        </div>
        <button className="graph-panel-close" onClick={onClear} aria-label="Close panel">
          ×
        </button>
      </div>

      <div className="graph-panel-section">
        <p className="text-sm text-secondary" style={{ margin: 0 }}>
          {edge.type === "CAN_ESCALATE"
            ? `${edge.source} holds the permissions for this technique, letting it obtain the privileges of ${edge.target} without being granted them.`
            : edge.type === "HAS_ACCESS"
              ? `${edge.source} can act on ${edge.target} directly.`
              : `${edge.source} is permitted by ${edge.target}'s trust policy to assume it.`}
        </p>
      </div>

      {edge.method && (
        <div className="graph-panel-section">
          <h4>Technique</h4>
          <div className="text-sm">{edge.method}</div>
          {edge.severity && (
            <div style={{ marginTop: 6 }}>
              <Badge level={edge.severity} />
            </div>
          )}
        </div>
      )}

      {edge.permissions?.length > 0 && (
        <div className="graph-panel-section">
          <h4>Permissions</h4>
          <Tags items={edge.permissions} max={6} />
        </div>
      )}

      {edge.effort != null && (
        <div className="graph-panel-section">
          <h4>Attacker effort</h4>
          <div className="text-sm">
            {edge.effort} <span className="text-muted">(lower is easier)</span>
          </div>
        </div>
      )}
    </aside>
  );
}

export default function GraphView() {
  const { selected } = useScenario();
  const toast = useToast();
  const cyRef = useRef(null);
  const [params] = useSearchParams();

  const [layout, setLayout] = useState("hierarchy");
  const [search, setSearch] = useState("");
  const [showTypes, setShowTypes] = useState({ User: true, Role: true, Resource: true });
  const [showEdges, setShowEdges] = useState({
    CAN_ASSUME: true,
    CAN_ESCALATE: true,
    HAS_ACCESS: true,
  });
  const [onlyEscalationPaths, setOnlyEscalationPaths] = useState(false);
  const [tracing, setTracing] = useState(false);
  const [activePath, setActivePath] = useState(null);
  const [layoutVersion, setLayoutVersion] = useState(0);

  const controller = useGraphController(cyRef);
  const { data, error, loading, reload } = useAsync(
    () => (selected ? api.getGraph(selected, 1500) : null),
    [selected]
  );

  // ── Element model ─────────────────────────────────────────────────────────

  const elements = useMemo(() => {
    if (!data) return [];

    let nodes = data.nodes.filter((node) => showTypes[node.type]);

    if (onlyEscalationPaths) {
      // Keep only identities that touch an escalation edge — on a real account
      // this is the difference between a hairball and the handful of nodes that
      // actually matter.
      const involved = new Set();
      data.edges
        .filter((edge) => edge.type === "CAN_ESCALATE")
        .forEach((edge) => {
          involved.add(edge.from);
          involved.add(edge.to);
        });
      nodes = nodes.filter((node) => involved.has(node.id));
    }

    const visible = new Set(nodes.map((node) => node.id));

    const edges = data.edges.filter(
      (edge) => showEdges[edge.type] && visible.has(edge.from) && visible.has(edge.to)
    );

    return [
      ...nodes.map((node) => ({
        data: {
          id: node.id,
          label: node.label,
          type: node.type,
          resource_type: node.resource_type,
        },
        classes: node.type === "Role" && isPrivileged(node.id) ? "privileged" : "",
      })),
      ...edges.map((edge) => ({
        data: {
          id: `${edge.from}->${edge.to}-${edge.type}`,
          source: edge.from,
          target: edge.to,
          type: edge.type,
          method: edge.method_name || "",
          severity: edge.severity || "",
          permissions: edge.permissions || [],
          effort: edge.effort,
        },
      })),
    ];
  }, [data, showTypes, showEdges, onlyEscalationPaths]);

  // ── Search ────────────────────────────────────────────────────────────────

  const matches = useMemo(() => {
    if (!data || search.trim().length < 2) return [];
    const needle = search.trim().toLowerCase();
    return data.nodes
      .filter((node) => node.id.toLowerCase().includes(needle))
      .slice(0, 6);
  }, [data, search]);

  // ── Attack path tracing ───────────────────────────────────────────────────

  const tracePaths = useCallback(
    async (username) => {
      setTracing(true);
      try {
        const result = await api.getAttackPaths(username, selected, { pageSize: 50 });

        if (!result.paths.length) {
          toast.info(`${username} cannot reach any other identity in this scenario.`);
          return;
        }

        // The API returns cheapest-first, which for most identities is a
        // one-hop assume-role grant — correct, but the least interesting thing
        // to show. Someone tracing from the graph wants the dangerous route, so
        // pick the highest-risk path and break ties by lowest effort: the worst
        // outcome, by the easiest means of reaching it.
        const path = pickMostDangerous(result.paths);

        setActivePath(path);
        controller.animatePath(path.path);
        toast.success(
          `Tracing ${username} → ${path.target}: ${pluralise(path.hops, "hop")}, ` +
            `effort ${path.effort_score}, risk ${path.risk}.`
        );
      } catch (err) {
        toast.error(errorMessage(err));
      } finally {
        setTracing(false);
      }
    },
    [selected, controller, toast]
  );

  // ── Layout ────────────────────────────────────────────────────────────────

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy || elements.length === 0) return;

    cy.layout(LAYOUTS[layout].options).run();
    setLayoutVersion((version) => version + 1);
  }, [elements, layout]);

  // Focus a node named in the URL, so the command palette can deep-link here.
  useEffect(() => {
    const focus = params.get("focus");
    if (focus && cyRef.current && elements.length > 0) {
      const timer = setTimeout(() => controller.revealNode(focus), 700);
      return () => clearTimeout(timer);
    }
    return undefined;
  }, [params, elements, controller]);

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
        description="Click a node to isolate it, an edge to inspect the relationship, or right-click for actions. Trace an attack path to watch it unfold hop by hop."
        actions={
          <>
            <select
              className="select"
              style={{ width: "auto" }}
              value={layout}
              onChange={(event) => setLayout(event.target.value)}
              aria-label="Layout"
              title={LAYOUTS[layout].hint}
            >
              {Object.entries(LAYOUTS).map(([key, value]) => (
                <option key={key} value={key}>
                  {value.label}
                </option>
              ))}
            </select>
            <Button size="sm" onClick={reload} loading={loading}>
              Refresh
            </Button>
          </>
        }
      />

      {error && <ErrorState error={error} onRetry={reload} />}
      {loading && <Loading label="Loading graph..." />}

      {data && !loading && (
        <>
          {data.truncated && (
            <Alert tone="warning">
              Showing {data.nodes.length} of {data.total_nodes} nodes. Use the filters below to
              narrow the view — the analysis pages always work on the complete graph.
            </Alert>
          )}

          {/* ── Controls ── */}
          <Card className="graph-controls">
            <div className="graph-search">
              <label className="sr-only" htmlFor="graph-search">
                Search the graph
              </label>
              <input
                id="graph-search"
                className="input"
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="Find an identity or resource..."
                autoComplete="off"
              />
              {matches.length > 0 && (
                <div className="graph-search-results">
                  {matches.map((node) => (
                    <button
                      key={node.id}
                      className="graph-search-hit"
                      onClick={() => {
                        controller.revealNode(node.id);
                        setSearch("");
                      }}
                    >
                      <span className={`node-dot node-${node.type.toLowerCase()}`} />
                      <span className="mono">{node.label}</span>
                      <span className="text-xs text-muted">{node.type}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>

            <div className="graph-filters">
              <span className="filter-label">Nodes</span>
              {["User", "Role", "Resource"].map((type) => (
                <button
                  key={type}
                  className={`filter-chip${showTypes[type] ? " is-on" : ""}`}
                  onClick={() => setShowTypes({ ...showTypes, [type]: !showTypes[type] })}
                  aria-pressed={showTypes[type]}
                >
                  <span className={`node-dot node-${type.toLowerCase()}`} />
                  {type}
                </button>
              ))}

              <span className="filter-label">Edges</span>
              {[
                ["CAN_ASSUME", "Assume"],
                ["CAN_ESCALATE", "Escalate"],
                ["HAS_ACCESS", "Access"],
              ].map(([key, label]) => (
                <button
                  key={key}
                  className={`filter-chip${showEdges[key] ? " is-on" : ""}`}
                  onClick={() => setShowEdges({ ...showEdges, [key]: !showEdges[key] })}
                  aria-pressed={showEdges[key]}
                >
                  {label}
                </button>
              ))}

              <button
                className={`filter-chip is-emphasis${onlyEscalationPaths ? " is-on" : ""}`}
                onClick={() => setOnlyEscalationPaths((value) => !value)}
                aria-pressed={onlyEscalationPaths}
                title="Show only identities involved in a privilege escalation"
              >
                Escalations only
              </button>
            </div>
          </Card>

          {/* ── Canvas ── */}
          <div className="graph-canvas">
            <div className="graph-toolbar">
              {activePath && (
                <Button size="sm" onClick={() => controller.animatePath(activePath.path)}>
                  Replay path
                </Button>
              )}
              {(controller.selection || controller.edgeSelection || activePath) && (
                <Button
                  size="sm"
                  onClick={() => {
                    controller.clearSelection();
                    setActivePath(null);
                  }}
                >
                  Clear
                </Button>
              )}
              <div className="zoom-controls">
                <button onClick={() => controller.zoomBy(1.3)} aria-label="Zoom in">
                  +
                </button>
                <button onClick={() => controller.zoomBy(1 / 1.3)} aria-label="Zoom out">
                  −
                </button>
                <button onClick={controller.fitAll} aria-label="Fit to view" title="Fit">
                  ⤢
                </button>
              </div>
            </div>

            {controller.selection && (
              <NodePanel
                selection={controller.selection}
                busy={tracing}
                onExpand={() => controller.expandNeighbourhood(controller.selection.id)}
                onTracePaths={() => tracePaths(controller.selection.id)}
                onClear={controller.clearSelection}
              />
            )}

            {controller.edgeSelection && (
              <EdgePanel edge={controller.edgeSelection} onClear={controller.clearSelection} />
            )}

            {controller.contextMenu && (
              <div
                className="graph-context-menu"
                style={{ left: controller.contextMenu.x, top: controller.contextMenu.y }}
                role="menu"
              >
                <div className="context-heading mono">{controller.contextMenu.nodeId}</div>
                <button
                  role="menuitem"
                  onClick={() => {
                    controller.focusNode(controller.contextMenu.nodeId);
                    controller.setContextMenu(null);
                  }}
                >
                  Isolate neighbourhood
                </button>
                <button
                  role="menuitem"
                  onClick={() => {
                    controller.expandNeighbourhood(controller.contextMenu.nodeId);
                    controller.setContextMenu(null);
                  }}
                >
                  Expand two hops
                </button>
                {controller.contextMenu.type === "User" && (
                  <button
                    role="menuitem"
                    onClick={() => {
                      tracePaths(controller.contextMenu.nodeId);
                      controller.setContextMenu(null);
                    }}
                  >
                    Trace attack paths
                  </button>
                )}
                <button
                  role="menuitem"
                  onClick={() => {
                    controller.revealNode(controller.contextMenu.nodeId);
                    controller.setContextMenu(null);
                  }}
                >
                  Centre on this node
                </button>
              </div>
            )}

            {elements.length > 0 ? (
              <CytoscapeComponent
                elements={elements}
                stylesheet={STYLESHEET}
                layout={LAYOUTS[layout].options}
                style={{ width: "100%", height: "100%" }}
                cy={(cy) => {
                  if (cyRef.current === cy) return;
                  cyRef.current = cy;
                  controller.attachHandlers(cy);
                }}
                minZoom={0.12}
                maxZoom={3.5}
                wheelSensitivity={0.2}
              />
            ) : (
              <div className="loading-state">
                No nodes match the current filters.
              </div>
            )}

            <Minimap cyRef={cyRef} version={layoutVersion} />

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
                Privileged
              </div>
            </div>
          </div>

          {/* ── Path readout ── */}
          {activePath && (
            <Card
              title={`Attack path to ${activePath.target}`}
              subtitle={`${pluralise(activePath.hops, "hop")} · attacker effort ${activePath.effort_score} · risk ${activePath.risk}`}
            >
              <ol className="path-steps-list">
                {activePath.steps.map((step, index) => (
                  <li key={`${step.from}-${step.to}-${index}`}>
                    <span className="step-index">{index + 1}</span>
                    <div>
                      <div>{step.explanation}</div>
                      {step.type === "CAN_ESCALATE" && (
                        <div className="flex gap-2 items-center wrap" style={{ marginTop: 6 }}>
                          <Badge level={step.severity} />
                          <Tags items={step.permissions} max={4} />
                        </div>
                      )}
                    </div>
                  </li>
                ))}
              </ol>
            </Card>
          )}

          <div className="stat-grid" style={{ marginTop: "var(--space-4)" }}>
            <div className="stat-card">
              <div className="stat-value stat-accent">{counts.users}</div>
              <div className="stat-label">Users</div>
            </div>
            <div className="stat-card">
              <div className="stat-value" style={{ color: "var(--node-role)" }}>
                {counts.roles}
              </div>
              <div className="stat-label">Roles</div>
            </div>
            <div className="stat-card">
              <div className="stat-value stat-low">{counts.resources}</div>
              <div className="stat-label">Resources</div>
            </div>
            <div className="stat-card">
              <div className={`stat-value ${counts.escalations ? "stat-critical" : "stat-low"}`}>
                {counts.escalations}
              </div>
              <div className="stat-label">Escalation edges</div>
            </div>
          </div>
        </>
      )}
    </>
  );
}
