import { useState, useEffect, useRef, useCallback } from "react";
import { useLocation } from "react-router-dom";
import cytoscape from "cytoscape";
import { getGraphData } from "../api";
import { useScenario } from "../ScenarioContext";

const STYLE = [
  {
    selector: "node",
    style: {
      label: "data(label)",
      "font-size": 10,
      color: "#e6edf3",
      "text-valign": "bottom",
      "text-margin-y": 5,
      "background-color": "#21262d",
      "border-width": 2,
      "border-color": "#30363d",
      width: 34,
      height: 34,
    },
  },
  {
    selector: 'node[type="User"]',
    style: { "background-color": "#1f6feb", "border-color": "#388bfd" },
  },
  {
    selector: 'node[type="Role"]',
    style: { "background-color": "#0d2b4e", "border-color": "#58a6ff" },
  },
  {
    selector: 'node[isAdmin="1"]',
    style: {
      "background-color": "#490202",
      "border-color": "#ff7b72",
      "border-width": 3,
      width: 44,
      height: 44,
    },
  },
  {
    selector: 'node[type="Resource"]',
    style: {
      "background-color": "#2d1f00",
      "border-color": "#e3b341",
      shape: "diamond",
      width: 30,
      height: 30,
    },
  },
  {
    selector: "edge",
    style: {
      width: 1.5,
      "line-color": "#30363d",
      "target-arrow-color": "#30363d",
      "target-arrow-shape": "triangle",
      "curve-style": "bezier",
    },
  },
  {
    selector: 'edge[type="CAN_ESCALATE"]',
    style: {
      "line-color": "#ff4d4d",
      "target-arrow-color": "#ff4d4d",
      width: 3,
      label: "data(methodLabel)",
      "font-size": 9,
      color: "#ff4d4d",
      "text-rotation": "autorotate",
      "text-margin-y": -8,
      "text-background-color": "#0d1117",
      "text-background-opacity": 0.85,
      "text-background-padding": "2px",
    },
  },
  {
    selector: 'edge[type="CAN_ASSUME"]',
    style: {
      "line-color": "#58a6ff",
      "target-arrow-color": "#58a6ff",
      width: 2,
    },
  },
  {
    selector: 'edge[type="HAS_ACCESS"]',
    style: {
      "line-color": "#3fb950",
      "target-arrow-color": "#3fb950",
      "line-style": "dashed",
      width: 2,
    },
  },
  // Highlight removed edges in after-cut view
  {
    selector: 'edge[removed="1"]',
    style: {
      "line-color": "#ff7b72",
      "target-arrow-color": "#ff7b72",
      "line-style": "dashed",
      width: 2,
      opacity: 0.5,
    },
  },
  {
    selector: ":selected",
    style: {
      "border-color": "#ffffff",
      "border-width": 3,
    },
  },
];

function sanitizeId(raw) {
  // Cytoscape uses * as universal selector — escape special characters in IDs
  return String(raw || "").replace(/\*/g, "wildcard").replace(/[^a-zA-Z0-9_\-:.]/g, "_");
}

function buildElements(graphData) {
  const elements = [];
  const seenNodes = new Set();
  const seenEdges = new Set();
  // Map original name → sanitized ID so edges can look it up
  const nameToId = new Map();

  for (const n of graphData.nodes || []) {
    const rawId = String(n.id || n.name || "");
    if (!rawId) continue;
    const id = sanitizeId(rawId);
    if (seenNodes.has(id)) continue;
    seenNodes.add(id);
    nameToId.set(rawId, id);

    const labels = Array.isArray(n.labels) ? n.labels : [];
    let type = labels[0] || "Node";
    if (labels.includes("User")) type = "User";
    else if (labels.includes("Resource")) type = "Resource";
    else if (labels.includes("Role")) type = "Role";

    const isAdminNode =
      rawId === "AdminRole" ||
      (rawId.toLowerCase().includes("admin") && labels.includes("Role"));

    elements.push({
      group: "nodes",
      data: {
        id,
        label: String(n.name || rawId),
        type,
        isAdmin: isAdminNode ? "1" : "0",
      },
    });
  }

  let ei = 0;
  for (const e of graphData.edges || []) {
    const rawSrc = String(e.source || e.from || "");
    const rawTgt = String(e.target || e.to || "");
    const etype  = String(e.type || e.relationship || "REL");
    if (!rawSrc || !rawTgt) continue;

    const src = nameToId.get(rawSrc) || sanitizeId(rawSrc);
    const tgt = nameToId.get(rawTgt) || sanitizeId(rawTgt);
    if (!seenNodes.has(src) || !seenNodes.has(tgt)) continue;

    const key = `${src}||${tgt}||${etype}`;
    if (seenEdges.has(key)) continue;
    seenEdges.add(key);

    const methodName = String(e.method_name || "");
    elements.push({
      group: "edges",
      data: {
        id: `e${ei++}`,
        source: src,
        target: tgt,
        type: etype,
        methodLabel: etype === "CAN_ESCALATE" && methodName ? methodName : "",
      },
    });
  }

  return elements;
}

function applyCutFilter(elements, cutEdges) {
  if (!cutEdges?.length) return elements;
  const cutSet = new Set(cutEdges.map(c => `${sanitizeId(c.from)}||${sanitizeId(c.to)}||${c.type}`));
  return elements.map(el => {
    if (el.group !== "edges") return el;
    const key = `${el.data.source}||${el.data.target}||${el.data.type}`;
    if (cutSet.has(key)) {
      return { ...el, data: { ...el.data, removed: "1" } };
    }
    return el;
  });
}

function runLayout(cy) {
  const n = cy.nodes().length;
  const layoutCfg =
    n <= 15
      ? { name: "cose", animate: false, nodeRepulsion: () => 12000, padding: 50, fit: true, randomize: true }
      : n <= 60
      ? { name: "cose", animate: false, nodeRepulsion: () => 8000, padding: 40, fit: true, randomize: true }
      : { name: "random", fit: true, padding: 50 };
  try {
    cy.layout(layoutCfg).run();
  } catch {
    cy.layout({ name: "random", fit: true, padding: 50 }).run();
  }
}

function CytoPane({ containerRef, cyRef, label, badgeColor, stats, loading, placeholder }) {
  return (
    <div style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column" }}>
      {/* Panel header */}
      <div style={{
        display: "flex", alignItems: "center", gap: 8,
        marginBottom: 6, padding: "6px 10px",
        background: "#161b22", borderRadius: 6, border: "1px solid #30363d",
      }}>
        <span style={{
          display: "inline-block", width: 10, height: 10, borderRadius: "50%",
          background: badgeColor, flexShrink: 0,
        }} />
        <span style={{ fontWeight: 600, fontSize: 13, color: "#e6edf3" }}>{label}</span>
        {stats && (
          <span style={{ marginLeft: "auto", fontSize: 11, color: "#8b949e" }}>
            {stats.nodeCount} nodes · {stats.edgeCount} edges
          </span>
        )}
      </div>

      {/* Wrapper handles overlays — Cytoscape container itself has NO React children */}
      <div style={{ position: "relative", height: "480px", minHeight: "480px", flex: 1 }}>
        <div
          ref={containerRef}
          style={{
            background: "#0d1117",
            border: "1px solid #30363d",
            borderRadius: 8,
            width: "100%",
            height: "100%",
          }}
        />
        {!stats && !loading && (
          <div style={{
            position: "absolute", top: "50%", left: "50%",
            transform: "translate(-50%,-50%)",
            color: "#8b949e", fontSize: 13, textAlign: "center",
            pointerEvents: "none",
          }}>
            {placeholder}
          </div>
        )}
        {loading && (
          <div style={{
            position: "absolute", top: "50%", left: "50%",
            transform: "translate(-50%,-50%)",
            color: "#8b949e", fontSize: 13,
            pointerEvents: "none",
          }}>
            Loading…
          </div>
        )}
      </div>
    </div>
  );
}

export default function GraphView() {
  // Single-pane refs
  const containerRef = useRef(null);
  const cyRef        = useRef(null);

  // Compare-mode refs (before / after)
  const beforeRef    = useRef(null);
  const afterRef     = useRef(null);
  const cyBeforeRef  = useRef(null);
  const cyAfterRef   = useRef(null);

  const { selected: scenario } = useScenario();
  const location = useLocation();
  const cutState = location.state || null;

  // compare mode: navigated from MinCut with compare:true, OR user toggles the button
  const [compareMode, setCompareMode] = useState(!!(cutState?.compare));

  const [loading, setLoading]         = useState(false);
  const [error, setError]             = useState(null);
  const [selected, setSelected]       = useState(null);
  const [stats, setStats]             = useState(null);
  const [beforeStats, setBeforeStats] = useState(null);
  const [afterStats, setAfterStats]   = useState(null);

  // Destroy all cy instances on unmount
  useEffect(() => {
    return () => {
      cyRef.current?.destroy();
      cyBeforeRef.current?.destroy();
      cyAfterRef.current?.destroy();
    };
  }, []);

  // Auto-load on mount and whenever scenario changes
  const prevScenarioRef = useRef(undefined);
  useEffect(() => {
    if (scenario !== prevScenarioRef.current) {
      prevScenarioRef.current = scenario;
      setStats(null);
      setBeforeStats(null);
      setAfterStats(null);
      setSelected(null);
      setError(null);
      cyRef.current?.destroy(); cyRef.current = null;
      cyBeforeRef.current?.destroy(); cyBeforeRef.current = null;
      cyAfterRef.current?.destroy(); cyAfterRef.current = null;
      load();
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scenario]);

  const mountCy = useCallback((container, elements, onNodeTap) => {
    if (!container) return null;
    const cy = cytoscape({
      container,
      elements,
      style: STYLE,
      userZoomingEnabled: true,
      userPanningEnabled: true,
      minZoom: 0.1,
      maxZoom: 5,
      layout: { name: "preset" },
    });
    if (onNodeTap) {
      cy.on("tap", "node", (evt) => onNodeTap(evt.target.data()));
      cy.on("tap", (evt) => { if (evt.target === cy) onNodeTap(null); });
    }
    runLayout(cy);
    return cy;
  }, []);

  const load = async (forcedCompare) => {
    const isCompare = forcedCompare !== undefined ? forcedCompare : compareMode;
    setLoading(true);
    setError(null);
    setSelected(null);
    setStats(null);
    setBeforeStats(null);
    setAfterStats(null);

    try {
      const r = await getGraphData(scenario || undefined);
      if (r.data.error) throw new Error(r.data.error);

      const allElements = buildElements(r.data);

      if (allElements.filter(e => e.group === "nodes").length === 0) {
        setError("No nodes found for this scenario.");
        return;
      }

      if (isCompare && cutState?.cutEdges?.length) {
        // --- COMPARE MODE: render two panels ---
        const afterElements = applyCutFilter(allElements, cutState.cutEdges);

        const beforeNC = allElements.filter(e => e.group === "nodes").length;
        const beforeEC = allElements.filter(e => e.group === "edges").length;
        const afterNC  = afterElements.filter(e => e.group === "nodes").length;
        const afterEC  = afterElements.filter(e => e.group === "edges").length;

        setBeforeStats({ nodeCount: beforeNC, edgeCount: beforeEC });
        setAfterStats({ nodeCount: afterNC, edgeCount: afterEC });

        // mount after a tick so refs are attached
        setTimeout(() => {
          try {
            cyBeforeRef.current?.destroy();
            cyAfterRef.current?.destroy();
            cyBeforeRef.current = mountCy(beforeRef.current, allElements, setSelected);
            cyAfterRef.current  = mountCy(afterRef.current, afterElements, setSelected);
          } catch (err) {
            setError("Graph render failed: " + (err.message || err));
          }
        }, 0);
      } else {
        // --- SINGLE MODE ---
        let elements = allElements;
        if (cutState?.applyCuts && cutState.cutEdges?.length) {
          elements = applyCutFilter(allElements, cutState.cutEdges);
        }
        const nodeCount = elements.filter(e => e.group === "nodes").length;
        const edgeCount = elements.filter(e => e.group === "edges").length;
        setStats({ nodeCount, edgeCount });

        setTimeout(() => {
          try {
            cyRef.current?.destroy();
            cyRef.current = mountCy(containerRef.current, elements, setSelected);
          } catch (err) {
            setError("Graph render failed: " + (err.message || err));
          }
        }, 0);
      }
    } catch (e) {
      setError(e?.response?.data?.detail || e.message || "Failed to load graph.");
    } finally {
      setLoading(false);
    }
  };

  const toggleCompare = () => {
    const next = !compareMode;
    setCompareMode(next);
    // Destroy all instances and reload in new mode
    cyRef.current?.destroy(); cyRef.current = null;
    cyBeforeRef.current?.destroy(); cyBeforeRef.current = null;
    cyAfterRef.current?.destroy(); cyAfterRef.current = null;
    setStats(null); setBeforeStats(null); setAfterStats(null);
    setSelected(null); setError(null);
    load(next);
  };

  const fitBefore  = () => cyBeforeRef.current?.fit(40);
  const fitAfter   = () => cyAfterRef.current?.fit(40);
  const fitSingle  = () => cyRef.current?.fit(40);
  const resetSingle = () => cyRef.current?.reset();

  const hasCutState = !!(cutState?.cutEdges?.length);

  return (
    <div>
      <h1>Graph View</h1>
      <p className="subtitle">Visualize the IAM privilege graph.</p>

      {/* Cut state banner */}
      {cutState?.applyCuts && !compareMode && (
        <div style={{
          background: "#0d2b00", border: "1px solid #238636",
          borderRadius: 8, padding: "12px 16px", marginBottom: 16,
          display: "flex", alignItems: "center", justifyContent: "space-between",
        }}>
          <div>
            <span style={{ color: "#3fb950", fontWeight: 600 }}>
              {cutState.label || "After Min-Cut (simulated)"}
            </span>
            <span style={{ color: "#8b949e", fontSize: 12, marginLeft: 8 }}>
              — cut edges are removed. Neo4j graph is unchanged.
            </span>
          </div>
          <button
            className="btn-secondary"
            style={{ fontSize: 11, padding: "4px 10px" }}
            onClick={() => window.history.replaceState({}, "", window.location.pathname)}
          >
            Clear
          </button>
        </div>
      )}

      {compareMode && hasCutState && (
        <div style={{
          background: "#0d2b00", border: "1px solid #238636",
          borderRadius: 8, padding: "10px 16px", marginBottom: 16,
          fontSize: 13, color: "#3fb950",
        }}>
          Compare mode — <strong>Before</strong> (left) vs <strong>{cutState.label || "After Min-Cut"}</strong> (right).
          Cut edges are removed from the right panel only.
        </div>
      )}

      {/* Controls */}
      <div className="card">
        <div style={{ fontSize: 13, color: "#8b949e", marginBottom: 10 }}>
          Scenario: {scenario
            ? <strong style={{ color: "#58a6ff" }}>{scenario}</strong>
            : <span style={{ color: "#e3b341" }}>none selected — showing full graph</span>}
          <span style={{ color: "#8b949e" }}> · change in sidebar</span>
        </div>

        <div className="input-row" style={{ marginBottom: 12, flexWrap: "wrap", gap: 8 }}>
          <button className="btn-blue" onClick={() => load()} disabled={loading}>
            {loading ? "Loading…" : "Load Graph"}
          </button>

          {hasCutState && (
            <button
              className={compareMode ? "btn-blue" : "btn-secondary"}
              onClick={toggleCompare}
              disabled={loading}
              style={{ display: "flex", alignItems: "center", gap: 6 }}
            >
              <span style={{ fontSize: 14 }}>⬛⬛</span>
              {compareMode ? "Exit Compare" : "Compare Side by Side"}
            </button>
          )}

          {!compareMode && (
            <>
              <button className="btn-secondary" onClick={fitSingle} disabled={!stats}>Fit</button>
              <button className="btn-secondary" onClick={resetSingle} disabled={!stats}>Reset</button>
            </>
          )}

          {compareMode && (beforeStats || afterStats) && (
            <>
              <button className="btn-secondary" onClick={fitBefore} disabled={!beforeStats}>Fit Left</button>
              <button className="btn-secondary" onClick={fitAfter} disabled={!afterStats}>Fit Right</button>
            </>
          )}
        </div>

        {/* Legend */}
        <div style={{ display: "flex", gap: 18, fontSize: 12, color: "#8b949e", flexWrap: "wrap" }}>
          {[
            { color: "#1f6feb", label: "User", circle: true },
            { color: "#0d2b4e", border: "#58a6ff", label: "Role", circle: true },
            { color: "#490202", border: "#ff7b72", label: "AdminRole", circle: true },
            { color: "#2d1f00", border: "#e3b341", label: "Resource", circle: true },
          ].map(({ color, border, label, circle }) => (
            <span key={label} style={{ display: "flex", alignItems: "center", gap: 5 }}>
              <span style={{
                display: "inline-block", width: 11, height: 11,
                borderRadius: circle ? "50%" : 0,
                background: color,
                border: border ? `2px solid ${border}` : undefined,
              }} />
              {label}
            </span>
          ))}
          {[
            { color: "#58a6ff", label: "CAN_ASSUME",   height: 2, dashed: false },
            { color: "#ff4d4d", label: "CAN_ESCALATE", height: 3, dashed: false },
            { color: "#3fb950", label: "HAS_ACCESS",   height: 2, dashed: true  },
          ].map(({ color, label, height, dashed }) => (
            <span key={label} style={{ display: "flex", alignItems: "center", gap: 5 }}>
              <span style={{
                display: "inline-block", width: 22, height,
                background: dashed
                  ? `repeating-linear-gradient(90deg, ${color} 0px, ${color} 4px, transparent 4px, transparent 7px)`
                  : color,
              }} />
              <span style={{ color }}>{label}</span>
            </span>
          ))}
        </div>
      </div>

      {error && <div className="error-box">{error}</div>}

      {/* Selected node info */}
      {selected && (
        <div style={{ fontSize: 12, color: "#8b949e", marginBottom: 10 }}>
          Selected: <strong style={{ color: "#e6edf3" }}>{selected.label}</strong>
          <span className="badge badge-info" style={{ marginLeft: 6 }}>{selected.type}</span>
        </div>
      )}

      {/* ── COMPARE MODE: side-by-side panels ── */}
      {compareMode ? (
        <div style={{ display: "flex", gap: 12, alignItems: "flex-start" }}>
          <CytoPane
            containerRef={beforeRef}
            cyRef={cyBeforeRef}
            label="Before Min-Cut"
            badgeColor="#58a6ff"
            stats={beforeStats}
            loading={loading}
            placeholder='Click "Load Graph" to render'
          />
          <CytoPane
            containerRef={afterRef}
            cyRef={cyAfterRef}
            label={cutState?.label || "After Min-Cut"}
            badgeColor="#3fb950"
            stats={afterStats}
            loading={loading}
            placeholder='Click "Load Graph" to render'
          />
        </div>
      ) : (
        /* ── SINGLE MODE ── */
        <>
          {stats && (
            <div style={{ fontSize: 12, color: "#8b949e", marginBottom: 10 }}>
              {stats.nodeCount} nodes · {stats.edgeCount} edges
            </div>
          )}
          {/* Wrapper handles overlays — Cytoscape container itself has NO React children */}
          <div style={{ position: "relative", height: "540px", minHeight: "540px", width: "100%" }}>
            <div
              ref={containerRef}
              style={{
                background: "#0d1117",
                border: "1px solid #30363d",
                borderRadius: 8,
                width: "100%",
                height: "100%",
              }}
            />
            {!stats && !loading && !error && (
              <div style={{
                position: "absolute", top: "50%", left: "50%",
                transform: "translate(-50%,-50%)",
                color: "#8b949e", fontSize: 13, textAlign: "center",
                pointerEvents: "none",
              }}>
                Select a scenario and click "Load Graph"
              </div>
            )}
            {loading && (
              <div style={{
                position: "absolute", top: "50%", left: "50%",
                transform: "translate(-50%,-50%)",
                color: "#8b949e", fontSize: 13,
                pointerEvents: "none",
              }}>
                Loading graph…
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
