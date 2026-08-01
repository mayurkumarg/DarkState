/**
 * Graph minimap.
 *
 * Once the graph is zoomed in far enough to read labels, there is no way to
 * tell where you are in it. The minimap shows the whole layout with the current
 * viewport drawn on top, and clicking anywhere jumps there.
 *
 * Drawn as SVG from node positions rather than by running a second Cytoscape
 * instance — a second instance would double the layout cost on every change for
 * a 150-pixel thumbnail.
 */

import { useCallback, useEffect, useState } from "react";

const WIDTH = 168;
const HEIGHT = 118;
const PADDING = 6;

const TYPE_COLOUR = {
  User: "var(--node-user)",
  Role: "var(--node-role)",
  Resource: "var(--node-resource)",
};

export default function Minimap({ cyRef, version }) {
  const [model, setModel] = useState(null);

  const sample = useCallback(() => {
    const cy = cyRef.current;
    if (!cy || cy.nodes().length === 0) {
      setModel(null);
      return;
    }

    const bounds = cy.elements().boundingBox();
    const spanX = Math.max(bounds.w, 1);
    const spanY = Math.max(bounds.h, 1);
    const scale = Math.min((WIDTH - PADDING * 2) / spanX, (HEIGHT - PADDING * 2) / spanY);

    const project = (x, y) => ({
      x: PADDING + (x - bounds.x1) * scale,
      y: PADDING + (y - bounds.y1) * scale,
    });

    const nodes = cy.nodes().map((node) => {
      const position = node.position();
      const { x, y } = project(position.x, position.y);
      return { id: node.id(), x, y, type: node.data("type"), dim: node.hasClass("dimmed") };
    });

    const extent = cy.extent();
    const topLeft = project(extent.x1, extent.y1);
    const bottomRight = project(extent.x2, extent.y2);

    setModel({
      nodes,
      viewport: {
        x: topLeft.x,
        y: topLeft.y,
        width: Math.max(bottomRight.x - topLeft.x, 4),
        height: Math.max(bottomRight.y - topLeft.y, 4),
      },
      bounds,
      scale,
    });
  }, [cyRef]);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return undefined;

    sample();

    // Re-sample on pan and zoom, and once a layout settles.
    const onViewport = () => sample();
    cy.on("viewport", onViewport);
    cy.on("layoutstop", onViewport);

    return () => {
      cy.removeListener("viewport", onViewport);
      cy.removeListener("layoutstop", onViewport);
    };
  }, [cyRef, sample, version]);

  const jumpTo = (event) => {
    const cy = cyRef.current;
    if (!cy || !model) return;

    const rect = event.currentTarget.getBoundingClientRect();
    const localX = event.clientX - rect.left;
    const localY = event.clientY - rect.top;

    cy.animate(
      {
        center: {
          eles: undefined,
          position: {
            x: model.bounds.x1 + (localX - PADDING) / model.scale,
            y: model.bounds.y1 + (localY - PADDING) / model.scale,
          },
        },
      },
      { duration: 220 }
    );
  };

  if (!model) return null;

  return (
    <div className="minimap" aria-hidden="true">
      <svg
        viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
        width={WIDTH}
        height={HEIGHT}
        onClick={jumpTo}
        role="presentation"
      >
        <rect x="0" y="0" width={WIDTH} height={HEIGHT} className="minimap-bg" />

        {model.nodes.map((node) => (
          <circle
            key={node.id}
            cx={node.x}
            cy={node.y}
            r={node.type === "Resource" ? 1.4 : 2}
            fill={TYPE_COLOUR[node.type] || "var(--text-muted)"}
            opacity={node.dim ? 0.18 : 0.85}
          />
        ))}

        <rect
          className="minimap-viewport"
          x={model.viewport.x}
          y={model.viewport.y}
          width={model.viewport.width}
          height={model.viewport.height}
        />
      </svg>
    </div>
  );
}
