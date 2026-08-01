/**
 * Cytoscape interaction logic, kept out of the view.
 *
 * The graph page has a lot of behaviour — focus, filtering, search, path
 * animation, context menus — and mixing that with JSX produced a component
 * nobody could follow. This hook owns everything that touches the Cytoscape
 * instance; the page owns layout and controls.
 */

import { useCallback, useEffect, useRef, useState } from "react";

export const LAYOUTS = {
  hierarchy: {
    label: "Hierarchy",
    hint: "Shows escalation depth — attackers move downward",
    options: {
      name: "breadthfirst",
      directed: true,
      spacingFactor: 1.35,
      padding: 45,
      animate: true,
      animationDuration: 420,
      nodeDimensionsIncludeLabels: true,
    },
  },
  organic: {
    label: "Organic",
    hint: "Clusters densely connected identities together",
    options: {
      name: "cose",
      idealEdgeLength: 95,
      nodeRepulsion: 11000,
      padding: 45,
      animate: true,
      animationDuration: 700,
      randomize: false,
      nodeDimensionsIncludeLabels: true,
    },
  },
  concentric: {
    label: "Concentric",
    hint: "Most connected identities at the centre",
    options: {
      name: "concentric",
      padding: 45,
      animate: true,
      animationDuration: 420,
      concentric: (node) => node.degree(),
      levelWidth: () => 2,
    },
  },
  grid: {
    label: "Grid",
    hint: "Even spacing — useful for reading labels",
    options: { name: "grid", padding: 45, animate: true, animationDuration: 320 },
  },
};

const ANIMATION_STEP_MS = 620;

export function useGraphController(cyRef) {
  const [selection, setSelection] = useState(null);
  const [edgeSelection, setEdgeSelection] = useState(null);
  const [contextMenu, setContextMenu] = useState(null);
  const [animating, setAnimating] = useState(false);
  const animationTimers = useRef([]);

  const clearTimers = useCallback(() => {
    animationTimers.current.forEach(clearTimeout);
    animationTimers.current = [];
  }, []);

  useEffect(() => clearTimers, [clearTimers]);

  /** Remove every emphasis class, returning the graph to its resting state. */
  const resetEmphasis = useCallback(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.elements().removeClass("dimmed highlighted path-step path-pulse");
  }, [cyRef]);

  const clearSelection = useCallback(() => {
    clearTimers();
    resetEmphasis();
    setSelection(null);
    setEdgeSelection(null);
    setContextMenu(null);
    setAnimating(false);
  }, [clearTimers, resetEmphasis]);

  /**
   * Dim everything except a node and its immediate neighbourhood.
   *
   * On a graph of any size the useful question is never "what does everything
   * look like" but "what touches this one thing".
   */
  const focusNode = useCallback(
    (nodeId) => {
      const cy = cyRef.current;
      if (!cy) return;

      const node = cy.getElementById(nodeId);
      if (!node.length) return;

      clearTimers();
      resetEmphasis();
      cy.elements().addClass("dimmed");
      node.closedNeighborhood().removeClass("dimmed").addClass("highlighted");

      setSelection({
        id: node.id(),
        type: node.data("type"),
        resourceType: node.data("resource_type"),
        privileged: node.hasClass("privileged"),
        outgoing: node.outgoers("node").map((n) => n.id()),
        incoming: node.incomers("node").map((n) => n.id()),
        escalations: node
          .outgoers("edge")
          .filter((edge) => edge.data("type") === "CAN_ESCALATE")
          .map((edge) => ({ to: edge.target().id(), method: edge.data("method") })),
      });
      setEdgeSelection(null);
    },
    [cyRef, clearTimers, resetEmphasis]
  );

  /** Expand one hop out from the focused node, widening the visible context. */
  const expandNeighbourhood = useCallback(
    (nodeId) => {
      const cy = cyRef.current;
      if (!cy) return;

      const node = cy.getElementById(nodeId);
      if (!node.length) return;

      // Two hops rather than one: a single hop from a role usually shows only
      // the roles it can assume, not what those in turn reach, which is the
      // part that makes a path dangerous.
      const scope = node.closedNeighborhood().union(node.closedNeighborhood().closedNeighborhood());

      resetEmphasis();
      cy.elements().addClass("dimmed");
      scope.removeClass("dimmed").addClass("highlighted");
    },
    [cyRef, resetEmphasis]
  );

  /**
   * Walk an attack path one hop at a time.
   *
   * A path drawn all at once is a shape; a path drawn hop by hop is a story,
   * and the order is the part that makes the escalation legible.
   */
  const animatePath = useCallback(
    (nodeNames) => {
      const cy = cyRef.current;
      if (!cy || nodeNames.length < 2) return;

      clearTimers();
      resetEmphasis();
      setAnimating(true);
      cy.elements().addClass("dimmed");

      nodeNames.forEach((name, index) => {
        const timer = setTimeout(() => {
          const node = cy.getElementById(name);
          if (!node.length) return;

          node.removeClass("dimmed").addClass("path-step path-pulse");

          if (index > 0) {
            const previous = cy.getElementById(nodeNames[index - 1]);
            previous
              .edgesTo(node)
              .removeClass("dimmed")
              .addClass("path-step");
          }

          if (index === nodeNames.length - 1) {
            setAnimating(false);
            // Frame the whole path once it is drawn.
            const path = cy.collection(
              nodeNames.map((entry) => cy.getElementById(entry)).filter((entry) => entry.length)
            );
            if (path.length) cy.animate({ fit: { eles: path, padding: 90 }, duration: 420 });
          }
        }, index * ANIMATION_STEP_MS);

        animationTimers.current.push(timer);
      });
    },
    [cyRef, clearTimers, resetEmphasis]
  );

  /** Highlight a path immediately, without the walk-through. */
  const highlightPath = useCallback(
    (nodeNames) => {
      const cy = cyRef.current;
      if (!cy || !nodeNames.length) return;

      clearTimers();
      resetEmphasis();
      cy.elements().addClass("dimmed");

      nodeNames.forEach((name, index) => {
        const node = cy.getElementById(name);
        if (!node.length) return;
        node.removeClass("dimmed").addClass("path-step");
        if (index > 0) {
          cy.getElementById(nodeNames[index - 1])
            .edgesTo(node)
            .removeClass("dimmed")
            .addClass("path-step");
        }
      });
    },
    [cyRef, clearTimers, resetEmphasis]
  );

  /** Centre on a node and pulse it, used by search results. */
  const revealNode = useCallback(
    (nodeId) => {
      const cy = cyRef.current;
      if (!cy) return;
      const node = cy.getElementById(nodeId);
      if (!node.length) return;

      cy.animate({ center: { eles: node }, zoom: 1.4, duration: 380 });
      focusNode(nodeId);
    },
    [cyRef, focusNode]
  );

  const zoomBy = useCallback(
    (factor) => {
      const cy = cyRef.current;
      if (!cy) return;
      cy.animate({ zoom: cy.zoom() * factor, renderedPosition: _centre(cy) }, { duration: 180 });
    },
    [cyRef]
  );

  const fitAll = useCallback(() => {
    const cy = cyRef.current;
    if (!cy) return;
    resetEmphasis();
    cy.animate({ fit: { padding: 45 }, duration: 300 });
  }, [cyRef, resetEmphasis]);

  // ── Event wiring ──────────────────────────────────────────────────────────

  const attachHandlers = useCallback(
    (cy) => {
      cy.on("tap", "node", (event) => {
        setContextMenu(null);
        focusNode(event.target.id());
      });

      cy.on("tap", "edge", (event) => {
        const edge = event.target;
        setContextMenu(null);
        setSelection(null);
        setEdgeSelection({
          source: edge.source().id(),
          target: edge.target().id(),
          type: edge.data("type"),
          method: edge.data("method"),
          severity: edge.data("severity"),
          permissions: edge.data("permissions") || [],
          effort: edge.data("effort"),
        });

        resetEmphasis();
        cy.elements().addClass("dimmed");
        edge.union(edge.connectedNodes()).removeClass("dimmed").addClass("highlighted");
      });

      cy.on("cxttap", "node", (event) => {
        event.originalEvent?.preventDefault();
        const { x, y } = event.renderedPosition || { x: 0, y: 0 };
        setContextMenu({ nodeId: event.target.id(), type: event.target.data("type"), x, y });
      });

      cy.on("tap", (event) => {
        if (event.target === cy) clearSelection();
      });

      // Suppress the browser menu so the graph's own can take its place.
      cy.container()?.addEventListener("contextmenu", (event) => event.preventDefault());
    },
    [focusNode, resetEmphasis, clearSelection]
  );

  return {
    selection,
    edgeSelection,
    contextMenu,
    animating,
    setContextMenu,
    attachHandlers,
    focusNode,
    expandNeighbourhood,
    animatePath,
    highlightPath,
    revealNode,
    clearSelection,
    zoomBy,
    fitAll,
  };
}

function _centre(cy) {
  const container = cy.container();
  return { x: (container?.clientWidth || 0) / 2, y: (container?.clientHeight || 0) / 2 };
}
