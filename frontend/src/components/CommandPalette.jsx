/**
 * Command palette (Ctrl/Cmd + K).
 *
 * One entry point to everything: navigate, switch scenario, run an action, or
 * jump to any identity, resource, or finding by name. In a product where the
 * interesting entity is usually a role name someone already knows, making them
 * choose the right page first is friction with no purpose.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";

import { useScenario } from "../context/ScenarioContext";
import * as api from "../lib/api";

const NAVIGATION = [
  { id: "nav-dashboard", label: "Dashboard", hint: "Overview", to: "/", icon: "▤" },
  { id: "nav-findings", label: "Findings", hint: "Security issues", to: "/findings", icon: "⚠" },
  { id: "nav-compliance", label: "Compliance", hint: "CIS and NIST", to: "/compliance", icon: "✓" },
  { id: "nav-graph", label: "Graph", hint: "Visualise", to: "/graph", icon: "◈" },
  { id: "nav-paths", label: "Attack Paths", hint: "Escalation routes", to: "/attack-paths", icon: "⇢" },
  { id: "nav-blast", label: "Blast Radius", hint: "Compromise impact", to: "/blast-radius", icon: "◉" },
  { id: "nav-remediation", label: "Remediation", hint: "Minimum cut", to: "/remediation", icon: "✂" },
  { id: "nav-advanced", label: "Advanced", hint: "Cycles, simulation", to: "/advanced", icon: "⬡" },
  { id: "nav-policy", label: "Policy Parser", hint: "Analyse a policy", to: "/policy", icon: "⌗" },
  { id: "nav-reports", label: "Reports", hint: "Export", to: "/reports", icon: "▦" },
  { id: "nav-cloud", label: "Cloud Source", hint: "LocalStack or AWS", to: "/aws-setup", icon: "☁" },
];

const SEARCH_DEBOUNCE_MS = 180;

export default function CommandPalette() {
  const navigate = useNavigate();
  const { scenarios, selected, setSelected } = useScenario();

  const [open, setOpen] = useState(false);
  const [term, setTerm] = useState("");
  const [remote, setRemote] = useState(null);
  const [active, setActive] = useState(0);
  const inputRef = useRef(null);
  const listRef = useRef(null);

  // ── Open and close ────────────────────────────────────────────────────────

  useEffect(() => {
    const onKeyDown = (event) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setOpen((isOpen) => !isOpen);
      }
      if (event.key === "Escape") setOpen(false);
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  useEffect(() => {
    if (open) {
      setTerm("");
      setRemote(null);
      setActive(0);
      // Focus after the element is actually in the DOM.
      requestAnimationFrame(() => inputRef.current?.focus());
    }
  }, [open]);

  // ── Remote search ─────────────────────────────────────────────────────────

  useEffect(() => {
    if (!open || term.trim().length < 2) {
      setRemote(null);
      return undefined;
    }

    let cancelled = false;
    const timer = setTimeout(async () => {
      try {
        const results = await api.search(term.trim(), selected);
        if (!cancelled) setRemote(results);
      } catch {
        if (!cancelled) setRemote(null);
      }
    }, SEARCH_DEBOUNCE_MS);

    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [term, open, selected]);

  // ── Result assembly ───────────────────────────────────────────────────────

  const groups = useMemo(() => {
    const needle = term.trim().toLowerCase();
    const result = [];

    const pages = NAVIGATION.filter(
      (item) => !needle || item.label.toLowerCase().includes(needle)
    );
    if (pages.length) {
      result.push({
        heading: "Go to",
        items: pages.map((page) => ({
          key: page.id,
          icon: page.icon,
          label: page.label,
          hint: page.hint,
          run: () => navigate(page.to),
        })),
      });
    }

    const matchingScenarios = scenarios.filter(
      (scenario) => !needle || scenario.name.toLowerCase().includes(needle)
    );
    if (matchingScenarios.length) {
      result.push({
        heading: "Switch scenario",
        items: matchingScenarios.slice(0, 5).map((scenario) => ({
          key: `scenario-${scenario.name}`,
          icon: "◇",
          label: scenario.name,
          hint:
            scenario.name === selected
              ? "active"
              : `${scenario.nodes} nodes · ${scenario.relationships} edges`,
          run: () => setSelected(scenario.name),
        })),
      });
    }

    if (remote) {
      const { identities, resources, findings } = remote.results;

      if (identities.length) {
        result.push({
          heading: "Identities",
          items: identities.map((entry) => ({
            key: `identity-${entry.id}`,
            icon: entry.type === "User" ? "◍" : "◆",
            label: entry.label,
            hint: `${entry.type}${entry.privileged ? " · privileged" : ""} · reaches ${entry.can_reach}`,
            run: () => navigate(`/attack-paths?identity=${encodeURIComponent(entry.id)}`),
          })),
        });
      }

      if (findings.length) {
        result.push({
          heading: "Findings",
          items: findings.map((entry) => ({
            key: `finding-${entry.id}`,
            icon: "⚠",
            label: entry.label,
            hint: `${entry.severity} · ${entry.entity}`,
            severity: entry.severity,
            run: () => navigate(`/findings?entity=${encodeURIComponent(entry.entity)}`),
          })),
        });
      }

      if (resources.length) {
        result.push({
          heading: "Resources",
          items: resources.map((entry) => ({
            key: `resource-${entry.id}`,
            icon: "▣",
            label: entry.label,
            hint: `${entry.resource_type} · ${entry.accessible_by} principal(s)`,
            run: () => navigate(`/graph?focus=${encodeURIComponent(entry.id)}`),
          })),
        });
      }
    }

    return result;
  }, [term, remote, scenarios, selected, navigate, setSelected]);

  const flat = useMemo(() => groups.flatMap((group) => group.items), [groups]);

  // ── Keyboard navigation ───────────────────────────────────────────────────

  const activate = useCallback(
    (index) => {
      const item = flat[index];
      if (!item) return;
      item.run();
      setOpen(false);
    },
    [flat]
  );

  const onKeyDown = (event) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setActive((current) => (current + 1) % Math.max(flat.length, 1));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setActive((current) => (current - 1 + flat.length) % Math.max(flat.length, 1));
    } else if (event.key === "Enter") {
      event.preventDefault();
      activate(active);
    }
  };

  // Keep the highlighted row in view as the selection moves.
  useEffect(() => {
    listRef.current
      ?.querySelector(`[data-index="${active}"]`)
      ?.scrollIntoView({ block: "nearest" });
  }, [active]);

  useEffect(() => setActive(0), [term]);

  if (!open) return null;

  let cursor = -1;

  return (
    <div className="palette-backdrop" onMouseDown={() => setOpen(false)}>
      <div
        className="palette"
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        onMouseDown={(event) => event.stopPropagation()}
      >
        <div className="palette-input-row">
          <span className="palette-icon" aria-hidden="true">
            ⌕
          </span>
          <input
            ref={inputRef}
            className="palette-input"
            value={term}
            onChange={(event) => setTerm(event.target.value)}
            onKeyDown={onKeyDown}
            placeholder="Search identities, findings, resources, or jump to a page..."
            aria-label="Search"
            autoComplete="off"
            spellCheck={false}
          />
          <kbd className="palette-kbd">esc</kbd>
        </div>

        <div className="palette-results" ref={listRef}>
          {flat.length === 0 ? (
            <div className="palette-empty">
              {term.trim().length === 1
                ? "Keep typing to search..."
                : `No matches for "${term}".`}
            </div>
          ) : (
            groups.map((group) => (
              <div key={group.heading} className="palette-group">
                <div className="palette-heading">{group.heading}</div>
                {group.items.map((item) => {
                  cursor += 1;
                  const index = cursor;
                  return (
                    <button
                      key={item.key}
                      type="button"
                      data-index={index}
                      className={`palette-item${index === active ? " is-active" : ""}`}
                      onMouseEnter={() => setActive(index)}
                      onClick={() => activate(index)}
                    >
                      <span
                        className="palette-item-icon"
                        style={item.severity ? { color: "var(--severity)" } : undefined}
                        data-severity={item.severity}
                        aria-hidden="true"
                      >
                        {item.icon}
                      </span>
                      <span className="palette-item-label">{item.label}</span>
                      {item.hint && <span className="palette-item-hint">{item.hint}</span>}
                    </button>
                  );
                })}
              </div>
            ))
          )}
        </div>

        <div className="palette-footer">
          <span>
            <kbd>↑</kbd> <kbd>↓</kbd> navigate
          </span>
          <span>
            <kbd>↵</kbd> select
          </span>
          <span>
            <kbd>ctrl</kbd> <kbd>k</kbd> toggle
          </span>
        </div>
      </div>
    </div>
  );
}
