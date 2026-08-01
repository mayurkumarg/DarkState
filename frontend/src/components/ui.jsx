/**
 * Shared presentational components.
 *
 * These exist so every page renders a card, a badge, an empty state, or an
 * error the same way. Pages previously each rolled their own with inline
 * styles, which is why the same concept looked different on every screen.
 */

import { severity as normaliseSeverity } from "../lib/format";

/* ── Page scaffolding ───────────────────────────────────────────────────── */

export function PageHeader({ title, description, actions }) {
  return (
    <header className="page-header">
      <div className="page-header-row">
        <div>
          <h2>{title}</h2>
          {description && <p>{description}</p>}
        </div>
        {actions && <div className="flex gap-2 wrap">{actions}</div>}
      </div>
    </header>
  );
}

export function Card({ title, subtitle, actions, children, className = "", style }) {
  return (
    <section className={`card ${className}`} style={style}>
      {(title || actions) && (
        <div className="card-header">
          <div>
            {title && <h3 className="card-title">{title}</h3>}
            {subtitle && <p className="card-subtitle">{subtitle}</p>}
          </div>
          {actions && <div className="flex gap-2 wrap">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

/* ── Data display ───────────────────────────────────────────────────────── */

export function StatCard({ label, value, hint, tone = "accent" }) {
  return (
    <div className="stat-card">
      <div className={`stat-value stat-${tone}`}>{value}</div>
      <div className="stat-label">{label}</div>
      {hint && <div className="stat-hint">{hint}</div>}
    </div>
  );
}

export function Badge({ level, children, variant }) {
  if (variant) return <span className={`badge badge-${variant}`}>{children}</span>;

  const token = normaliseSeverity(level);
  return (
    <span className="badge" data-severity={token}>
      {children ?? token}
    </span>
  );
}

export function Tags({ items, max = 6 }) {
  if (!items?.length) return <span className="text-muted text-sm">none</span>;

  const shown = items.slice(0, max);
  const hidden = items.length - shown.length;

  return (
    <div className="tag-list">
      {shown.map((item) => (
        <span key={item} className="tag">
          {item}
        </span>
      ))}
      {hidden > 0 && <span className="tag">+{hidden} more</span>}
    </div>
  );
}

/**
 * A circular 0-100 score ring.
 *
 * Drawn with an SVG arc rather than a bordered div so the ring actually
 * communicates the magnitude instead of just carrying its colour.
 */
export function ScoreRing({ score, level, caption = "risk score" }) {
  const RADIUS = 48;
  const CIRCUMFERENCE = 2 * Math.PI * RADIUS;
  const clamped = Math.max(0, Math.min(100, score || 0));

  return (
    <div className="score-ring" data-severity={normaliseSeverity(level)}>
      <svg viewBox="0 0 112 112" aria-hidden="true">
        <circle className="ring-track" cx="56" cy="56" r={RADIUS} fill="none" strokeWidth="7" />
        <circle
          className="ring-fill"
          cx="56"
          cy="56"
          r={RADIUS}
          fill="none"
          strokeWidth="7"
          strokeDasharray={CIRCUMFERENCE}
          strokeDashoffset={CIRCUMFERENCE * (1 - clamped / 100)}
        />
      </svg>
      <div style={{ textAlign: "center" }}>
        <div className="score-number">{clamped}</div>
        <div className="score-caption">{caption}</div>
      </div>
    </div>
  );
}

export function Meter({ label, value, max, tone }) {
  const percent = max > 0 ? Math.min(100, (value / max) * 100) : 0;
  return (
    <div className="meter-row">
      <span className="meter-label">{label}</span>
      <div className="meter-track">
        <div
          className="meter-fill"
          style={{ width: `${percent}%`, background: tone || "var(--accent)" }}
        />
      </div>
      <span className="meter-value">
        {value}
        {max ? <span className="text-muted">/{max}</span> : null}
      </span>
    </div>
  );
}

/* ── States ─────────────────────────────────────────────────────────────── */

export function Loading({ label = "Analysing..." }) {
  return (
    <div className="loading-state">
      <span className="spinner" />
      <span>{label}</span>
    </div>
  );
}

export function EmptyState({ icon = "○", title, children, action }) {
  return (
    <div className="empty-state">
      <div className="empty-icon">{icon}</div>
      {title && <div className="empty-title">{title}</div>}
      {children && <div className="empty-body">{children}</div>}
      {action}
    </div>
  );
}

export function Alert({ tone = "info", title, children, onDismiss }) {
  return (
    <div className={`alert alert-${tone}`} role={tone === "error" ? "alert" : "status"}>
      <div className="alert-body">
        {title && <div className="alert-title">{title}</div>}
        <div>{children}</div>
      </div>
      {onDismiss && (
        <button className="btn btn-ghost btn-sm" onClick={onDismiss} aria-label="Dismiss">
          ×
        </button>
      )}
    </div>
  );
}

export function ErrorState({ error, onRetry }) {
  if (!error) return null;

  const isNetwork = error.code === "network_error";

  return (
    <Alert tone="error" title={isNetwork ? "Cannot reach the backend" : "Request failed"}>
      {error.message}
      {isNetwork && (
        <div className="text-sm" style={{ marginTop: 8, opacity: 0.9 }}>
          Start the stack with <code className="mono">docker compose up</code>, then retry.
        </div>
      )}
      {onRetry && (
        <div style={{ marginTop: 12 }}>
          <button className="btn btn-secondary btn-sm" onClick={onRetry}>
            Retry
          </button>
        </div>
      )}
    </Alert>
  );
}

/**
 * Shown when a page needs a scenario but none is selected.
 * Every analysis page hits this state, so it is worth being explicit.
 */
export function NoScenario({ children }) {
  return (
    <EmptyState icon="◇" title="No scenario selected">
      {children ||
        "Choose a scenario in the sidebar, or load the demo from the Dashboard to get started."}
    </EmptyState>
  );
}

/* ── Controls ───────────────────────────────────────────────────────────── */

export function Button({ variant = "secondary", size, loading, className = "", children, ...props }) {
  // The caller's className is merged rather than spread over ours — passing
  // `className="btn-block"` used to replace the base button styling entirely.
  return (
    <button
      {...props}
      className={`btn btn-${variant}${size ? ` btn-${size}` : ""}${className ? ` ${className}` : ""}`}
      disabled={loading || props.disabled}
    >
      {loading && <span className="spinner" />}
      {children}
    </button>
  );
}

export function Field({ label, hint, error, children }) {
  return (
    <div className="field">
      {label && <label className="label">{label}</label>}
      {children}
      {error ? (
        <div className="hint" style={{ color: "var(--critical)" }}>
          {error}
        </div>
      ) : (
        hint && <div className="hint">{hint}</div>
      )}
    </div>
  );
}
