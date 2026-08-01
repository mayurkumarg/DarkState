/**
 * Charts.
 *
 * Hand-built SVG rather than a charting library. The product needs five simple
 * chart types; pulling in Recharts or Chart.js would add ~150 KB to the bundle
 * and a theming layer to fight, for shapes that are a few dozen lines each.
 * These also inherit the design tokens directly, so charts cannot drift from
 * the rest of the interface.
 *
 * Every chart is presentational and accessible: colour is never the only
 * carrier of meaning, and each has a text alternative.
 */

import { severity as normaliseSeverity } from "../lib/format";

const SEVERITY_VAR = {
  CRITICAL: "var(--critical)",
  HIGH: "var(--high)",
  MEDIUM: "var(--medium)",
  LOW: "var(--low)",
  INFO: "var(--none)",
  NONE: "var(--none)",
};

const GRADE_VAR = {
  A: "var(--low)",
  B: "#7dd35f",
  C: "var(--medium)",
  D: "var(--high)",
  F: "var(--critical)",
};

/* ── Posture gauge ────────────────────────────────────────────────────────── */

/**
 * The headline score, as a 240-degree arc with the letter grade inside.
 * An arc rather than a full ring so the empty span reads as "room to improve".
 */
export function PostureGauge({ score = 0, grade = "A", label = "", size = 190 }) {
  const SWEEP = 240;
  const START = 150;
  const radius = size / 2 - 18;
  const centre = size / 2;
  const colour = GRADE_VAR[grade] || "var(--accent)";

  const arc = (fromDeg, toDeg) => {
    const point = (deg) => {
      const rad = (deg * Math.PI) / 180;
      return [centre + radius * Math.cos(rad), centre + radius * Math.sin(rad)];
    };
    const [x1, y1] = point(fromDeg);
    const [x2, y2] = point(toDeg);
    const large = Math.abs(toDeg - fromDeg) > 180 ? 1 : 0;
    return `M ${x1} ${y1} A ${radius} ${radius} 0 ${large} 1 ${x2} ${y2}`;
  };

  const filled = START + (Math.max(0, Math.min(100, score)) / 100) * SWEEP;

  return (
    <div className="gauge" style={{ width: size, height: size * 0.82 }}>
      <svg
        viewBox={`0 0 ${size} ${size * 0.82}`}
        role="img"
        aria-label={`Security posture ${score} out of 100, grade ${grade}`}
      >
        <path
          d={arc(START, START + SWEEP)}
          fill="none"
          stroke="var(--surface-overlay)"
          strokeWidth="13"
          strokeLinecap="round"
        />
        <path
          d={arc(START, filled)}
          fill="none"
          stroke={colour}
          strokeWidth="13"
          strokeLinecap="round"
          className="gauge-fill"
        />
      </svg>

      <div className="gauge-centre">
        <div className="gauge-grade" style={{ color: colour }}>
          {grade}
        </div>
        <div className="gauge-score">{score}<span className="gauge-max">/100</span></div>
        {label && <div className="gauge-label">{label}</div>}
      </div>
    </div>
  );
}

/* ── Severity distribution ────────────────────────────────────────────────── */

/** Horizontal stacked bar showing how findings break down by severity. */
export function SeverityBar({ counts = {}, total, onSelect }) {
  const order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
  const sum = total ?? order.reduce((acc, level) => acc + (counts[level] || 0), 0);

  if (!sum) {
    return <div className="severity-bar is-empty" aria-label="No findings" />;
  }

  return (
    <>
      <div className="severity-bar" role="img" aria-label={_severityLabel(counts)}>
        {order.map((level) => {
          const value = counts[level] || 0;
          if (!value) return null;
          return (
            <button
              key={level}
              type="button"
              className="severity-segment"
              style={{ width: `${(value / sum) * 100}%`, background: SEVERITY_VAR[level] }}
              title={`${value} ${level.toLowerCase()}`}
              onClick={onSelect ? () => onSelect(level) : undefined}
              aria-label={`${value} ${level.toLowerCase()} findings`}
              disabled={!onSelect}
            />
          );
        })}
      </div>

      <div className="severity-legend">
        {order.map((level) => {
          const value = counts[level] || 0;
          if (!value) return null;
          return (
            <button
              key={level}
              type="button"
              className="severity-key"
              onClick={onSelect ? () => onSelect(level) : undefined}
              disabled={!onSelect}
            >
              <span className="legend-swatch" style={{ background: SEVERITY_VAR[level] }} />
              <span className="text-secondary">{level.toLowerCase()}</span>
              <strong>{value}</strong>
            </button>
          );
        })}
      </div>
    </>
  );
}

function _severityLabel(counts) {
  const parts = Object.entries(counts)
    .filter(([, value]) => value)
    .map(([level, value]) => `${value} ${level.toLowerCase()}`);
  return parts.length ? `Findings by severity: ${parts.join(", ")}` : "No findings";
}

/* ── Category scores ──────────────────────────────────────────────────────── */

/** Ranked horizontal bars, worst category first. */
export function CategoryBars({ categories = [], onSelect }) {
  if (!categories.length) return null;

  return (
    <div className="category-bars">
      {categories.map((entry) => {
        const colour =
          entry.score >= 80 ? "var(--low)" : entry.score >= 60 ? "var(--medium)" : "var(--critical)";

        return (
          <button
            key={entry.category}
            type="button"
            className="category-row"
            onClick={onSelect ? () => onSelect(entry.category) : undefined}
            disabled={!onSelect}
          >
            <span className="category-name">{entry.category}</span>
            <span className="category-track">
              <span
                className="category-fill"
                style={{ width: `${entry.score}%`, background: colour }}
              />
            </span>
            <span className="category-score" style={{ color: colour }}>
              {entry.score}
            </span>
            <span className="category-count text-muted">
              {entry.findings || 0}
            </span>
          </button>
        );
      })}
    </div>
  );
}

/* ── Trend ────────────────────────────────────────────────────────────────── */

/**
 * Posture over time.
 *
 * Fixed 0-100 y-axis rather than auto-scaling to the data: auto-scaling makes a
 * two-point drift look like a collapse, which is exactly the wrong impression
 * for a security metric.
 */
export function TrendChart({ points = [], height = 150 }) {
  if (points.length < 2) {
    return (
      <div className="trend-empty">
        {points.length === 1
          ? "One snapshot captured. Take another after remediating to see the trend."
          : "No snapshots yet — capture one to start tracking posture over time."}
      </div>
    );
  }

  const width = 560;
  const padding = { top: 12, right: 12, bottom: 22, left: 30 };
  const plotWidth = width - padding.left - padding.right;
  const plotHeight = height - padding.top - padding.bottom;

  const x = (index) => padding.left + (index / (points.length - 1)) * plotWidth;
  const y = (score) => padding.top + (1 - score / 100) * plotHeight;

  const line = points.map((point, index) => `${x(index)},${y(point.score)}`).join(" ");
  const area = `${padding.left},${y(0)} ${line} ${x(points.length - 1)},${y(0)}`;

  const latest = points[points.length - 1];
  const previous = points[points.length - 2];
  const improving = latest.score >= previous.score;
  const stroke = improving ? "var(--low)" : "var(--critical)";

  return (
    <svg
      className="trend-chart"
      viewBox={`0 0 ${width} ${height}`}
      preserveAspectRatio="none"
      role="img"
      aria-label={`Posture trend: ${points.length} snapshots, latest score ${latest.score}`}
    >
      {[0, 50, 100].map((tick) => (
        <g key={tick}>
          <line
            x1={padding.left}
            x2={width - padding.right}
            y1={y(tick)}
            y2={y(tick)}
            stroke="var(--border-subtle)"
            strokeDasharray="3 3"
          />
          <text x={4} y={y(tick) + 4} className="trend-tick">
            {tick}
          </text>
        </g>
      ))}

      <polygon points={area} fill={stroke} opacity="0.1" />
      <polyline points={line} fill="none" stroke={stroke} strokeWidth="2" strokeLinejoin="round" />

      {points.map((point, index) => (
        <circle
          key={point.captured_at}
          cx={x(index)}
          cy={y(point.score)}
          r={index === points.length - 1 ? 4.5 : 3}
          fill={stroke}
        >
          <title>
            {new Date(point.captured_at).toLocaleString()} — score {point.score} ({point.grade}),{" "}
            {point.total_findings} findings
          </title>
        </circle>
      ))}
    </svg>
  );
}

/* ── Compliance ring ──────────────────────────────────────────────────────── */

/** Compact donut for a single framework's pass rate. */
export function ComplianceRing({ rate = 0, size = 64, label }) {
  const radius = size / 2 - 5;
  const circumference = 2 * Math.PI * radius;
  const colour = rate >= 90 ? "var(--low)" : rate >= 70 ? "var(--medium)" : "var(--critical)";

  return (
    <div className="compliance-ring" style={{ width: size, height: size }}>
      <svg viewBox={`0 0 ${size} ${size}`} role="img" aria-label={`${label}: ${rate}% passing`}>
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="var(--surface-overlay)"
          strokeWidth="5"
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={colour}
          strokeWidth="5"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={circumference * (1 - rate / 100)}
          transform={`rotate(-90 ${size / 2} ${size / 2})`}
        />
      </svg>
      <span className="compliance-ring-value" style={{ color: colour }}>
        {rate}%
      </span>
    </div>
  );
}

/* ── Exposure meter ───────────────────────────────────────────────────────── */

/** Small inline bar used on finding cards to show graph exposure. */
export function ExposureMeter({ value = 0, severity }) {
  const colour = SEVERITY_VAR[normaliseSeverity(severity)] || "var(--accent)";

  return (
    <span className="exposure-meter" title={`Exposure ${value}/100`}>
      <span className="exposure-track">
        <span className="exposure-fill" style={{ width: `${value}%`, background: colour }} />
      </span>
      <span className="exposure-value">{value}</span>
    </span>
  );
}
