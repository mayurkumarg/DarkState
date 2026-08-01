/** Shared display helpers. */

export const SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"];

/** Normalise any severity-ish value into a token the CSS understands. */
export function severity(value) {
  const upper = String(value || "NONE").toUpperCase();
  return SEVERITY_ORDER.includes(upper) ? upper : "NONE";
}

/** Map a 0-100 score onto a severity band. Mirrors the backend's thresholds. */
export function scoreSeverity(score) {
  if (score > 70) return "CRITICAL";
  if (score > 50) return "HIGH";
  if (score > 25) return "MEDIUM";
  return "LOW";
}

export function pluralise(count, singular, plural) {
  return `${count} ${count === 1 ? singular : plural || `${singular}s`}`;
}

/** Truncate a long identifier for display without losing its distinctive tail. */
export function shorten(value, max = 28) {
  const text = String(value ?? "");
  if (text.length <= max) return text;
  return `${text.slice(0, max - 9)}...${text.slice(-6)}`;
}

/** Copy text to the clipboard, resolving to whether it worked. */
export async function copyToClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

/** Read an error thrown by the API client into a display string. */
export function errorMessage(error) {
  if (!error) return "Something went wrong.";
  return error.message || String(error);
}
