// Text helpers shared by every Slack message. Whatever comes from a webhook
// payload (titles, branch and file names, key titles, team names) is chosen by
// whoever made the change: it is escaped, bounded, and kept out of link syntax.

export const escapeSlack = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

/**
 * Escaped and at most `n` characters AS SLACK COUNTS THEM. Escaping makes text
 * longer ("&" becomes "&amp;"), so the limit is applied after it: Slack rejects
 * a section over 3000 characters, which would drop the whole alert. An entity
 * is never cut in half.
 */
export function safe(s: unknown, n: number): string {
  const raw = String(s ?? "");
  const escaped = escapeSlack(raw.slice(0, n)); // escaping never shortens, so the first n characters are enough
  if (raw.length <= n && escaped.length <= n) return escaped;
  return `${escaped.slice(0, n - 1).replace(/&[a-z]{0,3}$/, "")}…`;
}

/** Shown as code; the text cannot close the code span it is in. */
export const code = (s: unknown, n: number) => `\`${safe(String(s ?? "").replace(/`/g, "'"), n)}\``;

const MAX_URL = 500;

/**
 * `<url|label>` when the URL is a GitHub page that fits inside Slack's link
 * syntax; otherwise the label alone. `label` must already be escaped.
 */
export function link(url: unknown, label: string): string {
  const ok = typeof url === "string" && url.startsWith("https://github.com/") && url.length <= MAX_URL && !/[\s<>|]/.test(url);
  return ok ? `<${url}|${label}>` : label;
}
