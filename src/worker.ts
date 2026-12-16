// pr-sentinel: scans every pull request and every push across the org and
// alerts Slack immediately when a change looks like an attack.
//
// Fed by an org webhook (events: pull_request, push, plus the org-level events
// in audit.ts AUDIT_EVENTS). It never runs code from
// the change: it reads the diff as text through a short-lived, read-only
// GitHub App token, applies deterministic rules, then asks an AI model for a
// second opinion. Rules alert on their own; the AI can only add.

import { verifySignature } from "./webhook.ts";
import { isVersionOnlyChange, matchKnownAutomation, scanBranch, scanFiles, scanMessages, worst, type ChangedFile, type Finding } from "./rules.ts";
import type { AiBinding, AiVerdict } from "./ai.ts";
import { reviewDiff, type ClaudeEnv } from "./claude.ts";
import { appJwt, importPkcs8, mintInstallationToken } from "./github.ts";
import { AUDIT_EVENTS, auditSlackMessage, classifyAudit } from "./audit.ts";

export interface Env {
  WEBHOOK_SECRET: string;
  SLACK_WEBHOOK_URL: string;
  APP_PRIVATE_KEY: string;
  APP_ID: string;
  APP_INSTALLATION_ID: string;
  ORG: string;
  AI: AiBinding;
  // Claude via LiteLLM over Workers VPC (claude.ts); Workers AI is the fallback.
  LITELLM_KEY?: string;
  LITELLM_BASE_URL?: string;
  LITELLM_VPC?: ClaudeEnv["LITELLM_VPC"];
  CLAUDE_MODEL?: string;
}

const API = "https://api.github.com";
const UA = "aswincloud-pr-sentinel";

interface Change {
  kind: "pull_request" | "push";
  repo: string; // owner/name
  title: string;
  url: string;
  actor: string;
  ref: string;
  messages: string[];
  files: ChangedFile[];
  forced?: boolean;
  toDefault?: boolean;
  /** Set when the diff we could fetch is known to be incomplete; never quiet. */
  partial?: string;
}

async function readToken(env: Env, repo: string): Promise<string> {
  const jwt = await appJwt(env.APP_ID, await importPkcs8(env.APP_PRIVATE_KEY));
  const t = await mintInstallationToken(jwt, env.APP_INSTALLATION_ID, [repo], { contents: "read", pull_requests: "read", metadata: "read" });
  return t.token;
}

async function gh<T>(token: string, path: string): Promise<T> {
  const r = await fetch(`${API}${path}`, {
    headers: { Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json", "User-Agent": UA, "X-GitHub-Api-Version": "2022-11-28" },
  });
  if (!r.ok) throw new Error(`GitHub ${path} -> ${r.status}`);
  return (await r.json()) as T;
}

// GitHub list endpoints return at most 100 items per page. Read them all (up to
// a cap that keeps us inside the Worker's subrequest budget) so a payload can't
// hide behind the first page of a padded change.
const PAGE = 100;
const MAX_FILE_PAGES = 10;
// The compare and single-commit endpoints stop at 300 files.
const COMPARE_FILE_CAP = 300;

async function ghPages<T>(token: string, path: string, maxPages: number): Promise<T[]> {
  const out: T[] = [];
  for (let page = 1; page <= maxPages; page++) {
    const batch = await gh<T[]>(token, `${path}?per_page=${PAGE}&page=${page}`);
    out.push(...batch);
    if (batch.length < PAGE) break;
  }
  return out;
}

const isZeroSha = (s: unknown) => typeof s !== "string" || s === "" || /^0+$/.test(s);

async function loadChange(env: Env, event: string, p: any): Promise<Change | null> {
  const repoFull: string = p.repository?.full_name ?? "";
  const repoName: string = p.repository?.name ?? "";
  if (!repoFull.startsWith(`${env.ORG}/`)) return null;

  if (event === "pull_request") {
    if (!["opened", "synchronize", "reopened", "ready_for_review"].includes(p.action)) return null;
    const pr = p.pull_request;
    const token = await readToken(env, repoName);
    const files = await ghPages<ChangedFile>(token, `/repos/${repoFull}/pulls/${pr.number}/files`, MAX_FILE_PAGES);
    const commits = await ghPages<{ commit: { message: string } }>(token, `/repos/${repoFull}/pulls/${pr.number}/commits`, 3); // API stops at 250
    const total = typeof pr.changed_files === "number" ? pr.changed_files : files.length;
    const partial = total > files.length || files.length >= PAGE * MAX_FILE_PAGES
      ? `only ${files.length} of ${Math.max(total, files.length)}${total > files.length ? "" : "+"} changed files could be scanned` : undefined;
    return {
      kind: "pull_request", repo: repoFull, title: `PR #${pr.number}: ${pr.title}`, url: pr.html_url,
      actor: pr.user?.login ?? "?", ref: pr.head?.ref ?? "", messages: [String(pr.title ?? ""), ...commits.map((c) => c.commit.message)], files, partial,
    };
  }

  if (event === "push") {
    if (p.deleted || isZeroSha(p.after)) return null;
    const ref: string = p.ref ?? "";
    // Tags are scanned too: a tag can point at a commit that is on no branch,
    // and tag pushes commonly trigger release workflows that hold secrets.
    const isTag = ref.startsWith("refs/tags/");
    if (!isTag && (!ref.startsWith("refs/heads/") || ref.startsWith("refs/heads/gh-readonly-queue/"))) return null;
    const token = await readToken(env, repoName);
    const defaultBranch: string = p.repository?.default_branch ?? "main";
    const toDefault = ref === `refs/heads/${defaultBranch}`;
    // An annotated tag's `after` is the tag object; head_commit is the commit.
    const head: string = isTag ? p.head_commit?.id ?? p.after : p.after;
    const pushed: number = Array.isArray(p.commits) ? p.commits.length : 0;
    // What to diff against. Ordinary push: the previous tip. New branch, new
    // tag or force push: there is no usable previous tip, so diff against the
    // default branch (three-dot = from the merge base). That covers EVERY
    // commit the push introduced, not only the last one.
    let base: string | null = null;
    if (!p.forced && !isZeroSha(p.before)) base = p.before;
    else if (!toDefault) base = encodeURIComponent(defaultBranch);
    else if (!isZeroSha(p.before)) base = p.before; // force push to the default branch
    let files: ChangedFile[] | null = null;
    let partial: string | undefined;
    if (base) {
      try {
        files = (await gh<{ files?: ChangedFile[] }>(token, `/repos/${repoFull}/compare/${base}...${head}`)).files ?? [];
      } catch {
        files = null; // unrelated history, base gone, ...: fall back to the head commit
      }
    }
    if (files === null) {
      files = (await gh<{ files?: ChangedFile[] }>(token, `/repos/${repoFull}/commits/${head}`)).files ?? [];
      if (base || pushed > 1) partial = "only the last commit of this push could be diffed";
    }
    if (files.length >= COMPARE_FILE_CAP) partial = `more than ${COMPARE_FILE_CAP - 1} files changed; only the first ${files.length} could be scanned`;
    return {
      kind: "push", repo: repoFull, title: isTag ? `push of tag ${ref.replace("refs/tags/", "")}` : `push to ${ref.replace("refs/heads/", "")}`,
      url: p.compare ?? `https://github.com/${repoFull}/commit/${head}`, actor: p.pusher?.name ?? p.sender?.login ?? "?",
      ref, messages: (p.commits ?? []).map((c: { message?: unknown }) => String(c?.message ?? "")), files,
      forced: Boolean(p.forced), toDefault, partial,
    };
  }
  return null;
}

// Pushes to the default branch that don't come from a merged PR are worth a look
// on their own: merges arrive through the merge queue (gh-readonly-queue/*) and
// carry "(#NN)" in the message.
function directPushFindings(c: Change): Finding[] {
  if (c.kind !== "push" || !c.toDefault) return [];
  const out: Finding[] = [];
  if (c.forced) out.push({ rule: "force-push-default", severity: "high", file: "(branch)", detail: `force push to ${c.ref}` });
  const viaPr = c.messages.length > 0 && c.messages.every((m) => /\(#\d+\)\s*$/.test(m.split("\n")[0] ?? ""));
  const known = matchKnownAutomation(c.repo, c.actor, c.files, c.messages);
  if (!viaPr && !known) out.push({ rule: "direct-push-default", severity: "medium", file: "(branch)", detail: "commit on the default branch not from a merged PR" });
  return out;
}

export function buildDiff(files: ChangedFile[]): string {
  return files.map((f) => `--- ${f.filename} (${f.status})\n${f.patch ?? "[no textual diff]"}`).join("\n");
}

const escapeSlack = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
// Attacker-chosen text (file names, titles, branch names): bounded, escaped,
// and unable to close the code span it is shown in.
const safe = (s: string, n: number) => escapeSlack(clip(String(s ?? ""), n));
const code = (s: string, n: number) => `\`${safe(String(s ?? "").replace(/`/g, "'"), n)}\``;

// Slack rejects a section whose text is over 3000 characters, which would drop
// the whole alert. Stay well under it whatever the change contains.
const SECTION_BUDGET = 2800;

export function slackMessage(c: Change, findings: Finding[], ai: AiVerdict | null, level: "high" | "medium") {
  const icon = level === "high" ? ":rotating_light:" : ":warning:";
  const aiLine = ai ? `*AI (${ai.risk})*: ${safe(ai.reason, 300)}` : "*AI*: unavailable";
  // High findings first, so they survive when the list has to be cut short.
  const ordered = [...findings].sort((x, y) => Number(y.severity === "high") - Number(x.severity === "high"));
  const lines: string[] = [];
  let used = aiLine.length + 40; // room for the "…and N more" line
  for (const f of ordered) {
    const line = `• *${safe(f.rule, 60)}* — ${safe(f.detail, 200)} ${code(f.file, 160)}`;
    if (lines.length >= 12 || used + line.length + 1 > SECTION_BUDGET) break;
    lines.push(line);
    used += line.length + 1;
  }
  if (findings.length > lines.length) lines.push(`• …and ${findings.length - lines.length} more`);
  return {
    text: `${icon} ${level.toUpperCase()} risk change in ${safe(c.repo, 150)}`,
    blocks: [
      // verbatim: Slack must not turn a raw "@channel" in a PR title or file name into a ping.
      { type: "section", text: { type: "mrkdwn", verbatim: true, text: `${icon} *${level.toUpperCase()} risk* — <${c.url}|${safe(c.repo, 150)} ${safe(c.title, 300)}>\nby *${safe(c.actor, 80)}* on ${code(c.ref, 200)}` } },
      { type: "section", text: { type: "mrkdwn", verbatim: true, text: [...lines, aiLine].join("\n") } },
    ],
  };
}

// GitHub already got its 202, so nothing redelivers a lost alert: retry
// 429/5xx/network errors a few times (other 4xx = bad config, no retry).
// Returns the final HTTP status (-1 = network error); 2xx means delivered.
async function postSlack(env: Env, message: unknown): Promise<number> {
  const body = JSON.stringify(message);
  let status = 0;
  for (let attempt = 0; attempt < 3; attempt++) {
    if (attempt) await new Promise((res) => setTimeout(res, 1000 * 2 ** attempt));
    try {
      const r = await fetch(env.SLACK_WEBHOOK_URL, { method: "POST", headers: { "Content-Type": "application/json" }, body });
      status = r.status;
      if (r.ok) return status;
      if (status !== 429 && status < 500) break;
    } catch {
      status = -1;
    }
  }
  return status;
}

// Org-level security events (member/owner changes, repos going public, rulesets
// deleted, protections turned off, secret alerts...). See audit.ts.
async function processAudit(env: Env, event: string, payload: unknown): Promise<void> {
  const al = classifyAudit(event, payload);
  console.log(JSON.stringify({ event: "audit", github_event: event, level: al?.level ?? null, what: al?.what, subject: al?.subject, actor: al?.actor }));
  if (!al || al.level === "info") return;
  const status = await postSlack(env, auditSlackMessage(al));
  if (status < 200 || status > 299) console.log(JSON.stringify({ event: "slack_failed", status, github_event: event, what: al.what }));
}

async function process(env: Env, event: string, payload: any): Promise<void> {
  if (AUDIT_EVENTS.has(event)) return processAudit(env, event, payload);
  const c = await loadChange(env, event, payload);
  if (!c) return;
  const findings = [...scanFiles(c.files), ...scanMessages(c.messages), ...scanBranch(c.ref), ...directPushFindings(c)];
  // We could not see the whole change: say so instead of implying it is clean.
  if (c.partial) findings.push({ rule: "partial-scan", severity: "medium", file: "(diff)", detail: c.partial });
  let ai: AiVerdict | null = null;
  let aiModel: string | null = null;
  if (c.files.length) ({ verdict: ai, model: aiModel } = await reviewDiff(env, c.title, buildDiff(c.files)));
  if (ai && ai.risk !== "low") findings.push({ rule: "ai-flag", severity: ai.risk, file: "(diff)", detail: ai.reason });
  let level = worst(findings);
  // Quiet genuine Dependabot version bumps: real dependabot[bot] author (GitHub's
  // user.login, not a branch name), version-only diff, no high finding, AI not
  // worried. Anything else in a Dependabot PR still alerts.
  // Covers both the PR and the branch push Dependabot makes for it. A push only
  // counts when it is to a dependabot/* branch (never the default branch).
  const dependabotBump = c.actor === "dependabot[bot]" && level !== "high" && !c.partial
    && (c.kind === "pull_request" || (c.kind === "push" && !c.toDefault && c.ref.startsWith("refs/heads/dependabot/")))
    && (!ai || ai.risk === "low") && isVersionOnlyChange(c.files);
  if (dependabotBump) level = null;
  console.log(JSON.stringify({ event: "scanned", dependabot_bump: dependabotBump || undefined, kind: c.kind, repo: c.repo, ref: c.ref, actor: c.actor, files: c.files.length, level, rules: findings.map((f) => f.rule), ai: ai?.risk ?? null, ai_model: aiModel }));
  if (!level) return;
  const status = await postSlack(env, slackMessage(c, findings, ai, level));
  if (status < 200 || status > 299) console.log(JSON.stringify({ event: "slack_failed", status, repo: c.repo }));
}

// A scan that dies (GitHub API error, App not installed on the repo, ...) must
// not look the same as "nothing found": tell Slack the change went unscanned.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function scanFailedMessage(event: string, p: any, reason: string) {
  const repo = String(p?.repository?.full_name ?? "?");
  const what = event === "pull_request" ? `PR #${p?.pull_request?.number ?? "?"}` : `push to ${String(p?.ref ?? "?").replace(/^refs\/(heads|tags)\//, "")}`;
  const url = event === "pull_request" ? p?.pull_request?.html_url : p?.compare;
  const subject = `${safe(repo, 150)} ${safe(what, 200)}`;
  const link = typeof url === "string" && url.startsWith("https://github.com/") ? `<${url}|${subject}>` : subject;
  return {
    text: `:warning: Scan FAILED for ${safe(repo, 150)}`,
    blocks: [{ type: "section", text: { type: "mrkdwn", verbatim: true, text: `:warning: *Scan FAILED* — ${link} by *${safe(String(p?.sender?.login ?? "?"), 80)}* was NOT scanned; review it by hand.\n_${safe(reason, 200)}_` } }],
  };
}

async function run(env: Env, event: string, payload: unknown): Promise<void> {
  try {
    await process(env, event, payload);
  } catch (e) {
    const reason = (e as Error)?.message ?? "unknown error";
    console.log(JSON.stringify({ event: "scan_failed", reason }));
    if (event !== "pull_request" && event !== "push") return;
    const status = await postSlack(env, scanFailedMessage(event, payload, reason)).catch(() => -1);
    if (status < 200 || status > 299) console.log(JSON.stringify({ event: "slack_failed", status, what: "scan_failed" }));
  }
}

export default {
  async fetch(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(req.url);
    if (url.pathname === "/health") return new Response("ok");
    if (url.pathname !== "/webhook" || req.method !== "POST") return new Response("not found", { status: 404 });
    const body = await req.text();
    if (!(await verifySignature(env.WEBHOOK_SECRET, body, req.headers.get("X-Hub-Signature-256")))) {
      return new Response("bad signature", { status: 401 });
    }
    const event = req.headers.get("X-GitHub-Event") ?? "";
    if (event === "ping") return new Response("pong");
    let payload: unknown;
    try { payload = JSON.parse(body); } catch { return new Response("bad json", { status: 400 }); }
    // Acknowledge fast (GitHub times out at 10 s); scan in the background.
    ctx.waitUntil(run(env, event, payload));
    return new Response("accepted", { status: 202 });
  },
} satisfies ExportedHandler<Env>;
