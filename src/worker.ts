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
import { GATE_REVIEW, reviewDiff, type ClaudeEnv, type ReviewOptions } from "./claude.ts";
import {
  conclude, decide, enforcing, findApproval, gateConfigured, gateJob, gateToken, isGenuineDependabot, isMergeQueuePush,
  runMergeGroupJob, setCheck, summary, unreadableFiles, type GateEnv, type GateJob, type PrCommit,
} from "./gate.ts";
import { appJwt, importPkcs8, mintInstallationToken } from "./github.ts";
import { AUDIT_EVENTS, auditSlackMessage, classifyAudit } from "./audit.ts";
import { code, link, safe } from "./slack.ts";

export interface Env extends GateEnv {
  WEBHOOK_SECRET: string;
  SLACK_WEBHOOK_URL: string;
  APP_PRIVATE_KEY: string;
  APP_ID: string;
  APP_INSTALLATION_ID: string;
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
  /** Push to the default branch whose messages name a PR ("(#12)") that GitHub does not confirm: why. */
  prUnconfirmed?: string;
  /** Pull requests only: the commits, with who made and signed each. */
  commits?: PrCommit[];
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

// A merged PR leaves "(#NN)" at the end of the commit's first line. Anyone can
// type that, so it only counts once GitHub confirms it (confirmMergedPr).
const namesPr = (messages: string[]): boolean => messages.length > 0 && messages.every((m) => /\(#\d+\)\s*$/.test(m.split("\n")[0] ?? ""));
const MAX_CONFIRMED_COMMITS = 10;
/** Wait before asking once more, in case GitHub has not linked a fresh merge yet. Tests set it to 0. */
export const prLookup = { retryMs: 2000 };

/**
 * Null when every pushed commit belongs to a PR that was merged into `branch`;
 * otherwise the reason it could not be confirmed. Never throws: a lookup that
 * fails is a reason too, not a failed scan.
 */
async function confirmMergedPr(token: string, repoFull: string, branch: string, ids: unknown[]): Promise<string | null> {
  if (ids.length === 0 || ids.length > MAX_CONFIRMED_COMMITS) return `${ids.length} commits in one push, too many to confirm`;
  for (const id of ids) {
    if (typeof id !== "string" || !/^[0-9a-f]{40,64}$/.test(id)) return "the push did not say which commits it brought";
    const short = id.slice(0, 7);
    try {
      const merged = async () => (await gh<{ merged_at?: string | null; base?: { ref?: string } }[]>(token, `/repos/${repoFull}/commits/${id}/pulls?per_page=${PAGE}`))
        .some((pr) => Boolean(pr.merged_at) && pr.base?.ref === branch);
      if (await merged()) continue;
      await new Promise((res) => setTimeout(res, prLookup.retryMs));
      if (!(await merged())) return `GitHub knows no merged PR for commit ${short}`;
    } catch {
      return `GitHub could not be asked about commit ${short}`;
    }
  }
  return null;
}

const isZeroSha = (s: unknown) => typeof s !== "string" || s === "" || /^0+$/.test(s);

/** Files, commits and metadata of a PR as they are right now. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function loadPr(token: string, repoFull: string, pr: any): Promise<{ change: Change; commits: PrCommit[] }> {
  const files = await ghPages<ChangedFile>(token, `/repos/${repoFull}/pulls/${pr.number}/files`, MAX_FILE_PAGES);
  const commits = await ghPages<PrCommit>(token, `/repos/${repoFull}/pulls/${pr.number}/commits`, 3); // API stops at 250
  const total = typeof pr.changed_files === "number" ? pr.changed_files : files.length;
  const partial = total > files.length || files.length >= PAGE * MAX_FILE_PAGES
    ? `only ${files.length} of ${Math.max(total, files.length)}${total > files.length ? "" : "+"} changed files could be scanned` : undefined;
  return {
    commits,
    change: {
      kind: "pull_request", repo: repoFull, title: `PR #${pr.number}: ${pr.title}`, url: pr.html_url,
      actor: pr.user?.login ?? "?", ref: pr.head?.ref ?? "", messages: [String(pr.title ?? ""), ...commits.map((c) => c.commit.message)], files, partial, commits,
    },
  };
}

async function loadChange(env: Env, event: string, p: any): Promise<Change | null> {
  const repoFull: string = p.repository?.full_name ?? "";
  const repoName: string = p.repository?.name ?? "";
  if (!repoFull.startsWith(`${env.ORG}/`)) return null;

  if (event === "pull_request") {
    if (!["opened", "synchronize", "reopened", "ready_for_review"].includes(p.action)) return null;
    return (await loadPr(await readToken(env, repoName), repoFull, p.pull_request)).change;
  }

  if (event === "push") {
    if (p.deleted || isZeroSha(p.after)) return null;
    const ref: string = p.ref ?? "";
    // Tags are scanned too: a tag can point at a commit that is on no branch,
    // and tag pushes commonly trigger release workflows that hold secrets.
    const isTag = ref.startsWith("refs/tags/");
    if (!isTag && (!ref.startsWith("refs/heads/") || isMergeQueuePush(p))) return null;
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
    const messages: string[] = (p.commits ?? []).map((c: { message?: unknown }) => String(c?.message ?? ""));
    const prUnconfirmed = toDefault && namesPr(messages)
      ? (await confirmMergedPr(token, repoFull, defaultBranch, (p.commits as { id?: unknown }[]).map((c) => c?.id))) ?? undefined : undefined;
    return {
      kind: "push", repo: repoFull, title: isTag ? `push of tag ${ref.replace("refs/tags/", "")}` : `push to ${ref.replace("refs/heads/", "")}`,
      url: p.compare ?? `https://github.com/${repoFull}/commit/${head}`, actor: p.pusher?.name ?? p.sender?.login ?? "?",
      ref, messages, files, forced: Boolean(p.forced), toDefault, partial, prUnconfirmed,
    };
  }
  return null;
}

// Pushes to the default branch that don't come from a merged PR are worth a look
// on their own: merges arrive through the merge queue (gh-readonly-queue/*) and
// carry "(#NN)" in the message, which loadChange has checked with GitHub.
function directPushFindings(c: Change): Finding[] {
  if (c.kind !== "push" || !c.toDefault) return [];
  const out: Finding[] = [];
  if (c.forced) out.push({ rule: "force-push-default", severity: "high", file: "(branch)", detail: `force push to ${c.ref}` });
  const known = matchKnownAutomation(c.repo, c.actor, c.files, c.messages);
  if (c.prUnconfirmed) out.push({ rule: "direct-push-default", severity: "medium", file: "(branch)", detail: `commit message names a PR, but ${c.prUnconfirmed}` });
  else if (!namesPr(c.messages) && !known) out.push({ rule: "direct-push-default", severity: "medium", file: "(branch)", detail: "commit on the default branch not from a merged PR" });
  return out;
}

export function buildDiff(files: ChangedFile[]): string {
  return files.map((f) => `--- ${f.filename} (${f.status}${f.previous_filename ? ` from ${f.previous_filename}` : ""})\n${f.patch ?? "[no textual diff]"}`).join("\n");
}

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
      { type: "section", text: { type: "mrkdwn", verbatim: true, text: `${icon} *${level.toUpperCase()} risk* — ${link(c.url, `${safe(c.repo, 150)} ${safe(c.title, 300)}`)}\nby *${safe(c.actor, 80)}* on ${code(c.ref, 200)}` } },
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
      const r = await fetch(env.SLACK_WEBHOOK_URL, { method: "POST", headers: { "Content-Type": "application/json" }, body, signal: AbortSignal.timeout(10_000) });
      status = r.status;
      if (r.ok) return status;
      if (status !== 429 && status < 500) break;
    } catch {
      status = -1;
    }
  }
  return status;
}

/** A 4xx other than rate limiting: Slack will not take this message, however often it is sent. */
const rejected = (status: number) => status >= 400 && status < 500 && status !== 429;

/**
 * The alert reduced to plain text with nothing from the change in it but the
 * repository name and our own rule names: sent when Slack rejects the full one.
 */
export function plainAlert(c: Pick<Change, "repo" | "kind">, findings: Finding[], level: "high" | "medium") {
  const names = [...new Set(findings.map((f) => f.rule))].slice(0, 12).map((r) => safe(r, 60)).join(", ");
  const what = c.kind === "pull_request" ? "a pull request" : "a push";
  return { text: `${level === "high" ? ":rotating_light:" : ":warning:"} ${level.toUpperCase()} risk change in ${safe(c.repo, 150)} (${what}): ${names}. Slack rejected the full alert; the details are in the Worker log.` };
}

// Org-level security events (member/owner changes, repos going public, rulesets
// deleted, protections turned off, secret alerts...). See audit.ts.
async function processAudit(env: Env, event: string, payload: unknown): Promise<void> {
  const al = classifyAudit(event, payload);
  console.log(JSON.stringify({ event: "audit", github_event: event, level: al?.level ?? null, what: al?.what, subject: al?.subject, actor: al?.actor }));
  if (!al || al.level === "info") return;
  let status = await postSlack(env, auditSlackMessage(al));
  if (rejected(status)) status = await postSlack(env, { text: `${al.level === "high" ? ":rotating_light:" : ":warning:"} ${al.level.toUpperCase()} org event (${safe(event, 60)}). Slack rejected the full alert; the details are in the Worker log.` });
  if (status < 200 || status > 299) console.log(JSON.stringify({ event: "slack_failed", status, github_event: event, what: al.what }));
}

async function process(env: Env, event: string, payload: any): Promise<void> {
  if (AUDIT_EVENTS.has(event)) return processAudit(env, event, payload);
  const c = await loadChange(env, event, payload);
  if (!c) return;
  await report(env, c, await analyze(env, c));
}

interface Analysis { findings: Finding[]; ai: AiVerdict | null; aiModel: string | null }

/** Rules first, then the AI review, which can only add findings. */
async function analyze(env: Env, c: Change, opts: ReviewOptions = {}): Promise<Analysis> {
  const findings = [...scanFiles(c.files), ...scanMessages(c.messages), ...scanBranch(c.ref), ...directPushFindings(c)];
  // We could not see the whole change: say so instead of implying it is clean.
  if (c.partial) findings.push({ rule: "partial-scan", severity: "medium", file: "(diff)", detail: c.partial });
  // GitHub leaves out the diff of a very large file. Then nothing read it, neither
  // the rules nor the AI, whatever kind of file it is: say so (scanFiles already
  // does for workflows and manifests).
  const unread = new Set(unreadableFiles(c.files, c.repo).map((u) => u.file));
  for (const f of c.files) {
    if (f.patch !== undefined || !(f.changes ?? 0) || f.status === "removed" || !unread.has(f.filename)) continue;
    if (findings.some((x) => x.rule === "unscannable-file" && x.file === f.filename)) continue;
    findings.push({ rule: "unscannable-file", severity: "medium", file: f.filename, detail: `diff too large for GitHub to show (${f.changes} changed lines); nothing could read it` });
  }
  let ai: AiVerdict | null = null;
  let aiModel: string | null = null;
  if (c.files.length) ({ verdict: ai, model: aiModel } = await reviewDiff(env, c.title, buildDiff(c.files), undefined, opts));
  if (ai && ai.risk !== "low") findings.push({ rule: "ai-flag", severity: ai.risk, file: "(diff)", detail: ai.reason });
  return { findings, ai, aiModel };
}

/** Log the scan and alert Slack when it found something. */
async function report(env: Env, c: Change, { findings, ai, aiModel }: Analysis): Promise<void> {
  let level = worst(findings);
  // Quiet genuine Dependabot version bumps: version-only diff, no high finding,
  // AI not worried. Anything else in a Dependabot PR still alerts.
  // - A PR: opened by dependabot[bot] (GitHub's user.login, not a branch name)
  //   AND every commit made by Dependabot and signed by GitHub. Anyone with
  //   write access can add a commit to Dependabot's branch; the PR is still "by
  //   dependabot[bot]", so the author of the PR alone proves nothing.
  // - The branch push Dependabot makes for it: pushed by dependabot[bot] to a
  //   dependabot/* branch (never the default branch).
  const versionOnly = c.kind === "pull_request"
    ? isGenuineDependabot(c.actor, c.commits ?? [], c.files)
    : c.kind === "push" && !c.toDefault && c.ref.startsWith("refs/heads/dependabot/") && isVersionOnlyChange(c.files);
  const dependabotBump = c.actor === "dependabot[bot]" && level !== "high" && !c.partial && (!ai || ai.risk === "low") && versionOnly;
  if (dependabotBump) level = null;
  console.log(JSON.stringify({ event: "scanned", dependabot_bump: dependabotBump || undefined, kind: c.kind, repo: c.repo, ref: c.ref, actor: c.actor, files: c.files.length, level, rules: findings.map((f) => f.rule), ai: ai?.risk ?? null, ai_model: aiModel }));
  if (!level) return;
  let status = await postSlack(env, slackMessage(c, findings, ai, level));
  // Slack refused the message itself: an alert that can't be shown in full must still arrive.
  if (rejected(status)) status = await postSlack(env, plainAlert(c, findings, level));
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
  return {
    text: `:warning: Scan FAILED for ${safe(repo, 150)}`,
    blocks: [{ type: "section", text: { type: "mrkdwn", verbatim: true, text: `:warning: *Scan FAILED* — ${link(url, subject)} by *${safe(String(p?.sender?.login ?? "?"), 80)}* was NOT scanned; review it by hand.\n_${safe(reason, 200)}_` } }],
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

// ---- Merge gate (gate.ts) -----------------------------------------------------

/**
 * Tries before a job gets a "could not scan" verdict. The queue allows more
 * (max_retries in wrangler.jsonc): those are only used when even that verdict
 * could not be written, so a long GitHub outage doesn't leave a check hanging.
 */
export const MAX_ATTEMPTS = 5;
/** 30 s, 1, 2, 4 min; then every 15 min. */
export const retryDelay = (attempt: number): number => (attempt < MAX_ATTEMPTS ? 30 * 2 ** (attempt - 1) : 900);

/**
 * What `sha` would bring into the default branch. Compares two fixed points
 * instead of reading the PR's file list, which follows the PR's current head
 * and base and so could be switched under us while we read it.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function loadCommit(token: string, repoFull: string, pr: any, sha: string): Promise<{ change: Change; commits: PrCommit[] }> {
  const cmp = await gh<{ files?: ChangedFile[]; commits: PrCommit[]; total_commits: number; merge_base_commit: { sha: string } }>(
    token, `/repos/${repoFull}/compare/${encodeURIComponent(pr.base.repo.default_branch)}...${sha}?per_page=${PAGE}`);
  const files = cmp.files ?? [];
  const renames = files.filter((f) => f.status === "renamed" && f.patch === undefined && f.previous_filename);
  if (renames.length) {
    const tree = await gh<{ tree: { path: string; sha: string }[] }>(token, `/repos/${repoFull}/git/trees/${cmp.merge_base_commit.sha}?recursive=1`);
    const before = new Map(tree.tree.map((t) => [t.path, t.sha]));
    for (const f of renames) f.identical = f.sha !== undefined && before.get(f.previous_filename!) === f.sha;
  }
  const gaps = [
    ...(files.length >= COMPARE_FILE_CAP ? [`only the first ${files.length} changed files could be scanned`] : []),
    ...(cmp.total_commits > cmp.commits.length ? [`only ${cmp.commits.length} of ${cmp.total_commits} commits could be read`] : []),
  ];
  return {
    commits: cmp.commits,
    change: {
      kind: "pull_request", repo: repoFull, title: `PR #${pr.number}: ${pr.title}`, url: pr.html_url, actor: pr.user?.login ?? "?",
      ref: pr.head?.ref ?? "", messages: [String(pr.title ?? ""), ...cmp.commits.map((c) => c.commit.message)], files, partial: gaps.join("; ") || undefined, commits: cmp.commits,
    },
  };
}

export async function runPrJob(env: Env, job: Extract<GateJob, { type: "pr" }>, attempt: number): Promise<void> {
  const lastAttempt = attempt >= MAX_ATTEMPTS;
  const token = await gateToken(env, job.repo);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const pr = await gh<any>(token, `/repos/${job.repo}/pulls/${job.number}`);
  // Closed, or pushed to since: the newer head has its own job.
  if (pr.state !== "open" || pr.head.sha !== job.sha) {
    console.log(JSON.stringify({ event: "gate_skipped", repo: job.repo, pr: job.number, sha: job.sha, state: pr.state, head: pr.head.sha }));
    return;
  }
  // Not headed for the default branch: alert only, never post a check, because
  // the check would also count for any other PR with the same commit.
  if (pr.base.ref !== pr.base.repo.default_branch) {
    console.log(JSON.stringify({ event: "gate_no_check", repo: job.repo, pr: job.number, base: pr.base.ref }));
    if (job.rescan) return;
    const { change } = await loadPr(token, job.repo, pr);
    return report(env, change, await analyze(env, change));
  }
  const author = String(pr.user?.login ?? "?");
  const approval = () => findApproval(env, token, job.repo, job.number, author, job.sha);

  if (job.rescan) {
    const by = await approval();
    if (by) {
      await setCheck(env, token, job.repo, job.sha, { status: "completed", conclusion: "success", title: `Approved by ${by}`, summary: "Released by an approval of this exact commit. A new push needs a new approval." });
      console.log(JSON.stringify({ event: "gate", repo: job.repo, pr: job.number, conclusion: "success", approved_by: by }));
      // Withdrawn in the meantime? Then this success is stale: scan again.
      if ((await approval()) === by) return;
    }
  }

  await setCheck(env, token, job.repo, job.sha, { status: "in_progress" });
  const { change, commits } = await loadCommit(token, job.repo, pr, job.sha);

  const a = await analyze(env, change, GATE_REVIEW);
  // Claude down or over budget: try again later before giving a verdict. What
  // the rules found can't wait that long, so alert on it now.
  if (change.files.length && !a.aiModel?.startsWith("claude") && !lastAttempt) {
    if (!job.rescan && attempt === 1 && a.findings.length) await report(env, change, a);
    throw new Error("Claude unavailable");
  }

  const decision = decide({ repo: job.repo, files: change.files, ...a, genuineDependabot: isGenuineDependabot(author, commits, change.files) });
  // An approval can be given or withdrawn while we decide, and another job for
  // this commit may be writing too. Whoever writes last re-reads the approval
  // afterwards and corrects itself, so the final check matches the final state.
  for (let round = 0; round < 5; round++) {
    const approvedBy = decision.blocked ? await approval() : null;
    const { conclusion, title } = conclude(decision, approvedBy, enforcing(env));
    await setCheck(env, token, job.repo, job.sha, { status: "completed", conclusion, title, summary: summary(decision, a.ai, approvedBy, env) });
    console.log(JSON.stringify({ event: "gate", repo: job.repo, pr: job.number, author, mode: enforcing(env) ? "enforce" : "report", blocked: decision.blocked, conclusion, approved_by: approvedBy, reasons: decision.reasons.map((r) => r.split(":")[0]), ai: a.ai?.risk ?? null, ai_model: a.aiModel }));
    if (!decision.blocked || (await approval()) === approvedBy) break;
  }
  if (!job.rescan) await report(env, change, a);
}

/** Out of retries: leave a verdict, never a check that hangs or looks clean. */
async function giveUp(env: Env, job: GateJob, attempt: number, reason: string): Promise<void> {
  // Slack must not hold up the check, and says it once.
  const alert = job.type === "pr" && attempt === MAX_ATTEMPTS
    ? postSlack(env, scanFailedMessage("pull_request", { repository: { full_name: job.repo }, pull_request: { number: job.number, html_url: `https://github.com/${job.repo}/pull/${job.number}` } }, reason))
    : null;
  try {
    const token = await gateToken(env, job.repo);
    await setCheck(env, token, job.repo, job.sha, {
      status: "completed", conclusion: enforcing(env) ? "failure" : "neutral",
      title: "Could not scan this change", summary: "The scan kept failing. Close and reopen the PR to try again, or have a gate approver approve it.",
    });
  } finally {
    await alert;
  }
}

export async function runGateJob(env: Env, job: GateJob, attempt: number): Promise<"ack" | "retry"> {
  const lastAttempt = attempt >= MAX_ATTEMPTS;
  try {
    if (job.type === "pr") await runPrJob(env, job, attempt);
    else await runMergeGroupJob(env, job, lastAttempt);
    return "ack";
  } catch (e) {
    const reason = (e as Error)?.message ?? "unknown error";
    console.log(JSON.stringify({ event: "gate_failed", type: job.type, repo: job.repo, attempt, reason }));
    if (!lastAttempt) return "retry";
    try {
      await giveUp(env, job, attempt, reason);
      return "ack";
    } catch (e2) {
      console.log(JSON.stringify({ event: "gate_give_up_failed", repo: job.repo, attempt, reason: (e2 as Error)?.message }));
      return "retry";
    }
  }
}

// GitHub caps webhook payloads at 25 MB.
const MAX_BODY_BYTES = 25 * 1024 * 1024;

/**
 * The request body as text, or null once it passes `max` bytes. Content-Length
 * is only what the sender claims (and is absent on a chunked upload), so the
 * bytes are counted as they arrive and the rest is never read.
 */
async function readBody(req: Request, max: number): Promise<string | null> {
  if (!req.body) return "";
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  const all = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) { all.set(c, at); at += c.byteLength; }
  return new TextDecoder().decode(all);
}

export default {
  async fetch(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(req.url);
    if (url.pathname === "/health") return new Response("ok");
    if (url.pathname !== "/webhook" || req.method !== "POST") return new Response("not found", { status: 404 });
    // Unsigned or oversized requests are turned away before the body is read.
    const signature = req.headers.get("X-Hub-Signature-256");
    if (!signature) return new Response("bad signature", { status: 401 });
    if (Number(req.headers.get("Content-Length") ?? 0) > MAX_BODY_BYTES) return new Response("payload too large", { status: 413 });
    const body = await readBody(req, MAX_BODY_BYTES);
    if (body === null) return new Response("payload too large", { status: 413 });
    if (!(await verifySignature(env.WEBHOOK_SECRET, body, signature))) {
      return new Response("bad signature", { status: 401 });
    }
    const event = req.headers.get("X-GitHub-Event") ?? "";
    if (event === "ping") return new Response("pong");
    let payload: unknown;
    try { payload = JSON.parse(body); } catch { return new Response("bad json", { status: 400 }); }
    // PRs go through the gate's queue: more time than waitUntil's 30 s, and
    // retries. If enqueueing fails, run the job right here as its last attempt,
    // so a withdrawn approval still takes effect and a PR still gets a verdict.
    const job = gateConfigured(env) ? gateJob(env, event, payload) : null;
    if (job) {
      try {
        await env.GATE_QUEUE!.send(job);
        console.log(JSON.stringify({ event: "gate_queued", ...job, action: (payload as { action?: string }).action }));
        return new Response("queued", { status: 202 });
      } catch (e) {
        console.log(JSON.stringify({ event: "enqueue_failed", reason: (e as Error)?.message }));
        ctx.waitUntil(runGateJob(env, job, MAX_ATTEMPTS));
        return new Response("accepted", { status: 202 });
      }
    }
    // Acknowledge fast (GitHub times out at 10 s); scan in the background.
    ctx.waitUntil(run(env, event, payload));
    return new Response("accepted", { status: 202 });
  },
  async queue(batch: MessageBatch<GateJob>, env: Env): Promise<void> {
    for (const m of batch.messages) {
      if ((await runGateJob(env, m.body, m.attempts)) === "ack") m.ack();
      else m.retry({ delaySeconds: retryDelay(m.attempts) });
    }
  },
} satisfies ExportedHandler<Env, GateJob>;
