// The merge gate: turns a pr-sentinel scan into a GitHub check ("pr-sentinel")
// that branch rules can require, so a stolen token can open a PR but not merge
// suspicious code.
//
// - The check is posted by its own App (GATE_APP_ID). Require it pinned to that
//   App: a user token or another App cannot create a passing one.
// - A check belongs to a COMMIT, not a PR. So only PRs into the default branch
//   get one, always judged on that commit's diff against the default branch.
//   Otherwise a second PR with the same commit, into a branch that already has
//   the bad code, would look clean and turn the first PR's check green.
// - It fails closed. Anything we could not scan, or that Claude refused or was
//   unavailable for, is "blocked", never "clean".
// - A blocked PR is released by an approval of its CURRENT head commit from one
//   of GATE_APPROVERS (a second account that is never logged in on a machine).
// - GATE_MODE "report" (default) never blocks: it posts a neutral check that
//   says what would have happened. Only the exact value "enforce" blocks.
import type { ChangedFile, Finding } from "./rules.ts";
import { isVersionOnlyChange } from "./rules.ts";
import type { AiVerdict } from "./ai.ts";
import { appJwt, importPkcs8, mintInstallationToken } from "./github.ts";

export const CHECK_NAME = "pr-sentinel";
const API = "https://api.github.com";
const UA = "aswincloud-pr-sentinel";

export interface GateEnv {
  ORG: string;
  GATE_APP_ID?: string;
  GATE_INSTALLATION_ID?: string;
  GATE_APP_PRIVATE_KEY?: string;
  GATE_MODE?: string;
  /** Comma-separated logins whose approval releases a blocked PR. */
  GATE_APPROVERS?: string;
  GATE_QUEUE?: { send(message: GateJob): Promise<unknown> };
}

export type GateJob =
  /** rescan: triggered by a review, so don't alert Slack a second time. */
  | { type: "pr"; repo: string; number: number; sha: string; rescan?: boolean }
  | { type: "merge_group"; repo: string; sha: string; ref: string };

export const gateConfigured = (env: GateEnv): boolean =>
  Boolean(env.GATE_APP_ID && env.GATE_INSTALLATION_ID && env.GATE_APP_PRIVATE_KEY && env.GATE_QUEUE);
export const enforcing = (env: GateEnv): boolean => env.GATE_MODE === "enforce";
export const approvers = (env: GateEnv): string[] =>
  (env.GATE_APPROVERS ?? "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);

/** The queue job for a webhook delivery, or null when the gate has nothing to do. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function gateJob(env: GateEnv, event: string, p: any): GateJob | null {
  const repo: string = p?.repository?.full_name ?? "";
  if (!repo.startsWith(`${env.ORG}/`)) return null;
  // "edited" matters when it moves the PR to another base branch.
  if (event === "pull_request" && (["opened", "synchronize", "reopened", "ready_for_review"].includes(p.action)
    || (p.action === "edited" && p.changes?.base))) {
    return { type: "pr", repo, number: p.pull_request.number, sha: p.pull_request.head.sha };
  }
  // Only reviews that change whether the PR is approved, not plain comments.
  if (event === "pull_request_review" && ["submitted", "dismissed"].includes(p.action) && p.review?.state !== "commented"
    && p.pull_request?.state === "open" && approvers(env).includes(String(p.review?.user?.login ?? "").toLowerCase())) {
    return { type: "pr", repo, number: p.pull_request.number, sha: p.pull_request.head.sha, rescan: true };
  }
  // The merge_group event only goes to Apps with their own webhook. The org hook
  // sees the same thing as the push that creates the queue's branch.
  if (event === "push" && isMergeQueuePush(p) && !p.deleted) return { type: "merge_group", repo, sha: p.after, ref: p.ref };
  return null;
}

/**
 * A push by GitHub's own merge queue. The branch name proves nothing: anyone with
 * write access can push a branch called gh-readonly-queue/..., so check who did it
 * ("[bot]" logins can't be registered by people).
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function isMergeQueuePush(p: any): boolean {
  return p?.sender?.login === "github-merge-queue[bot]" && mergeGroupPr(String(p?.ref ?? "")) !== null;
}

/** PR number from a merge-queue branch: refs/heads/gh-readonly-queue/<base>/pr-<n>-<sha>. */
export function mergeGroupPr(ref: string): number | null {
  const m = /^refs\/heads\/gh-readonly-queue\/.+\/pr-(\d+)-[0-9a-f]{40}$/.exec(ref);
  return m ? Number(m[1]) : null;
}

// ---- Decision ---------------------------------------------------------------

// CODEOWNERS decides who may approve, so changing it always needs a person.
const NEEDS_PERSON: [RegExp, string][] = [
  [/^(\.github\/|docs\/)?CODEOWNERS$/, "CODEOWNERS"],
];

// Files that change what CI, installs or coding agents execute. Touching one is
// not suspicious by itself, so Claude decides: they pass only when it rates the
// change low (owner's decision, 2026-12-31: 14 of the 18 PRs the gate would have
// held in its first week were harmless edits like these). GATE_REVIEW tells it
// what an attack looks like in them, and a rule that spots something specific
// (a new pull_request_target, a secret next to curl, ...) blocks regardless.
const SENSITIVE: [RegExp, string][] = [
  [/^(\.github\/(workflows|actions)\/|action\.ya?ml$)/, "CI workflow or action"],
  [/^\.github\/dependabot\.ya?ml$/, "Dependabot config"],
  [/(^|\/)(\.npmrc|\.yarnrc(\.yml)?|\.pnpmfile\.cjs|pip\.conf|bunfig\.toml)$/, "package manager config"],
  [/(^|\/)\.gitmodules$/, "git submodule source"],
  [/(^|\/)(\.husky\/|\.githooks\/|\.pre-commit-config\.ya?ml$|lefthook\.ya?ml$)/, "git hook"],
  [/(^|\/)(\.claude\/|\.mcp\.json$|\.cursor\/|\.codex\/|\.gemini\/|\.windsurf\/|\.roo\/|\.vscode\/(tasks|mcp)\.json$)/, "editor or agent config that can run commands"],
  [/(^|\/)(\.devcontainer\/|\.devcontainer\.json$)/, "dev container config that can run commands"],
  // Coding agents work in these repos with commit rights and do what these files say.
  [/(^|\/)(CLAUDE(\.local)?\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|\.clinerules)$|(^|\/)\.clinerules\/|^\.github\/(copilot-instructions\.md$|instructions\/)/, "instructions for coding agents"],
];

function matching(files: ChangedFile[], list: [RegExp, string][]): { file: string; why: string }[] {
  const out: { file: string; why: string }[] = [];
  for (const f of files) {
    // A rename away from a sensitive path matters as much as one into it.
    const names = [f.filename, f.previous_filename].filter((n): n is string => Boolean(n));
    const hit = list.find(([re]) => names.some((n) => re.test(n)));
    if (hit) out.push({ file: f.filename, why: hit[1] });
  }
  return out;
}

export const sensitiveFiles = (files: ChangedFile[]) => matching(files, SENSITIVE);
export const filesForPerson = (files: ChangedFile[]) => matching(files, NEEDS_PERSON);

const isWorkflow = (n = "") => /^\.github\/workflows\/[^/]+\.ya?ml$/.test(n);
/**
 * Existing files renamed or copied to a sensitive name. The move can switch their
 * content on, but the diff shows at most the lines edited on the way, so Claude
 * can't clear it. One workflow renamed to another was already running: that's fine.
 */
export const movedIntoSensitive = (files: ChangedFile[]) => files
  .filter((f) => (f.status === "renamed" || f.status === "copied") && !(isWorkflow(f.filename) && isWorkflow(f.previous_filename)))
  .flatMap((f) => matching([{ ...f, previous_filename: undefined }], SENSITIVE));

// Binary formats that don't run by themselves. (Code that runs one anyway, say a
// program named x.png, is itself text in the diff, or a sensitive file.)
const PASSIVE_BINARY = /\.(png|jpe?g|gif|webp|avif|ico|bmp|pdf|woff2?|ttf|otf|eot|mp[34]|webm|ogg|wav|stl|3mf)$/i;

// Generated data too big for GitHub to diff, which nothing executes. Keep each
// entry to one repo and to data files only.
const BULK_DATA: { repo: string; files: RegExp }[] = [
  { repo: "Aswincloud/ttnn-performance-dashboard", files: /^data\/(workflow|latest)\/[\w./-]+\.json$/ }, // daily perf results
];

/** Changed files whose content the API did not show us, so nothing reviewed it. */
export function unreadableFiles(files: ChangedFile[], repo = ""): { file: string; why: string }[] {
  return files.filter((f) => f.patch === undefined).flatMap((f) => {
    if (BULK_DATA.some((d) => d.repo === repo && d.files.test(f.filename) && !f.filename.includes(".."))) return [];
    if ((f.changes ?? 0) > 0) return [{ file: f.filename, why: "diff too large for GitHub to show" }];
    // A rename can change a binary's bytes too: only trust it when the blob is the same.
    if (f.status === "removed" || f.identical || PASSIVE_BINARY.test(f.filename)) return [];
    return [{ file: f.filename, why: "binary or empty file, content not reviewable" }];
  });
}

export interface PrCommit {
  author?: { login?: string } | null;
  committer?: { login?: string } | null;
  commit: { message: string; verification?: { verified?: boolean } };
}

/**
 * A real Dependabot bump: PR and every commit by dependabot[bot], and only
 * versions changed. Anyone can put Dependabot in a commit's author field, so the
 * commit must also be committed and signed by GitHub itself: committer "web-flow"
 * with a valid signature. Signing as web-flow takes GitHub's own key.
 */
export function isGenuineDependabot(author: string, commits: PrCommit[], files: ChangedFile[]): boolean {
  return author === "dependabot[bot]" && commits.length > 0
    && commits.every((c) => c.author?.login === "dependabot[bot]" && c.committer?.login === "web-flow" && c.commit.verification?.verified === true)
    && isVersionOnlyChange(files);
}

export interface Decision { blocked: boolean; reasons: string[] }

export function decide(input: {
  repo?: string; files: ChangedFile[]; findings: Finding[]; ai: AiVerdict | null; aiModel: string | null; genuineDependabot: boolean;
}): Decision {
  const { repo, files, findings, ai, aiModel, genuineDependabot } = input;
  const reasons: string[] = [];
  // The Workers AI fallback is fine for an alert but too weak to clear a merge.
  const claude = Boolean(ai) && Boolean(aiModel?.startsWith("claude"));
  // "A workflow changed" is a fact, not a suspicion: enough for a Slack alert,
  // but it only blocks when Claude did not clear the change (or, for a genuine
  // version bump, never). No other finding is waived.
  const cleared = genuineDependabot || (claude && ai?.risk === "low");
  const waived = (rule: string) => cleared && rule === "workflow-changed";
  for (const f of findings) if (!waived(f.rule)) reasons.push(`${f.rule} (${f.severity}): ${f.detail} [${f.file}]`);
  for (const s of filesForPerson(files)) reasons.push(`sensitive file, needs a person: ${s.why} [${s.file}]`);
  const moved = movedIntoSensitive(files);
  for (const m of moved) {
    if (!findings.some((f) => f.rule === "unscannable-file" && f.file === m.file)) reasons.push(`existing file moved into a sensitive place, its content is not in the diff: ${m.why} [${m.file}]`);
  }
  if (!cleared) {
    for (const s of sensitiveFiles(files)) {
      if (!moved.some((m) => m.file === s.file) && !findings.some((f) => f.file === s.file)) reasons.push(`sensitive file, not cleared by Claude: ${s.why} [${s.file}]`);
    }
  }
  for (const u of unreadableFiles(files, repo)) {
    // Already said by the scan as a finding: one reason per file is enough.
    if (!findings.some((f) => f.rule === "unscannable-file" && f.file === u.file)) reasons.push(`could not be reviewed: ${u.why} [${u.file}]`);
  }
  if (files.length > 0 && !claude) reasons.push("Claude could not review this change");
  return { blocked: reasons.length > 0, reasons };
}

export type Conclusion = "success" | "neutral" | "failure";

export function conclude(d: Decision, approvedBy: string | null, enforce: boolean): { conclusion: Conclusion; title: string } {
  if (!d.blocked) return { conclusion: "success", title: "Nothing suspicious found" };
  if (approvedBy) return { conclusion: "success", title: `Approved by ${approvedBy}` };
  return enforce
    ? { conclusion: "failure", title: "Blocked: needs approval from a gate approver" }
    : { conclusion: "neutral", title: "Report only: this would have been blocked" };
}

// Text from the PR ends up in the check's Markdown: keep it inside one code
// span, bounded, so it can't add links, images or @mentions.
const span = (s: string, n = 300) => {
  const t = s.replace(/[`\r\n]+/g, " ").trim();
  return `\`${t.length > n ? `${t.slice(0, n - 1)}…` : t}\``;
};

export function summary(d: Decision, ai: AiVerdict | null, approvedBy: string | null, env: GateEnv): string {
  const lines: string[] = [];
  if (d.blocked) {
    lines.push("**Why:**", ...d.reasons.slice(0, 20).map((r) => `- ${span(r)}`));
    if (d.reasons.length > 20) lines.push(`- and ${d.reasons.length - 20} more`);
    lines.push("", approvedBy
      ? "Released by an approval of this exact commit. A new push needs a new approval."
      : `To release it, one of ${approvers(env).map((a) => span(a)).join(", ") || "(no approvers configured)"} approves the PR at its current commit.`);
  }
  if (ai) lines.push("", `**AI review:** ${ai.risk}. ${span(ai.reason)}`);
  return lines.join("\n").trim() || "No files changed.";
}

// ---- GitHub -----------------------------------------------------------------

export async function gateToken(env: GateEnv, repoFull: string): Promise<string> {
  const jwt = await appJwt(env.GATE_APP_ID!, await importPkcs8(env.GATE_APP_PRIVATE_KEY!));
  const t = await mintInstallationToken(jwt, env.GATE_INSTALLATION_ID!, [repoFull.split("/")[1]!], {
    checks: "write", contents: "read", pull_requests: "read", metadata: "read",
  });
  return t.token;
}

async function api<T>(token: string, method: string, path: string, body?: unknown): Promise<T> {
  const r = await fetch(`${API}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json", "User-Agent": UA,
      "X-GitHub-Api-Version": "2022-11-28", ...(body ? { "Content-Type": "application/json" } : {}),
    },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  if (!r.ok) throw new Error(`GitHub ${method} ${path} -> ${r.status}`);
  return (await r.json()) as T;
}

interface CheckRun { id: number; status: string; conclusion: string | null; app?: { id?: number } | null }

/** Our own latest check run on a commit. Same-named runs by other Apps don't count. */
export async function latestCheck(env: GateEnv, token: string, repo: string, sha: string): Promise<CheckRun | null> {
  const r = await api<{ check_runs: CheckRun[] }>(token, "GET", `/repos/${repo}/commits/${sha}/check-runs?check_name=${CHECK_NAME}&filter=latest&per_page=100`);
  const own = r.check_runs.filter((c) => String(c.app?.id ?? "") === env.GATE_APP_ID);
  return own.sort((a, b) => b.id - a.id)[0] ?? null;
}

export async function setCheck(
  env: GateEnv, token: string, repo: string, sha: string,
  state: { status: "in_progress" } | { status: "completed"; conclusion: Conclusion; title: string; summary: string },
): Promise<void> {
  const existing = await latestCheck(env, token, repo, sha);
  if (state.status === "in_progress" && existing?.status === "in_progress") return;
  const body = state.status === "in_progress"
    ? { status: "in_progress", output: { title: "Reviewing", summary: "Rules and AI review in progress." } }
    : { status: "completed", conclusion: state.conclusion, output: { title: state.title.slice(0, 250), summary: state.summary.slice(0, 60_000) } };
  // Finish our open run; never rewrite a completed one (that history is evidence).
  if (existing && existing.status !== "completed") await api(token, "PATCH", `/repos/${repo}/check-runs/${existing.id}`, body);
  else await api(token, "POST", `/repos/${repo}/check-runs`, { name: CHECK_NAME, head_sha: sha, ...body });
}

interface Review { state: string; commit_id: string | null; user: { login: string } | null }

/** Login of a gate approver whose latest review approves exactly `sha`, or null. */
export function approvalFor(reviews: Review[], allowed: string[], author: string, sha: string): string | null {
  const latest = new Map<string, Review>();
  for (const r of reviews) { // oldest first, as GitHub returns them
    const who = r.user?.login.toLowerCase();
    if (who && allowed.includes(who) && who !== author.toLowerCase() && r.state !== "COMMENTED" && r.state !== "PENDING") latest.set(who, r);
  }
  for (const r of latest.values()) if (r.state === "APPROVED" && r.commit_id === sha) return r.user!.login;
  return null;
}

export async function findApproval(env: GateEnv, token: string, repo: string, number: number, author: string, sha: string): Promise<string | null> {
  const allowed = approvers(env);
  if (allowed.length === 0) return null;
  const all: Review[] = [];
  for (let page = 1; page <= 10; page++) {
    const batch = await api<Review[]>(token, "GET", `/repos/${repo}/pulls/${number}/reviews?per_page=100&page=${page}`);
    all.push(...batch);
    if (batch.length < 100) return approvalFor(all, allowed, author, sha);
  }
  // Oldest come first: past the cap we can't see whether an approval still stands.
  return null;
}

/**
 * The merge queue tests a new commit, and a required check must pass there too.
 * It carries over the result of the queued PR's current head. A group can also
 * contain the PRs queued ahead of it; each of those needed this check to be
 * queued and has its own group, and org-baseline's ALLGREEN grouping never merges
 * a group whose predecessors failed.
 */
export async function runMergeGroupJob(env: GateEnv, job: Extract<GateJob, { type: "merge_group" }>, lastAttempt: boolean): Promise<void> {
  const token = await gateToken(env, job.repo);
  const number = mergeGroupPr(job.ref);
  let result: string | null = null;
  if (number) {
    const pr = await api<{ head: { sha: string } }>(token, "GET", `/repos/${job.repo}/pulls/${number}`);
    const c = await latestCheck(env, token, job.repo, pr.head.sha);
    result = c?.status === "completed" ? c.conclusion : null;
    // Still scanning, or not started: wait for it instead of failing the queue.
    if (!result && enforcing(env) && !lastAttempt) throw new Error(`PR #${number} has no finished ${CHECK_NAME} check yet`);
  }
  const passed = result === "success";
  const conclusion: Conclusion = passed ? "success" : enforcing(env) ? "failure" : "neutral";
  await setCheck(env, token, job.repo, job.sha, {
    status: "completed", conclusion,
    title: passed ? `PR #${number} passed` : `PR #${number ?? "?"} has no passing ${CHECK_NAME} check`,
    summary: `Carried over from the head commit of PR #${number ?? "?"}: ${result ?? "no result"}.`,
  });
  console.log(JSON.stringify({ event: "gate_merge_group", repo: job.repo, pr: number, result, conclusion }));
}
