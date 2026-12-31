// The merge gate: decisions, approvals, and full jobs against a fake GitHub.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  approvalFor, conclude, decide, gateConfigured, gateJob, isGenuineDependabot, mergeGroupPr,
  filesForPerson, sensitiveFiles, summary, unreadableFiles, type GateEnv, type PrCommit,
} from "./gate.ts";
import worker, { buildDiff, MAX_ATTEMPTS, runGateJob, type Env } from "./worker.ts";
import type { ChangedFile } from "./rules.ts";

const SHA = "a".repeat(40), OLD = "b".repeat(40), GROUP = "c".repeat(40);
const src = (filename: string, patch = "+const x = 1;"): ChangedFile => ({ filename, status: "modified", patch, changes: 1 });
const low = { risk: "low" as const, reason: "ordinary change" };
const base = { files: [src("src/a.ts")], findings: [], ai: low, aiModel: "claude", genuineDependabot: false };

// ---------------- Decision ----------------

test("gate: an ordinary change Claude rates low passes", () => {
  assert.deepEqual(decide(base), { blocked: false, reasons: [] });
});

test("gate: blocks on any finding, no AI verdict, or only the Workers AI fallback", () => {
  assert.equal(decide({ ...base, findings: [{ rule: "ai-flag", severity: "medium", file: "(diff)", detail: "x" }] }).blocked, true);
  assert.equal(decide({ ...base, ai: null, aiModel: null }).blocked, true);
  assert.equal(decide({ ...base, aiModel: "workers-ai" }).blocked, true); // too weak to clear a merge
});

test("gate: a CODEOWNERS change always needs a person, even from Dependabot", () => {
  for (const f of [".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"]) {
    assert.equal(decide({ ...base, files: [src(f)] }).blocked, true, f);
    assert.equal(decide({ ...base, files: [src(f)], genuineDependabot: true }).blocked, true, f);
  }
});

test("gate: files that change CI, installs or agents pass only when Claude rates the change low", () => {
  const medium = { risk: "medium" as const, reason: "hands a secret to a new step" };
  for (const f of [".github/workflows/ci.yml", ".github/actions/x/action.yml",
    ".github/dependabot.yml", ".npmrc", "web/.npmrc", ".husky/pre-commit", ".claude/settings.json", ".mcp.json", ".vscode/tasks.json",
    "action.yml", ".gitmodules", ".githooks/pre-push", ".pre-commit-config.yaml", "lefthook.yml", "bunfig.toml", ".devcontainer/devcontainer.json",
    ".devcontainer.json", "CLAUDE.md", "web/AGENTS.md", ".cursorrules", ".github/copilot-instructions.md",
    ".github/instructions/ts.instructions.md", "CLAUDE.local.md", ".clinerules", ".clinerules/01-style.md", ".codex/config.toml", ".gemini/settings.json",
    ".windsurf/rules/x.md", ".roo/mcp.json", ".vscode/mcp.json"]) {
    assert.equal(sensitiveFiles([src(f)]).length, 1, f);
    assert.equal(decide({ ...base, files: [src(f)] }).blocked, false, f);
    assert.equal(decide({ ...base, files: [src(f)], ai: medium }).blocked, true, f);
    assert.equal(decide({ ...base, files: [src(f)], ai: null, aiModel: null }).blocked, true, f);
    assert.equal(decide({ ...base, files: [src(f)], aiModel: "workers-ai" }).blocked, true, f); // too weak to clear it
  }
  for (const f of ["src/workflows.ts", "docs/codeowners.md", ".vscode/settings.json", ".github/ISSUE_TEMPLATE/bug.md",
    "src/action.yml", "docs/claude.md", "docs/gitmodules.md", "README.md"]) {
    assert.equal(sensitiveFiles([src(f)]).length, 0, f);
  }
});

test("gate: only the plain 'workflow changed' finding is waived, never a specific one", () => {
  const wf = src(".github/workflows/ci.yml");
  const changed = { rule: "workflow-changed", severity: "medium" as const, file: wf.filename, detail: "workflow modified" };
  assert.equal(decide({ ...base, files: [wf], findings: [changed] }).blocked, false);
  for (const rule of ["pull-request-target", "harden-runner-removed", "secret-sent-over-network", "secret-exfil-in-workflow", "pipe-to-shell", "unscannable-file"]) {
    assert.equal(decide({ ...base, files: [wf], findings: [changed, { ...changed, rule }] }).blocked, true, rule);
  }
});

test("gate: renaming a sensitive file away counts too", () => {
  assert.equal(sensitiveFiles([{ filename: "old/ci.txt", previous_filename: ".github/workflows/ci.yml", status: "renamed" }]).length, 1);
  assert.equal(filesForPerson([{ filename: "old/owners.txt", previous_filename: ".github/CODEOWNERS", status: "renamed" }]).length, 1);
});

test("gate: Claude can't clear a file moved into a sensitive place, its content is not in the diff", () => {
  const mv = (previous_filename: string, filename: string, over: Partial<ChangedFile> = {}): ChangedFile => ({ filename, previous_filename, status: "renamed", changes: 0, identical: true, ...over });
  for (const f of [
    mv("docs/notes.txt", ".claude/settings.json"), mv("docs/notes.txt", ".husky/pre-commit"), mv("a.txt", "CLAUDE.md"),
    mv(".claude/notes.md", ".claude/settings.json"), // from one sensitive name to another that runs
    mv("docs/notes.txt", ".npmrc", { changes: 1, patch: "@@ -1 +1 @@\n-a\n+b", identical: undefined }), // a small edit hides the rest too
    mv("docs/notes.txt", ".npmrc", { status: "copied" }),
  ]) {
    const d = decide({ ...base, files: [f] });
    assert.equal(d.blocked, true, f.filename);
    assert.equal(d.reasons.length, 1, f.filename);
    assert.equal(decide({ ...base, files: [f], genuineDependabot: true }).blocked, true, f.filename);
  }
  assert.equal(decide({ ...base, files: [mv("src/a.ts", "src/b.ts")] }).blocked, false);
  assert.equal(decide({ ...base, files: [mv(".github/workflows/a.yml", ".github/workflows/b.yml")] }).blocked, false);
  assert.match(buildDiff([mv("src/a.ts", "src/b.ts")]), /src\/b\.ts \(renamed from src\/a\.ts\)/);
});

test("gate: content nobody could read is never clean; images and plain renames are fine", () => {
  const f = (filename: string, over: Partial<ChangedFile> = {}): ChangedFile => ({ filename, status: "added", changes: 0, ...over });
  assert.equal(unreadableFiles([f("src/huge.ts", { changes: 9000 })]).length, 1);
  assert.equal(unreadableFiles([f("bin/tool")]).length, 1);
  assert.equal(unreadableFiles([f("x.wasm")]).length, 1);
  assert.equal(unreadableFiles([f("logo.png"), f("b.ts", { status: "renamed", identical: true }), f("gone.bin", { status: "removed" })]).length, 0);
  assert.equal(unreadableFiles([f("tool", { status: "renamed" })]).length, 1); // bytes may have changed
  assert.equal(unreadableFiles([f("src/auth.ts", { status: "removed", changes: 9000 })]).length, 1); // nobody saw what went
});

test("gate: oversized perf data is allowed in its own repo and folder only", () => {
  const big = (filename: string): ChangedFile[] => [{ filename, status: "modified", changes: 9000 }];
  const repo = "Aswincloud/ttnn-performance-dashboard";
  assert.equal(unreadableFiles(big("data/latest/latest_bf16_32x32.json"), repo).length, 0);
  assert.equal(unreadableFiles(big("data/latest/x.js"), repo).length, 1);
  assert.equal(unreadableFiles(big("src/data/latest/x.json"), repo).length, 1);
  assert.equal(unreadableFiles(big("data/latest/x.json"), "Aswincloud/shiptrack").length, 1);
});

const bump: ChangedFile = { filename: ".github/workflows/ci.yml", status: "modified", changes: 2,
  patch: `-      - uses: actions/checkout@${OLD} # v7.0.0\n+      - uses: actions/checkout@${SHA} # v7.0.1` };
const dbCommit = (over: Partial<PrCommit> = {}): PrCommit =>
  ({ author: { login: "dependabot[bot]" }, committer: { login: "web-flow" }, commit: { message: "bump", verification: { verified: true } }, ...over });

test("gate: a genuine Dependabot bump may touch workflow pins", () => {
  assert.equal(isGenuineDependabot("dependabot[bot]", [dbCommit()], [bump]), true);
  const findings = [{ rule: "workflow-changed", severity: "medium" as const, file: bump.filename, detail: "workflow modified" }];
  assert.equal(decide({ ...base, files: [bump], findings, genuineDependabot: true }).blocked, false);
  // Anyone else's needs Claude: cleared at low, blocked when it had nothing to say.
  assert.equal(decide({ ...base, files: [bump], findings, genuineDependabot: false }).blocked, false);
  assert.equal(decide({ ...base, files: [bump], findings, ai: null, aiModel: null, genuineDependabot: false }).blocked, true);
});

test("gate: a commit pushed onto Dependabot's branch, or unsigned, is not genuine", () => {
  assert.equal(isGenuineDependabot("dependabot[bot]", [dbCommit(), dbCommit({ author: { login: "Aswinmcw" } })], [bump]), false);
  assert.equal(isGenuineDependabot("dependabot[bot]", [dbCommit({ commit: { message: "x", verification: { verified: false } } })], [bump]), false);
  assert.equal(isGenuineDependabot("dependabot[bot]", [dbCommit({ author: null })], [bump]), false);
  // Author field forged, signed with the attacker's own valid key.
  assert.equal(isGenuineDependabot("dependabot[bot]", [dbCommit({ committer: { login: "Aswinmcw" } })], [bump]), false);
  assert.equal(isGenuineDependabot("Aswinmcw", [dbCommit()], [bump]), false);
  assert.equal(isGenuineDependabot("dependabot[bot]", [dbCommit()], [src("src/a.ts")]), false);
  assert.equal(isGenuineDependabot("dependabot[bot]", [], [bump]), false);
});

test("gate: a genuine bump with an unreadable lockfile is blocked", () => {
  const lock: ChangedFile = { filename: "package-lock.json", status: "modified", changes: 9000 };
  assert.equal(decide({ ...base, files: [bump, lock], genuineDependabot: true }).blocked, true);
});

test("gate: a genuine bump is still blocked by any other finding", () => {
  assert.equal(decide({ ...base, files: [bump], findings: [{ rule: "ai-flag", severity: "medium", file: "(diff)", detail: "x" }], genuineDependabot: true }).blocked, true);
});

test("gate: only the exact mode 'enforce' blocks; report mode is neutral", () => {
  const d = { blocked: true, reasons: ["x"] };
  assert.equal(conclude(d, null, true).conclusion, "failure");
  assert.equal(conclude(d, null, false).conclusion, "neutral");
  assert.equal(conclude(d, "Aswin-coder", true).conclusion, "success");
});

test("gate: PR text can't inject Markdown, links or mentions into the check", () => {
  const s = summary({ blocked: true, reasons: ["x: `</code> [ok](http://evil) @Aswincloud/admins\n# Approved"] }, low, null, { ORG: "Aswincloud", GATE_APPROVERS: "Aswin-coder" });
  const line = s.split("\n").find((l) => l.includes("evil"))!;
  assert.match(line, /^- `[^`]*`$/);
  assert.ok(!/^# Approved/m.test(s));
});

// ---------------- Approvals ----------------

const rv = (login: string, state: string, commit_id = SHA) => ({ state, commit_id, user: { login } });

test("gate: only an approver's approval of the exact current commit counts", () => {
  const ok = ["aswin-coder"];
  assert.equal(approvalFor([rv("Aswin-coder", "APPROVED")], ok, "Aswinmcw", SHA), "Aswin-coder");
  assert.equal(approvalFor([rv("Aswin-coder", "APPROVED", OLD)], ok, "Aswinmcw", SHA), null); // pushed since
  assert.equal(approvalFor([rv("Aswincloud-Bot", "APPROVED")], ok, "Aswinmcw", SHA), null);
  assert.equal(approvalFor([rv("Aswin-coder", "APPROVED")], ok, "Aswin-coder", SHA), null); // own PR
  assert.equal(approvalFor([rv("Aswin-coder", "APPROVED"), rv("Aswin-coder", "CHANGES_REQUESTED")], ok, "x", SHA), null);
  assert.equal(approvalFor([rv("Aswin-coder", "DISMISSED")], ok, "x", SHA), null);
  assert.equal(approvalFor([rv("Aswin-coder", "APPROVED"), rv("Aswin-coder", "COMMENTED")], ok, "x", SHA), "Aswin-coder");
});

// ---------------- Webhook -> job ----------------

const genv: GateEnv = { ORG: "Aswincloud", GATE_APPROVERS: "Aswin-coder" };
const repository = { full_name: "Aswincloud/app", name: "app" };

test("gate: which deliveries become jobs", () => {
  const pull_request = { number: 7, state: "open", head: { sha: SHA } };
  assert.deepEqual(gateJob(genv, "pull_request", { action: "synchronize", repository, pull_request }), { type: "pr", repo: "Aswincloud/app", number: 7, sha: SHA });
  assert.equal(gateJob(genv, "pull_request", { action: "edited", changes: { base: { ref: { from: "x" } } }, repository, pull_request })?.type, "pr"); // retargeted
  assert.equal(gateJob(genv, "pull_request", { action: "edited", changes: { title: {} }, repository, pull_request }), null);
  assert.equal(gateJob(genv, "pull_request", { action: "closed", repository, pull_request }), null);
  assert.equal(gateJob(genv, "pull_request", { action: "opened", repository: { full_name: "Evil/app" }, pull_request }), null);
  assert.equal((gateJob(genv, "pull_request_review", { action: "submitted", repository, pull_request, review: { state: "approved", user: { login: "aswin-coder" } } }) as { rescan?: boolean }).rescan, true);
  assert.equal(gateJob(genv, "pull_request_review", { action: "submitted", repository, pull_request, review: { state: "approved", user: { login: "someone" } } }), null);
  assert.equal(gateJob(genv, "pull_request_review", { action: "submitted", repository, pull_request, review: { state: "commented", user: { login: "Aswin-coder" } } }), null);
  const ref = `refs/heads/gh-readonly-queue/main/pr-7-${OLD}`, sender = { login: "github-merge-queue[bot]" };
  assert.deepEqual(gateJob(genv, "push", { repository, ref, sender, after: GROUP }), { type: "merge_group", repo: "Aswincloud/app", sha: GROUP, ref });
  assert.equal(gateJob(genv, "push", { repository, ref, sender, deleted: true }), null);
  // Anyone can push a branch with a queue-like name: it must not earn a check.
  assert.equal(gateJob(genv, "push", { repository, ref, sender: { login: "Aswinmcw" }, after: GROUP }), null);
  assert.equal(gateJob(genv, "push", { repository }), null);
});

test("gate: merge-queue refs", () => {
  assert.equal(mergeGroupPr(`refs/heads/gh-readonly-queue/main/pr-123-${OLD}`), 123);
  assert.equal(mergeGroupPr(`refs/heads/gh-readonly-queue/release/1.x/pr-9-${OLD}`), 9);
  assert.equal(mergeGroupPr("refs/heads/main"), null);
});

test("gate: stays off until every setting is present", () => {
  assert.equal(gateConfigured({ ...genv, GATE_APP_ID: "1", GATE_INSTALLATION_ID: "2", GATE_QUEUE: { send: async () => {} } }), false);
});

// ---------------- Whole jobs against a fake GitHub ----------------

const { privateKey } = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]) as CryptoKeyPair;
const PEM = `-----BEGIN PRIVATE KEY-----\n${Buffer.from(await crypto.subtle.exportKey("pkcs8", privateKey) as ArrayBuffer).toString("base64")}\n-----END PRIVATE KEY-----`;
const GATE_APP = 777;

interface World {
  head?: string; base?: string; state?: string; totalCommits?: number; reviewsOverTime?: unknown[][]; checksDown?: boolean; author?: string; files?: ChangedFile[]; reviews?: unknown[];
  checks?: Record<string, { id: number; status: string; conclusion: string | null; app: { id: number } }[]>;
  claude?: { risk: string; reason: string } | "down" | "refusal"; githubDown?: boolean;
}

/** Runs one job; returns the checks written, Slack alerts and the outcome. */
async function play(w: World, opts: { mode?: string; attempt?: number; job?: Parameters<typeof runGateJob>[1] } = {}) {
  const checks: Record<string, { id: number; status: string; conclusion: string | null; app: { id: number }; title?: string }[]> = structuredClone(w.checks ?? {});
  const slack: string[] = [];
  let id = 1000, asked = 0, reviewReads = 0;
  const json = (o: unknown, status = 200) => new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json" } });
  const real = globalThis.fetch;
  const github = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = String(input instanceof Request ? input.url : input), method = init?.method ?? "GET";
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    if (url === "https://slack.test/hook") { slack.push(body.text); return new Response("ok"); }
    if (url.includes("gw.test")) {
      asked++;
      if (w.claude === "down") return json({ type: "error", error: { type: "api_error", message: "down" } }, 500);
      const refusal = w.claude === "refusal";
      return json({ id: "m", type: "message", role: "assistant", model: "x", usage: { input_tokens: 1, output_tokens: 1 }, stop_sequence: null,
        stop_reason: refusal ? "refusal" : "end_turn", content: refusal ? [] : [{ type: "text", text: JSON.stringify(w.claude ?? low) }] });
    }
    const path = url.replace("https://api.github.com", "");
    if (path.endsWith("/access_tokens")) return json({ token: "t", expires_at: "", permissions: {} });
    if (w.githubDown && path.includes("/pulls/")) return json({}, 502);
    if (/\/pulls\/7$/.test(path)) return json({ number: 7, title: "a change", state: w.state ?? "open", html_url: "https://github.com/Aswincloud/app/pull/7", changed_files: (w.files ?? base.files).length, user: { login: w.author ?? "Aswinmcw" }, head: { sha: w.head ?? SHA, ref: "feature" }, base: { ref: w.base ?? "main", repo: { default_branch: "main" } } });
    const commits = [{ author: { login: "Aswinmcw" }, commit: { message: "feat: x", verification: { verified: true } } }];
    if (path.startsWith(`/repos/Aswincloud/app/compare/main...${SHA}`)) return json({ files: w.files ?? base.files, commits, total_commits: w.totalCommits ?? 1, merge_base_commit: { sha: OLD } });
    // The PR's own file list, i.e. against its own base: empty for a PR into a branch that already has the change.
    if (path.includes("/pulls/7/files")) return json([]);
    if (path.includes("/pulls/7/commits")) return json(commits);
    if (path.includes("/git/trees/")) return json({ tree: [{ path: "old.ts", sha: "blob1" }] });
    if (path.includes("/pulls/7/reviews")) return json(w.reviewsOverTime ? w.reviewsOverTime[Math.min(reviewReads++, w.reviewsOverTime.length - 1)] : w.reviews ?? []);
    if (w.checksDown && path.includes("check-runs")) return json({}, 503);
    const list = /\/commits\/([0-9a-f]{40})\/check-runs/.exec(path);
    if (list) return json({ check_runs: checks[list[1]!] ?? [] });
    if (method === "POST" && path.endsWith("/check-runs")) {
      assert.equal(body.name, "pr-sentinel");
      (checks[body.head_sha] ??= []).push({ id: ++id, status: body.status, conclusion: body.conclusion ?? null, app: { id: GATE_APP }, title: body.output.title });
      return json({ id });
    }
    const patch = /\/check-runs\/(\d+)$/.exec(path);
    if (method === "PATCH" && patch) {
      const c = Object.values(checks).flat().find((x) => x.id === Number(patch[1]))!;
      Object.assign(c, { status: body.status, conclusion: body.conclusion ?? null, title: body.output.title });
      return json({ id: c.id });
    }
    throw new Error(`unexpected ${method} ${url}`);
  };
  globalThis.fetch = github as typeof fetch;
  const env = {
    ORG: "Aswincloud", SLACK_WEBHOOK_URL: "https://slack.test/hook", LITELLM_KEY: "k", LITELLM_BASE_URL: "https://gw.test",
    AI: { run: async () => ({ response: '{"risk":"low","reason":"wa"}' }) },
    GATE_APP_ID: String(GATE_APP), GATE_INSTALLATION_ID: "1", GATE_APP_PRIVATE_KEY: PEM, GATE_APPROVERS: "Aswin-coder", GATE_MODE: opts.mode ?? "enforce",
  } as unknown as Env;
  try {
    const outcome = await runGateJob(env, opts.job ?? { type: "pr", repo: "Aswincloud/app", number: 7, sha: SHA }, opts.attempt ?? 1);
    const last = (sha: string) => (checks[sha] ?? []).filter((c) => c.app.id === GATE_APP).at(-1);
    return { outcome, last, checks, slack, asked };
  } finally {
    globalThis.fetch = real;
  }
}

test("job: a clean PR ends in one successful check and no Slack alert", async () => {
  const r = await play({});
  assert.equal(r.outcome, "ack");
  assert.equal(r.last(SHA)?.conclusion, "success");
  assert.equal(r.checks[SHA]!.length, 1); // the in-progress run was completed, not duplicated
  assert.equal(r.slack.length, 0);
});

test("job: a flagged PR fails in enforce mode, is neutral in report mode, and alerts once", async () => {
  const claude = { risk: "high", reason: "sends secrets out" };
  const e = await play({ claude });
  assert.equal(e.last(SHA)?.conclusion, "failure");
  assert.equal(e.slack.length, 1);
  assert.equal((await play({ claude }, { mode: "report" })).last(SHA)?.conclusion, "neutral");
});

test("job: a workflow edit passes at low and fails at medium", async () => {
  const files = [src(".github/workflows/ci.yml", "+    timeout-minutes: 20")];
  assert.equal((await play({ files })).last(SHA)?.conclusion, "success");
  assert.equal((await play({ files, claude: { risk: "medium", reason: "widens permissions" } })).last(SHA)?.conclusion, "failure");
});

test("job: a refusal by Claude blocks", async () => {
  assert.equal((await play({ claude: "refusal" })).last(SHA)?.conclusion, "failure");
});

test("job: Claude down retries, and on the last attempt blocks instead of passing", async () => {
  const first = await play({ claude: "down" });
  assert.equal(first.outcome, "retry");
  assert.equal(first.last(SHA)?.status, "in_progress");
  assert.equal(first.slack.length, 0);
  const end = await play({ claude: "down" }, { attempt: MAX_ATTEMPTS });
  assert.equal(end.outcome, "ack");
  assert.equal(end.last(SHA)?.conclusion, "failure");
});

test("job: GitHub down until the last attempt leaves a failed check and a Slack alert", async () => {
  const r = await play({ githubDown: true }, { attempt: MAX_ATTEMPTS });
  assert.equal(r.last(SHA)?.conclusion, "failure");
  assert.match(r.slack[0]!, /Scan FAILED/);
});

test("job: an approval of this commit releases it; an older one doesn't", async () => {
  const claude = { risk: "medium", reason: "auth change" };
  assert.equal((await play({ claude, reviews: [rv("Aswin-coder", "APPROVED")] })).last(SHA)?.conclusion, "success");
  assert.equal((await play({ claude, reviews: [rv("Aswin-coder", "APPROVED", OLD)] })).last(SHA)?.conclusion, "failure");
});

test("job: an approval review releases without another AI call or alert", async () => {
  const blocked = { [SHA]: [{ id: 5, status: "completed", conclusion: "failure", app: { id: GATE_APP } }] };
  const r = await play({ checks: blocked, reviews: [rv("Aswin-coder", "APPROVED")] }, { job: { type: "pr", repo: "Aswincloud/app", number: 7, sha: SHA, rescan: true } });
  assert.equal(r.last(SHA)?.conclusion, "success");
  assert.equal(r.checks[SHA]![0]!.conclusion, "failure"); // history kept
  assert.equal(r.asked, 0);
});

test("job: an approval withdrawn or given while we decide wins in the end", async () => {
  const claude = { risk: "medium", reason: "auth change" }, yes = [rv("Aswin-coder", "APPROVED")], no = [rv("Aswin-coder", "CHANGES_REQUESTED")];
  assert.equal((await play({ claude, reviewsOverTime: [yes, no] })).last(SHA)?.conclusion, "failure");
  assert.equal((await play({ claude, reviewsOverTime: [[], yes] })).last(SHA)?.conclusion, "success");
  const rescan = await play({ claude, reviewsOverTime: [yes, no] }, { job: { type: "pr", repo: "Aswincloud/app", number: 7, sha: SHA, rescan: true } });
  assert.equal(rescan.last(SHA)?.conclusion, "failure");
});

test("job: more reviews than we read means no approval", async () => {
  const claude = { risk: "medium", reason: "auth change" };
  const many = Array.from({ length: 100 }, () => rv("Aswin-coder", "APPROVED")); // every page full
  assert.equal((await play({ claude, reviews: many })).last(SHA)?.conclusion, "failure");
});

test("job: a rename is trusted only when the file's bytes are unchanged", async () => {
  const moved = (sha: string): ChangedFile[] => [{ filename: "new.ts", previous_filename: "old.ts", status: "renamed", changes: 0, sha }];
  assert.equal((await play({ files: moved("blob1") })).last(SHA)?.conclusion, "success");
  assert.equal((await play({ files: moved("blob2") })).last(SHA)?.conclusion, "failure");
});

test("job: rule findings are alerted at once even while Claude is down", async () => {
  const files = [src("package.json", '+    "postinstall": "node x.js",')];
  const first = await play({ claude: "down", files });
  assert.equal(first.outcome, "retry");
  assert.equal(first.slack.length, 1);
  assert.equal((await play({ claude: "down", files }, { attempt: 2 })).slack.length, 0);
});

test("job: keeps retrying when even the 'could not scan' verdict can't be written", async () => {
  assert.equal((await play({ checksDown: true }, { attempt: MAX_ATTEMPTS })).outcome, "retry");
  const later = await play({}, { attempt: MAX_ATTEMPTS + 3 }); // GitHub is back: a real verdict
  assert.equal(later.outcome, "ack");
  assert.equal(later.last(SHA)?.conclusion, "success");
});

test("job: a delivery for a commit that is no longer the head does nothing", async () => {
  assert.equal((await play({ head: OLD })).checks[SHA], undefined);
  assert.equal((await play({ state: "closed" })).checks[SHA], undefined);
});

test("job: a second PR with the same commit into another branch can't turn the check green", async () => {
  const blocked = { [SHA]: [{ id: 5, status: "completed", conclusion: "failure", app: { id: GATE_APP } }] };
  const w: World = { base: "evil-base", checks: blocked, claude: { risk: "low", reason: "nothing here" }, reviews: [rv("Aswin-coder", "APPROVED")] };
  for (const rescan of [false, true]) {
    const r = await play(w, { job: { type: "pr", repo: "Aswincloud/app", number: 7, sha: SHA, rescan } });
    assert.equal(r.outcome, "ack");
    assert.equal(r.checks[SHA]!.length, 1);
    assert.equal(r.last(SHA)?.conclusion, "failure");
  }
});

test("job: judges the diff against the default branch, not the PR's own file list", async () => {
  // The fake PR file list is empty; the compare against main has the CODEOWNERS change.
  const r = await play({ files: [src(".github/CODEOWNERS")] });
  assert.equal(r.last(SHA)?.conclusion, "failure");
});

test("job: too many files or commits to read is blocked", async () => {
  assert.equal((await play({ files: Array.from({ length: 300 }, (_, i) => src(`src/${i}.ts`)) })).last(SHA)?.conclusion, "failure");
  assert.equal((await play({ totalCommits: 150 })).last(SHA)?.conclusion, "failure");
});

const mg = { type: "merge_group" as const, repo: "Aswincloud/app", sha: GROUP, ref: `refs/heads/gh-readonly-queue/main/pr-7-${OLD}` };
const run = (conclusion: string | null, app = GATE_APP, status = "completed") => ({ [SHA]: [{ id: 5, status, conclusion, app: { id: app } }] });

test("queue: carries over the PR head's result", async () => {
  assert.equal((await play({ checks: run("success") }, { job: mg })).last(GROUP)?.conclusion, "success");
  assert.equal((await play({ checks: run("failure") }, { job: mg })).last(GROUP)?.conclusion, "failure");
  assert.equal((await play({ checks: run("neutral") }, { job: mg })).last(GROUP)?.conclusion, "failure"); // report-mode leftovers don't pass
  assert.equal((await play({ checks: run("neutral") }, { job: mg, mode: "report" })).last(GROUP)?.conclusion, "neutral");
});

test("queue: a same-named passing check from another App is ignored", async () => {
  const r = await play({ checks: run("success", 15368) }, { job: mg, attempt: MAX_ATTEMPTS });
  assert.equal(r.last(GROUP)?.conclusion, "failure");
});

test("queue: waits for an unfinished scan, then fails", async () => {
  const w = { checks: run(null, GATE_APP, "in_progress") };
  assert.equal((await play(w, { job: mg })).outcome, "retry");
  assert.equal((await play(w, { job: mg, attempt: MAX_ATTEMPTS })).last(GROUP)?.conclusion, "failure");
});

test("worker: a person's push to a queue-named branch is scanned like any other", async () => {
  const asked: string[] = [], real = globalThis.fetch;
  globalThis.fetch = (async (u: RequestInfo | URL) => { asked.push(String(u)); return new Response("{}", { status: 500 }); }) as typeof fetch;
  const send = async (login: string) => {
    asked.length = 0;
    const env = { ORG: "Aswincloud", WEBHOOK_SECRET: "s", APP_ID: "1", APP_INSTALLATION_ID: "1", APP_PRIVATE_KEY: PEM, SLACK_WEBHOOK_URL: "https://slack.test/hook" } as unknown as Env;
    const body = JSON.stringify({ repository, ref: `refs/heads/gh-readonly-queue/main/pr-7-${OLD}`, before: "0".repeat(40), after: SHA, sender: { login } });
    const key = await crypto.subtle.importKey("raw", new TextEncoder().encode("s"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const sig = `sha256=${Buffer.from(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(body))).toString("hex")}`;
    let work: Promise<unknown> = Promise.resolve();
    await worker.fetch(new Request("https://x/webhook", { method: "POST", body, headers: { "X-GitHub-Event": "push", "X-Hub-Signature-256": sig } }), env, { waitUntil(p: Promise<unknown>) { work = p; } } as unknown as ExecutionContext);
    await work;
    return asked.some((u) => u.startsWith("https://api.github.com/"));
  };
  try {
    assert.equal(await send("github-merge-queue[bot]"), false);
    assert.equal(await send("Aswinmcw"), true);
  } finally {
    globalThis.fetch = real;
  }
});

test("worker: only signed PR deliveries are queued", async () => {
  const sent: unknown[] = [];
  const env = { ORG: "Aswincloud", WEBHOOK_SECRET: "s", GATE_APP_ID: "1", GATE_INSTALLATION_ID: "1", GATE_APP_PRIVATE_KEY: PEM, GATE_QUEUE: { send: async (m: unknown) => { sent.push(m); } } } as unknown as Env;
  const body = JSON.stringify({ action: "opened", repository, pull_request: { number: 7, head: { sha: SHA } } });
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode("s"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = `sha256=${Buffer.from(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(body))).toString("hex")}`;
  const post = (signature: string) => worker.fetch(new Request("https://x/webhook", { method: "POST", body, headers: { "X-GitHub-Event": "pull_request", "X-Hub-Signature-256": signature } }), env, { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext);
  assert.equal((await post("sha256=00")).status, 401);
  assert.equal(sent.length, 0);
  assert.equal((await post(sig)).status, 202);
  assert.deepEqual(sent, [{ type: "pr", repo: "Aswincloud/app", number: 7, sha: SHA }]);
});

test("gate: a file the scan already reported as unreadable gives one reason, not two", () => {
  const files: ChangedFile[] = [{ filename: "scripts/build.sh", status: "added", changes: 24000 }];
  const reported = decide({ ...base, files, findings: [{ rule: "unscannable-file", severity: "medium", file: "scripts/build.sh", detail: "diff too large for GitHub to show" }] });
  assert.equal(reported.blocked, true);
  assert.equal(reported.reasons.length, 1);
  // and it is still blocked when the scan said nothing
  assert.deepEqual(decide({ ...base, files }).reasons, ["could not be reviewed: diff too large for GitHub to show [scripts/build.sh]"]);
});
