// Org-level security events (the audit log's API is Enterprise-only, so the org
// webhook is our feed). Pure classification: event + payload -> alert or null.
// "info" is logged only; "medium" and "high" go to Slack.

import { link, safe } from "./slack.ts";

export type AuditLevel = "high" | "medium" | "info";

export interface AuditAlert {
  level: AuditLevel;
  what: string; // short headline, e.g. "repository made public"
  subject: string; // repo / team / member the event is about
  actor: string; // who did it (payload.sender.login)
  url?: string;
  detail?: string;
}

// Events the org webhook should send for this module (tick these on the hook).
export const AUDIT_EVENTS = new Set([
  "organization", "member", "membership", "team", "team_add", "repository", "public",
  "deploy_key", "repository_ruleset", "branch_protection_rule", "branch_protection_configuration",
  "security_and_analysis", "secret_scanning_alert", "personal_access_token_request", "org_block", "meta",
]);

// Teams whose membership is effectively privilege (auto-approve / review bypass).
const PRIVILEGED_TEAMS = new Set(["admins", "codeowners-bypass"]);
// Our own automation; routine changes it makes are logged, not alerted.
const OWN_BOTS = new Set(["aswincloud-bot[bot]", "aswincloud-merger[bot]"]);

const a = (level: AuditLevel, what: string, subject: string, actor: string, url?: string, detail?: string): AuditAlert =>
  ({ level, what, subject, actor, url, detail });

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function classifyAudit(event: string, p: any): AuditAlert | null {
  if (!AUDIT_EVENTS.has(event) || !p || typeof p !== "object") return null;
  const action: string = p.action ?? "";
  const actor: string = p.sender?.login ?? "unknown";
  const repo: string = p.repository?.full_name ?? "";
  const repoUrl: string | undefined = p.repository?.html_url;
  const ownBot = OWN_BOTS.has(actor);

  switch (event) {
    case "organization": {
      const who = p.membership?.user?.login ?? p.invitation?.login ?? p.invitation?.email ?? "?";
      const role = p.membership?.role ?? p.invitation?.role ?? "";
      if (action === "member_added") return a(role === "admin" ? "high" : "medium", role === "admin" ? "new org OWNER added" : "member added", who, actor, undefined, role && `role: ${role}`);
      if (action === "member_invited") return a(role === "admin" ? "high" : "medium", role === "admin" ? "OWNER invited" : "member invited", who, actor, undefined, role && `role: ${role}`);
      if (action === "member_removed") return a("medium", "member removed", who, actor);
      if (action === "renamed") return a("high", "organization renamed", p.organization?.login ?? "?", actor, undefined, `from ${p.changes?.login?.from ?? "?"}`);
      if (action === "deleted") return a("high", "organization deleted", p.organization?.login ?? "?", actor);
      return null;
    }
    case "member": { // repo collaborators (outside the team model)
      const who = p.member?.login ?? "?";
      const perm = p.changes?.permission?.to ?? p.changes?.role_name?.to ?? "";
      if (action === "added") return a(perm === "admin" ? "high" : "medium", "collaborator added", `${who} → ${repo}`, actor, repoUrl, perm && `permission: ${perm}`);
      if (action === "edited") return a(perm === "admin" ? "high" : "medium", "collaborator permission changed", `${who} → ${repo}`, actor, repoUrl, perm && `now: ${perm}`);
      if (action === "removed") return a("medium", "collaborator removed", `${who} → ${repo}`, actor, repoUrl);
      return null;
    }
    case "membership": { // team membership
      const team = p.team?.slug ?? "?";
      const who = p.member?.login ?? "?";
      if (action === "added") return a(PRIVILEGED_TEAMS.has(team) ? "high" : "medium", `added to team ${team}`, who, actor, p.team?.html_url);
      if (action === "removed") return a("medium", `removed from team ${team}`, who, actor, p.team?.html_url);
      return null;
    }
    case "team": {
      const team = p.team?.slug ?? "?";
      if (action === "deleted") return a(PRIVILEGED_TEAMS.has(team) ? "high" : "medium", "team deleted", team, actor);
      if (action === "created") return a("medium", "team created", team, actor, p.team?.html_url);
      if (action === "added_to_repository") {
        const perms = p.repository?.permissions ?? {};
        return a(perms.admin ? "high" : "medium", "team given repo access", `${team} → ${repo}`, actor, repoUrl, perms.admin ? "admin" : undefined);
      }
      if (action === "removed_from_repository") return a("medium", "team removed from repo", `${team} → ${repo}`, actor, repoUrl);
      if (action === "edited") return a("medium", "team edited", team, actor, p.team?.html_url, Object.keys(p.changes ?? {}).join(", "));
      return null;
    }
    case "team_add":
      return a("medium", "team given repo access", `${p.team?.slug ?? "?"} → ${repo}`, actor, repoUrl);
    case "public":
      return a("high", "repository made PUBLIC", repo, actor, repoUrl);
    case "repository": {
      if (action === "publicized") return a("high", "repository made PUBLIC", repo, actor, repoUrl);
      if (action === "deleted") return a("high", "repository deleted", repo, actor);
      if (action === "transferred") return a("high", "repository transferred", repo, actor, repoUrl, `from ${p.changes?.owner?.from?.organization?.login ?? p.changes?.owner?.from?.user?.login ?? "?"}`);
      if (action === "privatized") return a("medium", "repository made private", repo, actor, repoUrl);
      if (action === "renamed") return a("medium", "repository renamed", repo, actor, repoUrl, `from ${p.changes?.repository?.name?.from ?? "?"}`);
      // Branch rules and the merge gate follow the default branch.
      if (action === "edited" && p.changes?.default_branch) return a("medium", "default branch changed", repo, actor, repoUrl, `from ${p.changes.default_branch.from ?? "?"} to ${p.repository?.default_branch ?? "?"}`);
      if (action === "archived" || action === "unarchived") return a("medium", `repository ${action}`, repo, actor, repoUrl);
      if (action === "created") return a(p.repository?.private ? "info" : "medium", p.repository?.private ? "private repository created" : "PUBLIC repository created", repo, actor, repoUrl);
      return null;
    }
    case "deploy_key":
      if (action === "created") return a("high", "deploy key added", repo, actor, repoUrl, `${p.key?.title ?? ""}${p.key?.read_only === false ? " (WRITE access)" : " (read-only)"}`);
      if (action === "deleted") return a("info", "deploy key removed", repo, actor, repoUrl);
      return null;
    case "repository_ruleset": {
      const name = p.repository_ruleset?.name ?? "?";
      const where = repo || p.organization?.login || "?";
      if (action === "deleted") return a("high", `ruleset deleted: ${name}`, where, actor, repoUrl);
      // Switched from "active" to "disabled" or "evaluate": the rules stop applying,
      // whoever did it (a stolen bot token would do exactly this).
      const now = p.repository_ruleset?.enforcement;
      if (action === "edited" && p.changes?.enforcement?.from === "active" && typeof now === "string" && now !== "active") {
        return a("high", `ruleset DISABLED: ${name}`, where, actor, repoUrl, `enforcement: active → ${now}`);
      }
      if (action === "edited") return a(ownBot ? "info" : "medium", `ruleset edited: ${name}`, where, actor, repoUrl);
      if (action === "created") return a(ownBot ? "info" : "medium", `ruleset created: ${name}`, where, actor, repoUrl);
      return null;
    }
    case "branch_protection_rule":
      if (action === "deleted") return a("high", "branch protection deleted", `${repo} (${p.rule?.name ?? "?"})`, actor, repoUrl);
      if (action === "edited") return a(ownBot ? "info" : "medium", "branch protection edited", `${repo} (${p.rule?.name ?? "?"})`, actor, repoUrl);
      return null;
    case "branch_protection_configuration":
      if (action === "disabled") return a("high", "branch protection DISABLED for the repo", repo, actor, repoUrl);
      return null;
    case "security_and_analysis": {
      // changes.from.security_and_analysis holds the previous statuses.
      const before = p.changes?.from?.security_and_analysis ?? {};
      const after = p.repository?.security_and_analysis ?? {};
      const turnedOff = Object.keys(before).filter((k) => before[k]?.status === "enabled" && after[k]?.status === "disabled");
      if (turnedOff.length) return a("high", "security feature turned OFF", repo, actor, repoUrl, turnedOff.join(", "));
      return a("info", "security settings changed", repo, actor, repoUrl);
    }
    case "secret_scanning_alert": {
      const al = p.alert ?? {};
      const kind = al.secret_type_display_name ?? al.secret_type ?? "secret";
      if (action === "created" || action === "reopened") {
        const bypass = al.push_protection_bypassed ? ` (push protection BYPASSED by ${al.push_protection_bypassed_by?.login ?? "?"})` : "";
        return a("high", `secret found: ${kind}${bypass}`, repo, actor, al.html_url ?? repoUrl);
      }
      if (action === "resolved") return a("info", `secret alert resolved (${al.resolution ?? "?"})`, repo, actor, al.html_url);
      return null;
    }
    case "personal_access_token_request":
    {
      const req = p.personal_access_token_request ?? {};
      const owner = req.owner?.login ?? actor;
      const scope = req.repository_selection ? `repositories: ${req.repository_selection}` : undefined;
      if (action === "created") return a("medium", "fine-grained token requested org access", owner, actor, undefined, scope);
      // The moment the token starts to work, and the step an attacker with an owner session takes for their own token.
      if (action === "approved") return a("medium", "fine-grained token APPROVED for org access", owner, actor, undefined, scope);
      if (action === "denied" || action === "cancelled") return a("info", `fine-grained token request ${action}`, owner, actor);
      return null;
    }
    case "org_block":
      if (action === "blocked") return a("medium", "user blocked from org", p.blocked_user?.login ?? "?", actor);
      return null;
    case "meta":
      if (action === "deleted") return a("high", "org webhook DELETED: pr-sentinel will stop receiving events", String(p.hook_id ?? "?"), actor);
      return null;
  }
  return null;
}

// Every field is bounded as well as escaped: names and titles in these events
// are free text, and Slack drops a message whose section is over 3000 characters.
export function auditSlackMessage(al: AuditAlert) {
  const icon = al.level === "high" ? ":rotating_light:" : ":warning:";
  const what = safe(al.what, 300), who = safe(al.subject, 300), actor = safe(al.actor, 80);
  const head = `${icon} *${al.level.toUpperCase()}* org event: *${what}*`;
  const body = [link(al.url, who), `by *${actor}*`, al.detail ? `_${safe(al.detail, 400)}_` : ""].filter(Boolean).join("  ·  ");
  return {
    text: `${al.level.toUpperCase()} org event: ${what} (${who}) by ${actor}`,
    // verbatim: Slack must not auto-link a raw "@here" in a deploy-key title etc.
    blocks: [{ type: "section", text: { type: "mrkdwn", text: `${head}\n${body}`, verbatim: true } }],
  };
}
