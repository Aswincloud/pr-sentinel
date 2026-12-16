# pr-sentinel

Scans **every pull request and every push** in the Aswincloud org and posts to
Slack the moment a change looks like an attack.

```
GitHub org webhook (pull_request, push) ──HMAC──▶ pr-sentinel Worker
   │ fetch the diff with a 1-hour, read-only App token   (never runs the code)
   │ 1. deterministic rules  → alert on their own
   │ 2. AI review (Claude, Workers AI fallback) → can only ADD findings
   ▼
Slack #security-alerts
```

## What it flags

| Rule | Severity | Catches |
|---|---|---|
| `campaign-script`, `known-exfil-marker`, `campaign-commit-message`, `campaign-branch` | high | WFX Phantom (2026-11-11): `.ci-*.sh`, `WF_CALLBACK`, `ci: restore`, `wfx-docs` |
| `npm-lifecycle-script` | high | new `postinstall` / `preinstall` / `prepare` |
| `secret-exfil-in-workflow` | high | workflow reads `secrets.*` and echoes / base64 / splits it (portfolio #256) |
| `secret-sent-over-network` | high | workflow reads secrets and calls curl/wget/http |
| `bare-ip-url`, `pipe-to-shell` | high | URLs whose host is an address (IPv4, IPv6, decimal/hex; loopback is ignored), `curl … \| sh`, `… \| sudo bash`, `bash <(curl …)`, `curl … \| python`, `eval $(…)` |
| `force-push-default` | high | force push to the default branch |
| `workflow-changed`, `pull-request-target`, `harden-runner-removed`, `hidden-script` | medium | anything touching CI or adding hidden scripts |
| `lockfile-foreign-source` | medium | a JS lockfile entry that downloads from anywhere but the public npm/yarn registry (other host, git URL, tarball) |
| `unscannable-file`, `partial-scan` | medium | a workflow / `package.json` whose diff GitHub did not return, or a change too large to fetch in full: reported, never treated as clean |
| `direct-push-default` | medium | commit on the default branch not from a merged PR (except the App's README refresh) |
| `ai-flag` | from AI | second opinion from Claude through the private LiteLLM gateway; Workers AI (`@cf/meta/llama-3.3-70b-instruct-fp8-fast`) when Claude is unavailable or declines |

The diff is untrusted: the AI is told so, its output is parsed as strict JSON,
and nothing it says removes a rule finding.

## What gets scanned

- **Pull requests**: every changed file (paged, up to 1,000) and every commit message.
- **Branch pushes**: `before...after`. A new branch or a force push is diffed
  against the default branch, so all the commits it brings are read, not just
  the last one.
- **Tag pushes**: diffed against the default branch. A tag on a commit that is
  already in the default branch has no diff and stays quiet.
- If a scan cannot run at all (GitHub API error, App not installed on the
  repo), Slack gets a "Scan FAILED" notice so the change can be checked by hand.

## Setup

Secrets (Worker secrets only): `WEBHOOK_SECRET`, `SLACK_WEBHOOK_URL`,
`APP_PRIVATE_KEY` (PKCS#8, same App as token-broker), `LITELLM_KEY` (optional;
without it only Workers AI reviews). Org webhook:
`https://pr-sentinel.aswincloud.com/webhook`, content type JSON, events
**Pull requests** + **Pushes**, secret = `WEBHOOK_SECRET`.

## Org security events (`src/audit.ts`)

The org audit-log API is Enterprise-only, so the same webhook is used as an
audit feed. Tick these extra events on the hook: Organizations, Members,
Memberships, Teams, Team adds, Repositories, Visibility changes, Deploy keys,
Repository rulesets, Branch protection rules, Branch protection configurations,
Security and analyses, Secret scanning alerts, Personal access token requests,
Org blocks, Meta.

HIGH and MEDIUM go to Slack; info-level events are only logged.

| level | events |
|---|---|
| high | new owner added or invited; repo made public, deleted or transferred; org renamed; ruleset or branch protection deleted or disabled; security feature turned off; write deploy key added; secret found (incl. push-protection bypass); this webhook deleted; admin access granted |
| medium | members, collaborators and teams added or removed; repo created public, renamed, archived or made private; rulesets edited by a human; fine-grained PAT requests; org blocks |
| info (log only) | private repo created; rulesets edited by our own bots; secret alert resolved; deploy key removed |

## Limits

An alarm, not a lock: it alerts after the change exists. Pair it with branch
rules and protected environments to *prevent* misuse.
