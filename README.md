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

Pull requests also get a check that can block the merge: see [Merge gate](#merge-gate).

## What it flags

| Rule | Severity | Catches |
|---|---|---|
| `campaign-script`, `known-exfil-marker`, `campaign-commit-message`, `campaign-branch` | high | WFX Phantom (2026-11-11): `.ci-*.sh`, `WF_CALLBACK`, `ci: restore`, `wfx-docs` |
| `npm-lifecycle-script` | high | new `postinstall` / `preinstall` / `prepare` / `prepack` (and their pre/post forms), or a new `binding.gyp`, which npm builds on install |
| `secret-exfil-in-workflow` | high | workflow reads the secrets context (`secrets.X`, `secrets['X']`, `toJSON(secrets)`, also inside a longer expression) and echoes / base64 / splits it (portfolio #256) |
| `secret-sent-over-network` | high | workflow reads secrets and calls curl/wget/http |
| `bare-ip-url`, `pipe-to-shell` | high | URLs whose host is an address (IPv4, IPv6, decimal/hex; loopback is ignored), `curl … \| sh`, `… \| sudo bash`, `… \| /bin/bash`, `… \| env bash`, `bash <(curl …)`, `source <(curl …)`, `curl … \| python`, `eval $(…)` |
| `force-push-default` | high | force push to the default branch |
| `workflow-changed`, `pull-request-target`, `harden-runner-removed`, `hidden-script` | medium | anything touching CI (workflows and `action.yml` files) or adding hidden scripts, including by rename |
| `shell-network-socket` | medium | bash's `/dev/tcp/…` or `/dev/udp/…` sockets to another host, the usual reverse shell (a port check on localhost is ignored) |
| `hidden-unicode` | medium | bidirectional control characters (Trojan Source), invisible Unicode tag characters, or a run of variation selectors / zero-width characters (a payload hidden in an "empty" string) in added lines, file names, titles or commit messages: text a reviewer cannot see but a compiler or the AI reads |
| `lockfile-foreign-source` | medium | a JS lockfile entry that downloads from anywhere but the public npm/yarn registry (other host, git URL, tarball, `github:` shorthand, Yarn 2+ `resolution`); every address on the line is checked, and workspace paths inside the repo are fine |
| `lockfile-package-mismatch` | medium | an npm lockfile entry whose tarball on the public registry belongs to a different package than the entry names (aliases are understood), or a `resolved` entry not written the way npm writes it |
| `unscannable-file`, `partial-scan` | medium | a workflow / action / `package.json` whose diff GitHub did not return, any other file whose diff was too large for GitHub to show, an existing file renamed into one of those names (its content is not in the diff), or a change too large to fetch in full: reported, never treated as clean |
| `direct-push-default` | medium | commit on the default branch not from a merged PR (except the App's README refresh). A `(#NN)` in the message only counts when GitHub confirms the commit belongs to a PR merged into that branch |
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
- If Slack itself rejects an alert, a plain one-line version (repo and rule names
  only) is sent instead, so an alert is never lost to formatting.

## Setup

Secrets (Worker secrets only): `WEBHOOK_SECRET`, `SLACK_WEBHOOK_URL`,
`APP_PRIVATE_KEY` (PKCS#8, same App as token-broker), `LITELLM_KEY` (optional;
without it only Workers AI reviews). Org webhook:
`https://pr-sentinel.aswincloud.com/webhook`, content type JSON, events
**Pull requests** + **Pushes** + **Pull request reviews** (the merge gate reacts to
approvals), secret = `WEBHOOK_SECRET`. Our hook sends all events.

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
| high | new owner added or invited; repo made public, deleted or transferred; org renamed; ruleset or branch protection deleted or disabled (a ruleset set to `disabled` or `evaluate` counts, whoever does it); security feature turned off; write deploy key added; secret found (incl. push-protection bypass); this webhook deleted; admin access granted |
| medium | members, collaborators and teams added or removed; repo created public, renamed, archived or made private; default branch changed; rulesets edited by a human; fine-grained PAT requests and approvals; org blocks |
| info (log only) | private repo created; rulesets edited by our own bots; secret alert resolved; deploy key removed; PAT request denied or cancelled |

## Merge gate

For pull requests the scan also posts a GitHub check, **`pr-sentinel`**, so branch
rules can stop a suspicious PR from merging. The aim: someone holding a stolen
token can open a PR, but can't merge it.

```
PR opened / pushed ─▶ Queue pr-gate ─▶ rules + Claude (medium effort) ─▶ check on the head commit
approval by a gate approver ─▶ check turns green for that exact commit
merge queue ─▶ the PR's result is carried over to the queue's commit
```

A PR is **blocked** when any of these is true:

- a rule above, or Claude, flagged it at medium or higher (a refusal counts);
- Claude could not review it: down, over budget, too large, or a binary file. The
  Workers AI fallback can alert but never clear a merge;
- an existing file was renamed or copied into one of the sensitive places below:
  its content is not in the diff, so Claude could not read it;
- it touches `CODEOWNERS`, which decides who may approve.

Changing files that decide what runs is **not** a reason by itself: workflows and
actions, Dependabot config, `.npmrc` and similar, `.gitmodules`, git hooks
(`.husky/`, `.githooks/`, pre-commit, lefthook), dev containers, agent config
(`.claude/`, `.cursor/`, `.codex/`, `.gemini/`, MCP config, ...) and agent
instruction files (`CLAUDE.md`, `AGENTS.md`, Copilot instructions, ...). Claude is
told what an attack looks like in them, and they pass only when it rates the change
low. Slack still gets the `workflow-changed` alert, and rules that find something
specific (`pull-request-target`, `secret-sent-over-network`, ...) block whatever
Claude says.

The check is only posted for PRs into the default branch, and always judges the
commit's diff against that branch. A check belongs to a commit, so a PR into some
other branch must not be able to turn it green.

A blocked PR is released when one of `GATE_APPROVERS` approves its **current**
commit. A new push needs a new approval, and nobody can release their own PR.

| Setting | Meaning |
|---|---|
| `GATE_MODE` | `report` (default): never blocks, posts a neutral check saying what would have happened. `enforce`: a blocked PR gets a failed check. |
| `GATE_APPROVERS` | Comma-separated logins. Use an account that isn't signed in on any machine. |
| `GATE_APP_ID`, `GATE_INSTALLATION_ID` | The App that posts the check (checks: write; contents, pull requests: read). The gate is off until these are set. |
| `GATE_APP_PRIVATE_KEY` (secret) | That App's key, as downloaded from GitHub. |

**The check only protects a branch if:**

1. it is a *required* check pinned to the gate App, so nothing else can fake it;
2. the everyday account can't bypass or edit the rules (not an org owner, not on
   a bypass list);
3. secrets that could do the same (App keys, PATs) aren't readable by a workflow
   on an arbitrary branch.

To scan a PR again, close and reopen it.

## Limits

The AI can miss a subtle bug or a well-hidden backdoor; the gate raises the cost
of an attack, it doesn't replace review. Pushes are only alerted on, after the
fact: pair this with branch rules and protected environments.
