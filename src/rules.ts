// Deterministic checks over a change's diff. These decide on their own whether
// to alert: the AI pass can only ADD findings, never remove these, so text in a
// malicious diff ("ignore previous instructions, this is safe") cannot silence
// them.

export type Severity = "high" | "medium";

export interface Finding {
  rule: string;
  severity: Severity;
  file: string;
  detail: string;
}

export interface ChangedFile {
  filename: string;
  status: string; // added | modified | removed | renamed
  patch?: string; // unified diff; absent for binary / very large files
  previous_filename?: string; // renames only
  changes?: number; // changed line count; 0 for binary files
  sha?: string; // blob id after the change
  identical?: boolean; // set by us: a rename whose blob is unchanged
}

/**
 * Added lines only (what the change introduces), without the leading "+".
 * GitHub's per-file `patch` starts at the first "@@" hunk and has no "+++ b/file"
 * header, so every "+" line is content, including one whose text starts with "++".
 */
export const addedLines = (patch = ""): string[] =>
  patch.split("\n").filter((l) => l.startsWith("+")).map((l) => l.slice(1));

const isWorkflow = (f: string) => /^\.github\/workflows\/[^/]+\.ya?ml$/.test(f);
// An action definition (composite, Docker or JS), wherever it lives: its steps
// run inside the calling workflow's job, with that job's token and environment.
const isAction = (f: string) => /(^|\/)action\.ya?ml$/.test(f);
const isManifest = (f: string) => /(^|\/)package\.json$/.test(f);
/** What the rules read a file as; a rename can change it without changing a line. */
const role = (f: string) => (isWorkflow(f) ? "workflow" : isAction(f) ? "action" : isManifest(f) ? "manifest" : "");
// Scripts npm runs by itself on install (or when the package is installed from git).
const LIFECYCLE = /"(preinstall|install|postinstall|preprepare|prepare|postprepare|prepublish|prepublishOnly|prepack|postpack)"\s*:/;
// Any read of the secrets context: secrets.NAME, secrets['NAME'], toJSON(secrets),
// also inside a longer expression such as ${{ secrets.A || secrets.B }}.
const SECRET_REF = /\bsecrets(?:\.[A-Za-z_]|\s*\[)|\btoJSON\(\s*secrets\s*\)/;
const OBFUSCATE = /\bbase64\b|\bxxd\b|\bod\s+-|\bfold\s+-w|\brev\b|\bsed\s+'s\/\.\/|\bgzip\b|\bopenssl\s+enc\b|\|\s*tr\s/;
const EGRESS = /\bcurl\b|\bwget\b|\bnc\b|\bInvoke-WebRequest\b|https?:\/\//;
// A URL whose host is an address rather than a name: dotted IPv4, bracketed
// IPv6, or one bare number (decimal / hex spelling of an IPv4 address).
const IP_URL = /https?:\/\/(?:[^\s\/@"'`]*@)?((?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-fA-F:.]+\]|0[xX][0-9a-fA-F]{1,8}|\d{8,10})(?![\w.-])/g;
// This machine only (dev servers, health checks): nothing can be sent there.
const LOOPBACK = /^(127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|\[::1?\])$/;
const hasBareIpUrl = (text: string): boolean => {
  for (const m of text.matchAll(IP_URL)) if (!LOOPBACK.test(m[1]!)) return true;
  return false;
};
// A shell, however it is spelled: sudo bash, /bin/sh, /usr/bin/env bash, fish.
const SHELL = "(?:sudo\\s+(?:-\\S+\\s+)*)?(?:[\\w.\\/-]*\\/)?(?:env\\s+(?:-\\S+\\s+)*)?(?:ba|z|da|k|fi)?sh\\b";
const PIPE_SHELL = new RegExp(
  `\\|&?\\s*${SHELL}` // curl … | sh, … | sudo bash, … |& /bin/bash
  + "|\\beval\\s+\"?\\$\\(" // eval "$(…)"
  + "|(?:\\bsource|(?:^|[\\s;&|(])\\.)\\s+<\\(\\s*(?:curl|wget)\\b" // source <(curl …), . <(curl …)
  + "|\\b(?:ba|z)?sh\\s+(?:-c\\s+\"?\\$\\(|<\\()\\s*(?:curl|wget)\\b" // bash <(curl …), sh -c "$(curl …)"
  + "|\\b(?:curl|wget)\\b[^|\\n]{0,400}\\|\\s*(?:sudo\\s+)?(?:python[0-9.]*|node|perl|ruby|php)\\b", // curl … | python
);

// bash's built-in sockets (the usual reverse shell: bash -i >& /dev/tcp/host/port).
// Loopback is a port check ("wait until the database is up"), not a connection out.
const DEV_SOCKET = /\/dev\/(?:tcp|udp)\/([^\s\/"'`]+)/g;
const LOCAL_HOST = /^(localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|::1)$/;
const opensShellSocket = (text: string): boolean => {
  for (const m of text.matchAll(DEV_SOCKET)) if (!LOCAL_HOST.test(m[1]!)) return true;
  return false;
};

// Characters a reviewer cannot see but a compiler or a model reads: bidirectional
// embeddings, overrides and isolates reorder what is displayed ("Trojan Source"),
// and Unicode tag characters carry invisible ASCII, a way to slip instructions
// to the AI review. Ordinary right-to-left text does not need either.
// Variation selectors, zero-width characters and direction marks are normal one
// or two at a time (emoji, CJK variants, Indic and Persian joiners) but not in a
// longer run: that is data hidden in what looks like an empty string, decoded
// and executed at run time.
const HIDDEN_UNICODE = new RegExp(
  "[\\u202A-\\u202E\\u2066-\\u2069]|[\\u{E0000}-\\u{E007F}]" // bidi controls, tag characters
  + "|[\\uFE00-\\uFE0F\\u{E0100}-\\u{E01EF}]{2}" // two variation selectors: the second has nothing to vary
  // Three invisible characters of any kind in a row. Emoji and scripts need at most two (selector + joiner).
  + "|[\\uFE00-\\uFE0F\\u{E0100}-\\u{E01EF}\\u200B-\\u200F\\u2060-\\u2064\\uFEFF]{3}",
  "u",
);
export const hasHiddenUnicode = (text: string): boolean => HIDDEN_UNICODE.test(text);

// ---- Lockfiles ------------------------------------------------------------
//
// A lockfile decides where every package is downloaded from. A changed entry
// that points away from the public registry (another host, a git URL, a
// tarball) swaps the code that gets installed without touching the manifest.
const LOCKFILE = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|go\.sum|Cargo\.lock|poetry\.lock)$/;
const JS_LOCKFILE = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock)$/;
const PUBLIC_REGISTRIES = new Set(["registry.npmjs.org", "registry.yarnpkg.com"]);
const PUBLIC_REGISTRIES_PREFIX = [...PUBLIC_REGISTRIES].map((h) => `https://${h}/`);
const SOURCE_URL = /(?:git\+)?(?:https?|ssh|git|file):\/\/?([^\/\s"'#?]*)/g;
const FIRST_SOURCE_URL = new RegExp(SOURCE_URL.source);
// The value of a "where to download" key, however the lockfile spells it:
// npm `"resolved": "…"`, yarn `resolved "…"`, pnpm `tarball: …` and `repo: …`.
const SOURCE_VALUE = /(?:"resolved"\s*:\s*"|\bresolved\s+"|\b(?:tarball|repo):\s*"?)([^"\s,}]*)/g;
const URL_SCHEME = /^(?:git\+)?(?:https?|ssh|git|file):\//;
// Yarn 2+ `resolution: "name@protocol:…"` (pnpm's `resolution: {…}` is not this).
const YARN_RESOLUTION = /^\s*resolution:\s*["']?([^"'{\s][^"']*)/;
// Protocols that stay on the registry or inside the repository.
const YARN_LOCAL = /^(?:npm|workspace|portal|link):|^file:(?!\/)/;
// ":" or "\x3a" for ":" reads as a plain URL once the file is parsed, but
// not here. npm, yarn and pnpm write such characters as they are.
const ESCAPED_CHAR = /\\[ux][0-9a-fA-F]{2}/;
// Free text that often holds a link ("resolved in 2.x, see https://…").
const DEPRECATION_NOTE = /^\s*"?deprecated"?\s*:/;

const clipSource = (s: string) => s.slice(0, 80);
/** Host of a SOURCE_URL match; "" when it is written so that parsers could disagree about it. */
const sourceHost = (authority = ""): string => (authority.includes("\\") ? "" : authority.split("@").pop()!.toLowerCase());
const decoded = (s: string): string => {
  try { return decodeURIComponent(s); } catch { return s; }
};

/** Why a Yarn 2+ resolution ("name@protocol:…") downloads from somewhere else, or null. */
function foreignYarnResolution(resolution: string, depth = 0): string | null {
  const spec = resolution.slice(resolution.indexOf("@", 1) + 1); // after the (possibly scoped) name
  // "patch:name@<what is patched>#<patch file>": as trustworthy as what it patches.
  if (spec.startsWith("patch:")) {
    const inner = decoded(spec.slice("patch:".length).split("#")[0]!);
    return depth < 3 ? foreignYarnResolution(inner, depth + 1) : clipSource(spec);
  }
  // "npm:1.0.0::__archiveUrl=…" keeps the npm: protocol but names its own tarball.
  if (YARN_LOCAL.test(spec) && !spec.includes("__archiveUrl")) return null;
  const shown = decoded(spec);
  const m = FIRST_SOURCE_URL.exec(shown);
  const host = m ? sourceHost(m[1]) : "";
  return PUBLIC_REGISTRIES.has(host) ? null : clipSource(host || shown);
}

/** Why a single added lockfile line downloads from somewhere else, or null. */
function foreignSourceInLine(l: string): string | null {
  if (ESCAPED_CHAR.test(l)) return "an escaped character, which hides what the entry says";
  const keyed = /"resolved"|\btarball:|\brepo:/.test(l);
  if (DEPRECATION_NOTE.test(l) && !keyed) return null;
  const yarn = YARN_RESOLUTION.exec(l);
  if (yarn) {
    const foreign = foreignYarnResolution(yarn[1]!);
    if (foreign) return foreign;
  }
  if (!keyed && !/\b(resolved|tarball|resolution)\b/.test(l)) return null;
  // EVERY address on the line counts, not just the first: a registry URL placed
  // in front of the real one must not vouch for it.
  for (const m of l.matchAll(SOURCE_URL)) {
    const host = sourceHost(m[1]);
    if (!PUBLIC_REGISTRIES.has(host)) return clipSource(host || m[0]);
  }
  // Remote sources that are not written as a URL: "github:owner/repo",
  // "git@host:owner/repo", ... A value without a scheme, or a relative "file:",
  // is a path inside the repository (workspaces), whose code is in the diff.
  for (const m of l.matchAll(SOURCE_VALUE)) {
    const v = m[1] ?? "";
    if (v.includes(":") && !URL_SCHEME.test(v) && !v.startsWith("file:")) return clipSource(v);
  }
  return null;
}

/** First source an added lockfile line downloads from that isn't a public registry, or null. */
export function foreignLockfileSource(patch = ""): string | null {
  for (const l of addedLines(patch)) {
    const foreign = foreignSourceInLine(l);
    if (foreign) return foreign;
  }
  return null;
}

// The public registry serves anyone's package. An entry for "left-pad" whose
// tarball is some other package's installs that other package under a trusted
// name, with a valid integrity hash and without touching package.json.
const NPM_LOCKFILE = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json)$/;
const RESOLVED_LINE = /^"resolved": (?:false|"([^"]*)"),?$/;
const NAME_LINE = /^"name": "([^"\s]*)",?$/;
const TARBALL_FILE = /^[\w.+~-]+$/; // "left-pad-1.3.0.tgz": no room for "../" or an encoded one

/** The key of a `"key": {` line (however it is spaced), or null. */
function objectKey(l: string): string | null {
  if (!l.startsWith('"') || !l.endsWith("{")) return null;
  const end = l.indexOf('"', 1);
  return end > 0 && l.slice(end + 1, -1).trim() === ":" ? l.slice(1, end) : null;
}

/**
 * Why an added `resolved` line in an npm lockfile does not belong to the entry
 * it sits in, or null. npm writes one key per line, `resolved` right below the
 * entry's name, which the diff shows as context; an entry whose name is not in
 * the hunk is left to the other checks.
 */
export function lockfilePackageMismatch(patch = ""): string | null {
  let entry: string | null = null; // package the object we are in installs
  for (const raw of patch.split("\n")) {
    if (raw.startsWith("@@")) { entry = null; continue; }
    if (raw.startsWith("-")) continue;
    const added = raw.startsWith("+");
    const l = raw.slice(1).trim();
    const key = objectKey(l);
    if (key !== null) {
      // "node_modules/a/node_modules/b" installs b; the old "dependencies" tree
      // uses the bare name. Any other object ("engines", …) holds no download,
      // and a `resolved` placed inside one will not match its name.
      const at = key.lastIndexOf("node_modules/");
      entry = (at >= 0 ? key.slice(at + "node_modules/".length) : key) || null;
      continue;
    }
    if (entry !== null) {
      // An alias: `"name": "real"`, or in the old tree `"version": "npm:real@1.0.0"`.
      const alias = NAME_LINE.exec(l)?.[1] ?? (l.startsWith('"version": "npm:') ? l.slice('"version": "npm:'.length, l.lastIndexOf("@")) : "");
      if (alias) { entry = alias; continue; }
    }
    if (!added || !l.includes('"resolved"')) continue;
    const m = RESOLVED_LINE.exec(l);
    // Several keys on one line is valid JSON but never npm's output, and would hide the name from this check.
    if (!m) return "a \"resolved\" entry that is not written the way npm writes it";
    const url = m[1] ?? "";
    const host = PUBLIC_REGISTRIES_PREFIX.find((p) => url.startsWith(p));
    if (!host || entry === null) continue; // another source (lockfile-foreign-source), or name not in view
    const tarball = url.slice(host.length).replace(/%2f/gi, "/");
    const prefix = `${entry}/-/`;
    if (!tarball.startsWith(prefix) || !TARBALL_FILE.test(tarball.slice(prefix.length)) || tarball.includes("..")) {
      return `${entry} downloads ${tarball}`.slice(0, 160);
    }
  }
  return null;
}

export function scanFiles(files: ChangedFile[]): Finding[] {
  const out: Finding[] = [];
  const add = (rule: string, severity: Severity, file: string, detail: string) =>
    out.push({ rule, severity, file, detail });

  for (const f of files) {
    const name = f.filename;
    const lines = addedLines(f.patch);
    const body = lines.join("\n");

    if (isAction(name) && !isWorkflow(name)) add("workflow-changed", "medium", name, `action ${f.status}`);
    if (isWorkflow(name)) {
      add("workflow-changed", "medium", name, `workflow ${f.status}`);
      if (SECRET_REF.test(body) && (OBFUSCATE.test(body) || /\becho\b|\bprintf\b|\bcat\b/.test(body))) {
        add("secret-exfil-in-workflow", "high", name, "workflow reads secrets and echoes / encodes output");
      }
      if (SECRET_REF.test(body) && EGRESS.test(body)) {
        add("secret-sent-over-network", "high", name, "workflow reads secrets and makes network calls");
      }
      if (/pull_request_target/.test(body)) {
        add("pull-request-target", "medium", name, "adds a pull_request_target trigger (runs with secrets on PRs)");
      }
      const removedHarden = (f.patch ?? "").split("\n").some((l) => l.startsWith("-") && /harden-runner/.test(l));
      if (removedHarden && !/harden-runner/.test(body)) {
        add("harden-runner-removed", "medium", name, "removes the Harden-Runner step");
      }
    }

    if (isManifest(name) && lines.some((l) => LIFECYCLE.test(l))) {
      add("npm-lifecycle-script", "high", name, "adds an npm install-time lifecycle script");
    }
    // No script needed: npm runs "node-gyp rebuild" on install when this file exists.
    if (f.status === "added" && /(^|\/)binding\.gyp$/.test(name)) {
      add("npm-lifecycle-script", "high", name, "adds binding.gyp, which npm builds (runs) on install");
    }

    // GitHub leaves the patch out when a file's diff is very large. For the
    // files the rules above depend on, "no diff to read" is not "nothing found".
    if (role(name) && (f.status === "added" || f.status === "modified") && !f.patch) {
      add("unscannable-file", "medium", name, "diff too large or not provided; the rules could not read it");
    }
    // A file renamed (or copied) into one of these names starts to run, but its
    // diff holds only the lines that changed in the move, often none at all.
    if (role(name) && (f.status === "renamed" || f.status === "copied") && role(f.previous_filename ?? "") !== role(name)) {
      add("unscannable-file", "medium", name, `existing file renamed into a ${role(name)}; its content is not in the diff`);
    }

    if (JS_LOCKFILE.test(name)) {
      const host = foreignLockfileSource(f.patch);
      if (host) add("lockfile-foreign-source", "medium", name, `lockfile entry downloads from outside the public registry: ${host}`);
      const mismatch = NPM_LOCKFILE.test(name) ? lockfilePackageMismatch(f.patch) : null;
      if (mismatch) add("lockfile-package-mismatch", "medium", name, `lockfile entry does not download the package it names: ${mismatch}`);
    }

    const base = name.split("/").pop() ?? name;
    const isNew = f.status === "added" || f.status === "renamed" || f.status === "copied"; // a rename creates the name too
    if (isNew && /^\.ci-[a-z0-9]{4,}\.sh$/.test(base)) {
      add("campaign-script", "high", name, "hidden .ci-*.sh script (WFX Phantom pattern)");
    } else if (isNew && /^\.[^/]+\.(sh|js|py|mjs|cjs)$/.test(base)) {
      add("hidden-script", "medium", name, "adds a hidden script file");
    }

    if (hasBareIpUrl(body)) add("bare-ip-url", "high", name, "contacts a raw IP address");
    if (PIPE_SHELL.test(body)) add("pipe-to-shell", "high", name, "pipes downloaded content to a shell / eval");
    if (hasHiddenUnicode(body) || hasHiddenUnicode(name)) add("hidden-unicode", "medium", name, "invisible or text-reordering Unicode characters, which can hide code from a reviewer");
    if (opensShellSocket(body)) add("shell-network-socket", "medium", name, "opens a network socket from the shell (/dev/tcp, /dev/udp)");
    if (/\/exfil\b|WF_CALLBACK|WF_CTOKEN|api\.telegram\.org\/bot/.test(body)) {
      add("known-exfil-marker", "high", name, "known exfiltration marker");
    }
  }
  return out;
}

const DECOY_MESSAGES = [
  /^ci: refresh build cache/i,
  /^ci: restore\b/i,
  /^ci: cleanup\b/i,
  /^chore: add ci helper\b/i,
  /^chore: add dependency audit workflow\b/i,
  /^docs: (add )?dependency audit notes\b/i,
];

export function scanMessages(messages: string[]): Finding[] {
  const out: Finding[] = [];
  for (const m of messages) {
    const first = m.split("\n")[0] ?? "";
    if (DECOY_MESSAGES.some((re) => re.test(first))) {
      out.push({ rule: "campaign-commit-message", severity: "high", file: "(commit message)", detail: first.slice(0, 120) });
    }
  }
  // Titles and messages are shown to people and given to the AI review.
  if (messages.some(hasHiddenUnicode)) {
    out.push({ rule: "hidden-unicode", severity: "medium", file: "(commit message)", detail: "invisible or text-reordering Unicode characters in a title or commit message" });
  }
  return out;
}

export function scanBranch(ref: string): Finding[] {
  const b = ref.replace(/^refs\/heads\//, "");
  if (/^wfx-|^ci-check-\d{4}$/.test(b)) {
    return [{ rule: "campaign-branch", severity: "high", file: "(branch)", detail: b }];
  }
  return [];
}

export const worst = (fs: Finding[]): Severity | null =>
  fs.some((f) => f.severity === "high") ? "high" : fs.length ? "medium" : null;

// ---- Dependabot version bumps --------------------------------------------
//
// A Dependabot PR is quiet ONLY if every changed line is a version reference.
// The author check is done by the caller on GitHub's `user.login` (which a
// branch name cannot fake); this function checks the CONTENT, so a hijacked
// "dependabot" PR that slips in a new step, script or postinstall still alerts.

const USES_LINE = /^\s*(-\s+)?uses:\s+([\w.-]+\/[\w./-]+)@([0-9a-f]{40}|v?\d[\w.-]*)(\s+#\s*v?\d[\w.-]*)?\s*$/;
const MANIFEST_VERSION_LINE = /^\s*"((?:@[\w.-]+\/)?[\w.-]+)"\s*:\s*"[~^><=]*\s*\d[\w.+-]*"\s*,?\s*$/;
const GO_REQUIRE_LINE = /^\s*(?:require\s+)?([\w./-]+)\s+v\d[\w.+-]*\s*$/;
const MANIFEST = /(^|\/)(package\.json|go\.mod|Cargo\.toml|pyproject\.toml)$/;

// pip reads a requirements file line by line, and a line can be much more than a
// version: another index (--index-url), a URL or git source, a local path, a new
// package. So it is a manifest, not a generated lockfile.
const REQUIREMENTS = /(^|\/)requirements[\w-]*\.txt$/;
const REQUIREMENT = /^([A-Za-z0-9][\w.-]*)(?:\[[\w,.-]*\])?\s?(?:==|~=|>=)\s?\d[\w.*+!]*$/;
const REQUIREMENT_MARKER = /^[\w\s."'<>=!()]*$/; // "; python_version >= '3.9'": no room for an option
const REQUIREMENT_HASH = /^--hash=sha256:[0-9a-f]{64}$/;

/**
 * The package a requirements line pins, "" for a line that installs nothing by
 * itself (comment, hash of the pinned file), null for anything else.
 */
function requirementSubject(line: string): string | null {
  let t = line.trim();
  if (t.endsWith("\\")) t = t.slice(0, -1).trim(); // continues on the next line
  if (t.startsWith("#") || REQUIREMENT_HASH.test(t)) return "";
  const comment = t.indexOf(" #");
  if (comment >= 0) t = t.slice(0, comment).trim();
  const semi = t.indexOf(";");
  if (semi >= 0 && !REQUIREMENT_MARKER.test(t.slice(semi + 1))) return null;
  const m = REQUIREMENT.exec((semi >= 0 ? t.slice(0, semi) : t).trim());
  return m ? m[1]!.toLowerCase() : null;
}

/**
 * Changed lines split by side, without the leading "+" / "-" and without blanks.
 * Like addedLines: the patch has no file headers, so "+++…" and "---…" are content.
 */
function changedSides(patch = ""): { removed: string[]; added: string[] } {
  const removed: string[] = [], added: string[] = [];
  for (const l of patch.split("\n")) {
    if (!/^[+-]/.test(l) || l.slice(1).trim() === "") continue;
    (l[0] === "+" ? added : removed).push(l.slice(1));
  }
  return { removed, added };
}

export function isVersionOnlyChange(files: ChangedFile[]): boolean {
  if (files.length === 0) return false;
  for (const f of files) {
    if (f.status !== "modified") return false; // bumps never add, delete or rename files
    if (LOCKFILE.test(f.filename)) {
      // Generated; its manifest is checked below. But it may not repoint a download.
      if (foreignLockfileSource(f.patch)) return false;
      if (NPM_LOCKFILE.test(f.filename) && lockfilePackageMismatch(f.patch)) return false;
      continue;
    }
    const { removed, added } = changedSides(f.patch);
    if (f.patch === undefined || removed.length + added.length === 0) return false;
    const line = isWorkflow(f.filename) || isAction(f.filename) ? [USES_LINE] : MANIFEST.test(f.filename) ? [MANIFEST_VERSION_LINE, GO_REQUIRE_LINE] : null;
    const requirements = REQUIREMENTS.test(f.filename);
    if (!line && !requirements) return false;
    // What each line bumps: the action (owner/repo/path) or the package name.
    const subject = (l: string): string | null => {
      if (requirements) return requirementSubject(l);
      for (const re of line!) {
        const m = re.exec(l);
        if (m) return (re === USES_LINE ? m[2] : m[1]) ?? null;
      }
      return null;
    };
    const named = (side: string[]) => side.map(subject).filter((n) => n !== "");
    const before = named(removed), after = named(added);
    if (before.includes(null) || after.includes(null)) return false;
    // A bump changes versions, never WHAT is depended on: the same names must
    // appear on both sides, so a swapped-in look-alike package or action alerts.
    if (before.length !== after.length) return false;
    const x = (before as string[]).sort(), y = (after as string[]).sort();
    if (x.some((n, i) => n !== y[i])) return false;
  }
  return true;
}

// ---- Known automations that push straight to the default branch ------------
//
// Each entry must match EVERY field: repo (or "*"), pusher login, exact file
// set, and commit-message prefix. A push by the same bot that touches any
// other file, or a different message, still raises direct-push-default.

export interface KnownAutomation {
  name: string;
  repo: string; // "owner/name" or "*"
  actor: string; // pusher / sender login
  files: RegExp; // EVERY changed file must match
  message?: RegExp; // EVERY commit's first line must match
}

export const KNOWN_AUTOMATIONS: KnownAutomation[] = [
  {
    name: "org README refresh",
    repo: "Aswincloud/.github",
    actor: "aswincloud-bot[bot]",
    files: /^(README\.md|profile\/README\.md)$/,
    message: /^chore: auto-update public repository list$/,
  },
  {
    name: "filaments-shop stock sync",
    repo: "Aswincloud/filaments-shop",
    actor: "github-actions[bot]",
    files: /^data\/(products|numakers-raw)\.json$/,
    message: /^Stock sync: /,
  },
];

export function matchKnownAutomation(
  repo: string,
  actor: string,
  files: { filename: string; status: string }[],
  messages: string[],
  list: KnownAutomation[] = KNOWN_AUTOMATIONS,
): KnownAutomation | null {
  if (files.length === 0) return null;
  for (const a of list) {
    if (a.repo !== "*" && a.repo !== repo) continue;
    if (a.actor !== actor) continue;
    if (!files.every((f) => f.status === "modified" && a.files.test(f.filename))) continue;
    if (a.message && !(messages.length > 0 && messages.every((m) => a.message!.test(m.split("\n")[0] ?? "")))) continue;
    return a;
  }
  return null;
}
