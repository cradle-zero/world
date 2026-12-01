// A Construct pull request may touch only its own 3 files under constructs/submitted/<slug>/
// plus the construct workspace's Cargo.toml and Cargo.lock. Infrastructure changes go in
// separate PRs. Symlinks (mode 120000) and parent traversal (..) are unconditionally forbidden.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const SHARED = new Set(["constructs/Cargo.toml", "constructs/Cargo.lock"]);
const SUBMITTED = /^constructs\/submitted\/([a-z][a-z0-9-]{2,47})\/(.+)$/;
const ALLOWED_CONSTRUCT_FILES = new Set(["Cargo.toml", "manifest.json", "src/lib.rs"]);
const AIRLOCK_BOT_ACTOR = "cradlezero-airlock[bot]";
const MERGE_REF = /^refs\/pull\/\d+\/merge$/;

/** Parses `git diff --no-renames --raw -z` output into structured entries. */
export function parseRawDiffZ(rawOutput) {
  const tokens = rawOutput.split("\0");
  const entries = [];
  let i = 0;
  while (i < tokens.length) {
    const header = tokens[i];
    if (!header) {
      i += 1;
      continue;
    }
    if (!header.startsWith(":")) {
      throw new Error(`unexpected raw diff header: ${header}`);
    }
    const parts = header.slice(1).split(" ");
    if (parts.length < 5) {
      throw new Error(`malformed raw diff header: ${header}`);
    }
    const [oldMode, newMode, oldSha, newSha, status] = parts;
    const path = tokens[i + 1];
    if (typeof path !== "string" || path.length === 0) {
      throw new Error(`missing path in raw diff for header: ${header}`);
    }
    if (status.startsWith("R") || status.startsWith("C")) {
      const destPath = tokens[i + 2];
      entries.push({ oldMode, newMode, oldSha, newSha, status, path, destPath });
      i += 3;
    } else {
      entries.push({ oldMode, newMode, oldSha, newSha, status, path });
      i += 2;
    }
  }
  return entries;
}

function normalizeEntry(item) {
  if (typeof item === "string") {
    return { path: item, oldMode: "000000", newMode: "100644", status: "M" };
  }
  return item;
}

/**
 * Returns the problems with a changed-file (or raw git-diff entry) list, or an empty list when
 * allowed. Accepts either `string[]` (for backwards compatibility) or `parseRawDiffZ` entries.
 */
export function guard(filesOrEntries, { actor = "", prMode = "" } = {}) {
  const entries = filesOrEntries.map(normalizeEntry);
  const problems = [];

  for (const entry of entries) {
    const file = entry.path;
    if (file.startsWith("/") || file.includes("\\") || file.split("/").includes("..")) {
      problems.push(`${file}: path traversal or non-POSIX path is forbidden`);
    }
    if (entry.status !== "D" && entry.newMode === "120000") {
      problems.push(`${file}: symlinks (mode 120000) are forbidden`);
    }
  }

  const folders = new Set(entries.map((e) => SUBMITTED.exec(e.path)?.[1]).filter(Boolean));
  const isConstructOnlyMode = actor === AIRLOCK_BOT_ACTOR || prMode === "construct";

  if (folders.size === 0) {
    if (isConstructOnlyMode) {
      problems.push("construct-scoped PR must modify a folder under constructs/submitted/<slug>/");
    }
    return problems;
  }

  if (folders.size > 1) {
    problems.push(`one Construct per pull request; found ${[...folders].join(", ")}`);
  }

  for (const entry of entries) {
    const file = entry.path;
    if (SHARED.has(file)) continue;
    const match = SUBMITTED.exec(file);
    if (!match) {
      problems.push(`${file}: a Construct pull request may not change files outside its folder`);
      continue;
    }
    const relPath = match[2];
    if (!ALLOWED_CONSTRUCT_FILES.has(relPath)) {
      problems.push(
        `${file}: only Cargo.toml, manifest.json, and src/lib.rs are allowed inside a submitted Construct folder`,
      );
    }
  }

  return problems;
}

function readPullRequestHeadSha(eventPath) {
  if (!eventPath) return null;
  try {
    const event = JSON.parse(readFileSync(eventPath, "utf8"));
    const sha = event?.pull_request?.head?.sha;
    return typeof sha === "string" && sha.length > 0 ? sha : null;
  } catch {
    return null;
  }
}

function revParse(ref, cwd) {
  if (!ref) return null;
  try {
    return execFileSync("git", ["rev-parse", "--verify", ref], {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch {
    return null;
  }
}

/** Resolves changed git-diff entries using `--raw -z --no-renames` so symlinks & renames cannot hide. */
export function readChangedEntries({
  baseRef = process.env.GITHUB_BASE_REF,
  githubRef = process.env.GITHUB_REF ?? "",
  eventPath = process.env.GITHUB_EVENT_PATH,
  headSha = readPullRequestHeadSha(eventPath),
  cwd = process.cwd(),
} = {}) {
  const isMergeRef =
    MERGE_REF.test(githubRef) &&
    headSha !== null &&
    revParse("HEAD^1", cwd) !== null &&
    revParse("HEAD^2", cwd) === headSha;
  const diffArgs = isMergeRef
    ? ["-c", "core.quotepath=false", "diff", "--no-renames", "--raw", "-z", "HEAD^1", "HEAD"]
    : [
        "-c",
        "core.quotepath=false",
        "diff",
        "--no-renames",
        "--raw",
        "-z",
        `${revParse(baseRef, cwd) ? baseRef : `origin/${baseRef}`}...HEAD`,
      ];
  const raw = execFileSync("git", diffArgs, {
    cwd,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  return parseRawDiffZ(raw);
}

/** Resolves changed file paths using `--raw -z --no-renames`. */
export function readChangedFiles(options = {}) {
  return readChangedEntries(options).map((entry) => entry.path);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const base = process.env.GITHUB_BASE_REF;
  if (!base) {
    console.log("path guard: not a pull request, skipped");
    process.exit(0);
  }
  const entries = readChangedEntries({ baseRef: base });
  const problems = guard(entries, {
    actor: process.env.GITHUB_ACTOR ?? "",
    prMode: process.env.CZ_PR_MODE ?? "",
  });
  if (problems.length > 0) {
    console.error(problems.join("\n"));
    process.exit(1);
  }
  console.log(`path guard: ${entries.length} changed files allowed`);
}
