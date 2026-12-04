import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { guard, parseRawDiffZ, readChangedEntries } from "./path-guard.mjs";

function runGit(cwd, args) {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "CradleZero",
      GIT_AUTHOR_EMAIL: "dev@cradlezero.com",
      GIT_COMMITTER_NAME: "CradleZero",
      GIT_COMMITTER_EMAIL: "dev@cradlezero.com",
    },
  });
}

function writeRel(root, relPath, content) {
  const full = join(root, relPath);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, content);
}

test("infrastructure-only changes pass for maintainer actors", () => {
  assert.deepEqual(guard(["validator/src/lib.rs", ".github/workflows/physics.yml"]), []);
});

test("a Construct with its 3 files and workspace entries passes", () => {
  assert.deepEqual(
    guard([
      "constructs/submitted/thermal-harvester/Cargo.toml",
      "constructs/submitted/thermal-harvester/src/lib.rs",
      "constructs/submitted/thermal-harvester/manifest.json",
      "constructs/Cargo.toml",
      "constructs/Cargo.lock",
    ]),
    [],
  );
});

test("a Construct that also edits the checks fails", () => {
  const problems = guard([
    "constructs/submitted/thermal-harvester/src/lib.rs",
    "validator/src/lib.rs",
  ]);
  assert.equal(problems.length, 1);
  assert.match(problems[0], /validator\/src\/lib\.rs/);
});

test("two Constructs in one pull request fail", () => {
  const problems = guard([
    "constructs/submitted/thermal-harvester/src/lib.rs",
    "constructs/submitted/signal-beacon/src/lib.rs",
  ]);
  assert.match(problems[0], /one Construct per pull request/);
});

test("vector 1: build.rs or extra files inside submitted Construct fail", () => {
  const problems = guard([
    "constructs/submitted/thermal-harvester/Cargo.toml",
    "constructs/submitted/thermal-harvester/manifest.json",
    "constructs/submitted/thermal-harvester/src/lib.rs",
    "constructs/submitted/thermal-harvester/build.rs",
  ]);
  assert.ok(problems.some((p) => p.includes("build.rs")));
});

test("vector 1: committed symlink (mode 120000) is detected by git diff --raw -z and rejected", (t) => {
  const repo = mkdtempSync(join(tmpdir(), "cz-path-guard-"));
  t.after(() => rmSync(repo, { recursive: true, force: true }));

  runGit(repo, ["init", "-b", "main"]);
  writeRel(repo, "README.md", "# World\n");
  runGit(repo, ["add", "."]);
  runGit(repo, ["commit", "-m", "init"]);
  runGit(repo, ["checkout", "-b", "pr-symlink"]);

  writeRel(repo, "constructs/submitted/thermal-harvester/Cargo.toml", "[package]\n");
  writeRel(repo, "constructs/submitted/thermal-harvester/manifest.json", "{}\n");
  mkdirSync(join(repo, "constructs/submitted/thermal-harvester/src"), { recursive: true });
  symlinkSync(
    "../../../../README.md",
    join(repo, "constructs/submitted/thermal-harvester/src/lib.rs"),
  );
  runGit(repo, ["add", "."]);
  runGit(repo, ["commit", "-m", "add symlink lib.rs"]);

  const entries = readChangedEntries({ baseRef: "main", githubRef: "", cwd: repo });
  const problems = guard(entries);
  assert.ok(problems.some((p) => p.includes("mode 120000")));
});

test("vector 11: folders.size === 0 PR from cradlezero-airlock[bot] or CZ_PR_MODE=construct fails", () => {
  const botProblems = guard(["validator/src/lib.rs"], { actor: "cradlezero-airlock[bot]" });
  assert.ok(botProblems.some((p) => p.includes("constructs/submitted/<slug>/")));

  const modeProblems = guard([".github/workflows/physics.yml"], { prMode: "construct" });
  assert.ok(modeProblems.some((p) => p.includes("constructs/submitted/<slug>/")));
});

test("parent traversal (..) and raw diff parser edge cases fail closed", () => {
  const problems = guard(["constructs/submitted/../validator/src/lib.rs"]);
  assert.ok(problems.some((p) => p.includes("path traversal")));

  const raw = ":000000 120000 0000000 1111111 A\0constructs/submitted/foo/src/lib.rs\0";
  const parsed = parseRawDiffZ(raw);
  assert.equal(parsed.length, 1);
  assert.equal(parsed[0].newMode, "120000");
  assert.ok(guard(parsed).some((p) => p.includes("mode 120000")));
});

test("submitted ABI v2 reflex brain follows unified 3-file rule and cannot touch abi-v2 or templates", () => {
  assert.deepEqual(
    guard([
      "constructs/submitted/vent-forager/Cargo.toml",
      "constructs/submitted/vent-forager/manifest.json",
      "constructs/submitted/vent-forager/src/lib.rs",
      "constructs/Cargo.toml",
      "constructs/Cargo.lock",
    ]),
    [],
  );

  const abiTouch = guard([
    "constructs/submitted/vent-forager/src/lib.rs",
    "constructs/abi-v2/src/lib.rs",
  ]);
  assert.equal(abiTouch.length, 1);
  assert.match(abiTouch[0], /constructs\/abi-v2\/src\/lib\.rs/);

  const templateTouch = guard([
    "constructs/submitted/vent-forager/src/lib.rs",
    "constructs/templates/reflex-v2/src/lib.rs",
  ]);
  assert.equal(templateTouch.length, 1);
  assert.match(templateTouch[0], /constructs\/templates\/reflex-v2\/src\/lib\.rs/);
});
