// Validates every Construct in the workspace: AST/workspace membership (via cz-ast-airlock),
// manifest (public sdk rules + Epoch 1 policy bounds), folder layout, and the compiled module
// (cz-validate). Run after `pnpm airlock` and `pnpm rust:constructs`.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { validateConstructManifest } from "cradlezero";

const EPOCH1_GAS_LIMIT_MIN = 1_000;
const EPOCH1_GAS_LIMIT_MAX = 50_000;
const EPOCH1_ROYALTY_BPS_MAX = 1_500;

const root = new URL("../", import.meta.url);
const read = (path) => readFileSync(new URL(path, root), "utf8");

let airlockReport;
try {
  const raw = execFileSync("target/release/cz-ast-airlock", ["--list-members", "constructs"], {
    cwd: root,
    encoding: "utf8",
  });
  airlockReport = JSON.parse(raw);
} catch (err) {
  console.error("constructs: cz-ast-airlock --list-members failed");
  if (err?.stderr) console.error(String(err.stderr).trim());
  process.exit(1);
}

if (!airlockReport?.ok || !Array.isArray(airlockReport.members)) {
  console.error("constructs: malformed cz-ast-airlock --list-members output");
  process.exit(1);
}

const problems = [];
let checked = 0;

for (const entry of airlockReport.members) {
  const { member, crate_name: crate } = entry;
  const dir = `constructs/${member}`;
  let manifestJson;
  try {
    manifestJson = JSON.parse(read(`${dir}/manifest.json`));
  } catch (err) {
    problems.push(`${dir}/manifest.json: invalid JSON (${err.message})`);
    continue;
  }

  const result = validateConstructManifest(manifestJson);
  if (!result.ok) {
    for (const issue of result.issues) problems.push(`${dir}/manifest.json: ${issue}`);
    continue;
  }

  if (
    result.manifest.gas_limit < EPOCH1_GAS_LIMIT_MIN ||
    result.manifest.gas_limit > EPOCH1_GAS_LIMIT_MAX
  ) {
    problems.push(
      `${dir}/manifest.json: gas_limit ${result.manifest.gas_limit} must be in ${EPOCH1_GAS_LIMIT_MIN}..=${EPOCH1_GAS_LIMIT_MAX}`,
    );
  }
  if (result.manifest.royalty_bps < 0 || result.manifest.royalty_bps > EPOCH1_ROYALTY_BPS_MAX) {
    problems.push(
      `${dir}/manifest.json: royalty_bps ${result.manifest.royalty_bps} must be in 0..=${EPOCH1_ROYALTY_BPS_MAX}`,
    );
  }

  if (member.startsWith("submitted/") && member !== `submitted/${result.manifest.slug}`) {
    problems.push(`${dir}: folder name must equal the manifest slug ${result.manifest.slug}`);
  }

  const wasm = new URL(`constructs/target/wasm32-unknown-unknown/release/${crate}.wasm`, root);
  if (!existsSync(wasm)) {
    problems.push(`${dir}: ${crate}.wasm was not built`);
    continue;
  }
  try {
    execFileSync(
      "target/release/cz-validate",
      [wasm.pathname, String(result.manifest.memory_page_limit)],
      {
        cwd: root,
        stdio: "inherit",
      },
    );
    checked += 1;
  } catch {
    problems.push(`${dir}: module fails Construct ABI v1`);
  }
}

if (problems.length > 0) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log(`constructs: ${checked} pass manifest and module checks`);
