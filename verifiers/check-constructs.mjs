// Validates and builds every Construct (ABI v1) and Reflex brain (ABI v2) in the workspace:
// AST/workspace membership (via cz-ast-airlock), manifest (public sdk rules + protocol policy
// bounds), folder layout, per-member wasm32 build flags (--max-memory and --export=__stack_pointer
// strictly for ABI v2), and the compiled module (cz-validate --abi v1|v2).
// Run after `pnpm airlock` and `pnpm rust:constructs`.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { validateManifest } from "cradlezero";

const V1_GAS_LIMIT_MIN = 1_000;
const V1_GAS_LIMIT_MAX = 50_000;
const V1_ROYALTY_BPS_MAX = 1_500;

const V2_GAS_LIMIT_MIN = 1_000;
const V2_GAS_LIMIT_MAX = 25_000;
const V2_ROYALTY_BPS_MAX = 1_000;

const WASM_PAGE_BYTES = 65_536;

const root = new URL("../", import.meta.url);
const constructsDir = new URL("constructs/", root);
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

  const result = validateManifest(manifestJson);
  if (!result.ok) {
    for (const issue of result.issues) problems.push(`${dir}/manifest.json: ${issue}`);
    continue;
  }

  const { abi_version: abiVersion, gas_limit: gasLimit, royalty_bps: royaltyBps } = result.manifest;
  const pages = result.manifest.memory_page_limit;

  if (abiVersion === 1) {
    if (gasLimit < V1_GAS_LIMIT_MIN || gasLimit > V1_GAS_LIMIT_MAX) {
      problems.push(
        `${dir}/manifest.json: gas_limit ${gasLimit} must be in ${V1_GAS_LIMIT_MIN}..=${V1_GAS_LIMIT_MAX}`,
      );
    }
    if (royaltyBps < 0 || royaltyBps > V1_ROYALTY_BPS_MAX) {
      problems.push(
        `${dir}/manifest.json: royalty_bps ${royaltyBps} must be in 0..=${V1_ROYALTY_BPS_MAX}`,
      );
    }
  } else if (abiVersion === 2) {
    if (gasLimit < V2_GAS_LIMIT_MIN || gasLimit > V2_GAS_LIMIT_MAX) {
      problems.push(
        `${dir}/manifest.json: gas_limit ${gasLimit} must be in ${V2_GAS_LIMIT_MIN}..=${V2_GAS_LIMIT_MAX}`,
      );
    }
    if (royaltyBps < 0 || royaltyBps > V2_ROYALTY_BPS_MAX) {
      problems.push(
        `${dir}/manifest.json: royalty_bps ${royaltyBps} must be in 0..=${V2_ROYALTY_BPS_MAX}`,
      );
    }
  } else {
    problems.push(`${dir}/manifest.json: unsupported abi_version ${abiVersion}`);
    continue;
  }

  if (member.startsWith("submitted/") && member !== `submitted/${result.manifest.slug}`) {
    problems.push(`${dir}: folder name must equal the manifest slug ${result.manifest.slug}`);
  }

  const maxMemoryBytes = pages * WASM_PAGE_BYTES;
  const rustflags = [
    "-C link-arg=-zstack-size=16384",
    `-C link-arg=--max-memory=${maxMemoryBytes}`,
    "-C link-arg=--strip-all",
    ...(abiVersion === 2 ? ["-C link-arg=--export=__stack_pointer"] : []),
  ].join(" ");

  try {
    execFileSync("cargo", ["build", "-p", crate, "--release", "--offline", "--locked"], {
      cwd: constructsDir,
      env: {
        ...process.env,
        CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS: rustflags,
      },
      stdio: "inherit",
    });
  } catch {
    problems.push(`${dir}: cargo build failed for ${crate} (abi v${abiVersion})`);
    continue;
  }

  const wasm = new URL(`constructs/target/wasm32-unknown-unknown/release/${crate}.wasm`, root);
  if (!existsSync(wasm)) {
    problems.push(`${dir}: ${crate}.wasm was not built`);
    continue;
  }

  const abiFlag = abiVersion === 2 ? "v2" : "v1";
  try {
    execFileSync("target/release/cz-validate", ["--abi", abiFlag, wasm.pathname, String(pages)], {
      cwd: root,
      stdio: "inherit",
    });
    checked += 1;
  } catch {
    problems.push(`${dir}: module fails ABI ${abiFlag}`);
  }
}

if (problems.length > 0) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log(`constructs: ${checked} pass manifest, build, and module checks`);
