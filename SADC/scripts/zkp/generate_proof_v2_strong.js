#!/usr/bin/env node

const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");

function usage() {
  console.error("Usage:");
  console.error("  node scripts/zkp/generate_proof_v2_strong.js <input.json> <output_dir> [--artifact-root <absolute-path>]");
  process.exit(1);
}

function ensureFile(p, name) {
  if (!fs.existsSync(p)) {
    console.error(`[ZKP][GenerateStrong] Missing ${name}: ${p}`);
    process.exit(2);
  }
}

function ensureDir(p) {
  fs.mkdirSync(p, { recursive: true });
}

function parseArgs(argv) {
  const positional = [];
  let artifactRoot = "";

  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--artifact-root") {
      if (artifactRoot || i + 1 >= argv.length) usage();
      artifactRoot = argv[++i];
    } else {
      positional.push(argv[i]);
    }
  }

  return { positional, artifactRoot };
}

function ensureArtifactDir(p) {
  if (!fs.existsSync(p) || !fs.statSync(p).isDirectory()) {
    console.error("[ZKP][Artifact] Missing artifact root: " + p);
    process.exit(2);
  }
}

function nowMs() {
  return Number(process.hrtime.bigint()) / 1e6;
}

function writeTimingJsonAtomic(timingFile, value) {
  const tmp = `${timingFile}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(value, null, 2));
  fs.renameSync(tmp, timingFile);
}

const { positional, artifactRoot } = parseArgs(process.argv.slice(2));
if (positional.length !== 2) usage();

const [inputJson, outputDir] = positional;
if (artifactRoot && !path.isAbsolute(artifactRoot)) {
  console.error("[ZKP][Artifact] --artifact-root must be absolute: " + artifactRoot);
  process.exit(2);
}

const backendRoot = path.resolve(__dirname, "../..");
const artifactDir =
  artifactRoot ||
  process.env.ZKP_ARTIFACT_DIR ||
  path.join(backendRoot, "zkp_artifacts/graded_capsule_v2_strong");

const wasmDir = path.join(artifactDir, "GradedCapsuleAuth_v2_strong_js");
const wasmFile = path.join(wasmDir, "GradedCapsuleAuth_v2_strong.wasm");
const generateWitnessJs = path.join(wasmDir, "generate_witness.js");
const zkeyFile = path.join(
  artifactDir,
  artifactRoot
    ? "GradedCapsuleAuth_v2_strong_final.zkey"
    : "graded_capsule_v2_strong_final.zkey"
);

const localSnarkjs = path.join(
  backendRoot,
  "circom_experiment/node_modules/.bin/snarkjs"
);

const snarkjsCmd = fs.existsSync(localSnarkjs) ? localSnarkjs : "snarkjs";

ensureArtifactDir(artifactDir);
ensureFile(inputJson, "input json");
ensureFile(wasmFile, "wasm file");
ensureFile(generateWitnessJs, "generate_witness.js");
ensureFile(zkeyFile, "zkey file");
ensureDir(outputDir);

const witnessFile = path.join(outputDir, "witness.wtns");
const proofFile = path.join(outputDir, "proof.json");
const publicFile = path.join(outputDir, "public.json");
const timingFile = path.join(outputDir, "proof_timing_phase7_bc_v1.json");

console.log("[ZKP][GenerateStrong] artifactDir =", artifactDir);
console.log("[ZKP][GenerateStrong] inputJson   =", inputJson);
console.log("[ZKP][GenerateStrong] outputDir   =", outputDir);

try {
  const proofScriptStartMs = nowMs();

  console.log("[ZKP][GenerateStrong] Step 1/2: generate witness");
  const witnessStartMs = nowMs();
  execFileSync(
    "node",
    [generateWitnessJs, wasmFile, inputJson, witnessFile],
    { stdio: "inherit" }
  );
  const witnessGenerationMs = nowMs() - witnessStartMs;

  console.log("[ZKP][GenerateStrong] Step 2/2: generate Groth16 proof");
  const groth16StartMs = nowMs();
  execFileSync(
    snarkjsCmd,
    ["groth16", "prove", zkeyFile, witnessFile, proofFile, publicFile],
    { stdio: "inherit" }
  );
  const groth16ProveMs = nowMs() - groth16StartMs;
  const proofScriptTotalMs = nowMs() - proofScriptStartMs;

  writeTimingJsonAtomic(timingFile, {
    timings_schema_version: "phase7_bc_v1",
    witness_generation_ms: witnessGenerationMs,
    groth16_prove_ms: groth16ProveMs,
    proof_script_total_ms: proofScriptTotalMs
  });

  console.log("[ZKP][GenerateStrong] OK");
  console.log("[ZKP][GenerateStrong] witness =", witnessFile);
  console.log("[ZKP][GenerateStrong] proof   =", proofFile);
  console.log("[ZKP][GenerateStrong] public  =", publicFile);
  console.log("[ZKP][GenerateStrong] timing  =", timingFile);
} catch (err) {
  console.error("[ZKP][GenerateStrong] FAILED");
  if (err && err.message) {
    console.error(err.message);
  }
  process.exit(10);
}
