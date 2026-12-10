#!/usr/bin/env node

const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");

function usage() {
  console.error("Usage:");
  console.error("  node scripts/zkp/verify_proof_v2_medium.js <public.json> <proof.json> [--artifact-root <absolute-path>]");
  process.exit(1);
}

function ensureFile(p, name) {
  if (!fs.existsSync(p)) {
    console.error(`[ZKP][Verify] Missing ${name}: ${p}`);
    process.exit(2);
  }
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

const { positional, artifactRoot } = parseArgs(process.argv.slice(2));
if (positional.length !== 2) usage();

const [publicJson, proofJson] = positional;
if (artifactRoot && !path.isAbsolute(artifactRoot)) {
  console.error("[ZKP][Artifact] --artifact-root must be absolute: " + artifactRoot);
  process.exit(2);
}

const backendRoot = path.resolve(__dirname, "../..");
const artifactDir =
  artifactRoot ||
  process.env.ZKP_ARTIFACT_DIR ||
  path.join(backendRoot, "zkp_artifacts/graded_capsule_v2_medium");

const verificationKey = path.join(
  artifactDir,
  artifactRoot ? "verification_key_v2_medium.json" : "verification_key_v2.json"
);

const localSnarkjs = path.join(
  backendRoot,
  "circom_experiment/node_modules/.bin/snarkjs"
);

const snarkjsCmd = fs.existsSync(localSnarkjs) ? localSnarkjs : "snarkjs";

ensureArtifactDir(artifactDir);
ensureFile(verificationKey, "verification key");
ensureFile(publicJson, "public input json");
ensureFile(proofJson, "proof json");

console.log("[ZKP][Verify] artifactDir     =", artifactDir);
console.log("[ZKP][Verify] verificationKey =", verificationKey);
console.log("[ZKP][Verify] publicJson      =", publicJson);
console.log("[ZKP][Verify] proofJson       =", proofJson);

try {
  execFileSync(
    snarkjsCmd,
    ["groth16", "verify", verificationKey, publicJson, proofJson],
    { stdio: "inherit" }
  );

  console.log("[ZKP][Verify] OK");
} catch (err) {
  console.error("[ZKP][Verify] FAILED");
  if (err && err.message) {
    console.error(err.message);
  }
  process.exit(20);
}
