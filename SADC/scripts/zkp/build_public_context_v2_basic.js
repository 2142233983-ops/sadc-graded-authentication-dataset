#!/usr/bin/env node

const fs = require("fs");
const path = require("path");
const childProcess = require("child_process");
const os = require("os");

function usage() {
  console.error("Usage:");
  console.error("  node build_public_context_v2_basic.js <request_context.json> <out_public_context_map.json>");
  process.exit(1);
}

if (process.argv.length !== 4) {
  usage();
}

const requestPath = process.argv[2];
const outMapPath = process.argv[3];

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "zkp_public_basic_"));

const dummyCredentialPath = path.join(tempDir, "dummy_credential_basic.json");
const dummyInputPath = path.join(tempDir, "dummy_input_basic.json");
const dummyMapPath = path.join(tempDir, "dummy_public_map_basic.json");

const dummyCredential = {
  holder: "did:example:dummy_basic_holder",
  issuer: "did:issuer:demo",
  role: "data_analyst",
  access_level: 1,
  authorization_type: "summary_query",
  valid_until: "2099-12-31",
  holder_secret: "123456789",
  holder_salt: "987654321"
};

fs.writeFileSync(dummyCredentialPath, JSON.stringify(dummyCredential, null, 2));

const scriptPath = path.join(__dirname, "build_input_v2_basic.js");

const cmd = [
  "node",
  scriptPath,
  requestPath,
  dummyCredentialPath,
  dummyInputPath,
  dummyMapPath
];

console.log("[build_public_context_v2_basic] command =", cmd.join(" "));

const ret = childProcess.spawnSync(cmd[0], cmd.slice(1), {
  encoding: "utf8"
});

if (ret.stdout) console.log(ret.stdout);
if (ret.stderr) console.error(ret.stderr);

if (ret.status !== 0) {
  console.error("[build_public_context_v2_basic] failed, exit code =", ret.status);
  process.exit(ret.status || 1);
}

const publicMap = JSON.parse(fs.readFileSync(dummyMapPath, "utf8"));

fs.writeFileSync(outMapPath, JSON.stringify(publicMap, null, 2));

console.log("[build_public_context_v2_basic] public context map written to:", outMapPath);
