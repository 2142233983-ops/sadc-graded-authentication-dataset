#!/usr/bin/env node

const fs = require("fs");
const crypto = require("crypto");
const circomlibjs = require("../../circom_experiment/node_modules/circomlibjs");

const SNARK_FIELD = BigInt("21888242871839275222246405745257275088548364400416034343698204186575808495617");

function usage() {
  console.error("Usage:");
  console.error("  node build_input_v2_basic.js <request_context.json> <credential_witness.json> <out_input.json> <out_public_signal_map.json>");
  process.exit(1);
}

if (process.argv.length !== 6) {
  usage();
}

const requestPath = process.argv[2];
const credentialPath = process.argv[3];
const outInputPath = process.argv[4];
const outMapPath = process.argv[5];

function readJson(path) {
  return JSON.parse(fs.readFileSync(path, "utf8"));
}

function sha256ToField(value) {
  const h = crypto.createHash("sha256").update(String(value)).digest("hex");
  return BigInt("0x" + h) % SNARK_FIELD;
}

function roleToCode(role) {
  if (role === "data_analyst") return 1;
  if (role === "road_operator") return 2;
  if (role === "insurance_company") return 3;
  if (role === "traffic_police") return 4;
  if (role === "regulator") return 5;
  if (role === "court") return 6;
  if (role === "data_owner") return 7;
  return 99;
}

function toInt(v, def = 0) {
  if (v === undefined || v === null || v === "") return def;
  const n = parseInt(v, 10);
  if (Number.isNaN(n)) return def;
  return n;
}

function normalizeCodeSlots(source, prefix, validCodes) {
  const codes = [];
  for (let i = 1; i <= 4; i += 1) {
    const value = source[`${prefix}_${i}`];
    if (value === undefined || value === null || value === "") continue;
    const code = Number(value);
    if (!Number.isInteger(code) || !validCodes.has(code)) {
      throw new Error(`${prefix}_${i} must be a legal non-zero code`);
    }
    codes.push(code);
  }
  if (codes.length === 0) throw new Error(`${prefix} set must not be empty`);
  while (codes.length < 4) codes.push(codes[0]);
  return codes;
}

function buildFirstOneHotMatch(value, allowed) {
  const matches = [0, 0, 0, 0];
  const firstMatch = allowed.findIndex(slot => Number(slot) === Number(value));
  // Repeated legal padding slots must select only the first equal slot to satisfy one-hot membership.
  if (firstMatch >= 0) matches[firstMatch] = 1;
  return matches;
}

async function main() {
  const poseidon = await circomlibjs.buildPoseidon();
  const F = poseidon.F;

  const request = readJson(requestPath);
  const credential = readJson(credentialPath);

  const dcId = request.dc_id || "";
  const policyHash = request.policy_hash || "";
  const capsuleHash = request.capsule_hash || "";
  const operation = request.operation || "consume";
  const nonce = request.nonce || "";
  const timestamp = request.timestamp || "";
  const accessTaskType = request.access_task_type || "summary_query";
  const finalOutputScope = request.final_output_scope || "summary_view";

  const holder = credential.holder || "";
  const role = credential.role || "data_analyst";
  const roleCode = roleToCode(role);
  const accessLevel = toInt(credential.access_level, 1);

  if (roleCode < 1 || roleCode > 7) {
    throw new Error("credential role has no legal non-zero role_code");
  }

  const holderSecret = credential.holder_secret !== undefined
    ? BigInt(String(credential.holder_secret))
    : sha256ToField(holder + "|holder_secret");

  const holderSalt = credential.holder_salt !== undefined
    ? BigInt(String(credential.holder_salt))
    : sha256ToField(holder + "|holder_salt");

  const holderCommitment = F.toObject(poseidon([holderSecret, holderSalt]));

  const dcIdHash = sha256ToField(dcId);
  const policyHashField = sha256ToField(policyHash);
  const capsuleHashField = sha256ToField(capsuleHash);
  const operationHash = sha256ToField(operation);
  const nonceHash = sha256ToField(nonce);
  const timestampHash = sha256ToField(timestamp);
  const accessTaskTypeHash = sha256ToField(accessTaskType);
  const finalOutputScopeHash = sha256ToField(finalOutputScope);

  const contextHash = F.toObject(poseidon([
    dcIdHash,
    policyHashField,
    capsuleHashField,
    operationHash,
    nonceHash,
    timestampHash,
    accessTaskTypeHash,
    finalOutputScopeHash
  ]));

  const requiredAccessLevel = 1;
  const expectedProofModeCode = 1;

  const allowedRoleCodes = normalizeCodeSlots(
    request,
    "allowed_role_code",
    new Set([1, 2, 3, 4, 5, 6, 7])
  );

  const [roleMatch1, roleMatch2, roleMatch3, roleMatch4] =
    buildFirstOneHotMatch(roleCode, allowedRoleCodes);

  const requiredRelationFlag = 0;
  const requiredQualificationFlag = 0;

  const input = {
    holder_commitment: holderCommitment.toString(),

    dc_id_hash: dcIdHash.toString(),
    policy_hash: policyHashField.toString(),
    capsule_hash: capsuleHashField.toString(),
    operation_hash: operationHash.toString(),
    nonce_hash: nonceHash.toString(),
    timestamp_hash: timestampHash.toString(),
    access_task_type_hash: accessTaskTypeHash.toString(),
    final_output_scope_hash: finalOutputScopeHash.toString(),

    context_hash: contextHash.toString(),

    required_access_level: requiredAccessLevel,
    expected_proof_mode_code: expectedProofModeCode,

    allowed_role_code_1: allowedRoleCodes[1 - 1],
    allowed_role_code_2: allowedRoleCodes[2 - 1],
    allowed_role_code_3: allowedRoleCodes[3 - 1],
    allowed_role_code_4: allowedRoleCodes[4 - 1],

    required_relation_flag: requiredRelationFlag,
    required_qualification_flag: requiredQualificationFlag,

    holder_secret: holderSecret.toString(),
    holder_salt: holderSalt.toString(),
    role_code: roleCode,
    access_level: accessLevel,
    relation_flag: 0,
    qualification_flag: 0,

    role_match_1: roleMatch1,
    role_match_2: roleMatch2,
    role_match_3: roleMatch3,
    role_match_4: roleMatch4
  };

  const publicSignalMap = {
    holder_commitment: holderCommitment.toString(),

    dc_id_hash: dcIdHash.toString(),
    policy_hash: policyHashField.toString(),
    capsule_hash: capsuleHashField.toString(),
    operation_hash: operationHash.toString(),
    nonce_hash: nonceHash.toString(),
    timestamp_hash: timestampHash.toString(),
    access_task_type_hash: accessTaskTypeHash.toString(),
    final_output_scope_hash: finalOutputScopeHash.toString(),

    context_hash: contextHash.toString(),

    required_access_level: String(requiredAccessLevel),
    expected_proof_mode_code: String(expectedProofModeCode),

    allowed_role_code_1: String(allowedRoleCodes[1 - 1]),
    allowed_role_code_2: String(allowedRoleCodes[2 - 1]),
    allowed_role_code_3: String(allowedRoleCodes[3 - 1]),
    allowed_role_code_4: String(allowedRoleCodes[4 - 1]),

    required_relation_flag: String(requiredRelationFlag),
    required_qualification_flag: String(requiredQualificationFlag)
  };

  fs.writeFileSync(outInputPath, JSON.stringify(input, null, 2));
  fs.writeFileSync(outMapPath, JSON.stringify(publicSignalMap, null, 2));

  console.log("[build_input_v2_basic] input written to:", outInputPath);
  console.log("[build_input_v2_basic] public signal map written to:", outMapPath);
}

main().catch((err) => {
  console.error("[build_input_v2_basic] failed:", err);
  process.exit(1);
});
