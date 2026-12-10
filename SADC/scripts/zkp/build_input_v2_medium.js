#!/usr/bin/env node

const fs = require("fs");
const crypto = require("crypto");
const { buildPoseidon } = require("../../circom_experiment/node_modules/circomlibjs");

const BN254_FR =
  BigInt("21888242871839275222246405745257275088548364400416034343698204186575808495617");

function usage() {
  console.error("Usage:");
  console.error("  node build_input_v2_medium.js <request_context.json> <credential.json> <out_input.json> <out_public_map.json>");
  process.exit(1);
}

function readJson(path) {
  return JSON.parse(fs.readFileSync(path, "utf8"));
}

function writeJson(path, obj) {
  fs.writeFileSync(path, JSON.stringify(obj, null, 2));
}

function sha256ToField(value) {
  const s = String(value ?? "");
  const hex = crypto.createHash("sha256").update(s, "utf8").digest("hex");
  return BigInt("0x" + hex) % BN254_FR;
}

function toDecimalString(x) {
  return BigInt(x).toString();
}

function hasValue(v) {
  return v !== undefined &&
         v !== null &&
         String(v).length > 0 &&
         String(v) !== "none";
}

function roleToCode(role) {
  if (role === "data_analyst") return 1;
  if (role === "road_operator") return 2;
  if (role === "insurance_company") return 3;
  if (role === "traffic_police") return 4;
  if (role === "regulator") return 5;
  if (role === "court") return 6;
  if (role === "judicial_authority") return 6;
  if (role === "data_owner") return 7;
  if (role === "owner") return 7;
  return 99;
}

function buildRoleMatches(roleCode, allowed) {
  const matches = [0, 0, 0, 0];
  const firstMatch = allowed.findIndex(slot => Number(slot) === Number(roleCode));
  // Repeated legal padding slots must select only the first equal slot to satisfy one-hot membership.
  if (firstMatch >= 0) matches[firstMatch] = 1;
  return matches;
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

function requiredBooleanFlag(source, name) {
  if (!(name in source)) throw new Error(`${name} is required from role_policy`);
  const value = Number(source[name]);
  if (value !== 0 && value !== 1) throw new Error(`${name} must be 0 or 1`);
  return value;
}

async function main() {
  if (process.argv.length !== 6) {
    usage();
  }

  const requestPath = process.argv[2];
  const credentialPath = process.argv[3];
  const outInputPath = process.argv[4];
  const outPublicMapPath = process.argv[5];

  const ctx = readJson(requestPath);
  const cred = readJson(credentialPath);

  const poseidon = await buildPoseidon();
  const F = poseidon.F;

  // ============================================================
  // 1. R_id: holder commitment
  // ============================================================

  const holderSecret = BigInt(String(cred.holder_secret ?? "1001"));
  const holderSalt = BigInt(String(cred.holder_salt ?? "8899"));

  const holderCommitment = F.toObject(
    poseidon([holderSecret, holderSalt])
  );

  // ============================================================
  // 2. R_context: request/context field hashes
  // ============================================================

  const dcIdHash = sha256ToField(ctx.dc_id);
  const policyHash = sha256ToField(ctx.policy_hash);
  const capsuleHash = sha256ToField(ctx.capsule_hash);
  const operationHash = sha256ToField(ctx.operation);
  const nonceHash = sha256ToField(ctx.nonce);
  const timestampHash = sha256ToField(ctx.timestamp);
  const accessTaskTypeHash = sha256ToField(ctx.access_task_type);
  const finalOutputScopeHash = sha256ToField(ctx.final_output_scope);

  const contextHash = F.toObject(
    poseidon([
      dcIdHash,
      policyHash,
      capsuleHash,
      operationHash,
      nonceHash,
      timestampHash,
      accessTaskTypeHash,
      finalOutputScopeHash
    ])
  );

  // ============================================================
  // 3. R_relation: relation target binding
  //
  // 默认绑定 dc_id。
  // 如果后续胶囊 metadata 有 case_id，可以由 C++ Prover 写入 relation_target_id。
  // ============================================================

  const ctxRelationTargetId = String(
    ctx.relation_target_id ??
    ctx.case_id ??
    ctx.dc_id
  );

  const credRelationTargetId = String(
    cred.target_id ??
    cred.relation_target_id ??
    ctxRelationTargetId
  );

  if (credRelationTargetId !== ctxRelationTargetId) {
    throw new Error(
      `relation target mismatch: credential target_id=${credRelationTargetId}, current target=${ctxRelationTargetId}`
    );
  }

  const relationSecret = BigInt(String(cred.relation_secret ?? "2001"));
  const relationSalt = BigInt(String(cred.relation_salt ?? "9001"));

  const relationTargetHash = sha256ToField(ctxRelationTargetId);

  const relationCommitment = F.toObject(
    poseidon([
      relationSecret,
      relationTargetHash,
      holderCommitment,
      relationSalt
    ])
  );

  if (hasValue(cred.relation_target_hash)) {
    const expectedRelationTargetHash = BigInt(String(cred.relation_target_hash));
    if (expectedRelationTargetHash !== relationTargetHash) {
      throw new Error(
        `relation_target_hash mismatch: credential=${expectedRelationTargetHash.toString()}, computed=${relationTargetHash.toString()}`
      );
    }
  }

  if (hasValue(cred.relation_commitment)) {
    const expectedRelationCommitment = BigInt(String(cred.relation_commitment));
    if (expectedRelationCommitment !== relationCommitment) {
      throw new Error(
        `relation_commitment mismatch: credential=${expectedRelationCommitment.toString()}, computed=${relationCommitment.toString()}`
      );
    }
  }

  // ============================================================
  // 4. Credential fields
  // ============================================================

  const roleCode = roleToCode(String(cred.role ?? ""));
  const accessLevel = Number(cred.access_level ?? 0);

  const relationFlag =
    hasValue(cred.relation_scope) ||
    hasValue(cred.relation_secret) ||
    Number(cred.relation_flag ?? 0) === 1
      ? 1
      : 0;

  const qualificationFlag =
    hasValue(cred.qualification) ||
    Number(cred.qualification_flag ?? 0) === 1
      ? 1
      : 0;

  if (roleCode < 1 || roleCode > 7) {
    throw new Error("credential role has no legal non-zero role_code");
  }

  const allowedRoleCodes = normalizeCodeSlots(
    ctx, "allowed_role_code", new Set([1, 2, 3, 4, 5, 6, 7])
  );
  const requiredRelationFlag = requiredBooleanFlag(ctx, "required_relation_flag");
  const requiredQualificationFlag = requiredBooleanFlag(ctx, "required_qualification_flag");

  const roleMatches = buildRoleMatches(roleCode, allowedRoleCodes);

  // ============================================================
  // 5. Build input.json
  // ============================================================

  const input = {
    holder_commitment: toDecimalString(holderCommitment),

    dc_id_hash: toDecimalString(dcIdHash),
    policy_hash: toDecimalString(policyHash),
    capsule_hash: toDecimalString(capsuleHash),
    operation_hash: toDecimalString(operationHash),
    nonce_hash: toDecimalString(nonceHash),
    timestamp_hash: toDecimalString(timestampHash),
    access_task_type_hash: toDecimalString(accessTaskTypeHash),
    final_output_scope_hash: toDecimalString(finalOutputScopeHash),

    context_hash: toDecimalString(contextHash),

    relation_target_hash: toDecimalString(relationTargetHash),
    relation_commitment: toDecimalString(relationCommitment),

    required_access_level: "2",
    expected_proof_mode_code: "2",

    allowed_role_code_1: String(allowedRoleCodes[0]),
    allowed_role_code_2: String(allowedRoleCodes[1]),
    allowed_role_code_3: String(allowedRoleCodes[2]),
    allowed_role_code_4: String(allowedRoleCodes[3]),

    required_relation_flag: String(requiredRelationFlag),
    required_qualification_flag: String(requiredQualificationFlag),

    holder_secret: toDecimalString(holderSecret),
    holder_salt: toDecimalString(holderSalt),

    role_code: String(roleCode),
    access_level: String(accessLevel),

    relation_flag: String(relationFlag),
    relation_secret: toDecimalString(relationSecret),
    relation_salt: toDecimalString(relationSalt),

    qualification_flag: String(qualificationFlag),

    role_match_1: String(roleMatches[0]),
    role_match_2: String(roleMatches[1]),
    role_match_3: String(roleMatches[2]),
    role_match_4: String(roleMatches[3])
  };

  // ============================================================
  // 6. Build public_signal_map
  //
  // 顺序必须与 GradedCapsuleAuth_v2_medium.circom 的 main public 完全一致。
  // ============================================================

  const publicMap = {
    holder_commitment: input.holder_commitment,

    dc_id_hash: input.dc_id_hash,
    policy_hash: input.policy_hash,
    capsule_hash: input.capsule_hash,
    operation_hash: input.operation_hash,
    nonce_hash: input.nonce_hash,
    timestamp_hash: input.timestamp_hash,
    access_task_type_hash: input.access_task_type_hash,
    final_output_scope_hash: input.final_output_scope_hash,

    context_hash: input.context_hash,

    relation_target_hash: input.relation_target_hash,
    relation_commitment: input.relation_commitment,

    required_access_level: input.required_access_level,
    expected_proof_mode_code: input.expected_proof_mode_code,

    allowed_role_code_1: input.allowed_role_code_1,
    allowed_role_code_2: input.allowed_role_code_2,
    allowed_role_code_3: input.allowed_role_code_3,
    allowed_role_code_4: input.allowed_role_code_4,

    required_relation_flag: input.required_relation_flag,
    required_qualification_flag: input.required_qualification_flag
  };

  writeJson(outInputPath, input);
  writeJson(outPublicMapPath, publicMap);

  console.log("[build_input_v2_medium] OK");
  console.log("[build_input_v2_medium] input =", outInputPath);
  console.log("[build_input_v2_medium] public_map =", outPublicMapPath);
  console.log("[build_input_v2_medium] role_code =", roleCode);
  console.log("[build_input_v2_medium] access_level =", accessLevel);
  console.log("[build_input_v2_medium] relation_target_hash =", input.relation_target_hash);
  console.log("[build_input_v2_medium] relation_commitment =", input.relation_commitment);
  console.log("[build_input_v2_medium] context_hash =", input.context_hash);
}

main().catch(err => {
  console.error("[build_input_v2_medium] FAILED");
  console.error(err);
  process.exit(10);
});
