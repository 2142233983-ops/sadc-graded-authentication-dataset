#!/usr/bin/env node

const fs = require("fs");
const crypto = require("crypto");
const { buildPoseidon } = require("../../circom_experiment/node_modules/circomlibjs");

const BN254_FR =
  BigInt("21888242871839275222246405745257275088548364400416034343698204186575808495617");

function usage() {
  console.error("Usage:");
  console.error("  node build_public_context_v2_medium.js <request_context.json> <out_public_context_map.json>");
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
  if (process.argv.length !== 4) {
    usage();
  }

  const requestPath = process.argv[2];
  const outPath = process.argv[3];

  const ctx = readJson(requestPath);

  const poseidon = await buildPoseidon();
  const F = poseidon.F;

  // ============================================================
  // 1. R_context fields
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
  // 2. R_relation target binding
  //
  // TEE 可以复算 relation_target_hash。
  // 但 TEE 不能复算 relation_commitment，因为不知道 relation_secret / relation_salt。
  // ============================================================

  const relationTargetId = String(
    ctx.relation_target_id ??
    ctx.case_id ??
    ctx.dc_id
  );

  const relationTargetHash = sha256ToField(relationTargetId);

  const allowedRoleCodes = normalizeCodeSlots(
    ctx, "allowed_role_code", new Set([1, 2, 3, 4, 5, 6, 7])
  );
  const requiredRelationFlag = requiredBooleanFlag(ctx, "required_relation_flag");
  const requiredQualificationFlag = requiredBooleanFlag(ctx, "required_qualification_flag");

  // ============================================================
  // 3. Public context map
  //
  // 注意：
  // 这里不是完整 public_signal_map。
  // 这里是 TEE 能够独立复算并检查的 expected context 字段。
  // ============================================================

  const publicContextMap = {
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

    required_access_level: "2",
    expected_proof_mode_code: "2",

    allowed_role_code_1: String(allowedRoleCodes[0]),
    allowed_role_code_2: String(allowedRoleCodes[1]),
    allowed_role_code_3: String(allowedRoleCodes[2]),
    allowed_role_code_4: String(allowedRoleCodes[3]),

    required_relation_flag: String(requiredRelationFlag),
    required_qualification_flag: String(requiredQualificationFlag)
  };

  writeJson(outPath, publicContextMap);

  console.log("[build_public_context_v2_medium] OK");
  console.log("[build_public_context_v2_medium] output =", outPath);
  console.log("[build_public_context_v2_medium] relation_target_hash =", publicContextMap.relation_target_hash);
  console.log("[build_public_context_v2_medium] context_hash =", publicContextMap.context_hash);
}

main().catch(err => {
  console.error("[build_public_context_v2_medium] FAILED");
  console.error(err);
  process.exit(10);
});
