#!/usr/bin/env node

const fs = require("fs");
const crypto = require("crypto");
const { buildPoseidon } = require("../../circom_experiment/node_modules/circomlibjs");

const BN254_FR =
  BigInt("21888242871839275222246405745257275088548364400416034343698204186575808495617");

function usage() {
  console.error("Usage:");
  console.error("  node build_public_context_v2_strong.js <request_context.json> <out_public_context_map.json>");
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

function normalizeTrustedIssuerCodes(source) {
  if (!Array.isArray(source.trusted_issuer_codes)) {
    throw new Error("trusted_issuer_codes is required from canonical capsule policy context");
  }
  if (source.trusted_issuer_codes.length < 1 || source.trusted_issuer_codes.length > 4) {
    throw new Error("trusted_issuer_codes must contain 1 to 4 codes");
  }
  const codes = source.trusted_issuer_codes.map((value, index) => {
    const code = Number(value);
    if (!Number.isInteger(code) || code < 1 || code > 4) {
      throw new Error(`trusted_issuer_codes[${index}] must be a legal non-zero issuer code`);
    }
    return code;
  });
  while (codes.length < 4) codes.push(codes[0]);
  return codes;
}

function requiredBooleanFlag(source, name) {
  if (!(name in source)) throw new Error(`${name} is required from role_policy`);
  const value = Number(source[name]);
  if (value !== 0 && value !== 1) throw new Error(`${name} must be 0 or 1`);
  return value;
}

function parseDateNum(value, fallback) {
  if (value === undefined || value === null || String(value).length === 0) {
    return fallback;
  }

  if (typeof value === "number") {
    return value;
  }

  const s = String(value);

  // 例如 20260616
  if (/^\d{8}$/.test(s)) {
    return Number(s);
  }

  // 例如 2026-06-16 或 2026-06-16T00:00:00Z
  const m = s.match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (m) {
    return Number(`${m[1]}${m[2]}${m[3]}`);
  }

  return fallback;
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
  const requiredRegulatorFlag = requiredBooleanFlag(ctx, "required_regulator_flag");
  const requiredCourtFlag = requiredBooleanFlag(ctx, "required_court_flag");

  // ============================================================
  // 3. R_issuer trusted issuer set
  //
  // trusted_issuer_set_hash = Poseidon(code1, code2, code3, code4)
  // ============================================================

  const trustedIssuerCodes = normalizeTrustedIssuerCodes(
    ctx
  );

  const trustedIssuerSetHash = F.toObject(
    poseidon([
      BigInt(trustedIssuerCodes[0]),
      BigInt(trustedIssuerCodes[1]),
      BigInt(trustedIssuerCodes[2]),
      BigInt(trustedIssuerCodes[3])
    ])
  );

  // ============================================================
  // 4. R_validity current timestamp
  //
  // 当前时间数字由 request_context 传入。
  // 如果没有 current_timestamp_num，则从 timestamp 字符串解析。
  // ============================================================

  const currentTimestampNum = Number(
    ctx.current_timestamp_num ??
    parseDateNum(ctx.timestamp, 20260616)
  );

  if (!Number.isInteger(currentTimestampNum) || currentTimestampNum < 0 || currentTimestampNum > 0xffffffff) {
    throw new Error("current_timestamp_num must be an unsigned 32-bit integer");
  }

  // ============================================================
  // 5. Public context map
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

    trusted_issuer_set_hash: toDecimalString(trustedIssuerSetHash),
    current_timestamp_num: String(currentTimestampNum),

    required_access_level: "3",
    expected_proof_mode_code: "3",

    allowed_role_code_1: String(allowedRoleCodes[0]),
    allowed_role_code_2: String(allowedRoleCodes[1]),
    allowed_role_code_3: String(allowedRoleCodes[2]),
    allowed_role_code_4: String(allowedRoleCodes[3]),

    trusted_issuer_code_1: String(trustedIssuerCodes[0]),
    trusted_issuer_code_2: String(trustedIssuerCodes[1]),
    trusted_issuer_code_3: String(trustedIssuerCodes[2]),
    trusted_issuer_code_4: String(trustedIssuerCodes[3]),

    required_relation_flag: String(requiredRelationFlag),
    required_qualification_flag: String(requiredQualificationFlag),
    required_regulator_flag: String(requiredRegulatorFlag),
    required_court_flag: String(requiredCourtFlag)
  };

  writeJson(outPath, publicContextMap);

  console.log("[build_public_context_v2_strong] OK");
  console.log("[build_public_context_v2_strong] output =", outPath);
  console.log("[build_public_context_v2_strong] relation_target_hash =", publicContextMap.relation_target_hash);
  console.log("[build_public_context_v2_strong] trusted_issuer_set_hash =", publicContextMap.trusted_issuer_set_hash);
  console.log("[build_public_context_v2_strong] current_timestamp_num =", publicContextMap.current_timestamp_num);
  console.log("[build_public_context_v2_strong] context_hash =", publicContextMap.context_hash);
}

main().catch(err => {
  console.error("[build_public_context_v2_strong] FAILED");
  console.error(err);
  process.exit(10);
});
