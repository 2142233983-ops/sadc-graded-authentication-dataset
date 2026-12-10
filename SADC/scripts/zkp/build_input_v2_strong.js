#!/usr/bin/env node

const fs = require("fs");
const crypto = require("crypto");
const { buildPoseidon } = require("../../circom_experiment/node_modules/circomlibjs");

const BN254_FR =
  BigInt("21888242871839275222246405745257275088548364400416034343698204186575808495617");

function usage() {
  console.error("Usage:");
  console.error("  node scripts/zkp/build_input_v2_strong.js <request_context.json> <credential.json> <out_input.json> <out_public_map.json>");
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

function issuerToCode(issuer) {
  if (issuer === "did:issuer:data_platform") return 1;
  if (issuer === "did:issuer:insurance_regulator") return 2;
  if (issuer === "did:issuer:judicial_authority") return 3;
  if (issuer === "did:issuer:traffic_authority") return 4;
  return 0;
}

function buildMatches(value, allowed) {
  const matches = [0, 0, 0, 0];
  const firstMatch = allowed.findIndex(slot => Number(slot) === Number(value));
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

  // 例如 20991231
  if (/^\d{8}$/.test(s)) {
    return Number(s);
  }

  // 例如 2099-12-31 或 2099-12-31T00:00:00Z
  const m = s.match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (m) {
    return Number(`${m[1]}${m[2]}${m[3]}`);
  }

  return fallback;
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

  const relationSecret = BigInt(String(cred.relation_secret ?? "3001"));
  const relationSalt = BigInt(String(cred.relation_salt ?? "9901"));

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
  // 4. Role / access fields
  // ============================================================

  const roleCode = roleToCode(String(cred.role ?? ""));
  const accessLevel = Number(cred.access_level ?? 0);

  if (roleCode < 1 || roleCode > 7) {
    throw new Error("credential role has no legal non-zero role_code");
  }

  const allowedRoleCodes = normalizeCodeSlots(
    ctx, "allowed_role_code", new Set([1, 2, 3, 4, 5, 6, 7])
  );

  const roleMatches = buildMatches(roleCode, allowedRoleCodes);

  // ============================================================
  // 5. R_issuer and R_validity fields
  // ============================================================

  const issuerCode = Number(
    cred.issuer_code ??
    issuerToCode(String(cred.issuer ?? ""))
  );

  if (!Number.isInteger(issuerCode) || issuerCode < 1 || issuerCode > 4) {
    throw new Error("credential issuer has no legal non-zero issuer_code");
  }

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

  const issuerMatches = buildMatches(issuerCode, trustedIssuerCodes);

  const currentTimestampNum = Number(
    ctx.current_timestamp_num ??
    parseDateNum(ctx.timestamp, 20260616)
  );

  const validUntilNum = Number(
    cred.valid_until_num ??
    parseDateNum(cred.valid_until, 0)
  );

  const UINT32_MAX = 0xffffffff;
  if (!Number.isInteger(currentTimestampNum) || currentTimestampNum < 0 || currentTimestampNum > UINT32_MAX ||
      !Number.isInteger(validUntilNum) || validUntilNum < 0 || validUntilNum > UINT32_MAX) {
    throw new Error("current_timestamp_num and valid_until_num must be unsigned 32-bit integers");
  }

  // ============================================================
  // 6. Claim flags
  // ============================================================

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

  const regulatorFlag =
    hasValue(cred.regulator_authorization) ||
    Number(cred.regulator_flag ?? 0) === 1
      ? 1
      : 0;

  const courtFlag =
    hasValue(cred.court_order) ||
    Number(cred.court_flag ?? 0) === 1
      ? 1
      : 0;

  // ============================================================
  // 7. Required flags
  //
  // 删除 R_authorization 后，不再存在 required_authorization_flag。
  // Strong 默认要求 relation + regulator + court。
  // qualification 是否要求由 ctx.required_qualification_flag 控制。
  // ============================================================

  const requiredRelationFlag = requiredBooleanFlag(ctx, "required_relation_flag");
  const requiredQualificationFlag = requiredBooleanFlag(ctx, "required_qualification_flag");
  const requiredRegulatorFlag = requiredBooleanFlag(ctx, "required_regulator_flag");
  const requiredCourtFlag = requiredBooleanFlag(ctx, "required_court_flag");

  // ============================================================
  // 8. Build input.json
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
    required_court_flag: String(requiredCourtFlag),

    holder_secret: toDecimalString(holderSecret),
    holder_salt: toDecimalString(holderSalt),

    role_code: String(roleCode),
    access_level: String(accessLevel),

    relation_flag: String(relationFlag),
    relation_secret: toDecimalString(relationSecret),
    relation_salt: toDecimalString(relationSalt),

    qualification_flag: String(qualificationFlag),
    regulator_flag: String(regulatorFlag),
    court_flag: String(courtFlag),

    issuer_code: String(issuerCode),
    valid_until_num: String(validUntilNum),

    role_match_1: String(roleMatches[0]),
    role_match_2: String(roleMatches[1]),
    role_match_3: String(roleMatches[2]),
    role_match_4: String(roleMatches[3]),

    issuer_match_1: String(issuerMatches[0]),
    issuer_match_2: String(issuerMatches[1]),
    issuer_match_3: String(issuerMatches[2]),
    issuer_match_4: String(issuerMatches[3])
  };

  // ============================================================
  // 9. Build public_signal_map
  //
  // 顺序必须与 GradedCapsuleAuth_v2_strong.circom 的 main public 完全一致。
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

    trusted_issuer_set_hash: input.trusted_issuer_set_hash,
    current_timestamp_num: input.current_timestamp_num,

    required_access_level: input.required_access_level,
    expected_proof_mode_code: input.expected_proof_mode_code,

    allowed_role_code_1: input.allowed_role_code_1,
    allowed_role_code_2: input.allowed_role_code_2,
    allowed_role_code_3: input.allowed_role_code_3,
    allowed_role_code_4: input.allowed_role_code_4,

    trusted_issuer_code_1: input.trusted_issuer_code_1,
    trusted_issuer_code_2: input.trusted_issuer_code_2,
    trusted_issuer_code_3: input.trusted_issuer_code_3,
    trusted_issuer_code_4: input.trusted_issuer_code_4,

    required_relation_flag: input.required_relation_flag,
    required_qualification_flag: input.required_qualification_flag,
    required_regulator_flag: input.required_regulator_flag,
    required_court_flag: input.required_court_flag
  };

  writeJson(outInputPath, input);
  writeJson(outPublicMapPath, publicMap);

  console.log("[build_input_v2_strong] OK");
  console.log("[build_input_v2_strong] input =", outInputPath);
  console.log("[build_input_v2_strong] public_map =", outPublicMapPath);
  console.log("[build_input_v2_strong] role_code =", roleCode);
  console.log("[build_input_v2_strong] access_level =", accessLevel);
  console.log("[build_input_v2_strong] issuer_code =", issuerCode);
  console.log("[build_input_v2_strong] valid_until_num =", validUntilNum);
  console.log("[build_input_v2_strong] current_timestamp_num =", currentTimestampNum);
  console.log("[build_input_v2_strong] relation_target_hash =", input.relation_target_hash);
  console.log("[build_input_v2_strong] relation_commitment =", input.relation_commitment);
  console.log("[build_input_v2_strong] trusted_issuer_set_hash =", input.trusted_issuer_set_hash);
  console.log("[build_input_v2_strong] context_hash =", input.context_hash);
}

main().catch(err => {
  console.error("[build_input_v2_strong] FAILED");
  console.error(err);
  process.exit(10);
});
