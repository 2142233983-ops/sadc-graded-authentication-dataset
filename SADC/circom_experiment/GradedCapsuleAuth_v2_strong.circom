pragma circom 2.1.6;

include "node_modules/circomlib/circuits/poseidon.circom";
include "node_modules/circomlib/circuits/comparators.circom";

/*
  GradedCapsuleAuth_v2_strong

  数据胶囊分级零知识证明 Strong 电路最终实现版。

  当前覆盖场景：
  - access_task_type = judicial_investigation / raw_record_access / law_enforcement_review
  - final_output_scope = raw_record
  - proof_mode = strong

  本版实现边界：
  1. R_id：证明访问者持有 holder_secret / holder_salt
  2. R_context：proof 绑定当前胶囊、策略、请求和输出范围
  3. R_role：role_code 属于 allowed_role_code_1~4
  4. R_access：strong 固定 access_level = 3
  5. R_relation：relation_commitment 绑定当前 dc_id / case_id
  6. R_issuer：issuer_code 属于 trusted_issuer_code_1~4
  7. R_validity：valid_until_num >= current_timestamp_num
  8. R_qualification_ext：
     - required_regulator_flag -> regulator_flag
     - required_court_flag -> court_flag

  已删除：
  - R_authorization
  - required_authorization_flag
  - authorization_flag
*/

template GradedCapsuleAuthV2Strong() {
    // ============================================================
    // Public inputs: identity + context
    // ============================================================

    signal input holder_commitment;

    signal input dc_id_hash;
    signal input policy_hash;
    signal input capsule_hash;
    signal input operation_hash;
    signal input nonce_hash;
    signal input timestamp_hash;
    signal input access_task_type_hash;
    signal input final_output_scope_hash;

    signal input context_hash;

    // ============================================================
    // Public inputs: R_relation engineering binding
    // ============================================================

    signal input relation_target_hash;
    signal input relation_commitment;

    // ============================================================
    // Public inputs: R_issuer and R_validity
    // ============================================================

    signal input trusted_issuer_set_hash;
    signal input current_timestamp_num;

    // ============================================================
    // Public inputs: proof mode / access / role policy
    // ============================================================

    signal input required_access_level;
    signal input expected_proof_mode_code;

    signal input allowed_role_code_1;
    signal input allowed_role_code_2;
    signal input allowed_role_code_3;
    signal input allowed_role_code_4;

    // ============================================================
    // Public inputs: trusted issuer set
    // ============================================================

    signal input trusted_issuer_code_1;
    signal input trusted_issuer_code_2;
    signal input trusted_issuer_code_3;
    signal input trusted_issuer_code_4;

    // ============================================================
    // Public inputs: required claim flags
    // ============================================================

    signal input required_relation_flag;
    signal input required_qualification_flag;
    signal input required_regulator_flag;
    signal input required_court_flag;

    // ============================================================
    // Private witness: identity
    // ============================================================

    signal input holder_secret;
    signal input holder_salt;

    // ============================================================
    // Private witness: role / access
    // ============================================================

    signal input role_code;
    signal input access_level;

    // ============================================================
    // Private witness: relation / qualification extensions
    // ============================================================

    signal input relation_flag;
    signal input relation_secret;
    signal input relation_salt;

    signal input qualification_flag;
    signal input regulator_flag;
    signal input court_flag;

    // ============================================================
    // Private witness: issuer and validity
    // ============================================================

    signal input issuer_code;
    signal input valid_until_num;

    // ============================================================
    // Private witness: role membership helper
    // ============================================================

    signal input role_match_1;
    signal input role_match_2;
    signal input role_match_3;
    signal input role_match_4;

    // ============================================================
    // Private witness: issuer membership helper
    // ============================================================

    signal input issuer_match_1;
    signal input issuer_match_2;
    signal input issuer_match_3;
    signal input issuer_match_4;

    // ============================================================
    // 1. Boolean constraints
    // ============================================================

    relation_flag * (relation_flag - 1) === 0;
    qualification_flag * (qualification_flag - 1) === 0;
    regulator_flag * (regulator_flag - 1) === 0;
    court_flag * (court_flag - 1) === 0;

    required_relation_flag * (required_relation_flag - 1) === 0;
    required_qualification_flag * (required_qualification_flag - 1) === 0;
    required_regulator_flag * (required_regulator_flag - 1) === 0;
    required_court_flag * (required_court_flag - 1) === 0;

    role_match_1 * (role_match_1 - 1) === 0;
    role_match_2 * (role_match_2 - 1) === 0;
    role_match_3 * (role_match_3 - 1) === 0;
    role_match_4 * (role_match_4 - 1) === 0;

    issuer_match_1 * (issuer_match_1 - 1) === 0;
    issuer_match_2 * (issuer_match_2 - 1) === 0;
    issuer_match_3 * (issuer_match_3 - 1) === 0;
    issuer_match_4 * (issuer_match_4 - 1) === 0;

    // ============================================================
    // 2. R_id: holder commitment binding
    //
    // holder_commitment = Poseidon(holder_secret, holder_salt)
    // ============================================================

    component holderHasher = Poseidon(2);
    holderHasher.inputs[0] <== holder_secret;
    holderHasher.inputs[1] <== holder_salt;

    holder_commitment === holderHasher.out;

    // ============================================================
    // 3. R_context: request context binding
    //
    // context_hash = Poseidon(
    //   dc_id_hash,
    //   policy_hash,
    //   capsule_hash,
    //   operation_hash,
    //   nonce_hash,
    //   timestamp_hash,
    //   access_task_type_hash,
    //   final_output_scope_hash
    // )
    // ============================================================

    component contextHasher = Poseidon(8);

    contextHasher.inputs[0] <== dc_id_hash;
    contextHasher.inputs[1] <== policy_hash;
    contextHasher.inputs[2] <== capsule_hash;
    contextHasher.inputs[3] <== operation_hash;
    contextHasher.inputs[4] <== nonce_hash;
    contextHasher.inputs[5] <== timestamp_hash;
    contextHasher.inputs[6] <== access_task_type_hash;
    contextHasher.inputs[7] <== final_output_scope_hash;

    context_hash === contextHasher.out;

    // ============================================================
    // 4. R_relation with dc_id / case_id binding
    //
    // 如果 required_relation_flag = 1：
    // 1) relation_flag 必须为 1；
    // 2) relation_commitment 必须绑定当前 relation_target_hash。
    // ============================================================

    required_relation_flag * (relation_flag - 1) === 0;

    component relationHasher = Poseidon(4);
    relationHasher.inputs[0] <== relation_secret;
    relationHasher.inputs[1] <== relation_target_hash;
    relationHasher.inputs[2] <== holder_commitment;
    relationHasher.inputs[3] <== relation_salt;

    required_relation_flag * (relationHasher.out - relation_commitment) === 0;

    // ============================================================
    // 5. R_issuer: trusted issuer set binding
    //
    // trusted_issuer_set_hash = Poseidon(
    //   trusted_issuer_code_1,
    //   trusted_issuer_code_2,
    //   trusted_issuer_code_3,
    //   trusted_issuer_code_4
    // )
    //
    // issuer_code 必须匹配 trusted_issuer_code_1~4 中的一个。
    // ============================================================

    component trustedIssuerHasher = Poseidon(4);
    trustedIssuerHasher.inputs[0] <== trusted_issuer_code_1;
    trustedIssuerHasher.inputs[1] <== trusted_issuer_code_2;
    trustedIssuerHasher.inputs[2] <== trusted_issuer_code_3;
    trustedIssuerHasher.inputs[3] <== trusted_issuer_code_4;

    trusted_issuer_set_hash === trustedIssuerHasher.out;

    component issuerIsZero = IsZero();
    issuerIsZero.in <== issuer_code;
    issuerIsZero.out === 0;

    issuer_match_1 + issuer_match_2 + issuer_match_3 + issuer_match_4 === 1;

    issuer_match_1 * (issuer_code - trusted_issuer_code_1) === 0;
    issuer_match_2 * (issuer_code - trusted_issuer_code_2) === 0;
    issuer_match_3 * (issuer_code - trusted_issuer_code_3) === 0;
    issuer_match_4 * (issuer_code - trusted_issuer_code_4) === 0;

    // ============================================================
    // 6. R_validity
    //
    // 目标：valid_until_num >= current_timestamp_num
    //
    // LessThan(32).out = 1 表示：
    // valid_until_num < current_timestamp_num
    //
    // 所以要求 expiredCheck.out === 0。
    // ============================================================

    component currentTimestampBits = Num2Bits(32);
    currentTimestampBits.in <== current_timestamp_num;

    component validUntilBits = Num2Bits(32);
    validUntilBits.in <== valid_until_num;

    component expiredCheck = LessThan(32);
    expiredCheck.in[0] <== valid_until_num;
    expiredCheck.in[1] <== current_timestamp_num;

    expiredCheck.out === 0;

    // ============================================================
    // 7. Proof mode binding
    //
    // strong = 3
    // ============================================================

    expected_proof_mode_code === 3;

    // ============================================================
    // 8. Required access level
    //
    // Strong 电路固定 required_access_level = 3
    // ============================================================

    required_access_level === 3;

    // ============================================================
    // 9. R_access
    //
    // Strong 固定 access_level = 3
    // ============================================================

    access_level === 3;

    // ============================================================
    // 10. R_role
    //
    // role_code 必须匹配 allowed_role_code_1~4 中的一个。
    // ============================================================

    component roleIsZero = IsZero();
    roleIsZero.in <== role_code;
    roleIsZero.out === 0;

    role_match_1 + role_match_2 + role_match_3 + role_match_4 === 1;

    role_match_1 * (role_code - allowed_role_code_1) === 0;
    role_match_2 * (role_code - allowed_role_code_2) === 0;
    role_match_3 * (role_code - allowed_role_code_3) === 0;
    role_match_4 * (role_code - allowed_role_code_4) === 0;

    // ============================================================
    // 11. R_qualification
    // ============================================================

    required_qualification_flag * (qualification_flag - 1) === 0;

    // ============================================================
    // 12. R_qualification_ext / regulator
    // ============================================================

    required_regulator_flag * (regulator_flag - 1) === 0;

    // ============================================================
    // 13. R_qualification_ext / court
    // ============================================================

    required_court_flag * (court_flag - 1) === 0;
}

component main {
    public [
        holder_commitment,

        dc_id_hash,
        policy_hash,
        capsule_hash,
        operation_hash,
        nonce_hash,
        timestamp_hash,
        access_task_type_hash,
        final_output_scope_hash,

        context_hash,

        relation_target_hash,
        relation_commitment,

        trusted_issuer_set_hash,
        current_timestamp_num,

        required_access_level,
        expected_proof_mode_code,

        allowed_role_code_1,
        allowed_role_code_2,
        allowed_role_code_3,
        allowed_role_code_4,

        trusted_issuer_code_1,
        trusted_issuer_code_2,
        trusted_issuer_code_3,
        trusted_issuer_code_4,

        required_relation_flag,
        required_qualification_flag,
        required_regulator_flag,
        required_court_flag
    ]
} = GradedCapsuleAuthV2Strong();
