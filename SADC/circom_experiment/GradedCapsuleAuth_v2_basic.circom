pragma circom 2.1.6;

include "node_modules/circomlib/circuits/poseidon.circom";
include "node_modules/circomlib/circuits/comparators.circom";

/*
  GradedCapsuleAuth_v2_basic

  数据胶囊分级零知识证明 basic 电路。

  当前覆盖场景：
  - access_task_type = summary_query
  - final_output_scope = summary_view
  - proof_mode = basic

  basic 目标：
  1. 证明访问者持有 holder_secret / holder_salt 对应的 holder_commitment
  2. 证明 proof 绑定当前胶囊与当前请求上下文
  3. 证明 proof_mode 是 basic
  4. 证明 required_access_level 是 1
  5. 证明 access_level 是 1
  6. 证明 role_code 属于 allowed_role_code_1~4
  7. 不要求 relation_claim
  8. 不要求 qualification_claim

  第一版 basic 先固定 access_level=1，保证电路稳定可跑。
*/

template GradedCapsuleAuthV2Basic() {
    // ============================================================
    // Public inputs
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

    signal input required_access_level;
    signal input expected_proof_mode_code;

    signal input allowed_role_code_1;
    signal input allowed_role_code_2;
    signal input allowed_role_code_3;
    signal input allowed_role_code_4;

    signal input required_relation_flag;
    signal input required_qualification_flag;

    // ============================================================
    // Private witness
    // ============================================================

    signal input holder_secret;
    signal input holder_salt;

    signal input role_code;
    signal input access_level;
    signal input relation_flag;
    signal input qualification_flag;

    signal input role_match_1;
    signal input role_match_2;
    signal input role_match_3;
    signal input role_match_4;

    // ============================================================
    // 1. Boolean constraints
    // ============================================================

    relation_flag * (relation_flag - 1) === 0;
    qualification_flag * (qualification_flag - 1) === 0;

    required_relation_flag * (required_relation_flag - 1) === 0;
    required_qualification_flag * (required_qualification_flag - 1) === 0;

    role_match_1 * (role_match_1 - 1) === 0;
    role_match_2 * (role_match_2 - 1) === 0;
    role_match_3 * (role_match_3 - 1) === 0;
    role_match_4 * (role_match_4 - 1) === 0;

    // ============================================================
    // 2. Holder commitment binding
    // ============================================================

    component holderHasher = Poseidon(2);
    holderHasher.inputs[0] <== holder_secret;
    holderHasher.inputs[1] <== holder_salt;

    holder_commitment === holderHasher.out;

    // ============================================================
    // 3. Context hash binding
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
    // 4. Proof mode binding
    //
    // basic = 1
    // ============================================================

    expected_proof_mode_code === 1;

    // ============================================================
    // 5. Required access level
    //
    // basic 电路中 required_access_level 固定为 1
    // ============================================================

    required_access_level === 1;

    // ============================================================
    // 6. Access level check
    //
    // 第一版 basic 固定 access_level = 1
    // ============================================================

    access_level === 1;

    // ============================================================
    // 7. Role membership check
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
    // 8. Basic 不要求 relation claim
    // ============================================================

    required_relation_flag === 0;

    // ============================================================
    // 9. Basic 不要求 qualification claim
    // ============================================================

    required_qualification_flag === 0;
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

        required_access_level,
        expected_proof_mode_code,

        allowed_role_code_1,
        allowed_role_code_2,
        allowed_role_code_3,
        allowed_role_code_4,

        required_relation_flag,
        required_qualification_flag
    ]
} = GradedCapsuleAuthV2Basic();
