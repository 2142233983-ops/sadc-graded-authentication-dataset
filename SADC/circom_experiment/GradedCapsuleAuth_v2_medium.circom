pragma circom 2.1.6;

include "node_modules/circomlib/circuits/poseidon.circom";
include "node_modules/circomlib/circuits/comparators.circom";

/*
  GradedCapsuleAuth_v2_medium

  数据胶囊分级零知识证明 Medium 电路最终实现版。

  当前覆盖场景：
  - access_task_type = claim_review
  - final_output_scope = masked_record
  - proof_mode = medium

  本版实现边界：
  1. 保留 R_id：holder_commitment = Poseidon(holder_secret, holder_salt)
  2. 保留 R_context：proof 绑定 dc_id / policy_hash / capsule_hash / request context
  3. 保留 R_role：role_code 属于 allowed_role_code_1~4
  4. 保留 R_access：medium 要求 access_level = 2 或 3
  5. 保留 R_qualification：按 required_qualification_flag 检查 qualification_flag
  6. 增强 R_relation：
     relation_commitment = Poseidon(
       relation_secret,
       relation_target_hash,
       holder_commitment,
       relation_salt
     )

  注意：
  Medium 不加入 R_issuer / R_validity。
  R_issuer / R_validity 只进入 Strong 电路。
*/

template GradedCapsuleAuthV2Medium() {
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
    // Public inputs: proof mode / access / role policy
    // ============================================================

    signal input required_access_level;
    signal input expected_proof_mode_code;

    signal input allowed_role_code_1;
    signal input allowed_role_code_2;
    signal input allowed_role_code_3;
    signal input allowed_role_code_4;

    signal input required_relation_flag;
    signal input required_qualification_flag;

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
    // Private witness: relation / qualification
    // ============================================================

    signal input relation_flag;
    signal input relation_secret;
    signal input relation_salt;

    signal input qualification_flag;

    // ============================================================
    // Private witness: role membership helper
    // ============================================================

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
    // 4. Proof mode binding
    //
    // medium = 2
    // ============================================================

    expected_proof_mode_code === 2;

    // ============================================================
    // 5. Required access level
    //
    // Medium 电路固定 required_access_level = 2
    // ============================================================

    required_access_level === 2;

    // ============================================================
    // 6. R_access
    //
    // medium 请求允许 access_level = 2 或 3
    // ============================================================

    (access_level - 2) * (access_level - 3) === 0;

    // ============================================================
    // 7. R_role
    //
    // role_code 必须匹配 allowed_role_code_1~4 中的一个。
    // role_match_i 是 witness 辅助变量。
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
    // 8. R_relation with dc_id / case_id binding
    //
    // 如果 required_relation_flag = 1：
    // 1) relation_flag 必须为 1；
    // 2) relation_commitment 必须绑定当前 relation_target_hash；
    //
    // relation_commitment = Poseidon(
    //   relation_secret,
    //   relation_target_hash,
    //   holder_commitment,
    //   relation_salt
    // )
    // ============================================================

    required_relation_flag * (relation_flag - 1) === 0;

    component relationHasher = Poseidon(4);
    relationHasher.inputs[0] <== relation_secret;
    relationHasher.inputs[1] <== relation_target_hash;
    relationHasher.inputs[2] <== holder_commitment;
    relationHasher.inputs[3] <== relation_salt;

    required_relation_flag * (relationHasher.out - relation_commitment) === 0;

    // ============================================================
    // 9. R_qualification
    //
    // 如果 required_qualification_flag = 1，则 qualification_flag 必须为 1。
    // ============================================================

    required_qualification_flag * (qualification_flag - 1) === 0;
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

        required_access_level,
        expected_proof_mode_code,

        allowed_role_code_1,
        allowed_role_code_2,
        allowed_role_code_3,
        allowed_role_code_4,

        required_relation_flag,
        required_qualification_flag
    ]
} = GradedCapsuleAuthV2Medium();
