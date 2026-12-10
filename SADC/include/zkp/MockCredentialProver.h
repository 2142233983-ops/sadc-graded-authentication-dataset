#pragma once

#include <string>
#include "../../include/common/json.hpp"

using json = nlohmann::json;

struct MockCredentialProofBuildResult
{
    bool success = false;
    std::string reason;

    json credential;
    json public_input;
    json proof;
};

struct MockCredentialRealCircomV2BuildOptions
{
    // Empty values preserve the legacy Gateway behavior.
    std::string credential_root;
    std::string artifact_root;
    std::string temp_root;
    bool keep_temp = true;
};

// 根据 requester_did 从本地 mock VC 文件中读取凭证，
// 然后生成 credential-based mock proof。
// 注意：这仍然不是真实 ZKP，只是模拟“用户持有 witness 并生成 proof”的过程。
MockCredentialProofBuildResult buildCredentialBasedMockProofForCapsule(
    const std::string &requester_did,
    const std::string &dc_id,
    const std::string &operation,
    const std::string &timestamp,
    const std::string &nonce,
    const std::string &access_task_type,
    const std::string &requested_output_scope
);

// 根据本地 mock VC 动态生成真实 Circom Groth16 v2 medium proof。
// 当前版本用于 claim_review + masked_record + medium proof 场景。
// 它会：
// 1. 读取 requester_did 对应的 mock VC；
// 2. 基于 VC 构造 medium 电路 witness input；
// 3. 调用 scripts/zkp/generate_proof_v2_medium.js；
// 4. 读取 proof.json / public.json；
// 5. 组装 TEE 可验证的 zkp_public_input / zkp_proof。
MockCredentialProofBuildResult buildRealCircomV2MediumProofForCapsule(
    const std::string &requester_did,
    const std::string &dc_id,
    const std::string &operation,
    const std::string &timestamp,
    const std::string &nonce,
    const std::string &access_task_type,
    const std::string &requested_output_scope,
    const std::string &final_output_scope,
    const std::string &policy_hash,
    const std::string &capsule_hash,
    const json &capsule_metadata
);

MockCredentialProofBuildResult buildRealCircomV2MediumProofForCapsuleWithOptions(
    const std::string &requester_did,
    const std::string &dc_id,
    const std::string &operation,
    const std::string &timestamp,
    const std::string &nonce,
    const std::string &access_task_type,
    const std::string &requested_output_scope,
    const std::string &final_output_scope,
    const std::string &policy_hash,
    const std::string &capsule_hash,
    const json &capsule_metadata,
    const MockCredentialRealCircomV2BuildOptions &options
);

// 根据本地 mock VC 动态生成真实 Circom Groth16 v2 basic proof。
// 当前版本用于 summary_query + summary_view + basic proof 场景。
MockCredentialProofBuildResult buildRealCircomV2BasicProofForCapsule(
    const std::string &requester_did,
    const std::string &dc_id,
    const std::string &operation,
    const std::string &timestamp,
    const std::string &nonce,
    const std::string &access_task_type,
    const std::string &requested_output_scope,
    const std::string &final_output_scope,
    const std::string &policy_hash,
    const std::string &capsule_hash,
    const json &capsule_metadata
);

MockCredentialProofBuildResult buildRealCircomV2BasicProofForCapsuleWithOptions(
    const std::string &requester_did,
    const std::string &dc_id,
    const std::string &operation,
    const std::string &timestamp,
    const std::string &nonce,
    const std::string &access_task_type,
    const std::string &requested_output_scope,
    const std::string &final_output_scope,
    const std::string &policy_hash,
    const std::string &capsule_hash,
    const json &capsule_metadata,
    const MockCredentialRealCircomV2BuildOptions &options
);

// 根据本地 mock VC 动态生成真实 Circom Groth16 v2 strong proof。
// 当前版本用于 judicial_investigation / raw_record_access + raw_record + strong proof 场景。
MockCredentialProofBuildResult buildRealCircomV2StrongProofForCapsule(
    const std::string &requester_did,
    const std::string &dc_id,
    const std::string &operation,
    const std::string &timestamp,
    const std::string &nonce,
    const std::string &access_task_type,
    const std::string &requested_output_scope,
    const std::string &final_output_scope,
    const std::string &policy_hash,
    const std::string &capsule_hash,
    const json &capsule_metadata
);

MockCredentialProofBuildResult buildRealCircomV2StrongProofForCapsuleWithOptions(
    const std::string &requester_did,
    const std::string &dc_id,
    const std::string &operation,
    const std::string &timestamp,
    const std::string &nonce,
    const std::string &access_task_type,
    const std::string &requested_output_scope,
    const std::string &final_output_scope,
    const std::string &policy_hash,
    const std::string &capsule_hash,
    const json &capsule_metadata,
    const MockCredentialRealCircomV2BuildOptions &options
);

// 统一入口：Gateway 只调用这个函数，由 proof_mode 自动分流 basic / medium / strong。
MockCredentialProofBuildResult buildRealCircomV2ProofForCapsule(
    const std::string &proof_mode,
    const std::string &requester_did,
    const std::string &dc_id,
    const std::string &operation,
    const std::string &timestamp,
    const std::string &nonce,
    const std::string &access_task_type,
    const std::string &requested_output_scope,
    const std::string &final_output_scope,
    const std::string &policy_hash,
    const std::string &capsule_hash,
    const json &capsule_metadata
);

MockCredentialProofBuildResult buildRealCircomV2ProofForCapsuleWithOptions(
    const std::string &proof_mode,
    const std::string &requester_did,
    const std::string &dc_id,
    const std::string &operation,
    const std::string &timestamp,
    const std::string &nonce,
    const std::string &access_task_type,
    const std::string &requested_output_scope,
    const std::string &final_output_scope,
    const std::string &policy_hash,
    const std::string &capsule_hash,
    const json &capsule_metadata,
    const MockCredentialRealCircomV2BuildOptions &options
);
