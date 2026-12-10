#pragma once

#include <string>
#include "../../include/common/json.hpp"

using json = nlohmann::json;

// TEE Packager 的第一版返回结果。
// 它表示“可信打包模块”在 TEE 逻辑域内完成的核心输出。
struct TEECapsulePackagerResult
{
    bool success = false;
    std::string message;

    // TEE 内生成的 AES key
    std::string aes_key;

    // TEE 内加密后的胶囊数据
    std::string ciphertext_base64_data;
    std::string iv_base64_data;

    // Phase7-D non-overlapping production metrics.
    double tee_packager_total_ms = 0.0;
    double encryption_ms = 0.0;
    unsigned long long encrypted_payload_bytes = 0;

    // 胶囊生成阶段基础分级结果
    json classification;

    // 策略结果
    json access_policy;
    json output_scope_policy;
    json proof_mode_policy;
    json ptfa_policy;

    // ZKP 相关策略
    json role_policy;
    json zkp_policy;

    // 策略哈希和胶囊哈希：
    // policy_hash 用于绑定 role_policy / access_policy / output_scope_policy / proof_mode_policy；
    // capsule_hash 用于绑定当前胶囊内容，mock 阶段由密文和 policy_hash 计算。
    std::string policy_hash;
    std::string capsule_hash;

    // 兼容旧字段
    std::string base_data_level = "medium";
    int legacy_data_level = 2;
    std::string default_proof_mode = "medium";
};

// 第一版 TEE 可信打包入口。
// 输入：明文数据 + attributes
// 输出：AES key、密文、IV、classification、access_policy、output_scope_policy 等。
TEECapsulePackagerResult teePackageCapsuleInTrustedDomain(
    const std::string &plain_data,
    const json &attributes
);
