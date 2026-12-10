#pragma once

#include <string>
#include "../../include/common/json.hpp"

using json = nlohmann::json;

// 计算 SHA256 hex，用于 mock 阶段生成 policy_hash / capsule_hash。
// 后续真实 ZKP 时，这里可以替换为更严格的 canonical hash。
std::string sha256HexForZKP(const std::string &input);

// 用于 mock 阶段的稳定 JSON 字符串。
// 第一版先用 dump()，后续如果要严格防策略哈希不一致，再改成 canonical json。
std::string canonicalJsonDumpForZKP(const json &j);

// 根据基础数据等级 + access_policy 生成 role_policy。
// role_policy 表示：哪些角色可以访问、最低权限等级是多少、是否需要关系/授权。
json buildRolePolicyForCapsule(
    const std::string &base_data_level,
    const json &access_policy
);

// 计算策略哈希。
// 绑定 role_policy、access_policy、output_scope_policy、proof_mode_policy
// 以及当前 zkp_schema_version。
// 注意：第一版不把 zkp_policy 自己放进去，避免 policy_hash 自引用。
std::string computePolicyHashForZKP(
    const json &role_policy,
    const json &access_policy,
    const json &output_scope_policy,
    const json &proof_mode_policy
);

// 根据 role_policy + access_policy + output_scope_policy 生成 zkp_policy。
// 这里不是生成真实 proof，而是生成“胶囊要求什么证明”的说明书。
json buildZKPPolicyForCapsule(
    const json &role_policy,
    const json &access_policy,
    const json &output_scope_policy,
    const json &proof_mode_policy
);

// 根据密文、策略哈希、基础等级生成 mock capsule_hash。
// 后续可替换为 SHA256(ciphertext || metadata_core) 的严格版本。
std::string computeCapsuleHashForZKP(
    const std::string &ciphertext_base64,
    const std::string &policy_hash,
    const std::string &base_data_level
);