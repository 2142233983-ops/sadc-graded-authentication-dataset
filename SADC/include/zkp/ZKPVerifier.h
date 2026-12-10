#pragma once

#include <string>
#include "../../include/common/json.hpp"

using json = nlohmann::json;

struct ZKPVerifyResult
{
    bool passed = false;
    std::string reason;
    json details;
};

// 分级 ZKP 验证器。
// 当前同时支持两条路径：
// 1. mock_graded_capsule_auth：原来的 credential-based mock proof；
// 2. real_circom_groth16_v2_medium：真实 Circom Groth16 medium proof。
//
// 注意：函数名暂时保留 verifyMockZKPForCapsule，是为了最小化改动 TEEEngine。
// 后续 basic / strong 都接入后，可以再统一重命名为 verifyZKPForCapsule。
ZKPVerifyResult verifyMockZKPForCapsule(
    const json &metadata,
    const json &access_decision,
    const json &request_ctx,
    const json &public_input,
    const json &proof
);