#include "../../include/tee/TEECapsulePackager.h"

#include "../../include/common/DataClassification.h"
#include "../../include/common/aes256.openssl.h"
#include "../../include/common/base64.openssl.h"
#include "../../include/zkp/ZKPPolicy.h"

#include <openssl/rand.h>
#include <random>
#include <iostream>
#include <chrono>

static double phase7NowMsForTEEPackager()
{
    return std::chrono::duration<double, std::milli>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

static std::string teeGenerateRandomAESKey()
{
    const std::string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const int length = 32;

    std::string key;
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> dis(0, static_cast<int>(chars.size()) - 1);

    for (int i = 0; i < length; ++i)
    {
        key += chars[dis(gen)];
    }

    return key;
}

static std::string canonicalAccessTaskForTEEPackager(const std::string &task_raw)
{
    std::string task = task_raw;

    if (task == "statistics")
        return "summary_query";

    if (task == "research_analysis")
        return "research_review";

    if (task == "business_analysis")
        return "business_review";

    if (task == "law_enforcement")
        return "law_enforcement_review";

    if (task == "raw_evidence_access")
        return "raw_record_access";

    return task;
}

static std::string canonicalOutputScopeForTEEPackager(const std::string &scope_raw)
{
    std::string scope = scope_raw;

    if (scope == "aggregate")
        return "summary_view";

    if (scope == "raw_evidence")
        return "raw_record";

    return scope;
}

static int outputScopeRankForTEEPackager(const std::string &scope_raw)
{
    std::string scope = canonicalOutputScopeForTEEPackager(scope_raw);

    if (scope == "summary_view")
    {
        return 1;
    }

    if (scope == "masked_record")
    {
        return 2;
    }

    if (scope == "raw_record")
    {
        return 3;
    }

    return 2;
}

static std::string rankToOutputScopeForTEEPackager(int rank)
{
    if (rank <= 1)
    {
        return "summary_view";
    }

    if (rank == 2)
    {
        return "masked_record";
    }

    return "raw_record";
}

static bool jsonArrayContainsStringForTEEPackager(const json &arr, const std::string &value)
{
    if (!arr.is_array())
    {
        return false;
    }

    for (const auto &item : arr)
    {
        if (item.is_string() && item.get<std::string>() == value)
        {
            return true;
        }
    }

    return false;
}

static json buildOwnerBoundAccessPolicyForTEEPackager(
    const json &attributes,
    const std::string &base_data_level,
    const json &classification)
{
    json default_access_policy = buildDefaultAccessPolicyForCapsule();
    json final_access_policy;

    json allowed_tasks = json::array();

    // 1. 如果数据拥有者在前端已经确认了任务，则以用户确认结果为准。
    if (attributes.contains("AllowedAccessTaskTypes") &&
        attributes["AllowedAccessTaskTypes"].is_array() &&
        !attributes["AllowedAccessTaskTypes"].empty())
    {
        for (const auto &item : attributes["AllowedAccessTaskTypes"])
        {
            if (item.is_string())
            {
                allowed_tasks.push_back(item.get<std::string>());
            }
        }

        std::cout << "[TEEPackager][AccessPolicy] use owner selected access tasks = "
                  << allowed_tasks.dump() << std::endl;
    }
    else
    {
        // 2. 如果用户没有选择，则使用系统推荐策略。
        json recommend = recommendCapsulePolicy(classification, base_data_level);
        if (recommend.contains("recommended_access_task_types") &&
            recommend["recommended_access_task_types"].is_array())
        {
            allowed_tasks = recommend["recommended_access_task_types"];
        }

        std::cout << "[TEEPackager][AccessPolicy] no owner selected tasks, use recommended tasks = "
                  << allowed_tasks.dump() << std::endl;
    }

    final_access_policy["allowed_task_types"] = json::array();
    final_access_policy["required_claim_types"] = json::object();

    for (const auto &task_item : allowed_tasks)
    {
        if (!task_item.is_string())
        {
            continue;
        }

        std::string task =canonicalAccessTaskForTEEPackager(task_item.get<std::string>());

        // 只允许默认模板中存在的任务，避免未知任务绕过系统策略模板。
        if (!default_access_policy.contains("allowed_task_types") ||
            !jsonArrayContainsStringForTEEPackager(default_access_policy["allowed_task_types"], task))
        {
            std::cout << "[TEEPackager][AccessPolicy] skip unknown task: "
                      << task << std::endl;
            continue;
        }

        final_access_policy["allowed_task_types"].push_back(task);

        if (default_access_policy.contains("required_claim_types") &&
            default_access_policy["required_claim_types"].is_object() &&
            default_access_policy["required_claim_types"].contains(task))
        {
            final_access_policy["required_claim_types"][task] =
                default_access_policy["required_claim_types"][task];
        }
    }

    final_access_policy["policy_source"] =
        "tee_packager_default_template_filtered_by_owner_authorization";
    final_access_policy["owner_authorization"]["allowed_access_task_types"] =
        final_access_policy["allowed_task_types"];

    return final_access_policy;
}

static json buildOwnerBoundOutputScopePolicyForTEEPackager(
    const json &attributes,
    const json &final_access_policy,
    const std::string &base_data_level,
    const json &classification)
{
    json default_output_scope_policy = buildDefaultOutputScopePolicyForCapsule();
    json final_output_scope_policy = json::object();

    std::string max_output_scope = "";

    if (attributes.contains("MaxOutputScope") &&
        attributes["MaxOutputScope"].is_string() &&
        !attributes["MaxOutputScope"].get<std::string>().empty())
    {
        max_output_scope =
            canonicalOutputScopeForTEEPackager(
                attributes["MaxOutputScope"].get<std::string>()
            );

        std::cout << "[TEEPackager][OutputScopePolicy] use owner selected max_output_scope = "
                  << max_output_scope << std::endl;
    }
    else
    {
        json recommend = recommendCapsulePolicy(classification, base_data_level);
        max_output_scope =
            canonicalOutputScopeForTEEPackager(
                recommend.value("recommended_max_output_scope", "masked_record")
            );

        std::cout << "[TEEPackager][OutputScopePolicy] no owner selected max_output_scope, use recommended = "
                  << max_output_scope << std::endl;
    }

    int max_rank = outputScopeRankForTEEPackager(max_output_scope);

    if (final_access_policy.contains("allowed_task_types") &&
        final_access_policy["allowed_task_types"].is_array())
    {
        for (const auto &task_item : final_access_policy["allowed_task_types"])
        {
            if (!task_item.is_string())
            {
                continue;
            }

            std::string task = task_item.get<std::string>();

            std::string default_scope = "summary_view";
            if (default_output_scope_policy.contains(task) &&
                default_output_scope_policy[task].is_string())
            {
                default_scope =
                    canonicalOutputScopeForTEEPackager(
                        default_output_scope_policy[task].get<std::string>()
                    );
            }

            int default_rank = outputScopeRankForTEEPackager(default_scope);
            int final_rank = default_rank;

            // 用户最高输出范围只能收紧系统默认范围，不能扩大。
            if (default_rank > max_rank)
            {
                final_rank = max_rank;
            }

            final_output_scope_policy[task] = rankToOutputScopeForTEEPackager(final_rank);
        }
    }

    final_output_scope_policy["_policy_source"] =
        "tee_packager_default_template_limited_by_owner_max_output_scope";
    final_output_scope_policy["_owner_max_output_scope"] = max_output_scope;

    return final_output_scope_policy;
}

static json buildPtfaPolicyForTEEPackager()
{
    json ptfa_policy;

    ptfa_policy["ptf_w_role"] = 0.15;
    ptfa_policy["ptf_w_relation"] = 0.20;
    ptfa_policy["ptf_w_qualification"] = 0.20;
    ptfa_policy["ptf_w_regulator"] = 0.35;
    ptfa_policy["ptf_w_court"] = 0.35;
    ptfa_policy["ptf_low_threshold"] = 0.25;
    ptfa_policy["ptf_high_threshold"] = 0.45;

    return ptfa_policy;
}

static json buildZkpPolicyForTEEPackager()//kyshanchu
{
    json zkp_policy;

    zkp_policy["enabled"] = false;
    zkp_policy["relation_family"] = "R_capsule";
    zkp_policy["mode_source"] = "dynamic_required_auth_level";
    zkp_policy["supported_proof_modes"] = json::array({
        "basic",
        "medium",
        "strong"
    });

    zkp_policy["public_inputs"] = json::array({
        "requester_did",
        "dc_id",
        "capsule_hash",
        "policy_hash",
        "operation",
        "timestamp",
        "nonce",
        "access_task_type",
        "requested_output_scope",
        "final_output_scope",
        "proof_mode"
    });

    zkp_policy["required_claim_factor_names"] = json::array({
        "role_claim",
        "relation_claim",
        "qualification_claim",
        "regulator_claim",
        "court_claim"
    });

    return zkp_policy;
}

TEECapsulePackagerResult teePackageCapsuleInTrustedDomain(
    const std::string &plain_data,
    const json &attributes)
{
    TEECapsulePackagerResult result;

    try
    {
        double packager_start_ms = phase7NowMsForTEEPackager();
        std::cout << "[TEEPackager] start trusted capsule packaging." << std::endl;

        // 1. TEE Packager 内部生成 AES key
        result.aes_key = teeGenerateRandomAESKey();

        // 2. TEE Packager 内部执行 AES-256-CBC 加密
        unsigned char *iv = (unsigned char *)malloc(16);
        RAND_bytes(iv, 16);

        std::string iv_str = std::string(reinterpret_cast<char *>(iv), 16);
        double encryption_start_ms = phase7NowMsForTEEPackager();
        std::string ciphertext = encryptAES256(plain_data, result.aes_key, iv_str);
        result.encryption_ms = phase7NowMsForTEEPackager() - encryption_start_ms;
        result.encrypted_payload_bytes = static_cast<unsigned long long>(ciphertext.size());

        result.iv_base64_data = base64Encode(iv, 16);
        result.ciphertext_base64_data =
            base64Encode(reinterpret_cast<unsigned char *>(ciphertext.data()), ciphertext.size());

        free(iv);

        std::cout << "[TEEPackager] AES256_CBC encrypt data finished." << std::endl;
        std::cout << "[TEEPackager] plain_data length = " << plain_data.size() << std::endl;
        std::cout << "[TEEPackager] AESIV_data = " << result.iv_base64_data << std::endl;
        std::cout << "[TEEPackager] ciphertext(base64) first32 = "
                  << result.ciphertext_base64_data.substr(0, 32) << "..." << std::endl;

        // 3. TEE Packager 内部执行基础数据分级
        result.classification = classifyCapsuleBaseData(plain_data, attributes);
        result.base_data_level = result.classification.value("base_data_level", "medium");

        if (result.base_data_level == "low")
        {
            result.legacy_data_level = 1;
            result.default_proof_mode = "basic";
        }
        else if (result.base_data_level == "medium")
        {
            result.legacy_data_level = 2;
            result.default_proof_mode = "medium";
        }
        else
        {
            result.legacy_data_level = 3;
            result.default_proof_mode = "strong";
        }

        // 4. TEE Packager 内部生成访问策略与输出范围策略
        result.access_policy =
            buildOwnerBoundAccessPolicyForTEEPackager(
                attributes,
                result.base_data_level,
                result.classification
            );

        result.output_scope_policy =
            buildOwnerBoundOutputScopePolicyForTEEPackager(
                attributes,
                result.access_policy,
                result.base_data_level,
                result.classification
            );

        result.proof_mode_policy = buildProofModePolicyForCapsule();
        result.ptfa_policy = buildPtfaPolicyForTEEPackager();

        // 5. 生成 role_policy：
        // role_policy 表示允许哪些机构角色、最低访问等级、是否需要业务关系或授权。
        result.role_policy =
            buildRolePolicyForCapsule(
                result.base_data_level,
                result.access_policy
            );

        // 6. 生成 zkp_policy：
        // zkp_policy 表示本胶囊启用 R_capsule，并支持 basic / medium / strong。
        result.zkp_policy =
            buildZKPPolicyForCapsule(
                result.role_policy,
                result.access_policy,
                result.output_scope_policy,
                result.proof_mode_policy
            );

        // 7. 写出 policy_hash 和 capsule_hash。
        // policy_hash 来自 zkp_policy；
        // capsule_hash 第一版用 ciphertext + policy_hash + base_data_level 计算。
        result.policy_hash =
            result.zkp_policy.value("policy_hash", "");

        result.capsule_hash =
            computeCapsuleHashForZKP(
                result.ciphertext_base64_data,
                result.policy_hash,
                result.base_data_level
            );

        result.tee_packager_total_ms = phase7NowMsForTEEPackager() - packager_start_ms;
        result.success = true;
        result.message = "TEE Packager trusted packaging success";

        std::cout << "[TEEPackager] classification = "
                  << result.classification.dump(2) << std::endl;

        std::cout << "[TEEPackager] access_policy = "
                  << result.access_policy.dump(2) << std::endl;

        std::cout << "[TEEPackager] output_scope_policy = "
                  << result.output_scope_policy.dump(2) << std::endl;

        std::cout << "[TEEPackager] role_policy = "
                  << result.role_policy.dump(2) << std::endl;

        std::cout << "[TEEPackager] zkp_policy = "
                  << result.zkp_policy.dump(2) << std::endl;

        std::cout << "[TEEPackager] policy_hash = "
                  << result.policy_hash << std::endl;

        std::cout << "[TEEPackager] capsule_hash = "
                  << result.capsule_hash << std::endl;

        std::cout << "[TEEPackager] trusted capsule packaging finished." << std::endl;

        return result;
    }
    catch (const std::exception &e)
    {
        result.success = false;
        result.message = e.what();

        std::cerr << "[TEEPackager] packaging failed: "
                  << e.what() << std::endl;

        return result;
    }
    catch (...)
    {
        result.success = false;
        result.message = "unknown TEE Packager error";

        std::cerr << "[TEEPackager] packaging failed: unknown error" << std::endl;

        return result;
    }
}
