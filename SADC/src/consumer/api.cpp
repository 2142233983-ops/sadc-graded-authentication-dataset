#include <memory>
#include <map>
#include <algorithm>
#include <sstream>
#include <vector>
#include <cctype>
#include <chrono>
#include "../../include/consumer/api.h"
#include "../../include/consumer/Verifier.h"
#include "../../include/consumer/Executor.h"
#include "../../include/consumer/compute.h"
#include "../../include/common/tools.h"
#include "../../include/common/encryptAlgType.h"
#include "../../include/common/base64.openssl.h"
#include "../../include/common/CPABE.h"
#include "../../include/common/abeKeys.h"
#include "../../include/common/aes256.openssl.h"
#include "../../include/consumer/TEEEngine.h"
#include "../../include/common/serviceAddress.h"
#include "../../include/common/EtcdStateStore.h"
#include "../../include/common/BlockchainStateStore.h"
#include "../../include/common/experimentConfig.h"
// 告诉编译器：这些函数后面会出现
static bool isValidDidFormat(const std::string& did);
static json buildMockDidDocument(const std::string& did);
static bool verifyMockDidDocument(const json& did_doc, const std::string& expected_did);
static double phase7NowMsForConsumer()
{
    return std::chrono::duration<double, std::milli>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}
//static bool validateReleaseToken(const std::string& token_str, const UnlockContext& ctx, std::string& reason)


struct DidVerifyContext
{
    std::string requester_did;
    std::string dc_id;

    std::string signature;
    std::string timestamp;
    std::string nonce;
    std::string operation;

    bool did_required = false;
    std::string did_doc_source;
    bool require_live_resolve = false;

    json auth_config;
};

struct DidVerifyResult
{
    bool passed = false;//是否通过
    std::string reason;//原因
    json did_document;//当前解析/构造出的 DID Document，后面做审计和真实解析时很好用
};

struct StateCheckResult
{
    bool passed = false;
    std::string reason;
    json state_snapshot;
    int usable_times = -1;
};
struct StateCheckContext
{
    std::string dc_id;
    std::string etcd_server_ip;
    std::string etcd_server_port;
};

struct UnlockDecision
{
    bool granted = false;
    std::string reason;
    std::string token;
    std::string decision_source;
    std::string audit_message;
};
struct UnlockContext
{
    std::string dc_id;
    std::string user_id;
    std::string requester_did;
    std::string owner_id;
    std::string auth_mode;
    json auth_config;
    json capsule_metadata;
};

static bool validateReleaseToken(
    const std::string& token_str,
    const UnlockContext& ctx,
    std::string& reason);


struct KeyReleaseContext
{
    std::string dc_id;
    std::string requester_did;
    std::string owner_id;
    std::string release_token;
    json capsule_metadata;
    json data_capsule;
};

struct KeyReleaseResult
{
    bool passed = false;
    std::string reason;
    std::string released_key;
    std::string release_source;
};

struct WorkflowResult
{
    bool passed = false;//整个 workflow 是否通过
    std::string reason;

    DidVerifyResult did_result;//保存 DID 步骤结果
    StateCheckResult state_result;//保存状态步骤结果
    UnlockDecision unlock_decision;//保存最终解锁结果
};
struct WorkflowContext
{
    json workflow;
    std::string auth_mode;

    DidVerifyContext did_ctx;
    StateCheckContext state_check_ctx;
    UnlockContext unlock_ctx;
};

struct PostWorkflowUpdateContext
{
    std::string dc_id;
    std::string etcd_server_ip;
    std::string etcd_server_port;
};
struct PostWorkflowUpdateResult
{
    bool passed = false;
    std::string reason;
    json old_state;
    json new_state;
    json timings;
};



static json resolveDidDocument(const DidVerifyContext& ctx)
{
    std::cout << "[consumeDataCapsule] [VERIFY_DID] resolveDidDocument started." << std::endl;
    std::cout << "[consumeDataCapsule] [VERIFY_DID] did_doc_source = "
              << ctx.did_doc_source << std::endl;
    std::cout << "[consumeDataCapsule] [VERIFY_DID] require_live_resolve = "
              << ctx.require_live_resolve << std::endl;

    if (ctx.did_doc_source == "mock")
    {
        std::cout << "[consumeDataCapsule] [VERIFY_DID] resolve path = mock" << std::endl;
        return buildMockDidDocument(ctx.requester_did);
    }

    if (ctx.did_doc_source == "blockchain")
    {
        std::cout << "[consumeDataCapsule] [VERIFY_DID] resolve path = blockchain (placeholder, fallback to mock)" << std::endl;

        json did_doc = buildMockDidDocument(ctx.requester_did);
        did_doc["resolver_metadata"] = {
            {"source", "blockchain_placeholder"},
            {"fallback", "mock"}
        };
        return did_doc;
    }

    if (ctx.did_doc_source == "resolver")
    {
        std::cout << "[consumeDataCapsule] [VERIFY_DID] resolve path = resolver (placeholder, fallback to mock)" << std::endl;

        json did_doc = buildMockDidDocument(ctx.requester_did);
        did_doc["resolver_metadata"] = {
            {"source", "resolver_placeholder"},
            {"fallback", "mock"}
        };
        return did_doc;
    }

    std::cout << "[consumeDataCapsule] [VERIFY_DID] unknown did_doc_source, fallback to mock" << std::endl;

    json did_doc = buildMockDidDocument(ctx.requester_did);
    did_doc["resolver_metadata"] = {
        {"source", "unknown_fallback_mock"},
        {"requested_source", ctx.did_doc_source}
    };
    return did_doc;
}

static bool verifyDidDocument(const json& did_doc, const DidVerifyContext& ctx)
{
    std::cout << "[consumeDataCapsule] [VERIFY_DID] verifyDidDocument started." << std::endl;
    std::cout << "[consumeDataCapsule] [VERIFY_DID] verify target DID = "
              << ctx.requester_did << std::endl;
    std::cout << "[consumeDataCapsule] [VERIFY_DID] verify source = "
              << ctx.did_doc_source << std::endl;

    // 当前阶段统一复用 mock 验证逻辑
    return verifyMockDidDocument(did_doc, ctx.requester_did);
}

DidVerifyResult executeVerifyDid(const DidVerifyContext& ctx)
{
    std::cout << "[consumeDataCapsule] [VERIFY_DID] executeVerifyDid started." << std::endl;
    std::cout << "[consumeDataCapsule] [VERIFY_DID] requester_did = "
              << ctx.requester_did << std::endl;
    std::cout << "[consumeDataCapsule] [VERIFY_DID] did_required = "
              << ctx.did_required << std::endl;
    std::cout << "[consumeDataCapsule] [VERIFY_DID] did_doc_source = "
              << ctx.did_doc_source << std::endl;
    std::cout << "[consumeDataCapsule] [VERIFY_DID] require_live_resolve = "
              << ctx.require_live_resolve << std::endl;
    std::cout << "[consumeDataCapsule] [VERIFY_DID] signature = "
              << ctx.signature << std::endl;
    std::cout << "[consumeDataCapsule] [VERIFY_DID] timestamp = "
              << ctx.timestamp << std::endl;
    std::cout << "[consumeDataCapsule] [VERIFY_DID] nonce = "
              << ctx.nonce << std::endl;
    std::cout << "[consumeDataCapsule] [VERIFY_DID] operation = "
              << ctx.operation << std::endl;

    DidVerifyResult result;

    if (!ctx.did_required)
    {
        result.passed = true;
        result.reason = "DIDRequired is false, skip DID verification";

        std::cout << "[consumeDataCapsule] [VERIFY_DID] skipped: "
                  << result.reason << std::endl;
        return result;
    }

    if (ctx.requester_did.empty())
    {
        result.passed = false;
        result.reason = "requester DID is empty";

        std::cerr << "[consumeDataCapsule] [VERIFY_DID] failed: "
                  << result.reason << std::endl;
        return result;
    }

    if (!isValidDidFormat(ctx.requester_did))
    {
        result.passed = false;
        result.reason = "invalid DID format";

        std::cerr << "[consumeDataCapsule] [VERIFY_DID] failed: "
                  << result.reason << std::endl;
        return result;
    }

    std::cout << "[consumeDataCapsule] [VERIFY_DID] DID format check passed." << std::endl;

    // ---------------- 新增：真实验签上下文字段检查 ----------------
    if (ctx.signature.empty())
    {
        result.passed = false;
        result.reason = "signature is empty";

        std::cerr << "[consumeDataCapsule] [VERIFY_DID] failed: "
                  << result.reason << std::endl;
        return result;
    }

    if (ctx.timestamp.empty())
    {
        result.passed = false;
        result.reason = "timestamp is empty";

        std::cerr << "[consumeDataCapsule] [VERIFY_DID] failed: "
                  << result.reason << std::endl;
        return result;
    }

    if (ctx.nonce.empty())
    {
        result.passed = false;
        result.reason = "nonce is empty";

        std::cerr << "[consumeDataCapsule] [VERIFY_DID] failed: "
                  << result.reason << std::endl;
        return result;
    }

    if (ctx.operation.empty())
    {
        result.passed = false;
        result.reason = "operation is empty";

        std::cerr << "[consumeDataCapsule] [VERIFY_DID] failed: "
                  << result.reason << std::endl;
        return result;
    }

    std::string verify_message =
        ctx.requester_did + "|" +
        ctx.dc_id + "|" +
        ctx.operation + "|" +
        ctx.timestamp + "|" +
        ctx.nonce;

    std::cout << "[consumeDataCapsule] [VERIFY_DID] verify_message = "
              << verify_message << std::endl;
    // -----------------------------------------------------------

    result.did_document = resolveDidDocument(ctx);

    std::cout << "[consumeDataCapsule] [VERIFY_DID] resolved DID Document = "
              << result.did_document.dump(4) << std::endl;

    if (result.did_document.is_null() || result.did_document.empty())
    {
        result.passed = false;
        result.reason = "resolved DID Document is empty";

        std::cerr << "[consumeDataCapsule] [VERIFY_DID] failed: "
                  << result.reason << std::endl;
        return result;
    }

    // 新增：先检查 DID Document 的 id 是否和请求方 DID 一致
    if (!result.did_document.contains("id") ||
        !result.did_document["id"].is_string())
    {
        result.passed = false;
        result.reason = "DID Document missing valid id";

        std::cerr << "[consumeDataCapsule] [VERIFY_DID] failed: "
                  << result.reason << std::endl;
        return result;
    }

    if (result.did_document["id"].get<std::string>() != ctx.requester_did)
    {
        result.passed = false;
        result.reason = "DID Document id mismatch";

        std::cerr << "[consumeDataCapsule] [VERIFY_DID] failed: "
                  << result.reason << std::endl;
        return result;
    }

    std::cout << "[consumeDataCapsule] [VERIFY_DID] DID Document id check passed." << std::endl;

    // 这里默认你后续会在 verifyDidDocument(...) 里面做：
    // 1. verificationMethod 解析
    // 2. publicKeyPem 提取
    // 3. 对 verify_message 和 ctx.signature 做验签
    if (!verifyDidDocument(result.did_document, ctx))
    {
        result.passed = false;
        result.reason = "DID Document verification failed";

        std::cerr << "[consumeDataCapsule] [VERIFY_DID] failed: "
                  << result.reason << std::endl;
        return result;
    }

    result.passed = true;
    result.reason = "DID verification passed";

    std::cout << "[consumeDataCapsule] [VERIFY_DID] passed." << std::endl;
    return result;
}

StateCheckResult executeCheckState(const StateCheckContext& ctx)
{
    std::cout << "[consumeDataCapsule] [CHECK_STATE] executeCheckState started." << std::endl;
    std::cout << "[consumeDataCapsule] [CHECK_STATE] dc_id = " << ctx.dc_id << std::endl;
    std::cout << "[consumeDataCapsule] [CHECK_STATE] etcd_server_ip = " << ctx.etcd_server_ip << std::endl;
    std::cout << "[consumeDataCapsule] [CHECK_STATE] etcd_server_port = " << ctx.etcd_server_port << std::endl;

    StateCheckResult result;

    std::string state_backend = ExperimentConfig::getStateBackend();
    CapsuleState capsule_state;
    bool ok = false;

    if (state_backend == "etcd")
    {
        EtcdStateStore state_store(ctx.etcd_server_ip, ctx.etcd_server_port);
        ok = state_store.GetCapsuleState(ctx.dc_id, capsule_state);
    }
    else if (state_backend == "blockchain")
    {
        BlockchainStateStore state_store;
        ok = state_store.GetCapsuleState(ctx.dc_id, capsule_state);
    }

    if (!ok)
    {
        result.passed = false;
        result.reason = "unable to get data capsule state from state store";

        std::cerr << "[consumeDataCapsule] [CHECK_STATE] failed: "
                  << result.reason << std::endl;
        return result;
    }

    result.state_snapshot = json::object();
    result.state_snapshot["dc_id"] = capsule_state.dc_id;
    result.state_snapshot["owner_did"] = capsule_state.owner_did;
    result.state_snapshot["status"] = capsule_state.status;
    result.state_snapshot["use_count"] = capsule_state.use_count;
    result.state_snapshot["max_use"] = capsule_state.max_use;
    result.state_snapshot["revoked"] = capsule_state.revoked;
    result.state_snapshot["last_access_time"] = capsule_state.last_access_time;
    result.state_snapshot["capsule_hash"] = capsule_state.capsule_hash;
    result.state_snapshot["exists"] = capsule_state.exists;

    std::cout << "[consumeDataCapsule] [CHECK_STATE] current state = "
              << result.state_snapshot.dump(4) << std::endl;

    if (!capsule_state.exists)
    {
        result.passed = false;
        result.reason = "capsule state does not exist";
        return result;
    }

    if (capsule_state.revoked)
    {
        result.passed = false;
        result.reason = "capsule revoked";
        return result;
    }

    if (capsule_state.status != "active")
    {
        result.passed = false;
        result.reason = "capsule status is not active";
        return result;
    }

    if (capsule_state.use_count >= capsule_state.max_use)
    {
        result.passed = false;
        result.reason = "max use exceeded";
        return result;
    }

    result.usable_times = capsule_state.max_use - capsule_state.use_count;
    result.passed = true;
    result.reason = "state check passed";

    std::cout << "[consumeDataCapsule] [CHECK_STATE] passed, remaining usable times = "
              << result.usable_times << std::endl;
    return result;
}
// StateCheckResult executeCheckState(const StateCheckContext& ctx)
// {
//     std::cout << "[consumeDataCapsule] [CHECK_STATE] executeCheckState started." << std::endl;
//     std::cout << "[consumeDataCapsule] [CHECK_STATE] dc_id = " << ctx.dc_id << std::endl;
//     std::cout << "[consumeDataCapsule] [CHECK_STATE] etcd_server_ip = " << ctx.etcd_server_ip << std::endl;
//     std::cout << "[consumeDataCapsule] [CHECK_STATE] etcd_server_port = " << ctx.etcd_server_port << std::endl;

//     StateCheckResult result;

//     json workflow_state;
//     if (!getDataCapsuleState(ctx.dc_id, ctx.etcd_server_ip, ctx.etcd_server_port, workflow_state))
//     {
//         result.passed = false;
//         result.reason = "unable to get data capsule state from etcd";

//         std::cerr << "[consumeDataCapsule] [CHECK_STATE] failed: "
//                   << result.reason << std::endl;
//         return result;
//     }

//     result.state_snapshot = workflow_state;

//     std::cout << "[consumeDataCapsule] [CHECK_STATE] current state = "
//               << workflow_state.dump(4) << std::endl;

//     if (!workflow_state.contains("UsableTimes") || !workflow_state["UsableTimes"].is_number_integer())
//     {
//         result.passed = false;
//         result.reason = "state missing valid UsableTimes";

//         std::cerr << "[consumeDataCapsule] [CHECK_STATE] failed: "
//                   << result.reason << std::endl;
//         return result;
//     }

//     result.usable_times = workflow_state["UsableTimes"].get<int>();

//     std::cout << "[consumeDataCapsule] [CHECK_STATE] UsableTimes = "
//               << result.usable_times << std::endl;

//     if (result.usable_times <= 0)
//     {
//         result.passed = false;
//         result.reason = "UsableTimes <= 0, access denied";

//         std::cerr << "[consumeDataCapsule] [CHECK_STATE] failed: "
//                   << result.reason << std::endl;
//         return result;
//     }

//     result.passed = true;
//     result.reason = "state check passed";

//     std::cout << "[consumeDataCapsule] [CHECK_STATE] passed." << std::endl;
//     return result;
// }


UnlockDecision executeUnlockLocally(const UnlockContext& ctx)//生成 token
{
    std::cout << "[consumeDataCapsule] [UNLOCK_LOCAL] executeUnlockLocally started." << std::endl;
    std::cout << "[consumeDataCapsule] [UNLOCK_LOCAL] dc_id = " << ctx.dc_id << std::endl;
    std::cout << "[consumeDataCapsule] [UNLOCK_LOCAL] user_id = " << ctx.user_id << std::endl;
    std::cout << "[consumeDataCapsule] [UNLOCK_LOCAL] requester_did = " << ctx.requester_did << std::endl;
    std::cout << "[consumeDataCapsule] [UNLOCK_LOCAL] owner_id = " << ctx.owner_id << std::endl;
    std::cout << "[consumeDataCapsule] [UNLOCK_LOCAL] auth_mode = " << ctx.auth_mode << std::endl;

   UnlockDecision decision;
    decision.granted = true;
    decision.reason = "All workflow checks passed";
    decision.decision_source = "local_workflow_unlock";

    std::time_t now_ts = std::time(nullptr);
    std::time_t expire_ts = now_ts + 300; // 先给 5 分钟有效期，后面再改成可配置

    json token_json;
    token_json["dc_id"] = ctx.dc_id;
    token_json["user_id"] = ctx.user_id;
    token_json["requester_did"] = ctx.requester_did;
    token_json["owner_id"] = ctx.owner_id;
    token_json["issued_by"] = decision.decision_source;
    token_json["nonce"] = std::to_string(now_ts);
    token_json["granted"] = true;
    token_json["issued_at"] = static_cast<long long>(now_ts);
    token_json["expires_at"] = static_cast<long long>(expire_ts);

    decision.token = token_json.dump();

    decision.audit_message =
        "UNLOCK granted for dc_id=" + ctx.dc_id +
        ", user_id=" + ctx.user_id +
        ", requester_did=" + ctx.requester_did +
        ", owner_id=" + ctx.owner_id;

    std::cout << "[consumeDataCapsule] [UNLOCK_LOCAL] decision.granted = "
              << decision.granted << std::endl;
    std::cout << "[consumeDataCapsule] [UNLOCK_LOCAL] decision.reason = "
              << decision.reason << std::endl;
    std::cout << "[consumeDataCapsule] [UNLOCK_LOCAL] decision.token = "
              << decision.token << std::endl;
    std::cout << "[consumeDataCapsule] [UNLOCK_LOCAL] decision_source = "
              << decision.decision_source << std::endl;
    std::cout << "[consumeDataCapsule] [UNLOCK_LOCAL] audit_message = "
              << decision.audit_message << std::endl;

    return decision;
}

UnlockDecision executeUnlockInTEE(const UnlockContext& ctx)//返回一个“TEE mock token”
{
    std::cout << "[consumeDataCapsule] [UNLOCK_TEE] executeUnlockInTEE started." << std::endl;

    UnlockDecision decision;
    decision.granted = true;
    decision.reason = "TEE mock unlock granted";
    decision.decision_source = "tee_mock_unlock";

    std::time_t now_ts = std::time(nullptr);

    json token_json;
    token_json["dc_id"] = ctx.dc_id;
    token_json["user_id"] = ctx.user_id;
    token_json["requester_did"] = ctx.requester_did;
    token_json["owner_id"] = ctx.owner_id;
    token_json["issued_by"] = decision.decision_source;
    token_json["nonce"] = std::to_string(now_ts);
    token_json["granted"] = true;
    token_json["issued_at"] = static_cast<long long>(now_ts);
    token_json["expires_at"] = static_cast<long long>(now_ts + 300);

    // ⭐ TEE 特有字段（以后扩展重点）,TEE 生成的 release token 包含可信执行环境属性
    token_json["tee"] = {
        {"mode", "mock"},
        {"attested", false}
    };

    decision.token = token_json.dump();

    decision.audit_message =
        "[TEE MOCK] UNLOCK granted for dc_id=" + ctx.dc_id +
        ", requester_did=" + ctx.requester_did;

    std::cout << "[consumeDataCapsule] [UNLOCK_TEE] decision.token = "
              << decision.token << std::endl;

    return decision;
}
UnlockDecision executeUnlock(const UnlockContext& ctx)//TEE 生成的 release token 包含可信执行环境属性
{
    std::cout << "[consumeDataCapsule] [UNLOCK] executeUnlock dispatcher started." << std::endl;
    std::cout << "[consumeDataCapsule] [UNLOCK] current auth_mode = "
              << ctx.auth_mode << std::endl;

    // 当前阶段：统一走本地实现
    //return executeUnlockLocally(ctx);
    bool use_tee = false;

    // 从 auth_config 读取（推荐）
    if (ctx.auth_config.contains("UseTEE") &&
        ctx.auth_config["UseTEE"].is_boolean())
    {
        use_tee = ctx.auth_config["UseTEE"].get<bool>();
    }

    if (use_tee)
    {
        std::cout << "[consumeDataCapsule] [UNLOCK] path = TEE" << std::endl;
        return executeUnlockInTEE(ctx);
    }
    else
    {
        std::cout << "[consumeDataCapsule] [UNLOCK] path = LOCAL" << std::endl;
        return executeUnlockLocally(ctx);
    }
}

KeyReleaseResult releaseDataKeyInTEE(const KeyReleaseContext& ctx)//在TEE中释放钥匙
{
    std::cout << "[consumeDataCapsule] [KEY_RELEASE_TEE] started." << std::endl;

    KeyReleaseResult result;

    UnlockContext token_check_ctx;
    token_check_ctx.dc_id = ctx.dc_id;
    token_check_ctx.requester_did = ctx.requester_did;
    token_check_ctx.owner_id = ctx.owner_id;

    std::string token_reason;
    if (!validateReleaseToken(ctx.release_token, token_check_ctx, token_reason))
    {
        result.passed = false;
        result.reason = "release token validation failed in key release: " + token_reason;
        std::cerr << "[consumeDataCapsule] [KEY_RELEASE_TEE] failed: "
                  << result.reason << std::endl;
        return result;
    }

    if (!ctx.data_capsule.contains("MetaData") ||
        !ctx.data_capsule["MetaData"].contains("SymmetricEncryption") ||
        !ctx.data_capsule["MetaData"]["SymmetricEncryption"].contains("MockDataKey"))
    {
        result.passed = false;
        result.reason = "MockDataKey missing in capsule metadata";
        std::cerr << "[consumeDataCapsule] [KEY_RELEASE_TEE] failed: "
                  << result.reason << std::endl;
        return result;
    }

    // result.released_key =
    //     ctx.data_capsule["MetaData"]["SymmetricEncryption"]["MockDataKey"].get<std::string>();
    // result.passed = true;
    // result.reason = "TEE key release passed";
    // result.release_source = "tee_mock_key_release";
    auto channel = grpc::CreateChannel(CERTIFICATE_AURTHORITY_ADDRESS, grpc::InsecureChannelCredentials());
    auto stub = serverInteraction::CertificateAuthorityService::NewStub(channel);

    serverInteraction::ReleaseCapsuleKeyRequest req;
    serverInteraction::ReleaseCapsuleKeyResponse resp;
    grpc::ClientContext grpc_ctx;

    req.set_dc_id(ctx.dc_id);
    req.set_requester_did(ctx.requester_did);
    req.set_release_token(ctx.release_token);

    auto status = stub->ReleaseCapsuleKey(&grpc_ctx, req, &resp);

    if (!status.ok() || !resp.success())
    {
        result.passed = false;
        result.reason = "CA key release failed";
        result.release_source = "CA_KEY_STORE";
        return result;
    }

    // ⭐ 关键：真正的 key 来自 CA
    result.released_key = resp.aes_key();
    result.passed = true;
    result.reason = resp.message();
    result.release_source = resp.release_source();


    std::cout << "[consumeDataCapsule] [KEY_RELEASE_TEE] passed." << std::endl;
    std::cout << "[consumeDataCapsule] [KEY_RELEASE_TEE] release_source = "
              << result.release_source << std::endl;

    return result;
}

WorkflowResult executeWorkflow(const WorkflowContext& ctx)
{
    std::cout << "[consumeDataCapsule] [WORKFLOW] executeWorkflow started." << std::endl;
    std::cout << "[consumeDataCapsule] [WORKFLOW] auth_mode = "
              << ctx.auth_mode << std::endl;

    WorkflowResult result;

    if (!ctx.workflow.is_array())
    {
        result.passed = false;
        result.reason = "workflow is missing or not an array";

        std::cerr << "[consumeDataCapsule] [WORKFLOW] failed: "
                  << result.reason << std::endl;
        return result;
    }

    for (size_t i = 0; i < ctx.workflow.size(); ++i)
    {
        if (!ctx.workflow[i].contains("Step"))
        {
            std::cout << "[consumeDataCapsule] [WORKFLOW] step " << i
                      << " missing Step field, skip." << std::endl;
            continue;
        }

        std::string step_name = ctx.workflow[i]["Step"].get<std::string>();

        std::cout << "[consumeDataCapsule] [WORKFLOW] Executing step "
                  << i << ": " << step_name << std::endl;

        if (step_name == "VERIFY_DID")
        {
            result.did_result = executeVerifyDid(ctx.did_ctx);

            std::cout << "[consumeDataCapsule] [WORKFLOW] VERIFY_DID passed = "
                      << result.did_result.passed << std::endl;
            std::cout << "[consumeDataCapsule] [WORKFLOW] VERIFY_DID reason = "
                      << result.did_result.reason << std::endl;

            if (!result.did_result.passed)
            {
                result.passed = false;
                result.reason = "VERIFY_DID failed";
                return result;
            }
        }
        else if (step_name == "CHECK_STATE")
        {
            result.state_result = executeCheckState(ctx.state_check_ctx);

            std::cout << "[consumeDataCapsule] [WORKFLOW] CHECK_STATE passed = "
                      << result.state_result.passed << std::endl;
            std::cout << "[consumeDataCapsule] [WORKFLOW] CHECK_STATE reason = "
                      << result.state_result.reason << std::endl;

            if (!result.state_result.passed)
            {
                result.passed = false;
                result.reason = "CHECK_STATE failed";
                return result;
            }
        }
        else if (step_name == "UNLOCK")
        {
            result.unlock_decision = executeUnlock(ctx.unlock_ctx);

            std::cout << "[consumeDataCapsule] [WORKFLOW] UNLOCK granted = "
                      << result.unlock_decision.granted << std::endl;
            std::cout << "[consumeDataCapsule] [WORKFLOW] UNLOCK token = "
                      << result.unlock_decision.token << std::endl;

            if (!result.unlock_decision.granted)
            {
                result.passed = false;
                result.reason = "UNLOCK failed";
                return result;
            }
        }
        else
        {
            std::cerr << "[consumeDataCapsule] [WORKFLOW] unknown step: "
                      << step_name << std::endl;

            result.passed = false;
            result.reason = "unknown workflow step: " + step_name;
            return result;
        }
    }

    result.passed = true;
    result.reason = "workflow passed";
    return result;
}

PostWorkflowUpdateResult executePostWorkflowStateUpdate(const PostWorkflowUpdateContext& ctx)
{
    std::cout << "[consumeDataCapsule] [POST_UPDATE] executePostWorkflowStateUpdate started." << std::endl;
    std::cout << "[consumeDataCapsule] [POST_UPDATE] dc_id = " << ctx.dc_id << std::endl;
    std::cout << "[consumeDataCapsule] [POST_UPDATE] etcd_server_ip = "
              << ctx.etcd_server_ip << std::endl;
    std::cout << "[consumeDataCapsule] [POST_UPDATE] etcd_server_port = "
              << ctx.etcd_server_port << std::endl;

    PostWorkflowUpdateResult result;
    result.timings = json::object();

    std::string state_backend = ExperimentConfig::getStateBackend();
    CapsuleStateStore* state_store_ptr = nullptr;
    std::unique_ptr<EtcdStateStore> etcd_store;
    std::unique_ptr<BlockchainStateStore> blockchain_store;

    if (state_backend == "etcd")
    {
        etcd_store = std::make_unique<EtcdStateStore>(ctx.etcd_server_ip, ctx.etcd_server_port);
        state_store_ptr = etcd_store.get();
    }
    else if (state_backend == "blockchain")
    {
        blockchain_store = std::make_unique<BlockchainStateStore>();
        state_store_ptr = blockchain_store.get();
    }

    if (!state_store_ptr)
    {
        result.passed = false;
        result.reason = "failed to initialize state store";
        return result;
    }

    CapsuleState old_state;
    double state_recheck_start_ms = phase7NowMsForConsumer();
    if (!state_store_ptr->GetCapsuleState(ctx.dc_id, old_state))
    {
        result.passed = false;
        result.reason = "failed to get data capsule state before final update";
        return result;
    }
    result.timings["state_recheck_ms"] =
        phase7NowMsForConsumer() - state_recheck_start_ms;

    result.old_state = {
        {"dc_id", old_state.dc_id},
        {"owner_did", old_state.owner_did},
        {"status", old_state.status},
        {"use_count", old_state.use_count},
        {"max_use", old_state.max_use},
        {"revoked", old_state.revoked},
        {"last_access_time", old_state.last_access_time},
        {"capsule_hash", old_state.capsule_hash},
        {"exists", old_state.exists}
    };

    std::string now_ts = std::to_string(static_cast<long long>(std::time(nullptr)));

    double commit_submit_start_ms = phase7NowMsForConsumer();
    if (!state_store_ptr->IncrementUseCount(ctx.dc_id, now_ts))
    {
        result.passed = false;
        result.reason = "failed to increment use count";
        return result;
    }
    result.timings["commit_submit_ms"] =
        phase7NowMsForConsumer() - commit_submit_start_ms;

    CapsuleState new_state;
    double commit_confirmation_start_ms = phase7NowMsForConsumer();
    if (!state_store_ptr->GetCapsuleState(ctx.dc_id, new_state))
    {
        result.passed = false;
        result.reason = "failed to get updated state after increment";
        return result;
    }
    result.timings["commit_confirmation_ms"] =
        phase7NowMsForConsumer() - commit_confirmation_start_ms;

    result.new_state = {
        {"dc_id", new_state.dc_id},
        {"owner_did", new_state.owner_did},
        {"status", new_state.status},
        {"use_count", new_state.use_count},
        {"max_use", new_state.max_use},
        {"revoked", new_state.revoked},
        {"last_access_time", new_state.last_access_time},
        {"capsule_hash", new_state.capsule_hash},
        {"exists", new_state.exists}
    };

    if (new_state.use_count != old_state.use_count + 1)
    {
        result.passed = false;
        result.reason = "readback use count did not confirm this consumption";
        std::cerr << "[consumeDataCapsule] [POST_UPDATE] "
                  << "post_update_state_readback_mismatch_output_not_released"
                  << ", backend=" << state_backend
                  << ", dc_id=" << ctx.dc_id
                  << ", old_use_count=" << old_state.use_count
                  << ", new_use_count=" << new_state.use_count
                  << std::endl;
        return result;
    }

    result.passed = true;
    result.reason = "post workflow state update passed and readback confirmed";

    std::cout << "[consumeDataCapsule] [POST_UPDATE] "
              << "post_update_state_confirmed_before_output_release"
              << ", backend=" << state_backend
              << ", dc_id=" << ctx.dc_id
              << ", old_use_count=" << old_state.use_count
              << ", new_use_count=" << new_state.use_count
              << std::endl;

    return result;
}
// PostWorkflowUpdateResult executePostWorkflowStateUpdate(const PostWorkflowUpdateContext& ctx)
// {
//     std::cout << "[consumeDataCapsule] [POST_UPDATE] executePostWorkflowStateUpdate started." << std::endl;
//     std::cout << "[consumeDataCapsule] [POST_UPDATE] dc_id = " << ctx.dc_id << std::endl;
//     std::cout << "[consumeDataCapsule] [POST_UPDATE] etcd_server_ip = "
//               << ctx.etcd_server_ip << std::endl;
//     std::cout << "[consumeDataCapsule] [POST_UPDATE] etcd_server_port = "
//               << ctx.etcd_server_port << std::endl;

//     PostWorkflowUpdateResult result;

//     EtcdStateStore state_store(ctx.etcd_server_ip, ctx.etcd_server_port);
//     CapsuleState capsule_state;

//     if (!state_store.GetCapsuleState(ctx.dc_id, capsule_state))
//     {
//         result.passed = false;
//         result.reason = "failed to get data capsule state before final update via EtcdStateStore";

//         std::cerr << "[consumeDataCapsule] [POST_UPDATE] failed: "
//                   << result.reason << std::endl;
//         return result;
//     }

//     result.old_state = json::object();
//     result.old_state["OwnerDID"] = capsule_state.owner_did;
//     result.old_state["UsableTimes"] = capsule_state.usable_times;

//     std::cout << "[consumeDataCapsule] [POST_UPDATE] final state before update = "
//               << result.old_state.dump(4) << std::endl;

//     if (capsule_state.owner_did.empty())
//     {
//         result.passed = false;
//         result.reason = "state missing valid owner_did";

//         std::cerr << "[consumeDataCapsule] [POST_UPDATE] failed: "
//                   << result.reason << std::endl;
//         return result;
//     }

//     if (capsule_state.usable_times <= 0)
//     {
//         result.passed = false;
//         result.reason = "UsableTimes already <= 0";

//         std::cerr << "[consumeDataCapsule] [POST_UPDATE] failed: "
//                   << result.reason << std::endl;
//         return result;
//     }

//     CapsuleState new_state = capsule_state;
//     new_state.usable_times = capsule_state.usable_times - 1;

//     if (!state_store.UpdateCapsuleState(ctx.dc_id, new_state))
//     {
//         result.passed = false;
//         result.reason = "failed to update data capsule state via EtcdStateStore";

//         std::cerr << "[consumeDataCapsule] [POST_UPDATE] failed: "
//                   << result.reason << std::endl;
//         return result;
//     }

//     result.passed = true;
//     result.reason = "post workflow state update passed";

//     result.new_state = json::object();
//     result.new_state["OwnerDID"] = new_state.owner_did;
//     result.new_state["UsableTimes"] = new_state.usable_times;

//     std::cout << "[consumeDataCapsule] [POST_UPDATE] update passed." << std::endl;
//     std::cout << "[consumeDataCapsule] [POST_UPDATE] new state after consumption = "
//               << result.new_state.dump(4) << std::endl;

//     return result;
// }

/* APIs for cloud storage interaction */
// get the dc from cloud storage
bool getDataCapsule(const std::string &dc_id,
                    const std::string &cloud_server_ip,
                    const std::string &cloud_server_port,
                    json &data_capsule)
{
    Client client_cloud(grpc::CreateChannel(cloud_server_ip + ":" + cloud_server_port, grpc::InsecureChannelCredentials()));
    try
    {
        // 示例：获取数据胶囊
        if (client_cloud.GetDataCapsule(dc_id, data_capsule))
        {
#ifdef DEBUG
            std::cout << "[getDataCapsule] Data Capsule: " << data_capsule << std::endl;
#endif
            return true;
        }
        else
        {
            std::cerr << "[getDataCapsule] Failed to get data capsule!" << std::endl;
            return false;
        }
    }
    catch (const std::runtime_error &e)
    {
        std::cerr << e.what() << std::endl;
        return false;
    }
}

// get the dc's encrypted password from cloud storage
bool getEncryptedDataCapsulePasswordProgramPolicy(const std::string &dc_id,
                                                  const std::string &cloud_server_ip,
                                                  const std::string &cloud_server_port,
                                                  std::string &encrypted_password,
                                                  json &program_policy)
{
    Client client_cloud(grpc::CreateChannel(cloud_server_ip + ":" + cloud_server_port, grpc::InsecureChannelCredentials()));
    try
    {
        // 获取加密后的数据胶囊密码
        //         if (client_cloud.GetEncryptedDataCapsulePassword(dc_id, encrypted_password))
        //         {
        // #ifdef DEBUG
        //             std::cout << "[getEncryptedDataCapsulePasswordProgramPolicy] Encrypted Data Capsule Password (Base64 Encoded): " << encrypted_password << std::endl;
        // #endif
        //             // std::cout << "[getEncryptedDataCapsulePasswordProgramPolicy] Encrypted Data Capsule Password (Decoded): " << base64Decode(encrypted_password) << std::endl;
        //         }
        //         else
        //         {
        //             std::cerr << "[getEncryptedDataCapsulePasswordProgramPolicy] Failed to get encrypted data capsule password!" << std::endl;
        //             return false;
        //         }
        // 获取数据胶囊访问策略
        if (client_cloud.GetProgramPolicy(dc_id, program_policy))
        {
#ifdef DEBUG
            std::cout << "[getEncryptedDataCapsulePasswordProgramPolicy] Program Policy: " << program_policy << std::endl;
#endif
        }
        else
        {
            std::cerr << "[getEncryptedDataCapsulePasswordProgramPolicy] Failed to get program policy!" << std::endl;
            return false;
        }
        return true;
    }
    catch (const std::runtime_error &e)
    {
        std::cerr << e.what() << std::endl;
        return false;
    }
}

/* APIs for CertificateAuthority interaction */

// initialize TEE
bool initializeTEE(const std::string &signature_public_key,
                   const std::string &ca_server_ip,
                   const std::string &ca_server_port, std::string &tee_id, std::string &certificate)
{
    Client client_ca(grpc::CreateChannel(ca_server_ip + ":" + ca_server_port, grpc::InsecureChannelCredentials()));
    try
    {
        // 示例：初始化 TEE
        if (client_ca.InitializeTEE(signature_public_key, tee_id, certificate))
        {
            std::cout << "[initializeTEE] Initialized TEE with ID: " << tee_id << std::endl;
            return true;
        }
        else
        {
            std::cerr << "[initializeTEE] Failed to initialize TEE!" << std::endl;
            return false;
        }
    }
    catch (const std::runtime_error &e)
    {
        std::cerr << e.what() << std::endl;
        return false;
    }
}

// // get the dc's data key (password key) from the CertificateAuthority
// bool getDataCapsuleKeyWithAdditionalInformation(const std::string &dc_id,
//                                                 const std::string &ca_server_ip,
//                                                 const std::string &ca_server_port,
//                                                 const std::string &cloud_server_ip,
//                                                 const std::string &cloud_server_port,
//                                                 json &dc_key_info)
// {
//     Client client_ca(grpc::CreateChannel(ca_server_ip + ":" + ca_server_port, grpc::InsecureChannelCredentials()));
//     Client client_cloud(grpc::CreateChannel(cloud_server_ip + ":" + cloud_server_port, grpc::InsecureChannelCredentials()));
//     try
//     {
//         // 从 ca 获取数据胶囊密钥
//         std::string dc_key{};
//         if (client_ca.GetDataCapsuleKey(dc_id, dc_key))
//         {
//             dc_key_info["EncryptKey"] = dc_key;
// #ifdef DEBUG
//             std::cout << "[getDataCapsuleKeyWithAdditionalInformation] Data Capsule Encrypt Key: ";
//             for (const auto &c : dc_key)
//             {
//                 std::cout << (int)c << " ";
//             }
//             std::cout << std::endl;
// #endif
//         }
//         else
//         {
//             std::cerr << "[getDataCapsuleKeyWithAdditionalInformation] Failed to get data capsule key!" << std::endl;
//             return false;
//         }
//         // 从cloud server获取解密相关信息
//         json dc_key_additional_info;
//         if (client_cloud.GetDataCapsuleKeyAdditionalInformation(dc_id, dc_key_additional_info))
//         {
// #ifdef DEBUG
//             std::cout << "[getDataCapsuleKeyWithAdditionalInformation] Data Capsule Key Additional Information: " << dc_key_additional_info << std::endl;
// #endif
//             dc_key_info["SymmetricEncryption"] = dc_key_additional_info;
//         }
//         else
//         {
//             std::cerr << "[getDataCapsuleKeyWithAdditionalInformation] Failed to get data capsule key additional information!" << std::endl;
//             return false;
//         }
//         return true;
//     }
//     catch (const std::runtime_error &e)
//     {
//         std::cerr << e.what() << std::endl;
//         return false;
//     }
// }

// get the Producer(who produces the dc)'s signature public key from the CertificateAuthority
bool getProducerSignaturePublicKey(const std::string &tee_id,
                                   const std::string &ca_server_ip,
                                   const std::string &ca_server_port, std::string &producer_signature_public_key)
{
    Client client_ca(grpc::CreateChannel(ca_server_ip + ":" + ca_server_port, grpc::InsecureChannelCredentials()));
    try
    {
        // 示例：获取生产者签名公钥
        if (client_ca.GetProducerSignaturePublicKey(tee_id, producer_signature_public_key))
        {
#ifdef DEBUG
            std::cout << "[getProducerSignaturePublicKey] Producer Signature Public Key: " << producer_signature_public_key << std::endl;
#endif
            return true;
        }
        else
        {
            std::cerr << "[getProducerSignaturePublicKey] Failed to get producer signature public key!" << std::endl;
            return false;
        }
    }
    catch (const std::runtime_error &e)
    {
        std::cerr << e.what() << std::endl;
        return false;
    }
}

/* APIs for etcd interaction */

// get the dc's state from etcd key-value storage
bool getDataCapsuleState(const std::string &dc_id,
                         const std::string &etcd_server_ip,
                         const std::string &etcd_server_port, json &state)
{
    Client client_etcd(grpc::CreateChannel(etcd_server_ip + ":" + etcd_server_port, grpc::InsecureChannelCredentials()));
    try
    {
        // 示例：获取数据胶囊state信息
        if (client_etcd.GetDataCapsuleState(dc_id, state))
        {
#ifdef DEBUG
            std::cout << "[getDataCapsuleState] Data Capsule State: " << state << std::endl;
#endif
            return true;
        }
        else
        {
            std::cerr << "[getDataCapsuleState] Failed to get data capsule state!" << std::endl;
            return false;
        }
    }
    catch (const std::runtime_error &e)
    {
        std::cerr << e.what() << std::endl;
        return false;
    }
}

// update the dc's state to etcd key-value storage
bool UpdateDataCapsuleState(const std::string &dc_id,
                            const json &state,
                            const std::string &etcd_server_ip,
                            const std::string &etcd_server_port)
{
    // json new_state;
    // new_state["OwnerID"] = state["OwnerID"].get<std::string>();
    // new_state["UsableTimes"] = state["UsableTimes"].get<int>() - 1;

    Client client_etcd(grpc::CreateChannel(etcd_server_ip + ":" + etcd_server_port, grpc::InsecureChannelCredentials()));
    try
    {
        if (client_etcd.UpdateDataCapsuleState(dc_id, state))
        {
#ifdef DEBUG
            std::cout << "[UpdateDataCapsuleState] Update State Success!" << std::endl;
#endif
            return true;
        }
        else
        {
            std::cerr << "[UpdateDataCapsuleState] Failed to update data capsule state!" << std::endl;
            return false;
        }
    }
    catch (const std::runtime_error &e)
    {
        std::cerr << e.what() << std::endl;
        return false;
    }
}

/* APIs for Intergrated operations */

/* ================== 在这里加 ================== */

void printAccessArray(int *Access)
{
    for (int i = 0; Access[i] != 0; i++)
    {
        std::cout << Access[i] << " ";
    }
    std::cout << "0" << std::endl;
}

static std::string normalizeOutputScopeForConsumer(const std::string &scope)
{
    if (scope == "aggregate")
    {
        return "summary_view";
    }

    if (scope == "summary_view")
    {
        return "summary_view";
    }

    if (scope == "masked_record")
    {
        return "masked_record";
    }

    if (scope == "raw_evidence")
    {
        return "raw_record";
    }

    if (scope == "raw_record")
    {
        return "raw_record";
    }

    return "masked_record";
}

static std::string removeUtf8BomForConsumer(const std::string &s)
{
    if (s.size() >= 3 &&
        static_cast<unsigned char>(s[0]) == 0xEF &&
        static_cast<unsigned char>(s[1]) == 0xBB &&
        static_cast<unsigned char>(s[2]) == 0xBF)
    {
        return s.substr(3);
    }

    return s;
}

static std::vector<std::string> splitCsvLineForConsumer(const std::string &line)
{
    std::vector<std::string> result;
    std::string current;
    bool in_quotes = false;

    for (size_t i = 0; i < line.size(); ++i)
    {
        char c = line[i];

        if (c == '"')
        {
            if (in_quotes && i + 1 < line.size() && line[i + 1] == '"')
            {
                current.push_back('"');
                ++i;
            }
            else
            {
                in_quotes = !in_quotes;
            }
        }
        else if (c == ',' && !in_quotes)
        {
            result.push_back(current);
            current.clear();
        }
        else
        {
            current.push_back(c);
        }
    }

    result.push_back(current);
    return result;
}

static json parseSingleRecordCsvForConsumer(const std::string &plain_text)
{
    json parsed = json::object();

    std::string cleaned = removeUtf8BomForConsumer(plain_text);

    std::istringstream iss(cleaned);
    std::string header_line;
    std::string value_line;

    if (!std::getline(iss, header_line))
    {
        return parsed;
    }

    if (!std::getline(iss, value_line))
    {
        return parsed;
    }

    if (!header_line.empty() && header_line.back() == '\r')
    {
        header_line.pop_back();
    }

    if (!value_line.empty() && value_line.back() == '\r')
    {
        value_line.pop_back();
    }

    std::vector<std::string> headers = splitCsvLineForConsumer(header_line);
    std::vector<std::string> values = splitCsvLineForConsumer(value_line);

    for (size_t i = 0; i < headers.size(); ++i)
    {
        std::string key = removeUtf8BomForConsumer(headers[i]);
        std::string value = (i < values.size()) ? values[i] : "";
        parsed[key] = value;
    }

    return parsed;
}

static std::string valueOrEmptyForConsumer(const json &record, const std::string &key)
{
    if (!record.is_object() || !record.contains(key))
    {
        return "";
    }

    if (record[key].is_string())
    {
        return record[key].get<std::string>();
    }

    return record[key].dump();
}

static std::string lowerCopyForConsumer(const std::string &s)
{
    std::string out = s;
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return out;
}

static bool startsWithForConsumer(const std::string &s, const std::string &prefix)
{
    return s.rfind(prefix, 0) == 0;
}

// 这些字段来自实验数据集构造、调参、评估或参考标签，
// 不属于真实业务记录，也不应该返回给前端。
// 注意：这些字段可以用于离线实验和论文评估，但不能作为真实系统输出字段。
static bool isExperimentInternalFieldForConsumer(const std::string &key)
{
    std::string lower = lowerCopyForConsumer(key);

    // 1. 基础分级/认证参考标签和中间结果
    if (startsWithForConsumer(lower, "base_"))
        return true;

    if (startsWithForConsumer(lower, "ptfa"))
        return true;

    if (startsWithForConsumer(lower, "required_auth_"))
        return true;

    if (startsWithForConsumer(lower, "proof_mode"))
        return true;

    // 2. 访问策略/访问请求的实验 CSV 字段
    // 真实系统中访问请求来自前端 access_task_type / requested_output_scope，
    // 访问策略来自胶囊 metadata.access_policy，而不是从 CSV 明文字段读取。
    if (startsWithForConsumer(lower, "access_"))
        return true;

    // 3. 当前实验 CSV 中的统一 output_scope 字段。
    // 系统接入后已经拆分为 requested_output_scope / allowed_output_scope / final_output_scope，
    // 所以 CSV 原始 output_scope 不应该作为数据记录返回。
    if (lower == "output_scope")
        return true;

    // 4. 离线评估中的因子/证明分值字段
    if (lower == "a" ||
        lower == "iv" ||
        lower == "ha" ||
        lower == "rl_content" ||
        lower == "role_claim" ||
        lower == "relation_claim" ||
        lower == "qualification_claim" ||
        lower == "regulator_claim" ||
        lower == "court_claim")
    {
        return true;
    }

    // 5. 数据集划分和标签说明字段
    if (lower == "dataset_split" ||
        lower == "collision_severity_label" ||
        lower == "max_casualty_severity_label")
    {
        return true;
    }

    // 6. 兜底过滤常见实验字段后缀
    if (lower.find("_manual_label") != std::string::npos)
        return true;

    if (lower.find("_label_source") != std::string::npos)
        return true;

    if (lower.find("_label_reason") != std::string::npos)
        return true;

    if (lower.find("_pred_refined") != std::string::npos)
        return true;

    if (lower.find("_refined") != std::string::npos)
        return true;

    if (lower.find("_final") != std::string::npos)
        return true;

    if (lower.find("_reference_level") != std::string::npos)
        return true;

    return false;
}

static bool isSummaryKeepFieldForConsumer(const std::string &key)
{
    std::string lower = lowerCopyForConsumer(key);

    return lower == "collision_index" ||
           lower == "collision_year" ||
           lower == "collision_severity" ||
           lower == "number_of_vehicles" ||
           lower == "number_of_casualties" ||
           lower == "date" ||
           lower == "day_of_week" ||
           lower == "time" ||
           lower == "road_type" ||
           lower == "speed_limit" ||
           lower == "light_conditions" ||
           lower == "weather_conditions" ||
           lower == "road_surface_conditions" ||
           lower == "urban_or_rural_area";
}

static std::string csvEscapeValueForConsumer(const std::string &value)
{
    bool need_quote = false;

    for (char c : value)
    {
        if (c == ',' || c == '"' || c == '\n' || c == '\r')
        {
            need_quote = true;
            break;
        }
    }

    if (!need_quote)
    {
        return value;
    }

    std::string escaped = "\"";

    for (char c : value)
    {
        if (c == '"')
        {
            escaped += "\"\"";
        }
        else
        {
            escaped.push_back(c);
        }
    }

    escaped += "\"";
    return escaped;
}

static std::string joinCsvLineForConsumer(const std::vector<std::string> &values)
{
    std::string line;

    for (size_t i = 0; i < values.size(); ++i)
    {
        if (i > 0)
        {
            line += ",";
        }

        line += csvEscapeValueForConsumer(values[i]);
    }

    return line;
}

// raw_record 不再直接返回原始实验 CSV，
// 而是返回过滤掉实验标签字段后的“业务记录 CSV”。
static std::string buildFilteredBusinessCsvForConsumer(const std::string &plain_text)
{
    std::string cleaned = removeUtf8BomForConsumer(plain_text);

    std::istringstream iss(cleaned);
    std::string header_line;
    std::string value_line;

    if (!std::getline(iss, header_line))
    {
        return "";
    }

    if (!std::getline(iss, value_line))
    {
        return "";
    }

    if (!header_line.empty() && header_line.back() == '\r')
    {
        header_line.pop_back();
    }

    if (!value_line.empty() && value_line.back() == '\r')
    {
        value_line.pop_back();
    }

    std::vector<std::string> headers = splitCsvLineForConsumer(header_line);
    std::vector<std::string> values = splitCsvLineForConsumer(value_line);

    std::vector<std::string> filtered_headers;
    std::vector<std::string> filtered_values;

    for (size_t i = 0; i < headers.size(); ++i)
    {
        std::string key = removeUtf8BomForConsumer(headers[i]);

        if (isExperimentInternalFieldForConsumer(key))
        {
            continue;
        }

        filtered_headers.push_back(key);
        filtered_values.push_back(i < values.size() ? values[i] : "");
    }

    return joinCsvLineForConsumer(filtered_headers) + "\r\n" +
           joinCsvLineForConsumer(filtered_values) + "\r\n";
}

static json buildBusinessRecordJsonForConsumer(const json &record)
{
    json business_record = json::object();

    if (!record.is_object())
    {
        return business_record;
    }

    for (auto it = record.begin(); it != record.end(); ++it)
    {
        if (isExperimentInternalFieldForConsumer(it.key()))
        {
            continue;
        }

        business_record[it.key()] = it.value();
    }

    return business_record;
}

static void copyFieldIfExistsForConsumer(
    json &out,
    const json &record,
    const std::string &key)
{
    if (record.is_object() && record.contains(key))
    {
        out[key] = record[key];
    }
}

static void markSensitiveFieldIfExistsForConsumer(
    json &masked_fields,
    const json &record,
    const std::string &key,
    const std::string &reason)
{
    if (record.is_object() && record.contains(key))
    {
        json item;
        item["field"] = key;
        item["reason"] = reason;
        masked_fields.push_back(item);
    }
}

static std::string buildSummaryViewForConsumer(
    const std::string &plain_text,
    const json &access_decision,
    const json &metadata)
{
    json record = parseSingleRecordCsvForConsumer(plain_text);

    json output;
    output["output_scope"] = "summary_view";
    output["output_scope_name"] = "摘要视图";
    output["description"] = "Only low-risk summary fields are released by TEE. Internal experiment labels are filtered.";

    output["access_decision"] = access_decision;

    if (metadata.is_object() && metadata.contains("BaseDataLevel"))
    {
        output["base_data_level"] = metadata["BaseDataLevel"];
    }

    if (metadata.is_object() &&
        metadata.contains("classification") &&
        metadata["classification"].is_object() &&
        metadata["classification"].contains("base_score"))
    {
        output["base_score"] = metadata["classification"]["base_score"];
    }

    json summary = json::object();

    if (record.is_object())
    {
        for (auto it = record.begin(); it != record.end(); ++it)
        {
            if (isSummaryKeepFieldForConsumer(it.key()))
            {
                summary[it.key()] = it.value();
            }
        }
    }

    output["summary"] = summary;
    output["filtered_internal_fields"] = true;
    output["output_filter_version"] = "tee_controlled_output_v2";

    return output.dump(4);
}

static bool shouldMaskFieldForConsumer(const std::string &key)
{
    std::string lower = lowerCopyForConsumer(key);

    // 实验内部字段不应该被“脱敏后返回”，而是应该直接过滤。
    // 这里返回 true 只是兜底；真正过滤在 buildMaskedRecordForConsumer 里完成。
    if (isExperimentInternalFieldForConsumer(key))
        return true;

    // 身份类
    if (lower.find("did") != std::string::npos)
        return true;

    // 车辆可识别类
    if (lower.find("plate") != std::string::npos)
        return true;

    if (lower.find("vin") != std::string::npos)
        return true;

    // 保单与理赔类
    if (lower.find("policy") != std::string::npos)
        return true;

    if (lower.find("claim_amount") != std::string::npos)
        return true;

    // 精确位置类
    if (lower == "longitude" || lower == "latitude")
        return true;

    // 轨迹与原始证据类
    if (lower.find("trajectory") != std::string::npos)
        return true;

    if (lower.find("edr") != std::string::npos)
        return true;

    if (lower.find("video") != std::string::npos)
        return true;

    if (lower.find("radar") != std::string::npos)
        return true;

    // 责任与伤情类
    if (lower.find("liability") != std::string::npos)
        return true;

    if (lower.find("injury") != std::string::npos)
        return true;

    return false;
}

static std::string buildMaskedRecordForConsumer(
    const std::string &plain_text,
    const json &access_decision,
    const json &metadata)
{
    json record = parseSingleRecordCsvForConsumer(plain_text);

    // masked_record 不再返回“全字段 + 大量 MASKED”。
    // 它返回的是“脱敏后的业务可读记录”：
    // 1. 保留事故摘要字段；
    // 2. 保留业务处理有价值的等级/摘要字段；
    // 3. 精确身份、精确位置、哈希标识、原始证据字段不直接展示；
    // 4. 实验标签字段完全过滤。
    json masked_record = json::object();
    json masked_fields = json::array();
    json filtered_internal_fields = json::array();

    if (record.is_object())
    {
        // 统计被过滤的实验内部字段，方便调试和审计。
        for (auto it = record.begin(); it != record.end(); ++it)
        {
            if (isExperimentInternalFieldForConsumer(it.key()))
            {
                filtered_internal_fields.push_back(it.key());
            }
        }

        // -------------------------
        // 1. 事故基础摘要字段
        // -------------------------
        copyFieldIfExistsForConsumer(masked_record, record, "collision_index");
        copyFieldIfExistsForConsumer(masked_record, record, "collision_year");
        copyFieldIfExistsForConsumer(masked_record, record, "collision_severity");
        copyFieldIfExistsForConsumer(masked_record, record, "number_of_vehicles");
        copyFieldIfExistsForConsumer(masked_record, record, "number_of_casualties");
        copyFieldIfExistsForConsumer(masked_record, record, "date");
        copyFieldIfExistsForConsumer(masked_record, record, "day_of_week");
        copyFieldIfExistsForConsumer(masked_record, record, "time");

        // -------------------------
        // 2. 道路与环境字段
        // -------------------------
        copyFieldIfExistsForConsumer(masked_record, record, "road_type");
        copyFieldIfExistsForConsumer(masked_record, record, "speed_limit");
        copyFieldIfExistsForConsumer(masked_record, record, "light_conditions");
        copyFieldIfExistsForConsumer(masked_record, record, "weather_conditions");
        copyFieldIfExistsForConsumer(masked_record, record, "road_surface_conditions");
        copyFieldIfExistsForConsumer(masked_record, record, "urban_or_rural_area");

        // -------------------------
        // 3. 聚合后的车辆/伤亡字段
        // -------------------------
        copyFieldIfExistsForConsumer(masked_record, record, "vehicle_count_from_vehicle_table");
        copyFieldIfExistsForConsumer(masked_record, record, "unique_vehicle_type_count");
        copyFieldIfExistsForConsumer(masked_record, record, "casualty_count_from_casualty_table");
        copyFieldIfExistsForConsumer(masked_record, record, "max_casualty_severity");
        copyFieldIfExistsForConsumer(masked_record, record, "unique_casualty_type_count");

        // 年龄字段有一定识别风险，这里不直接展示精确年龄。
        markSensitiveFieldIfExistsForConsumer(
            masked_fields, record, "min_age_of_driver",
            "driver age is not released in masked_record");
        markSensitiveFieldIfExistsForConsumer(
            masked_fields, record, "max_age_of_driver",
            "driver age is not released in masked_record");
        markSensitiveFieldIfExistsForConsumer(
            masked_fields, record, "min_age_of_casualty",
            "casualty age is not released in masked_record");
        markSensitiveFieldIfExistsForConsumer(
            masked_fields, record, "max_age_of_casualty",
            "casualty age is not released in masked_record");

        // -------------------------
        // 4. 内容侧业务摘要字段
        // 这些不是具体身份或原始证据，而是内容粒度/等级描述。
        // 对理赔审核、维修评估、事故复核等任务更有用。
        // -------------------------
        copyFieldIfExistsForConsumer(masked_record, record, "content_driver_identity_level");
        copyFieldIfExistsForConsumer(masked_record, record, "content_vehicle_identity_level");
        copyFieldIfExistsForConsumer(masked_record, record, "content_policy_info_level");
        copyFieldIfExistsForConsumer(masked_record, record, "content_location_granularity");
        copyFieldIfExistsForConsumer(masked_record, record, "content_trajectory_granularity");
        copyFieldIfExistsForConsumer(masked_record, record, "content_edr_data_level");
        copyFieldIfExistsForConsumer(masked_record, record, "content_video_data_level");
        copyFieldIfExistsForConsumer(masked_record, record, "content_radar_data_level");
        copyFieldIfExistsForConsumer(masked_record, record, "content_injury_info_level");
        copyFieldIfExistsForConsumer(masked_record, record, "content_liability_info_level");
        copyFieldIfExistsForConsumer(masked_record, record, "content_claim_amount_level");

        // 理赔金额只展示区间，不展示精确金额。
        copyFieldIfExistsForConsumer(masked_record, record, "content_claim_amount_range");

        // -------------------------
        // 5. 明确记录被 TEE 屏蔽的敏感字段
        // 这些字段不放进 masked_record 表格，只放进 masked_fields 列表。
        // -------------------------
        markSensitiveFieldIfExistsForConsumer(
            masked_fields, record, "longitude",
            "precise longitude is hidden in masked_record");
        markSensitiveFieldIfExistsForConsumer(
            masked_fields, record, "latitude",
            "precise latitude is hidden in masked_record");

        markSensitiveFieldIfExistsForConsumer(
            masked_fields, record, "content_driver_did",
            "driver DID is hidden in masked_record");
        markSensitiveFieldIfExistsForConsumer(
            masked_fields, record, "content_vehicle_did",
            "vehicle DID is hidden in masked_record");
        markSensitiveFieldIfExistsForConsumer(
            masked_fields, record, "content_plate_hash",
            "plate hash is hidden in masked_record");
        markSensitiveFieldIfExistsForConsumer(
            masked_fields, record, "content_vin_hash",
            "VIN hash is hidden in masked_record");
        markSensitiveFieldIfExistsForConsumer(
            masked_fields, record, "content_policy_id_hash",
            "policy id hash is hidden in masked_record");

        // content_has_* 属于内容存在性标记，主要用于分级计算，不直接作为业务记录展示。
        for (auto it = record.begin(); it != record.end(); ++it)
        {
            std::string lower = lowerCopyForConsumer(it.key());

            if (startsWithForConsumer(lower, "content_has_"))
            {
                markSensitiveFieldIfExistsForConsumer(
                    masked_fields, record, it.key(),
                    "content existence flag is used for classification and hidden in masked_record");
            }
        }
    }

    json output;
    output["output_scope"] = "masked_record";
    output["output_scope_name"] = "脱敏记录";
    output["description"] =
        "A readable business record is released with sensitive identity, precise location, raw evidence and internal experiment fields removed or hidden by TEE.";
    output["access_decision"] = access_decision;

    if (metadata.is_object() && metadata.contains("BaseDataLevel"))
    {
        output["base_data_level"] = metadata["BaseDataLevel"];
    }

    if (metadata.is_object() &&
        metadata.contains("classification") &&
        metadata["classification"].is_object() &&
        metadata["classification"].contains("base_score"))
    {
        output["base_score"] = metadata["classification"]["base_score"];
    }

    output["masked_record"] = masked_record;
    output["masked_fields"] = masked_fields;
    output["filtered_internal_fields"] = filtered_internal_fields;
    output["output_filter_version"] = "tee_controlled_output_v3_readable_masked_record";

    return output.dump(4);
}

static std::string buildRawRecordForConsumer(
    const std::string &plain_text,
    const json &access_decision,
    const json &metadata)
{
    json record = parseSingleRecordCsvForConsumer(plain_text);
    json business_record = buildBusinessRecordJsonForConsumer(record);

    json filtered_internal_fields = json::array();

    if (record.is_object())
    {
        for (auto it = record.begin(); it != record.end(); ++it)
        {
            if (isExperimentInternalFieldForConsumer(it.key()))
            {
                filtered_internal_fields.push_back(it.key());
            }
        }
    }

    json output;
    output["output_scope"] = "raw_record";
    output["output_scope_name"] = "原始记录";
    output["description"] = "Full business record is released because final_output_scope is raw_record. Internal experiment labels are filtered.";
    output["access_decision"] = access_decision;

    if (metadata.is_object() && metadata.contains("BaseDataLevel"))
    {
        output["base_data_level"] = metadata["BaseDataLevel"];
    }

    if (metadata.is_object() &&
        metadata.contains("classification") &&
        metadata["classification"].is_object() &&
        metadata["classification"].contains("base_score"))
    {
        output["base_score"] = metadata["classification"]["base_score"];
    }

    // 给前端表格展示用
    output["raw_record"] = business_record;

    // 给调试或下载用：过滤掉实验标签后的业务 CSV
    output["raw_record_csv"] = buildFilteredBusinessCsvForConsumer(plain_text);

    output["filtered_internal_fields"] = filtered_internal_fields;
    output["output_filter_version"] = "tee_controlled_output_v2";

    return output.dump(4);
}

static std::string buildTEEControlledOutputForConsumer(
    const std::string &plain_text,
    const std::string &final_output_scope_input,
    const json &access_decision,
    const json &metadata)
{
    std::string final_output_scope =
        normalizeOutputScopeForConsumer(final_output_scope_input);

    if (final_output_scope == "summary_view")
    {
        return buildSummaryViewForConsumer(plain_text, access_decision, metadata);
    }

    if (final_output_scope == "masked_record")
    {
        return buildMaskedRecordForConsumer(plain_text, access_decision, metadata);
    }

    if (final_output_scope == "raw_record")
    {
        return buildRawRecordForConsumer(plain_text, access_decision, metadata);
    }

    return buildMaskedRecordForConsumer(plain_text, access_decision, metadata);
}

static bool isValidDidFormat(const std::string& did)//DID 格式检查函数
{
    if (did.empty()) {
        return false;
    }

    // 必须以 did: 开头
    if (did.rfind("did:", 0) != 0) {
        return false;
    }

    // 至少要像 did:example:testuser
    size_t second_colon = did.find(':', 4);
    if (second_colon == std::string::npos) {
        return false;
    }

    // 第二个冒号后面还要有内容
    if (second_colon == did.size() - 1) {
        return false;
    }

    return true;
}
static json buildMockDidDocument(const std::string& did)//构造 mock DID Document
{
    json did_doc = {
        {"id", did},
        {"authentication", json::array({
            did + "#key-1"
        })},
        {"verificationMethod", json::array({
            {
                {"id", did + "#key-1"},
                {"type", "Ed25519VerificationKey2020"},
                {"controller", did},
                {"publicKeyMultibase", "zMockPublicKey123456789"}
            }
        })}
    };

    return did_doc;
}
static bool verifyMockDidDocument(const json& did_doc, const std::string& expected_did)//验证 DID Document 结构
{
    // 1. 必须有 id
    if (!did_doc.contains("id") || !did_doc["id"].is_string()) {
        std::cout << "[VERIFY_DID] DID Document 缺少 id" << std::endl;
        return false;
    }

    // 2. id 必须一致
    if (did_doc["id"].get<std::string>() != expected_did) {
        std::cout << "[VERIFY_DID] DID Document id 与请求 DID 不一致" << std::endl;
        return false;
    }

    // 3. 必须有 authentication
    if (!did_doc.contains("authentication") ||
        !did_doc["authentication"].is_array() ||
        did_doc["authentication"].empty()) {
        std::cout << "[VERIFY_DID] DID Document 缺少 authentication" << std::endl;
        return false;
    }

    // 4. 必须有 verificationMethod
    if (!did_doc.contains("verificationMethod") ||
        !did_doc["verificationMethod"].is_array() ||
        did_doc["verificationMethod"].empty()) {
        std::cout << "[VERIFY_DID] DID Document 缺少 verificationMethod" << std::endl;
        return false;
    }

    // 5. authentication 中引用的方法，必须能在 verificationMethod 中找到
    std::string auth_ref = did_doc["authentication"][0].get<std::string>();
    bool found = false;

    for (const auto& vm : did_doc["verificationMethod"]) {
        if (vm.contains("id") &&
            vm["id"].is_string() &&
            vm["id"].get<std::string>() == auth_ref) {
            found = true;
            break;
        }
    }

    if (!found) {
        std::cout << "[VERIFY_DID] authentication 引用的方法未在 verificationMethod 中找到" << std::endl;
        return false;
    }

    std::cout << "[VERIFY_DID] DID Document 验证通过" << std::endl;
    return true;
}

static bool validateReleaseToken(//检查顺序：token 非空；JSON 可解析；granted；dc_id；requester_did；owner_id；issued_by；issued_at / expires_at；时间窗口校验通过
    const std::string& token_str,
    const UnlockContext& ctx,
    std::string& reason)
{
    if (token_str.empty())
    {
        reason = "release token is empty";
        return false;
    }

    json token_json;
    try
    {
        token_json = json::parse(token_str);
    }
    catch (const std::exception& e)
    {
        reason = std::string("release token is not valid json: ") + e.what();
        return false;
    }

    if (!token_json.contains("granted") || !token_json["granted"].is_boolean())
    {
        reason = "release token missing valid granted field";
        return false;
    }

    if (!token_json["granted"].get<bool>())
    {
        reason = "release token granted=false";
        return false;
    }

    if (!token_json.contains("dc_id") || !token_json["dc_id"].is_string())
    {
        reason = "release token missing valid dc_id";
        return false;
    }

    if (token_json["dc_id"].get<std::string>() != ctx.dc_id)
    {
        reason = "release token dc_id mismatch";
        return false;
    }

    if (!token_json.contains("requester_did") || !token_json["requester_did"].is_string())
    {
        reason = "release token missing valid requester_did";
        return false;
    }

    if (token_json["requester_did"].get<std::string>() != ctx.requester_did)
    {
        reason = "release token requester_did mismatch";
        return false;
    }

    if (!token_json.contains("owner_id") || !token_json["owner_id"].is_string())
    {
        reason = "release token missing valid owner_id";
        return false;
    }

    if (token_json["owner_id"].get<std::string>() != ctx.owner_id)
    {
        reason = "release token owner_id mismatch";
        return false;
    }

    if (!token_json.contains("issued_by") || !token_json["issued_by"].is_string())
    {
        reason = "release token missing valid issued_by";
        return false;
    }

    if (!token_json.contains("issued_at") || !token_json["issued_at"].is_number_integer())
    {
        reason = "release token missing valid issued_at";
        return false;
    }

    if (!token_json.contains("expires_at") || !token_json["expires_at"].is_number_integer())
    {
        reason = "release token missing valid expires_at";
        return false;
    }

    long long issued_at = token_json["issued_at"].get<long long>();
    long long expires_at = token_json["expires_at"].get<long long>();
    long long now_ts = static_cast<long long>(std::time(nullptr));

    if (expires_at < issued_at)
    {
        reason = "release token expires_at earlier than issued_at";
        return false;
    }

    if (now_ts < issued_at)
    {
        reason = "release token is not yet valid";
        return false;
    }

    if (now_ts > expires_at)
    {
        reason = "release token has expired";
        return false;
    }

    reason = "release token validation passed";
    return true;
}


/* ============================================== */

bool consumeDataCapsule(const std::string &user_id_input, // TODO
                        const std::string &requester_did_input,   // 新增这
                         const std::string &signature_input,
                        const std::string &timestamp_input,
                        const std::string &nonce_input,
                        const std::string &operation_input,
                        const std::string &dc_id_input,
                        const std::string &dc_password_input,
                        const json &access_policy,
                        std::string &compute_result,
                        json *timings_output,
                        const std::string &cloud_server_ip,
                        const std::string &cloud_server_port,
                        const std::string &ca_server_ip,
                        const std::string &ca_server_port,
                        const std::string &etcd_server_ip,
                        const std::string &etcd_server_port)
{                      
 
    compute_result = "";
    json phase7_timings = json::object();
    phase7_timings["timings_schema_version"] = "phase7_bc_v1";

    // ------------------------------------------------------------------------------------------------------------------
    // Verify Availability
    // 1.verify the <password> (compare to the input password_input) -> to check if the dc is available for the user
    // 2.verify the dc's <state> -> to check if the dc is still valid
    // 3.verify the <access policy> -> to check if the user uses the dc in a valid way
    // ------------------------------------------------------------------------------------------------------------------
    Verifier verifier(user_id_input, dc_id_input, dc_password_input);
#ifdef DEBUG
    std::cout << "[consumeDataCapsule] User ID: " << user_id_input << ", DC ID: " << dc_id_input << ", DC Password: " << dc_password_input << std::endl;
    std::cout << "[consumeDataCapsule] Requester DID: " << requester_did_input << std::endl;//新加
    std::cout << "[consumeDataCapsule] Signature: " << signature_input << std::endl;
    std::cout << "[consumeDataCapsule] Timestamp: " << timestamp_input << std::endl;
    std::cout << "[consumeDataCapsule] Nonce: " << nonce_input << std::endl;
    std::cout << "[consumeDataCapsule] Operation: " << operation_input << std::endl;
#endif
    // get the dc's <encrypted_password, program policy> from cloud storage
    std::string encrypted_password;
    json program_policy; // dc's policy
    if (!getEncryptedDataCapsulePasswordProgramPolicy(dc_id_input, cloud_server_ip, cloud_server_port, encrypted_password, program_policy))
    {
        std::cerr << "[consumeDataCapsule] Failed to get encrypted data capsule password!" << std::endl;
        return false;
    }



#ifdef DEBUG
    std::cout << "[consumeDataCapsule] Data Capsule Key Info: " << dc_key_info << std::endl;
#endif



    // verify the access policy
    if (!verifier.verifyDataCapsuleProgramPolicy(program_policy, access_policy))
    {
        std::cerr << "[consumeDataCapsule] Access Policy is not satisfied!" << std::endl;
        return false;
    }
    std::cout << "[consumeDataCapsule] Access Policy is satisfied!" << std::endl;

    // Availability Verification passed
    // get the <whole data capsule> from cloud storage
    json dc;
    if (!getDataCapsule(dc_id_input, cloud_server_ip, cloud_server_port, dc))
    {
        std::cerr << "[consumeDataCapsule] Failed to get data capsule!" << std::endl;
        return false;
    }
    std::cout << "[consumeDataCapsule] Data Capsule Retrieved Successfully!" << std::endl;

    // ---------------------------------------------------------------------------------------------------------------------
    // Verify data capsule's Signature
    // ---------------------------------------------------------------------------------------------------------------------
    std::string producer_signature_public_key;
    std::string tee_id = dc["MetaData"]["PTEEID"].get<std::string>();
    // get the dc Producer's <Public Key> from the CertificateAuthority
    if (!getProducerSignaturePublicKey(tee_id, ca_server_ip, ca_server_port, producer_signature_public_key))
    {
        std::cerr << "[consumeDataCapsule] Failed to get producer signature public key!" << std::endl;
        return false;
    }
    std::cout << "[consumeDataCapsule] Producer Signature Public Key: " << producer_signature_public_key << std::endl;
    verifier.setProducerSignaturePublicKey(producer_signature_public_key);

    // verify the dc's signature
    if (!verifier.verifyDataCapsuleSignature(dc))
    {
        std::cerr << "[consumeDataCapsule] Data capsule signature is invalid!" << std::endl;
        return false;
    }
    std::cout << "[consumeDataCapsule] Data Capsule Signature Verified Successfully!" << std::endl;


        // ------------------------------------------------------------------------------------------------------------------
    // Read new workflow-driven metadata (Phase 1: only read and print, do not change execution path yet)
    // ------------------------------------------------------------------------------------------------------------------
    std::cout << "\n========== [TEST][Consumer] New MetaData Fields ==========" << std::endl;

    if (dc.contains("MetaData"))
    {
        json meta = dc["MetaData"];

        if (meta.contains("OwnerDID"))
            std::cout << "OwnerDID: " << meta["OwnerDID"] << std::endl;
        else
            std::cout << "OwnerDID: <missing>" << std::endl;

        if (meta.contains("DataLevel"))
            std::cout << "DataLevel: " << meta["DataLevel"] << std::endl;
        else
            std::cout << "DataLevel: <missing>" << std::endl;

        if (meta.contains("ProofMode"))
            std::cout << "ProofMode: " << meta["ProofMode"] << std::endl;
        else
            std::cout << "ProofMode: <missing>" << std::endl;
//
        if (meta.contains("BaseDataLevel"))
            std::cout << "BaseDataLevel: " << meta["BaseDataLevel"] << std::endl;
        else
            std::cout << "BaseDataLevel: <missing>" << std::endl;

        if (meta.contains("classification"))
            std::cout << "classification: " << meta["classification"].dump(2) << std::endl;
        else
            std::cout << "classification: <missing>" << std::endl;

        if (meta.contains("access_policy"))
            std::cout << "access_policy: " << meta["access_policy"].dump(2) << std::endl;
        else
            std::cout << "access_policy: <missing>" << std::endl;

        if (meta.contains("output_scope_policy"))
            std::cout << "output_scope_policy: " << meta["output_scope_policy"].dump(2) << std::endl;
        else
            std::cout << "output_scope_policy: <missing>" << std::endl;

        if (meta.contains("ptfa_policy"))
            std::cout << "ptfa_policy: " << meta["ptfa_policy"].dump(2) << std::endl;
        else
            std::cout << "ptfa_policy: <missing>" << std::endl;
//
        if (meta.contains("SymmetricEncryption") && meta["SymmetricEncryption"].contains("KeyReleaseMode"))
            std::cout << "KeyReleaseMode: " << meta["SymmetricEncryption"]["KeyReleaseMode"] << std::endl;
        else
            std::cout << "KeyReleaseMode: <missing>" << std::endl;

        if (meta.contains("AuthConfig"))
            std::cout << "AuthConfig: " << meta["AuthConfig"].dump(2) << std::endl;
        else
            std::cout << "AuthConfig: <missing>" << std::endl;

        if (meta.contains("Workflow"))
            std::cout << "Workflow: " << meta["Workflow"].dump(2) << std::endl;
        else
            std::cout << "Workflow: <missing>" << std::endl;
    }
    else
    {
        std::cout << "MetaData: <missing>" << std::endl;
    }

    std::cout << "==========================================================\n" << std::endl;

    // ------------------------------------------------------------------------------------------------------------------
    // Phase 2: execute workflow in a minimal way (only parse and print steps, do not change old ABE path yet)
    // ------------------------------------------------------------------------------------------------------------------
    // bool workflow_unlock_granted = false;

    DidVerifyContext did_ctx;
    did_ctx.requester_did = requester_did_input;
    did_ctx.dc_id = dc_id_input;
    did_ctx.signature = signature_input;
    did_ctx.timestamp = timestamp_input;
    did_ctx.nonce = nonce_input;
    did_ctx.operation = operation_input;

    if (dc.contains("MetaData") &&
        dc["MetaData"].contains("AuthConfig"))
    {
        did_ctx.auth_config = dc["MetaData"]["AuthConfig"];
    }
    else
    {
        did_ctx.auth_config = json::object();
    }

    if (did_ctx.auth_config.contains("DIDRequired") &&
        did_ctx.auth_config["DIDRequired"].is_boolean())
    {
        did_ctx.did_required = did_ctx.auth_config["DIDRequired"].get<bool>();
    }
    else
    {
        did_ctx.did_required = false;
    }

    // 这里从 mock 改成 registry，更符合当前真实 DID 验签目标
    did_ctx.did_doc_source = "registry";
    did_ctx.require_live_resolve = false;

    if (did_ctx.auth_config.contains("DidDocSource") &&
        did_ctx.auth_config["DidDocSource"].is_string())
    {
        did_ctx.did_doc_source = did_ctx.auth_config["DidDocSource"].get<std::string>();
    }

    if (did_ctx.auth_config.contains("RequireLiveResolve") &&
        did_ctx.auth_config["RequireLiveResolve"].is_boolean())
    {
        did_ctx.require_live_resolve = did_ctx.auth_config["RequireLiveResolve"].get<bool>();
    }

    std::cout << "[consumeDataCapsule] did_ctx.requester_did = "
            << did_ctx.requester_did << std::endl;
    std::cout << "[consumeDataCapsule] did_ctx.dc_id = "
            << did_ctx.dc_id << std::endl;
    std::cout << "[consumeDataCapsule] did_ctx.signature = "
            << did_ctx.signature << std::endl;
    std::cout << "[consumeDataCapsule] did_ctx.timestamp = "
            << did_ctx.timestamp << std::endl;
    std::cout << "[consumeDataCapsule] did_ctx.nonce = "
            << did_ctx.nonce << std::endl;
    std::cout << "[consumeDataCapsule] did_ctx.operation = "
            << did_ctx.operation << std::endl;
    std::cout << "[consumeDataCapsule] did_ctx.did_required = "
            << did_ctx.did_required << std::endl;
    std::cout << "[consumeDataCapsule] did_ctx.did_doc_source = "
            << did_ctx.did_doc_source << std::endl;
    std::cout << "[consumeDataCapsule] did_ctx.require_live_resolve = "
            << did_ctx.require_live_resolve << std::endl;



    StateCheckContext state_check_ctx;
    state_check_ctx.dc_id = dc_id_input;
    state_check_ctx.etcd_server_ip = etcd_server_ip;
    state_check_ctx.etcd_server_port = etcd_server_port;
    StateCheckResult state_check_result;


    UnlockDecision unlock_decision;
    UnlockContext unlock_ctx;
    KeyReleaseResult key_release_result;
    std::string auth_mode = "";
    if (dc.contains("MetaData") &&
        dc["MetaData"].contains("AuthConfig") &&
        dc["MetaData"]["AuthConfig"].contains("AuthMode"))
    {
        auth_mode = dc["MetaData"]["AuthConfig"]["AuthMode"].get<std::string>();
    }
    unlock_ctx.dc_id = dc_id_input;
    unlock_ctx.user_id = user_id_input;
    unlock_ctx.requester_did = requester_did_input;
    unlock_ctx.auth_mode = auth_mode;

    unlock_ctx.owner_id = "";
    std::string owner_id_source = "unknown";

    // 优先从胶囊元数据取
    if (dc.contains("MetaData") &&
        dc["MetaData"].contains("OwnerDID") &&
        dc["MetaData"]["OwnerDID"].is_string())
    {
        unlock_ctx.owner_id = dc["MetaData"]["OwnerDID"].get<std::string>();
        owner_id_source = "capsule_metadata";
    }

    // 如果胶囊里没有，再从状态里补
    if (unlock_ctx.owner_id.empty())
    {
        json owner_state_for_unlock;
        if (getDataCapsuleState(dc_id_input, etcd_server_ip, etcd_server_port, owner_state_for_unlock))
        {
            if (owner_state_for_unlock.contains("OwnerDID") &&
                owner_state_for_unlock["OwnerDID"].is_string())
            {
                unlock_ctx.owner_id = owner_state_for_unlock["OwnerDID"].get<std::string>();
                owner_id_source = "state_store";
            }
        }
    }

    std::cout << "[consumeDataCapsule] unlock_ctx.owner_id = "
            << unlock_ctx.owner_id << std::endl;
    std::cout << "[consumeDataCapsule] owner_id_source = "
            << owner_id_source << std::endl;
    // if (dc.contains("MetaData") && dc["MetaData"].contains("OwnerID"))
    // {
    //     unlock_ctx.owner_id = dc["MetaData"]["OwnerID"].get<std::string>();
    // }
    // else
    // {
    //     unlock_ctx.owner_id = "";
    // }

    if (dc.contains("MetaData") && dc["MetaData"].contains("AuthConfig"))
    {
        unlock_ctx.auth_config = dc["MetaData"]["AuthConfig"];
    }
    else
    {
        unlock_ctx.auth_config = json::object();
    }

    if (dc.contains("MetaData"))
    {
        unlock_ctx.capsule_metadata = dc["MetaData"];
    }
    else
    {
        unlock_ctx.capsule_metadata = json::object();
    }

    // WorkflowResult workflow_result;

    // if (auth_mode == "workflow_driven")
    // {
    //     std::cout << "[consumeDataCapsule] Workflow-driven auth mode detected." << std::endl;

    //     WorkflowContext workflow_ctx;
    //     workflow_ctx.auth_mode = auth_mode;
    //     workflow_ctx.did_ctx = did_ctx;
    //     workflow_ctx.state_check_ctx = state_check_ctx;
    //     workflow_ctx.unlock_ctx = unlock_ctx;

    //     if (dc.contains("MetaData") &&
    //         dc["MetaData"].contains("Workflow") &&
    //         dc["MetaData"]["Workflow"].is_array())
    //     {
    //         workflow_ctx.workflow = dc["MetaData"]["Workflow"];
    //     }
    //     else
    //     {
    //         workflow_ctx.workflow = json::array();
    //     }

    //     workflow_result = executeWorkflow(workflow_ctx);

    //     std::cout << "[consumeDataCapsule] [WORKFLOW] final passed = "
    //             << workflow_result.passed << std::endl;
    //     std::cout << "[consumeDataCapsule] [WORKFLOW] final reason = "
    //             << workflow_result.reason << std::endl;
    //     std::cout << "[consumeDataCapsule] [WORKFLOW] final unlock granted = "
    //             << workflow_result.unlock_decision.granted << std::endl;
    //     std::cout << "[consumeDataCapsule] [WORKFLOW] final unlock token = "
    //             << workflow_result.unlock_decision.token << std::endl;
    // }
    // else
    // {
    //     std::cout << "[consumeDataCapsule] AuthMode is not workflow_driven, current value: "
    //             << auth_mode << std::endl;
    // }

    // PostWorkflowUpdateContext post_update_ctx;
    // post_update_ctx.dc_id = dc_id_input;
    // post_update_ctx.etcd_server_ip = etcd_server_ip;
    // post_update_ctx.etcd_server_port = etcd_server_port;

    // PostWorkflowUpdateResult post_update_result;
    // if (auth_mode == "workflow_driven")
    // {
    //     if (!workflow_result.passed)
    //     {
    //         std::cerr << "[consumeDataCapsule] Workflow execution failed: "
    //                 << workflow_result.reason << std::endl;
    //         return false;
    //     }

    //     // 1. 先校验 UNLOCK 阶段生成的 release token
    //     std::string token_validation_reason;
    //     if (!validateReleaseToken(
    //             workflow_result.unlock_decision.token,
    //             unlock_ctx,
    //             token_validation_reason))
    //     {
    //         std::cerr << "[consumeDataCapsule] Release token validation failed: "
    //                 << token_validation_reason << std::endl;
    //         return false;
    //     }

    //     std::cout << "[consumeDataCapsule] Release token validation passed: "
    //             << token_validation_reason << std::endl;

    //     // 2. 再进入 TEE key release 阶段
    //     KeyReleaseContext key_release_ctx;
    //     key_release_ctx.dc_id = dc_id_input;
    //     key_release_ctx.requester_did = requester_did_input;
    //     key_release_ctx.owner_id = unlock_ctx.owner_id;
    //     key_release_ctx.release_token = workflow_result.unlock_decision.token;
    //     key_release_ctx.capsule_metadata = unlock_ctx.capsule_metadata;
    //     key_release_ctx.data_capsule = dc;

    //     key_release_result = releaseDataKeyInTEE(key_release_ctx);

    //     std::cout << "[consumeDataCapsule] [KEY_RELEASE_TEE] final passed = "
    //             << key_release_result.passed << std::endl;
    //     std::cout << "[consumeDataCapsule] [KEY_RELEASE_TEE] final reason = "
    //             << key_release_result.reason << std::endl;

    //     if (!key_release_result.passed)
    //     {
    //         std::cerr << "[consumeDataCapsule] Key release failed: "
    //                 << key_release_result.reason << std::endl;
    //         return false;
    //     }

    //     std::cout << "[consumeDataCapsule] Workflow + TEE key release closed-loop passed." << std::endl;

    //     // 3. 用 released_key 真正解密 Data（替代旧 ABE 路径）
    //     std::string released_key = key_release_result.released_key;

    //     std::cout << "[consumeDataCapsule] [TEE_DECRYPT] released_key = "
    //             << released_key << std::endl;

    //     Executor executor(released_key);

    //     std::string plain_text;
    //     EncryptAlgType crypto_alg = dc["MetaData"]["SymmetricEncryption"]["CryptoAlg"];

    //     switch (crypto_alg)
    //     {
    //     case EncryptAlgType::Encrypt_AES256_CBC:
    //     {
    //         std::string iv = base64Decode(
    //             dc["MetaData"]["SymmetricEncryption"]["AESIV_data"].get<std::string>());

    //         if (!executor.decryptDataCapsuleDataAES(dc, iv, plain_text))
    //         {
    //             std::cerr << "[consumeDataCapsule] Failed to decrypt data with released key!"
    //                     << std::endl;
    //             return false;
    //         }
    //         break;
    //     }
    //     default:
    //     {
    //         std::cerr << "[consumeDataCapsule] Unsupported Crypto Algorithm: "
    //                 << dc["MetaData"]["SymmetricEncryption"]["CryptoAlg"] << "!"
    //                 << std::endl;
    //         return false;
    //     }
    //     }
PostWorkflowUpdateContext post_update_ctx;
post_update_ctx.dc_id = dc_id_input;
post_update_ctx.etcd_server_ip = etcd_server_ip;
post_update_ctx.etcd_server_port = etcd_server_port;

PostWorkflowUpdateResult post_update_result;
std::string released_key;

if (auth_mode == "workflow_driven")
{
    std::cout << "[consumeDataCapsule] Workflow-driven auth mode detected." << std::endl;

    TEEWorkflowContext tee_ctx;
    tee_ctx.dc_id = dc_id_input;
    tee_ctx.requester_did = requester_did_input;
    tee_ctx.owner_did = unlock_ctx.owner_id;

    tee_ctx.signature = signature_input;
    tee_ctx.timestamp = timestamp_input;
    tee_ctx.nonce = nonce_input;
    tee_ctx.operation = operation_input;

    tee_ctx.capsule = dc;
    tee_ctx.metadata = dc.contains("MetaData") ? dc["MetaData"] : json::object();

    tee_ctx.access_request = json::object();

    if (access_policy.contains("access_task_type") &&
        access_policy["access_task_type"].is_string())
    {
        tee_ctx.access_request["access_task_type"] =
            access_policy["access_task_type"].get<std::string>();
    }
    else
    {
        // 当前前端还没有选择访问任务时，先默认理赔审核
        tee_ctx.access_request["access_task_type"] = "claim_review";
    }

    if (access_policy.contains("requested_output_scope") &&
        access_policy["requested_output_scope"].is_string())
    {
        tee_ctx.access_request["requested_output_scope"] =
            access_policy["requested_output_scope"].get<std::string>();
    }
    else
    {
        // 当前前端还没有选择输出范围时，先默认脱敏记录
        tee_ctx.access_request["requested_output_scope"] = "masked_record";
    }

    std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] access_request = "
              << tee_ctx.access_request.dump(2) << std::endl;

    // ---------------- Mock ZKP 请求材料 ----------------
    // 这些字段来自 Gateway 组装后的 user_request。
    // 第一版是 mock proof，不是真实 Circom/Noir proof。
    if (access_policy.contains("zkp_public_input") &&
        access_policy["zkp_public_input"].is_object())
    {
        tee_ctx.zkp_public_input = access_policy["zkp_public_input"];
    }
    else
    {
        tee_ctx.zkp_public_input = json::object();
    }

    if (access_policy.contains("zkp_proof") &&
        access_policy["zkp_proof"].is_object())
    {
        tee_ctx.zkp_proof = access_policy["zkp_proof"];
    }
    else
    {
        tee_ctx.zkp_proof = json::object();
    }

    std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] zkp_public_input = "
              << tee_ctx.zkp_public_input.dump(2) << std::endl;

    std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] zkp_proof = "
              << tee_ctx.zkp_proof.dump(2) << std::endl;

    tee_ctx.auth_config =
        (dc.contains("MetaData") && dc["MetaData"].contains("AuthConfig"))
            ? dc["MetaData"]["AuthConfig"]
            : json::object();
    tee_ctx.workflow =
        (dc.contains("MetaData") && dc["MetaData"].contains("Workflow") && dc["MetaData"]["Workflow"].is_array())
            ? dc["MetaData"]["Workflow"]
            : json::array();


    std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] workflow = "
          << tee_ctx.workflow.dump(2) << std::endl;

    if (tee_ctx.metadata.contains("classification"))
    {
        std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] classification = "
                  << tee_ctx.metadata["classification"].dump(2) << std::endl;
    }
    else
    {
        std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] classification NOT FOUND"
                  << std::endl;
    }

    if (tee_ctx.metadata.contains("BaseDataLevel"))
    {
        std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] BaseDataLevel = "
                  << tee_ctx.metadata["BaseDataLevel"] << std::endl;
    }
    else
    {
        std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] BaseDataLevel NOT FOUND"
                  << std::endl;
    }

    if (tee_ctx.metadata.contains("ptfa_policy"))
    {
        std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] ptfa_policy = "
                  << tee_ctx.metadata["ptfa_policy"].dump(2) << std::endl;
    }
    else
    {
        std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] ptfa_policy NOT FOUND"
                  << std::endl;
    }

    if (tee_ctx.metadata.contains("SymmetricEncryption"))
    {
        std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] SymmetricEncryption = "
                << tee_ctx.metadata["SymmetricEncryption"].dump(2) << std::endl;
    }
    else
    {
        std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] SymmetricEncryption NOT FOUND"
                << std::endl;
    }

    
    // // 这里把 state 先取出来交给 TEE
    // if (!getDataCapsuleState(dc_id_input, etcd_server_ip, etcd_server_port, tee_ctx.state))
    // {
    //     std::cerr << "[consumeDataCapsule] Failed to get data capsule state for TEE workflow!" << std::endl;
    //     return false;
    // }
    // 这里先通过 EtcdStateStore 读取状态，再转成 tee_ctx.state

    // EtcdStateStore state_store(etcd_server_ip, etcd_server_port);
    // CapsuleState capsule_state;

    // if (!state_store.GetCapsuleState(dc_id_input, capsule_state))
    // {
    //     std::cerr << "[consumeDataCapsule] Failed to get data capsule state for TEE workflow via EtcdStateStore!" << std::endl;
    //     return false;
    // }


    // tee_ctx.state = json::object();
    // tee_ctx.state["OwnerDID"] = capsule_state.owner_did;
    // tee_ctx.state["UsableTimes"] = capsule_state.usable_times;

    // 状态后端选择开关：etcd / blockchain
    std::string state_backend = ExperimentConfig::getStateBackend();

    CapsuleState capsule_state;
    bool state_ok = false;

    if (state_backend == "etcd")
    {
        EtcdStateStore state_store(etcd_server_ip, etcd_server_port);
        state_ok = state_store.GetCapsuleState(dc_id_input, capsule_state);
    }
    else if (state_backend == "blockchain")
    {
        BlockchainStateStore state_store;
        state_ok = state_store.GetCapsuleState(dc_id_input, capsule_state);
    }
    else
    {
        std::cerr << "[consumeDataCapsule] Unknown state backend: "
                  << state_backend << std::endl;
        return false;
    }

    if (!state_ok)
    {
        std::cerr << "[consumeDataCapsule] Failed to get data capsule state for TEE workflow!" << std::endl;
        return false;
    }

    tee_ctx.state = json::object();
    tee_ctx.state["dc_id"] = capsule_state.dc_id;
    tee_ctx.state["owner_did"] = capsule_state.owner_did;
    tee_ctx.state["status"] = capsule_state.status;
    tee_ctx.state["use_count"] = capsule_state.use_count;
    tee_ctx.state["max_use"] = capsule_state.max_use;
    tee_ctx.state["revoked"] = capsule_state.revoked;
    tee_ctx.state["last_access_time"] = capsule_state.last_access_time;
    tee_ctx.state["capsule_hash"] = capsule_state.capsule_hash;
    tee_ctx.state["exists"] = capsule_state.exists;

    std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] dc_id = " << tee_ctx.dc_id << std::endl;
    std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] requester_did = " << tee_ctx.requester_did << std::endl;
    std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] owner_did = " << tee_ctx.owner_did << std::endl;

    std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] signature = " << tee_ctx.signature << std::endl;
    std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] timestamp = " << tee_ctx.timestamp << std::endl;
    std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] nonce = " << tee_ctx.nonce << std::endl;
    std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] operation = " << tee_ctx.operation << std::endl;

    std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] workflow = " << tee_ctx.workflow.dump(2) << std::endl;

    TEEEngine tee_engine;
    TEEWorkflowResult tee_result = tee_engine.executeWorkflowAndReleaseKey(tee_ctx);

    std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] final passed = "
              << tee_result.passed << std::endl;
    std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] final reason = "
              << tee_result.reason << std::endl;

    if (!tee_result.passed)
    {
        std::cerr << "[consumeDataCapsule] TEE workflow execution failed: "
                  << tee_result.reason << std::endl;
        return false;
    }

    if (tee_result.timings.is_object())
    {
        for (auto it = tee_result.timings.begin(); it != tee_result.timings.end(); ++it)
        {
            phase7_timings[it.key()] = it.value();
        }
    }

    released_key = tee_result.release_key;

    if (released_key.empty())
    {
        std::cerr << "[consumeDataCapsule] [TEE_DECRYPT] released_key is empty!" << std::endl;
        return false;
    }

    std::cout << "[consumeDataCapsule] [TEE_WORKFLOW] release_source = "
              << tee_result.release_source << std::endl;
    std::cout << "[consumeDataCapsule] [TEE_DECRYPT] released_key obtained inside Consumer" << std::endl;

    Executor executor(released_key);

    std::string plain_text;
    EncryptAlgType crypto_alg = dc["MetaData"]["SymmetricEncryption"]["CryptoAlg"];

    switch (crypto_alg)
    {
    case EncryptAlgType::Encrypt_AES256_CBC:
    {
        std::string iv = base64Decode(
            dc["MetaData"]["SymmetricEncryption"]["AESIV_data"].get<std::string>());

        double decrypt_start_ms = phase7NowMsForConsumer();
        bool decrypt_ok = executor.decryptDataCapsuleDataAES(dc, iv, plain_text);
        phase7_timings["decrypt_ms"] = phase7NowMsForConsumer() - decrypt_start_ms;
        if (!decrypt_ok)
        {
            std::cerr << "[consumeDataCapsule] Failed to decrypt data with released key!"
                      << std::endl;
            return false;
        }
        break;
    }
    default:
    {
        std::cerr << "[consumeDataCapsule] Unsupported Crypto Algorithm: "
                  << dc["MetaData"]["SymmetricEncryption"]["CryptoAlg"] << "!"
                  << std::endl;
        return false;
    }
    }

    std::cout << "[consumeDataCapsule] [TEE_DECRYPT] Data Decrypted Successfully!" << std::endl;
    std::cout << "[consumeDataCapsule] [TEE_DECRYPT] plaintext held locally inside Consumer" << std::endl;

    // ------------------------------------------------------------------
    // TEE 输出范围执行：
    // 不再走旧的 DatabaseOperation / SELECT * 计算路径。
    // 旧 SQL 路径无法直接处理 CSV 明文，并且不具备输出范围控制能力。
    //
    // 这里根据 TEE ACCESS_DECISION 得到的 final_output_scope，
    // 真正执行 summary_view / masked_record / raw_record 三种输出控制。
    // ------------------------------------------------------------------
    std::string final_output_scope = "masked_record";

    if (tee_result.access_decision.is_object() &&
        tee_result.access_decision.contains("final_output_scope") &&
        tee_result.access_decision["final_output_scope"].is_string())
    {
        final_output_scope =
            tee_result.access_decision["final_output_scope"].get<std::string>();
    }

    final_output_scope = normalizeOutputScopeForConsumer(final_output_scope);

    std::cout << "[consumeDataCapsule] [TEE_OUTPUT] final_output_scope = "
              << final_output_scope << std::endl;

    // Controlled output is computed locally before the state commit,
    // but it is not released outside the Consumer until the state update
    // has succeeded and the updated state has been confirmed by readback.
    double controlled_output_start_ms = phase7NowMsForConsumer();
    compute_result =
        buildTEEControlledOutputForConsumer(
            plain_text,
            final_output_scope,
            tee_result.access_decision,
            dc.contains("MetaData") ? dc["MetaData"] : json::object()
        );
    phase7_timings["controlled_output_ms"] =
        phase7NowMsForConsumer() - controlled_output_start_ms;
    phase7_timings["controlled_release_ms"] =
        phase7_timings.value("key_release_ms", 0.0) +
        phase7_timings.value("controlled_output_ms", 0.0);

    std::cout << "[consumeDataCapsule] [TEE_OUTPUT] controlled output computed locally" << std::endl;

    post_update_result = executePostWorkflowStateUpdate(post_update_ctx);

    std::cout << "[consumeDataCapsule] [POST_UPDATE] final passed = "
              << post_update_result.passed << std::endl;
    std::cout << "[consumeDataCapsule] [POST_UPDATE] final reason = "
              << post_update_result.reason << std::endl;

    if (!post_update_result.passed)
    {
        compute_result.clear();
        std::cerr << "[consumeDataCapsule] [POST_UPDATE] "
                  << "post_update_state_failed_output_not_released"
                  << ", backend=" << ExperimentConfig::getStateBackend()
                  << ", dc_id=" << dc_id_input
                  << ", reason=" << post_update_result.reason
                  << std::endl;
        return false;
    }

    if (post_update_result.timings.is_object())
    {
        for (auto it = post_update_result.timings.begin(); it != post_update_result.timings.end(); ++it)
        {
            phase7_timings[it.key()] = it.value();
        }
    }

    compute_result = "TEE workflow authentication passed.\n[TEE Controlled Output]\n" + compute_result;
    compute_result += "\n[TEE Workflow] passed";
    compute_result += "\n[TEE Key Release] passed";
    compute_result += "\n[TEE Output Scope] " + final_output_scope;

    if (tee_result.access_decision.is_object() && !tee_result.access_decision.empty())
    {
        compute_result += "\n[Access Decision] " + tee_result.access_decision.dump(4);
    }

    // 不再把真实密钥返回给前端。
    // 实验日志里仍然可以在后端终端查看 released_key，前端只展示 TEE 已完成密钥释放。
    compute_result += "\n[Released Key] protected inside TEE";

    compute_result += "\n[New State] " + post_update_result.new_state.dump(4);

    if (timings_output != nullptr)
    {
        *timings_output = phase7_timings;
    }

#ifdef DEBUG
    std::cout << "\n[consumeDataCapsule] Compute Result prepared after state confirmation." << std::endl;
#endif

    return true;
}
else
{
    std::cout << "[consumeDataCapsule] AuthMode is not workflow_driven, current value: "
              << auth_mode << std::endl;
}


    // -------------------------------------------------------------------------------------------------------------------
    // Execute Computation
    // -------------------------------------------------------------------------------------------------------------------

    // -----------------------------------------------------------------------------------------------------------------
    // ABE decryption to get the symmetric key
    // 1. get the user's ABE private key
    // 2. get the dc's symmetric key ciphertext from dc
    // 3. use the user's ABE private key to decrypt the dc's symmetric key ciphertext
    // 4. use the symmetric key to decrypt the dc's data ciphertext
    // -----------------------------------------------------------------------------------------------------------------
    pairing_t pairing;
    init_pairing(pairing, PUBLIC_PARAM_PATH); // 假设你有一个pairing参数文件

    CP_ABE_SK abe_sk2;
    init_CP_ABE_SK(abe_sk2, 10);                          // 第二层私钥
    deSerializeFromFile(abe_sk2, USER_SK2_PATH, pairing); // 第二层私钥
    int Access1[MAX_ACCESS_SIZE];
    int Access2[MAX_ACCESS_SIZE];
    std::string accessStructure1 = dc["MetaData"]["ABEEncryption"]["AccessStructure"]["1_convert"].get<std::string>();
    std::string accessStructure2 = dc["MetaData"]["ABEEncryption"]["AccessStructure"]["2_convert"].get<std::string>();
    std::cout << "[TEST][ABE] AccessStructure1: " << accessStructure1 << std::endl;
    std::cout << "[TEST][ABE] AccessStructure2: " << accessStructure2 << std::endl;
    parseAccessString(accessStructure1, Access1);
    parseAccessString(accessStructure2, Access2);
    // 1. 解密第二层ABE密文，获得对称密钥key2
    json ct2_json = dc["MetaData"]["ABEEncryption"];
    CT ct2 = jsonToCT(ct2_json, pairing);
    std::cout << "[TEST][ABE] ct2_json: " << ct2_json << std::endl;
    unsigned char *key2 = new unsigned char[32];
    cpabe_Decrypt(Access2, pairing, ct2, abe_sk2, key2); // 用第二层ABE私钥解密得到key2
    std::cout << "[TEST][ABE] key2(hex): ";
    for (int i = 0; i < 32; ++i)
        printf("%02x", key2[i]);
    std::cout << std::endl;
    // 2. 用key2和IV解密ct1（AES密文）
    std::string ciphertext_ct1_base64 = dc["Ciphertext_ct1"];
    std::string iv_ct1_base64 = dc["MetaData"]["SymmetricEncryption"]["AESIV_ct1"];
    std::string ciphertext_ct1 = base64Decode(ciphertext_ct1_base64);
    std::string iv_ct1 = base64Decode(iv_ct1_base64);
    std::cout << "[TEST][ABE] ciphertext_ct1_base64: " << ciphertext_ct1_base64 << std::endl;
    std::cout << "[TEST][ABE] iv_ct1_base64: " << iv_ct1_base64 << std::endl;
    std::string ct1_serialized = decryptAES256(ciphertext_ct1, std::string(reinterpret_cast<char *>(key2), 32), iv_ct1);
    std::cout << "[TEST][ABE] ct1_serialized.size(): " << ct1_serialized.size() << std::endl;
    CT ct1;
    cpabe_DeserializeCT(reinterpret_cast<const unsigned char *>(ct1_serialized.data()), ct1_serialized.size(), ct1, pairing);

    json sk_json = access_policy["SK"];
    std::cout << "[TEST][ABE] abe_sk1: " << sk_json << std::endl;
    CP_ABE_SK abe_sk1 = jsonToCPABESK(sk_json, pairing);

/* ================== 在这里加 ================== */
// 打印 Access1
std::cout << "[DEBUG][ABE] Access1 array: ";
printAccessArray(Access1);

// 打印 auth_vec
std::cout << "[DEBUG][ABE] SK auth_vec: ";
for (auto a : abe_sk1.auth_vec) std::cout << a << " ";
std::cout << std::endl;

// 打印 K, L
element_printf("[DEBUG][ABE] SK.K = %B\n", abe_sk1.K);
element_printf("[DEBUG][ABE] SK.L = %B\n", abe_sk1.L);

// 打印部分 KX
for (int i = 0; i < abe_sk1.U; i++) {
    element_printf("[DEBUG][ABE] SK.KX[%d] = %B\n", i, abe_sk1.KX[i]);
}

// 打印 Access1 对应 KX 匹配情况
std::cout << "[DEBUG][ABE] Checking Access1 vs KX..." << std::endl;
for (int i = 0; Access1[i] != 0; ++i) {
    int idx = Access1[i] > 0 ? Access1[i] - 1 : -Access1[i] - 1;
    if (idx >= abe_sk1.U) {
        std::cout << "[ERROR] Access1 index " << idx << " out of bounds" << std::endl;
    } else {
        std::cout << "[DEBUG] Access1 index " << idx << " matches KX" << std::endl;
    }
}
/* ============================================== */


    unsigned char *dec_key = new unsigned char[32];
    cpabe_Decrypt(Access1, pairing, ct1, abe_sk1, dec_key);
/* ==================11============================ */
std::cout << "[TEST] key1(hex): ";
for(int i=0;i<32;i++)
{
    printf("%02x", dec_key[i]);
}
std::cout << std::endl;
/* ============================================== */

    std::cout << "解密得到对称密钥key1: " << std::string(reinterpret_cast<char *>(dec_key), 32) << std::endl;
    std::string dec_key_str(reinterpret_cast<char *>(dec_key), 32);
    delete[] dec_key;
    // -----------------------------------------------------------------------------------------------------------------

    Executor executor(dec_key_str);

    // Decrypt the dc's data
    std::string plain_text;
    EncryptAlgType crypto_alg = dc["MetaData"]["SymmetricEncryption"]["CryptoAlg"];
    switch (crypto_alg)
    {
    case EncryptAlgType::Encrypt_AES256_CBC:
    {
        std::string iv = base64Decode(dc["MetaData"]["SymmetricEncryption"]["AESIV_data"].get<std::string>());

        if (!executor.decryptDataCapsuleDataAES(dc, iv, plain_text))
        {
            std::cerr << "[consumeDataCapsule] Failed to decrypt data!" << std::endl;
            return false;
        }
        break;
    }
    default:
    {
        std::cerr << "[consumeDataCapsule] Unsupported Crypto Algorithm: " << dc["MetaData"]["SymmetricEncryption"]["CryptoAlg"] << "!" << std::endl;
        return false;
    }
    }
    std::cout << "[consumeDataCapsule] Data Decrypted Successfully!" << std::endl;

    // build data_capsule_info for Office Operation
    json data_capsule_info = {};
    // data_capsule_info["ownerID"] = state["OwnerID"].get<std::string>();
    data_capsule_info["ownerID"] = user_id_input;
    data_capsule_info["usableTimes"] = 1;
    data_capsule_info["dataDescription"] = dc.value(json::json_pointer("/MetaData/DataIntro/DataDescription"), "");
    data_capsule_info["selectedCategories"] = dc.value(json::json_pointer("/MetaData/DataIntro/SelectedCategories"), std::vector<int>{});
    data_capsule_info["OfficeOperation"] = dc.value(json::json_pointer("/MetaData/Policy/OfficeOperation"), json::object());

    // execute the computation
    std::cout << "[consumeDataCapsule] Consuming Data Capsule..." << std::endl;
    if (!executor.computeResult(dc_id_input, plain_text, data_capsule_info, access_policy, compute_result, program_policy))
    {
        std::cerr << "[consumeDataCapsule] Failed to compute result!" << std::endl;
        return false;
    }
    std::cout << "[consumeDataCapsule] Computation Result: " << compute_result << std::endl;

    // ------------------------------------------------------------------------------------------------------------------
    // update the dc's <state> to etcd
    // ------------------------------------------------------------------------------------------------------------------
    // json new_state;
    // new_state["OwnerID"] = state["OwnerID"].get<std::string>();
    // new_state["UsableTimes"] = state["UsableTimes"].get<int>() - 1;
    // if (!UpdateDataCapsuleState(dc_id_input, new_state, etcd_server_ip, etcd_server_port))
    // {
    //     std::cerr << "[consumeDataCapsule] Failed to update data capsule state!" << std::endl;
    //     return false;
    // }
    // std::cout << "[consumeDataCapsule] Data Capsule State Updated Successfully!" << std::endl;

    // compute_result += new_state.dump(4) + "\n";
    // ====================
    // Phase: commit state after successful consumption
    // Only update etcd state after the main consume logic succeeds
    // ====================
    // json final_state;
    // if (!getDataCapsuleState(dc_id_input, etcd_server_ip, etcd_server_port, final_state))
    // {
    //     std::cerr << "[consumeDataCapsule] Failed to get data capsule state before final update!" << std::endl;
    //     return false;
    // }

    // std::cout << "[consumeDataCapsule] Final state before update = "
    //         << final_state.dump(4) << std::endl;

    // if (!final_state.contains("OwnerID") || !final_state["OwnerID"].is_string())
    // {
    //     std::cerr << "[consumeDataCapsule] Final update failed: state missing valid OwnerID!" << std::endl;
    //     return false;
    // }

    // if (!final_state.contains("UsableTimes") || !final_state["UsableTimes"].is_number_integer())
    // {
    //     std::cerr << "[consumeDataCapsule] Final update failed: state missing valid UsableTimes!" << std::endl;
    //     return false;
    // }

    // int final_usable_times = final_state["UsableTimes"].get<int>();
    // if (final_usable_times <= 0)
    // {
    //     std::cerr << "[consumeDataCapsule] Final update failed: UsableTimes already <= 0!" << std::endl;
    //     return false;
    // }

    // json new_state;
    // new_state["OwnerID"] = final_state["OwnerID"].get<std::string>();
    // new_state["UsableTimes"] = final_usable_times - 1;

    // if (!UpdateDataCapsuleState(dc_id_input, new_state, etcd_server_ip, etcd_server_port))
    // {
    //     std::cerr << "[consumeDataCapsule] Failed to update data capsule state!" << std::endl;
    //     return false;
    // }

    // std::cout << "[consumeDataCapsule] Data Capsule State Updated Successfully!" << std::endl;
    // std::cout << "[consumeDataCapsule] New state after consumption = "
    //         << new_state.dump(4) << std::endl;

    // compute_result += new_state.dump(4) + "\n";

#ifdef DEBUG
    std::cout << "\n[consumeDataCapsule] Compute Result: \n"
              << compute_result << std::endl;
#endif

    return true;
}
