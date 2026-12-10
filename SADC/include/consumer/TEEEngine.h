#pragma once

#include <string>
#include <vector>
#include <unordered_map>
#include <mutex>
#include <grpcpp/grpcpp.h>
#include "../../include/common/json.hpp"
#include "../../protos/serverInteraction.grpc.pb.h"

using json = nlohmann::json;

struct TEEStepResult
{
    bool passed = false;
    std::string step_name;
    std::string reason;
    json details;
};

struct TEEWorkflowResult
{
    bool passed = false;
    std::string reason;
    std::string release_key;
    std::string release_source;
    std::vector<TEEStepResult> step_results;

    // 访问阶段分级认证决策结果：
    // 由 TEE 在 UNLOCK 前计算，用于前端回显和后续 ZKPVerifier 输入。
    json access_decision;
    json timings;
};

struct TEEWorkflowContext
{
    std::string dc_id;
    std::string requester_did;
    std::string owner_did;

    std::string signature;
    std::string timestamp;
    std::string nonce;
    std::string operation;

    json capsule;
    json state;
    json metadata;
    json auth_config;
    json workflow;

    // 本次访问请求上下文：
    // access_task_type: claim_review / statistics / judicial_investigation ...
    //
    // requested_output_scope 新主线名称：
    // summary_view    摘要视图
    // masked_record   脱敏记录
    // raw_record      原始记录
    //
    // 兼容旧名称：
    // aggregate    -> summary_view
    // raw_evidence -> raw_record
    json access_request;

    // Mock ZKP 输入：
    // zkp_public_input 是 Consumer/Gateway 随消费请求提交的公开输入；
    // zkp_proof 是 Consumer/Gateway 随消费请求提交的 mock proof。
    // 第一版允许 public_input 中部分字段为 "auto"，由 TEE 根据 metadata 和 access_decision 绑定。
    json zkp_public_input;
    json zkp_proof;
};

class TEEEngine
{
public:
    TEEWorkflowResult executeWorkflowAndReleaseKey(const TEEWorkflowContext &ctx);

private:
    TEEStepResult executeVerifyDid(const TEEWorkflowContext &ctx);
    TEEStepResult executeCheckState(const TEEWorkflowContext &ctx);
    
    TEEStepResult executeAccessDecision(const TEEWorkflowContext &ctx, json &access_decision);
    TEEStepResult executeVerifyZKP(const TEEWorkflowContext &ctx, const json &access_decision);
    TEEStepResult executeUnlock(const TEEWorkflowContext &ctx);

    std::string releaseKeyInsideTEE(const TEEWorkflowContext &ctx);//让 TEEEngine 有自己的内部 key store
    std::string fetchKeyFromTEEKeyManager(const TEEWorkflowContext &ctx);

    static std::unordered_map<std::string, std::string> tee_key_store_;
    static std::mutex tee_key_store_mutex_;

    bool loadMockDidDocument(json &did_doc);
    
    bool resolveDidDocument(//内部决定DID的验证方式走哪一个： registry， blockchain， database
        const std::string &did,
        const json &auth_config,
        json &did_doc);
    bool loadDidDocumentFromRegistry(const std::string &did, json &did_doc);
    bool loadDidDocumentFromBlockchain(
        const std::string &did,
        json &did_doc);

    std::string buildVerifyMessage(const TEEWorkflowContext &ctx);
    bool verifySignatureWithDidDocument(
        const json &did_doc,
        const std::string &message,
        const std::string &signature_base64);
    bool validateTimestampWindow(//Timestamp
        const std::string &timestamp,
        long long allowed_skew_seconds,
        std::string &reason);

    bool parseIso8601ToUnixSeconds(
        const std::string &timestamp,
        long long &unix_seconds);
    
    bool validateAndConsumeNonce(//nonce
        const std::string &requester_did,
        const std::string &nonce,
        long long ttl_seconds,
        std::string &reason);

    void cleanupExpiredNonces(long long now_ts, long long ttl_seconds);

    static std::unordered_map<std::string, long long> used_nonce_map_;
    static std::mutex used_nonce_mutex_;
};