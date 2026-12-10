#include <string>
#include <vector>
#include <fstream>
#include <ctime>
#include <iomanip>
#include <chrono>
#include <unordered_map>
#include <mutex>
#include <grpcpp/grpcpp.h>
#include <sstream>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/bio.h>
#include <openssl/rsa.h>
#include <openssl/buffer.h>
#include <memory>

#include "../../include/gateway/httplib.h"
#include "../../include/consumer/TEEEngine.h"
#include "../../include/common/serviceAddress.h"
#include "../../include/common/experimentConfig.h"
#include "../../include/common/DataClassification.h"
#include "../../include/zkp/ZKPVerifier.h"

std::unordered_map<std::string, long long> TEEEngine::used_nonce_map_;
std::mutex TEEEngine::used_nonce_mutex_;
std::unordered_map<std::string, std::string> TEEEngine::tee_key_store_;
std::mutex TEEEngine::tee_key_store_mutex_;

static bool isValidDidFormatTEE(const std::string &did)
{
    if (did.empty()) return false;
    if (did.rfind("did:", 0) != 0) return false;
    size_t second_colon = did.find(':', 4);
    if (second_colon == std::string::npos) return false;
    if (second_colon == did.size() - 1) return false;
    return true;
}

static double phase7NowMsForTEE()
{
    return std::chrono::duration<double, std::milli>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

static std::string normalizeOutputScopeForTEE(const std::string &scope)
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



bool TEEEngine::loadMockDidDocument(json &did_doc)
{
    const std::string did_doc_path = "/workspace/backend/testData/mock_did_document.json";

    std::ifstream ifs(did_doc_path);
    if (!ifs.is_open())
    {
        std::cout << "[TEE][VERIFY_DID] failed to open DID document: "
                  << did_doc_path << std::endl;
        return false;
    }

    try
    {
        ifs >> did_doc;
    }
    catch (const std::exception &e)
    {
        std::cout << "[TEE][VERIFY_DID] failed to parse DID document: "
                  << e.what() << std::endl;
        return false;
    }

    return true;
}

bool TEEEngine::resolveDidDocument(//内部决定DID的验证方式走哪一个： registry， blockchain， database
    const std::string &did,
    const json &auth_config,
    json &did_doc)
{
    std::string did_doc_source = "registry";

    if (auth_config.is_object() &&
        auth_config.contains("DidDocSource") &&
        auth_config["DidDocSource"].is_string())
    {
        did_doc_source = auth_config["DidDocSource"].get<std::string>();
    }

    std::cout << "[TEE][VERIFY_DID] resolveDidDocument source = "
              << did_doc_source << std::endl;

    if (did_doc_source == "registry")
    {
        return loadDidDocumentFromRegistry(did, did_doc);
    }

    if (did_doc_source == "blockchain")
    {
        return loadDidDocumentFromBlockchain(did, did_doc);
    }

    std::cerr << "[TEE][VERIFY_DID] unsupported DidDocSource: "
              << did_doc_source << std::endl;
    return false;
}

bool TEEEngine::loadDidDocumentFromRegistry(const std::string &did, json &did_doc)//从本地 registry 加载 DID Document
{
    std::string safe_name = did;
    for (char &c : safe_name)
    {
        if (c == ':')
            c = '_';
    }

    std::string did_doc_path = "/workspace/backend/testData/did_registry/" + safe_name + ".json";
    std::ifstream ifs(did_doc_path);
    if (!ifs.is_open())
    {
        std::cerr << "[TEE][VERIFY_DID] failed to open DID document: "
                  << did_doc_path << std::endl;
        return false;
    }

    try
    {
        ifs >> did_doc;
    }
    catch (const std::exception &e)
    {
        std::cerr << "[TEE][VERIFY_DID] failed to parse DID document: "
                  << e.what() << std::endl;
        return false;
    }

    std::cout << "[TEE][VERIFY_DID] DID document loaded from: "
              << did_doc_path << std::endl;
    return true;
}

bool TEEEngine::loadDidDocumentFromBlockchain(const std::string &did, json &did_doc)
{
    httplib::Client cli(
    ExperimentConfig::getBlockchainServiceHost(),
    ExperimentConfig::getBlockchainServicePort());
    cli.set_connection_timeout(5, 0);
    cli.set_read_timeout(10, 0);
    cli.set_write_timeout(10, 0);

    std::string path = "/getDIDDocument?did=" + did;
    auto res = cli.Get(path.c_str());

    if (!res)
    {
        std::cerr << "[TEE][VERIFY_DID] HTTP request to blockchain_service failed for DID: "
                  << did << std::endl;
        return false;
    }

    if (res->status != 200)
    {
        std::cerr << "[TEE][VERIFY_DID] blockchain_service returned HTTP status = "
                  << res->status << ", body = " << res->body << std::endl;
        return false;
    }

    try
    {
        json resp = json::parse(res->body);

        if (!resp.contains("success") || !resp["success"].is_boolean() || !resp["success"].get<bool>())
        {
            std::cerr << "[TEE][VERIFY_DID] getDIDDocument success=false, body = "
                      << res->body << std::endl;
            return false;
        }

        if (!resp.contains("data") || !resp["data"].is_object())
        {
            std::cerr << "[TEE][VERIFY_DID] getDIDDocument missing data object, body = "
                      << res->body << std::endl;
            return false;
        }

        const json &data = resp["data"];

        bool exists = data.value("exists", false);
        if (!exists)
        {
            std::cerr << "[TEE][VERIFY_DID] DID document does not exist on blockchain for DID: "
                      << did << std::endl;
            return false;
        }

        bool revoked = data.value("revoked", false);
        if (revoked)
        {
            std::cerr << "[TEE][VERIFY_DID] DID document is revoked on blockchain for DID: "
                      << did << std::endl;
            return false;
        }

        std::string did_value = data.value("did", "");
        std::string authentication_method_id = data.value("authenticationMethodId", "");
        std::string verification_method_id = data.value("verificationMethodId", "");
        std::string controller = data.value("controller", "");
        std::string public_key_pem = data.value("publicKeyPem", "");
        std::string key_type = data.value("keyType", "");

        if (did_value.empty() ||
            authentication_method_id.empty() ||
            verification_method_id.empty() ||
            controller.empty() ||
            public_key_pem.empty() ||
            key_type.empty())
        {
            std::cerr << "[TEE][VERIFY_DID] blockchain DID document missing required fields for DID: "
                      << did << std::endl;
            return false;
        }

        did_doc = json::object();
        did_doc["id"] = did_value;
        did_doc["authentication"] = json::array({authentication_method_id});
        did_doc["verificationMethod"] = json::array(
            {
                {
                    {"id", verification_method_id},
                    {"controller", controller},
                    {"publicKeyPem", public_key_pem},
                    {"type", key_type}
                }
            });

        std::cout << "[TEE][VERIFY_DID] DID document loaded from blockchain for DID: "
                  << did << std::endl;
        return true;
    }
    catch (const std::exception &e)
    {
        std::cerr << "[TEE][VERIFY_DID] failed to parse blockchain DID document response: "
                  << e.what() << std::endl;
        return false;
    }
}

std::string TEEEngine::buildVerifyMessage(const TEEWorkflowContext &ctx)//组装固定签名消息
{
    return ctx.requester_did + "|" +
           ctx.dc_id + "|" +
           ctx.operation + "|" +
           ctx.timestamp + "|" +
           ctx.nonce;
}

bool TEEEngine::parseIso8601ToUnixSeconds(
    const std::string &timestamp,
    long long &unix_seconds)
{
    std::tm tm = {};
    std::istringstream ss(timestamp);

    // 兼容形如 2026-04-03T11:18:03.738Z
    ss >> std::get_time(&tm, "%Y-%m-%dT%H:%M:%S");
    if (ss.fail())
    {
        return false;
    }

    // 如果后面有小数秒，跳过直到 Z
    if (ss.peek() == '.')
    {
        char ch;
        while (ss.get(ch))
        {
            if (ch == 'Z')
                break;
        }
    }
    else if (ss.peek() == 'Z')
    {
        ss.get();
    }

#if defined(_WIN32)
    std::time_t tt = _mkgmtime(&tm);
#else
    std::time_t tt = timegm(&tm);
#endif

    if (tt < 0)
    {
        return false;
    }

    unix_seconds = static_cast<long long>(tt);
    return true;
}

bool TEEEngine::validateTimestampWindow(//timestamp 校验
    const std::string &timestamp,
    long long allowed_skew_seconds,
    std::string &reason)
{
    long long request_ts = 0;
    if (!parseIso8601ToUnixSeconds(timestamp, request_ts))
    {
        reason = "timestamp parse failed";
        return false;
    }

    auto now = std::chrono::system_clock::now();
    long long now_ts = static_cast<long long>(
        std::chrono::duration_cast<std::chrono::seconds>(
            now.time_since_epoch()).count());

    long long diff = now_ts - request_ts;
    if (diff < 0)
    {
        diff = -diff;
    }

    if (diff > allowed_skew_seconds)
    {
        reason = "timestamp out of allowed window";
        return false;
    }

    reason = "timestamp window validation passed";
    return true;
}

void TEEEngine::cleanupExpiredNonces(long long now_ts, long long ttl_seconds)
{
    for (auto it = used_nonce_map_.begin(); it != used_nonce_map_.end(); )
    {
        long long stored_ts = it->second;
        if (now_ts - stored_ts > ttl_seconds)
        {
            it = used_nonce_map_.erase(it);
        }
        else
        {
            ++it;
        }
    }
}

bool TEEEngine::validateAndConsumeNonce(
    const std::string &requester_did,
    const std::string &nonce,
    long long ttl_seconds,
    std::string &reason)
{
    if (requester_did.empty())
    {
        reason = "requester_did is empty";
        return false;
    }

    if (nonce.empty())
    {
        reason = "nonce is empty";
        return false;
    }

    auto now = std::chrono::system_clock::now();
    long long now_ts = static_cast<long long>(
        std::chrono::duration_cast<std::chrono::seconds>(
            now.time_since_epoch()).count());

    std::lock_guard<std::mutex> lock(used_nonce_mutex_);

    cleanupExpiredNonces(now_ts, ttl_seconds);

    std::string nonce_key = requester_did + "|" + nonce;

    auto it = used_nonce_map_.find(nonce_key);
    if (it != used_nonce_map_.end())
    {
        reason = "nonce replay detected";
        return false;
    }

    used_nonce_map_[nonce_key] = now_ts;
    reason = "nonce validation passed";
    return true;
}

static std::string base64DecodeForVerify(const std::string &input)//Base64 解码辅助函数
{
    BIO *bio = BIO_new_mem_buf(input.data(), static_cast<int>(input.size()));
    BIO *b64 = BIO_new(BIO_f_base64());
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    bio = BIO_push(b64, bio);

    std::string output(input.size(), '\0');
    int decoded_len = BIO_read(bio, output.data(), static_cast<int>(output.size()));
    BIO_free_all(bio);

    if (decoded_len <= 0)
        return "";

    output.resize(decoded_len);
    return output;
}


bool TEEEngine::verifySignatureWithDidDocument(//用 DID Document 中公钥验签
    const json &did_doc,
    const std::string &message,
    const std::string &signature_base64)
{
    if (!did_doc.contains("verificationMethod") ||
        !did_doc["verificationMethod"].is_array() ||
        did_doc["verificationMethod"].empty())
    {
        std::cerr << "[TEE][VERIFY_DID] verificationMethod missing" << std::endl;
        return false;
    }

    const auto &vm = did_doc["verificationMethod"][0];
    if (!vm.contains("publicKeyPem") || !vm["publicKeyPem"].is_string())
    {
        std::cerr << "[TEE][VERIFY_DID] publicKeyPem missing" << std::endl;
        return false;
    }

    std::string public_key_pem = vm["publicKeyPem"].get<std::string>();
    std::string signature_bin = base64DecodeForVerify(signature_base64);

    if (signature_bin.empty())
    {
        std::cerr << "[TEE][VERIFY_DID] signature base64 decode failed" << std::endl;
        return false;
    }

    BIO *bio = BIO_new_mem_buf(public_key_pem.data(), static_cast<int>(public_key_pem.size()));
    if (!bio)
        return false;

    EVP_PKEY *pkey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);

    if (!pkey)
    {
        std::cerr << "[TEE][VERIFY_DID] failed to parse public key PEM" << std::endl;
        return false;
    }

    EVP_MD_CTX *md_ctx = EVP_MD_CTX_new();
    if (!md_ctx)
    {
        EVP_PKEY_free(pkey);
        return false;
    }

    bool ok = false;

    if (EVP_DigestVerifyInit(md_ctx, nullptr, EVP_sha256(), nullptr, pkey) == 1 &&
        EVP_DigestVerifyUpdate(md_ctx, message.data(), message.size()) == 1)
    {
        int rc = EVP_DigestVerifyFinal(
            md_ctx,
            reinterpret_cast<const unsigned char *>(signature_bin.data()),
            signature_bin.size());

        ok = (rc == 1);
    }

    EVP_MD_CTX_free(md_ctx);
    EVP_PKEY_free(pkey);

    if (!ok)
    {
        std::cerr << "[TEE][VERIFY_DID] signature verification failed" << std::endl;
    }
    else
    {
        std::cout << "[TEE][VERIFY_DID] signature verification passed" << std::endl;
    }

    return ok;
}

TEEWorkflowResult TEEEngine::executeWorkflowAndReleaseKey(const TEEWorkflowContext &ctx)
{
    TEEWorkflowResult result;
    result.passed = false;
    result.reason = "TEE workflow not executed";
    result.timings = json::object();
    result.timings["timings_schema_version"] = "phase7_bc_v1";

    std::cout << "[TEE] executeWorkflowAndReleaseKey started." << std::endl;
    std::cout << "[TEE] dc_id = " << ctx.dc_id << std::endl;
    std::cout << "[TEE] requester_did = " << ctx.requester_did << std::endl;

    if (!ctx.workflow.is_array() || ctx.workflow.empty())
    {
        result.reason = "workflow missing or empty";
        return result;
    }

    json access_decision = json::object();
    bool access_decision_done = false;

    for (const auto &step : ctx.workflow)
    {
        if (!step.is_object() || !step.contains("Step") || !step["Step"].is_string())
        {
            result.reason = "workflow step format invalid";
            return result;
        }

        std::string step_name = step["Step"].get<std::string>();
        TEEStepResult step_result;

        std::cout << "[TEE] executing step = " << step_name << std::endl;

        if (step_name == "VERIFY_DID")
        {
            step_result = executeVerifyDid(ctx);
        }
        else if (step_name == "CHECK_STATE")
        {
            step_result = executeCheckState(ctx);
        }
        else if (step_name == "UNLOCK")
        {
            // 当前阶段不把 ACCESS_DECISION 写进 workflow，避免影响已有胶囊。
            // 但在 UNLOCK 前自动执行访问阶段分级认证决策。
            if (!access_decision_done)
            {
                double access_start_ms = phase7NowMsForTEE();
                TEEStepResult access_result =
                    executeAccessDecision(ctx, access_decision);
                result.timings["tee_access_decision_ms"] =
                    phase7NowMsForTEE() - access_start_ms;

                result.step_results.push_back(access_result);

                if (!access_result.passed)
                {
                    result.reason = "[TEE] step failed: ACCESS_DECISION | " + access_result.reason;
                    return result;
                }

                result.access_decision = access_decision;
                access_decision_done = true;
            }

            // ACCESS_DECISION 之后、UNLOCK 之前强制执行 VERIFY_ZKP。
            // 如果旧胶囊 zkp_policy.enabled=false，则 verifier 会自动跳过。
            // 如果新胶囊 zkp_policy.enabled=true，则必须通过 mock proof。
            {
                TEEStepResult zkp_result =
                    executeVerifyZKP(ctx, access_decision);

                result.step_results.push_back(zkp_result);

                if (zkp_result.details.is_object() &&
                    zkp_result.details.contains("real_circom_verify") &&
                    zkp_result.details["real_circom_verify"].is_object() &&
                    zkp_result.details["real_circom_verify"].contains("groth16_verify_ms"))
                {
                    result.timings["groth16_verify_ms"] =
                        zkp_result.details["real_circom_verify"]["groth16_verify_ms"];
                }

                if (!zkp_result.passed)
                {
                    result.reason = "[TEE] step failed: VERIFY_ZKP | " + zkp_result.reason;
                    return result;
                }
            }

            step_result = executeUnlock(ctx);
        }
        else
        {
            step_result.passed = false;
            step_result.step_name = step_name;
            step_result.reason = "unsupported workflow step";
        }

        result.step_results.push_back(step_result);

        if (!step_result.passed)
        {
            result.reason = "[TEE] step failed: " + step_name + " | " + step_result.reason;
            return result;
        }
    }

    // result.release_key = releaseKeyFromCA(ctx);
    // if (result.release_key.empty())
    // {
    //     result.reason = "TEE key release failed";
    //     return result;
    // }

    // result.release_source = "ca_key_release_via_tee";

    double key_start_ms = phase7NowMsForTEE();
    result.release_key = releaseKeyInsideTEE(ctx);
    result.timings["key_release_ms"] = phase7NowMsForTEE() - key_start_ms;
    if (result.release_key.empty())
    {
        result.reason = "TEE internal key release failed";
        return result;
    }

    result.release_source = "tee_internal_key_store";

    if (!result.access_decision.is_object())
    {
        result.access_decision = access_decision;
    }

    result.passed = true;
    result.reason = "TEE workflow passed and key released";
    std::cout << "[TEE] workflow passed, key released." << std::endl;
    return result;
}

TEEStepResult TEEEngine::executeVerifyDid(const TEEWorkflowContext &ctx)
{
    TEEStepResult r;
    r.step_name = "VERIFY_DID";

    std::cout << "[TEE][VERIFY_DID] requester_did = "
              << ctx.requester_did << std::endl;
    std::cout << "[TEE][VERIFY_DID] dc_id = "
              << ctx.dc_id << std::endl;
    std::cout << "[TEE][VERIFY_DID] operation = "
              << ctx.operation << std::endl;
    std::cout << "[TEE][VERIFY_DID] timestamp = "
              << ctx.timestamp << std::endl;
    std::cout << "[TEE][VERIFY_DID] nonce = "
              << ctx.nonce << std::endl;

    // 1. DID 格式检查
    if (!isValidDidFormatTEE(ctx.requester_did))
    {
        r.passed = false;
        r.reason = "invalid DID format";
        return r;
    }

    // 2. 验签必需字段检查
    if (ctx.dc_id.empty())
    {
        r.passed = false;
        r.reason = "dc_id is empty";
        return r;
    }

    if (ctx.operation.empty())
    {
        r.passed = false;
        r.reason = "operation is empty";
        return r;
    }

    if (ctx.timestamp.empty())
    {
        r.passed = false;
        r.reason = "timestamp is empty";
        return r;
    }

    if (ctx.nonce.empty())
    {
        r.passed = false;
        r.reason = "nonce is empty";
        return r;
    }

    if (ctx.signature.empty())
    {
        r.passed = false;
        r.reason = "signature is empty";
        return r;
    }

    // 3. timestamp 时间窗校验（默认 5 分钟）
    std::string timestamp_reason;
    const long long allowed_skew_seconds = 300;

    if (!validateTimestampWindow(ctx.timestamp, allowed_skew_seconds, timestamp_reason))
    {
        r.passed = false;
        r.reason = "timestamp validation failed: " + timestamp_reason;
        std::cerr << "[TEE][VERIFY_DID] " << r.reason << std::endl;
        return r;
    }

    std::cout << "[TEE][VERIFY_DID] timestamp validation passed." << std::endl;

     // 4. nonce 防重放校验（默认和 timestamp 一样保留 5 分钟窗口）
    std::string nonce_reason;
    const long long nonce_ttl_seconds = 300;

    if (!validateAndConsumeNonce(ctx.requester_did, ctx.nonce, nonce_ttl_seconds, nonce_reason))
    {
        r.passed = false;
        r.reason = "nonce validation failed: " + nonce_reason;
        std::cerr << "[TEE][VERIFY_DID] " << r.reason << std::endl;
        return r;
    }

    std::cout << "[TEE][VERIFY_DID] nonce validation passed." << std::endl;

    // 5. 通过 DID Resolver 解析 DID Document
    json did_doc;
    if (!resolveDidDocument(ctx.requester_did, ctx.auth_config, did_doc))
    {
        r.passed = false;
        r.reason = "failed to resolve DID document";
        return r;
    }

    std::cout << "[TEE][VERIFY_DID] did document resolved successfully." << std::endl;


    // 4. 文档基本结构检查
    if (!did_doc.is_object())
    {
        r.passed = false;
        r.reason = "did document is not object";
        return r;
    }

    if (!did_doc.contains("id") || !did_doc["id"].is_string())
    {
        r.passed = false;
        r.reason = "did document missing id";
        return r;
    }

    std::string doc_id = did_doc["id"].get<std::string>();
    std::cout << "[TEE][VERIFY_DID] document.id = " << doc_id << std::endl;

    if (doc_id != ctx.requester_did)
    {
        r.passed = false;
        r.reason = "did document id does not match requester_did";
        return r;
    }

    if (!did_doc.contains("authentication") || !did_doc["authentication"].is_array() ||
        did_doc["authentication"].empty() || !did_doc["authentication"][0].is_string())
    {
        r.passed = false;
        r.reason = "did document missing valid authentication";
        return r;
    }

    std::string auth_method_id = did_doc["authentication"][0].get<std::string>();
    std::cout << "[TEE][VERIFY_DID] authentication[0] = "
              << auth_method_id << std::endl;

    if (!did_doc.contains("verificationMethod") || !did_doc["verificationMethod"].is_array() ||
        did_doc["verificationMethod"].empty() || !did_doc["verificationMethod"][0].is_object())
    {
        r.passed = false;
        r.reason = "did document missing valid verificationMethod";
        return r;
    }

    json vm = did_doc["verificationMethod"][0];

    if (!vm.contains("id") || !vm["id"].is_string())
    {
        r.passed = false;
        r.reason = "verificationMethod missing id";
        return r;
    }

    if (!vm.contains("controller") || !vm["controller"].is_string())
    {
        r.passed = false;
        r.reason = "verificationMethod missing controller";
        return r;
    }

    if (!vm.contains("publicKeyPem") || !vm["publicKeyPem"].is_string())
    {
        r.passed = false;
        r.reason = "verificationMethod missing publicKeyPem";
        return r;
    }

    std::string vm_id = vm["id"].get<std::string>();
    std::string vm_controller = vm["controller"].get<std::string>();

    std::cout << "[TEE][VERIFY_DID] verificationMethod.id = "
              << vm_id << std::endl;
    std::cout << "[TEE][VERIFY_DID] verificationMethod.controller = "
              << vm_controller << std::endl;

    if (vm_id != auth_method_id)
    {
        r.passed = false;
        r.reason = "verificationMethod.id does not match authentication entry";
        return r;
    }

    if (vm_controller != doc_id)
    {
        r.passed = false;
        r.reason = "verificationMethod.controller does not match did document id";
        return r;
    }

    // 5. 构造验签原文
    std::string verify_message = buildVerifyMessage(ctx);
    std::cout << "[TEE][VERIFY_DID] verify_message = "
              << verify_message << std::endl;

    // 6. 真实验签
    if (!verifySignatureWithDidDocument(did_doc, verify_message, ctx.signature))
    {
        r.passed = false;
        r.reason = "signature verification failed";
        return r;
    }

    r.passed = true;
    r.reason = "DID verification passed with signature verification";
    std::cout << "[TEE][VERIFY_DID] passed." << std::endl;
    return r;
}


TEEStepResult TEEEngine::executeCheckState(const TEEWorkflowContext &ctx)
{
    TEEStepResult r;
    r.step_name = "CHECK_STATE";

    if (!ctx.state.is_object())
    {
        r.passed = false;
        r.reason = "state is not object";
        return r;
    }

    if (!ctx.state.contains("exists") || !ctx.state["exists"].is_boolean())
    {
        r.passed = false;
        r.reason = "state missing valid exists";
        return r;
    }

    if (!ctx.state["exists"].get<bool>())
    {
        r.passed = false;
        r.reason = "capsule state does not exist";
        return r;
    }

    if (!ctx.state.contains("revoked") || !ctx.state["revoked"].is_boolean())
    {
        r.passed = false;
        r.reason = "state missing valid revoked";
        return r;
    }

    if (ctx.state["revoked"].get<bool>())
    {
        r.passed = false;
        r.reason = "capsule revoked";
        return r;
    }

    if (!ctx.state.contains("status") || !ctx.state["status"].is_string())
    {
        r.passed = false;
        r.reason = "state missing valid status";
        return r;
    }

    std::string status = ctx.state["status"].get<std::string>();
    if (status != "active")
    {
        r.passed = false;
        r.reason = "capsule status is not active";
        return r;
    }

    if (!ctx.state.contains("use_count") || !ctx.state["use_count"].is_number_integer())
    {
        r.passed = false;
        r.reason = "state missing valid use_count";
        return r;
    }

    if (!ctx.state.contains("max_use") || !ctx.state["max_use"].is_number_integer())
    {
        r.passed = false;
        r.reason = "state missing valid max_use";
        return r;
    }

    int use_count = ctx.state["use_count"].get<int>();
    int max_use = ctx.state["max_use"].get<int>();

    if (use_count >= max_use)
    {
        r.passed = false;
        r.reason = "max use exceeded";
        return r;
    }

    r.passed = true;
    r.reason = "state check passed";

    std::cout << "[TEE][CHECK_STATE] passed, use_count = "
              << use_count << ", max_use = " << max_use << std::endl;
    return r;
}

TEEStepResult TEEEngine::executeAccessDecision(
    const TEEWorkflowContext &ctx,
    json &access_decision)
{
    TEEStepResult r;
    r.step_name = "ACCESS_DECISION";

    std::cout << "\n========== [TEE][ACCESS_DECISION] started ==========" << std::endl;

    try
    {
        if (!ctx.metadata.is_object())
        {
            r.passed = false;
            r.reason = "metadata is not object";
            std::cerr << "[TEE][ACCESS_DECISION] failed: "
                      << r.reason << std::endl;
            return r;
        }

        json access_request = ctx.access_request;

        if (!access_request.is_object())
        {
            access_request = json::object();
        }

        if (!access_request.contains("access_task_type") ||
            !access_request["access_task_type"].is_string())
        {
            access_request["access_task_type"] = "claim_review";
        }

        if (!access_request.contains("requested_output_scope") ||
            !access_request["requested_output_scope"].is_string())
        {
            access_request["requested_output_scope"] = "masked_record";
        }

        // 兼容新旧输出范围名称：
        // 前端/论文主线使用 summary_view / masked_record / raw_record；
        // 如果旧胶囊或旧前端传 aggregate / raw_evidence，则在这里统一转成新字段。
        // 注意：现在 DataClassification.cpp 已经支持新字段，不要再把 summary_view 转回 aggregate。
        std::string requested_scope_new =
            normalizeOutputScopeForTEE(
                access_request["requested_output_scope"].get<std::string>()
            );

        access_request["requested_output_scope"] = requested_scope_new;

        access_decision =
            decideAccessAuthForCapsule(ctx.metadata, access_request);

        // 决策完成后，将结果中的输出范围统一转换为新主线名称，供日志、前端和输出执行模块使用。
        std::vector<std::string> scope_fields = {
            "requested_output_scope",
            "allowed_output_scope",
            "effective_output_scope",
            "final_output_scope"
        };

        for (const auto &field : scope_fields)
        {
            if (access_decision.contains(field) &&
                access_decision[field].is_string())
            {
                access_decision[field] =
                    normalizeOutputScopeForTEE(access_decision[field].get<std::string>());
            }
        }

        if (access_decision.contains("access_allowed") &&
            access_decision["access_allowed"].is_boolean() &&
            !access_decision["access_allowed"].get<bool>())
        {
            std::cout << "[TEE][ACCESS_DECISION] access denied by capsule policy." << std::endl;
            std::cout << "[TEE][ACCESS_DECISION] deny_reason = "
                      << access_decision.value("deny_reason", "access denied") << std::endl;

            if (access_decision.contains("allowed_task_types"))
            {
                std::cout << "[TEE][ACCESS_DECISION] allowed_task_types = "
                          << access_decision["allowed_task_types"].dump() << std::endl;
            }

            std::cout << "[TEE][ACCESS_DECISION] full denied decision = "
                      << access_decision.dump(2) << std::endl;

            r.passed = false;
            r.reason = access_decision.value(
                "deny_reason",
                "access denied by capsule access policy"
            );
            return r;
        }

        std::cout << "[TEE][ACCESS_DECISION] access_task_type = "
                  << access_decision.value("access_task_type", "") << std::endl;

        std::cout << "[TEE][ACCESS_DECISION] requested_output_scope = "
                  << access_decision.value("requested_output_scope", "") << std::endl;

        std::cout << "[TEE][ACCESS_DECISION] matched_policy_branch = "
                  << access_decision.value("matched_policy_branch", "") << std::endl;

        if (access_decision.contains("required_claim_types"))
        {
            std::cout << "[TEE][ACCESS_DECISION] required_claim_types = "
                      << access_decision["required_claim_types"].dump() << std::endl;
        }

        if (access_decision.contains("claim_scores"))
        {
            std::cout << "[TEE][ACCESS_DECISION] claim_scores = "
                      << access_decision["claim_scores"].dump(2) << std::endl;
        }

        std::cout << "[TEE][ACCESS_DECISION] base_data_level = "
                  << access_decision.value("base_data_level", "") << std::endl;

        std::cout << "[TEE][ACCESS_DECISION] allowed_output_scope = "
                  << access_decision.value("allowed_output_scope", "") << std::endl;

        std::cout << "[TEE][ACCESS_DECISION] effective_output_scope = "
                  << access_decision.value("effective_output_scope", "") << std::endl;

        std::cout << "[TEE][ACCESS_DECISION] PTFa = "
                  << access_decision.value("PTFa", 0.0) << std::endl;

        std::cout << "[TEE][ACCESS_DECISION] PTFa_level = "
                  << access_decision.value("PTFa_level", "") << std::endl;

        std::cout << "[TEE][ACCESS_DECISION] required_auth_level = "
                  << access_decision.value("required_auth_level", "") << std::endl;

        std::cout << "[TEE][ACCESS_DECISION] proof_mode = "
                  << access_decision.value("proof_mode", "") << std::endl;

        std::cout << "[TEE][ACCESS_DECISION] final_output_scope = "
                  << access_decision.value("final_output_scope", "") << std::endl;

        std::cout << "[TEE][ACCESS_DECISION] full decision = "
                  << access_decision.dump(2) << std::endl;

        std::cout << "========== [TEE][ACCESS_DECISION] passed ==========\n" << std::endl;

        r.passed = true;
        r.reason = "access decision computed";
        return r;
    }
    catch (const std::exception &e)
    {
        r.passed = false;
        r.reason = std::string("access decision exception: ") + e.what();

        std::cerr << "[TEE][ACCESS_DECISION] failed: "
                  << r.reason << std::endl;
        return r;
    }
}

TEEStepResult TEEEngine::executeVerifyZKP(
    const TEEWorkflowContext &ctx,
    const json &access_decision)
{
    TEEStepResult r;
    r.step_name = "VERIFY_ZKP";

    std::cout << "\n========== [TEE][VERIFY_ZKP] started ==========" << std::endl;

    try
    {
        json request_ctx;
        request_ctx["dc_id"] = ctx.dc_id;
        request_ctx["requester_did"] = ctx.requester_did;
        request_ctx["operation"] = ctx.operation;
        request_ctx["timestamp"] = ctx.timestamp;
        request_ctx["nonce"] = ctx.nonce;
        request_ctx["state"] = ctx.state;

        if (ctx.access_request.is_object())
        {
            if (ctx.access_request.contains("access_task_type") &&
                ctx.access_request["access_task_type"].is_string())
            {
                request_ctx["access_task_type"] =
                    ctx.access_request["access_task_type"].get<std::string>();
            }

            if (ctx.access_request.contains("requested_output_scope") &&
                ctx.access_request["requested_output_scope"].is_string())
            {
                request_ctx["requested_output_scope"] =
                    ctx.access_request["requested_output_scope"].get<std::string>();
            }
        }

        std::cout << "[TEE][VERIFY_ZKP] request_ctx = "
                  << request_ctx.dump(2) << std::endl;

        std::cout << "[TEE][VERIFY_ZKP] public_input = "
                  << ctx.zkp_public_input.dump(2) << std::endl;

        std::cout << "[TEE][VERIFY_ZKP] proof = "
                  << ctx.zkp_proof.dump(2) << std::endl;

        ZKPVerifyResult verify_result =
            verifyMockZKPForCapsule(
                ctx.metadata,
                access_decision,
                request_ctx,
                ctx.zkp_public_input,
                ctx.zkp_proof
            );

        r.details = verify_result.details;

        if (!verify_result.passed)
        {
            r.passed = false;
            r.reason = verify_result.reason;

            std::cerr << "[TEE][VERIFY_ZKP] failed: "
                      << r.reason << std::endl;

            if (verify_result.details.is_object())
            {
                std::cerr << "[TEE][VERIFY_ZKP] details = "
                          << verify_result.details.dump(2) << std::endl;
            }

            return r;
        }

        r.passed = true;
        r.reason = verify_result.reason;
        r.details = verify_result.details;

        std::cout << "[TEE][VERIFY_ZKP] passed: "
                  << r.reason << std::endl;

        if (verify_result.details.is_object())
        {
            std::cout << "[TEE][VERIFY_ZKP] details = "
                      << verify_result.details.dump(2) << std::endl;
        }

        std::cout << "========== [TEE][VERIFY_ZKP] passed ==========\n" << std::endl;
        return r;
    }
    catch (const std::exception &e)
    {
        r.passed = false;
        r.reason = std::string("VERIFY_ZKP exception: ") + e.what();
        return r;
    }
    catch (...)
    {
        r.passed = false;
        r.reason = "VERIFY_ZKP unknown exception";
        return r;
    }
}

TEEStepResult TEEEngine::executeUnlock(const TEEWorkflowContext &ctx)
{
    TEEStepResult r;
    r.step_name = "UNLOCK";

    if (ctx.owner_did.empty())
    {
        r.passed = false;
        r.reason = "owner_did is empty";
        return r;
    }

    r.passed = true;
    r.reason = "unlock granted";
    std::cout << "[TEE][UNLOCK] passed." << std::endl;
    return r;
}

std::string TEEEngine::releaseKeyInsideTEE(const TEEWorkflowContext &ctx)//TEE 内部释放函数
{
    if (ctx.dc_id.empty())
    {
        std::cout << "[TEE][KEY_RELEASE] dc_id is empty." << std::endl;
        return "";
    }

    {
        std::lock_guard<std::mutex> lock(tee_key_store_mutex_);
        auto it = tee_key_store_.find(ctx.dc_id);
        if (it != tee_key_store_.end())
        {
            std::cout << "[TEE][KEY_RELEASE] key released from TEE internal store." << std::endl;
            return it->second;
        }
    }

    std::cout << "[TEE][KEY_RELEASE] key not found in TEE internal store, fetching from TEEKeyManager." << std::endl;

    std::string migrated_key = fetchKeyFromTEEKeyManager(ctx);
    if (migrated_key.empty())
    {
        std::cout << "[TEE][KEY_RELEASE] failed to fetch key from TEEKeyManager." << std::endl;
        return "";
    }

    {
        std::lock_guard<std::mutex> lock(tee_key_store_mutex_);
        tee_key_store_[ctx.dc_id] = migrated_key;
    }

    std::cout << "[TEE][KEY_RELEASE] key cached into TEE internal store successfully." << std::endl;
    std::cout << "[TEE][KEY_RELEASE] key released from TEE internal store after migration." << std::endl;

    return migrated_key;
}

std::string TEEEngine::fetchKeyFromTEEKeyManager(const TEEWorkflowContext &ctx)
{
    if (!ctx.metadata.is_object())
    {
        std::cout << "[TEE][KEY_RELEASE] metadata is not object." << std::endl;
        return "";
    }

    if (!ctx.metadata.contains("SymmetricEncryption") ||
        !ctx.metadata["SymmetricEncryption"].is_object())
    {
        std::cout << "[TEE][KEY_RELEASE] SymmetricEncryption missing." << std::endl;
        return "";
    }

    const auto &sym = ctx.metadata["SymmetricEncryption"];

    if (!sym.contains("KeyReleaseMode") || !sym["KeyReleaseMode"].is_string())
    {
        std::cout << "[TEE][KEY_RELEASE] KeyReleaseMode missing." << std::endl;
        return "";
    }

    std::string key_release_mode = sym["KeyReleaseMode"].get<std::string>();
    std::cout << "[TEE][KEY_RELEASE] KeyReleaseMode = " << key_release_mode << std::endl;

    if (key_release_mode != "TEE_AFTER_AUTH")
    {
        std::cout << "[TEE][KEY_RELEASE] unsupported KeyReleaseMode." << std::endl;
        return "";
    }

    auto channel = grpc::CreateChannel(
        "127.0.0.1:50058",
        grpc::InsecureChannelCredentials());

    auto stub = serverInteraction::TEEKeyManagerService::NewStub(channel);

    serverInteraction::ReleaseTEEKeyRequest req;
    serverInteraction::ReleaseTEEKeyResponse resp;
    grpc::ClientContext grpc_ctx;

    req.set_dc_id(ctx.dc_id);
    req.set_requester_did(ctx.requester_did);
    req.set_release_token("tee_workflow_release_token");

    auto status = stub->ReleaseTEEKey(&grpc_ctx, req, &resp);

    if (!status.ok())
    {
        std::cout << "[TEE][KEY_RELEASE] ReleaseTEEKey RPC failed: "
                  << status.error_message() << std::endl;
        return "";
    }

    if (!resp.success())
    {
        std::cout << "[TEE][KEY_RELEASE] TEEKeyManager returned failure: "
                  << resp.message() << std::endl;
        return "";
    }

    std::string key = resp.aes_key();

    if (key.empty())
    {
        std::cout << "[TEE][KEY_RELEASE] TEEKeyManager returned empty key." << std::endl;
        return "";
    }

    std::cout << "[TEE][KEY_RELEASE] key released from TEEKeyManager." << std::endl;
    std::cout << "[TEE][KEY_RELEASE] release_source = "
              << resp.release_source() << std::endl;

    return key;
}

// std::string TEEEngine::releaseKeyInsideTEE(const TEEWorkflowContext &ctx)
// {
//     if (!ctx.metadata.is_object())
//     {
//         std::cout << "[TEE][KEY_RELEASE] metadata is not object." << std::endl;
//         return "";
//     }

//     if (!ctx.metadata.contains("SymmetricEncryption") ||
//         !ctx.metadata["SymmetricEncryption"].is_object())
//     {
//         std::cout << "[TEE][KEY_RELEASE] SymmetricEncryption missing." << std::endl;
//         return "";
//     }

//     const auto &sym = ctx.metadata["SymmetricEncryption"];

//     if (!sym.contains("KeyReleaseMode") || !sym["KeyReleaseMode"].is_string())
//     {
//         std::cout << "[TEE][KEY_RELEASE] KeyReleaseMode missing." << std::endl;
//         return "";
//     }

//     std::string key_release_mode = sym["KeyReleaseMode"].get<std::string>();
//     std::cout << "[TEE][KEY_RELEASE] KeyReleaseMode = " << key_release_mode << std::endl;

//     if (key_release_mode != "TEE_AFTER_AUTH")
//     {
//         std::cout << "[TEE][KEY_RELEASE] unsupported KeyReleaseMode." << std::endl;
//         return "";
//     }

//     if (!sym.contains("MockDataKey") || !sym["MockDataKey"].is_string())
//     {
//         std::cout << "[TEE][KEY_RELEASE] MockDataKey missing." << std::endl;
//         return "";
//     }

//     std::string key = sym["MockDataKey"].get<std::string>();

//     if (key.empty())
//     {
//         std::cout << "[TEE][KEY_RELEASE] MockDataKey is empty." << std::endl;
//         return "";
//     }

//     std::cout << "[TEE][KEY_RELEASE] key released from TEE." << std::endl;
//     return key;
// }