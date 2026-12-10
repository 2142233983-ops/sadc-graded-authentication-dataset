#include "../../include/producer/producer.h"
#include "../../include/common/serviceAddress.h"
#include "../../include/common/EtcdStateStore.h"
#include "../../include/common/BlockchainStateStore.h"
#include "../../include/common/experimentConfig.h"
#include "../../include/common/DataClassification.h"
#include "../../include/tee/TEECapsulePackager.h"
#include <random>
#include <chrono>
#include <stdexcept>


static double phase7NowMsForProducer()
{
    return std::chrono::duration<double, std::milli>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}


static std::string generateRandomKey()
{
    const std::string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const int length = 32;
    std::string key;
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> dis(0, chars.size() - 1);
    for (int i = 0; i < length; ++i)
    {
        key += chars[dis(gen)];
    }
    return key;
}



grpc::Status ProducerServiceImpl::GenerateDataCapsule(::grpc::ServerContext *context, const serverInteraction::GenerateDataCapsuleRequest *dc_input,
                                                      serverInteraction::GenerateDataCapsuleResponse *reply)
{
    // policy
    std::string policy_str = dc_input->policy();
    json policy = stringToJson(policy_str);
    // attributes
    json attributes = stringToJson(dc_input->attributes());
    // owner_id
    std::string owner_id = dc_input->owner_id();
    // // user ID
    // std::string user_id = dc_input->user_id();
    std::string abe_policy = dc_input->abe_policy();
    // TODO: 在policy中读取加密算法
    EncryptAlgType cryptoalg = EncryptAlgType::Encrypt_AES256_CBC;
    // data
    std::string data = dc_input->data();
    int data_len = data.size();

    // ----------------------------------------------------------------------------------------
    // ------------------- 发送userID 给CertificateAuthority ,获得dc_id,k,E_k(pwd_userID) -------------------
    // ----------------------------------------------------------------------------------------
    DataCapsuleInitialInformationRequest send_user_id_request;
    send_user_id_request.set_user_id(owner_id); // TODO

    DataCapsuleInitialInformationResponse send_user_id_response;
    std::shared_ptr<Channel> channel = grpc::CreateChannel(CERTIFICATE_AURTHORITY_ADDRESS, grpc::InsecureChannelCredentials());
    std::unique_ptr<CertificateAuthorityService::Stub> ca_stub_ = CertificateAuthorityService::NewStub(channel);
    ClientContext ca_context;
    Status datacapsule_initial_status = ca_stub_->GetDataCapsuleInitialInformation(&ca_context, send_user_id_request, &send_user_id_response);
    if (!datacapsule_initial_status.ok())
    {
        std::cout << datacapsule_initial_status.error_message() << std::endl;
        return grpc::Status(grpc::NOT_FOUND, "[Error] Get Data Capsule InitialInformation Failed!");
    }

    // std::string encrypted_password = send_user_id_response.encrypted_password();

    // encrypted_password = base64Encode(reinterpret_cast<const unsigned char *>(encrypted_password.data()), encrypted_password.size());
    std::string dc_id = send_user_id_response.dc_id();
    // std::string key = send_user_id_response.encryption_key();

    std::cout << "接收到CA发来的数据胶囊ID为 " << dc_id << std::endl;
    // std::cout << "接收到CA发来的数据胶囊密钥为 " << key << std::endl;

    // 生成32位随机密钥
    std::string key = generateRandomKey();

    // ----------------------------------------------------------------------------------------
    // ------------------------------- 发送 dc_id,state 给 Etcd --------------------------------
    // ----------------------------------------------------------------------------------------
    //json dc_state = json::parse(dc_input->state());

    // json etcd_state;
    // etcd_state["OwnerID"] = dc_input->owner_id();
    // etcd_state["UsableTimes"] = dc_state["UsableTimes"];

    // SendDataCapsuleStateRequest send_datacapsuel_state_request;
    // send_datacapsuel_state_request.set_dc_id(dc_id);
    // send_datacapsuel_state_request.set_state(etcd_state.dump());

    // std::shared_ptr<Channel> etcd_channel = grpc::CreateChannel(ETCD_SERVICE_ADDRESS, grpc::InsecureChannelCredentials());
    // std::unique_ptr<EtcdService::Stub> etcd_stub_ = EtcdService::NewStub(etcd_channel);
    // ClientContext etcd_context;
    // SendDataCapsuleStateResponse send_datacapsuel_state_response;
    // Status send_states_status = etcd_stub_->SendDataCapsuleState(&etcd_context, send_datacapsuel_state_request, &send_datacapsuel_state_response);
    // if (!send_states_status.ok())
    // {
    //     std::cout << send_states_status.error_message() << std::endl;
    //     return grpc::Status(grpc::NOT_FOUND, "[Error] Send Data Capsule State Failed!");
    // }
    

    // 客户端连接不要使用 0.0.0.0，改用 127.0.0.1
    json dc_state = json::parse(dc_input->state());

    //EtcdStateStore state_store("127.0.0.1", "50053");

    std::string state_backend = ExperimentConfig::getStateBackend();

    CapsuleState capsule_state;
    capsule_state.dc_id = dc_id;
    capsule_state.owner_did = dc_input->owner_id();
    capsule_state.status = "active";
    capsule_state.use_count = 0;
    capsule_state.max_use = dc_state.value("UsableTimes", 1);
    capsule_state.revoked = false;
    capsule_state.last_access_time = "";
    capsule_state.capsule_hash = "";
    capsule_state.exists = true;

    bool state_ok = false;
    double register_submit_start_ms = phase7NowMsForProducer();

    if (state_backend == "etcd")
    {
        EtcdStateStore state_store("127.0.0.1", "50053");
        state_ok = state_store.RegisterCapsule(capsule_state);
    }
    else if (state_backend == "blockchain")
    {
        BlockchainStateStore state_store;
        state_ok = state_store.RegisterCapsule(capsule_state);
    }
    else
    {
        std::cerr << "[Producer] Unknown state backend: " << state_backend << std::endl;
        return grpc::Status(grpc::NOT_FOUND, "[Error] Unknown state backend!");
    }

    double register_submit_ms = phase7NowMsForProducer() - register_submit_start_ms;

    if (!state_ok)
    {
        std::cerr << "[Producer] Failed to register initial capsule state!" << std::endl;
        return grpc::Status(grpc::NOT_FOUND, "[Error] Send Data Capsule State Failed!");
    }

    std::cout << "[Producer] Initial capsule state registered successfully via "
            << state_backend << " backend." << std::endl;
    
   

    // CapsuleState capsule_state;
    // capsule_state.dc_id = dc_id;
    // capsule_state.owner_did = dc_input->owner_id();
    // capsule_state.usable_times = dc_state["UsableTimes"];

   
    // if (!state_store.SendCapsuleState(dc_id, capsule_state))
    // {
    //     std::cerr << "[Producer] Failed to store initial capsule state via EtcdStateStore!" << std::endl;
    //     return grpc::Status(grpc::NOT_FOUND, "[Error] Send Data Capsule State Failed!");
    // }

    // std::cout << "[Producer] Initial capsule state stored via EtcdStateStore successfully." << std::endl;
    
#ifdef DEBUG
    std::cout << send_datacapsuel_state_response.result() << std::endl;
#endif
    // ----------------------------------------------------------------------------------------
    // Current Phase7 mainline key management bypasses legacy AA/CP-ABE conversion.
    // The TEE Packager creates the AES key and Producer registers it with TEEKeyManager.
    // ----------------------------------------------------------------------------------------
    // ------------------------------- gendatacapsule -----------------------------------------
    // ----------------------------------------------------------------------------------------
    json production_metrics = json::object();
    production_metrics["metrics_schema_version"] = "phase7_d_production_v1";
    production_metrics["input_payload_bytes"] = static_cast<unsigned long long>(data.size());
    production_metrics["register_submit_ms"] = register_submit_ms;
    production_metrics["register_confirmation_ms"] = nullptr;
    production_metrics["register_confirmation_supported"] = false;
    json data_capsule;
    try
    {
        data_capsule = genDataCapsule(dc_id, pro_tee_id, owner_id, policy, cryptoalg, data, data_len, key, attributes, "", "", &production_metrics);
    }
    catch (const std::invalid_argument &e)
    {
        std::cerr << "[Producer][GenerateDataCapsule] invalid argument: " << e.what() << std::endl;
        reply->set_res("[Error] GenerateDataCapsule invalid argument");
        reply->set_production_metrics_json(production_metrics.dump());
        return grpc::Status(grpc::INVALID_ARGUMENT, e.what());
    }
    catch (const std::exception &e)
    {
        std::cerr << "[Producer][GenerateDataCapsule] failed precondition: " << e.what() << std::endl;
        reply->set_res("[Error] GenerateDataCapsule failed precondition");
        reply->set_production_metrics_json(production_metrics.dump());
        return grpc::Status(grpc::FAILED_PRECONDITION, e.what());
    }

    if (data_capsule.contains("error"))
    {
        std::string message = data_capsule.value("message", data_capsule.value("error", "GenerateDataCapsule failed"));
        std::cerr << "[Producer][GenerateDataCapsule] " << message << std::endl;
        reply->set_res("[Error] GenerateDataCapsule failed");
        reply->set_production_metrics_json(production_metrics.dump());
        return grpc::Status(grpc::FAILED_PRECONDITION, message);
    }

    
    // ----------------------------------------------------------------------------------------
    // ------------------------------- 发送 dc 给 Cloud Server --------------------------------
    // ----------------------------------------------------------------------------------------
    StoreDataCapsuleRequest store_datacapsuel_request;
    StoreDataCapsuleResponse store_datacapsuel_response;
    store_datacapsuel_request.set_dc_id(dc_id);
    std::string capsule_payload_json = data_capsule.dump();
    production_metrics["producer_capsule_json_bytes"] = static_cast<unsigned long long>(capsule_payload_json.size());
    store_datacapsuel_request.set_data_capsule(capsule_payload_json);
    std::shared_ptr<Channel> cloude_channel = grpc::CreateChannel(CLOUD_SERVICE_ADDRESS, grpc::InsecureChannelCredentials());
    std::unique_ptr<CloudStorageService::Stub> cloud_stub_ = CloudStorageService::NewStub(cloude_channel);
    ClientContext cloudstorage_context;
    double cloud_write_start_ms = phase7NowMsForProducer();
    Status store_datacapsule_status = cloud_stub_->StoreDataCapsule(&cloudstorage_context, store_datacapsuel_request, &store_datacapsuel_response);
    production_metrics["cloud_write_ms"] = phase7NowMsForProducer() - cloud_write_start_ms;
    if (store_datacapsule_status.ok())
    {
        production_metrics["cloud_object_bytes"] = static_cast<unsigned long long>(store_datacapsuel_response.cloud_object_bytes());
        production_metrics["capsule_artifact_bytes"] = static_cast<unsigned long long>(store_datacapsuel_response.cloud_object_bytes());
    }
    else
    {
        production_metrics["cloud_object_bytes"] = nullptr;
        production_metrics["capsule_artifact_bytes"] = nullptr;
    }
    std::string res = "";
    if (store_datacapsule_status.ok())
    {
        res = "[Success] GenerateDataCapsule success! DCID: " + dc_id;
        reply->set_res(res);
        reply->set_dc_id(dc_id);
        reply->set_production_metrics_json(production_metrics.dump());
        return Status::OK;
    }
    else
    {
        res = "[Error] GenerateDataCapsule Failed!";
        reply->set_res(res);
        reply->set_production_metrics_json(production_metrics.dump());
        std::cout << store_datacapsule_status.error_message() << std::endl;
        return grpc::Status(grpc::NOT_FOUND, "[Error] GenerateDataCapsule Failed!"); // 改
    }
}

std::string initialTEE()
{
    std::shared_ptr<Channel> channel = grpc::CreateChannel(CERTIFICATE_AURTHORITY_ADDRESS, grpc::InsecureChannelCredentials());
    std::unique_ptr<CertificateAuthorityService::Stub> ca_stub_ = CertificateAuthorityService::NewStub(channel);

    //     std::string pubKeyStr =
    std::string pubKeyStr = readFromFile("../../keys/sign.key");

    InitializeTEERequest request;
    request.set_public_key(pubKeyStr);
    InitializeTEEResponse response;
    grpc::ClientContext context;
    grpc::Status status = ca_stub_->InitializeTEE(&context, request, &response);
    if (status.ok())
    {
        std::cout << "收到分配到TEE ID为: " << response.tee_id() << std::endl;
        std::cout << "收到数字证书: " << response.sign_certificate() << std::endl;
        return response.tee_id();
    }
    else
    {
        std::cerr << "InitializeTEE RPC failed: " << status.error_message() << std::endl;
        return "";
    }
}

void runProducerServer()
{
    std::string server_address(PRODUCER_SERVICE_ADDRESS);
    std::string tee_id = initialTEE();
    ProducerServiceImpl service(tee_id);
    ServerBuilder builder;
    builder.AddListeningPort(server_address, grpc::InsecureServerCredentials());
    builder.RegisterService(&service);
    std::unique_ptr<Server> server(builder.BuildAndStart());
    std::cout << "Producer Server listening on " << server_address << std::endl;
    server->Wait();
}

static int outputScopeRankForProducer(const std::string &scope)
{
    if (scope == "aggregate")
    {
        return 1;
    }

    if (scope == "masked_record")
    {
        return 2;
    }

    if (scope == "raw_evidence")
    {
        return 3;
    }

    return 2; // 默认 masked_record
}

static std::string rankToOutputScopeForProducer(int rank)
{
    if (rank <= 1)
    {
        return "aggregate";
    }

    if (rank == 2)
    {
        return "masked_record";
    }

    return "raw_evidence";
}

static void addUniqueTaskForProducer(json &tasks, const std::string &task)
{
    if (!tasks.is_array())
    {
        tasks = json::array();
    }

    for (const auto &item : tasks)
    {
        if (item.is_string() && item.get<std::string>() == task)
        {
            return;
        }
    }

    tasks.push_back(task);
}

static std::string getProfileStringForProducer(
    const json &profile,
    const std::string &key,
    const std::string &default_value = "")
{
    try
    {
        if (profile.is_object() && profile.contains(key))
        {
            if (profile[key].is_string())
            {
                return profile[key].get<std::string>();
            }

            if (profile[key].is_number_integer())
            {
                return std::to_string(profile[key].get<int>());
            }

            if (profile[key].is_number_float())
            {
                return std::to_string(profile[key].get<double>());
            }
        }
    }
    catch (...)
    {
    }

    return default_value;
}

static int getProfileIntForProducer(
    const json &profile,
    const std::string &key,
    int default_value = 0)
{
    try
    {
        if (profile.is_object() && profile.contains(key))
        {
            if (profile[key].is_number_integer())
            {
                return profile[key].get<int>();
            }

            if (profile[key].is_number_float())
            {
                return static_cast<int>(profile[key].get<double>());
            }

            if (profile[key].is_string())
            {
                std::string value = profile[key].get<std::string>();

                if (value == "1" || value == "true" || value == "TRUE")
                {
                    return 1;
                }

                if (value == "0" || value == "false" || value == "FALSE" || value.empty())
                {
                    return 0;
                }

                try
                {
                    return std::stoi(value);
                }
                catch (...)
                {
                    return default_value;
                }
            }
        }
    }
    catch (...)
    {
    }

    return default_value;
}

static bool profileFlagTrueForProducer(
    const json &profile,
    const std::string &key)
{
    return getProfileIntForProducer(profile, key, 0) == 1;
}

json getContentProfileFromClassificationForProducer(const json &classification)
{
    try
    {
        if (classification.is_object() &&
            classification.contains("content_profile") &&
            classification["content_profile"].is_object())
        {
            return classification["content_profile"];
        }
    }
    catch (...)
    {
    }

    return json::object();
}

static bool stringInForProducer(
    const std::string &value,
    const std::vector<std::string> &candidates)
{
    for (const auto &candidate : candidates)
    {
        if (value == candidate)
        {
            return true;
        }
    }

    return false;
}

bool hasIdentityOrPolicyTriggerForProducer(const json &p)
{
    if (profileFlagTrueForProducer(p, "content_has_driver_did") ||
        profileFlagTrueForProducer(p, "content_has_vehicle_did") ||
        profileFlagTrueForProducer(p, "content_has_plate_hash") ||
        profileFlagTrueForProducer(p, "content_has_vin_hash") ||
        profileFlagTrueForProducer(p, "content_has_policy_info"))
    {
        return true;
    }

    std::string driver_level = getProfileStringForProducer(p, "content_driver_identity_level", "none");
    std::string vehicle_level = getProfileStringForProducer(p, "content_vehicle_identity_level", "none");
    std::string policy_level = getProfileStringForProducer(p, "content_policy_info_level", "none");

    if (stringInForProducer(driver_level, {"did"}))
    {
        return true;
    }

    if (stringInForProducer(vehicle_level, {
            "vehicle_did",
            "plate_hash",
            "vin_hash",
            "plate_and_vin_hash"
        }))
    {
        return true;
    }

    if (stringInForProducer(policy_level, {
            "policy_hash",
            "insurance_relation",
            "claim_record"
        }))
    {
        return true;
    }

    return false;
}

bool hasLocationOrTrajectoryTriggerForProducer(const json &p)
{
    if (profileFlagTrueForProducer(p, "content_has_precise_location") ||
        profileFlagTrueForProducer(p, "content_has_trajectory"))
    {
        return true;
    }

    std::string location = getProfileStringForProducer(p, "content_location_granularity", "none");
    std::string trajectory = getProfileStringForProducer(p, "content_trajectory_granularity", "none");

    if (stringInForProducer(location, {
            "precise_gps",
            "single_point"
        }))
    {
        return true;
    }

    if (stringInForProducer(trajectory, {
            "short_event",
            "accident_window",
            "full_trip"
        }))
    {
        return true;
    }

    return false;
}

bool hasFullTrajectoryTriggerForProducer(const json &p)
{
    std::string trajectory = getProfileStringForProducer(p, "content_trajectory_granularity", "none");
    return trajectory == "full_trip";
}

bool hasRawEvidenceTriggerForProducer(const json &p)
{
    if (profileFlagTrueForProducer(p, "content_has_raw_edr") ||
        profileFlagTrueForProducer(p, "content_has_camera_video") ||
        profileFlagTrueForProducer(p, "content_has_radar_data"))
    {
        return true;
    }

    std::string edr = getProfileStringForProducer(p, "content_edr_data_level", "none");
    std::string video = getProfileStringForProducer(p, "content_video_data_level", "none");
    std::string radar = getProfileStringForProducer(p, "content_radar_data_level", "none");
    std::string trajectory = getProfileStringForProducer(p, "content_trajectory_granularity", "none");

    if (stringInForProducer(edr, {"raw", "key_events"}))
    {
        return true;
    }

    if (stringInForProducer(video, {"raw_video", "raw"}))
    {
        return true;
    }

    if (stringInForProducer(radar, {"raw", "raw_radar", "key_events"}))
    {
        return true;
    }

    if (trajectory == "full_trip")
    {
        return true;
    }

    return false;
}

bool hasInjuryTriggerForProducer(const json &p)
{
    if (profileFlagTrueForProducer(p, "content_has_injury_info"))
    {
        return true;
    }

    std::string injury = getProfileStringForProducer(p, "content_injury_info_level", "none");

    return stringInForProducer(injury, {
        "injury_flag",
        "injury_type",
        "injury_detail",
        "detailed_injury"
    });
}

bool hasDetailedInjuryTriggerForProducer(const json &p)
{
    std::string injury = getProfileStringForProducer(p, "content_injury_info_level", "none");

    return stringInForProducer(injury, {
        "injury_detail",
        "detailed_injury"
    });
}

bool hasLiabilityTriggerForProducer(const json &p)
{
    if (profileFlagTrueForProducer(p, "content_has_liability_description"))
    {
        return true;
    }

    std::string liability = getProfileStringForProducer(p, "content_liability_info_level", "none");

    return stringInForProducer(liability, {
        "simple_flag",
        "responsibility_summary",
        "liability_detail",
        "detailed_report"
    });
}

bool hasDetailedLiabilityTriggerForProducer(const json &p)
{
    std::string liability = getProfileStringForProducer(p, "content_liability_info_level", "none");

    return stringInForProducer(liability, {
        "liability_detail",
        "detailed_report"
    });
}

bool hasClaimAmountTriggerForProducer(const json &p)
{
    if (profileFlagTrueForProducer(p, "content_has_claim_amount"))
    {
        return true;
    }

    std::string claim_amount = getProfileStringForProducer(p, "content_claim_amount_level", "none");

    return stringInForProducer(claim_amount, {
        "range",
        "exact_amount"
    });
}

bool hasFatalTriggerForProducer(const json &p)
{
    int collision_severity = getProfileIntForProducer(p, "collision_severity", 3);
    int max_casualty_severity = getProfileIntForProducer(p, "max_casualty_severity", 3);

    return collision_severity == 1 || max_casualty_severity == 1;
}

bool hasSeriousOrMultiCasualtyTriggerForProducer(const json &p)
{
    int collision_severity = getProfileIntForProducer(p, "collision_severity", 3);
    int max_casualty_severity = getProfileIntForProducer(p, "max_casualty_severity", 3);
    int number_of_casualties = getProfileIntForProducer(p, "number_of_casualties", 0);

    return collision_severity == 2 ||
           max_casualty_severity == 2 ||
           number_of_casualties >= 2;
}

bool hasPoliceTriggerForProducer(const json &p)
{
    int police_attend =
        getProfileIntForProducer(
            p,
            "did_police_officer_attend_scene_of_accident",
            0
        );

    return police_attend == 1;
}

json recommendAccessTaskTypesByBaseLevelForProducer(
    const std::string &base_data_level,
    const json &classification)
{
    json tasks = json::array();

    // ----------------------------------------------------
    // 第一层：按 base_data_level 给出基础推荐
    // ----------------------------------------------------
    if (base_data_level == "low")
    {
        addUniqueTaskForProducer(tasks, "statistics");
        addUniqueTaskForProducer(tasks, "research_analysis");
        addUniqueTaskForProducer(tasks, "business_analysis");
        addUniqueTaskForProducer(tasks, "claim_review");
    }
    else if (base_data_level == "medium")
    {
        addUniqueTaskForProducer(tasks, "statistics");
        addUniqueTaskForProducer(tasks, "claim_review");
        addUniqueTaskForProducer(tasks, "repair_assessment");
        addUniqueTaskForProducer(tasks, "accident_recheck");
        addUniqueTaskForProducer(tasks, "regulatory_audit");
    }
    else if (base_data_level == "high")
    {
        addUniqueTaskForProducer(tasks, "statistics");
        addUniqueTaskForProducer(tasks, "owner_view");
        addUniqueTaskForProducer(tasks, "regulatory_audit");
        addUniqueTaskForProducer(tasks, "law_enforcement");
        addUniqueTaskForProducer(tasks, "liability_investigation");
        addUniqueTaskForProducer(tasks, "judicial_investigation");
    }
    else
    {
        addUniqueTaskForProducer(tasks, "statistics");
        addUniqueTaskForProducer(tasks, "claim_review");
        addUniqueTaskForProducer(tasks, "repair_assessment");
        addUniqueTaskForProducer(tasks, "accident_recheck");
        addUniqueTaskForProducer(tasks, "regulatory_audit");
    }

    json p = getContentProfileFromClassificationForProducer(classification);

    // ----------------------------------------------------
    // 第二层：身份 / 车辆 / 保单触发
    // ----------------------------------------------------
    if (hasIdentityOrPolicyTriggerForProducer(p))
    {
        addUniqueTaskForProducer(tasks, "claim_review");
        addUniqueTaskForProducer(tasks, "repair_assessment");
        addUniqueTaskForProducer(tasks, "accident_recheck");

        std::cout << "[Producer][RecommendPolicy] identity/policy trigger detected, "
                  << "add claim_review, repair_assessment, accident_recheck."
                  << std::endl;
    }

    // ----------------------------------------------------
    // 第三层：位置 / 轨迹触发
    // ----------------------------------------------------
    if (hasLocationOrTrajectoryTriggerForProducer(p))
    {
        addUniqueTaskForProducer(tasks, "accident_recheck");
        addUniqueTaskForProducer(tasks, "liability_investigation");

        std::cout << "[Producer][RecommendPolicy] location/trajectory trigger detected, "
                  << "add accident_recheck, liability_investigation."
                  << std::endl;
    }

    if (hasFullTrajectoryTriggerForProducer(p))
    {
        addUniqueTaskForProducer(tasks, "judicial_investigation");

        std::cout << "[Producer][RecommendPolicy] full trajectory trigger detected, "
                  << "add judicial_investigation."
                  << std::endl;
    }

    // ----------------------------------------------------
    // 第四层：原始证据触发
    // ----------------------------------------------------
    if (hasRawEvidenceTriggerForProducer(p))
    {
        addUniqueTaskForProducer(tasks, "law_enforcement");
        addUniqueTaskForProducer(tasks, "liability_investigation");
        addUniqueTaskForProducer(tasks, "judicial_investigation");

        // raw_evidence_access 比较敏感，只在 high / fatal 场景下自动推荐。
        if (base_data_level == "high" || hasFatalTriggerForProducer(p))
        {
            addUniqueTaskForProducer(tasks, "raw_evidence_access");
        }

        std::cout << "[Producer][RecommendPolicy] raw evidence trigger detected, "
                  << "add law_enforcement, liability_investigation, judicial_investigation"
                  << " and maybe raw_evidence_access."
                  << std::endl;
    }

    // ----------------------------------------------------
    // 第五层：伤情触发
    // ----------------------------------------------------
    if (hasInjuryTriggerForProducer(p))
    {
        addUniqueTaskForProducer(tasks, "claim_review");
        addUniqueTaskForProducer(tasks, "repair_assessment");
        addUniqueTaskForProducer(tasks, "liability_investigation");

        std::cout << "[Producer][RecommendPolicy] injury trigger detected, "
                  << "add claim_review, repair_assessment, liability_investigation."
                  << std::endl;
    }

    if (hasDetailedInjuryTriggerForProducer(p))
    {
        addUniqueTaskForProducer(tasks, "judicial_investigation");

        std::cout << "[Producer][RecommendPolicy] detailed injury trigger detected, "
                  << "add judicial_investigation."
                  << std::endl;
    }

    // ----------------------------------------------------
    // 第六层：责任触发
    // ----------------------------------------------------
    if (hasLiabilityTriggerForProducer(p))
    {
        addUniqueTaskForProducer(tasks, "accident_recheck");
        addUniqueTaskForProducer(tasks, "liability_investigation");

        std::cout << "[Producer][RecommendPolicy] liability trigger detected, "
                  << "add accident_recheck, liability_investigation."
                  << std::endl;
    }

    if (hasDetailedLiabilityTriggerForProducer(p))
    {
        addUniqueTaskForProducer(tasks, "judicial_investigation");

        std::cout << "[Producer][RecommendPolicy] detailed liability trigger detected, "
                  << "add judicial_investigation."
                  << std::endl;
    }

    // ----------------------------------------------------
    // 第七层：理赔金额触发
    // ----------------------------------------------------
    if (hasClaimAmountTriggerForProducer(p))
    {
        addUniqueTaskForProducer(tasks, "claim_review");
        addUniqueTaskForProducer(tasks, "repair_assessment");

        std::cout << "[Producer][RecommendPolicy] claim amount trigger detected, "
                  << "add claim_review, repair_assessment."
                  << std::endl;
    }

    // ----------------------------------------------------
    // 第八层：警方 / 严重事故触发
    // ----------------------------------------------------
    // fatal 才推荐 judicial_investigation。
    // 警方到场只说明可能需要执法复核/监管审计，不应直接开放司法调查或原始证据。
    if (hasFatalTriggerForProducer(p))
    {
        addUniqueTaskForProducer(tasks, "law_enforcement");
        addUniqueTaskForProducer(tasks, "law_enforcement_review");
        addUniqueTaskForProducer(tasks, "regulatory_audit");
        addUniqueTaskForProducer(tasks, "judicial_investigation");

        std::cout << "[Producer][RecommendPolicy] fatal trigger detected, "
                << "add law_enforcement, law_enforcement_review, "
                << "regulatory_audit, judicial_investigation."
                << std::endl;
    }
    else
    {
        if (hasPoliceTriggerForProducer(p))
        {
            addUniqueTaskForProducer(tasks, "law_enforcement_review");
            addUniqueTaskForProducer(tasks, "regulatory_audit");

            std::cout << "[Producer][RecommendPolicy] police attendance trigger detected, "
                    << "add law_enforcement_review, regulatory_audit."
                    << std::endl;
        }

        if (hasSeriousOrMultiCasualtyTriggerForProducer(p))
        {
            addUniqueTaskForProducer(tasks, "law_enforcement_review");
            addUniqueTaskForProducer(tasks, "regulatory_audit");

            std::cout << "[Producer][RecommendPolicy] serious/multi-casualty trigger detected, "
                    << "add law_enforcement_review, regulatory_audit."
                    << std::endl;
        }
    }

    std::cout << "[Producer][RecommendPolicy] final recommended tasks = "
              << tasks.dump() << std::endl;

    return tasks;
}

std::string recommendMaxOutputScopeByBaseLevelForProducer(
    const std::string &base_data_level,
    const json &classification)
{
    json p = getContentProfileFromClassificationForProducer(classification);

    // high 数据默认推荐 raw_evidence，但最终仍可被数据拥有者收紧。
    if (base_data_level == "high")
    {
        std::cout << "[Producer][RecommendPolicy] base_data_level high, "
                  << "recommend max_output_scope = raw_evidence."
                  << std::endl;

        return "raw_evidence";
    }

    // 只有原始证据或 fatal 才把推荐最高输出范围提升为 raw_evidence。
    // 警方到场本身不等于允许原始证据输出。
    if (hasRawEvidenceTriggerForProducer(p) ||
        hasFatalTriggerForProducer(p))
    {
        std::cout << "[Producer][RecommendPolicy] raw/fatal trigger detected, "
                  << "recommend max_output_scope = raw_evidence."
                  << std::endl;

        return "raw_evidence";
    }

    // low / medium 默认 masked_record，避免自动过度开放。
    std::cout << "[Producer][RecommendPolicy] recommend max_output_scope = masked_record."
              << std::endl;

    return "masked_record";
}

static json getAllowedTaskTypesFromAttributes(
    const json &attributes,
    const json &default_access_policy,
    const std::string &base_data_level,
    const json &classification)
{
    (void)default_access_policy;
    json allowed_tasks = json::array();

    // 1. 如果前端明确传了非空 allowed_access_task_types，则以用户选择为准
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

        std::cout << "[Producer][AccessPolicy] use owner selected access tasks = "
                  << allowed_tasks.dump() << std::endl;

        return allowed_tasks;
    }

    // 2. 如果前端没有传，或者传了空数组，则根据 base_data_level 自动推荐
    allowed_tasks =
        recommendAccessTaskTypesByBaseLevelForProducer(
            base_data_level,
            classification
        );

    std::cout << "[Producer][AccessPolicy] no owner selected access tasks, "
              << "use recommended tasks by base_data_level = "
              << base_data_level << ", tasks = "
              << allowed_tasks.dump() << std::endl;

    return allowed_tasks;
}

static bool jsonArrayContainsStringForProducer(const json &arr, const std::string &value)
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



json genDataCapsule(
    const std::string &dc_id,           // 胶囊ID
    const std::string &producer_tee_id, // Producer TEE ID
    const std::string &owner_id,        // ⭐ 新增这一行
    const json &policy,                 // 数据胶囊的访问策略
    EncryptAlgType crypto_alg,          // 明文加密算法
    const std::string &plain_data,      // 胶囊明文
    unsigned long long data_len,        // 没用到
    const std::string &legacy_encrypt_key,     // 加密胶囊明文的对称密钥（也是加密password的密钥）
    const json &attributes,
    const std::string &converted_policy1, // 第一层ABE加密的访问策略
    const std::string &converted_policy2,  // 第二层ABE加密的访问策略
    json *production_metrics
)
{
    // -------------------------------
    // TEE Packager：可信打包核心
    // -------------------------------
    // legacy_encrypt_key 是旧 Producer 外部生成 key 的参数。
    // 从这一版开始，真正用于数据加密和后续密钥注册的是 TEE Packager 内部生成的 key。
    (void)legacy_encrypt_key;

    TEECapsulePackagerResult tee_pack =
        teePackageCapsuleInTrustedDomain(
            plain_data,
            attributes
        );

    if (!tee_pack.success)
    {
        std::cerr << "[Producer][TEEPackager] failed: "
                  << tee_pack.message << std::endl;

        json error_capsule;
        error_capsule["error"] = "TEE Packager failed";
        error_capsule["message"] = tee_pack.message;
        return error_capsule;
    }

    if (production_metrics != nullptr)
    {
        (*production_metrics)["tee_packager_total_ms"] = tee_pack.tee_packager_total_ms;
        (*production_metrics)["encryption_ms"] = tee_pack.encryption_ms;
        (*production_metrics)["packaging_overhead_ms"] =
            tee_pack.tee_packager_total_ms > tee_pack.encryption_ms
                ? tee_pack.tee_packager_total_ms - tee_pack.encryption_ms
                : 0.0;
        (*production_metrics)["packaging_overhead_derived"] = true;
        (*production_metrics)["encrypted_payload_bytes"] = tee_pack.encrypted_payload_bytes;
        (*production_metrics)["PTEEID"] = producer_tee_id;
    }

    std::string encrypt_key = tee_pack.aes_key;
    std::string ciphertext_base64_data = tee_pack.ciphertext_base64_data;
    std::string iv_base64_data = tee_pack.iv_base64_data;

    std::cout << "[Producer][TEEPackager] trusted packaging success." << std::endl;
    std::cout << "[Producer][TEEPackager] plain_data length: "
              << plain_data.length() << std::endl;
    std::cout << "[Producer][TEEPackager] AES key generated inside TEE Packager: protected" << std::endl;
    std::cout << "[Producer][TEEPackager] AESIV_data: protected" << std::endl;
    std::cout << "[Producer][TEEPackager] ciphertext(base64) first32: "
              << ciphertext_base64_data.substr(0, 32) << "..." << std::endl;



    // ⭐ 新增：把 key 注册到 TEEKeyManager，不再存入 CA
    {
        auto channel = grpc::CreateChannel("127.0.0.1:50058", grpc::InsecureChannelCredentials());
        auto stub = serverInteraction::TEEKeyManagerService::NewStub(channel);

        serverInteraction::RegisterTEEKeyRequest req;
        serverInteraction::RegisterTEEKeyResponse resp;
        grpc::ClientContext ctx;

        req.set_dc_id(dc_id);
        req.set_owner_did(owner_id);
        req.set_aes_key(encrypt_key);

        auto status = stub->RegisterTEEKey(&ctx, req, &resp);

        if (!status.ok() || !resp.success())
        {
            const std::string failure_reason =
                status.ok() ? resp.message() : status.error_message();
            std::cerr << "[Producer] RegisterTEEKey failed: "
                    << failure_reason
                    << std::endl;
            throw std::runtime_error("RegisterTEEKey failed: " + failure_reason);
        }

        std::cout << "[Producer] Capsule key registered into TEEKeyManager successfully." << std::endl;
    }



    // Current mainline: no legacy CP-ABE ciphertext is generated.
    // The AES key is protected by TEEKeyManager and released only after TEE auth.




    // 生成数据胶囊 --------------大部分保留
    json data_capsule;
    data_capsule["MetaData"]["DCID"] = dc_id;
    data_capsule["MetaData"]["PTEEID"] = producer_tee_id;
    data_capsule["MetaData"]["Policy"] = policy;
    data_capsule["MetaData"]["DataIntro"]["DataDescription"] = attributes["DataDescription"];
    data_capsule["MetaData"]["DataIntro"]["Columns"] = attributes["Columns"];
    data_capsule["MetaData"]["DataIntro"]["DataLen"] = plain_data.length();
    data_capsule["MetaData"]["SymmetricEncryption"]["CryptoAlg"] = crypto_alg;
    data_capsule["MetaData"]["SymmetricEncryption"]["AESIV_data"] = iv_base64_data;

    // -------------------------------
    // 数据分级 + DID + Workflow + 后续分级 ZKP 预留 metadata
    // -------------------------------
    data_capsule["MetaData"]["OwnerDID"] = owner_id;

    // 1. 胶囊生成阶段：基础数据分级
    // 现在 classification 由 TEE Packager 产生，Producer 不再重复计算。
    json classification = tee_pack.classification;
    data_capsule["MetaData"]["classification"] = classification;

    std::string base_data_level = tee_pack.base_data_level;

    // 2. 兼容旧字段：DataLevel / ProofMode
    data_capsule["MetaData"]["DataLevel"] = tee_pack.legacy_data_level;
    data_capsule["MetaData"]["BaseDataLevel"] = base_data_level;

    // 注意：这里的 ProofMode 只是“基础等级默认推荐值”，不是最终访问阶段 proof_mode_final。
    data_capsule["MetaData"]["ProofMode"] = tee_pack.default_proof_mode;

    // 3. 访问策略、输出范围策略、证明模式策略
    // 现在这些策略由 TEE Packager 产生，Producer 只负责写入 metadata。
    json final_access_policy = tee_pack.access_policy;
    json final_output_scope_policy = tee_pack.output_scope_policy;

    data_capsule["MetaData"]["access_policy"] = final_access_policy;
    data_capsule["MetaData"]["output_scope_policy"] = final_output_scope_policy;
    data_capsule["MetaData"]["proof_mode_policy"] = tee_pack.proof_mode_policy;

    std::cout << "[Producer][TEEPackager] final access_policy = "
              << final_access_policy.dump(2) << std::endl;

    std::cout << "[Producer][TEEPackager] final output_scope_policy = "
              << final_output_scope_policy.dump(2) << std::endl;

    // 4. 分级零知识证明相关 metadata
    // role_policy：表示哪些机构角色可以访问、最低访问等级、是否需要关系/授权等。
    // zkp_policy：表示本胶囊启用 R_capsule 统一证明关系，并支持 basic / medium / strong。
    // policy_hash：绑定 role_policy / access_policy / output_scope_policy / proof_mode_policy。
    // capsule_hash：绑定当前胶囊密文内容与策略哈希。
    json final_zkp_policy = tee_pack.zkp_policy;
    std::string zkp_schema_version =
        final_zkp_policy.value("zkp_schema_version", "");
    if (zkp_schema_version.empty())
    {
        // Gateway /gateway/proofSpec currently accepts this V2 schema/artifact release.
        zkp_schema_version = "v2_20260621";
        final_zkp_policy["zkp_schema_version"] = zkp_schema_version;
    }

    data_capsule["MetaData"]["role_policy"] = tee_pack.role_policy;
    data_capsule["MetaData"]["zkp_policy"] = final_zkp_policy;
    data_capsule["MetaData"]["zkp_schema_version"] = zkp_schema_version;
    data_capsule["MetaData"]["artifact_release"] = zkp_schema_version;
    data_capsule["MetaData"]["policy_hash"] = tee_pack.policy_hash;
    data_capsule["MetaData"]["capsule_hash"] = tee_pack.capsule_hash;
    if (production_metrics != nullptr)
    {
        (*production_metrics)["policy_hash"] = tee_pack.policy_hash;
        (*production_metrics)["capsule_hash"] = tee_pack.capsule_hash;
    }

    // 为了让 zkp_policy 内部和 MetaData 顶层保持一致，这里做一次兜底同步。
    // 正常情况下 tee_pack.zkp_policy["policy_hash"] 已经有值。
    data_capsule["MetaData"]["zkp_policy"]["policy_hash"] = tee_pack.policy_hash;

    // 5. PTFa 参数也由 TEE Packager 统一生成，后续 TEE 访问阶段直接读取。
    data_capsule["MetaData"]["ptfa_policy"] = tee_pack.ptfa_policy;

    // 6. 密钥释放模式
    data_capsule["MetaData"]["SymmetricEncryption"]["KeyReleaseMode"] = "TEE_AFTER_AUTH";
    //data_capsule["MetaData"]["SymmetricEncryption"]["MockDataKey"] = encrypt_key;

    // 7. 认证配置
    data_capsule["MetaData"]["AuthConfig"]["AuthMode"] = "workflow_driven";
    data_capsule["MetaData"]["AuthConfig"]["DIDRequired"] = true;
    data_capsule["MetaData"]["AuthConfig"]["StateCheckRequired"] = true;

    // Workflow-driven capsules use real Circom/Groth16 v2 proofs.
    // TEEEngine executes VERIFY_ZKP internally before UNLOCK.
    data_capsule["MetaData"]["AuthConfig"]["ZKPRequired"] = true;
    data_capsule["MetaData"]["AuthConfig"]["ZKPMode"] = "real_circom_groth16_v2";

    data_capsule["MetaData"]["AuthConfig"]["RegulatorSupported"] = false;
    data_capsule["MetaData"]["AuthConfig"]["UseTEE"] = true;
    data_capsule["MetaData"]["AuthConfig"]["DidDocSource"] = ExperimentConfig::getDidDocSource();
    
    
    data_capsule["MetaData"]["Workflow"] = json::array();
    data_capsule["MetaData"]["Workflow"].push_back({{"Step", "VERIFY_DID"}});
    data_capsule["MetaData"]["Workflow"].push_back({{"Step", "CHECK_STATE"}});

    // 当前 Mock ZKP 阶段暂不把 VERIFY_ZKP 显式写进 Workflow，
    // 避免旧胶囊或旧 workflow 解析逻辑受到影响。
    // TEEEngine 会在 UNLOCK 前自动执行：
    // ACCESS_DECISION -> VERIFY_ZKP -> UNLOCK。
    // 后续如果要把 VERIFY_ZKP 做成显式 workflow step，再打开下面这段。
    /*
    data_capsule["MetaData"]["Workflow"].push_back({
        {"Step", "VERIFY_ZKP"},
        {"ModeSource", "dynamic_proof_mode"},
        {"RelationFamily", "R_capsule"}
    });
    */

    data_capsule["MetaData"]["Workflow"].push_back({{"Step", "UNLOCK"}});

    
    std::cout << "\n========== [TEST] New MetaData Fields ==========" << std::endl;
    std::cout << "OwnerDID: " << data_capsule["MetaData"]["OwnerDID"] << std::endl;
    std::cout << "DataLevel: " << data_capsule["MetaData"]["DataLevel"] << std::endl;
    std::cout << "BaseDataLevel: " << data_capsule["MetaData"]["BaseDataLevel"] << std::endl;
    std::cout << "ProofMode(default): " << data_capsule["MetaData"]["ProofMode"] << std::endl;

    std::cout << "[Classification] "
            << data_capsule["MetaData"]["classification"].dump(2)
            << std::endl;

    std::cout << "[AccessPolicy] "
            << data_capsule["MetaData"]["access_policy"].dump(2)
            << std::endl;

    std::cout << "[OutputScopePolicy] "
            << data_capsule["MetaData"]["output_scope_policy"].dump(2)
            << std::endl;

    std::cout << "[ProofModePolicy] "
            << data_capsule["MetaData"]["proof_mode_policy"].dump(2)
            << std::endl;

    std::cout << "[PTFaPolicy] "
            << data_capsule["MetaData"]["ptfa_policy"].dump(2)
            << std::endl;

    std::cout << "[RolePolicy] "
            << data_capsule["MetaData"]["role_policy"].dump(2)
            << std::endl;

    std::cout << "[ZKPPolicy] "
            << data_capsule["MetaData"]["zkp_policy"].dump(2)
            << std::endl;

    std::cout << "[PolicyHash] "
            << data_capsule["MetaData"]["policy_hash"]
            << std::endl;

    std::cout << "[CapsuleHash] "
            << data_capsule["MetaData"]["capsule_hash"]
            << std::endl;

    std::cout << "KeyReleaseMode: "
            << data_capsule["MetaData"]["SymmetricEncryption"]["KeyReleaseMode"]
            << std::endl;

    std::cout << "AuthConfig: "
            << data_capsule["MetaData"]["AuthConfig"].dump(2)
            << std::endl;

    std::cout << "Workflow: "
            << data_capsule["MetaData"]["Workflow"].dump(2)
            << std::endl;

    std::cout << "===============================================\n" << std::endl;

    data_capsule["Data"] = ciphertext_base64_data;

    std::cout << "[TEST] 胶囊生成完成，DCID: " << dc_id << std::endl;

    std::cout << "[TEST] 胶囊JSON字节数: " << data_capsule.dump().size() << std::endl;

    //std::cout << "[TEST] 胶囊JSON预览: " << data_capsule.dump(2).substr(0, 512) << "..." << std::endl;

    // 签名等后续流程...
    std::string message = data_capsule["MetaData"].dump() + data_capsule["Data"].dump();
    std::string public_key;
    std::string signature = createRSASignature(message, public_key);
    std::string encoded_signature = base64Encode(reinterpret_cast<const unsigned char *>(signature.data()), signature.size());
    data_capsule["Signature"] = encoded_signature;

    std::cout << "[TEST] 胶囊签名完成，签名(base64)前32字节: " << encoded_signature.substr(0, 32) << "..." << std::endl;

    return data_capsule;

}
