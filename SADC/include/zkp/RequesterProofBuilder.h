#pragma once

#include <string>
#include "../../include/common/json.hpp"
#include "../../include/zkp/MockCredentialProver.h"

using json = nlohmann::json;

struct RequesterProofSpec
{
    std::string proof_mode;
    std::string requester_did;
    std::string dc_id;
    std::string operation;
    std::string timestamp;
    std::string nonce;
    std::string access_task_type;
    std::string requested_output_scope;
    std::string final_output_scope;
    std::string policy_hash;
    std::string capsule_hash;
    std::string zkp_schema_version;
    std::string artifact_release;

    json capsule_metadata = json::object();
    json role_policy = json::object();
    json zkp_policy = json::object();
};

struct RequesterProofBuildOptions
{
    std::string credential_root;
    std::string artifact_root;
    std::string temp_root;
    bool keep_temp = false;
    std::string expected_artifact_release;
};

struct RequesterProofBundle
{
    bool success = false;
    std::string reason;
    std::string proof_mode;
    std::string dc_id;
    std::string requester_did;
    std::string operation;
    std::string timestamp;
    std::string nonce;
    std::string access_task_type;
    std::string requested_output_scope;
    std::string final_output_scope;
    std::string policy_hash;
    std::string capsule_hash;
    std::string circuit_id;
    std::string scheme;
    std::string artifact_release;
    std::string zkp_schema_version;
    json public_signals = json::array();
    json public_signal_map = json::object();
    json proof = json::object();
};

bool parseRequesterProofSpecFromJson(
    const json &value,
    RequesterProofSpec &spec,
    std::string &reason
);

RequesterProofBundle buildRequesterProof(
    const RequesterProofSpec &spec,
    const RequesterProofBuildOptions &options
);

json requesterProofBundleToJson(const RequesterProofBundle &bundle);
