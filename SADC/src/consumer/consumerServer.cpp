#include "../../include/consumer/consumerServer.h"

grpc::Status ConsumerTEEServiceImpl::ConsumeDataCapsule(grpc::ServerContext *context,
                                                        const serverInteraction::ConsumeDataCapsuleRequest *request,
                                                        serverInteraction::ConsumeDataCapsuleResponse *response)
{
    std::cout << "\n-------------------------------------------------------------------------------------------------------------" << std::endl;
    std::cout << "---------------------- [ConsumerTEEServiceImpl] Consume Data Capsule Request Recieved! -------------- -------" << std::endl;
    std::cout << "-------------------------------------------------------------------------------------------------------------\n";
    user_id_ = request->user_id();
    dc_id_ = request->dc_id();
    // password_ = request->password();
    password_ = "test_password"; // For testing, replace with actual password retrieval logic
    access_policy_ = json::parse(request->user_request());
    std::cout << "[ConsumerTEEServiceImpl] User ID: " << user_id_ << std::endl;
    std::cout << "[ConsumerTEEServiceImpl] DC ID: " << dc_id_ << std::endl;
    std::cout << "[ConsumerTEEServiceImpl] Password: " << password_ << std::endl;
    std::cout << "[ConsumerTEEServiceImpl] Access Policy: " << access_policy_.dump() << std::endl;

    // ---------------⭐ 新增------------//
    json req = json::parse(request->user_request());

    std::string requester_did = "";
    if (req.contains("DID") && req["DID"].is_string())
    {
        requester_did = req["DID"].get<std::string>();
    }

    std::string signature = "";
    if (req.contains("Signature") && req["Signature"].is_string())
    {
        signature = req["Signature"].get<std::string>();
    }

    std::string timestamp = "";
    if (req.contains("Timestamp") && req["Timestamp"].is_string())
    {
        timestamp = req["Timestamp"].get<std::string>();
    }

    std::string nonce = "";
    if (req.contains("Nonce") && req["Nonce"].is_string())
    {
        nonce = req["Nonce"].get<std::string>();
    }

    std::string operation = "consume";
    if (req.contains("Operation") && req["Operation"].is_string())
    {
        operation = req["Operation"].get<std::string>();
    }

    std::cout << "[ConsumerServer] Requester DID: " << requester_did << std::endl;
    std::cout << "[ConsumerServer] Signature: " << signature << std::endl;
    std::cout << "[ConsumerServer] Timestamp: " << timestamp << std::endl;
    std::cout << "[ConsumerServer] Nonce: " << nonce << std::endl;
    std::cout << "[ConsumerServer] Operation: " << operation << std::endl;
    // ---------------------------//

    std::string compute_result = "";
    json timings = json::object();
    if (!consumeDataCapsule(user_id_, requester_did, signature, timestamp, nonce, operation, dc_id_, password_, access_policy_, compute_result, &timings, CLOUD_SERVICE_IP, CLOUD_SERVICE_PORT, CERTIFICATE_AURTHORITY_IP, CERTIFICATE_AURTHORITY_PORT, ETCD_SERVICE_IP, ETCD_SERVICE_PORT))
    {
        std::cout << "-------------------------------------------------------------------------------------------------------------" << std::endl;
        std::cout << "----------------------- [ConsumerTEEServiceImpl] Consume Data Capsule Request Failed! -----------------------" << std::endl;
        std::cout << "-------------------------------------------------------------------------------------------------------------\n"
                  << std::endl;
        response->set_compute_result("");
        response->set_timings_json(timings.dump());
        return grpc::Status(grpc::StatusCode::CANCELLED, "Unprivileged Access to Data Capsule!");
    }
    std::cout << "-------------------------------------------------------------------------------------------------------------" << std::endl;
    std::cout << "---------------------- [ConsumerTEEServiceImpl] Consume Data Capsule Request Succeess! ----------------------" << std::endl;
    std::cout << "-------------------------------------------------------------------------------------------------------------\n"
              << std::endl;
    response->set_compute_result(compute_result);
    response->set_timings_json(timings.dump());
    return grpc::Status::OK;
}

void runConsumerTEEServer(std::string server_address)
{
    ConsumerTEEServiceImpl service;
    grpc::ServerBuilder builder;
    builder.AddListeningPort(server_address, grpc::InsecureServerCredentials());
    builder.RegisterService(&service);
    std::unique_ptr<grpc::Server> server(builder.BuildAndStart());
    std::cout << "Consumer Server listening on " << server_address << std::endl;
    server->Wait();
}