#!/usr/bin/env python3
import json
import sys
from pathlib import Path

if len(sys.argv) != 9:
    print("Usage:")
    print("  python3 build_real_circom_consume_request.py <sign_response.json> <proof.json> <public.json> <policy_hash> <capsule_hash> <access_task_type> <requested_output_scope> <out_request.json>")
    sys.exit(1)

sign_path = Path(sys.argv[1])
proof_path = Path(sys.argv[2])
public_path = Path(sys.argv[3])
policy_hash = sys.argv[4]
capsule_hash = sys.argv[5]
access_task_type = sys.argv[6]
requested_output_scope = sys.argv[7]
out_path = Path(sys.argv[8])

sign = json.loads(sign_path.read_text())
groth16_proof = json.loads(proof_path.read_text())
public_signals = json.loads(public_path.read_text())

dc_id = sign["dc_id"]
did = sign["did"]
operation = sign.get("operation", "consume")
timestamp = sign["timestamp"]
nonce = sign["nonce"]
signature = sign["signature"]

req = {
    "dc_id": dc_id,
    "user_id": "default_user_id",
    "did": did,
    "operation": operation,
    "timestamp": timestamp,
    "nonce": nonce,
    "signature": signature,

    "access_task_type": access_task_type,
    "requested_output_scope": requested_output_scope,

    "selected_categories": [],

    "zkp_public_input": {
        "dc_id": dc_id,
        "requester_did": did,
        "operation": operation,
        "timestamp": timestamp,
        "nonce": nonce,
        "access_task_type": access_task_type,
        "requested_output_scope": requested_output_scope,
        "final_output_scope": requested_output_scope,
        "proof_mode": "medium",
        "policy_hash": policy_hash,
        "capsule_hash": capsule_hash,

        "circuit_id": "GradedCapsuleAuth_v2_medium",
        "scheme": "groth16",
        "public_signals": public_signals
    },

    "zkp_proof": {
        "proof_type": "real_circom_groth16_v2_medium",
        "proof_mode": "medium",
        "circuit_id": "GradedCapsuleAuth_v2_medium",
        "scheme": "groth16",
        "groth16_proof": groth16_proof
    }
}

out_path.write_text(json.dumps(req, indent=2, ensure_ascii=False))

print("[OK] request written to:", out_path)
print("[INFO] dc_id =", dc_id)
print("[INFO] did =", did)
print("[INFO] operation =", operation)
print("[INFO] timestamp =", timestamp)
print("[INFO] nonce =", nonce)
print("[INFO] access_task_type =", access_task_type)
print("[INFO] requested_output_scope =", requested_output_scope)
print("[INFO] final_output_scope =", requested_output_scope)
print("[INFO] policy_hash =", policy_hash)
print("[INFO] capsule_hash =", capsule_hash)
print("[INFO] proof_type = real_circom_groth16_v2_medium")
print("[INFO] public_signals count =", len(public_signals))
