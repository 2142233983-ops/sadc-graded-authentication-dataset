// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title SADC Capsule Management Contract (CMC) -- evaluation implementation
 * @notice Implements the on-chain checks in the SADC protocol. It does NOT
 *         execute ZK verification, remote attestation, or capsule processing.
 *         The registrar/owner is trusted to validate attestations and issuers.
 * @dev    EVM secp256k1 signatures cover raw keccak256 digests returned by
 *         hashPublication / hashUse. No EIP-191 prefix is applied.
 */
contract CMC {
    enum Status { None, Active, Suspended, Revoked, Expired }
    enum Kind { TN, CI, Capsule }

    uint8 public constant CAP_PKG = 1;
    uint8 public constant CAP_USE = 2;

    bytes32 private constant PUB_TAG = keccak256("SADC.PUBLISH.v1");
    bytes32 private constant USE_TAG = keccak256("SADC.USE.v1");
    bytes32 private constant INIT_TAG = keccak256("SADC.INIT.v1");
    bytes32 private constant HIST_TAG = keccak256("SADC.HISTORY.v1");
    // secp256k1 curve order / 2 (low-s rule against malleability).
    uint256 private constant SECP_HALF_N =
        0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    address public immutable registrar;

    struct TNRecord {
        bytes32 measurement;
        bytes32 encryptionKeyHash;
        address signingKey;
        uint8 capabilities;
        Status status;
    }
    struct CIRecord {
        bytes32 verificationKeyHash;
        bytes32 claimTypesHash;
        Status status;
    }
    struct CapsuleState {
        uint64 version;
        Status status;
        uint64 counter;
        bytes32 pointerHash;
        bytes32 capsuleHash;
        bytes32 historyDigest;
    }
    struct CapsuleConfig {
        bytes32 policyHash;
        uint64 usageLimit;
        address provider;
    }
    struct Publication {
        bytes32 tid;
        bytes32 dcId;
        uint64 version;
        bytes32 capsuleHash;
        bytes32 policyHash;
        bytes32 pointerHash;
        uint64 usageLimit;
        address provider;
    }
    struct UseTx {
        bytes32 tid;
        bytes32 cid;
        bytes32 dcId;
        uint64 version;
        uint64 expectedCounter;
        bytes32 expectedHistory;
        bytes32 capsuleHash;
        bytes32 replayId;
        bytes32 requestHash;
        bytes32 decisionHash;
        uint8 proofMode;
        bytes32 scopeHash;
        bytes32 outputCommitment;
        bytes32 contextHash;
    }

    mapping(bytes32 => TNRecord) public trustedNodes;
    mapping(bytes32 => CIRecord) public credentialIssuers;
    mapping(bytes32 => CapsuleState) public capsuleStates;
    mapping(bytes32 => CapsuleConfig) public capsuleConfigs;
    mapping(address => bool) public authorizedProviders;
    mapping(bytes32 => mapping(bytes32 => bool)) public seenReplayId;

    event ProviderAuthorization(address indexed provider, bool enabled);
    event TNRegistered(bytes32 indexed tid, bytes32 measurement, uint8 capabilities);
    event CIRegistered(bytes32 indexed cid);
    event CapsulePublished(bytes32 indexed dcId, uint64 version, bytes32 capsuleHash);
    event StatusChanged(uint8 indexed kind, bytes32 indexed id, Status status);
    event UseCommitted(bytes32 indexed dcId, uint64 counter, bytes32 historyDigest, bytes32 certHash);

    modifier onlyRegistrar() {
        require(msg.sender == registrar, "CMC: registrar only");
        _;
    }
    constructor() {
        registrar = msg.sender;
    }

    // Governance: publication authorization is not inferred from any valid signature.
    function authorizeProvider(address provider, bool enabled) external onlyRegistrar {
        require(provider != address(0), "CMC: zero provider");
        authorizedProviders[provider] = enabled;
        emit ProviderAuthorization(provider, enabled);
    }

    // Phase I: registrar checks remote attestation BEFORE calling this method.
    // capabilities is a bitmask: 1=Pkg, 2=Use, 3=both.
    function registerTN(
        bytes32 tid, bytes32 measurement, bytes32 encryptionKeyHash,
        address signingKey, uint8 capabilities
    ) external onlyRegistrar {
        require(tid != bytes32(0), "CMC: zero tid");
        require(measurement != bytes32(0) && encryptionKeyHash != bytes32(0), "CMC: zero attestation field");
        require(signingKey != address(0), "CMC: zero TN signing key");
        require(capabilities > 0 && (capabilities & uint8(252)) == 0, "CMC: bad capabilities");
        require(trustedNodes[tid].status == Status.None, "CMC: TN already registered");
        trustedNodes[tid] = TNRecord(measurement, encryptionKeyHash, signingKey, capabilities, Status.Active);
        emit TNRegistered(tid, measurement, capabilities);
    }

    function registerCI(bytes32 cid, bytes32 verificationKeyHash, bytes32 claimTypesHash)
        external onlyRegistrar
    {
        require(cid != bytes32(0), "CMC: zero cid");
        require(verificationKeyHash != bytes32(0) && claimTypesHash != bytes32(0), "CMC: zero CI field");
        require(credentialIssuers[cid].status == Status.None, "CMC: CI already registered");
        credentialIssuers[cid] = CIRecord(verificationKeyHash, claimTypesHash, Status.Active);
        emit CIRegistered(cid);
    }

    // Compact publication transcript; both signatures refer to the completed capsule.
    function hashPublication(Publication calldata p) public view returns (bytes32) {
        return keccak256(abi.encode(PUB_TAG, block.chainid, address(this), p));
    }

    function publishCapsule(
        Publication calldata p, bytes calldata signatureTN, bytes calldata signatureDP
    ) external {
        require(p.dcId != bytes32(0) && capsuleStates[p.dcId].status == Status.None, "CMC: capsule exists/zero");
        require(p.version > 0 && p.usageLimit > 0, "CMC: invalid version/limit");
        require(p.capsuleHash != bytes32(0) && p.policyHash != bytes32(0) && p.pointerHash != bytes32(0), "CMC: empty hash");
        require(authorizedProviders[p.provider], "CMC: provider not authorized");
        TNRecord storage tn = trustedNodes[p.tid];
        require(tn.status == Status.Active && (tn.capabilities & CAP_PKG) != 0, "CMC: invalid packaging TN");
        bytes32 digest = hashPublication(p);
        require(_recover(digest, signatureTN) == tn.signingKey, "CMC: invalid TN publication signature");
        require(_recover(digest, signatureDP) == p.provider, "CMC: invalid DP publication signature");
        bytes32 history0 = keccak256(abi.encode(INIT_TAG, p.dcId, p.version));
        capsuleStates[p.dcId] = CapsuleState(
            p.version, Status.Active, 0, p.pointerHash, p.capsuleHash, history0
        );
        capsuleConfigs[p.dcId] = CapsuleConfig(p.policyHash, p.usageLimit, p.provider);
        emit CapsulePublished(p.dcId, p.version, p.capsuleHash);
    }

    // Phase III / lifecycle: authorization and allowed transitions are enforced on-chain.
    function setStatus(Kind kind, bytes32 id, Status next) external onlyRegistrar {
        Status previous;
        if (kind == Kind.TN) previous = trustedNodes[id].status;
        else if (kind == Kind.CI) previous = credentialIssuers[id].status;
        else previous = capsuleStates[id].status;
        require(previous == Status.Active || previous == Status.Suspended, "CMC: terminal/missing record");
        require(
            (previous == Status.Active && (next == Status.Suspended || next == Status.Revoked)) ||
            (previous == Status.Suspended && (next == Status.Active || next == Status.Revoked)),
            "CMC: forbidden transition"
        );
        if (kind == Kind.TN) trustedNodes[id].status = next;
        else if (kind == Kind.CI) credentialIssuers[id].status = next;
        else capsuleStates[id].status = next;
        emit StatusChanged(uint8(kind), id, next);
    }

    function hashUse(UseTx calldata u) public view returns (bytes32) {
        return keccak256(abi.encode(USE_TAG, block.chainid, address(this), u));
    }

    // Phase VI: verifies attested TN receipt; Groth16 and output policy are checked in the TEE.
    function commitUse(UseTx calldata u, bytes calldata certificate) external returns (bool) {
        CapsuleState storage s = capsuleStates[u.dcId];
        CapsuleConfig storage c = capsuleConfigs[u.dcId];
        require(s.status == Status.Active && s.version == u.version, "CMC: inactive/version");
        require(s.counter == u.expectedCounter && s.historyDigest == u.expectedHistory, "CMC: stale state");
        require(s.capsuleHash == u.capsuleHash && s.capsuleHash != bytes32(0), "CMC: capsule mismatch");
        require(s.counter < c.usageLimit, "CMC: usage exhausted");
        require(u.replayId != bytes32(0) && !seenReplayId[u.dcId][u.replayId], "CMC: replay");
        require(u.proofMode >= 1 && u.proofMode <= 3, "CMC: invalid mode");
        require(u.requestHash != bytes32(0) && u.decisionHash != bytes32(0) &&
                u.scopeHash != bytes32(0) && u.outputCommitment != bytes32(0) &&
                u.contextHash != bytes32(0), "CMC: missing attested commitment");
        TNRecord storage tn = trustedNodes[u.tid];
        require(tn.status == Status.Active && (tn.capabilities & CAP_USE) != 0, "CMC: invalid consuming TN");
        require(credentialIssuers[u.cid].status == Status.Active, "CMC: issuer inactive");
        require(_recover(hashUse(u), certificate) == tn.signingKey, "CMC: invalid consumption cert");

        // Effects are atomic; all writes roll back on any revert.
        seenReplayId[u.dcId][u.replayId] = true;
        uint64 nextCounter = s.counter + 1;
        s.counter = nextCounter;
        bytes32 newHistory = keccak256(abi.encode(HIST_TAG, u.expectedHistory, keccak256(certificate)));
        s.historyDigest = newHistory;
        if (nextCounter == c.usageLimit) s.status = Status.Expired;
        emit UseCommitted(u.dcId, nextCounter, newHistory, keccak256(certificate));
        return true;
    }

    function _recover(bytes32 digest, bytes calldata signature) internal pure returns (address recovered) {
        require(signature.length == 65, "CMC: signature length");
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }
        require(v == 27 || v == 28, "CMC: signature v");
        require(uint256(s) > 0 && uint256(s) <= SECP_HALF_N && r != bytes32(0), "CMC: signature s/r");
        recovered = ecrecover(digest, v, r, s);
        require(recovered != address(0), "CMC: signature recovery");
    }
}
