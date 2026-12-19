// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title DIDRegistry
 * @notice On-chain registry for anchoring W3C Decentralized Identifiers (DIDs) and their
 *         canonical DID Document SHA-256 digests, content-addressed storage URIs, and lifecycle metadata.
 */
contract DIDRegistry {
    struct AnchorRecord {
        address controller;
        bytes32 docHash;
        string docUri;
        bytes32 ed25519PubKey;
        uint64 createdAt;
        uint64 updatedAt;
        uint64 version;
        bool deactivated;
    }

    error DIDEmpty();
    error DocumentHashEmpty();
    error DocumentUriEmpty();
    error DIDAlreadyRegistered(bytes32 didId);
    error DIDNotFound(bytes32 didId);
    error DIDIsDeactivated(bytes32 didId);
    error UnauthorizedController(bytes32 didId, address caller, address controller);
    error InvalidControllerAddress();

    event DIDRegistered(
        bytes32 indexed didId,
        string did,
        address indexed controller,
        bytes32 docHash,
        string docUri,
        bytes32 ed25519PubKey,
        uint64 timestamp
    );

    event DIDUpdated(
        bytes32 indexed didId,
        string did,
        address indexed controller,
        bytes32 docHash,
        string docUri,
        bytes32 ed25519PubKey,
        uint64 version,
        uint64 timestamp
    );

    event DIDControllerTransferred(
        bytes32 indexed didId,
        string did,
        address indexed previousController,
        address indexed newController,
        uint64 timestamp
    );

    event DIDDeactivated(
        bytes32 indexed didId,
        string did,
        address indexed controller,
        uint64 version,
        uint64 timestamp
    );

    mapping(bytes32 => AnchorRecord) private _records;

    /**
     * @notice Computes the deterministic bytes32 registry key for a DID string.
     */
    function computeDidId(string calldata did) public pure returns (bytes32) {
        if (bytes(did).length == 0) revert DIDEmpty();
        return keccak256(bytes(did));
    }

    /**
     * @notice Anchors a new DID and its DID Document hash + URI on-chain.
     * @param did The full W3C DID string (e.g., "did:anchor:z6Mk...")
     * @param docHash SHA-256 hash of the canonicalized (RFC 8785) DID Document
     * @param docUri Content-addressed URI / CID / endpoint pointing to the full DID Document
     * @param ed25519PubKey 32-byte primary Ed25519 public key associated with the DID
     * @return version Initial version number (1)
     */
    function registerDID(
        string calldata did,
        bytes32 docHash,
        string calldata docUri,
        bytes32 ed25519PubKey
    ) external returns (uint64 version) {
        bytes32 didId = computeDidId(did);
        if (docHash == bytes32(0)) revert DocumentHashEmpty();
        if (bytes(docUri).length == 0) revert DocumentUriEmpty();

        AnchorRecord storage existing = _records[didId];
        if (existing.version != 0) {
            revert DIDAlreadyRegistered(didId);
        }

        uint64 nowTs = uint64(block.timestamp);
        version = 1;

        _records[didId] = AnchorRecord({
            controller: msg.sender,
            docHash: docHash,
            docUri: docUri,
            ed25519PubKey: ed25519PubKey,
            createdAt: nowTs,
            updatedAt: nowTs,
            version: version,
            deactivated: false
        });

        emit DIDRegistered(didId, did, msg.sender, docHash, docUri, ed25519PubKey, nowTs);
    }

    /**
     * @notice Updates an existing DID Document anchor. Only callable by the active controller.
     */
    function updateDID(
        string calldata did,
        bytes32 newDocHash,
        string calldata newDocUri,
        bytes32 newEd25519PubKey
    ) external returns (uint64 version) {
        bytes32 didId = computeDidId(did);
        if (newDocHash == bytes32(0)) revert DocumentHashEmpty();
        if (bytes(newDocUri).length == 0) revert DocumentUriEmpty();

        AnchorRecord storage record = _getMutableActiveRecord(didId);

        uint64 nowTs = uint64(block.timestamp);
        version = record.version + 1;

        record.docHash = newDocHash;
        record.docUri = newDocUri;
        record.ed25519PubKey = newEd25519PubKey;
        record.updatedAt = nowTs;
        record.version = version;

        emit DIDUpdated(didId, did, msg.sender, newDocHash, newDocUri, newEd25519PubKey, version, nowTs);
    }

    /**
     * @notice Rotates the on-chain EVM controller address authorized to manage the DID.
     */
    function transferController(string calldata did, address newController) external {
        if (newController == address(0)) revert InvalidControllerAddress();
        bytes32 didId = computeDidId(did);
        AnchorRecord storage record = _getMutableActiveRecord(didId);

        address previousController = record.controller;
        uint64 nowTs = uint64(block.timestamp);

        record.controller = newController;
        record.updatedAt = nowTs;

        emit DIDControllerTransferred(didId, did, previousController, newController, nowTs);
    }

    /**
     * @notice Permanently deactivates a DID per W3C DID Core lifecycle semantics.
     *         Once deactivated, a DID cannot be updated or reactivated.
     */
    function deactivateDID(string calldata did) external {
        bytes32 didId = computeDidId(did);
        AnchorRecord storage record = _getMutableActiveRecord(didId);

        uint64 nowTs = uint64(block.timestamp);
        uint64 newVersion = record.version + 1;

        record.deactivated = true;
        record.docHash = bytes32(0);
        record.docUri = "";
        record.ed25519PubKey = bytes32(0);
        record.updatedAt = nowTs;
        record.version = newVersion;

        emit DIDDeactivated(didId, did, msg.sender, newVersion, nowTs);
    }

    /**
     * @notice Resolves the on-chain anchor record for a DID.
     * @return record The AnchorRecord stored on-chain
     * @return exists True if the DID has been registered (even if later deactivated)
     */
    function resolveAnchor(
        string calldata did
    ) external view returns (AnchorRecord memory record, bool exists) {
        bytes32 didId = computeDidId(did);
        record = _records[didId];
        exists = record.version != 0;
    }

    /**
     * @notice Checks whether a DID has been registered on-chain.
     */
    function isRegistered(string calldata did) external view returns (bool) {
        bytes32 didId = computeDidId(did);
        return _records[didId].version != 0;
    }

    function _getMutableActiveRecord(bytes32 didId) private view returns (AnchorRecord storage record) {
        record = _records[didId];
        if (record.version == 0) {
            revert DIDNotFound(didId);
        }
        if (record.deactivated) {
            revert DIDIsDeactivated(didId);
        }
        if (record.controller != msg.sender) {
            revert UnauthorizedController(didId, msg.sender, record.controller);
        }
    }
}

