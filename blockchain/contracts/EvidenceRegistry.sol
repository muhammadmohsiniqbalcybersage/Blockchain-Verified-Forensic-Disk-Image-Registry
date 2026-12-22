// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title EvidenceRegistry
 * @notice Append-only cryptographic commitment registry for forensic disk images.
 * @dev Stores only opaque evidence references and Keccak-256/SHA-256 commitments.
 *      Never stores disk images, filenames, personal data, or confidential case details.
 */
contract EvidenceRegistry {
    address public immutable admin;
    uint256 private _totalProofs;

    struct EvidenceProof {
        bytes32 evidenceRef;
        bytes32 commitment;
        uint16 schemaVersion;
        address registrar;
        uint256 timestamp;
        bool exists;
    }

    mapping(bytes32 => EvidenceProof) private _proofs;
    mapping(address => bool) public authorizedRegistrars;

    event EvidenceRegistered(
        bytes32 indexed evidenceRef,
        bytes32 indexed commitment,
        address indexed registrar,
        uint16 schemaVersion,
        uint256 timestamp
    );
    event RegistrarAuthorized(address indexed registrar, address indexed authorizedBy, uint256 timestamp);
    event RegistrarRevoked(address indexed registrar, address indexed revokedBy, uint256 timestamp);

    error UnauthorizedAdmin();
    error UnauthorizedRegistrar();
    error InvalidEvidenceRef();
    error InvalidCommitment();
    error DuplicateEvidenceProof();
    error ProofNotFound();
    error InvalidAddress();

    modifier onlyAdmin() {
        if (msg.sender != admin) revert UnauthorizedAdmin();
        _;
    }

    modifier onlyRegistrar() {
        if (!authorizedRegistrars[msg.sender]) revert UnauthorizedRegistrar();
        _;
    }

    constructor() {
        admin = msg.sender;
        authorizedRegistrars[msg.sender] = true;
        emit RegistrarAuthorized(msg.sender, msg.sender, block.timestamp);
    }

    function grantRegistrarRole(address registrar) external onlyAdmin {
        if (registrar == address(0)) revert InvalidAddress();
        authorizedRegistrars[registrar] = true;
        emit RegistrarAuthorized(registrar, msg.sender, block.timestamp);
    }

    function revokeRegistrarRole(address registrar) external onlyAdmin {
        if (registrar == address(0)) revert InvalidAddress();
        authorizedRegistrars[registrar] = false;
        emit RegistrarRevoked(registrar, msg.sender, block.timestamp);
    }

    function registerEvidence(
        bytes32 evidenceRef,
        bytes32 commitment,
        uint16 schemaVersion
    ) external onlyRegistrar {
        if (evidenceRef == bytes32(0)) revert InvalidEvidenceRef();
        if (commitment == bytes32(0)) revert InvalidCommitment();
        if (_proofs[evidenceRef].exists) revert DuplicateEvidenceProof();

        _proofs[evidenceRef] = EvidenceProof({
            evidenceRef: evidenceRef,
            commitment: commitment,
            schemaVersion: schemaVersion,
            registrar: msg.sender,
            timestamp: block.timestamp,
            exists: true
        });
        _totalProofs += 1;

        emit EvidenceRegistered(evidenceRef, commitment, msg.sender, schemaVersion, block.timestamp);
    }

    function evidenceExists(bytes32 evidenceRef) external view returns (bool) {
        return _proofs[evidenceRef].exists;
    }

    function getEvidenceProof(bytes32 evidenceRef)
        external
        view
        returns (
            bytes32,
            bytes32,
            uint16,
            address,
            uint256,
            bool
        )
    {
        EvidenceProof memory p = _proofs[evidenceRef];
        if (!p.exists) revert ProofNotFound();
        return (p.evidenceRef, p.commitment, p.schemaVersion, p.registrar, p.timestamp, p.exists);
    }

    function verifyEvidenceCommitment(bytes32 evidenceRef, bytes32 expectedCommitment)
        external
        view
        returns (bool)
    {
        EvidenceProof memory p = _proofs[evidenceRef];
        if (!p.exists) return false;
        return p.commitment == expectedCommitment;
    }

    function getTotalRegisteredProofs() external view returns (uint256) {
        return _totalProofs;
    }
}
