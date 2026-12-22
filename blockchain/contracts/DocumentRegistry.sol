// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title DocumentRegistry
 * @notice Anchors forensic PDF report commitments, version supersession links,
 *         and certificate revocations on Ethereum / Ganache.
 */
contract DocumentRegistry {
    address public owner;
    mapping(address => bool) public authorizedRegistrars;

    struct DocumentProof {
        bytes32 documentCommitment;
        bytes32 pdfSha256;
        bytes32 metadataCommitment;
        bytes32 supersededBy;
        string reportId;
        string versionLabel;
        address issuer;
        uint256 anchoredAt;
        bool revoked;
        uint256 revokedAt;
        string revocationReason;
        bool exists;
    }

    mapping(bytes32 => DocumentProof) private proofs;
    bytes32[] private commitmentIndex;

    event RegistrarUpdated(address indexed registrar, bool authorized);
    event DocumentRegistered(
        bytes32 indexed documentCommitment,
        bytes32 indexed pdfSha256,
        string reportId,
        string versionLabel,
        address indexed issuer,
        uint256 anchoredAt
    );
    event DocumentSuperseded(
        bytes32 indexed oldCommitment,
        bytes32 indexed newCommitment,
        address indexed actor,
        uint256 timestamp
    );
    event DocumentRevoked(
        bytes32 indexed documentCommitment,
        string reason,
        address indexed actor,
        uint256 revokedAt
    );

    modifier onlyOwner() {
        require(msg.sender == owner, "Only owner");
        _;
    }

    modifier onlyRegistrar() {
        require(msg.sender == owner || authorizedRegistrars[msg.sender], "Not authorized registrar");
        _;
    }

    constructor() {
        owner = msg.sender;
        authorizedRegistrars[msg.sender] = true;
        emit RegistrarUpdated(msg.sender, true);
    }

    function setRegistrar(address registrar, bool authorized) external onlyOwner {
        require(registrar != address(0), "Zero address");
        authorizedRegistrars[registrar] = authorized;
        emit RegistrarUpdated(registrar, authorized);
    }

    function registerDocument(
        bytes32 documentCommitment,
        bytes32 pdfSha256,
        bytes32 metadataCommitment,
        string calldata reportId,
        string calldata versionLabel
    ) external onlyRegistrar {
        require(documentCommitment != bytes32(0), "Invalid commitment");
        require(pdfSha256 != bytes32(0), "Invalid PDF hash");
        require(!proofs[documentCommitment].exists, "Document already anchored");

        proofs[documentCommitment] = DocumentProof({
            documentCommitment: documentCommitment,
            pdfSha256: pdfSha256,
            metadataCommitment: metadataCommitment,
            supersededBy: bytes32(0),
            reportId: reportId,
            versionLabel: versionLabel,
            issuer: msg.sender,
            anchoredAt: block.timestamp,
            revoked: false,
            revokedAt: 0,
            revocationReason: "",
            exists: true
        });
        commitmentIndex.push(documentCommitment);

        emit DocumentRegistered(
            documentCommitment,
            pdfSha256,
            reportId,
            versionLabel,
            msg.sender,
            block.timestamp
        );
    }

    function supersedeDocument(bytes32 oldCommitment, bytes32 newCommitment) external onlyRegistrar {
        require(proofs[oldCommitment].exists, "Old commitment not found");
        require(proofs[newCommitment].exists, "New commitment not found");
        require(oldCommitment != newCommitment, "Same commitment");
        proofs[oldCommitment].supersededBy = newCommitment;
        emit DocumentSuperseded(oldCommitment, newCommitment, msg.sender, block.timestamp);
    }

    function revokeDocument(bytes32 documentCommitment, string calldata reason) external onlyRegistrar {
        require(proofs[documentCommitment].exists, "Commitment not found");
        require(!proofs[documentCommitment].revoked, "Already revoked");
        proofs[documentCommitment].revoked = true;
        proofs[documentCommitment].revokedAt = block.timestamp;
        proofs[documentCommitment].revocationReason = reason;
        emit DocumentRevoked(documentCommitment, reason, msg.sender, block.timestamp);
    }

    function getDocumentProof(bytes32 documentCommitment)
        external
        view
        returns (
            bool exists,
            bytes32 pdfSha256,
            bytes32 metadataCommitment,
            bytes32 supersededBy,
            string memory reportId,
            string memory versionLabel,
            address issuer,
            uint256 anchoredAt,
            bool revoked,
            uint256 revokedAt,
            string memory revocationReason
        )
    {
        DocumentProof storage p = proofs[documentCommitment];
        return (
            p.exists,
            p.pdfSha256,
            p.metadataCommitment,
            p.supersededBy,
            p.reportId,
            p.versionLabel,
            p.issuer,
            p.anchoredAt,
            p.revoked,
            p.revokedAt,
            p.revocationReason
        );
    }

    function totalDocuments() external view returns (uint256) {
        return commitmentIndex.length;
    }
}
