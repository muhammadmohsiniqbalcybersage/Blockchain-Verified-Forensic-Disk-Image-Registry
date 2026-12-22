// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title CustodyRegistry
 * @notice Append-only privacy-preserving Chain of Custody commitment registry.
 * @dev Stores only opaque evidence/event references, sequential ordering, previous commitment
 *      links, and deterministic Keccak-256 commitments. Never stores names, emails, or PII.
 */
contract CustodyRegistry {
    address public immutable admin;
    uint256 private _totalCustodyEvents;

    struct CustodyProof {
        bytes32 evidenceRef;
        bytes32 eventRef;
        bytes32 previousCommitment;
        bytes32 commitment;
        uint16 eventTypeCode;
        uint256 seqNo;
        address registrar;
        uint256 timestamp;
        bool exists;
    }

    mapping(bytes32 => CustodyProof) private _events;
    mapping(bytes32 => uint256) private _evidenceSeqCount;
    mapping(bytes32 => bytes32) private _latestCommitment;
    mapping(address => bool) public authorizedRegistrars;

    event CustodyEventAnchored(
        bytes32 indexed evidenceRef,
        bytes32 indexed eventRef,
        bytes32 indexed commitment,
        bytes32 previousCommitment,
        uint16 eventTypeCode,
        uint256 seqNo,
        address registrar,
        uint256 timestamp
    );
    event RegistrarAuthorized(address indexed registrar, address indexed authorizedBy, uint256 timestamp);
    event RegistrarRevoked(address indexed registrar, address indexed revokedBy, uint256 timestamp);

    error UnauthorizedAdmin();
    error UnauthorizedRegistrar();
    error InvalidRegistrarAddress();
    error RegistrarAlreadyAuthorized();
    error RegistrarNotAuthorized();
    error CannotRevokeAdmin();
    error InvalidRef();
    error InvalidCommitment();
    error DuplicateCustodyEvent();
    error InvalidSequence(uint256 expected, uint256 provided);
    error PreviousCommitmentMismatch(bytes32 expected, bytes32 provided);
    error EventNotFound();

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
        if (registrar == address(0)) revert InvalidRegistrarAddress();
        if (authorizedRegistrars[registrar]) revert RegistrarAlreadyAuthorized();
        authorizedRegistrars[registrar] = true;
        emit RegistrarAuthorized(registrar, msg.sender, block.timestamp);
    }

    function revokeRegistrarRole(address registrar) external onlyAdmin {
        if (registrar == address(0)) revert InvalidRegistrarAddress();
        if (registrar == admin) revert CannotRevokeAdmin();
        if (!authorizedRegistrars[registrar]) revert RegistrarNotAuthorized();
        authorizedRegistrars[registrar] = false;
        emit RegistrarRevoked(registrar, msg.sender, block.timestamp);
    }

    function recordCustodyEvent(
        bytes32 evidenceRef,
        bytes32 eventRef,
        bytes32 previousCommitment,
        bytes32 commitment,
        uint16 eventTypeCode,
        uint256 seqNo
    ) external onlyRegistrar {
        if (evidenceRef == bytes32(0) || eventRef == bytes32(0)) revert InvalidRef();
        if (commitment == bytes32(0)) revert InvalidCommitment();
        if (_events[eventRef].exists) revert DuplicateCustodyEvent();

        uint256 expectedSeq = _evidenceSeqCount[evidenceRef] + 1;
        if (seqNo != expectedSeq) revert InvalidSequence(expectedSeq, seqNo);

        bytes32 expectedPrev = _latestCommitment[evidenceRef];
        if (previousCommitment != expectedPrev) revert PreviousCommitmentMismatch(expectedPrev, previousCommitment);

        _events[eventRef] = CustodyProof({
            evidenceRef: evidenceRef,
            eventRef: eventRef,
            previousCommitment: previousCommitment,
            commitment: commitment,
            eventTypeCode: eventTypeCode,
            seqNo: seqNo,
            registrar: msg.sender,
            timestamp: block.timestamp,
            exists: true
        });
        _evidenceSeqCount[evidenceRef] = seqNo;
        _latestCommitment[evidenceRef] = commitment;
        _totalCustodyEvents += 1;

        emit CustodyEventAnchored(
            evidenceRef,
            eventRef,
            commitment,
            previousCommitment,
            eventTypeCode,
            seqNo,
            msg.sender,
            block.timestamp
        );
    }

    function getCustodyEvent(bytes32 eventRef)
        external
        view
        returns (
            bytes32,
            bytes32,
            bytes32,
            uint16,
            uint256,
            address,
            uint256,
            bool
        )
    {
        CustodyProof memory p = _events[eventRef];
        if (!p.exists) revert EventNotFound();
        return (p.evidenceRef, p.previousCommitment, p.commitment, p.eventTypeCode, p.seqNo, p.registrar, p.timestamp, p.exists);
    }

    function getLatestCustodyCommitment(bytes32 evidenceRef) external view returns (bytes32) {
        return _latestCommitment[evidenceRef];
    }

    function getEvidenceEventCount(bytes32 evidenceRef) external view returns (uint256) {
        return _evidenceSeqCount[evidenceRef];
    }

    function getTotalCustodyEvents() external view returns (uint256) {
        return _totalCustodyEvents;
    }
}
