// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title ProofCraftBountyHub
 * @notice Commercial B2B ZK-Circuit R1CS Optimization Bounty Escrow & EIP-712 Subnet Verification Hub
 *         deployed on Bittensor Subtensor EVM (Chain ID 945).
 * @dev Bridges real off-chain enterprise demand (ZK Rollups, zkML, Privacy Pools) into Bittensor
 *      dTAO subnet value accrual:
 *        - 80% of every settled bounty pays the winning Miner's EVM address
 *        - 10% compensates the verifying Validator's compute
 *        - 10% routes to the Subnet Alpha Buyback Treasury (dTAO sustainable demand flywheel)
 */
contract ProofCraftBountyHub {
    uint256 private constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    bytes32 private constant EIP712_DOMAIN_TYPEHASH =
        keccak256(
            "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
        );
    bytes32 private constant NAME_HASH = keccak256("ProofCraftBountyHub");
    bytes32 private constant VERSION_HASH = keccak256("1");

    bytes32 public constant RECEIPT_TYPEHASH =
        keccak256(
            "OptimizationReceipt(uint256 bountyId,uint16 netuid,bytes32 challengeId,bytes32 specHash,address miner,bytes32 minerHotkeyHash,uint32 baselineConstraints,uint32 optimizedConstraints,bytes32 canonicalAstHash,bytes32 r1csTopologyHash,bool soundnessPassed,uint256 deadline)"
        );

    uint256 public constant BPS_DENOMINATOR = 10_000;
    uint256 public constant MINER_SHARE_BPS = 8_000; // 80%
    uint256 public constant VALIDATOR_SHARE_BPS = 1_000; // 10%
    uint256 public constant BUYBACK_SHARE_BPS = 1_000; // 10%

    enum BountyStatus {
        Open,
        Settled,
        Refunded
    }

    struct Bounty {
        address sponsor;
        bytes32 challengeId;
        bytes32 specHash;
        uint32 baselineConstraints;
        uint32 targetMaxConstraints;
        uint64 deadline;
        uint256 rewardWei;
        BountyStatus status;
        address winnerMiner;
        uint32 winningConstraints;
        bytes32 winningAstHash;
    }

    struct EpochAttestation {
        uint64 epoch;
        uint16 netuid;
        bytes32 challengeId;
        uint32 baselineConstraints;
        uint32 bestConstraints;
        bytes32 bestAstHash;
        uint16 slashedCheatMiners;
        uint16 sybilDuplicatesDetected;
        uint64 timestamp;
        address validator;
    }

    address public owner;
    address public pendingOwner;
    uint16 public subnetNetuid;
    address public alphaBuybackTreasury;
    uint256 public nextBountyId = 1;
    uint256 public totalBountiesSettled;
    uint256 public totalConstraintsSaved;
    uint256 public totalBuybackAccruedWei;

    mapping(address => bool) public authorizedValidators;
    mapping(uint256 => Bounty) public bounties;
    mapping(bytes32 => bool) public usedReceiptDigests;
    mapping(uint256 => EpochAttestation) public epochAttestations;
    uint256 public attestationCount;

    // Pull-payment balances (defense against malicious reverting recipient contracts!)
    mapping(address => uint256) public pendingWithdrawals;

    uint256 private _locked = 1;

    event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event ValidatorUpdated(address indexed validator, bool authorized);
    event SubnetNetuidUpdated(uint16 indexed oldNetuid, uint16 indexed newNetuid);
    event AlphaTreasuryUpdated(address indexed oldTreasury, address indexed newTreasury);
    event BountyCreated(
        uint256 indexed bountyId,
        address indexed sponsor,
        bytes32 indexed challengeId,
        uint32 baselineConstraints,
        uint32 targetMaxConstraints,
        uint64 deadline,
        uint256 rewardWei
    );
    event BountySettled(
        uint256 indexed bountyId,
        address indexed winnerMiner,
        address indexed validator,
        uint32 baselineConstraints,
        uint32 optimizedConstraints,
        bytes32 canonicalAstHash,
        uint256 minerPayout,
        uint256 validatorPayout,
        uint256 buybackPayout
    );
    event BountyRefunded(uint256 indexed bountyId, address indexed sponsor, uint256 amountWei);
    event EpochAttested(
        uint256 indexed attestationId,
        uint64 indexed epoch,
        uint16 indexed netuid,
        bytes32 challengeId,
        uint32 baselineConstraints,
        uint32 bestConstraints,
        uint16 slashedCheatMiners,
        uint16 sybilDuplicatesDetected
    );
    event Withdrawn(address indexed recipient, uint256 amountWei);

    error OnlyOwner();
    error OnlyPendingOwner();
    error NetuidAlreadyLocked();
    error OnlyValidator();
    error ReentrantCall();
    error InvalidAddress();
    error InvalidParams();
    error BountyNotOpen();
    error BountyExpired();
    error BountyNotExpired();
    error ReceiptExpired();
    error ReceiptAlreadyUsed();
    error SoundnessRequired();
    error InsufficientOptimization();
    error InvalidNetuid();
    error InvalidSignature();
    error NothingToWithdraw();
    error TransferFailed();

    modifier onlyOwner() {
        if (msg.sender != owner) revert OnlyOwner();
        _;
    }

    modifier nonReentrant() {
        if (_locked != 1) revert ReentrantCall();
        _locked = 2;
        _;
        _locked = 1;
    }

    constructor(uint16 _subnetNetuid, address _alphaBuybackTreasury, address _initialValidator) {
        if (_alphaBuybackTreasury == address(0) || _initialValidator == address(0)) {
            revert InvalidAddress();
        }
        owner = msg.sender;
        subnetNetuid = _subnetNetuid;
        alphaBuybackTreasury = _alphaBuybackTreasury;
        authorizedValidators[_initialValidator] = true;
        emit ValidatorUpdated(_initialValidator, true);
    }

    function setValidator(address validator, bool authorized) external onlyOwner {
        if (validator == address(0)) revert InvalidAddress();
        authorizedValidators[validator] = authorized;
        emit ValidatorUpdated(validator, authorized);
    }

    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert InvalidAddress();
        pendingOwner = newOwner;
        emit OwnershipTransferStarted(owner, newOwner);
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert OnlyPendingOwner();
        address prev = owner;
        owner = pendingOwner;
        pendingOwner = address(0);
        emit OwnershipTransferred(prev, owner);
    }

    function setSubnetNetuid(uint16 newNetuid) external onlyOwner {
        if (subnetNetuid != 0) revert NetuidAlreadyLocked();
        if (newNetuid == 0) revert InvalidNetuid();
        uint16 old = subnetNetuid;
        subnetNetuid = newNetuid;
        emit SubnetNetuidUpdated(old, newNetuid);
    }

    function setAlphaBuybackTreasury(address newTreasury) external onlyOwner {
        if (newTreasury == address(0)) revert InvalidAddress();
        address old = alphaBuybackTreasury;
        alphaBuybackTreasury = newTreasury;
        emit AlphaTreasuryUpdated(old, newTreasury);
    }

    /**
     * @notice Fork-safe EIP-712 domain separator (dynamically binds block.chainid).
     */
    function domainSeparator() public view returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    EIP712_DOMAIN_TYPEHASH,
                    NAME_HASH,
                    VERSION_HASH,
                    block.chainid,
                    address(this)
                )
            );
    }

    function hashOptimizationReceipt(
        uint256 bountyId,
        uint16 netuid,
        bytes32 challengeId,
        bytes32 specHash,
        address miner,
        bytes32 minerHotkeyHash,
        uint32 baselineConstraints,
        uint32 optimizedConstraints,
        bytes32 canonicalAstHash,
        bytes32 r1csTopologyHash,
        bool soundnessPassed,
        uint256 receiptDeadline
    ) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                RECEIPT_TYPEHASH,
                bountyId,
                netuid,
                challengeId,
                specHash,
                miner,
                minerHotkeyHash,
                baselineConstraints,
                optimizedConstraints,
                canonicalAstHash,
                r1csTopologyHash,
                soundnessPassed,
                receiptDeadline
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    /**
     * @notice Enterprise sponsor locks TAO reward for a verifiable R1CS constraint reduction.
     */
    function createBounty(
        bytes32 challengeId,
        bytes32 specHash,
        uint32 baselineConstraints,
        uint32 targetMaxConstraints,
        uint64 deadline
    ) external payable returns (uint256 bountyId) {
        if (
            msg.value == 0 ||
            challengeId == bytes32(0) ||
            specHash == bytes32(0) ||
            baselineConstraints == 0 ||
            targetMaxConstraints == 0 ||
            targetMaxConstraints >= baselineConstraints ||
            deadline <= block.timestamp
        ) {
            revert InvalidParams();
        }

        bountyId = nextBountyId++;
        bounties[bountyId] = Bounty({
            sponsor: msg.sender,
            challengeId: challengeId,
            specHash: specHash,
            baselineConstraints: baselineConstraints,
            targetMaxConstraints: targetMaxConstraints,
            deadline: deadline,
            rewardWei: msg.value,
            status: BountyStatus.Open,
            winnerMiner: address(0),
            winningConstraints: 0,
            winningAstHash: bytes32(0)
        });

        emit BountyCreated(
            bountyId,
            msg.sender,
            challengeId,
            baselineConstraints,
            targetMaxConstraints,
            deadline,
            msg.value
        );
    }

    /**
     * @notice Settles an open ZK optimization bounty using a Validator-signed EIP-712 receipt.
     *         Uses pull-payment crediting so a malicious reverting recipient can NEVER DoS settlement.
     */
    function settleBountyWithReceipt(
        uint256 bountyId,
        uint16 netuid,
        address miner,
        bytes32 minerHotkeyHash,
        uint32 optimizedConstraints,
        bytes32 canonicalAstHash,
        bytes32 r1csTopologyHash,
        bool soundnessPassed,
        uint256 receiptDeadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external nonReentrant {
        Bounty storage b = bounties[bountyId];
        if (b.sponsor == address(0) || b.status != BountyStatus.Open) revert BountyNotOpen();
        if (block.timestamp > b.deadline) revert BountyExpired();
        if (block.timestamp > receiptDeadline) revert ReceiptExpired();
        if (netuid != subnetNetuid) revert InvalidNetuid();
        if (miner == address(0) || canonicalAstHash == bytes32(0)) revert InvalidParams();
        if (!soundnessPassed) revert SoundnessRequired();
        if (optimizedConstraints == 0 || optimizedConstraints > b.targetMaxConstraints) {
            revert InsufficientOptimization();
        }

        bytes32 digest = hashOptimizationReceipt(
            bountyId,
            netuid,
            b.challengeId,
            b.specHash,
            miner,
            minerHotkeyHash,
            b.baselineConstraints,
            optimizedConstraints,
            canonicalAstHash,
            r1csTopologyHash,
            soundnessPassed,
            receiptDeadline
        );
        if (usedReceiptDigests[digest]) revert ReceiptAlreadyUsed();

        address validator = _recoverStrict(digest, v, r, s);
        if (!authorizedValidators[validator]) revert InvalidSignature();

        usedReceiptDigests[digest] = true;
        b.status = BountyStatus.Settled;
        b.winnerMiner = miner;
        b.winningConstraints = optimizedConstraints;
        b.winningAstHash = canonicalAstHash;

        uint256 minerPayout = (b.rewardWei * MINER_SHARE_BPS) / BPS_DENOMINATOR;
        uint256 validatorPayout = (b.rewardWei * VALIDATOR_SHARE_BPS) / BPS_DENOMINATOR;
        uint256 buybackPayout = b.rewardWei - minerPayout - validatorPayout;

        pendingWithdrawals[miner] += minerPayout;
        pendingWithdrawals[validator] += validatorPayout;
        pendingWithdrawals[alphaBuybackTreasury] += buybackPayout;

        totalBountiesSettled += 1;
        totalConstraintsSaved += (b.baselineConstraints - optimizedConstraints);
        totalBuybackAccruedWei += buybackPayout;

        emit BountySettled(
            bountyId,
            miner,
            validator,
            b.baselineConstraints,
            optimizedConstraints,
            canonicalAstHash,
            minerPayout,
            validatorPayout,
            buybackPayout
        );
    }

    /**
     * @notice Refunds an expired unsettled bounty back to the enterprise sponsor via pull-payment.
     */
    function refundExpiredBounty(uint256 bountyId) external nonReentrant {
        Bounty storage b = bounties[bountyId];
        if (b.sponsor == address(0) || b.status != BountyStatus.Open) revert BountyNotOpen();
        if (block.timestamp <= b.deadline) revert BountyNotExpired();

        b.status = BountyStatus.Refunded;
        pendingWithdrawals[b.sponsor] += b.rewardWei;

        emit BountyRefunded(bountyId, b.sponsor, b.rewardWei);
    }

    /**
     * @notice Withdraw accrued pull-payment balance safely (CEI + nonReentrant).
     */
    function withdraw() external nonReentrant {
        uint256 amount = pendingWithdrawals[msg.sender];
        if (amount == 0) revert NothingToWithdraw();
        pendingWithdrawals[msg.sender] = 0;

        (bool ok, ) = msg.sender.call{value: amount}("");
        if (!ok) revert TransferFailed();
        emit Withdrawn(msg.sender, amount);
    }

    /**
     * @notice Authorized Subnet Validator anchors live epoch verification metrics on Subtensor EVM.
     */
    function recordEpochAttestation(
        uint64 epoch,
        bytes32 challengeId,
        uint32 baselineConstraints,
        uint32 bestConstraints,
        bytes32 bestAstHash,
        uint16 slashedCheatMiners,
        uint16 sybilDuplicatesDetected
    ) external returns (uint256 attestationId) {
        if (!authorizedValidators[msg.sender]) revert OnlyValidator();
        if (
            challengeId == bytes32(0) ||
            baselineConstraints == 0 ||
            bestConstraints == 0 ||
            bestConstraints > baselineConstraints
        ) {
            revert InvalidParams();
        }

        attestationId = ++attestationCount;
        epochAttestations[attestationId] = EpochAttestation({
            epoch: epoch,
            netuid: subnetNetuid,
            challengeId: challengeId,
            baselineConstraints: baselineConstraints,
            bestConstraints: bestConstraints,
            bestAstHash: bestAstHash,
            slashedCheatMiners: slashedCheatMiners,
            sybilDuplicatesDetected: sybilDuplicatesDetected,
            timestamp: uint64(block.timestamp),
            validator: msg.sender
        });

        emit EpochAttested(
            attestationId,
            epoch,
            subnetNetuid,
            challengeId,
            baselineConstraints,
            bestConstraints,
            slashedCheatMiners,
            sybilDuplicatesDetected
        );
    }

    function _recoverStrict(
        bytes32 digest,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) internal pure returns (address) {
        if ((v != 27 && v != 28) || uint256(s) > SECP256K1_HALF_N) {
            revert InvalidSignature();
        }
        address signer = ecrecover(digest, v, r, s);
        if (signer == address(0)) revert InvalidSignature();
        return signer;
    }
}
