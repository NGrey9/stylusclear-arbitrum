// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { IStylusNettingEngine } from "./IStylusNettingEngine.sol";

interface IERC20Minimal {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// @title USDGNettingVault
/// @notice Atomic multi-party Paxos USDG treasury clearing vault on Arbitrum with EIP-712 batch authorization,
///         batch-hash replay guard, ReentrancyGuard, pause circuit-breaker, optional Arbitrum Stylus WASM verifier hook,
///         and exact conservation-of-value post-condition (`0` dust loss).
contract USDGNettingVault {
    struct SettlementBatch {
        bytes32 batchIdHash;
        uint64 deadline;
        bytes32 invoiceMerkleRoot;
        uint256 grossVolume;
        uint256 expectedNetVolume;
        address[] debtors;
        uint256[] debtorAmounts;
        address[] creditors;
        uint256[] creditorAmounts;
    }

    bytes32 public constant BATCH_SPEC_TAG = keccak256("STYLUSCLEAR_USDG_BATCH_V1");
    bytes32 public constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant NAME_HASH = keccak256("StylusClear USDGNettingVault");
    bytes32 public constant VERSION_HASH = keccak256("1");
    bytes32 public constant SETTLEMENT_TYPEHASH =
        keccak256("SettleBatch(bytes32 settlementHash,bytes32 batchIdHash,uint64 deadline,uint256 expectedNetVolume)");

    uint256 private constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    uint256 private constant _UNLOCKED = 1;
    uint256 private constant _LOCKED = 2;

    IERC20Minimal public immutable usdg;
    address public owner;
    address public clearingOperator;
    address public stylusVerifier;
    bool public paused;
    uint256 public maxBatchParticipants;

    uint256 private _reentrancyStatus;

    mapping(bytes32 => bool) public settledBatches;
    uint256 public totalBatchesSettled;
    uint256 public totalNetVolumeSettled;
    uint256 public totalGrossVolumeCleared;

    error ErrUnauthorized();
    error ErrZeroAddress();
    error ErrVaultPaused();
    error ErrReentrancy();
    error ErrBatchExpired(uint64 deadline, uint256 currentTimestamp);
    error ErrEmptyLegs();
    error ErrLengthMismatch();
    error ErrBatchTooLarge(uint256 count, uint256 maxAllowed);
    error ErrZeroAmount();
    error ErrParticipantsNotStrictlySorted();
    error ErrParticipantInBothSides(address participant);
    error ErrConservationViolation(uint256 sumDebits, uint256 sumCredits, uint256 expectedNetVolume);
    error ErrInvalidGrossVolume(uint256 grossVolume, uint256 netVolume);
    error ErrBatchAlreadySettled(bytes32 settlementHash);
    error ErrInvalidSignature();
    error ErrStylusVerificationFailed();
    error ErrTokenTransferFailed(address target);
    error ErrVaultResidualNonZero(uint256 beforeBal, uint256 afterBal);

    event BatchSettled(
        bytes32 indexed settlementHash,
        bytes32 indexed batchIdHash,
        bytes32 invoiceMerkleRoot,
        uint256 grossVolume,
        uint256 netSettlementVolume,
        uint256 liquiditySaved,
        uint256 debtorCount,
        uint256 creditorCount,
        uint256 stylusInkUsed
    );
    event DebtorCollected(bytes32 indexed settlementHash, address indexed debtor, uint256 amount);
    event CreditorDisbursed(bytes32 indexed settlementHash, address indexed creditor, uint256 amount);
    event ClearingOperatorUpdated(address indexed oldOperator, address indexed newOperator);
    event StylusVerifierUpdated(address indexed oldVerifier, address indexed newVerifier);
    event MaxBatchParticipantsUpdated(uint256 oldMax, uint256 newMax);
    event VaultPaused(address indexed by);
    event VaultUnpaused(address indexed by);

    modifier onlyOwner() {
        if (msg.sender != owner) revert ErrUnauthorized();
        _;
    }

    modifier onlyOperator() {
        if (msg.sender != clearingOperator) revert ErrUnauthorized();
        _;
    }

    modifier whenNotPaused() {
        if (paused) revert ErrVaultPaused();
        _;
    }

    modifier nonReentrant() {
        if (_reentrancyStatus == _LOCKED) revert ErrReentrancy();
        _reentrancyStatus = _LOCKED;
        _;
        _reentrancyStatus = _UNLOCKED;
    }

    constructor(address usdgToken_, address clearingOperator_, address stylusVerifier_) {
        if (usdgToken_ == address(0) || clearingOperator_ == address(0)) {
            revert ErrZeroAddress();
        }
        usdg = IERC20Minimal(usdgToken_);
        owner = msg.sender;
        clearingOperator = clearingOperator_;
        stylusVerifier = stylusVerifier_;
        maxBatchParticipants = 128;
        _reentrancyStatus = _UNLOCKED;
    }

    function pause() external onlyOwner {
        paused = true;
        emit VaultPaused(msg.sender);
    }

    function unpause() external onlyOwner {
        paused = false;
        emit VaultUnpaused(msg.sender);
    }

    function setClearingOperator(address newOperator) external onlyOwner {
        if (newOperator == address(0)) revert ErrZeroAddress();
        address prev = clearingOperator;
        clearingOperator = newOperator;
        emit ClearingOperatorUpdated(prev, newOperator);
    }

    function setStylusVerifier(address newVerifier) external onlyOwner {
        address prev = stylusVerifier;
        stylusVerifier = newVerifier;
        emit StylusVerifierUpdated(prev, newVerifier);
    }

    function setMaxBatchParticipants(uint256 newMax) external onlyOwner {
        if (newMax < 2) revert ErrBatchTooLarge(newMax, 2);
        uint256 prev = maxBatchParticipants;
        maxBatchParticipants = newMax;
        emit MaxBatchParticipantsUpdated(prev, newMax);
    }

    /// @notice Exact canonical leg hash matching Rust Stylus kernel & TypeScript engine byte-for-byte.
    function hashLegs(
        address[] memory accounts,
        uint256[] memory amounts
    ) public pure returns (bytes32) {
        if (accounts.length != amounts.length) revert ErrLengthMismatch();
        bytes32 acc = keccak256(abi.encodePacked("STYLUSCLEAR_LEGS_V1", accounts.length));
        uint256 len = accounts.length;
        for (uint256 i = 0; i < len; i++) {
            acc = keccak256(abi.encodePacked(acc, accounts[i], amounts[i]));
        }
        return acc;
    }

    /// @notice Canonical Keccak-256 settlement hash matching Rust Stylus kernel & TypeScript engine byte-for-byte.
    function computeSettlementHash(
        bytes32 batchIdHash,
        uint256 chainId,
        address vaultAddress,
        address tokenAddress,
        uint64 deadline,
        bytes32 invoiceMerkleRoot,
        address[] memory debtors,
        uint256[] memory debtorAmounts,
        address[] memory creditors,
        uint256[] memory creditorAmounts
    ) public pure returns (bytes32) {
        bytes32 debtorsHash = hashLegs(debtors, debtorAmounts);
        bytes32 creditorsHash = hashLegs(creditors, creditorAmounts);
        return keccak256(
            abi.encodePacked(
                BATCH_SPEC_TAG,
                batchIdHash,
                chainId,
                vaultAddress,
                tokenAddress,
                deadline,
                invoiceMerkleRoot,
                debtorsHash,
                creditorsHash
            )
        );
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(EIP712_DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this))
        );
    }

    function computeTypedDataDigest(
        bytes32 settlementHash,
        bytes32 batchIdHash,
        uint64 deadline,
        uint256 expectedNetVolume
    ) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(SETTLEMENT_TYPEHASH, settlementHash, batchIdHash, deadline, expectedNetVolume)
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    /// @notice Direct settlement invoked by the authorized clearingOperator.
    function settleBatchOperator(
        SettlementBatch calldata batch
    ) external onlyOperator whenNotPaused nonReentrant returns (bytes32 settlementHash) {
        settlementHash = _computeBatchHash(batch);
        _executeSettlement(batch, settlementHash);
    }

    /// @notice Permissionless relayer settlement authorized via EIP-712 signature from clearingOperator.
    function settleBatchWithSignature(
        SettlementBatch calldata batch,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external whenNotPaused nonReentrant returns (bytes32 settlementHash) {
        if ((v != 27 && v != 28) || uint256(s) > SECP256K1_HALF_N || uint256(s) == 0) {
            revert ErrInvalidSignature();
        }
        settlementHash = _computeBatchHash(batch);
        bytes32 digest = computeTypedDataDigest(
            settlementHash,
            batch.batchIdHash,
            batch.deadline,
            batch.expectedNetVolume
        );
        address recovered = ecrecover(digest, v, r, s);
        if (recovered == address(0) || recovered != clearingOperator) {
            revert ErrInvalidSignature();
        }
        _executeSettlement(batch, settlementHash);
    }

    function _computeBatchHash(
        SettlementBatch calldata batch
    ) internal view returns (bytes32) {
        return computeSettlementHash(
            batch.batchIdHash,
            block.chainid,
            address(this),
            address(usdg),
            batch.deadline,
            batch.invoiceMerkleRoot,
            batch.debtors,
            batch.debtorAmounts,
            batch.creditors,
            batch.creditorAmounts
        );
    }

    function _executeSettlement(
        SettlementBatch calldata batch,
        bytes32 settlementHash
    ) internal {
        if (block.timestamp > batch.deadline) {
            revert ErrBatchExpired(batch.deadline, block.timestamp);
        }
        uint256 dLen = batch.debtors.length;
        uint256 cLen = batch.creditors.length;
        if (dLen == 0 || cLen == 0) revert ErrEmptyLegs();
        if (dLen != batch.debtorAmounts.length || cLen != batch.creditorAmounts.length) {
            revert ErrLengthMismatch();
        }
        if (dLen + cLen > maxBatchParticipants) {
            revert ErrBatchTooLarge(dLen + cLen, maxBatchParticipants);
        }
        if (settledBatches[settlementHash]) {
            revert ErrBatchAlreadySettled(settlementHash);
        }

        // Validate strictly ascending debtors & sum debits
        uint256 sumDebits = 0;
        address prevDebtor = address(0);
        for (uint256 i = 0; i < dLen; i++) {
            address debtor = batch.debtors[i];
            uint256 amt = batch.debtorAmounts[i];
            if (debtor == address(0)) revert ErrZeroAddress();
            if (amt == 0) revert ErrZeroAmount();
            if (debtor <= prevDebtor) revert ErrParticipantsNotStrictlySorted();
            prevDebtor = debtor;
            sumDebits += amt;
        }

        // Validate strictly ascending creditors & sum credits
        uint256 sumCredits = 0;
        address prevCreditor = address(0);
        for (uint256 j = 0; j < cLen; j++) {
            address creditor = batch.creditors[j];
            uint256 amt = batch.creditorAmounts[j];
            if (creditor == address(0)) revert ErrZeroAddress();
            if (amt == 0) revert ErrZeroAmount();
            if (creditor <= prevCreditor) revert ErrParticipantsNotStrictlySorted();
            prevCreditor = creditor;
            sumCredits += amt;
        }

        // O(D + C) two-pointer disjointness check (debtors intersect creditors == empty)
        uint256 di = 0;
        uint256 cj = 0;
        while (di < dLen && cj < cLen) {
            address dAddr = batch.debtors[di];
            address cAddr = batch.creditors[cj];
            if (dAddr == cAddr) revert ErrParticipantInBothSides(dAddr);
            if (dAddr < cAddr) {
                unchecked {
                    di++;
                }
            } else {
                unchecked {
                    cj++;
                }
            }
        }

        if (
            sumDebits != sumCredits ||
            sumDebits != batch.expectedNetVolume ||
            sumDebits == 0
        ) {
            revert ErrConservationViolation(sumDebits, sumCredits, batch.expectedNetVolume);
        }
        if (batch.grossVolume < batch.expectedNetVolume) {
            revert ErrInvalidGrossVolume(batch.grossVolume, batch.expectedNetVolume);
        }

        uint256 inkUsed = 0;
        address verifier = stylusVerifier;
        if (verifier != address(0)) {
            bool ok;
            (ok, inkUsed) = IStylusNettingEngine(verifier).verifyConservation(
                settlementHash,
                batch.debtors,
                batch.debtorAmounts,
                batch.creditors,
                batch.creditorAmounts,
                batch.expectedNetVolume
            );
            if (!ok) revert ErrStylusVerificationFailed();
        }

        // Checks-Effects-Interactions: mark settled before external ERC-20 transfers
        settledBatches[settlementHash] = true;
        totalBatchesSettled += 1;
        totalNetVolumeSettled += sumDebits;
        totalGrossVolumeCleared += batch.grossVolume;

        uint256 balanceBefore = usdg.balanceOf(address(this));

        for (uint256 i = 0; i < dLen; i++) {
            address debtor = batch.debtors[i];
            uint256 amt = batch.debtorAmounts[i];
            _safeTransferFrom(debtor, address(this), amt);
            emit DebtorCollected(settlementHash, debtor, amt);
        }

        for (uint256 j = 0; j < cLen; j++) {
            address creditor = batch.creditors[j];
            uint256 amt = batch.creditorAmounts[j];
            _safeTransfer(creditor, amt);
            emit CreditorDisbursed(settlementHash, creditor, amt);
        }

        uint256 balanceAfter = usdg.balanceOf(address(this));
        if (balanceAfter != balanceBefore) {
            revert ErrVaultResidualNonZero(balanceBefore, balanceAfter);
        }

        emit BatchSettled(
            settlementHash,
            batch.batchIdHash,
            batch.invoiceMerkleRoot,
            batch.grossVolume,
            sumDebits,
            batch.grossVolume - sumDebits,
            dLen,
            cLen,
            inkUsed
        );
    }

    function _safeTransferFrom(address from, address to, uint256 amount) internal {
        (bool success, bytes memory data) = address(usdg).call(
            abi.encodeWithSelector(IERC20Minimal.transferFrom.selector, from, to, amount)
        );
        if (!success || (data.length != 0 && !abi.decode(data, (bool)))) {
            revert ErrTokenTransferFailed(from);
        }
    }

    function _safeTransfer(address to, uint256 amount) internal {
        (bool success, bytes memory data) = address(usdg).call(
            abi.encodeWithSelector(IERC20Minimal.transfer.selector, to, amount)
        );
        if (!success || (data.length != 0 && !abi.decode(data, (bool)))) {
            revert ErrTokenTransferFailed(to);
        }
    }
}
