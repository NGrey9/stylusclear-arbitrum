// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { MockUSDG } from "../contracts/MockUSDG.sol";
import { IStylusNettingEngine } from "../contracts/IStylusNettingEngine.sol";
import { USDGNettingVault } from "../contracts/USDGNettingVault.sol";

interface Vm {
    function prank(address msgSender) external;
    function startPrank(address msgSender) external;
    function stopPrank() external;
    function warp(uint256 newTimestamp) external;
    function chainId(uint256 newChainId) external;
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function expectRevert(bytes4 revertSelector) external;
    function expectRevert(bytes calldata revertData) external;
    function expectRevert() external;
    function assume(bool condition) external;
}

/// @notice Simulated on-chain Arbitrum Stylus Rust WASM verifier implementing `IStylusNettingEngine`.
contract MockStylusWasmVerifier is IStylusNettingEngine {
    bool public forceFail;

    function setForceFail(bool shouldFail) external {
        forceFail = shouldFail;
    }

    function verifyConservation(
        bytes32,
        address[] calldata debtors,
        uint256[] calldata debtorAmounts,
        address[] calldata creditors,
        uint256[] calldata creditorAmounts,
        uint256 expectedNetVolume
    ) external view returns (bool ok, uint256 inkUnitsConsumed) {
        if (forceFail) {
            return (false, 45_000_000);
        }
        uint256 dSum = 0;
        for (uint256 i = 0; i < debtors.length; i++) {
            dSum += debtorAmounts[i];
        }
        uint256 cSum = 0;
        for (uint256 j = 0; j < creditors.length; j++) {
            cSum += creditorAmounts[j];
        }
        ok = (dSum == cSum && dSum == expectedNetVolume && dSum > 0);
        inkUnitsConsumed = 120_000_000 + (debtors.length + creditors.length) * 18_500_000;
    }
}

/// @notice Malicious ERC-20 attempting reentrancy into `USDGNettingVault.settleBatchOperator` during transferFrom.
contract ReentrantUSDG {
    mapping(address => uint256) public balanceOf;
    USDGNettingVault public targetVault;
    USDGNettingVault.SettlementBatch private attackBatch;
    bool public armed;
    bool public reentrancyReverted;

    function mint(address to, uint256 amt) external {
        balanceOf[to] += amt;
    }

    function armAttack(
        USDGNettingVault vault_,
        USDGNettingVault.SettlementBatch calldata batch_
    ) external {
        targetVault = vault_;
        attackBatch = batch_;
        armed = true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "bal");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;

        if (armed) {
            armed = false;
            try targetVault.settleBatchOperator(attackBatch) {
                reentrancyReverted = false;
            } catch (bytes memory err) {
                bytes4 sel;
                assembly {
                    sel := mload(add(err, 32))
                }
                if (sel == USDGNettingVault.ErrReentrancy.selector) {
                    reentrancyReverted = true;
                }
            }
        }
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "bal");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

/// @title StylusClearTest
/// @notice Zero-dependency Foundry verification & fuzzing suite (`>= 256` runs) for StylusClear USDG atomic clearing.
contract StylusClearTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant USDG_SCALE = 1_000_000;
    uint256 private constant OPERATOR_KEY = 0x57105c1ea2027001;
    uint256 private constant ROGUE_KEY = 0xdeadbeef00001337;

    MockUSDG private usdg;
    USDGNettingVault private vault;
    MockStylusWasmVerifier private stylusMock;

    address private operator;
    address private rogue;

    address private constant PAULISTA = address(0x1000000000000000000000000000000000000001);
    address private constant MIAMI = address(0x2000000000000000000000000000000000000002);
    address private constant ROTTERDAM = address(0x3000000000000000000000000000000000000003);
    address private constant SINGAPORE = address(0x4000000000000000000000000000000000000004);
    address private constant SANTOS = address(0x5000000000000000000000000000000000000005);

    function setUp() public {
        vm.chainId(421_614); // Arbitrum Sepolia
        vm.warp(1_803_000_000);

        operator = vm.addr(OPERATOR_KEY);
        rogue = vm.addr(ROGUE_KEY);

        usdg = new MockUSDG();
        stylusMock = new MockStylusWasmVerifier();
        vault = new USDGNettingVault(address(usdg), operator, address(stylusMock));

        // Fund all 5 LATAM/US/EU/APAC treasury accounts with Paxos USDG & approve vault
        address[5] memory parties = [PAULISTA, MIAMI, ROTTERDAM, SINGAPORE, SANTOS];
        for (uint256 i = 0; i < parties.length; i++) {
            usdg.mint(parties[i], 500_000 * USDG_SCALE);
            vm.prank(parties[i]);
            usdg.approve(address(vault), type(uint256).max);
        }
    }

    function _assertEq(uint256 a, uint256 b, string memory msgText) internal pure {
        require(a == b, msgText);
    }

    function _assertEqBytes32(bytes32 a, bytes32 b, string memory msgText) internal pure {
        require(a == b, msgText);
    }

    function _assertTrue(bool cond, string memory msgText) internal pure {
        require(cond, msgText);
    }

    function _buildLatamBatch() internal pure returns (USDGNettingVault.SettlementBatch memory b) {
        address[] memory debtors = new address[](2);
        debtors[0] = MIAMI;
        debtors[1] = SINGAPORE;

        uint256[] memory debtorAmounts = new uint256[](2);
        debtorAmounts[0] = 160_000 * USDG_SCALE;
        debtorAmounts[1] = 40_000 * USDG_SCALE;

        address[] memory creditors = new address[](2);
        creditors[0] = ROTTERDAM;
        creditors[1] = SANTOS;

        uint256[] memory creditorAmounts = new uint256[](2);
        creditorAmounts[0] = 20_000 * USDG_SCALE;
        creditorAmounts[1] = 180_000 * USDG_SCALE;

        b = USDGNettingVault.SettlementBatch({
            batchIdHash: keccak256(bytes("ARB-SP-2027-CYCLE-001")),
            deadline: 1_804_000_000,
            invoiceMerkleRoot: 0x13bb4fd1be9a5cc61ec1dca4168113570dd4bd2f3ba3ab0db3f66f35d73c2cff,
            grossVolume: 1_590_000 * USDG_SCALE,
            expectedNetVolume: 200_000 * USDG_SCALE,
            debtors: debtors,
            debtorAmounts: debtorAmounts,
            creditors: creditors,
            creditorAmounts: creditorAmounts
        });
    }

    /// @notice Proves byte-for-byte hash parity between Rust Stylus Kernel and Solidity `USDGNettingVault`.
    function testSettlementHashMatchesRustStylusKernelVector() public view {
        USDGNettingVault.SettlementBatch memory b = _buildLatamBatch();
        bytes32 computed = vault.computeSettlementHash(
            b.batchIdHash,
            421_614,
            address(uint160(0x0057105c1ea200000000000000000000000000a2b1)),
            address(uint160(0x009a50505d600000000000000000000000000005d6)),
            b.deadline,
            b.invoiceMerkleRoot,
            b.debtors,
            b.debtorAmounts,
            b.creditors,
            b.creditorAmounts
        );
        // Exact Keccak-256 digest emitted by `stylusclear-kernel scenario latam-cycle`
        _assertEqBytes32(
            computed,
            0x288f00859297f92e848c69b3039a150d6ede9079aab013507c4ca0333ef594a4,
            "Solidity settlementHash must match Rust Stylus kernel byte-for-byte"
        );
    }

    function testSaoPauloFivePartyCycleNettingExactSettlement() public {
        USDGNettingVault.SettlementBatch memory b = _buildLatamBatch();
        uint256 supplyBefore = usdg.totalSupply();

        vm.prank(operator);
        bytes32 sHash = vault.settleBatchOperator(b);

        _assertTrue(vault.settledBatches(sHash), "batch marked settled");
        _assertEq(vault.totalBatchesSettled(), 1, "1 batch settled");
        _assertEq(vault.totalNetVolumeSettled(), 200_000 * USDG_SCALE, "net volume = 200k USDG");
        _assertEq(vault.totalGrossVolumeCleared(), 1_590_000 * USDG_SCALE, "gross volume = 1.59M USDG");

        // Paulista Cafe is fully netted ($720k gross touched -> 0 USDG moved!)
        _assertEq(usdg.balanceOf(PAULISTA), 500_000 * USDG_SCALE, "Paulista zero cash movement");
        _assertEq(usdg.balanceOf(MIAMI), 340_000 * USDG_SCALE, "Miami debited 160k USDG");
        _assertEq(usdg.balanceOf(SINGAPORE), 460_000 * USDG_SCALE, "Singapore debited 40k USDG");
        _assertEq(usdg.balanceOf(ROTTERDAM), 520_000 * USDG_SCALE, "Rotterdam credited 20k USDG");
        _assertEq(usdg.balanceOf(SANTOS), 680_000 * USDG_SCALE, "Santos credited 180k USDG");

        // Zero dust trapped in vault & exact global USDG conservation
        _assertEq(usdg.balanceOf(address(vault)), 0, "0 dust loss in vault");
        _assertEq(usdg.totalSupply(), supplyBefore, "total USDG supply invariant");
    }

    function testEIP712SignatureRelayerSettlementAndReplayGuard() public {
        USDGNettingVault.SettlementBatch memory b = _buildLatamBatch();
        bytes32 sHash = vault.computeSettlementHash(
            b.batchIdHash,
            block.chainid,
            address(vault),
            address(usdg),
            b.deadline,
            b.invoiceMerkleRoot,
            b.debtors,
            b.debtorAmounts,
            b.creditors,
            b.creditorAmounts
        );
        bytes32 digest = vault.computeTypedDataDigest(
            sHash,
            b.batchIdHash,
            b.deadline,
            b.expectedNetVolume
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OPERATOR_KEY, digest);

        // Any permissionless relayer can submit the valid EIP-712 signed batch
        vm.prank(address(0x9999));
        bytes32 settled = vault.settleBatchWithSignature(b, v, r, s);
        _assertEqBytes32(settled, sHash, "settled hash matches");
        _assertEq(usdg.balanceOf(address(vault)), 0, "zero dust");

        // Replaying the exact same batch MUST revert with ErrBatchAlreadySettled
        vm.prank(address(0x9999));
        vm.expectRevert(abi.encodeWithSelector(USDGNettingVault.ErrBatchAlreadySettled.selector, sHash));
        vault.settleBatchWithSignature(b, v, r, s);
    }

    function testRejectsUnauthorizedSignerMalleableSigAndExpiredDeadline() public {
        USDGNettingVault.SettlementBatch memory b = _buildLatamBatch();
        bytes32 sHash = vault.computeSettlementHash(
            b.batchIdHash,
            block.chainid,
            address(vault),
            address(usdg),
            b.deadline,
            b.invoiceMerkleRoot,
            b.debtors,
            b.debtorAmounts,
            b.creditors,
            b.creditorAmounts
        );
        bytes32 digest = vault.computeTypedDataDigest(
            sHash,
            b.batchIdHash,
            b.deadline,
            b.expectedNetVolume
        );

        // Wrong signer
        (uint8 vBad, bytes32 rBad, bytes32 sBad) = vm.sign(ROGUE_KEY, digest);
        vm.expectRevert(USDGNettingVault.ErrInvalidSignature.selector);
        vault.settleBatchWithSignature(b, vBad, rBad, sBad);

        // High-s malleable signature rejected (EIP-2)
        (uint8 vGood, bytes32 rGood, ) = vm.sign(OPERATOR_KEY, digest);
        bytes32 highS = bytes32(uint256(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140));
        vm.expectRevert(USDGNettingVault.ErrInvalidSignature.selector);
        vault.settleBatchWithSignature(b, vGood, rGood, highS);

        // Expired deadline rejected
        vm.warp(b.deadline + 1);
        vm.prank(operator);
        vm.expectRevert(
            abi.encodeWithSelector(
                USDGNettingVault.ErrBatchExpired.selector,
                b.deadline,
                uint256(b.deadline) + 1
            )
        );
        vault.settleBatchOperator(b);
    }

    function testRejectsUnbalancedUnsortedAndOverlappingLegs() public {
        // 1. Unbalanced credit inflation
        USDGNettingVault.SettlementBatch memory unbalanced = _buildLatamBatch();
        unbalanced.creditorAmounts[0] += 1;
        vm.prank(operator);
        vm.expectRevert(
            abi.encodeWithSelector(
                USDGNettingVault.ErrConservationViolation.selector,
                200_000 * USDG_SCALE,
                200_000 * USDG_SCALE + 1,
                200_000 * USDG_SCALE
            )
        );
        vault.settleBatchOperator(unbalanced);

        // 2. Unsorted debtors
        USDGNettingVault.SettlementBatch memory unsorted = _buildLatamBatch();
        (unsorted.debtors[0], unsorted.debtors[1]) = (unsorted.debtors[1], unsorted.debtors[0]);
        vm.prank(operator);
        vm.expectRevert(USDGNettingVault.ErrParticipantsNotStrictlySorted.selector);
        vault.settleBatchOperator(unsorted);

        // 3. Overlapping participant in both debtor & creditor sides
        USDGNettingVault.SettlementBatch memory overlap = _buildLatamBatch();
        overlap.creditors[0] = MIAMI;
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(USDGNettingVault.ErrParticipantInBothSides.selector, MIAMI));
        vault.settleBatchOperator(overlap);
    }

    function testPauseCircuitBreakerAccessControlAndStylusHook() public {
        USDGNettingVault.SettlementBatch memory b = _buildLatamBatch();

        // Non-owner cannot pause
        vm.prank(rogue);
        vm.expectRevert(USDGNettingVault.ErrUnauthorized.selector);
        vault.pause();

        // Owner pauses -> settlement blocked
        vault.pause();
        vm.prank(operator);
        vm.expectRevert(USDGNettingVault.ErrVaultPaused.selector);
        vault.settleBatchOperator(b);
        vault.unpause();

        // Stylus WASM verifier rejecting batch reverts cleanly
        stylusMock.setForceFail(true);
        vm.prank(operator);
        vm.expectRevert(USDGNettingVault.ErrStylusVerificationFailed.selector);
        vault.settleBatchOperator(b);

        // Re-enable Stylus verifier -> succeeds
        stylusMock.setForceFail(false);
        vm.prank(operator);
        vault.settleBatchOperator(b);
        _assertEq(vault.totalBatchesSettled(), 1, "settled after unpause & stylus pass");
    }

    function testReentrancyBlockedByGuard() public {
        ReentrantUSDG badToken = new ReentrantUSDG();
        USDGNettingVault attackVault = new USDGNettingVault(address(badToken), operator, address(0));
        badToken.mint(MIAMI, 500_000 * USDG_SCALE);
        badToken.mint(SINGAPORE, 500_000 * USDG_SCALE);

        USDGNettingVault.SettlementBatch memory b = _buildLatamBatch();
        USDGNettingVault.SettlementBatch memory b2 = _buildLatamBatch();
        b2.batchIdHash = keccak256(bytes("REENTRANT-BATCH-2"));

        // Reentrant call targets operator-authorized vault from inside token transferFrom
        // Use badToken itself as operator so nested call reaches nonReentrant check directly
        USDGNettingVault reentrantVault = new USDGNettingVault(
            address(badToken),
            address(badToken),
            address(0)
        );
        badToken.armAttack(reentrantVault, b2);

        vm.prank(address(badToken));
        reentrantVault.settleBatchOperator(b);

        _assertTrue(badToken.reentrancyReverted(), "nested settleBatch must revert with ErrReentrancy");
        _assertEq(reentrantVault.totalBatchesSettled(), 1, "only outer batch settled");
        _assertEq(badToken.balanceOf(address(reentrantVault)), 0, "0 residual in vault");
        _assertEq(address(attackVault) != address(0) ? 1 : 0, 1, "helper vault deployed");
    }

    /// @notice Foundry Fuzzing (`>= 256` runs): arbitrary 4-party multi-invoice matrices prove
    ///         100% USDG balance conservation, exact per-party net delta, and 0 dust trapped in vault.
    function testFuzz_ConservationOfUSDGValueAndZeroDust(
        uint32 inv01,
        uint32 inv12,
        uint32 inv23,
        uint32 inv30,
        uint32 inv02,
        uint32 inv20
    ) public {
        // Scale into 6-decimal USDG atomic amounts (bounded safely below 500k funding per party)
        uint256 a01 = (uint256(inv01) % 80_000) * USDG_SCALE + 1;
        uint256 a12 = (uint256(inv12) % 80_000) * USDG_SCALE + 1;
        uint256 a23 = (uint256(inv23) % 80_000) * USDG_SCALE + 1;
        uint256 a30 = (uint256(inv30) % 80_000) * USDG_SCALE + 1;
        uint256 a02 = (uint256(inv02) % 80_000) * USDG_SCALE + 1;
        uint256 a20 = (uint256(inv20) % 80_000) * USDG_SCALE + 1;

        uint256 grossVolume = a01 + a12 + a23 + a30 + a02 + a20;

        address[4] memory addrs = [PAULISTA, MIAMI, ROTTERDAM, SINGAPORE];
        int256[4] memory nets;
        // 0 -> 1: a01
        nets[0] -= int256(a01);
        nets[1] += int256(a01);
        // 1 -> 2: a12
        nets[1] -= int256(a12);
        nets[2] += int256(a12);
        // 2 -> 3: a23
        nets[2] -= int256(a23);
        nets[3] += int256(a23);
        // 3 -> 0: a30
        nets[3] -= int256(a30);
        nets[0] += int256(a30);
        // 0 -> 2: a02
        nets[0] -= int256(a02);
        nets[2] += int256(a02);
        // 2 -> 0: a20
        nets[2] -= int256(a20);
        nets[0] += int256(a20);

        uint256 dCount = 0;
        uint256 cCount = 0;
        uint256 netVol = 0;
        for (uint256 i = 0; i < 4; i++) {
            if (nets[i] < 0) {
                dCount++;
                netVol += uint256(-nets[i]);
            } else if (nets[i] > 0) {
                cCount++;
            }
        }
        vm.assume(dCount > 0 && cCount > 0);

        address[] memory debtors = new address[](dCount);
        uint256[] memory debtorAmounts = new uint256[](dCount);
        address[] memory creditors = new address[](cCount);
        uint256[] memory creditorAmounts = new uint256[](cCount);

        uint256 di = 0;
        uint256 ci = 0;
        for (uint256 i = 0; i < 4; i++) {
            if (nets[i] < 0) {
                debtors[di] = addrs[i];
                debtorAmounts[di] = uint256(-nets[i]);
                di++;
            } else if (nets[i] > 0) {
                creditors[ci] = addrs[i];
                creditorAmounts[ci] = uint256(nets[i]);
                ci++;
            }
        }

        uint256[4] memory balBefore;
        uint256 sumBefore = 0;
        for (uint256 i = 0; i < 4; i++) {
            balBefore[i] = usdg.balanceOf(addrs[i]);
            sumBefore += balBefore[i];
        }

        USDGNettingVault.SettlementBatch memory batch = USDGNettingVault.SettlementBatch({
            batchIdHash: keccak256(abi.encode(a01, a12, a23, a30, a02, a20)),
            deadline: uint64(block.timestamp + 3600),
            invoiceMerkleRoot: keccak256(abi.encodePacked("FUZZ_ROOT", grossVolume)),
            grossVolume: grossVolume,
            expectedNetVolume: netVol,
            debtors: debtors,
            debtorAmounts: debtorAmounts,
            creditors: creditors,
            creditorAmounts: creditorAmounts
        });

        vm.prank(operator);
        vault.settleBatchOperator(batch);

        uint256 sumAfter = 0;
        for (uint256 i = 0; i < 4; i++) {
            uint256 afterBal = usdg.balanceOf(addrs[i]);
            sumAfter += afterBal;
            if (nets[i] >= 0) {
                _assertEq(afterBal, balBefore[i] + uint256(nets[i]), "creditor exact delta");
            } else {
                _assertEq(afterBal + uint256(-nets[i]), balBefore[i], "debtor exact delta");
            }
        }

        _assertEq(sumAfter, sumBefore, "global USDG conservation violated");
        _assertEq(usdg.balanceOf(address(vault)), 0, "vault residual must be 0");
        _assertTrue(netVol <= grossVolume, "net volume never exceeds gross volume");
    }

    /// @notice Foundry Fuzzing (`>= 256` runs): any non-zero perturbation breaks conservation and ALWAYS reverts.
    function testFuzz_UnbalancedBatchAlwaysReverts(uint64 debitAmt, uint64 perturbation) public {
        uint256 dAmt = (uint256(debitAmt) % 100_000) * USDG_SCALE + 1;
        uint256 delta = (uint256(perturbation) % 50_000) + 1;

        address[] memory debtors = new address[](1);
        debtors[0] = MIAMI;
        uint256[] memory debtorAmounts = new uint256[](1);
        debtorAmounts[0] = dAmt;

        address[] memory creditors = new address[](1);
        creditors[0] = SANTOS;
        uint256[] memory creditorAmounts = new uint256[](1);
        creditorAmounts[0] = dAmt + delta;

        USDGNettingVault.SettlementBatch memory badBatch = USDGNettingVault.SettlementBatch({
            batchIdHash: keccak256(abi.encode("BAD", dAmt, delta)),
            deadline: uint64(block.timestamp + 3600),
            invoiceMerkleRoot: keccak256("BAD_ROOT"),
            grossVolume: dAmt + delta,
            expectedNetVolume: dAmt,
            debtors: debtors,
            debtorAmounts: debtorAmounts,
            creditors: creditors,
            creditorAmounts: creditorAmounts
        });

        uint256 miamiBefore = usdg.balanceOf(MIAMI);
        uint256 santosBefore = usdg.balanceOf(SANTOS);

        vm.prank(operator);
        vm.expectRevert(
            abi.encodeWithSelector(
                USDGNettingVault.ErrConservationViolation.selector,
                dAmt,
                dAmt + delta,
                dAmt
            )
        );
        vault.settleBatchOperator(badBatch);

        _assertEq(usdg.balanceOf(MIAMI), miamiBefore, "debtor untouched on revert");
        _assertEq(usdg.balanceOf(SANTOS), santosBefore, "creditor untouched on revert");
        _assertEq(usdg.balanceOf(address(vault)), 0, "vault untouched on revert");
    }
}
