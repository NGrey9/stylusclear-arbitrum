// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IStylusNettingEngine
/// @notice Arbitrum Stylus (Rust -> WASM) interop interface called by `USDGNettingVault`.
interface IStylusNettingEngine {
    /// @notice Verifies exact `u128` conservation of value and strict canonical leg invariants in Stylus WASM.
    /// @param settlementHash Canonical Keccak-256 settlement hash bound to chainId, vault, USDG token, and deadline.
    /// @param debtors Strictly ascending debtor addresses.
    /// @param debtorAmounts Positive 6-decimal micro-USDG debit amounts.
    /// @param creditors Strictly ascending creditor addresses disjoint from debtors.
    /// @param creditorAmounts Positive 6-decimal micro-USDG credit amounts.
    /// @param expectedNetVolume Expected atomic settlement volume (`sum(debtorAmounts) == sum(creditorAmounts)`).
    /// @return ok True when all Stylus conservation invariants hold.
    /// @return inkUnitsConsumed Reported Stylus ink units consumed by verification.
    function verifyConservation(
        bytes32 settlementHash,
        address[] calldata debtors,
        uint256[] calldata debtorAmounts,
        address[] calldata creditors,
        uint256[] calldata creditorAmounts,
        uint256 expectedNetVolume
    ) external view returns (bool ok, uint256 inkUnitsConsumed);
}
