// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// import the FHE library & types
import { FHE, euint128, externalEuint128, eaddress } from "@fhevm/solidity/lib/FHE.sol";
import { SepoliaConfig } from "@fhevm/solidity/config/ZamaConfig.sol";

/// @title Minimal FHE-backed Lending Market (demo)
/// @notice Demonstration: encrypted balances & encrypted borrow checks using FHEVM
contract FHELendingMarket is SepoliaConfig {
  // private encrypted deposit / borrow records (per public address)
  mapping(address => euint128) private deposits;
  mapping(address => euint128) private borrows;

  // a tiny public helper (LTV as plain percent)
  uint128 public constant LTV_PERCENT = 50; // 50% LTV for demo

  /// @notice Deposit an encrypted amount (encrypted off-chain)
  /// @param encryptedAmount external handle created client-side
  /// @param inputProof the ZK proof / attestation produced during encryption
  function deposit(externalEuint128 encryptedAmount, bytes calldata inputProof) external {
    // turn external input into internal encrypted euint128
    euint128 a = FHE.fromExternal(encryptedAmount, inputProof);

    // update encrypted states
    deposits[msg.sender] = FHE.add(deposits[msg.sender], a);

    // grant decryption rights:
    // 1) allow the contract to include this handle in decryption requests (allowThis)
    // 2) allow the user to decrypt it later (allow(..., msg.sender))
    FHE.allowThis(deposits[msg.sender]);
    FHE.allow(deposits[msg.sender], msg.sender);
  }

  /// @notice Borrow if collateral >= required LTV (both values encrypted inputs)
  /// @param encryptedBorrowAmount amount borrower wants to borrow (encrypted)
  /// @param encryptedCollateralValue collateral value (encrypted; computed off-chain/oracle)
  /// @param inputProof a single proof associated to both encrypted handles (returned by the client SDK)
  function borrow(
    externalEuint128 encryptedBorrowAmount,
    externalEuint128 encryptedCollateralValue,
    bytes calldata inputProof
  ) external {
    euint128 borrowAmount = FHE.fromExternal(encryptedBorrowAmount, inputProof);
    euint128 collateralValue = FHE.fromExternal(encryptedCollateralValue, inputProof);

    // compute max borrow = collateralValue * LTV_PERCENT / 100 (encrypted arithmetic)
    euint128 ltv = FHE.asEuint128(LTV_PERCENT);
    euint128 hundred = FHE.asEuint128(100);

    euint128 maxBorrow = FHE.div(FHE.mul(collateralValue, ltv), hundred);

    // encrypted boolean: canBorrow = borrowAmount <= maxBorrow
    // WARNING: you cannot `require` on encrypted booleans — must use select + implicit handling
    ebool canBorrow = FHE.lte(borrowAmount, maxBorrow);

    // If not allowed, borrowToApply becomes 0; otherwise it's borrowAmount.
    euint128 borrowToApply = FHE.select(canBorrow, borrowAmount, FHE.asEuint128(0));

    // apply the borrow (encrypted addition)
    borrows[msg.sender] = FHE.add(borrows[msg.sender], borrowToApply);

    // grant decryption permissions for the borrower on their encrypted borrow record
    FHE.allowThis(borrows[msg.sender]);
    FHE.allow(borrows[msg.sender], msg.sender);

    // For a real lending protocol you would also transfer tokens here (on-chain),
    // but this demo focuses on encrypted arithmetic & state.
  }

  /// @notice View encrypted deposit handle for a user (returned as euint128 handle)
  function encryptedDepositOf(address user) external view returns (euint128) {
    return deposits[user];
  }

  /// @notice View encrypted borrow handle for a user
  function encryptedBorrowOf(address user) external view returns (euint128) {
    return borrows[user];
  }
}
