import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { keccak256Hex, sha256Hex } from '../src/core/crypto.ts';
import {
  USDG_SCALE,
  computeNetting,
  formatUsdgAtomic,
  getBuiltInScenario,
  parseUsdgAtomic,
  simulateUsdgVaultBatch,
  verifyConservationProof,
  type NettingBatchInput,
  type NettingBatchResult,
} from '../src/core/netting-engine.ts';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function resolveRustBinary(): string {
  const exe = process.platform === 'win32' ? 'stylusclear-kernel.exe' : 'stylusclear-kernel';
  const releaseBin = path.join(ROOT_DIR, 'stylus-kernel', 'target', 'release', exe);
  if (fs.existsSync(releaseBin)) return releaseBin;
  const debugBin = path.join(ROOT_DIR, 'stylus-kernel', 'target', 'debug', exe);
  if (fs.existsSync(debugBin)) return debugBin;
  throw new Error(`Rust binary not found at ${releaseBin}. Run cargo build --release first.`);
}

function runRustKernel(args: string[], stdinPayload?: string): NettingBatchResult {
  const bin = resolveRustBinary();
  const proc = spawnSync(bin, args, {
    input: stdinPayload,
    encoding: 'utf8',
    timeout: 15_000,
  });
  assert.equal(proc.status, 0, `Rust kernel exited ${proc.status}: ${proc.stderr}`);
  return JSON.parse(proc.stdout) as NettingBatchResult;
}

test('cryptographic primitives match NIST SHA-256 and Ethereum Keccak-256 vectors', () => {
  assert.equal(
    sha256Hex('abc'),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
  );
  assert.equal(
    keccak256Hex(''),
    '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470',
  );
  assert.equal(
    keccak256Hex('abc'),
    '0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45',
  );
  assert.equal(
    keccak256Hex('transfer(address,uint256)'),
    '0xa9059cbb2ab09eb219583f4a59a5d0623ade346d962bcd4e46b11da047c9049b',
  );
});

test('100% byte-for-byte parity between Rust Stylus kernel and TypeScript across all 3 scenarios', () => {
  const scenarios = ['latam-cycle', 'agency-netting', 'unbalanced-attack'] as const;

  for (const name of scenarios) {
    const tsResult = computeNetting(getBuiltInScenario(name));
    const rustResult = runRustKernel(['scenario', name]);

    assert.deepEqual(
      tsResult,
      rustResult,
      `Rust <-> TypeScript parity mismatch on scenario '${name}'`,
    );
  }

  const latam = computeNetting(getBuiltInScenario('latam-cycle'));
  assert.equal(latam.verification.valid, true);
  assert.equal(latam.proof.liquiditySavingsBps, 8_742);
  assert.equal(
    latam.proof.evmSettlementHash,
    '0x288f00859297f92e848c69b3039a150d6ede9079aab013507c4ca0333ef594a4',
  );
});

test('Rust <-> TypeScript parity on custom fractional micro-USDG multi-party graph via stdin', () => {
  const customBatch: NettingBatchInput = {
    batchId: 'PARITY-CUSTOM-MICRO-001',
    chainId: 42_161,
    assetSymbol: 'USDG',
    epoch: '2027-02',
    invoices: [
      {
        invoiceId: 'M-1',
        payer: 'Curitiba Grain S.A.',
        payee: 'Houston Maritime LLC',
        payerAddress: '0x1111111111111111111111111111111111111111',
        payeeAddress: '0x2222222222222222222222222222222222222222',
        amount: '12345.678901',
        corridor: 'BR->US',
        memo: 'Grain cargo',
      },
      {
        invoiceId: 'M-2',
        payer: 'Houston Maritime LLC',
        payee: 'Hamburg Terminal GmbH',
        payerAddress: '0x2222222222222222222222222222222222222222',
        payeeAddress: '0x3333333333333333333333333333333333333333',
        amount: '9876.543210',
        corridor: 'US->DE',
        memo: 'Port fee',
      },
      {
        invoiceId: 'M-3',
        payer: 'Hamburg Terminal GmbH',
        payee: 'Curitiba Grain S.A.',
        payerAddress: '0x3333333333333333333333333333333333333333',
        payeeAddress: '0x1111111111111111111111111111111111111111',
        amount: '11111.111111',
        corridor: 'DE->BR',
        memo: 'Forward settlement',
      },
      {
        invoiceId: 'M-4',
        payer: 'Houston Maritime LLC',
        payee: 'Curitiba Grain S.A.',
        payerAddress: '0x2222222222222222222222222222222222222222',
        payeeAddress: '0x1111111111111111111111111111111111111111',
        amount: '555.000001',
        corridor: 'US->BR',
        memo: 'Bilateral rebate',
      },
    ],
  };

  const tsResult = computeNetting(customBatch);
  const rustResult = runRustKernel(['net', '--input', '-'], JSON.stringify(customBatch));

  assert.deepEqual(tsResult, rustResult);
  assert.equal(tsResult.verification.valid, true);
  assert.equal(tsResult.proof.sumNetDebitsAtomic, tsResult.proof.sumNetCreditsAtomic);
});

test('USDG atomic vault simulation verifies balances, allowances, pause, deadline, and 0 dust', () => {
  const latam = getBuiltInScenario('latam-cycle');
  const simOk = simulateUsdgVaultBatch({ batch: latam });

  assert.equal(simOk.executable, true);
  assert.equal(simOk.status, 'ATOMIC_SETTLEMENT_CONFIRMED');
  assert.equal(simOk.zeroDustVerified, true);
  assert.equal(simOk.supplyConserved, true);
  assert.equal(simOk.vaultResidualAfter, '0.000000');

  const paulista = simOk.accountDeltas.find(
    (a) => a.address === '0x1000000000000000000000000000000000000001',
  );
  assert.equal(paulista?.delta, '0.000000');
  assert.equal(paulista?.role, 'ZERO_NET');

  // Insufficient allowance on Miami debtor must revert cleanly
  const simLowAllow = simulateUsdgVaultBatch({
    batch: latam,
    accounts: [
      {
        address: '0x2000000000000000000000000000000000000002',
        balance: '500000.000000',
        allowance: '50000.000000',
      },
    ],
  });
  assert.equal(simLowAllow.executable, false);
  assert.ok(
    simLowAllow.revertReasons.some((r) =>
      r.startsWith('ErrInsufficientUSDGAllowance:0x2000000000000000000000000000000000000002'),
    ),
  );

  // Paused vault and expired deadline both revert
  const simPaused = simulateUsdgVaultBatch({
    batch: latam,
    vaultPaused: true,
    currentTimestamp: (latam.deadline ?? 0) + 10,
  });
  assert.equal(simPaused.executable, false);
  assert.ok(simPaused.revertReasons.includes('ErrVaultPaused'));
  assert.ok(simPaused.revertReasons.includes('ErrBatchExpired'));
});

test('strict validation rejects malformed amounts, self-invoices, and tampered proofs', () => {
  assert.equal(parseUsdgAtomic('42.125'), 42_125_000n);
  assert.equal(formatUsdgAtomic(42n * USDG_SCALE + 5n), '42.000005');
  assert.throws(() => parseUsdgAtomic('-1.00'), /ERR_INVALID_AMOUNT/);
  assert.throws(() => parseUsdgAtomic('1.0000001'), /ERR_INVALID_AMOUNT/);

  assert.throws(
    () =>
      computeNetting({
        batchId: 'SELF-01',
        invoices: [
          {
            invoiceId: 'S1',
            payer: 'A',
            payee: 'A',
            payerAddress: '0x1000000000000000000000000000000000000001',
            payeeAddress: '0x1000000000000000000000000000000000000001',
            amount: '100.00',
          },
        ],
      }),
    /ERR_SELF_INVOICE/,
  );

  const valid = computeNetting(getBuiltInScenario('agency-netting'));
  const tamperedProof = { ...valid.proof, sumNetCreditsAtomic: '999999999999999' };
  const verdict = verifyConservationProof({
    proof: tamperedProof,
    debtorLegs: valid.debtorLegs,
    creditorLegs: valid.creditorLegs,
  });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.violations.includes('ERR_CONSERVATION_VIOLATION'));
  assert.ok(verdict.violations.includes('ERR_PROOF_SEAL_MISMATCH'));
});
