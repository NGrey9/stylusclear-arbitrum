import {
  bytesToHex,
  computeEvmSettlementHash,
  concatBytes,
  keccak256Hex,
  sha256Bytes,
  sha256Hex,
} from './crypto.ts';

export const STYLUSCLEAR_VERSION = '1.0.0';
export const PROTOCOL_VERSION = 'StylusClear-USDG-v1';
export const USDG_DECIMALS = 6;
export const USDG_SCALE = 1_000_000n;
export const MAX_U128 = (1n << 128n) - 1n;
export const ARBITRUM_SEPOLIA_CHAIN_ID = 421_614;
export const DEFAULT_VAULT_ADDRESS = '0x57105c1ea200000000000000000000000000a2b1';
export const DEFAULT_USDG_TOKEN_ADDRESS = '0x9a50505d600000000000000000000000000005d6';
export const DEFAULT_DEADLINE = 1_804_000_000;

export interface InvoiceInput {
  invoiceId: string;
  payer: string;
  payee: string;
  payerAddress: string;
  payeeAddress: string;
  amount: string;
  corridor?: string;
  memo?: string;
}

export interface NormalizedInvoice {
  invoiceId: string;
  payer: string;
  payee: string;
  payerAddress: string;
  payeeAddress: string;
  amountAtomic: bigint;
  corridor: string;
  memo: string;
}

export interface NettingBatchInput {
  batchId: string;
  chainId?: number;
  assetSymbol?: string;
  epoch?: string;
  vaultAddress?: string;
  usdgTokenAddress?: string;
  deadline?: number;
  invoices: InvoiceInput[];
  tamperCreditDelta?: string;
  tamperSeal?: boolean;
  simulateReplay?: boolean;
}

export interface EliminatedCycle {
  kind: 'bilateral' | 'multilateral';
  hops: number;
  nodes: string[];
  nodeLabels: string[];
  bottleneckAtomic: string;
  bottleneck: string;
  grossEliminatedAtomic: string;
  grossEliminated: string;
}

export interface ParticipantPosition {
  address: string;
  party: string;
  grossPayableAtomic: string;
  grossPayable: string;
  grossReceivableAtomic: string;
  grossReceivable: string;
  netPositionAtomic: string;
  netPosition: string;
  role: 'DEBTOR' | 'CREDITOR' | 'ZERO_NET';
  cashMovementAtomic: string;
  liquiditySavedAtomic: string;
}

export interface VaultLeg {
  address: string;
  party: string;
  amountAtomic: string;
  amount: string;
}

export interface PeerTransfer {
  fromAddress: string;
  fromParty: string;
  toAddress: string;
  toParty: string;
  amountAtomic: string;
  amount: string;
}

export interface GasBenchmark {
  inkPerGas: number;
  naiveGrossEvmGas: number;
  nettedPureEvmGas: number;
  pureEvmComputeGas: number;
  stylusWasmInkCompute: number;
  stylusWasmComputeGas: number;
  stylusHybridTotalGas: number;
  gasSavedVsNaiveGross: number;
  gasSavedVsNaiveBps: number;
  computeGasSavedVsPureEvmBps: number;
  referenceL2GasPriceGwei: string;
  referenceEthUsd: number;
}

export interface ConservationProof {
  protocol: string;
  batchId: string;
  batchIdHash: string;
  chainId: number;
  assetSymbol: string;
  decimals: number;
  epoch: string;
  vaultAddress: string;
  usdgTokenAddress: string;
  deadline: number;
  invoiceCount: number;
  participantCount: number;
  activeDebtorCount: number;
  activeCreditorCount: number;
  zeroNetParticipantCount: number;
  grossVolumeAtomic: string;
  grossVolume: string;
  bilateralOffsetAtomic: string;
  bilateralOffset: string;
  multilateralCycleAtomic: string;
  multilateralCycle: string;
  pathCompressionAtomic: string;
  pathCompression: string;
  bilateralReducedVolumeAtomic: string;
  netSettlementVolumeAtomic: string;
  netSettlementVolume: string;
  liquiditySavedAtomic: string;
  liquiditySaved: string;
  liquiditySavingsBps: number;
  sumNetDebitsAtomic: string;
  sumNetCreditsAtomic: string;
  conservationBalanced: boolean;
  invoiceMerkleRoot: string;
  evmSettlementHash: string;
  settlementDigest: string;
}

export interface VerificationResult {
  valid: boolean;
  status: 'VERIFIED_CONSERVATION_PROOF' | 'REJECTED_INVALID_BATCH';
  violations: string[];
  checks: Record<string, boolean>;
}

export interface NettingBatchResult {
  proof: ConservationProof;
  positions: ParticipantPosition[];
  debtorLegs: VaultLeg[];
  creditorLegs: VaultLeg[];
  peerTransfers: PeerTransfer[];
  eliminatedCycles: EliminatedCycle[];
  gasBenchmark: GasBenchmark;
  verification: VerificationResult;
}

export interface TreasuryAccountState {
  address: string;
  balance: string;
  allowance?: string;
}

export interface VaultSimulationResult {
  executable: boolean;
  status: 'ATOMIC_SETTLEMENT_CONFIRMED' | 'SETTLEMENT_REVERTED';
  revertReasons: string[];
  batchId: string;
  evmSettlementHash: string;
  vaultResidualBefore: string;
  vaultResidualAfter: string;
  zeroDustVerified: boolean;
  globalSupplyBefore: string;
  globalSupplyAfter: string;
  supplyConserved: boolean;
  accountDeltas: Array<{
    address: string;
    party: string;
    role: 'DEBTOR' | 'CREDITOR' | 'ZERO_NET';
    balanceBefore: string;
    balanceAfter: string;
    delta: string;
    allowanceBefore: string;
    allowanceAfter: string;
  }>;
  netting: NettingBatchResult;
}

export function normalizeEvmAddress(raw: string): string {
  const trimmed = raw.trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(trimmed)) {
    throw new Error(`ERR_INVALID_ADDRESS: expected 20-byte hex address, got '${raw}'`);
  }
  const lowered = trimmed.toLowerCase();
  if (lowered === '0x0000000000000000000000000000000000000000') {
    throw new Error('ERR_ZERO_ADDRESS: zero address is forbidden');
  }
  return lowered;
}

export function parseUsdgAtomic(raw: string): bigint {
  const s = raw.trim();
  if (!/^\d+(?:\.\d{1,6})?$/.test(s)) {
    throw new Error(
      `ERR_INVALID_AMOUNT: expected non-negative decimal with <= 6 decimals, got '${raw}'`,
    );
  }
  const [intPart = '0', fracPart = ''] = s.split('.');
  const paddedFrac = fracPart.padEnd(USDG_DECIMALS, '0');
  const atomic = BigInt(intPart) * USDG_SCALE + BigInt(paddedFrac);
  if (atomic > MAX_U128) {
    throw new Error(`ERR_AMOUNT_OVERFLOW: exceeds u128 bound '${raw}'`);
  }
  return atomic;
}

export function formatUsdgAtomic(value: bigint): string {
  if (value < 0n) {
    return `-${formatUsdgAtomic(-value)}`;
  }
  const whole = value / USDG_SCALE;
  const frac = (value % USDG_SCALE).toString().padStart(USDG_DECIMALS, '0');
  return `${whole.toString()}.${frac}`;
}

function asciiCmp(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

export function computeInvoiceMerkleRoot(invoices: readonly NormalizedInvoice[]): string {
  if (invoices.length === 0) {
    return `0x${sha256Hex('STYLUSCLEAR_EMPTY_MERKLE_V1')}`;
  }
  const sorted = [...invoices].sort((a, b) => {
    const c1 = asciiCmp(a.invoiceId, b.invoiceId);
    if (c1 !== 0) return c1;
    const c2 = asciiCmp(a.payerAddress, b.payerAddress);
    if (c2 !== 0) return c2;
    const c3 = asciiCmp(a.payeeAddress, b.payeeAddress);
    if (c3 !== 0) return c3;
    if (a.amountAtomic < b.amountAtomic) return -1;
    if (a.amountAtomic > b.amountAtomic) return 1;
    return 0;
  });

  let level: Uint8Array[] = sorted.map((inv) => {
    const leaf = `STYLUSCLEAR_INV_V1|${inv.invoiceId}|${inv.payerAddress}|${inv.payeeAddress}|${inv.amountAtomic.toString()}`;
    return sha256Bytes(leaf);
  });

  const nodePrefix = Buffer.from('STYLUSCLEAR_NODE_V1', 'utf8');
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = level[i + 1] ?? left;
      next.push(sha256Bytes(concatBytes([nodePrefix, left, right])));
    }
    level = next;
  }
  return `0x${bytesToHex(level[0]!)}`;
}

export function computeSettlementDigest(params: {
  batchId: string;
  chainId: number;
  vaultAddress: string;
  usdgTokenAddress: string;
  deadline: number;
  grossVolumeAtomic: bigint;
  netSettlementVolumeAtomic: bigint;
  sumNetDebitsAtomic: bigint;
  sumNetCreditsAtomic: bigint;
  invoiceMerkleRoot: string;
  evmSettlementHash: string;
}): string {
  const payload =
    `STYLUSCLEAR_PROOF_V1|${params.batchId}|${params.chainId}|${params.vaultAddress}|` +
    `${params.usdgTokenAddress}|${params.deadline}|${params.grossVolumeAtomic.toString()}|` +
    `${params.netSettlementVolumeAtomic.toString()}|${params.sumNetDebitsAtomic.toString()}|` +
    `${params.sumNetCreditsAtomic.toString()}|${params.invoiceMerkleRoot}|${params.evmSettlementHash}`;
  return `0x${sha256Hex(payload)}`;
}

export function computeGasBenchmark(
  invoiceCount: number,
  participantCount: number,
  clearingLegsCount: number,
  eliminatedCyclesCount: number,
): GasBenchmark {
  const k = BigInt(invoiceCount);
  const v = BigInt(participantCount);
  const l = BigInt(clearingLegsCount);
  const c = BigInt(eliminatedCyclesCount);
  const inkPerGas = 10_000n;

  const naiveGrossEvmGas = 21_000n + k * 56_500n;
  const pureEvmComputeGas = v * v * 1_650n + k * 3_400n + c * 14_500n;
  const nettedPureEvmGas = 42_000n + pureEvmComputeGas + l * 46_000n;

  const stylusWasmInkCompute = v * v * 1_350_000n + k * 2_800_000n + c * 11_000_000n + 120_000_000n;
  const stylusWasmComputeGas = (stylusWasmInkCompute + inkPerGas - 1n) / inkPerGas;
  const stylusHybridTotalGas = 38_000n + stylusWasmComputeGas + l * 46_000n;

  const gasSavedVsNaiveGross =
    naiveGrossEvmGas > stylusHybridTotalGas ? naiveGrossEvmGas - stylusHybridTotalGas : 0n;
  const gasSavedVsNaiveBps =
    naiveGrossEvmGas > 0n ? Number((gasSavedVsNaiveGross * 10_000n) / naiveGrossEvmGas) : 0;
  const computeGasSavedVsPureEvmBps =
    pureEvmComputeGas > stylusWasmComputeGas
      ? Number(((pureEvmComputeGas - stylusWasmComputeGas) * 10_000n) / pureEvmComputeGas)
      : 0;

  return {
    inkPerGas: Number(inkPerGas),
    naiveGrossEvmGas: Number(naiveGrossEvmGas),
    nettedPureEvmGas: Number(nettedPureEvmGas),
    pureEvmComputeGas: Number(pureEvmComputeGas),
    stylusWasmInkCompute: Number(stylusWasmInkCompute),
    stylusWasmComputeGas: Number(stylusWasmComputeGas),
    stylusHybridTotalGas: Number(stylusHybridTotalGas),
    gasSavedVsNaiveGross: Number(gasSavedVsNaiveGross),
    gasSavedVsNaiveBps,
    computeGasSavedVsPureEvmBps,
    referenceL2GasPriceGwei: '0.10',
    referenceEthUsd: 3_000,
  };
}

export function verifyConservationProof(params: {
  proof: ConservationProof;
  debtorLegs: readonly VaultLeg[];
  creditorLegs: readonly VaultLeg[];
  invoices?: readonly InvoiceInput[];
  settledHashes?: ReadonlySet<string>;
}): VerificationResult {
  const { proof, debtorLegs, creditorLegs, invoices, settledHashes } = params;
  const violations: string[] = [];
  const checks: Record<string, boolean> = {};

  let debtorsSorted = true;
  const debtorSet = new Set<string>();
  let sumDebtors = 0n;
  for (let i = 0; i < debtorLegs.length; i++) {
    const leg = debtorLegs[i]!;
    const amt = BigInt(leg.amountAtomic);
    if (amt <= 0n) debtorsSorted = false;
    if (i > 0 && asciiCmp(leg.address, debtorLegs[i - 1]!.address) <= 0) debtorsSorted = false;
    debtorSet.add(leg.address);
    sumDebtors += amt;
  }

  let creditorsSorted = true;
  let noOverlap = true;
  let sumCreditors = 0n;
  for (let i = 0; i < creditorLegs.length; i++) {
    const leg = creditorLegs[i]!;
    const amt = BigInt(leg.amountAtomic);
    if (amt <= 0n) creditorsSorted = false;
    if (i > 0 && asciiCmp(leg.address, creditorLegs[i - 1]!.address) <= 0) creditorsSorted = false;
    if (debtorSet.has(leg.address)) noOverlap = false;
    sumCreditors += amt;
  }

  const orderingOk = debtorsSorted && creditorsSorted && noOverlap;
  checks['strict_leg_ordering_and_disjoint_sets'] = orderingOk;
  if (!orderingOk) violations.push('ERR_INVALID_LEG_ORDER_OR_OVERLAP');

  const proofDebits = BigInt(proof.sumNetDebitsAtomic);
  const proofCredits = BigInt(proof.sumNetCreditsAtomic);
  const proofNet = BigInt(proof.netSettlementVolumeAtomic);
  const proofGross = BigInt(proof.grossVolumeAtomic);

  const conservationOk =
    sumDebtors === sumCreditors &&
    sumDebtors === proofDebits &&
    sumCreditors === proofCredits &&
    sumDebtors === proofNet &&
    proofNet <= proofGross;
  checks['usdg_conservation_of_value_zero_dust'] = conservationOk;
  if (!conservationOk) violations.push('ERR_CONSERVATION_VIOLATION');

  let evmHashOk = false;
  try {
    const recomputed = computeEvmSettlementHash({
      batchId: proof.batchId,
      chainId: proof.chainId,
      vaultAddress: proof.vaultAddress,
      usdgTokenAddress: proof.usdgTokenAddress,
      deadline: proof.deadline,
      invoiceMerkleRoot: proof.invoiceMerkleRoot,
      debtors: debtorLegs.map((l) => ({ address: l.address, amountAtomic: BigInt(l.amountAtomic) })),
      creditors: creditorLegs.map((l) => ({
        address: l.address,
        amountAtomic: BigInt(l.amountAtomic),
      })),
    });
    evmHashOk = recomputed === proof.evmSettlementHash;
  } catch {
    evmHashOk = false;
  }
  checks['evm_keccak256_settlement_hash'] = evmHashOk;
  if (!evmHashOk) violations.push('ERR_EVM_SETTLEMENT_HASH_MISMATCH');

  const recomputedDigest = computeSettlementDigest({
    batchId: proof.batchId,
    chainId: proof.chainId,
    vaultAddress: proof.vaultAddress,
    usdgTokenAddress: proof.usdgTokenAddress,
    deadline: proof.deadline,
    grossVolumeAtomic: proofGross,
    netSettlementVolumeAtomic: proofNet,
    sumNetDebitsAtomic: proofDebits,
    sumNetCreditsAtomic: proofCredits,
    invoiceMerkleRoot: proof.invoiceMerkleRoot,
    evmSettlementHash: proof.evmSettlementHash,
  });
  const sealOk = recomputedDigest === proof.settlementDigest;
  checks['sha256_proof_seal_integrity'] = sealOk;
  if (!sealOk) violations.push('ERR_PROOF_SEAL_MISMATCH');

  if (invoices) {
    const norm: NormalizedInvoice[] = invoices.map((inv) => ({
      invoiceId: inv.invoiceId,
      payer: inv.payer,
      payee: inv.payee,
      payerAddress: normalizeEvmAddress(inv.payerAddress),
      payeeAddress: normalizeEvmAddress(inv.payeeAddress),
      amountAtomic: parseUsdgAtomic(inv.amount),
      corridor: inv.corridor ?? 'GLOBAL',
      memo: inv.memo ?? '',
    }));
    const recomputedRoot = computeInvoiceMerkleRoot(norm);
    const merkleOk = recomputedRoot === proof.invoiceMerkleRoot;
    checks['invoice_merkle_root_binding'] = merkleOk;
    if (!merkleOk) violations.push('ERR_INVOICE_MERKLE_MISMATCH');
  }

  const notReplayed = !(settledHashes?.has(proof.evmSettlementHash) ?? false);
  checks['batch_hash_replay_guard'] = notReplayed;
  if (!notReplayed) violations.push('ERR_REPLAY_BATCH_HASH');

  const valid = violations.length === 0;
  return {
    valid,
    status: valid ? 'VERIFIED_CONSERVATION_PROOF' : 'REJECTED_INVALID_BATCH',
    violations,
    checks,
  };
}

export function computeNetting(input: NettingBatchInput): NettingBatchResult {
  if (!input.batchId || input.batchId.trim().length === 0) {
    throw new Error('ERR_INVALID_BATCH_ID: batchId cannot be empty');
  }
  if (!Array.isArray(input.invoices) || input.invoices.length === 0) {
    throw new Error('ERR_EMPTY_BATCH: at least 1 invoice is required');
  }

  const chainId = input.chainId ?? ARBITRUM_SEPOLIA_CHAIN_ID;
  const assetSymbol = input.assetSymbol ?? 'USDG';
  const epoch = input.epoch ?? '2027-02';
  const vaultAddress = normalizeEvmAddress(input.vaultAddress ?? DEFAULT_VAULT_ADDRESS);
  const usdgTokenAddress = normalizeEvmAddress(input.usdgTokenAddress ?? DEFAULT_USDG_TOKEN_ADDRESS);
  const deadline = input.deadline ?? DEFAULT_DEADLINE;
  const tamperDelta =
    input.tamperCreditDelta && input.tamperCreditDelta.trim() !== '0'
      ? parseUsdgAtomic(input.tamperCreditDelta)
      : 0n;

  const seenIds = new Set<string>();
  const partyLabels = new Map<string, string>();
  const normalizedInvoices: NormalizedInvoice[] = [];
  let grossVolumeAtomic = 0n;

  for (const inv of input.invoices) {
    if (!inv.invoiceId || inv.invoiceId.trim().length === 0) {
      throw new Error('ERR_INVALID_INVOICE_ID: invoiceId cannot be empty');
    }
    if (seenIds.has(inv.invoiceId)) {
      throw new Error(`ERR_DUPLICATE_INVOICE_ID: '${inv.invoiceId}'`);
    }
    seenIds.add(inv.invoiceId);

    const amountAtomic = parseUsdgAtomic(inv.amount);
    if (amountAtomic <= 0n) {
      throw new Error(`ERR_ZERO_AMOUNT: invoice '${inv.invoiceId}' has 0 amount`);
    }
    const payerAddress = normalizeEvmAddress(inv.payerAddress);
    const payeeAddress = normalizeEvmAddress(inv.payeeAddress);
    if (payerAddress === payeeAddress) {
      throw new Error(`ERR_SELF_INVOICE: invoice '${inv.invoiceId}' has identical payer and payee`);
    }

    grossVolumeAtomic += amountAtomic;
    if (grossVolumeAtomic > MAX_U128) {
      throw new Error('ERR_GROSS_VOLUME_OVERFLOW');
    }

    if (!partyLabels.has(payerAddress)) partyLabels.set(payerAddress, inv.payer);
    if (!partyLabels.has(payeeAddress)) partyLabels.set(payeeAddress, inv.payee);

    normalizedInvoices.push({
      invoiceId: inv.invoiceId,
      payer: inv.payer,
      payee: inv.payee,
      payerAddress,
      payeeAddress,
      amountAtomic,
      corridor: inv.corridor ?? 'GLOBAL',
      memo: inv.memo ?? '',
    });
  }

  const vertices = Array.from(partyLabels.keys()).sort(asciiCmp);
  const n = vertices.length;
  const addrToIdx = new Map<string, number>();
  for (let i = 0; i < n; i++) {
    addrToIdx.set(vertices[i]!, i);
  }

  const edges: bigint[][] = Array.from({ length: n }, () => Array<bigint>(n).fill(0n));
  const grossPayable: bigint[] = Array<bigint>(n).fill(0n);
  const grossReceivable: bigint[] = Array<bigint>(n).fill(0n);

  for (const inv of normalizedInvoices) {
    const u = addrToIdx.get(inv.payerAddress)!;
    const v = addrToIdx.get(inv.payeeAddress)!;
    edges[u]![v] = edges[u]![v]! + inv.amountAtomic;
    grossPayable[u] = grossPayable[u]! + inv.amountAtomic;
    grossReceivable[v] = grossReceivable[v]! + inv.amountAtomic;
  }

  const eliminatedCycles: EliminatedCycle[] = [];
  let bilateralOffsetAtomic = 0n;

  // Stage 1: Bilateral compression
  for (let i = 0; i < n; i++) {
    for (let j = i + 1; j < n; j++) {
      const eij = edges[i]![j]!;
      const eji = edges[j]![i]!;
      if (eij > 0n && eji > 0n) {
        const offset = eij < eji ? eij : eji;
        edges[i]![j] = eij - offset;
        edges[j]![i] = eji - offset;
        const grossElim = offset * 2n;
        bilateralOffsetAtomic += grossElim;
        const vi = vertices[i]!;
        const vj = vertices[j]!;
        eliminatedCycles.push({
          kind: 'bilateral',
          hops: 2,
          nodes: [vi, vj, vi],
          nodeLabels: [partyLabels.get(vi)!, partyLabels.get(vj)!, partyLabels.get(vi)!],
          bottleneckAtomic: offset.toString(),
          bottleneck: formatUsdgAtomic(offset),
          grossEliminatedAtomic: grossElim.toString(),
          grossEliminated: formatUsdgAtomic(grossElim),
        });
      }
    }
  }

  // Stage 2: Canonical Polynomial-Time Multilateral Directed Cycle Elimination (BFS)
  let multilateralCycleAtomic = 0n;
  for (;;) {
    let foundCycle: number[] | null = null;

    searchStart: for (let s = 0; s < n; s++) {
      const parent: number[] = Array<number>(n).fill(-1);
      const visited: boolean[] = Array<boolean>(n).fill(false);
      const queue: number[] = [];

      for (let v = s + 1; v < n; v++) {
        if (edges[s]![v]! > 0n) {
          visited[v] = true;
          parent[v] = s;
          queue.push(v);
        }
      }

      let head = 0;
      while (head < queue.length) {
        const u = queue[head++]!;
        if (edges[u]![s]! > 0n) {
          const revPath: number[] = [s, u];
          let cur = u;
          while (parent[cur] !== -1) {
            const p = parent[cur]!;
            revPath.push(p);
            if (p === s) break;
            cur = p;
          }
          revPath.reverse();
          foundCycle = revPath;
          break searchStart;
        }
        for (let v = s + 1; v < n; v++) {
          if (edges[u]![v]! > 0n && !visited[v]) {
            visited[v] = true;
            parent[v] = u;
            queue.push(v);
          }
        }
      }
    }

    if (!foundCycle) break;

    const hops = foundCycle.length - 1;
    let bottleneck = edges[foundCycle[0]!]![foundCycle[1]!]!;
    for (let t = 1; t < hops; t++) {
      const w = edges[foundCycle[t]!]![foundCycle[t + 1]!]!;
      if (w < bottleneck) bottleneck = w;
    }
    for (let t = 0; t < hops; t++) {
      const from = foundCycle[t]!;
      const to = foundCycle[t + 1]!;
      edges[from]![to] = edges[from]![to]! - bottleneck;
    }
    const grossElim = bottleneck * BigInt(hops);
    multilateralCycleAtomic += grossElim;

    eliminatedCycles.push({
      kind: 'multilateral',
      hops,
      nodes: foundCycle.map((idx) => vertices[idx]!),
      nodeLabels: foundCycle.map((idx) => partyLabels.get(vertices[idx]!)!),
      bottleneckAtomic: bottleneck.toString(),
      bottleneck: formatUsdgAtomic(bottleneck),
      grossEliminatedAtomic: grossElim.toString(),
      grossEliminated: formatUsdgAtomic(grossElim),
    });
  }

  // Stage 3: Exact Net Positions, Vault Clearing Legs & Peer-to-Peer Minimal Transfers
  const positions: ParticipantPosition[] = [];
  const debtorLegs: VaultLeg[] = [];
  const creditorLegs: VaultLeg[] = [];
  let zeroNetParticipantCount = 0;
  let sumNetDebitsAtomic = 0n;
  let sumNetCreditsAtomic = 0n;

  for (let i = 0; i < n; i++) {
    let dagOut = 0n;
    let dagIn = 0n;
    for (let j = 0; j < n; j++) {
      dagOut += edges[i]![j]!;
      dagIn += edges[j]![i]!;
    }
    const netFromGross = grossReceivable[i]! - grossPayable[i]!;
    const netFromDag = dagIn - dagOut;
    if (netFromGross !== netFromDag) {
      throw new Error('ERR_INTERNAL_CYCLE_INVARIANT_MISMATCH');
    }

    const addr = vertices[i]!;
    const party = partyLabels.get(addr)!;
    const cashMovement = netFromGross < 0n ? -netFromGross : netFromGross;

    let role: 'DEBTOR' | 'CREDITOR' | 'ZERO_NET';
    if (netFromGross < 0n) {
      role = 'DEBTOR';
      debtorLegs.push({
        address: addr,
        party,
        amountAtomic: cashMovement.toString(),
        amount: formatUsdgAtomic(cashMovement),
      });
      sumNetDebitsAtomic += cashMovement;
    } else if (netFromGross > 0n) {
      role = 'CREDITOR';
      creditorLegs.push({
        address: addr,
        party,
        amountAtomic: cashMovement.toString(),
        amount: formatUsdgAtomic(cashMovement),
      });
      sumNetCreditsAtomic += cashMovement;
    } else {
      role = 'ZERO_NET';
      zeroNetParticipantCount += 1;
    }

    const gp = grossPayable[i]!;
    const savedForParty =
      gp >= cashMovement && netFromGross <= 0n ? gp - cashMovement : gp > 0n ? gp : 0n;

    positions.push({
      address: addr,
      party,
      grossPayableAtomic: gp.toString(),
      grossPayable: formatUsdgAtomic(gp),
      grossReceivableAtomic: grossReceivable[i]!.toString(),
      grossReceivable: formatUsdgAtomic(grossReceivable[i]!),
      netPositionAtomic: netFromGross.toString(),
      netPosition: formatUsdgAtomic(netFromGross),
      role,
      cashMovementAtomic: cashMovement.toString(),
      liquiditySavedAtomic: savedForParty.toString(),
    });
  }

  // Deterministic Greedy Peer Transfers
  const remDebtors = debtorLegs.map((l) => ({
    address: l.address,
    party: l.party,
    rem: BigInt(l.amountAtomic),
  }));
  const remCreditors = creditorLegs.map((l) => ({
    address: l.address,
    party: l.party,
    rem: BigInt(l.amountAtomic),
  }));
  const peerTransfers: PeerTransfer[] = [];

  while (remDebtors.length > 0 && remCreditors.length > 0) {
    remDebtors.sort((a, b) =>
      b.rem > a.rem ? 1 : b.rem < a.rem ? -1 : asciiCmp(a.address, b.address),
    );
    remCreditors.sort((a, b) =>
      b.rem > a.rem ? 1 : b.rem < a.rem ? -1 : asciiCmp(a.address, b.address),
    );
    const d = remDebtors[0]!;
    const c = remCreditors[0]!;
    const amt = d.rem < c.rem ? d.rem : c.rem;
    peerTransfers.push({
      fromAddress: d.address,
      fromParty: d.party,
      toAddress: c.address,
      toParty: c.party,
      amountAtomic: amt.toString(),
      amount: formatUsdgAtomic(amt),
    });
    d.rem -= amt;
    c.rem -= amt;
    if (d.rem === 0n) remDebtors.shift();
    if (c.rem === 0n) remCreditors.shift();
  }

  // Optional adversarial tamper simulation (Scenario 3)
  if (tamperDelta > 0n && creditorLegs.length > 0) {
    const first = creditorLegs[0]!;
    const nextAmt = BigInt(first.amountAtomic) + tamperDelta;
    first.amountAtomic = nextAmt.toString();
    first.amount = formatUsdgAtomic(nextAmt);
    sumNetCreditsAtomic += tamperDelta;
  }

  const netSettlementVolumeAtomic = sumNetDebitsAtomic;
  const bilateralReducedVolumeAtomic = grossVolumeAtomic - bilateralOffsetAtomic;
  const liquiditySavedAtomic =
    grossVolumeAtomic > netSettlementVolumeAtomic
      ? grossVolumeAtomic - netSettlementVolumeAtomic
      : 0n;
  const pathCompressionAtomic =
    liquiditySavedAtomic > bilateralOffsetAtomic + multilateralCycleAtomic
      ? liquiditySavedAtomic - bilateralOffsetAtomic - multilateralCycleAtomic
      : 0n;
  const liquiditySavingsBps =
    grossVolumeAtomic > 0n ? Number((liquiditySavedAtomic * 10_000n) / grossVolumeAtomic) : 0;

  const invoiceMerkleRoot = computeInvoiceMerkleRoot(normalizedInvoices);
  const evmSettlementHash = computeEvmSettlementHash({
    batchId: input.batchId,
    chainId,
    vaultAddress,
    usdgTokenAddress,
    deadline,
    invoiceMerkleRoot,
    debtors: debtorLegs.map((l) => ({ address: l.address, amountAtomic: BigInt(l.amountAtomic) })),
    creditors: creditorLegs.map((l) => ({
      address: l.address,
      amountAtomic: BigInt(l.amountAtomic),
    })),
  });

  let settlementDigest = computeSettlementDigest({
    batchId: input.batchId,
    chainId,
    vaultAddress,
    usdgTokenAddress,
    deadline,
    grossVolumeAtomic,
    netSettlementVolumeAtomic,
    sumNetDebitsAtomic,
    sumNetCreditsAtomic,
    invoiceMerkleRoot,
    evmSettlementHash,
  });

  if (input.tamperSeal) {
    const lastChar = settlementDigest.slice(-1);
    settlementDigest = settlementDigest.slice(0, -1) + (lastChar === 'f' ? '0' : 'f');
  }

  const proof: ConservationProof = {
    protocol: PROTOCOL_VERSION,
    batchId: input.batchId,
    batchIdHash: keccak256Hex(input.batchId),
    chainId,
    assetSymbol,
    decimals: USDG_DECIMALS,
    epoch,
    vaultAddress,
    usdgTokenAddress,
    deadline,
    invoiceCount: normalizedInvoices.length,
    participantCount: n,
    activeDebtorCount: debtorLegs.length,
    activeCreditorCount: creditorLegs.length,
    zeroNetParticipantCount,
    grossVolumeAtomic: grossVolumeAtomic.toString(),
    grossVolume: formatUsdgAtomic(grossVolumeAtomic),
    bilateralOffsetAtomic: bilateralOffsetAtomic.toString(),
    bilateralOffset: formatUsdgAtomic(bilateralOffsetAtomic),
    multilateralCycleAtomic: multilateralCycleAtomic.toString(),
    multilateralCycle: formatUsdgAtomic(multilateralCycleAtomic),
    pathCompressionAtomic: pathCompressionAtomic.toString(),
    pathCompression: formatUsdgAtomic(pathCompressionAtomic),
    bilateralReducedVolumeAtomic: bilateralReducedVolumeAtomic.toString(),
    netSettlementVolumeAtomic: netSettlementVolumeAtomic.toString(),
    netSettlementVolume: formatUsdgAtomic(netSettlementVolumeAtomic),
    liquiditySavedAtomic: liquiditySavedAtomic.toString(),
    liquiditySaved: formatUsdgAtomic(liquiditySavedAtomic),
    liquiditySavingsBps,
    sumNetDebitsAtomic: sumNetDebitsAtomic.toString(),
    sumNetCreditsAtomic: sumNetCreditsAtomic.toString(),
    conservationBalanced: sumNetDebitsAtomic === sumNetCreditsAtomic,
    invoiceMerkleRoot,
    evmSettlementHash,
    settlementDigest,
  };

  const settledHashes = new Set<string>();
  if (input.simulateReplay) {
    settledHashes.add(evmSettlementHash);
  }

  const verification = verifyConservationProof({
    proof,
    debtorLegs,
    creditorLegs,
    invoices: input.invoices,
    settledHashes,
  });

  const gasBenchmark = computeGasBenchmark(
    normalizedInvoices.length,
    n,
    debtorLegs.length + creditorLegs.length,
    eliminatedCycles.length,
  );

  return {
    proof,
    positions,
    debtorLegs,
    creditorLegs,
    peerTransfers,
    eliminatedCycles,
    gasBenchmark,
    verification,
  };
}

export function simulateUsdgVaultBatch(params: {
  batch: NettingBatchInput;
  accounts?: readonly TreasuryAccountState[];
  currentTimestamp?: number;
  vaultPaused?: boolean;
  settledHashes?: ReadonlySet<string>;
}): VaultSimulationResult {
  const netting = computeNetting(params.batch);
  const revertReasons: string[] = [];
  const nowTs = params.currentTimestamp ?? DEFAULT_DEADLINE - 1_000;

  if (params.vaultPaused) {
    revertReasons.push('ErrVaultPaused');
  }
  if (nowTs > netting.proof.deadline) {
    revertReasons.push('ErrBatchExpired');
  }
  if (params.settledHashes?.has(netting.proof.evmSettlementHash)) {
    revertReasons.push('ErrBatchAlreadySettled');
  }
  if (!netting.verification.valid) {
    for (const v of netting.verification.violations) {
      revertReasons.push(v);
    }
  }

  const stateByAddr = new Map<string, { balance: bigint; allowance: bigint }>();
  for (const pos of netting.positions) {
    stateByAddr.set(pos.address, {
      balance: 500_000n * USDG_SCALE,
      allowance: 500_000n * USDG_SCALE,
    });
  }
  if (params.accounts) {
    for (const acc of params.accounts) {
      const norm = normalizeEvmAddress(acc.address);
      const bal = parseUsdgAtomic(acc.balance);
      const allow = acc.allowance !== undefined ? parseUsdgAtomic(acc.allowance) : bal;
      stateByAddr.set(norm, { balance: bal, allowance: allow });
    }
  }

  for (const leg of netting.debtorLegs) {
    const st = stateByAddr.get(leg.address) ?? { balance: 0n, allowance: 0n };
    const req = BigInt(leg.amountAtomic);
    if (st.balance < req) {
      revertReasons.push(`ErrInsufficientUSDGBalance:${leg.address}`);
    }
    if (st.allowance < req) {
      revertReasons.push(`ErrInsufficientUSDGAllowance:${leg.address}`);
    }
  }

  let globalSupplyBefore = 0n;
  for (const st of stateByAddr.values()) globalSupplyBefore += st.balance;

  const executable = revertReasons.length === 0;
  let vaultBal = 0n;

  const nextState = new Map<string, { balance: bigint; allowance: bigint }>();
  for (const [addr, st] of stateByAddr.entries()) {
    nextState.set(addr, { balance: st.balance, allowance: st.allowance });
  }

  if (executable) {
    for (const leg of netting.debtorLegs) {
      const req = BigInt(leg.amountAtomic);
      const st = nextState.get(leg.address)!;
      st.balance -= req;
      st.allowance -= req;
      vaultBal += req;
    }
    for (const leg of netting.creditorLegs) {
      const amt = BigInt(leg.amountAtomic);
      const st = nextState.get(leg.address)!;
      vaultBal -= amt;
      st.balance += amt;
    }
  }

  let globalSupplyAfter = 0n;
  for (const st of nextState.values()) globalSupplyAfter += st.balance;
  globalSupplyAfter += vaultBal;

  const accountDeltas = netting.positions.map((pos) => {
    const before = stateByAddr.get(pos.address) ?? { balance: 0n, allowance: 0n };
    const after = nextState.get(pos.address) ?? before;
    const delta = after.balance - before.balance;
    return {
      address: pos.address,
      party: pos.party,
      role: pos.role,
      balanceBefore: formatUsdgAtomic(before.balance),
      balanceAfter: formatUsdgAtomic(after.balance),
      delta: formatUsdgAtomic(delta),
      allowanceBefore: formatUsdgAtomic(before.allowance),
      allowanceAfter: formatUsdgAtomic(after.allowance),
    };
  });

  return {
    executable,
    status: executable ? 'ATOMIC_SETTLEMENT_CONFIRMED' : 'SETTLEMENT_REVERTED',
    revertReasons,
    batchId: netting.proof.batchId,
    evmSettlementHash: netting.proof.evmSettlementHash,
    vaultResidualBefore: '0.000000',
    vaultResidualAfter: formatUsdgAtomic(vaultBal),
    zeroDustVerified: vaultBal === 0n,
    globalSupplyBefore: formatUsdgAtomic(globalSupplyBefore),
    globalSupplyAfter: formatUsdgAtomic(globalSupplyAfter),
    supplyConserved: globalSupplyBefore === globalSupplyAfter,
    accountDeltas,
    netting,
  };
}

export function getBuiltInScenario(
  name: 'latam-cycle' | 'agency-netting' | 'unbalanced-attack',
): NettingBatchInput {
  if (name === 'latam-cycle') {
    return {
      batchId: 'ARB-SP-2027-CYCLE-001',
      chainId: ARBITRUM_SEPOLIA_CHAIN_ID,
      assetSymbol: 'USDG',
      epoch: '2027-02',
      vaultAddress: DEFAULT_VAULT_ADDRESS,
      usdgTokenAddress: DEFAULT_USDG_TOKEN_ADDRESS,
      deadline: DEFAULT_DEADLINE,
      invoices: [
        {
          invoiceId: 'INV-SP-001',
          payer: 'Paulista Cafe Exportadora Ltda (BR)',
          payee: 'Miami ColdChain Logistics LLC (US)',
          payerAddress: '0x1000000000000000000000000000000000000001',
          payeeAddress: '0x2000000000000000000000000000000000000002',
          amount: '240000.000000',
          corridor: 'BR->US',
          memo: 'Reefer ocean freight SP-MIA Q1',
        },
        {
          invoiceId: 'INV-SP-002',
          payer: 'Miami ColdChain Logistics LLC (US)',
          payee: 'Rotterdam Roasters B.V. (NL)',
          payerAddress: '0x2000000000000000000000000000000000000002',
          payeeAddress: '0x3000000000000000000000000000000000000003',
          amount: '260000.000000',
          corridor: 'US->NL',
          memo: 'EU customs bonded cold storage',
        },
        {
          invoiceId: 'INV-SP-003',
          payer: 'Rotterdam Roasters B.V. (NL)',
          payee: 'Singapore AgroPack Pte Ltd (SG)',
          payerAddress: '0x3000000000000000000000000000000000000003',
          payeeAddress: '0x4000000000000000000000000000000000000004',
          amount: '210000.000000',
          corridor: 'NL->SG',
          memo: 'Vacuum barrier bags batch 44',
        },
        {
          invoiceId: 'INV-SP-004',
          payer: 'Singapore AgroPack Pte Ltd (SG)',
          payee: 'Santos Port Terminal S.A. (BR)',
          payerAddress: '0x4000000000000000000000000000000000000004',
          payeeAddress: '0x5000000000000000000000000000000000000005',
          amount: '250000.000000',
          corridor: 'SG->BR',
          memo: 'Santos berth and container unloading',
        },
        {
          invoiceId: 'INV-SP-005',
          payer: 'Santos Port Terminal S.A. (BR)',
          payee: 'Paulista Cafe Exportadora Ltda (BR)',
          payerAddress: '0x5000000000000000000000000000000000000005',
          payeeAddress: '0x1000000000000000000000000000000000000001',
          amount: '220000.000000',
          corridor: 'BR->BR',
          memo: 'Volume rebate and demurrage settlement',
        },
        {
          invoiceId: 'INV-SP-006',
          payer: 'Miami ColdChain Logistics LLC (US)',
          payee: 'Paulista Cafe Exportadora Ltda (BR)',
          payerAddress: '0x2000000000000000000000000000000000000002',
          payeeAddress: '0x1000000000000000000000000000000000000001',
          amount: '140000.000000',
          corridor: 'US->BR',
          memo: 'Specialty Arabica green bean lot 19',
        },
        {
          invoiceId: 'INV-SP-007',
          payer: 'Rotterdam Roasters B.V. (NL)',
          payee: 'Santos Port Terminal S.A. (BR)',
          payerAddress: '0x3000000000000000000000000000000000000003',
          payeeAddress: '0x5000000000000000000000000000000000000005',
          amount: '150000.000000',
          corridor: 'NL->BR',
          memo: 'Priority container slot reservation',
        },
        {
          invoiceId: 'INV-SP-008',
          payer: 'Paulista Cafe Exportadora Ltda (BR)',
          payee: 'Rotterdam Roasters B.V. (NL)',
          payerAddress: '0x1000000000000000000000000000000000000001',
          payeeAddress: '0x3000000000000000000000000000000000000003',
          amount: '120000.000000',
          corridor: 'BR->NL',
          memo: 'EU roasting toll fee co-share',
        },
      ],
    };
  }

  if (name === 'agency-netting') {
    return {
      batchId: 'ARB-SP-2027-AGENCY-002',
      chainId: ARBITRUM_SEPOLIA_CHAIN_ID,
      assetSymbol: 'USDG',
      epoch: '2027-02',
      vaultAddress: DEFAULT_VAULT_ADDRESS,
      usdgTokenAddress: DEFAULT_USDG_TOKEN_ADDRESS,
      deadline: DEFAULT_DEADLINE,
      invoices: [
        {
          invoiceId: 'INV-AG-101',
          payer: 'Austin SaaS Corp (US)',
          payee: 'Sao Paulo Digital Hub Ltda (BR)',
          payerAddress: '0xa100000000000000000000000000000000000001',
          payeeAddress: '0xa200000000000000000000000000000000000002',
          amount: '180000.000000',
          corridor: 'US->BR',
          memo: 'Core engineering sprint retainer',
        },
        {
          invoiceId: 'INV-AG-102',
          payer: 'Sao Paulo Digital Hub Ltda (BR)',
          payee: 'Lisbon DevOps Guild Lda (PT)',
          payerAddress: '0xa200000000000000000000000000000000000002',
          payeeAddress: '0xa300000000000000000000000000000000000003',
          amount: '120000.000000',
          corridor: 'BR->PT',
          memo: 'Arbitrum RPC & Stylus CI cluster',
        },
        {
          invoiceId: 'INV-AG-103',
          payer: 'Lisbon DevOps Guild Lda (PT)',
          payee: 'London Design Collective Ltd (UK)',
          payerAddress: '0xa300000000000000000000000000000000000003',
          payeeAddress: '0xa400000000000000000000000000000000000004',
          amount: '95000.000000',
          corridor: 'PT->UK',
          memo: 'Design system & audit UI overhaul',
        },
        {
          invoiceId: 'INV-AG-104',
          payer: 'London Design Collective Ltd (UK)',
          payee: 'Buenos Aires QA Studio S.R.L. (AR)',
          payerAddress: '0xa400000000000000000000000000000000000004',
          payeeAddress: '0xa500000000000000000000000000000000000005',
          amount: '85000.000000',
          corridor: 'UK->AR',
          memo: 'Automated Playwright & fuzz QA',
        },
        {
          invoiceId: 'INV-AG-105',
          payer: 'Buenos Aires QA Studio S.R.L. (AR)',
          payee: 'Sao Paulo Digital Hub Ltda (BR)',
          payerAddress: '0xa500000000000000000000000000000000000005',
          payeeAddress: '0xa200000000000000000000000000000000000002',
          amount: '75000.000000',
          corridor: 'AR->BR',
          memo: 'Shared LATAM compliance bench',
        },
        {
          invoiceId: 'INV-AG-106',
          payer: 'Sao Paulo Digital Hub Ltda (BR)',
          payee: 'Tokyo Cloud Infra K.K. (JP)',
          payerAddress: '0xa200000000000000000000000000000000000002',
          payeeAddress: '0xa600000000000000000000000000000000000006',
          amount: '90000.000000',
          corridor: 'BR->JP',
          memo: 'APAC archive node & telemetry',
        },
        {
          invoiceId: 'INV-AG-107',
          payer: 'Tokyo Cloud Infra K.K. (JP)',
          payee: 'Austin SaaS Corp (US)',
          payerAddress: '0xa600000000000000000000000000000000000006',
          payeeAddress: '0xa100000000000000000000000000000000000001',
          amount: '70000.000000',
          corridor: 'JP->US',
          memo: 'Enterprise SDK license annual',
        },
        {
          invoiceId: 'INV-AG-108',
          payer: 'Lisbon DevOps Guild Lda (PT)',
          payee: 'Sao Paulo Digital Hub Ltda (BR)',
          payerAddress: '0xa300000000000000000000000000000000000003',
          payeeAddress: '0xa200000000000000000000000000000000000002',
          amount: '50000.000000',
          corridor: 'PT->BR',
          memo: 'Bilateral subcontractor offset',
        },
        {
          invoiceId: 'INV-AG-109',
          payer: 'London Design Collective Ltd (UK)',
          payee: 'Tokyo Cloud Infra K.K. (JP)',
          payerAddress: '0xa400000000000000000000000000000000000004',
          payeeAddress: '0xa600000000000000000000000000000000000006',
          amount: '40000.000000',
          corridor: 'UK->JP',
          memo: 'Edge CDN pass-through billing',
        },
        {
          invoiceId: 'INV-AG-110',
          payer: 'Buenos Aires QA Studio S.R.L. (AR)',
          payee: 'Lisbon DevOps Guild Lda (PT)',
          payerAddress: '0xa500000000000000000000000000000000000005',
          payeeAddress: '0xa300000000000000000000000000000000000003',
          amount: '40000.000000',
          corridor: 'AR->PT',
          memo: 'Dedicated fuzz runner burst',
        },
      ],
    };
  }

  return {
    batchId: 'ARB-SP-2027-TAMPER-999',
    chainId: ARBITRUM_SEPOLIA_CHAIN_ID,
    assetSymbol: 'USDG',
    epoch: '2027-02',
    vaultAddress: DEFAULT_VAULT_ADDRESS,
    usdgTokenAddress: DEFAULT_USDG_TOKEN_ADDRESS,
    deadline: DEFAULT_DEADLINE,
    tamperCreditDelta: '25000.000000',
    tamperSeal: true,
    simulateReplay: true,
    invoices: [
      {
        invoiceId: 'INV-ATK-001',
        payer: 'Paulista Cafe Exportadora Ltda (BR)',
        payee: 'Miami ColdChain Logistics LLC (US)',
        payerAddress: '0x1000000000000000000000000000000000000001',
        payeeAddress: '0x2000000000000000000000000000000000000002',
        amount: '150000.000000',
        corridor: 'BR->US',
        memo: 'Ocean freight invoice',
      },
      {
        invoiceId: 'INV-ATK-002',
        payer: 'Miami ColdChain Logistics LLC (US)',
        payee: 'Rotterdam Roasters B.V. (NL)',
        payerAddress: '0x2000000000000000000000000000000000000002',
        payeeAddress: '0x3000000000000000000000000000000000000003',
        amount: '110000.000000',
        corridor: 'US->NL',
        memo: 'Port customs clearance',
      },
      {
        invoiceId: 'INV-ATK-003',
        payer: 'Rotterdam Roasters B.V. (NL)',
        payee: 'Paulista Cafe Exportadora Ltda (BR)',
        payerAddress: '0x3000000000000000000000000000000000000003',
        payeeAddress: '0x1000000000000000000000000000000000000001',
        amount: '90000.000000',
        corridor: 'NL->BR',
        memo: 'Forward contract offset',
      },
    ],
  };
}
