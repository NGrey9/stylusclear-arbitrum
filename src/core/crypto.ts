import { createHash } from 'node:crypto';

const MASK64 = 0xffffffffffffffffn;

const RC: readonly bigint[] = [
  0x0000000000000001n,
  0x0000000000008082n,
  0x800000000000808an,
  0x8000000080008000n,
  0x000000000000808bn,
  0x0000000080000001n,
  0x8000000080008081n,
  0x8000000000008009n,
  0x000000000000008an,
  0x0000000000000088n,
  0x0000000080008009n,
  0x000000008000000an,
  0x000000008000808bn,
  0x800000000000008bn,
  0x8000000000008089n,
  0x8000000000008003n,
  0x8000000000008002n,
  0x8000000000000080n,
  0x000000000000800an,
  0x800000008000000an,
  0x8000000080008081n,
  0x8000000000008080n,
  0x0000000080000001n,
  0x8000000080008008n,
];

const RHO: readonly bigint[] = [
  0n, 1n, 62n, 28n, 27n, 36n, 44n, 6n, 55n, 20n, 3n, 10n, 43n, 25n, 39n, 41n, 45n, 15n, 21n, 8n,
  18n, 2n, 61n, 56n, 14n,
];

const PI: readonly number[] = [
  0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
];

function rotl64(x: bigint, s: bigint): bigint {
  if (s === 0n) return x & MASK64;
  return ((x << s) | (x >> (64n - s))) & MASK64;
}

function keccakF1600(state: bigint[]): void {
  const b = new Array<bigint>(25).fill(0n);
  const c = new Array<bigint>(5).fill(0n);

  for (let round = 0; round < 24; round++) {
    for (let x = 0; x < 5; x++) {
      c[x] =
        (state[x] ?? 0n) ^
        (state[x + 5] ?? 0n) ^
        (state[x + 10] ?? 0n) ^
        (state[x + 15] ?? 0n) ^
        (state[x + 20] ?? 0n);
    }
    for (let x = 0; x < 5; x++) {
      const d = (c[(x + 4) % 5] ?? 0n) ^ rotl64(c[(x + 1) % 5] ?? 0n, 1n);
      for (let y = 0; y < 5; y++) {
        const idx = x + 5 * y;
        state[idx] = ((state[idx] ?? 0n) ^ d) & MASK64;
      }
    }
    for (let i = 0; i < 25; i++) {
      const piIdx = PI[i] ?? 0;
      b[piIdx] = rotl64(state[i] ?? 0n, RHO[i] ?? 0n);
    }
    for (let y = 0; y < 5; y++) {
      const row = 5 * y;
      for (let x = 0; x < 5; x++) {
        const bx = b[row + x] ?? 0n;
        const bx1 = b[row + ((x + 1) % 5)] ?? 0n;
        const bx2 = b[row + ((x + 2) % 5)] ?? 0n;
        state[row + x] = (bx ^ ((~bx1 & MASK64) & bx2)) & MASK64;
      }
    }
    state[0] = ((state[0] ?? 0n) ^ (RC[round] ?? 0n)) & MASK64;
  }
}

function readLaneLE(buf: Uint8Array, offset: number): bigint {
  let v = 0n;
  for (let i = 0; i < 8; i++) {
    v |= BigInt(buf[offset + i] ?? 0) << BigInt(i * 8);
  }
  return v;
}

export function keccak256Bytes(data: Uint8Array): Uint8Array {
  const RATE = 136;
  const state = new Array<bigint>(25).fill(0n);

  let offset = 0;
  while (data.length - offset >= RATE) {
    for (let i = 0; i < RATE / 8; i++) {
      state[i] = ((state[i] ?? 0n) ^ readLaneLE(data, offset + i * 8)) & MASK64;
    }
    keccakF1600(state);
    offset += RATE;
  }

  const block = new Uint8Array(RATE);
  const rem = data.length - offset;
  block.set(data.subarray(offset), 0);
  block[rem] = (block[rem] ?? 0) ^ 0x01;
  block[RATE - 1] = (block[RATE - 1] ?? 0) ^ 0x80;

  for (let i = 0; i < RATE / 8; i++) {
    state[i] = ((state[i] ?? 0n) ^ readLaneLE(block, i * 8)) & MASK64;
  }
  keccakF1600(state);

  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    let lane = state[i] ?? 0n;
    for (let b = 0; b < 8; b++) {
      out[i * 8 + b] = Number((lane >> BigInt(b * 8)) & 0xffn);
    }
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}

export function hexToBytesFixed(hex: string, expectedBytes: number): Uint8Array {
  const clean = hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
  if (clean.length !== expectedBytes * 2 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error(`Invalid ${expectedBytes}-byte hex value: '${hex}'`);
  }
  return new Uint8Array(Buffer.from(clean, 'hex'));
}

export function keccak256Hex(data: Uint8Array | string): string {
  const bytes = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
  return `0x${bytesToHex(keccak256Bytes(bytes))}`;
}

export function sha256Bytes(data: Uint8Array | string): Uint8Array {
  const hash = createHash('sha256');
  hash.update(typeof data === 'string' ? Buffer.from(data, 'utf8') : data);
  return new Uint8Array(hash.digest());
}

export function sha256Hex(data: Uint8Array | string): string {
  return bytesToHex(sha256Bytes(data));
}

export function bigintToU256BE(value: bigint): Uint8Array {
  if (value < 0n || value >= 1n << 256n) {
    throw new Error(`Value out of uint256 range: ${value.toString()}`);
  }
  const out = new Uint8Array(32);
  let cur = value;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(cur & 0xffn);
    cur >>= 8n;
  }
  return out;
}

export function bigintToU64BE(value: bigint): Uint8Array {
  if (value < 0n || value >= 1n << 64n) {
    throw new Error(`Value out of uint64 range: ${value.toString()}`);
  }
  const out = new Uint8Array(8);
  let cur = value;
  for (let i = 7; i >= 0; i--) {
    out[i] = Number(cur & 0xffn);
    cur >>= 8n;
  }
  return out;
}

export function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export interface LegHashEntry {
  address: string;
  amountAtomic: bigint;
}

export function hashLegs(legs: readonly LegHashEntry[]): Uint8Array {
  const initBuf = concatBytes([
    Buffer.from('STYLUSCLEAR_LEGS_V1', 'utf8'),
    bigintToU256BE(BigInt(legs.length)),
  ]);
  let acc = keccak256Bytes(initBuf);

  for (const leg of legs) {
    const addrBytes = hexToBytesFixed(leg.address, 20);
    const amtBytes = bigintToU256BE(leg.amountAtomic);
    acc = keccak256Bytes(concatBytes([acc, addrBytes, amtBytes]));
  }
  return acc;
}

export function computeEvmSettlementHash(params: {
  batchId: string;
  chainId: number | bigint;
  vaultAddress: string;
  usdgTokenAddress: string;
  deadline: number | bigint;
  invoiceMerkleRoot: string;
  debtors: readonly LegHashEntry[];
  creditors: readonly LegHashEntry[];
}): string {
  const batchSpecTag = keccak256Bytes(Buffer.from('STYLUSCLEAR_USDG_BATCH_V1', 'utf8'));
  const batchIdHash = keccak256Bytes(Buffer.from(params.batchId, 'utf8'));
  const chainBytes = bigintToU256BE(BigInt(params.chainId));
  const vaultBytes = hexToBytesFixed(params.vaultAddress, 20);
  const tokenBytes = hexToBytesFixed(params.usdgTokenAddress, 20);
  const deadlineBytes = bigintToU64BE(BigInt(params.deadline));
  const merkleBytes = hexToBytesFixed(params.invoiceMerkleRoot, 32);
  const debtorsHash = hashLegs(params.debtors);
  const creditorsHash = hashLegs(params.creditors);

  const packed = concatBytes([
    batchSpecTag,
    batchIdHash,
    chainBytes,
    vaultBytes,
    tokenBytes,
    deadlineBytes,
    merkleBytes,
    debtorsHash,
    creditorsHash,
  ]);
  return `0x${bytesToHex(keccak256Bytes(packed))}`;
}
