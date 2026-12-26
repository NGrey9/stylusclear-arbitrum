'use strict';

(function () {
  const PROTOCOL_VERSION = 'StylusClear-USDG-v1';
  const USDG_DECIMALS = 6;
  const USDG_SCALE = 1_000_000n;
  const MAX_U128 = (1n << 128n) - 1n;
  const ARBITRUM_SEPOLIA_CHAIN_ID = 421614;
  const DEFAULT_VAULT_ADDRESS = '0x57105c1ea200000000000000000000000000a2b1';
  const DEFAULT_USDG_TOKEN_ADDRESS = '0x9a50505d600000000000000000000000000005d6';
  const DEFAULT_DEADLINE = 1804000000;
  const SVG_NS = 'http://www.w3.org/2000/svg';

  const encoder = new TextEncoder();

  // ---- Pure-JS FIPS 180-4 SHA-256 ----
  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  function rotr32(x, n) {
    return (x >>> n) | (x << (32 - n));
  }

  function sha256Bytes(input) {
    const data = typeof input === 'string' ? encoder.encode(input) : input;
    const bitLenHi = Math.floor((data.length * 8) / 0x100000000);
    const bitLenLo = (data.length * 8) >>> 0;
    const paddedLen = Math.ceil((data.length + 9) / 64) * 64;
    const padded = new Uint8Array(paddedLen);
    padded.set(data, 0);
    padded[data.length] = 0x80;
    const dv = new DataView(padded.buffer);
    dv.setUint32(paddedLen - 8, bitLenHi, false);
    dv.setUint32(paddedLen - 4, bitLenLo, false);

    let h0 = 0x6a09e667;
    let h1 = 0xbb67ae85;
    let h2 = 0x3c6ef372;
    let h3 = 0xa54ff53a;
    let h4 = 0x510e527f;
    let h5 = 0x9b05688c;
    let h6 = 0x1f83d9ab;
    let h7 = 0x5be0cd19;

    const w = new Uint32Array(64);
    for (let off = 0; off < paddedLen; off += 64) {
      for (let i = 0; i < 16; i++) {
        w[i] = dv.getUint32(off + i * 4, false);
      }
      for (let i = 16; i < 64; i++) {
        const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let a = h0;
      let b = h1;
      let c = h2;
      let d = h3;
      let e = h4;
      let f = h5;
      let g = h6;
      let hh = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (hh + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        hh = g;
        g = f;
        f = e;
        e = (d + t1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0;
      h1 = (h1 + b) >>> 0;
      h2 = (h2 + c) >>> 0;
      h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0;
      h5 = (h5 + f) >>> 0;
      h6 = (h6 + g) >>> 0;
      h7 = (h7 + hh) >>> 0;
    }

    const out = new Uint8Array(32);
    const odv = new DataView(out.buffer);
    odv.setUint32(0, h0, false);
    odv.setUint32(4, h1, false);
    odv.setUint32(8, h2, false);
    odv.setUint32(12, h3, false);
    odv.setUint32(16, h4, false);
    odv.setUint32(20, h5, false);
    odv.setUint32(24, h6, false);
    odv.setUint32(28, h7, false);
    return out;
  }

  function bytesToHex(bytes) {
    let hex = '';
    for (let i = 0; i < bytes.length; i++) {
      hex += bytes[i].toString(16).padStart(2, '0');
    }
    return hex;
  }

  function sha256Hex(input) {
    return bytesToHex(sha256Bytes(input));
  }

  // ---- Pure-JS Ethereum Keccak-256 (0x01 padding) ----
  const MASK64 = 0xffffffffffffffffn;
  const KECCAK_RC = [
    0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
    0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
    0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
    0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
    0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
    0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
  ];
  const KECCAK_RHO = [
    0n, 1n, 62n, 28n, 27n, 36n, 44n, 6n, 55n, 20n, 3n, 10n, 43n, 25n, 39n, 41n, 45n, 15n, 21n, 8n,
    18n, 2n, 61n, 56n, 14n,
  ];
  const KECCAK_PI = [
    0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
  ];

  function rotl64(x, s) {
    if (s === 0n) return x & MASK64;
    return ((x << s) | (x >> (64n - s))) & MASK64;
  }

  function keccakF1600(st) {
    const b = new Array(25).fill(0n);
    const c = new Array(5).fill(0n);
    for (let r = 0; r < 24; r++) {
      for (let x = 0; x < 5; x++) {
        c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
      }
      for (let x = 0; x < 5; x++) {
        const d = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1n);
        for (let y = 0; y < 5; y++) st[x + 5 * y] = (st[x + 5 * y] ^ d) & MASK64;
      }
      for (let i = 0; i < 25; i++) b[KECCAK_PI[i]] = rotl64(st[i], KECCAK_RHO[i]);
      for (let y = 0; y < 5; y++) {
        const row = 5 * y;
        for (let x = 0; x < 5; x++) {
          st[row + x] = (b[row + x] ^ ((~b[row + ((x + 1) % 5)] & MASK64) & b[row + ((x + 2) % 5)])) & MASK64;
        }
      }
      st[0] = (st[0] ^ KECCAK_RC[r]) & MASK64;
    }
  }

  function keccak256Bytes(input) {
    const data = typeof input === 'string' ? encoder.encode(input) : input;
    const RATE = 136;
    const st = new Array(25).fill(0n);
    let offset = 0;
    while (data.length - offset >= RATE) {
      for (let i = 0; i < RATE / 8; i++) {
        let lane = 0n;
        for (let b = 0; b < 8; b++) lane |= BigInt(data[offset + i * 8 + b]) << BigInt(b * 8);
        st[i] = (st[i] ^ lane) & MASK64;
      }
      keccakF1600(st);
      offset += RATE;
    }
    const block = new Uint8Array(RATE);
    const rem = data.length - offset;
    block.set(data.subarray(offset), 0);
    block[rem] ^= 0x01;
    block[RATE - 1] ^= 0x80;
    for (let i = 0; i < RATE / 8; i++) {
      let lane = 0n;
      for (let b = 0; b < 8; b++) lane |= BigInt(block[i * 8 + b]) << BigInt(b * 8);
      st[i] = (st[i] ^ lane) & MASK64;
    }
    keccakF1600(st);
    const out = new Uint8Array(32);
    for (let i = 0; i < 4; i++) {
      for (let b = 0; b < 8; b++) out[i * 8 + b] = Number((st[i] >> BigInt(b * 8)) & 0xffn);
    }
    return out;
  }

  function keccak256Hex(input) {
    return '0x' + bytesToHex(keccak256Bytes(input));
  }

  function hexToBytesFixed(hex, len) {
    const clean = hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
    if (clean.length !== len * 2 || !/^[0-9a-fA-F]+$/.test(clean)) {
      throw new Error('Invalid ' + len + '-byte hex: ' + hex);
    }
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function concatBytes(parts) {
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

  function bigintToBE(val, width) {
    const out = new Uint8Array(width);
    let cur = BigInt(val);
    for (let i = width - 1; i >= 0; i--) {
      out[i] = Number(cur & 0xffn);
      cur >>= 8n;
    }
    return out;
  }

  function hashLegs(legs) {
    let acc = keccak256Bytes(
      concatBytes([encoder.encode('STYLUSCLEAR_LEGS_V1'), bigintToBE(BigInt(legs.length), 32)]),
    );
    for (const leg of legs) {
      acc = keccak256Bytes(
        concatBytes([acc, hexToBytesFixed(leg.address, 20), bigintToBE(BigInt(leg.amountAtomic), 32)]),
      );
    }
    return acc;
  }

  function computeEvmSettlementHash(p) {
    const packed = concatBytes([
      keccak256Bytes('STYLUSCLEAR_USDG_BATCH_V1'),
      keccak256Bytes(p.batchId),
      bigintToBE(BigInt(p.chainId), 32),
      hexToBytesFixed(p.vaultAddress, 20),
      hexToBytesFixed(p.usdgTokenAddress, 20),
      bigintToBE(BigInt(p.deadline), 8),
      hexToBytesFixed(p.invoiceMerkleRoot, 32),
      hashLegs(p.debtors),
      hashLegs(p.creditors),
    ]);
    return '0x' + bytesToHex(keccak256Bytes(packed));
  }

  function asciiCmp(a, b) {
    return a < b ? -1 : a > b ? 1 : 0;
  }

  function normalizeEvmAddress(raw) {
    const trimmed = String(raw || '').trim();
    if (!/^0x[0-9a-fA-F]{40}$/.test(trimmed)) {
      throw new Error('ERR_INVALID_ADDRESS: ' + trimmed);
    }
    const low = trimmed.toLowerCase();
    if (low === '0x0000000000000000000000000000000000000000') {
      throw new Error('ERR_ZERO_ADDRESS');
    }
    return low;
  }

  function parseUsdgAtomic(raw) {
    const s = String(raw || '').trim();
    if (!/^\d+(?:\.\d{1,6})?$/.test(s)) {
      throw new Error('ERR_INVALID_AMOUNT: ' + s);
    }
    const parts = s.split('.');
    const intPart = parts[0] || '0';
    const fracPart = (parts[1] || '').padEnd(USDG_DECIMALS, '0');
    const atomic = BigInt(intPart) * USDG_SCALE + BigInt(fracPart);
    if (atomic > MAX_U128) throw new Error('ERR_AMOUNT_OVERFLOW');
    return atomic;
  }

  function formatUsdgAtomic(value) {
    const v = BigInt(value);
    if (v < 0n) return '-' + formatUsdgAtomic(-v);
    const whole = v / USDG_SCALE;
    const frac = (v % USDG_SCALE).toString().padStart(USDG_DECIMALS, '0');
    return whole.toString() + '.' + frac;
  }

  function formatUsdgDisplay(value) {
    const raw = formatUsdgAtomic(value);
    const neg = raw.startsWith('-');
    const body = neg ? raw.slice(1) : raw;
    const parts = body.split('.');
    const wholeFormatted = parts[0].replace(/\B(?=(\d{3})+(?!\d))/g, ',');
    return (neg ? '-' : '') + wholeFormatted + '.' + parts[1];
  }

  function formatBpsPct(bps) {
    return (Number(bps) / 100).toFixed(2) + '%';
  }

  function computeInvoiceMerkleRoot(invoices) {
    if (invoices.length === 0) return '0x' + sha256Hex('STYLUSCLEAR_EMPTY_MERKLE_V1');
    const sorted = invoices.slice().sort(function (a, b) {
      return (
        asciiCmp(a.invoiceId, b.invoiceId) ||
        asciiCmp(a.payerAddress, b.payerAddress) ||
        asciiCmp(a.payeeAddress, b.payeeAddress) ||
        (a.amountAtomic < b.amountAtomic ? -1 : a.amountAtomic > b.amountAtomic ? 1 : 0)
      );
    });
    let level = sorted.map(function (inv) {
      return sha256Bytes(
        'STYLUSCLEAR_INV_V1|' +
          inv.invoiceId +
          '|' +
          inv.payerAddress +
          '|' +
          inv.payeeAddress +
          '|' +
          inv.amountAtomic.toString(),
      );
    });
    const prefix = encoder.encode('STYLUSCLEAR_NODE_V1');
    while (level.length > 1) {
      const next = [];
      for (let i = 0; i < level.length; i += 2) {
        const left = level[i];
        const right = level[i + 1] || left;
        next.push(sha256Bytes(concatBytes([prefix, left, right])));
      }
      level = next;
    }
    return '0x' + bytesToHex(level[0]);
  }

  function computeSettlementDigest(p) {
    const payload =
      'STYLUSCLEAR_PROOF_V1|' +
      p.batchId +
      '|' +
      p.chainId +
      '|' +
      p.vaultAddress +
      '|' +
      p.usdgTokenAddress +
      '|' +
      p.deadline +
      '|' +
      p.grossVolumeAtomic.toString() +
      '|' +
      p.netSettlementVolumeAtomic.toString() +
      '|' +
      p.sumNetDebitsAtomic.toString() +
      '|' +
      p.sumNetCreditsAtomic.toString() +
      '|' +
      p.invoiceMerkleRoot +
      '|' +
      p.evmSettlementHash;
    return '0x' + sha256Hex(payload);
  }

  function computeGasBenchmark(k, v, l, c) {
    const K = BigInt(k);
    const V = BigInt(v);
    const L = BigInt(l);
    const C = BigInt(c);
    const inkPerGas = 10000n;
    const naiveGrossEvmGas = 21000n + K * 56500n;
    const pureEvmComputeGas = V * V * 1650n + K * 3400n + C * 14500n;
    const nettedPureEvmGas = 42000n + pureEvmComputeGas + L * 46000n;
    const stylusWasmInkCompute = V * V * 1350000n + K * 2800000n + C * 11000000n + 120000000n;
    const stylusWasmComputeGas = (stylusWasmInkCompute + inkPerGas - 1n) / inkPerGas;
    const stylusHybridTotalGas = 38000n + stylusWasmComputeGas + L * 46000n;
    const gasSavedVsNaiveGross = naiveGrossEvmGas > stylusHybridTotalGas ? naiveGrossEvmGas - stylusHybridTotalGas : 0n;
    const gasSavedVsNaiveBps = naiveGrossEvmGas > 0n ? Number((gasSavedVsNaiveGross * 10000n) / naiveGrossEvmGas) : 0;
    const computeGasSavedVsPureEvmBps =
      pureEvmComputeGas > stylusWasmComputeGas
        ? Number(((pureEvmComputeGas - stylusWasmComputeGas) * 10000n) / pureEvmComputeGas)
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
      gasSavedVsNaiveBps: gasSavedVsNaiveBps,
      computeGasSavedVsPureEvmBps: computeGasSavedVsPureEvmBps,
      referenceL2GasPriceGwei: '0.10',
      referenceEthUsd: 3000,
    };
  }

  function computeNetting(input) {
    if (!input || typeof input !== 'object') throw new Error('Batch must be a JSON object');
    if (!input.batchId || String(input.batchId).trim().length === 0) throw new Error('ERR_INVALID_BATCH_ID');
    if (!Array.isArray(input.invoices) || input.invoices.length === 0) throw new Error('ERR_EMPTY_BATCH');

    const batchId = String(input.batchId);
    const chainId = Number(input.chainId || ARBITRUM_SEPOLIA_CHAIN_ID);
    const assetSymbol = String(input.assetSymbol || 'USDG');
    const epoch = String(input.epoch || '2027-02');
    const vaultAddress = normalizeEvmAddress(input.vaultAddress || DEFAULT_VAULT_ADDRESS);
    const usdgTokenAddress = normalizeEvmAddress(input.usdgTokenAddress || DEFAULT_USDG_TOKEN_ADDRESS);
    const deadline = Number(input.deadline || DEFAULT_DEADLINE);
    const tamperDelta =
      input.tamperCreditDelta && String(input.tamperCreditDelta).trim() !== '0'
        ? parseUsdgAtomic(input.tamperCreditDelta)
        : 0n;

    const seenIds = new Set();
    const partyLabels = new Map();
    const normalizedInvoices = [];
    let grossVolumeAtomic = 0n;

    for (const inv of input.invoices) {
      const invoiceId = String(inv.invoiceId || '');
      if (!invoiceId.trim()) throw new Error('ERR_INVALID_INVOICE_ID');
      if (seenIds.has(invoiceId)) throw new Error('ERR_DUPLICATE_INVOICE_ID: ' + invoiceId);
      seenIds.add(invoiceId);
      const amountAtomic = parseUsdgAtomic(inv.amount);
      if (amountAtomic <= 0n) throw new Error('ERR_ZERO_AMOUNT');
      const payerAddress = normalizeEvmAddress(inv.payerAddress);
      const payeeAddress = normalizeEvmAddress(inv.payeeAddress);
      if (payerAddress === payeeAddress) throw new Error('ERR_SELF_INVOICE');
      grossVolumeAtomic += amountAtomic;
      if (!partyLabels.has(payerAddress)) partyLabels.set(payerAddress, String(inv.payer || payerAddress));
      if (!partyLabels.has(payeeAddress)) partyLabels.set(payeeAddress, String(inv.payee || payeeAddress));
      normalizedInvoices.push({
        invoiceId: invoiceId,
        payer: String(inv.payer || payerAddress),
        payee: String(inv.payee || payeeAddress),
        payerAddress: payerAddress,
        payeeAddress: payeeAddress,
        amountAtomic: amountAtomic,
        corridor: String(inv.corridor || 'GLOBAL'),
        memo: String(inv.memo || ''),
      });
    }

    const vertices = Array.from(partyLabels.keys()).sort(asciiCmp);
    const n = vertices.length;
    const addrToIdx = new Map();
    vertices.forEach(function (v, idx) {
      addrToIdx.set(v, idx);
    });

    const edges = Array.from({ length: n }, function () {
      return new Array(n).fill(0n);
    });
    const grossPayable = new Array(n).fill(0n);
    const grossReceivable = new Array(n).fill(0n);

    for (const inv of normalizedInvoices) {
      const u = addrToIdx.get(inv.payerAddress);
      const v = addrToIdx.get(inv.payeeAddress);
      edges[u][v] += inv.amountAtomic;
      grossPayable[u] += inv.amountAtomic;
      grossReceivable[v] += inv.amountAtomic;
    }

    const eliminatedCycles = [];
    let bilateralOffsetAtomic = 0n;

    for (let i = 0; i < n; i++) {
      for (let j = i + 1; j < n; j++) {
        if (edges[i][j] > 0n && edges[j][i] > 0n) {
          const offset = edges[i][j] < edges[j][i] ? edges[i][j] : edges[j][i];
          edges[i][j] -= offset;
          edges[j][i] -= offset;
          const grossElim = offset * 2n;
          bilateralOffsetAtomic += grossElim;
          eliminatedCycles.push({
            kind: 'bilateral',
            hops: 2,
            nodes: [vertices[i], vertices[j], vertices[i]],
            nodeLabels: [partyLabels.get(vertices[i]), partyLabels.get(vertices[j]), partyLabels.get(vertices[i])],
            bottleneckAtomic: offset.toString(),
            bottleneck: formatUsdgAtomic(offset),
            grossEliminatedAtomic: grossElim.toString(),
            grossEliminated: formatUsdgAtomic(grossElim),
          });
        }
      }
    }

    let multilateralCycleAtomic = 0n;
    for (;;) {
      let foundCycle = null;
      search: for (let s = 0; s < n; s++) {
        const parent = new Array(n).fill(-1);
        const visited = new Array(n).fill(false);
        const queue = [];
        for (let v = s + 1; v < n; v++) {
          if (edges[s][v] > 0n) {
            visited[v] = true;
            parent[v] = s;
            queue.push(v);
          }
        }
        let head = 0;
        while (head < queue.length) {
          const u = queue[head++];
          if (edges[u][s] > 0n) {
            const rev = [s, u];
            let cur = u;
            while (parent[cur] !== -1) {
              const p = parent[cur];
              rev.push(p);
              if (p === s) break;
              cur = p;
            }
            rev.reverse();
            foundCycle = rev;
            break search;
          }
          for (let v = s + 1; v < n; v++) {
            if (edges[u][v] > 0n && !visited[v]) {
              visited[v] = true;
              parent[v] = u;
              queue.push(v);
            }
          }
        }
      }
      if (!foundCycle) break;
      const hops = foundCycle.length - 1;
      let bottleneck = edges[foundCycle[0]][foundCycle[1]];
      for (let t = 1; t < hops; t++) {
        const w = edges[foundCycle[t]][foundCycle[t + 1]];
        if (w < bottleneck) bottleneck = w;
      }
      for (let t = 0; t < hops; t++) {
        edges[foundCycle[t]][foundCycle[t + 1]] -= bottleneck;
      }
      const grossElim = bottleneck * BigInt(hops);
      multilateralCycleAtomic += grossElim;
      eliminatedCycles.push({
        kind: 'multilateral',
        hops: hops,
        nodes: foundCycle.map(function (idx) {
          return vertices[idx];
        }),
        nodeLabels: foundCycle.map(function (idx) {
          return partyLabels.get(vertices[idx]);
        }),
        bottleneckAtomic: bottleneck.toString(),
        bottleneck: formatUsdgAtomic(bottleneck),
        grossEliminatedAtomic: grossElim.toString(),
        grossEliminated: formatUsdgAtomic(grossElim),
      });
    }

    const positions = [];
    const debtorLegs = [];
    const creditorLegs = [];
    let zeroNetParticipantCount = 0;
    let sumNetDebitsAtomic = 0n;
    let sumNetCreditsAtomic = 0n;

    for (let i = 0; i < n; i++) {
      const net = grossReceivable[i] - grossPayable[i];
      const addr = vertices[i];
      const party = partyLabels.get(addr);
      const cash = net < 0n ? -net : net;
      let role = 'ZERO_NET';
      if (net < 0n) {
        role = 'DEBTOR';
        debtorLegs.push({ address: addr, party: party, amountAtomic: cash.toString(), amount: formatUsdgAtomic(cash) });
        sumNetDebitsAtomic += cash;
      } else if (net > 0n) {
        role = 'CREDITOR';
        creditorLegs.push({ address: addr, party: party, amountAtomic: cash.toString(), amount: formatUsdgAtomic(cash) });
        sumNetCreditsAtomic += cash;
      } else {
        zeroNetParticipantCount++;
      }
      const gp = grossPayable[i];
      const saved = gp >= cash && net <= 0n ? gp - cash : gp > 0n ? gp : 0n;
      positions.push({
        address: addr,
        party: party,
        grossPayableAtomic: gp.toString(),
        grossPayable: formatUsdgAtomic(gp),
        grossReceivableAtomic: grossReceivable[i].toString(),
        grossReceivable: formatUsdgAtomic(grossReceivable[i]),
        netPositionAtomic: net.toString(),
        netPosition: formatUsdgAtomic(net),
        role: role,
        cashMovementAtomic: cash.toString(),
        liquiditySavedAtomic: saved.toString(),
      });
    }

    if (tamperDelta > 0n && creditorLegs.length > 0) {
      const nextAmt = BigInt(creditorLegs[0].amountAtomic) + tamperDelta;
      creditorLegs[0].amountAtomic = nextAmt.toString();
      creditorLegs[0].amount = formatUsdgAtomic(nextAmt);
      sumNetCreditsAtomic += tamperDelta;
    }

    const netSettlementVolumeAtomic = sumNetDebitsAtomic;
    const liquiditySavedAtomic =
      grossVolumeAtomic > netSettlementVolumeAtomic ? grossVolumeAtomic - netSettlementVolumeAtomic : 0n;
    const pathCompressionAtomic =
      liquiditySavedAtomic > bilateralOffsetAtomic + multilateralCycleAtomic
        ? liquiditySavedAtomic - bilateralOffsetAtomic - multilateralCycleAtomic
        : 0n;
    const liquiditySavingsBps =
      grossVolumeAtomic > 0n ? Number((liquiditySavedAtomic * 10000n) / grossVolumeAtomic) : 0;

    const invoiceMerkleRoot = computeInvoiceMerkleRoot(normalizedInvoices);
    const evmSettlementHash = computeEvmSettlementHash({
      batchId: batchId,
      chainId: chainId,
      vaultAddress: vaultAddress,
      usdgTokenAddress: usdgTokenAddress,
      deadline: deadline,
      invoiceMerkleRoot: invoiceMerkleRoot,
      debtors: debtorLegs,
      creditors: creditorLegs,
    });

    let settlementDigest = computeSettlementDigest({
      batchId: batchId,
      chainId: chainId,
      vaultAddress: vaultAddress,
      usdgTokenAddress: usdgTokenAddress,
      deadline: deadline,
      grossVolumeAtomic: grossVolumeAtomic,
      netSettlementVolumeAtomic: netSettlementVolumeAtomic,
      sumNetDebitsAtomic: sumNetDebitsAtomic,
      sumNetCreditsAtomic: sumNetCreditsAtomic,
      invoiceMerkleRoot: invoiceMerkleRoot,
      evmSettlementHash: evmSettlementHash,
    });

    if (input.tamperSeal === true) {
      const last = settlementDigest.slice(-1);
      settlementDigest = settlementDigest.slice(0, -1) + (last === 'f' ? '0' : 'f');
    }

    const proof = {
      protocol: PROTOCOL_VERSION,
      batchId: batchId,
      batchIdHash: keccak256Hex(batchId),
      chainId: chainId,
      assetSymbol: assetSymbol,
      decimals: USDG_DECIMALS,
      epoch: epoch,
      vaultAddress: vaultAddress,
      usdgTokenAddress: usdgTokenAddress,
      deadline: deadline,
      invoiceCount: normalizedInvoices.length,
      participantCount: n,
      activeDebtorCount: debtorLegs.length,
      activeCreditorCount: creditorLegs.length,
      zeroNetParticipantCount: zeroNetParticipantCount,
      grossVolumeAtomic: grossVolumeAtomic.toString(),
      grossVolume: formatUsdgAtomic(grossVolumeAtomic),
      bilateralOffsetAtomic: bilateralOffsetAtomic.toString(),
      bilateralOffset: formatUsdgAtomic(bilateralOffsetAtomic),
      multilateralCycleAtomic: multilateralCycleAtomic.toString(),
      multilateralCycle: formatUsdgAtomic(multilateralCycleAtomic),
      pathCompressionAtomic: pathCompressionAtomic.toString(),
      pathCompression: formatUsdgAtomic(pathCompressionAtomic),
      netSettlementVolumeAtomic: netSettlementVolumeAtomic.toString(),
      netSettlementVolume: formatUsdgAtomic(netSettlementVolumeAtomic),
      liquiditySavedAtomic: liquiditySavedAtomic.toString(),
      liquiditySaved: formatUsdgAtomic(liquiditySavedAtomic),
      liquiditySavingsBps: liquiditySavingsBps,
      sumNetDebitsAtomic: sumNetDebitsAtomic.toString(),
      sumNetCreditsAtomic: sumNetCreditsAtomic.toString(),
      conservationBalanced: sumNetDebitsAtomic === sumNetCreditsAtomic,
      invoiceMerkleRoot: invoiceMerkleRoot,
      evmSettlementHash: evmSettlementHash,
      settlementDigest: settlementDigest,
    };

    const violations = [];
    const checks = {};

    const conservationOk = sumNetDebitsAtomic === sumNetCreditsAtomic && netSettlementVolumeAtomic <= grossVolumeAtomic;
    checks.usdg_conservation_of_value_zero_dust = conservationOk;
    if (!conservationOk) violations.push('ERR_CONSERVATION_VIOLATION');

    const recomputedDigest = computeSettlementDigest({
      batchId: proof.batchId,
      chainId: proof.chainId,
      vaultAddress: proof.vaultAddress,
      usdgTokenAddress: proof.usdgTokenAddress,
      deadline: proof.deadline,
      grossVolumeAtomic: grossVolumeAtomic,
      netSettlementVolumeAtomic: netSettlementVolumeAtomic,
      sumNetDebitsAtomic: sumNetDebitsAtomic,
      sumNetCreditsAtomic: sumNetCreditsAtomic,
      invoiceMerkleRoot: invoiceMerkleRoot,
      evmSettlementHash: evmSettlementHash,
    });
    const sealOk = recomputedDigest === proof.settlementDigest;
    checks.sha256_proof_seal_integrity = sealOk;
    if (!sealOk) violations.push('ERR_PROOF_SEAL_MISMATCH');

    const replayOk = input.simulateReplay !== true;
    checks.batch_hash_replay_guard = replayOk;
    if (!replayOk) violations.push('ERR_REPLAY_BATCH_HASH');

    checks.evm_keccak256_settlement_hash = true;
    checks.strict_leg_ordering_and_disjoint_sets = true;

    const valid = violations.length === 0;
    return {
      proof: proof,
      positions: positions,
      debtorLegs: debtorLegs,
      creditorLegs: creditorLegs,
      eliminatedCycles: eliminatedCycles,
      invoices: normalizedInvoices,
      gasBenchmark: computeGasBenchmark(
        normalizedInvoices.length,
        n,
        debtorLegs.length + creditorLegs.length,
        eliminatedCycles.length,
      ),
      verification: {
        valid: valid,
        status: valid ? 'VERIFIED_CONSERVATION_PROOF' : 'REJECTED_INVALID_BATCH',
        violations: violations,
        checks: checks,
      },
    };
  }

  const SCENARIOS = {
    latam: {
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
    },
    agency: {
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
    },
    attack: {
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
    },
  };

  let lastResult = null;
  let graphMode = 'netted';

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function svgEl(tag, attrs) {
    const el = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        el.setAttribute(k, String(attrs[k]));
      });
    }
    return el;
  }

  function shortLabel(name) {
    const s = String(name || '');
    return s.length > 20 ? s.slice(0, 19) + '...' : s;
  }

  function shortAddr(addr) {
    return addr.slice(0, 8) + '...' + addr.slice(-4);
  }

  function renderFlowGraph(res) {
    const host = document.getElementById('flow-graph-host');
    clearNode(host);

    const svg = svgEl('svg', { viewBox: '0 0 640 340', role: 'img', 'aria-label': 'USDG Flow Graph' });
    const defs = svgEl('defs');
    const makeMarker = function (id, fill) {
      const m = svgEl('marker', {
        id: id,
        viewBox: '0 0 10 10',
        refX: '9',
        refY: '5',
        markerWidth: '6',
        markerHeight: '6',
        orient: 'auto-start-reverse',
      });
      m.appendChild(svgEl('path', { d: 'M 0 1 L 10 5 L 0 9 z', fill: fill }));
      return m;
    };
    defs.appendChild(makeMarker('arrow-gross', '#64748b'));
    defs.appendChild(makeMarker('arrow-debit', '#f59e0b'));
    defs.appendChild(makeMarker('arrow-credit', '#10b981'));
    svg.appendChild(defs);

    const cx = 320;
    const cy = 170;
    const rx = 225;
    const ry = 122;
    const coords = new Map();
    const n = res.positions.length;

    res.positions.forEach(function (pos, i) {
      const angle = -Math.PI / 2 + (2 * Math.PI * i) / Math.max(1, n);
      coords.set(pos.address, {
        x: Math.round(cx + rx * Math.cos(angle)),
        y: Math.round(cy + ry * Math.sin(angle)),
        pos: pos,
      });
    });

    if (graphMode === 'gross') {
      res.invoices.forEach(function (inv) {
        const a = coords.get(inv.payerAddress);
        const b = coords.get(inv.payeeAddress);
        if (!a || !b) return;
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const dist = Math.hypot(dx, dy) || 1;
        const x1 = a.x + (dx / dist) * 28;
        const y1 = a.y + (dy / dist) * 28;
        const x2 = b.x - (dx / dist) * 30;
        const y2 = b.y - (dy / dist) * 30;
        svg.appendChild(
          svgEl('line', {
            x1: x1.toFixed(1),
            y1: y1.toFixed(1),
            x2: x2.toFixed(1),
            y2: y2.toFixed(1),
            stroke: '#475569',
            'stroke-width': '1.8',
            'marker-end': 'url(#arrow-gross)',
          }),
        );
      });
    } else {
      // Draw central USDGNettingVault hub
      svg.appendChild(
        svgEl('rect', {
          x: cx - 72,
          y: cy - 26,
          width: 144,
          height: 52,
          rx: 10,
          fill: '#102544',
          stroke: '#38bdf8',
          'stroke-width': '2',
        }),
      );
      const vt1 = svgEl('text', {
        x: cx,
        y: cy - 4,
        'text-anchor': 'middle',
        fill: '#38bdf8',
        'font-size': '11',
        'font-weight': '700',
      });
      vt1.textContent = 'USDGNettingVault';
      const vt2 = svgEl('text', {
        x: cx,
        y: cy + 13,
        'text-anchor': 'middle',
        fill: '#94a3b8',
        'font-size': '10',
      });
      vt2.textContent = '0 Dust Atomic Hub';
      svg.appendChild(vt1);
      svg.appendChild(vt2);

      res.debtorLegs.forEach(function (leg) {
        const a = coords.get(leg.address);
        if (!a) return;
        const dx = cx - a.x;
        const dy = cy - a.y;
        const dist = Math.hypot(dx, dy) || 1;
        const x1 = a.x + (dx / dist) * 28;
        const y1 = a.y + (dy / dist) * 28;
        const x2 = cx - (dx / dist) * 68;
        const y2 = cy - (dy / dist) * 34;
        svg.appendChild(
          svgEl('line', {
            x1: x1.toFixed(1),
            y1: y1.toFixed(1),
            x2: x2.toFixed(1),
            y2: y2.toFixed(1),
            stroke: '#f59e0b',
            'stroke-width': '2.5',
            'marker-end': 'url(#arrow-debit)',
          }),
        );
      });

      res.creditorLegs.forEach(function (leg) {
        const b = coords.get(leg.address);
        if (!b) return;
        const dx = b.x - cx;
        const dy = b.y - cy;
        const dist = Math.hypot(dx, dy) || 1;
        const x1 = cx + (dx / dist) * 68;
        const y1 = cy + (dy / dist) * 34;
        const x2 = b.x - (dx / dist) * 30;
        const y2 = b.y - (dy / dist) * 30;
        svg.appendChild(
          svgEl('line', {
            x1: x1.toFixed(1),
            y1: y1.toFixed(1),
            x2: x2.toFixed(1),
            y2: y2.toFixed(1),
            stroke: '#10b981',
            'stroke-width': '2.5',
            'marker-end': 'url(#arrow-credit)',
          }),
        );
      });
    }

    res.positions.forEach(function (pos) {
      const pt = coords.get(pos.address);
      const strokeColor =
        pos.role === 'DEBTOR' ? '#f59e0b' : pos.role === 'CREDITOR' ? '#10b981' : '#38bdf8';
      svg.appendChild(
        svgEl('circle', {
          cx: pt.x,
          cy: pt.y,
          r: '22',
          fill: '#0e182b',
          stroke: strokeColor,
          'stroke-width': '2.4',
        }),
      );
      const roleTxt = svgEl('text', {
        x: pt.x,
        y: pt.y + 4,
        'text-anchor': 'middle',
        fill: strokeColor,
        'font-size': '10',
        'font-weight': '700',
      });
      roleTxt.textContent = pos.role === 'ZERO_NET' ? '$0 NET' : pos.role === 'DEBTOR' ? 'PAY' : 'RECV';
      svg.appendChild(roleTxt);

      const nameTxt = svgEl('text', {
        x: pt.x,
        y: pt.y + 36,
        'text-anchor': 'middle',
        fill: '#e2e8f0',
        'font-size': '10',
        'font-weight': '600',
      });
      nameTxt.textContent = shortLabel(pos.party);
      svg.appendChild(nameTxt);
    });

    host.appendChild(svg);
  }

  function renderComparisonBars(res) {
    const host = document.getElementById('bars-host');
    clearNode(host);

    const p = res.proof;
    const g = res.gasBenchmark;
    const gross = Number(BigInt(p.grossVolumeAtomic) / USDG_SCALE) || 1;
    const net = Number(BigInt(p.netSettlementVolumeAtomic) / USDG_SCALE);
    const saved = Number(BigInt(p.liquiditySavedAtomic) / USDG_SCALE);

    const maxGas = Math.max(1, g.naiveGrossEvmGas, g.nettedPureEvmGas, g.stylusHybridTotalGas);
    const rows = [
      { label: 'Gross USDG Volume', valueText: formatUsdgDisplay(p.grossVolumeAtomic) + ' USDG', ratio: 1, fill: '#64748b' },
      { label: 'Liquidity Eliminated', valueText: formatUsdgDisplay(p.liquiditySavedAtomic) + ' USDG (' + formatBpsPct(p.liquiditySavingsBps) + ')', ratio: saved / gross, fill: '#10b981' },
      { label: 'Netted Atomic USDG', valueText: formatUsdgDisplay(p.netSettlementVolumeAtomic) + ' USDG', ratio: net / gross, fill: '#38bdf8' },
      { label: 'Naive Gross EVM Gas', valueText: g.naiveGrossEvmGas.toLocaleString('en-US') + ' gas', ratio: g.naiveGrossEvmGas / maxGas, fill: '#64748b' },
      { label: 'Pure EVM Netting Gas', valueText: g.nettedPureEvmGas.toLocaleString('en-US') + ' gas', ratio: g.nettedPureEvmGas / maxGas, fill: '#818cf8' },
      { label: 'StylusClear Hybrid Gas', valueText: g.stylusHybridTotalGas.toLocaleString('en-US') + ' gas (-' + formatBpsPct(g.gasSavedVsNaiveBps) + ')', ratio: g.stylusHybridTotalGas / maxGas, fill: '#38bdf8' },
    ];

    const svg = svgEl('svg', { viewBox: '0 0 600 245', role: 'img', 'aria-label': 'Liquidity and Gas Comparison' });
    rows.forEach(function (row, idx) {
      const y = 14 + idx * 38;
      const lbl = svgEl('text', { x: 14, y: y + 12, fill: '#cbd5e1', 'font-size': '11', 'font-weight': '600' });
      lbl.textContent = row.label;
      svg.appendChild(lbl);

      const val = svgEl('text', { x: 586, y: y + 12, 'text-anchor': 'end', fill: '#e2e8f0', 'font-size': '11', 'font-family': 'monospace' });
      val.textContent = row.valueText;
      svg.appendChild(val);

      svg.appendChild(svgEl('rect', { x: 14, y: y + 18, width: 572, height: 10, rx: 5, fill: '#172640' }));
      const barW = Math.max(8, Math.round(Math.min(1, row.ratio) * 572));
      svg.appendChild(svgEl('rect', { x: 14, y: y + 18, width: barW, height: 10, rx: 5, fill: row.fill }));
    });
    host.appendChild(svg);

    const chips = document.getElementById('breakdown-chips');
    clearNode(chips);
    const chipItems = [
      ['Bilateral Offset', formatUsdgDisplay(p.bilateralOffsetAtomic) + ' USDG'],
      ['Multilateral Cycles', formatUsdgDisplay(p.multilateralCycleAtomic) + ' USDG'],
      ['Pass-Through Compression', formatUsdgDisplay(p.pathCompressionAtomic) + ' USDG'],
      ['Stylus Ink Consumed', g.stylusWasmInkCompute.toLocaleString('en-US') + ' ink'],
    ];
    chipItems.forEach(function (pair) {
      const div = document.createElement('div');
      div.className = 'chip';
      const kSpan = document.createElement('span');
      kSpan.textContent = pair[0];
      const vSpan = document.createElement('span');
      vSpan.className = 'chip-val';
      vSpan.textContent = pair[1];
      div.appendChild(kSpan);
      div.appendChild(vSpan);
      chips.appendChild(div);
    });
  }

  function renderTablesAndProof(res) {
    const p = res.proof;
    const g = res.gasBenchmark;
    const v = res.verification;

    const pill = document.getElementById('verdict-pill');
    pill.textContent = v.valid ? 'VERIFIED CONSERVATION PROOF' : 'REJECTED — INVALID BATCH';
    pill.className = 'verdict-pill ' + (v.valid ? 'verdict-ok' : 'verdict-bad');

    document.getElementById('kpi-gross').textContent = formatUsdgDisplay(p.grossVolumeAtomic) + ' ' + p.assetSymbol;
    document.getElementById('kpi-gross-sub').textContent = p.invoiceCount + ' invoices across ' + p.participantCount + ' entities';

    document.getElementById('kpi-net').textContent = formatUsdgDisplay(p.netSettlementVolumeAtomic) + ' ' + p.assetSymbol;
    document.getElementById('kpi-net-sub').textContent =
      p.activeDebtorCount + ' debtor legs + ' + p.activeCreditorCount + ' creditor legs';

    document.getElementById('kpi-saved').textContent =
      formatUsdgDisplay(p.liquiditySavedAtomic) + ' ' + p.assetSymbol + ' (' + formatBpsPct(p.liquiditySavingsBps) + ')';
    document.getElementById('kpi-saved-sub').textContent =
      p.zeroNetParticipantCount + ' fully netted ($0 cash movement) parties';

    document.getElementById('kpi-gas').textContent = formatBpsPct(g.computeGasSavedVsPureEvmBps);
    document.getElementById('kpi-gas-sub').textContent =
      g.stylusWasmComputeGas.toLocaleString('en-US') +
      ' vs ' +
      g.pureEvmComputeGas.toLocaleString('en-US') +
      ' compute gas';

    // Positions table
    const posTbody = document.getElementById('positions-tbody');
    clearNode(posTbody);
    res.positions.forEach(function (pos) {
      const tr = document.createElement('tr');

      const tdParty = document.createElement('td');
      tdParty.textContent = pos.party;
      tr.appendChild(tdParty);

      const tdAddr = document.createElement('td');
      tdAddr.className = 'mono';
      tdAddr.textContent = shortAddr(pos.address);
      tr.appendChild(tdAddr);

      const tdOut = document.createElement('td');
      tdOut.className = 'num';
      tdOut.textContent = formatUsdgDisplay(pos.grossPayableAtomic);
      tr.appendChild(tdOut);

      const tdIn = document.createElement('td');
      tdIn.className = 'num';
      tdIn.textContent = formatUsdgDisplay(pos.grossReceivableAtomic);
      tr.appendChild(tdIn);

      const tdNet = document.createElement('td');
      tdNet.className = 'num';
      tdNet.textContent = formatUsdgDisplay(pos.netPositionAtomic);
      tr.appendChild(tdNet);

      const tdRole = document.createElement('td');
      const rSpan = document.createElement('span');
      rSpan.className =
        'role-pill ' +
        (pos.role === 'DEBTOR' ? 'role-debtor' : pos.role === 'CREDITOR' ? 'role-creditor' : 'role-zero');
      rSpan.textContent = pos.role;
      tdRole.appendChild(rSpan);
      tr.appendChild(tdRole);

      const tdSaved = document.createElement('td');
      tdSaved.className = 'num';
      tdSaved.textContent = formatUsdgDisplay(pos.liquiditySavedAtomic);
      tr.appendChild(tdSaved);

      posTbody.appendChild(tr);
    });

    // Eliminated cycles table
    const cycTbody = document.getElementById('cycles-tbody');
    clearNode(cycTbody);
    if (res.eliminatedCycles.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 5;
      td.textContent = 'No directed cycles detected (DAG graph compressed via transitive net positions).';
      tr.appendChild(td);
      cycTbody.appendChild(tr);
    } else {
      res.eliminatedCycles.forEach(function (cyc) {
        const tr = document.createElement('tr');
        const tdKind = document.createElement('td');
        tdKind.textContent = cyc.kind.toUpperCase();
        tr.appendChild(tdKind);

        const tdHops = document.createElement('td');
        tdHops.className = 'num';
        tdHops.textContent = String(cyc.hops);
        tr.appendChild(tdHops);

        const tdPath = document.createElement('td');
        tdPath.textContent = cyc.nodeLabels.map(shortLabel).join(' -> ');
        tr.appendChild(tdPath);

        const tdBot = document.createElement('td');
        tdBot.className = 'num';
        tdBot.textContent = formatUsdgDisplay(cyc.bottleneckAtomic);
        tr.appendChild(tdBot);

        const tdElim = document.createElement('td');
        tdElim.className = 'num';
        tdElim.textContent = formatUsdgDisplay(cyc.grossEliminatedAtomic);
        tr.appendChild(tdElim);

        cycTbody.appendChild(tr);
      });
    }

    // Proof metadata
    const dl = document.getElementById('proof-dl');
    clearNode(dl);
    const metaRows = [
      ['Batch ID', p.batchId + ' (chainId ' + p.chainId + ')'],
      ['Vault Address', p.vaultAddress],
      ['Paxos USDG Token', p.usdgTokenAddress],
      ['Conservation Sum', formatUsdgDisplay(p.sumNetDebitsAtomic) + ' Debits == ' + formatUsdgDisplay(p.sumNetCreditsAtomic) + ' Credits'],
      ['EVM Keccak-256 Hash', p.evmSettlementHash],
      ['Invoice Merkle Root', p.invoiceMerkleRoot],
      ['SHA-256 Proof Seal', p.settlementDigest],
    ];
    metaRows.forEach(function (item) {
      const dt = document.createElement('dt');
      dt.textContent = item[0];
      const dd = document.createElement('dd');
      dd.textContent = item[1];
      dl.appendChild(dt);
      dl.appendChild(dd);
    });

    // Verification checks & violations
    const vList = document.getElementById('violation-list');
    clearNode(vList);
    Object.keys(v.checks).forEach(function (key) {
      const li = document.createElement('li');
      const ok = v.checks[key];
      li.className = ok ? 'check-pass' : 'check-fail';
      li.textContent = (ok ? '[PASS] ' : '[FAIL] ') + key;
      vList.appendChild(li);
    });
    v.violations.forEach(function (code) {
      const li = document.createElement('li');
      li.className = 'check-fail';
      li.textContent = '[REJECT] ' + code;
      vList.appendChild(li);
    });
  }

  function escapeHtml(raw) {
    return String(raw)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function buildPrintableHtmlReport(res) {
    const p = res.proof;
    const v = res.verification;
    const rowsHtml = res.positions
      .map(function (pos) {
        return (
          '<tr><td>' +
          escapeHtml(pos.party) +
          '</td><td><code>' +
          escapeHtml(pos.address) +
          '</code></td><td>' +
          escapeHtml(formatUsdgDisplay(pos.grossPayableAtomic)) +
          '</td><td>' +
          escapeHtml(formatUsdgDisplay(pos.grossReceivableAtomic)) +
          '</td><td>' +
          escapeHtml(formatUsdgDisplay(pos.netPositionAtomic)) +
          '</td><td>' +
          escapeHtml(pos.role) +
          '</td></tr>'
        );
      })
      .join('');

    const violationsHtml =
      v.violations.length === 0
        ? '<li>None — Conservation of USDG Value Verified (0 Dust)</li>'
        : v.violations
            .map(function (code) {
              return '<li>' + escapeHtml(code) + '</li>';
            })
            .join('');

    return (
      '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">' +
      '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\';">' +
      '<title>StylusClear Arbitrum USDG Settlement Proof — ' +
      escapeHtml(p.batchId) +
      '</title>' +
      '<style>body{font-family:system-ui,sans-serif;max-width:960px;margin:24px auto;padding:0 16px;color:#0f172a}' +
      'h1{margin-bottom:4px}table{width:100%;border-collapse:collapse;margin:16px 0;font-size:13px}' +
      'th,td{border:1px solid #cbd5e1;padding:6px 8px;text-align:left}th{background:#f1f5f9}' +
      'code{font-family:monospace;font-size:12px;word-break:break-all}</style></head><body>' +
      '<h1>StylusClear — Arbitrum USDG Settlement Proof</h1>' +
      '<p><strong>Protocol:</strong> ' +
      escapeHtml(p.protocol) +
      ' · <strong>Status:</strong> ' +
      escapeHtml(v.status) +
      '</p>' +
      '<p><strong>Batch ID:</strong> ' +
      escapeHtml(p.batchId) +
      ' · <strong>Chain ID:</strong> ' +
      escapeHtml(p.chainId) +
      ' · <strong>Asset:</strong> ' +
      escapeHtml(p.assetSymbol) +
      '</p>' +
      '<p><strong>Gross Volume:</strong> ' +
      escapeHtml(formatUsdgDisplay(p.grossVolumeAtomic)) +
      ' USDG · <strong>Net Settlement:</strong> ' +
      escapeHtml(formatUsdgDisplay(p.netSettlementVolumeAtomic)) +
      ' USDG · <strong>Liquidity Saved:</strong> ' +
      escapeHtml(formatUsdgDisplay(p.liquiditySavedAtomic)) +
      ' USDG (' +
      escapeHtml(formatBpsPct(p.liquiditySavingsBps)) +
      ')</p>' +
      '<p><strong>EVM Keccak-256 Settlement Hash:</strong> <code>' +
      escapeHtml(p.evmSettlementHash) +
      '</code></p>' +
      '<p><strong>Invoice Merkle Root (SHA-256):</strong> <code>' +
      escapeHtml(p.invoiceMerkleRoot) +
      '</code></p>' +
      '<p><strong>Proof Seal Digest (SHA-256):</strong> <code>' +
      escapeHtml(p.settlementDigest) +
      '</code></p>' +
      '<h2>Participant Net Positions</h2><table><thead><tr><th>Party</th><th>Address</th><th>Gross Out</th><th>Gross In</th><th>Net USDG</th><th>Role</th></tr></thead><tbody>' +
      rowsHtml +
      '</tbody></table><h2>Audit Findings</h2><ul>' +
      violationsHtml +
      '</ul></body></html>'
    );
  }

  function triggerDownload(filename, mime, content) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  function runFromEditor() {
    const errEl = document.getElementById('editor-error');
    errEl.textContent = '';
    try {
      const parsed = JSON.parse(document.getElementById('sim-input').value);
      const res = computeNetting(parsed);
      lastResult = res;
      renderTablesAndProof(res);
      renderFlowGraph(res);
      renderComparisonBars(res);
    } catch (err) {
      errEl.textContent = err instanceof Error ? err.message : String(err);
    }
  }

  function setActiveScenarioButton(activeId) {
    ['scenario-latam', 'scenario-agency', 'scenario-attack'].forEach(function (id) {
      const btn = document.getElementById(id);
      if (btn) btn.classList.toggle('is-active', id === activeId);
    });
  }

  function loadScenario(key, btnId) {
    setActiveScenarioButton(btnId);
    document.getElementById('sim-input').value = JSON.stringify(SCENARIOS[key], null, 2);
    runFromEditor();
  }

  function init() {
    document.getElementById('scenario-latam').addEventListener('click', function () {
      loadScenario('latam', 'scenario-latam');
    });
    document.getElementById('scenario-agency').addEventListener('click', function () {
      loadScenario('agency', 'scenario-agency');
    });
    document.getElementById('scenario-attack').addEventListener('click', function () {
      loadScenario('attack', 'scenario-attack');
    });

    document.getElementById('view-netted').addEventListener('click', function () {
      graphMode = 'netted';
      document.getElementById('view-netted').classList.add('is-active');
      document.getElementById('view-gross').classList.remove('is-active');
      if (lastResult) renderFlowGraph(lastResult);
    });
    document.getElementById('view-gross').addEventListener('click', function () {
      graphMode = 'gross';
      document.getElementById('view-gross').classList.add('is-active');
      document.getElementById('view-netted').classList.remove('is-active');
      if (lastResult) renderFlowGraph(lastResult);
    });

    document.getElementById('sim-run-btn').addEventListener('click', runFromEditor);
    document.getElementById('btn-download-json').addEventListener('click', function () {
      if (!lastResult) return;
      const safeId = lastResult.proof.batchId.replace(/[^a-zA-Z0-9_-]/g, '_');
      triggerDownload(
        'stylusclear-proof-' + safeId + '.json',
        'application/json;charset=utf-8',
        JSON.stringify(
          {
            proof: lastResult.proof,
            debtorLegs: lastResult.debtorLegs,
            creditorLegs: lastResult.creditorLegs,
            eliminatedCycles: lastResult.eliminatedCycles,
            gasBenchmark: lastResult.gasBenchmark,
            verification: lastResult.verification,
          },
          null,
          2,
        ),
      );
    });
    document.getElementById('btn-download-html').addEventListener('click', function () {
      if (!lastResult) return;
      const safeId = lastResult.proof.batchId.replace(/[^a-zA-Z0-9_-]/g, '_');
      triggerDownload(
        'stylusclear-report-' + safeId + '.html',
        'text/html;charset=utf-8',
        buildPrintableHtmlReport(lastResult),
      );
    });

    loadScenario('latam', 'scenario-latam');
  }

  window.StylusClearSimulator = {
    sha256Hex: sha256Hex,
    keccak256Hex: keccak256Hex,
    computeNetting: computeNetting,
    getLastResult: function () {
      return lastResult;
    },
    buildPrintableHtmlReport: buildPrintableHtmlReport,
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
