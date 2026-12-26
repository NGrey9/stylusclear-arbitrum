#!/usr/bin/env node
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  ARBITRUM_SEPOLIA_CHAIN_ID,
  DEFAULT_DEADLINE,
  DEFAULT_USDG_TOKEN_ADDRESS,
  DEFAULT_VAULT_ADDRESS,
  STYLUSCLEAR_VERSION,
  computeNetting,
  getBuiltInScenario,
  simulateUsdgVaultBatch,
  verifyConservationProof,
  type ConservationProof,
  type InvoiceInput,
  type NettingBatchInput,
  type TreasuryAccountState,
  type VaultLeg,
} from './core/netting-engine.ts';

const PROTOCOL_VERSION = '2025-11-25';

interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

// Session-scoped replay guard for settled / consumed batch hashes
const consumedSettlementHashes = new Set<string>();

export function resetMcpReplayRegistry(): void {
  consumedSettlementHashes.clear();
}

export const MCP_TOOLS = [
  {
    name: 'stylusclear_compute_netting',
    description:
      'Compute deterministic u128/BigInt 6-decimal Paxos USDG multi-party invoice netting (bilateral offsetting + canonical BFS multilateral cycle elimination + minimum-cash-flow vault clearing legs + Stylus WASM vs EVM gas savings + Keccak-256/SHA-256 ConservationProof). Accepts either a built-in scenario preset or custom cross-border invoice list.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        scenario: {
          type: 'string',
          enum: ['latam-cycle', 'agency-netting', 'unbalanced-attack'],
          description: 'Optional built-in LATAM/Global USDG scenario preset.',
        },
        batchId: {
          type: 'string',
          description: 'Unique clearing batch identifier (required if scenario is omitted).',
        },
        chainId: {
          type: 'integer',
          default: ARBITRUM_SEPOLIA_CHAIN_ID,
          description: 'Arbitrum chain ID (421614 = Arbitrum Sepolia, 42161 = Arbitrum One).',
        },
        assetSymbol: {
          type: 'string',
          default: 'USDG',
          description: '6-decimal stablecoin asset symbol (default: Paxos USDG).',
        },
        epoch: {
          type: 'string',
          default: '2027-02',
          description: 'Treasury clearing epoch identifier.',
        },
        vaultAddress: {
          type: 'string',
          default: DEFAULT_VAULT_ADDRESS,
          description: 'Deployed USDGNettingVault 20-byte EVM address.',
        },
        usdgTokenAddress: {
          type: 'string',
          default: DEFAULT_USDG_TOKEN_ADDRESS,
          description: 'Paxos USDG ERC-20 token address.',
        },
        deadline: {
          type: 'integer',
          default: DEFAULT_DEADLINE,
          description: 'UNIX timestamp batch settlement expiry deadline.',
        },
        invoices: {
          type: 'array',
          description: 'List of cross-border B2B invoices with exact 6-decimal USDG strings.',
          items: {
            type: 'object',
            additionalProperties: false,
            required: ['invoiceId', 'payer', 'payee', 'payerAddress', 'payeeAddress', 'amount'],
            properties: {
              invoiceId: { type: 'string' },
              payer: { type: 'string' },
              payee: { type: 'string' },
              payerAddress: { type: 'string' },
              payeeAddress: { type: 'string' },
              amount: { type: 'string' },
              corridor: { type: 'string' },
              memo: { type: 'string' },
            },
          },
        },
        tamperCreditDelta: {
          type: 'string',
          description: 'Optional adversarial test offset to simulate unbalanced credit inflation.',
        },
        tamperSeal: {
          type: 'boolean',
          default: false,
        },
        simulateReplay: {
          type: 'boolean',
          default: false,
        },
      },
    },
  },
  {
    name: 'stylusclear_simulate_usdg_batch',
    description:
      'Simulate atomic on-chain settlement through USDGNettingVault.sol on Arbitrum, checking participant USDG balances, ERC-20 allowances, pause circuit-breaker, expiry deadline, replay guard, exact post-settlement micro-USDG balances, and 0 dust vault residual.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        scenario: {
          type: 'string',
          enum: ['latam-cycle', 'agency-netting', 'unbalanced-attack'],
          description: 'Optional built-in scenario preset.',
        },
        batch: {
          type: 'object',
          description: 'Custom NettingBatchInput object (if scenario is omitted).',
        },
        accounts: {
          type: 'array',
          description: 'Optional participant USDG balances and vault allowances.',
          items: {
            type: 'object',
            additionalProperties: false,
            required: ['address', 'balance'],
            properties: {
              address: { type: 'string' },
              balance: { type: 'string' },
              allowance: { type: 'string' },
            },
          },
        },
        currentTimestamp: {
          type: 'integer',
          description: 'Simulated Arbitrum L2 block.timestamp for deadline check.',
        },
        vaultPaused: {
          type: 'boolean',
          default: false,
          description: 'Simulate paused vault circuit-breaker.',
        },
        recordSettled: {
          type: 'boolean',
          default: false,
          description: 'Record confirmed evmSettlementHash in session replay registry.',
        },
      },
    },
  },
  {
    name: 'stylusclear_verify_conservation_proof',
    description:
      'Independently audit and cryptographically verify a StylusClear USDG ConservationProof bundle: checks strict ascending disjoint debtor/creditor legs, exact sum(netDebits) == sum(netCredits) == netSettlementVolume (0 dust), Ethereum Keccak-256 evmSettlementHash parity, SHA-256 seal integrity, optional invoice Merkle root, and replay guard.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['proof', 'debtorLegs', 'creditorLegs'],
      properties: {
        proof: {
          description: 'ConservationProof JSON object or serialized JSON string.',
          oneOf: [{ type: 'object' }, { type: 'string' }],
        },
        debtorLegs: {
          type: 'array',
          items: {
            type: 'object',
            required: ['address', 'party', 'amountAtomic', 'amount'],
            properties: {
              address: { type: 'string' },
              party: { type: 'string' },
              amountAtomic: { type: 'string' },
              amount: { type: 'string' },
            },
          },
        },
        creditorLegs: {
          type: 'array',
          items: {
            type: 'object',
            required: ['address', 'party', 'amountAtomic', 'amount'],
            properties: {
              address: { type: 'string' },
              party: { type: 'string' },
              amountAtomic: { type: 'string' },
              amount: { type: 'string' },
            },
          },
        },
        invoices: {
          type: 'array',
          description: 'Optional raw invoice array to re-derive SHA-256 invoiceMerkleRoot.',
        },
        consumeBatchHash: {
          type: 'boolean',
          default: false,
          description: 'If true and verification passes, marks evmSettlementHash consumed for replay testing.',
        },
      },
    },
  },
] as const;

function resolveBatchInput(args: Record<string, unknown>): NettingBatchInput {
  const scenario = args['scenario'];
  if (
    scenario === 'latam-cycle' ||
    scenario === 'agency-netting' ||
    scenario === 'unbalanced-attack'
  ) {
    return getBuiltInScenario(scenario);
  }
  const nestedBatch = args['batch'];
  const src =
    nestedBatch && typeof nestedBatch === 'object'
      ? (nestedBatch as Record<string, unknown>)
      : args;

  const batchId = typeof src['batchId'] === 'string' ? src['batchId'] : '';
  const invoices = Array.isArray(src['invoices']) ? (src['invoices'] as InvoiceInput[]) : [];
  return {
    batchId,
    chainId: typeof src['chainId'] === 'number' ? src['chainId'] : ARBITRUM_SEPOLIA_CHAIN_ID,
    assetSymbol: typeof src['assetSymbol'] === 'string' ? src['assetSymbol'] : 'USDG',
    epoch: typeof src['epoch'] === 'string' ? src['epoch'] : '2027-02',
    vaultAddress:
      typeof src['vaultAddress'] === 'string' ? src['vaultAddress'] : DEFAULT_VAULT_ADDRESS,
    usdgTokenAddress:
      typeof src['usdgTokenAddress'] === 'string'
        ? src['usdgTokenAddress']
        : DEFAULT_USDG_TOKEN_ADDRESS,
    deadline: typeof src['deadline'] === 'number' ? src['deadline'] : DEFAULT_DEADLINE,
    invoices,
    tamperCreditDelta:
      typeof src['tamperCreditDelta'] === 'string' ? src['tamperCreditDelta'] : undefined,
    tamperSeal: src['tamperSeal'] === true,
    simulateReplay: src['simulateReplay'] === true,
  };
}

function executeTool(name: string, args: Record<string, unknown>): {
  content: Array<{ type: 'text'; text: string }>;
  structuredContent?: unknown;
  isError?: boolean;
} {
  try {
    if (name === 'stylusclear_compute_netting') {
      const batch = resolveBatchInput(args);
      const result = computeNetting(batch);
      return {
        content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
        structuredContent: result,
      };
    }

    if (name === 'stylusclear_simulate_usdg_batch') {
      const batch = resolveBatchInput(args);
      const accounts = Array.isArray(args['accounts'])
        ? (args['accounts'] as TreasuryAccountState[])
        : undefined;
      const currentTimestamp =
        typeof args['currentTimestamp'] === 'number' ? args['currentTimestamp'] : undefined;
      const vaultPaused = args['vaultPaused'] === true;
      const recordSettled = args['recordSettled'] === true;

      const sim = simulateUsdgVaultBatch({
        batch,
        accounts,
        currentTimestamp,
        vaultPaused,
        settledHashes: consumedSettlementHashes,
      });

      if (recordSettled && sim.executable) {
        consumedSettlementHashes.add(sim.evmSettlementHash);
      }

      return {
        content: [{ type: 'text', text: JSON.stringify(sim, null, 2) }],
        structuredContent: sim,
      };
    }

    if (name === 'stylusclear_verify_conservation_proof') {
      const rawProof = args['proof'];
      const proof = (
        typeof rawProof === 'string' ? JSON.parse(rawProof) : rawProof
      ) as ConservationProof;
      const debtorLegs = Array.isArray(args['debtorLegs']) ? (args['debtorLegs'] as VaultLeg[]) : [];
      const creditorLegs = Array.isArray(args['creditorLegs'])
        ? (args['creditorLegs'] as VaultLeg[])
        : [];
      const invoices = Array.isArray(args['invoices'])
        ? (args['invoices'] as InvoiceInput[])
        : undefined;
      const consumeBatchHash = args['consumeBatchHash'] === true;

      if (!proof || typeof proof !== 'object' || typeof proof.evmSettlementHash !== 'string') {
        throw new Error('Missing or malformed ConservationProof object');
      }

      const verdict = verifyConservationProof({
        proof,
        debtorLegs,
        creditorLegs,
        invoices,
        settledHashes: consumedSettlementHashes,
      });

      if (consumeBatchHash && verdict.valid) {
        consumedSettlementHashes.add(proof.evmSettlementHash);
      }

      return {
        content: [{ type: 'text', text: JSON.stringify(verdict, null, 2) }],
        structuredContent: verdict,
      };
    }

    return {
      isError: true,
      content: [{ type: 'text', text: `Unknown tool: ${name}` }],
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      isError: true,
      content: [{ type: 'text', text: JSON.stringify({ error: message }) }],
    };
  }
}

export function handleJsonRpcMessage(msg: unknown): JsonRpcResponse | null {
  if (!msg || typeof msg !== 'object') {
    return {
      jsonrpc: '2.0',
      id: null,
      error: { code: -32600, message: 'Invalid Request: expected JSON object' },
    };
  }

  const req = msg as JsonRpcRequest;
  const id = req.id === undefined ? null : req.id;

  if (req.jsonrpc !== '2.0' || typeof req.method !== 'string') {
    return {
      jsonrpc: '2.0',
      id,
      error: { code: -32600, message: 'Invalid Request: missing jsonrpc 2.0 or method' },
    };
  }

  // Notifications have no id and produce no response
  if (req.id === undefined && req.method.startsWith('notifications/')) {
    return null;
  }

  if (req.method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: 'stylusclear-arbitrum-mcp',
          version: STYLUSCLEAR_VERSION,
        },
      },
    };
  }

  if (req.method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (req.method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: { tools: MCP_TOOLS },
    };
  }

  if (req.method === 'tools/call') {
    const params = req.params ?? {};
    const toolName = typeof params['name'] === 'string' ? params['name'] : '';
    const toolArgs =
      params['arguments'] && typeof params['arguments'] === 'object'
        ? (params['arguments'] as Record<string, unknown>)
        : {};

    if (!toolName) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32602, message: 'Missing required parameter: name' },
      };
    }

    const result = executeTool(toolName, toolArgs);
    return { jsonrpc: '2.0', id, result };
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${req.method}` },
  };
}

export function startStdioServer(): void {
  let buffer = Buffer.alloc(0);
  let framingMode: 'ndjson' | 'content-length' = 'ndjson';

  const send = (payload: JsonRpcResponse): void => {
    const json = JSON.stringify(payload);
    if (framingMode === 'content-length') {
      const byteLen = Buffer.byteLength(json, 'utf8');
      process.stdout.write(`Content-Length: ${byteLen}\r\n\r\n${json}`);
    } else {
      process.stdout.write(`${json}\n`);
    }
  };

  const dispatchRawJson = (raw: string): void => {
    const trimmed = raw.trim();
    if (!trimmed) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      send({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error: invalid JSON payload' },
      });
      return;
    }
    const response = handleJsonRpcMessage(parsed);
    if (response) send(response);
  };

  const drainBuffer = (): void => {
    while (buffer.length > 0) {
      let leading = 0;
      while (leading < buffer.length && (buffer[leading] === 0x0d || buffer[leading] === 0x0a)) {
        leading++;
      }
      if (leading > 0) {
        buffer = buffer.subarray(leading);
      }
      if (buffer.length === 0) break;

      const headPreview = buffer.subarray(0, Math.min(32, buffer.length)).toString('ascii');
      if (/^Content-Length:/i.test(headPreview)) {
        framingMode = 'content-length';
        const headerEnd = buffer.indexOf('\r\n\r\n');
        if (headerEnd === -1) break;
        const headerText = buffer.subarray(0, headerEnd).toString('ascii');
        const lenMatch = /Content-Length:\s*(\d+)/i.exec(headerText);
        if (!lenMatch?.[1]) {
          buffer = buffer.subarray(headerEnd + 4);
          continue;
        }
        const bodyLen = Number.parseInt(lenMatch[1], 10);
        const bodyStart = headerEnd + 4;
        if (buffer.length < bodyStart + bodyLen) break;
        const body = buffer.subarray(bodyStart, bodyStart + bodyLen).toString('utf8');
        buffer = buffer.subarray(bodyStart + bodyLen);
        dispatchRawJson(body);
      } else {
        const newlineIdx = buffer.indexOf(0x0a);
        if (newlineIdx === -1) break;
        const line = buffer.subarray(0, newlineIdx).toString('utf8');
        buffer = buffer.subarray(newlineIdx + 1);
        dispatchRawJson(line);
      }
    }
  };

  process.stdin.on('data', (chunk: Buffer | string) => {
    const next = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
    buffer = Buffer.concat([buffer, next]);
    drainBuffer();
  });

  process.stdin.on('end', () => {
    if (buffer.length > 0) {
      const remaining = buffer.toString('utf8').trim();
      buffer = Buffer.alloc(0);
      if (remaining && !/^Content-Length:/i.test(remaining)) {
        dispatchRawJson(remaining);
      }
    }
  });
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isEntrypoint) {
  startStdioServer();
}
