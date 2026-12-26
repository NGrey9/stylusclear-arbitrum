import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import type { NettingBatchResult, VaultSimulationResult, VerificationResult } from '../src/core/netting-engine.ts';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MCP_SERVER_PATH = path.join(ROOT_DIR, 'src', 'mcp-server.ts');

interface JsonRpcReply {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: Record<string, unknown>;
  error?: { code: number; message: string };
}

async function runMcpSession(
  framing: 'ndjson' | 'content-length',
  messages: unknown[],
): Promise<JsonRpcReply[]> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [MCP_SERVER_PATH], {
      cwd: ROOT_DIR,
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    child.stdout.on('data', (c: Buffer) => stdoutChunks.push(c));
    child.stderr.on('data', (c: Buffer) => stderrChunks.push(c));
    child.on('error', reject);

    for (const msg of messages) {
      const body = typeof msg === 'string' ? msg : JSON.stringify(msg);
      if (framing === 'content-length') {
        const len = Buffer.byteLength(body, 'utf8');
        child.stdin.write(`Content-Length: ${len}\r\n\r\n${body}`);
      } else {
        child.stdin.write(`${body}\n`);
      }
    }
    child.stdin.end();

    child.on('close', (code) => {
      if (code !== 0) {
        reject(new Error(`MCP server exited ${code}: ${Buffer.concat(stderrChunks).toString('utf8')}`));
        return;
      }
      const raw = Buffer.concat(stdoutChunks);
      const replies: JsonRpcReply[] = [];

      if (framing === 'content-length') {
        let offset = 0;
        while (offset < raw.length) {
          const headerEnd = raw.indexOf('\r\n\r\n', offset);
          if (headerEnd === -1) break;
          const header = raw.subarray(offset, headerEnd).toString('ascii');
          const m = /Content-Length:\s*(\d+)/i.exec(header);
          const lenStr = m?.[1];
          assert.ok(lenStr, `Missing Content-Length header in: ${header}`);
          const len = Number.parseInt(lenStr, 10);
          const bodyStart = headerEnd + 4;
          const body = raw.subarray(bodyStart, bodyStart + len).toString('utf8');
          replies.push(JSON.parse(body) as JsonRpcReply);
          offset = bodyStart + len;
        }
      } else {
        const lines = raw
          .toString('utf8')
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean);
        for (const line of lines) {
          replies.push(JSON.parse(line) as JsonRpcReply);
        }
      }
      resolve(replies);
    });
  });
}

test('live MCP stdio subprocess supports NDJSON framing across all 3 StylusClear tools', async () => {
  const replies = await runMcpSession('ndjson', [
    {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-11-25', clientInfo: { name: 'test-client', version: '1.0' } },
    },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    {
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'stylusclear_compute_netting', arguments: { scenario: 'latam-cycle' } },
    },
    {
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: {
        name: 'stylusclear_simulate_usdg_batch',
        arguments: { scenario: 'latam-cycle', recordSettled: true },
      },
    },
    {
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: {
        name: 'stylusclear_simulate_usdg_batch',
        arguments: { scenario: 'latam-cycle' },
      },
    },
    { jsonrpc: '2.0', id: 6, method: 'unknown/method' },
  ]);

  assert.equal(replies.length, 6);
  assert.equal(replies[0]?.id, 1);
  assert.equal((replies[0]?.result?.['protocolVersion'] as string) ?? '', '2025-11-25');

  const tools = (replies[1]?.result?.['tools'] as Array<{ name: string }>) ?? [];
  assert.deepEqual(
    tools.map((t) => t.name),
    [
      'stylusclear_compute_netting',
      'stylusclear_simulate_usdg_batch',
      'stylusclear_verify_conservation_proof',
    ],
  );

  const netOut = replies[2]?.result?.['structuredContent'] as NettingBatchResult;
  assert.equal(netOut.proof.liquiditySavingsBps, 8_742);
  assert.equal(netOut.verification.valid, true);

  const simFirst = replies[3]?.result?.['structuredContent'] as VaultSimulationResult;
  assert.equal(simFirst.executable, true);
  assert.equal(simFirst.zeroDustVerified, true);

  // Second simulation in same session sees recorded settlement hash -> replay blocked!
  const simReplay = replies[4]?.result?.['structuredContent'] as VaultSimulationResult;
  assert.equal(simReplay.executable, false);
  assert.ok(simReplay.revertReasons.includes('ErrBatchAlreadySettled'));

  assert.equal(replies[5]?.error?.code, -32601);
});

test('live MCP stdio subprocess supports Content-Length framing and proof verification + tamper rejection', async () => {
  // First compute a valid proof in one session, then verify valid & tampered proofs over Content-Length
  const setup = await runMcpSession('content-length', [
    { jsonrpc: '2.0', id: 10, method: 'initialize' },
    {
      jsonrpc: '2.0',
      id: 11,
      method: 'tools/call',
      params: { name: 'stylusclear_compute_netting', arguments: { scenario: 'agency-netting' } },
    },
  ]);

  assert.equal(setup.length, 2);
  const netting = setup[1]?.result?.['structuredContent'] as NettingBatchResult;
  assert.equal(netting.verification.valid, true);

  const tamperedProof = {
    ...netting.proof,
    sumNetCreditsAtomic: (BigInt(netting.proof.sumNetCreditsAtomic) + 5_000_000n).toString(),
  };

  const verifySession = await runMcpSession('content-length', [
    {
      jsonrpc: '2.0',
      id: 20,
      method: 'tools/call',
      params: {
        name: 'stylusclear_verify_conservation_proof',
        arguments: {
          proof: netting.proof,
          debtorLegs: netting.debtorLegs,
          creditorLegs: netting.creditorLegs,
          consumeBatchHash: true,
        },
      },
    },
    {
      jsonrpc: '2.0',
      id: 21,
      method: 'tools/call',
      params: {
        name: 'stylusclear_verify_conservation_proof',
        arguments: {
          proof: netting.proof,
          debtorLegs: netting.debtorLegs,
          creditorLegs: netting.creditorLegs,
        },
      },
    },
    {
      jsonrpc: '2.0',
      id: 22,
      method: 'tools/call',
      params: {
        name: 'stylusclear_verify_conservation_proof',
        arguments: {
          proof: tamperedProof,
          debtorLegs: netting.debtorLegs,
          creditorLegs: netting.creditorLegs,
        },
      },
    },
    '{bad-json',
  ]);

  assert.equal(verifySession.length, 4);

  const vValid = verifySession[0]?.result?.['structuredContent'] as VerificationResult;
  assert.equal(vValid.valid, true);
  assert.equal(vValid.status, 'VERIFIED_CONSERVATION_PROOF');

  const vReplay = verifySession[1]?.result?.['structuredContent'] as VerificationResult;
  assert.equal(vReplay.valid, false);
  assert.ok(vReplay.violations.includes('ERR_REPLAY_BATCH_HASH'));

  const vTampered = verifySession[2]?.result?.['structuredContent'] as VerificationResult;
  assert.equal(vTampered.valid, false);
  assert.ok(vTampered.violations.includes('ERR_CONSERVATION_VIOLATION'));
  assert.ok(vTampered.violations.includes('ERR_PROOF_SEAL_MISMATCH'));

  assert.equal(verifySession[3]?.error?.code, -32700);
});
