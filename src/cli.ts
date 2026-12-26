#!/usr/bin/env node
import fs from 'node:fs';
import {
  computeNetting,
  getBuiltInScenario,
  simulateUsdgVaultBatch,
  verifyConservationProof,
  type NettingBatchInput,
  type NettingBatchResult,
} from './core/netting-engine.ts';

function usage(): void {
  process.stderr.write(
    [
      'StylusClear CLI — Real-Time USDG Multi-Party Invoice Netting on Arbitrum',
      'Usage:',
      '  node ./src/cli.ts scenario <latam-cycle|agency-netting|unbalanced-attack>',
      '  node ./src/cli.ts net --input <batch.json>',
      '  node ./src/cli.ts simulate --input <batch.json>',
      '  node ./src/cli.ts verify --input <proof-bundle.json>',
      '',
    ].join('\n'),
  );
}

function getArg(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

function main(): void {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === '-h' || cmd === '--help') {
    usage();
    process.exit(0);
  }

  if (cmd === 'scenario') {
    const name = args[1];
    if (name !== 'latam-cycle' && name !== 'agency-netting' && name !== 'unbalanced-attack') {
      process.stderr.write(`Unknown scenario: ${name ?? '(none)'}\n`);
      process.exit(1);
    }
    const result = computeNetting(getBuiltInScenario(name));
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return;
  }

  if (cmd === 'net' || cmd === 'simulate') {
    const inputPath = getArg(args, '--input');
    if (!inputPath) {
      process.stderr.write('Missing --input <path>\n');
      process.exit(1);
    }
    const raw = fs.readFileSync(inputPath, 'utf8');
    const batch = JSON.parse(raw) as NettingBatchInput;
    const output =
      cmd === 'net' ? computeNetting(batch) : simulateUsdgVaultBatch({ batch });
    process.stdout.write(`${JSON.stringify(output, null, 2)}\n`);
    return;
  }

  if (cmd === 'verify') {
    const inputPath = getArg(args, '--input');
    if (!inputPath) {
      process.stderr.write('Missing --input <path>\n');
      process.exit(1);
    }
    const raw = fs.readFileSync(inputPath, 'utf8');
    const bundle = JSON.parse(raw) as NettingBatchResult;
    const verdict = verifyConservationProof({
      proof: bundle.proof,
      debtorLegs: bundle.debtorLegs,
      creditorLegs: bundle.creditorLegs,
    });
    process.stdout.write(`${JSON.stringify(verdict, null, 2)}\n`);
    if (!verdict.valid) process.exit(2);
    return;
  }

  usage();
  process.exit(1);
}

main();
