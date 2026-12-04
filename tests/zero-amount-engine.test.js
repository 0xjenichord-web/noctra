import { describe, it, expect } from 'vitest';
import { execute } from '../tools/nea/engines/zero-amount-check.mjs';

describe('Zero-Amount Engine', () => {
  it('succeeds on vuln-demo fixture', async () => {
    const r = await execute({ requestId: 'z1', input: { targetPath: './fixtures/vuln-demo' } });
    expect(r.status).toBe('SUCCEEDED');
    console.log(`   ℹ️  findings=${r.output.findings.length}, files=${r.output.scannedFiles}`);
  });

  it('fails gracefully on missing path', async () => {
    const r = await execute({ requestId: 'z2', input: { targetPath: '/tmp/noctra-nope-xyz' } });
    expect(r.status).toBe('FAILED');
  });
});
