import { describe, it, expect } from 'vitest';
import { execute } from '../tools/nea/engines/account-initialization-check.mjs';

describe('Account Init Engine', () => {
  it('succeeds on vuln-demo fixture', async () => {
    const r = await execute({ requestId: 'a1', input: { targetPath: './fixtures/vuln-demo' } });
    expect(r.status).toBe('SUCCEEDED');
    console.log(`   ℹ️  findings=${r.output.findings.length}, files=${r.output.scannedFiles}`);
  });
});
