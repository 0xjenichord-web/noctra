import { describe, it, expect } from 'vitest';
import { execute } from '../tools/nea/engines/privilege-escalation-check.mjs';

describe('Privilege Escalation Engine', () => {
  it('detects mutable struct without Signer', async () => {
    const r = await execute({ requestId: 'p1', input: { targetPath: './fixtures/vuln-demo' } });
    expect(r.status).toBe('SUCCEEDED');
    expect(r.output.findings.length).toBeGreaterThan(0);
    console.log(`   ✅ detected ${r.output.findings.length} missing-authority struct(s)`);
  });
});
