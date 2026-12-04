import { describe, it, expect } from 'vitest';
import { execute } from '../tools/nea/engines/cpi-spoofing-scanner.mjs';

describe('CPI Recall — batas fungsi tidak boleh bocor', () => {
  it('harus tetap menangkap unsafe_call meski safe_transfer berdekatan', async () => {
    const r = await execute({
      requestId: 'recall-mixed',
      input: { targetPath: './fixtures/mixed-demo' }
    });

    expect(r.status).toBe('SUCCEEDED');

    const hits = r.output.findings;
    console.log(`\n   Hasil: ${hits.length} temuan`);
    hits.forEach(f => console.log(`   → line ${f.line}: ${f.snippet}`));

    if (hits.length === 0) {
      console.error('   ❌ RECALL HOLE: CpiContext dari safe_transfer men-whitewash unsafe_call');
    }

    expect(hits.length, 'unsafe_call tidak terdeteksi — context window bocor antar fungsi').toBeGreaterThan(0);
  });
});
