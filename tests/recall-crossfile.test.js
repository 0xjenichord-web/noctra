import { describe, it, expect } from 'vitest';
import { execute } from '../tools/nea/engines/cpi-spoofing-scanner.mjs';

describe('CPI Recall — nama akun sama, tipe berbeda antar file', () => {
  it('UnsafeCtx.token_program (UncheckedAccount) tidak boleh tertutup SafeCtx (Program<>)', async () => {
    const r = await execute({
      requestId: 'recall-crossfile',
      input: { targetPath: './fixtures/crossfile-demo' }
    });

    expect(r.status).toBe('SUCCEEDED');
    const hits = r.output.findings;
    console.log(`\n   Hasil: ${hits.length} temuan`);
    hits.forEach(f => console.log(`   → line ${f.line}: ${f.snippet}`));

    if (hits.length === 0) {
      console.error('   ❌ RECALL HOLE: peta akun union optimistis menutupi UnsafeCtx');
    }
    expect(hits.length, 'drain() tidak terdeteksi — union akun terlalu optimistis').toBeGreaterThan(0);
  });
});
