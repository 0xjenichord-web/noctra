import { describe, it, expect } from 'vitest';

const SAFE = './fixtures/safe-demo';

const ENGINES = [
  ['CPI Spoofing',    'cpi-spoofing-scanner'],
  ['Zero-Amount',     'zero-amount-check'],
  ['Account Init',    'account-initialization-check'],
  ['IDL Constraints', 'idl-parser'],
  ['Privilege Esc',   'privilege-escalation-check'],
];

describe('Precision Calibration — safe fixture must yield ZERO findings', () => {
  for (const [name, file] of ENGINES) {
    it(`${name}: 0 false positives on verified-safe Anchor code`, async () => {
      const mod = await import(`../tools/nea/engines/${file}.mjs`);
      const r = await mod.execute({ requestId: `cal-${file}`, input: { targetPath: SAFE } });

      expect(r.status).toBe('SUCCEEDED');
      const f = r.output.findings;
      if (f.length > 0) {
        console.error(`\n❌ ${name} — ${f.length} FALSE POSITIVE(S):`);
        f.forEach(x => console.error(`   ${x.rule} @ line ${x.line}\n   snippet: ${x.snippet}`));
      }
      expect(f.length, `${name} menghasilkan ${f.length} false positive`).toBe(0);
    });
  }
});
