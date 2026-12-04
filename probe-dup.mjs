import { readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
const mod = await import('./tools/nea/engines/duplicate-mutable-check.mjs');

const ROOT = process.argv[2] ?? '/tmp/sealevel-attacks-clean/programs';
const targets = [];
for (const d of readdirSync(ROOT)) {
  const p = join(ROOT, d, 'secure');
  if (existsSync(p)) targets.push([`${d}/secure`, p]);
}
targets.push(['safe-demo (fixture)', 'fixtures/safe-demo/programs/safe']);

let fp = 0;
for (const [label, path] of targets) {
  if (!existsSync(path)) { console.log(`${label.padEnd(38)} ⚠️  path tidak ada`); continue; }
  const r = await mod.execute({ requestId: 'probe', input: { targetPath: path } });
  const n = r.output.findings.length;
  if (n > 0) fp++;
  console.log(`${label.padEnd(38)} ${n === 0 ? '✅ clean' : `❌ FP ${n}`}`);
}
console.log(`\nFalse positive: ${fp}/${targets.length} target bersih`);
