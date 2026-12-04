import { readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = '/tmp/sealevel-attacks-clean/programs';
const ENGINES = [
  ['Init', 'account-initialization-check'],
  ['Priv', 'privilege-escalation-check'],
];

const engineMods = {};
for (const [label, file] of ENGINES) {
  engineMods[label] = await import(`./tools/nea/engines/${file}.mjs`);
}

const programs = ['2-owner-checks', '3-type-cosplay', '4-initialization', '5-arbitrary-cpi'];

console.log('═══════════════════════════════════════════════════════');
console.log('INVESTIGASI FP — Program yang masih punya temuan di SECURE');
console.log('═══════════════════════════════════════════════════════\n');

for (const prog of programs) {
  console.log(`🔍 ${prog}`);
  
  for (const variant of ['secure', 'insecure']) {
    const path = join(ROOT, prog, variant);
    if (!existsSync(path)) {
      console.log(`  ${variant}: ❌ folder tidak ada`);
      continue;
    }
    
    for (const [label, mod] of Object.entries(engineMods)) {
      const res = await mod.execute({ 
        requestId: `inv-${prog}-${variant}`, 
        input: { targetPath: path } 
      });
      const findings = res.output.findings;
      
      if (findings.length > 0) {
        console.log(`  ${variant} [${label}]: ${findings.length} finding(s)`);
        for (const f of findings) {
          console.log(`    → line ${f.line}: ${f.rule}`);
          console.log(`      ${f.snippet}`);
        }
      } else {
        console.log(`  ${variant} [${label}]: ✅ clean`);
      }
    }
  }
  console.log('');
}
