import { readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = process.argv[2] ?? '/tmp/sealevel-attacks/programs';
const ENGINE_FILES = [
  ['CPI',   'cpi-spoofing-scanner'],
  ['Zero',  'zero-amount-check'],
  ['Init',  'account-initialization-check'],
  ['IDL',   'idl-parser'],
  ['Priv',  'privilege-escalation-check'],
  ['Dup',   'duplicate-mutable-check-ast'],
  ['PDA',   'pda-bump-check-ast'],
];

const engines = [];
for (const [label, file] of ENGINE_FILES) {
  const mod = await import(`./tools/nea/engines/${file}.mjs`);
  engines.push({ label, mod });
}

const programs = readdirSync(ROOT).filter(d => {
  const p = join(ROOT, d);
  return existsSync(join(p, 'insecure')) && existsSync(join(p, 'secure'));
}).sort();

async function scan(path) {
  const out = {};
  for (const { label, mod } of engines) {
    const r = await mod.execute({ requestId: `bm-${label}`, input: { targetPath: path } });
    out[label] = r.status === 'SUCCEEDED' ? r.output.findings.length : -1;
  }
  return out;
}

console.log(`\n${'═'.repeat(78)}`);
console.log(`NOCTRA BENCHMARK — sealevel-attacks (${programs.length} pasangan)`);
console.log(`${'═'.repeat(78)}\n`);

console.log('PROGRAM                          | INSECURE (harus >0)          | SECURE (harus 0)');
console.log('-'.repeat(78));

let recallHit = 0, precisionClean = 0;

for (const prog of programs) {
  const inc = await scan(join(ROOT, prog, 'insecure'));
  const sec = await scan(join(ROOT, prog, 'secure'));

  const incTotal = Object.values(inc).reduce((a, b) => a + Math.max(0, b), 0);
  const secTotal = Object.values(sec).reduce((a, b) => a + Math.max(0, b), 0);

  if (incTotal > 0) recallHit++;
  if (secTotal === 0) precisionClean++;

  const fmtInc = Object.entries(inc).map(([k, v]) => `${k}:${v}`).join(' ');
  const fmtSec = Object.entries(sec).map(([k, v]) => `${k}:${v}`).join(' ');

  console.log(
    `${prog.padEnd(31)} | ${incTotal > 0 ? '✅' : '❌'} ${fmtInc.padEnd(28)} | ${secTotal === 0 ? '✅' : '❌'} ${fmtSec}`
  );
}

console.log(`\n${'═'.repeat(78)}`);
console.log(`RECALL    : ${recallHit}/${programs.length} program rentan terdeteksi  (${Math.round(recallHit/programs.length*100)}%)`);
console.log(`PRECISION : ${precisionClean}/${programs.length} program bersih tanpa FP (${Math.round(precisionClean/programs.length*100)}%)`);
console.log(`${'═'.repeat(78)}\n`);
