import { scanProject } from './core/rule-engine.mjs';

async function main() {
  const targetPath = process.argv[2] || 'benchmarks/web2/express-app';
  const targetLang = 'javascript';
  
  const findings = await scanProject(targetPath, targetLang);
  
  console.log('\n📊 Scan Results:');
  console.log('================');
  for (const f of findings) {
    console.log(`\n[${f.severity}] ${f.rule}`);
    console.log(`  File: ${f.file}:${f.line}`);
    console.log(`  Snippet: ${f.snippet}`);
  }
}
main().catch(console.error);
