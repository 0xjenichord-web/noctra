import { scanProject } from './core/rule-engine.mjs';

async function main() {
  // argv[2] = target path, argv[3] = target language (default: javascript)
  const targetPath = process.argv[2] || 'benchmarks/web2/express-app';
  const targetLang = process.argv[3] || 'javascript';
  
  console.log(`🎯 Target: ${targetPath} | Language: ${targetLang}\n`);
  
  const findings = await scanProject(targetPath, targetLang);
  
  console.log('\n📊 Scan Results:');
  console.log('================');
  
  if (findings.length === 0) {
    console.log('✅ No vulnerabilities found.');
  } else {
    for (const f of findings) {
      console.log(`\n[${f.severity}] ${f.rule}`);
      console.log(`  File: ${f.file}:${f.line}`);
      console.log(`  Snippet: ${f.snippet.replace(/\n/g, ' ').substring(0, 100)}...`);
    }
  }
}

main().catch(console.error);
