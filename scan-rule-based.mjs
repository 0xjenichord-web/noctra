import { scanProject } from './core/rule-engine.mjs';
import { toSarif } from './core/reporters/sarif-reporter.mjs';
import { realpathSync } from 'node:fs';

async function main() {
  const args = process.argv.slice(2);
  const formatFlagIndex = args.indexOf('--format');
  const format = formatFlagIndex !== -1 ? args[formatFlagIndex + 1] : 'console';
  
  const targetPath = args[0] || 'benchmarks/web2/express-app';
  const targetLang = args[1] || 'javascript';
  
  const findings = await scanProject(targetPath, targetLang);
  
  if (format === 'sarif') {
    const projectRoot = realpathSync(process.cwd());
    const sarifOutput = toSarif(findings, projectRoot);
    console.log(JSON.stringify(sarifOutput, null, 2));
  } else {
    console.log('\n📊 Scan Results (Console):');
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
}

main().catch(console.error);
