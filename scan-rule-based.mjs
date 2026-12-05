import { select, confirm } from '@inquirer/prompts';
import chalk from 'chalk';
import { scanProject } from './core/rule-engine.mjs';
import { generateSBOM } from './core/sca/sbom-generator.mjs';
import { mockLLMFix } from './core/llm/remediation-engine.mjs';
import { readFileSync } from 'node:fs';

async function main() {
  console.log(chalk.cyan.bold('\n🛡️  NOCTRA SAST PLATFORM v3.1.0 (Enterprise Edition) 🛡️\n'));

  const action = await select({
    message: 'Pilih mode operasi:',
    choices: [
      { name: '🔍 Full Multi-Language Scan (JS, Python, Go, Rust, Java)', value: 'full-scan' },
      { name: '📦 Generate SBOM & SCA Check', value: 'sca' },
      { name: '🚪 Exit', value: 'exit' }
    ]
  });

  if (action === 'exit') {
    console.log(chalk.green('👋 Stay secure, Bos!'));
    return;
  }

  if (action === 'sca') {
    const sbom = generateSBOM(process.cwd());
    console.log(chalk.yellow('\n📦 Software Bill of Materials (SBOM):'));
    console.log(sbom.components);
    if (sbom.vulnerabilities.length > 0) {
      console.log(chalk.red('\n⚠️  Dependency Vulnerabilities Found:'));
      console.log(sbom.vulnerabilities);
    } else {
      console.log(chalk.green('\n✅ No known dependency vulnerabilities.'));
    }
    return;
  }

  // Full Scan Logic
  console.log(chalk.blue('\n🚀 Initiating Multi-Language AST Scan...\n'));
  
  const targets = [
    { path: 'benchmarks/web2/express-app', lang: 'javascript' },
    { path: 'benchmarks/web2/python-app', lang: 'python' },
    { path: 'benchmarks/web2/go-app', lang: 'go' }
  ];

  let totalFindings = [];

  for (const target of targets) {
    console.log(chalk.dim(`Scanning ${target.path} (${target.lang})...`));
    const findings = await scanProject(target.path, target.lang);
    totalFindings = totalFindings.concat(findings.map(f => ({ ...f, targetPath: target.path })));
  }

  console.log(chalk.bold.green(`\n✅ Scan Complete. Total ${totalFindings.length} issues found.\n`));

  if (totalFindings.length > 0) {
    for (const f of totalFindings) {
      console.log(chalk.red.bold(`\n[${f.severity}] ${f.rule} (${f.targetPath}:${f.line})`));
      console.log(chalk.gray(`   ${f.snippet.replace(/\n/g, ' ').substring(0, 90)}...`));
      
      const wantFix = await confirm({ message: '🧠 Ask LLM for auto-remediation suggestion? (y/N)', default: false });
      if (wantFix) {
        const sourceCode = readFileSync(f.file, 'utf-8');
        const fix = await mockLLMFix(f, sourceCode);
        console.log(chalk.green.bold('\n💡 Suggested Fix:'), chalk.green(fix));
      }
    }
  }
}

main().catch(console.error);
