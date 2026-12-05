import { select, confirm } from '@inquirer/prompts';
import chalk from 'chalk';
import { scanProject } from './core/rule-engine.mjs';
import { generateSBOM } from './core/sca/sbom-generator.mjs';
import { getLLMFix } from './core/llm/remediation-engine.mjs';
import { readFileSync } from 'node:fs';

async function main() {
  console.log(chalk.cyan.bold('\n🛡️  NOCTRA SAST PLATFORM v4.0.0 (Omni-Scanner Edition) 🛡️\n'));

  const action = await select({
    message: 'Pilih mode operasi:',
    choices: [
      { name: '🔍 Full Omni-Scan (JS, Python, Go, C, C# + Docker, Android, Host)', value: 'full-scan' },
      { name: '📦 Generate SBOM & SCA Check', value: 'sca' },
      { name: '🚪 Exit', value: 'exit' }
    ]
  });

  if (action === 'exit') { console.log(chalk.green('👋 Stay secure, Bos!')); return; }

  if (action === 'sca') {
    const sbom = generateSBOM(process.cwd());
    console.log(chalk.yellow('\n📦 SBOM Components:'), sbom.components);
    if (sbom.vulnerabilities.length > 0) console.log(chalk.red('\n⚠️  Deps Vulns:'), sbom.vulnerabilities);
    else console.log(chalk.green('\n✅ No known dependency vulnerabilities.'));
    return;
  }

  console.log(chalk.blue('\n🚀 Initiating Ultimate Omni-Scanner AST & Text Scan...\n'));
  
  const targets = [
    // SAST (Code)
    { path: 'benchmarks/web2/express-app', lang: 'javascript' },
    { path: 'benchmarks/web2/python-app', lang: 'python' },
    { path: 'benchmarks/web2/go-app', lang: 'go' },
    { path: 'benchmarks/web2/c-app', lang: 'c' },
    { path: 'benchmarks/web2/csharp-app', lang: 'csharp' },
    // IaC & Config (NEW!)
    { path: 'benchmarks/infra', lang: 'docker' },
    { path: 'benchmarks/mobile', lang: 'android' },
    { path: 'benchmarks/host', lang: 'host' }
  ];

  let totalFindings = [];
  for (const target of targets) {
    console.log(chalk.dim(`Scanning ${target.path} (${target.lang})...`));
    const findings = await scanProject(target.path, target.lang);
    totalFindings = totalFindings.concat(findings.map(f => ({ ...f, targetPath: target.path })));
  }

  console.log(chalk.bold.green(`\n✅ Omni-Scan Complete. Total ${totalFindings.length} issues found across 8 domains.\n`));

  if (totalFindings.length > 0) {
    for (const f of totalFindings) {
      console.log(chalk.red.bold(`\n[${f.severity}] ${f.rule} (${f.targetPath}:${f.line})`));
      console.log(chalk.gray(`   ${f.snippet.replace(/\n/g, ' ').substring(0, 90)}...`));
      
      const wantFix = await confirm({ message: '🧠 Ask Ollama Server for auto-remediation? (y/N)', default: false });
      if (wantFix) {
        const sourceCode = readFileSync(f.file, 'utf-8');
        const fix = await getLLMFix(f, sourceCode);
        console.log(chalk.green.bold('\n💡 AI Suggested Fix:\n'), chalk.green(fix));
      }
    }
  }
}

main().catch(console.error);
