import { select, confirm } from '@inquirer/prompts';
import chalk from 'chalk';
import { scanProject } from './core/rule-engine.mjs';
import { generateSBOM } from './core/sca/sbom-generator.mjs';
import { getLLMFix } from './core/llm/remediation-engine.mjs';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export async function runDirectScan(targetPath, targetLang) {
  console.log(chalk.blue(`\n🚀 Direct Scan: ${targetPath} (${targetLang})\n`));
  const findings = await scanProject(targetPath, targetLang);
  
  console.log(chalk.bold.green(`\n✅ Scan Complete. Total ${findings.length} issues found.\n`));

  if (findings.length > 0) {
    for (const f of findings) {
      console.log(chalk.red.bold(`\n[${f.severity}] ${f.rule} (${f.file}:${f.line})`));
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

export async function runInteractiveMenu() {
  console.log(chalk.cyan.bold('\n🛡️  NOCTRA SAST PLATFORM v5.0.0 (Ecosystem Edition) 🛡️\n'));

  const action = await select({
    message: 'Pilih mode operasi:',
    choices: [
      { name: '🔍 Full Omni-Scan (All Benchmarks)', value: 'full-scan' },
      { name: '📦 Generate SBOM & SCA Check', value: 'sca' },
      { name: '🚪 Exit', value: 'exit' }
    ]
  });

  if (action === 'exit') {
    console.log(chalk.green('👋 Stay secure, Bos! Happy Hacking!'));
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

  console.log(chalk.blue('\n🚀 Initiating Ultimate Omni-Scanner AST & Text Scan...\n'));
  
  const targets = [
    { path: 'benchmarks/web2/express-app', lang: 'javascript' },
    { path: 'benchmarks/web2/python-app', lang: 'python' },
    { path: 'benchmarks/web2/go-app', lang: 'go' },
    { path: 'benchmarks/web2/c-app', lang: 'c' },
    { path: 'benchmarks/web2/csharp-app', lang: 'csharp' },
    { path: 'benchmarks/infra', lang: 'dockerfile' },
    { path: 'benchmarks/mobile', lang: 'xml' },
    { path: 'benchmarks/host', lang: 'config' }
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

export async function main() {
  const args = process.argv.slice(2);
  if (args.length >= 2) {
    await runDirectScan(args[0], args[1]);
  } else {
    await runInteractiveMenu();
  }
}

// Guard: Hanya jalankan main() jika file ini dieksekusi langsung (bukan di-impor)
const __filename = fileURLToPath(import.meta.url);
if (process.argv[1] === __filename) {
  main().catch((err) => {
    console.error('❌ Fatal Error:', err.message);
    process.exit(1);
  });
}
