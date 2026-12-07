import { readFileSync } from 'node:fs';
import { analyzeTaintFlow } from '../core/taint/tracker.mjs';
import chalk from 'chalk';

const filePath = process.argv[2];
if (!filePath) {
  console.log(chalk.red('Usage: noctra-taint.mjs <file_path>'));
  process.exit(1);
}

console.log(chalk.cyan.bold(`\n🔬 NOCTRA TAINT ANALYSIS: ${filePath}\n`));

const code = readFileSync(filePath, 'utf-8');
const lines = code.split('\n');

const lang = filePath.endsWith('.py') ? 'python' : 'javascript';
const findings = analyzeTaintFlow(lines, lang);

if (findings.length > 0) {
  console.log(chalk.red.bold(`\n🚨 Found ${findings.length} Taint Flow Vulnerabilities!`));
  for (const f of findings) {
    console.log(chalk.red(`\n┌─ [${f.severity}] ${f.rule}`));
    console.log(chalk.red(`├─ Line: ${f.line}`));
    console.log(chalk.red(`└─ ${f.message}`));
    console.log(chalk.dim(`   Code: ${f.snippet}\n`));
  }
} else {
  console.log(chalk.green('✅ No Taint Flows detected. Code looks safe!'));
}
