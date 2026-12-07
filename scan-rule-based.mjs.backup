import { select, confirm } from '@inquirer/prompts';
import chalk from 'chalk';
import chokidar from 'chokidar';
import { scanProject, scanProjectParallel } from './core/rule-engine.mjs';
import { generateSBOM } from './core/sca/sbom-generator.mjs';
import { getLLMFix } from './core/llm/remediation-engine.mjs';
import { applyAutoFix } from './core/llm/auto-fixer.mjs';
import { generateHTMLReport } from './core/reporters/html-reporter.mjs';
import { startServer } from './core/web/server.mjs';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';

async function simulateScanningEffect() {
  const spinnerFrames = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
  const messages = ['Initializing parser...', 'Loading grammar...', 'Scanning code...', 'Analyzing patterns...'];
  for (const msg of messages) {
    for (let i = 0; i < 6; i++) {
      process.stdout.write(`\r${chalk.cyan(spinnerFrames[i % spinnerFrames.length])} ${chalk.dim(msg)}`);
      await new Promise(r => setTimeout(r, 60));
    }
  }
  process.stdout.write(`\r${chalk.green('✔')} ${chalk.dim('Analysis complete!')}     \n`);
}

function printVulnerabilityHighlight(f, isWatchMode = false) {
  if (isWatchMode) {
    console.log(chalk.bgRed.white.bold(`\n ⚠️  VULNERABILITY DETECTED: ${f.rule} (${f.severity})`));
    console.log(chalk.red.dim(`   File: ${f.file}:${f.line} | CWE: ${f.cwe}`));
    console.log(chalk.red(`   Code: ${f.snippet.replace(/\n/g, ' ').substring(0, 70)}...`));
    console.log(chalk.yellow.dim('   💡 Tip: Tekan Ctrl+C untuk menghentikan Watch Mode\n'));
    return;
  }

  console.log(chalk.red.bold(`\n┌─ [${f.severity}] ${f.rule}`));
  console.log(chalk.red.dim(`├─ File: ${f.file}:${f.line}`));
  console.log(chalk.red.dim(`├─ CWE: ${f.cwe}`));
  console.log(chalk.red.bold(`└─ Vulnerable Code:`));
  
  const highlightedLine = chalk.bgRed.white.bold(` ${f.line} │ ${f.snippet.replace(/\n/g, ' ').substring(0, 80)} `);
  console.log(`\n${chalk.dim('   ' + f.line + ' │')} ${chalk.dim(f.snippet.replace(/\n/g, ' ').substring(0, 80))}`);
  console.log(`${chalk.dim('     │')} ${chalk.red.bold('⚠️  ' + '^'.repeat(Math.min(f.snippet.length, 80)))}`);
  console.log(chalk.red.bold(`\n   ▶️  ${highlightedLine}\n`));
}

export async function runAutoFix(filePath, ruleId) {
  console.log(chalk.blue.bold(`\n🔧 Initiating Auto-Fix for: ${filePath}`));
  console.log(chalk.dim(`Target Rule: ${ruleId}\n`));

  const absoluteFilePath = resolve(process.cwd(), filePath);
  const lang = filePath.endsWith('.py') ? 'python' 
             : filePath.endsWith('.js') ? 'javascript'
             : filePath.endsWith('.go') ? 'go'
             : filePath.endsWith('.c') || filePath.endsWith('.h') ? 'c'
             : filePath.endsWith('.cs') ? 'csharp'
             : 'javascript';

  const dir = absoluteFilePath.substring(0, absoluteFilePath.lastIndexOf('/'));
  const findings = await scanProject(dir, lang);
  const targetFinding = findings.find(f => resolve(f.file) === absoluteFilePath && f.rule === ruleId);

  if (!targetFinding) {
    console.log(chalk.yellow(`\n⚠️  No vulnerability matching '${ruleId}' found in ${filePath}`));
    return;
  }

  console.log(chalk.red.bold(`\n✅ Found: [${targetFinding.severity}] ${targetFinding.rule}`));
  console.log(chalk.dim(`   Code: ${targetFinding.snippet.substring(0, 70)}...`));

  const proceed = await confirm({ message: chalk.yellow.bold('⚠️  This will modify your file. A backup will be created. Proceed? (y/N)'), default: false });
  if (!proceed) { console.log(chalk.dim('Auto-fix cancelled.')); return; }

  const result = await applyAutoFix(targetFinding);
  if (result && result.success) {
    const finalConfirm = await confirm({ message: chalk.green.bold('✅ Apply this fix to the file? (y/N)'), default: false });
    if (finalConfirm) {
      writeFileSync(absoluteFilePath, result.fixedCode, 'utf-8');
      console.log(chalk.green.bold('\n🎉 Fix applied successfully!'));
      console.log(chalk.dim(`   Original file saved as: ${result.backupFile}`));
    } else {
      console.log(chalk.dim('Fix discarded. Backup retained.'));
    }
  }
}

export async function runWatchMode(targetPath, targetLang) {
  console.log(chalk.blue.bold(`\n👁️  Starting Watch Mode for: ${targetPath} (${targetLang})`));
  console.log(chalk.dim('   Noctra will automatically scan files when they are saved.'));
  console.log(chalk.dim('   Press Ctrl+C to stop watching.\n'));

  const extMap = { 'javascript': '{js,jsx,mjs}', 'typescript': '{ts,tsx}', 'python': 'py', 'go': 'go', 'c': '{c,h}', 'cpp': '{cpp,cc,cxx,hpp}', 'csharp': 'cs', 'dockerfile': '{Dockerfile,dockerfile}', 'xml': 'xml', 'config': '{conf,config}' };
  const ext = extMap[targetLang] || '*';
  const watchPattern = `${targetPath}/**/*`;

  let debounceTimer;
  const watcher = chokidar.watch(watchPattern, { ignored: /(^|[\/\\])\../, persistent: true,
    usePolling: true,
    interval: 500, ignoreInitial: true });

  watcher.on('change', async (filePath) => {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(async () => {
      console.log(chalk.cyan(`\n📝 File changed: ${filePath}`));
      console.log(chalk.dim('   Scanning...'));
      try {
        const findings = await scanProject(targetPath, targetLang);
        const fileFindings = findings.filter(f => resolve(f.file) === resolve(filePath));
        if (fileFindings.length > 0) {
          console.log(chalk.red.bold(`   🚨 Found ${fileFindings.length} issue(s) in this file!`));
          for (const f of fileFindings) printVulnerabilityHighlight(f, true);
        } else {
          console.log(chalk.green('   ✅ Clean! No vulnerabilities found in this file.'));
        }
      } catch (err) { console.error(chalk.red('   ❌ Scan error:', err.message)); }
    }, 500);
  });
  console.log(chalk.green('👂 Watching for changes...'));
}

export async function runDirectScan(targetPath, targetLang, format = 'console', parallel = false) {
  console.log(chalk.blue(`\n🚀 Direct Scan: ${targetPath} (${targetLang}) ${parallel ? '[PARALLEL MODE]' : ''}\n`));
  await simulateScanningEffect();
  
  const findings = parallel 
    ? await scanProjectParallel(targetPath, targetLang) 
    : await scanProject(targetPath, targetLang);
    
  console.log(chalk.bold.green(`\n✅ Scan Complete. Total ${findings.length} issues found.\n`));

  if (format === 'html' && findings.length > 0) {
    const reportPath = generateHTMLReport(findings, 'noctra-report.html');
    console.log(chalk.green.bold(`\n📊 HTML Report generated: ${reportPath}`));
    console.log(chalk.dim(`   Serve with: python -m http.server 8000`));
    console.log(chalk.dim(`   Open: http://localhost:8000/noctra-report.html\n`));
    return;
  }

  if (findings.length > 0) {
    for (const f of findings) {
      printVulnerabilityHighlight(f, false);
      const wantFix = await confirm({ message: chalk.yellow.bold('🧠 Ask Ollama for auto-remediation? (y/N)'), default: false });
      if (wantFix) {
        const sourceCode = readFileSync(f.file, 'utf-8');
        console.log(chalk.dim('\n⏳ Generating AI fix...'));
        const fix = await getLLMFix(f, sourceCode);
        console.log(chalk.green.bold('\n💡 AI Suggested Fix:\n'), chalk.green(fix));
      }
    }
  }
}

export async function runInteractiveMenu() {
  console.log(chalk.cyan.bold('\n🛡️  NOCTRA SAST PLATFORM v5.5.0 (Mission Control Edition) 🛡️\n'));
  const action = await select({ message: 'Pilih mode operasi:', choices: [
    { name: '🌐 Start Web Dashboard (Mission Control)', value: 'server' },
    { name: '👁️  Watch Mode (Real-time Scanning)', value: 'watch' },
    { name: '🔍 Full Omni-Scan (All Benchmarks)', value: 'full-scan' },
    { name: '📊 Generate HTML Report', value: 'html-report' },
    { name: '🚪 Exit', value: 'exit' }
  ]});

  if (action === 'exit') { console.log(chalk.green('👋 Stay secure!')); return; }
  if (action === 'server') { startServer(); return; }
  if (action === 'watch') {
    const path = await select({ message: 'Pilih target:', choices: [{name: 'Python Worker', value: 'targets/startup-backend/worker'}, {name: 'JS API', value: 'targets/startup-backend/api'}] });
    const lang = path.includes('python') ? 'python' : 'javascript';
    await runWatchMode(path, lang);
    return;
  }
  console.log(chalk.yellow('Fitur ini tersedia via CLI direct command untuk efisiensi.'));
}

export async function main() {
  const args = process.argv.slice(2);
  
  if (args[0] === 'server') { startServer(); return; }
  if (args[0] === 'fix' && args.length >= 3) { await runAutoFix(args[1], args[2]); return; }
  if (args[0] === 'watch' && args.length >= 3) { await runWatchMode(args[1], args[2]); return; }

  const parallel = args.includes('--parallel') || args.includes('-p');
  const formatIndex = args.indexOf('--format');
  const format = formatIndex !== -1 ? args[formatIndex + 1] : 'console';
  const cleanArgs = (formatIndex !== -1 ? [...args.slice(0, formatIndex), ...args.slice(formatIndex + 2)] : args).filter(a => a !== '--parallel' && a !== '-p');
  
  if (cleanArgs.length >= 2) {
    await runDirectScan(cleanArgs[0], cleanArgs[1], format, parallel);
  } else {
    await runInteractiveMenu();
  }
}

const __filename = fileURLToPath(import.meta.url);
if (process.argv[1] === __filename) {
  main().catch((err) => { console.error('❌ Fatal Error:', err.message); process.exit(1); });
}
