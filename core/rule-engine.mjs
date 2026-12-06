import { Worker } from 'node:worker_threads';
import os from 'node:os';
import { astParser } from './ast-parser.mjs';
import { loadRules } from './rule-loader.mjs';
import { readdirSync, readFileSync, statSync, realpathSync } from 'node:fs';
import { join, extname, dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { z } from 'zod';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = resolve(join(__dirname, '..'));

const ScanConfigSchema = z.object({
  targetPath: z.string().min(1, "Target path tidak boleh kosong"),
  targetLang: z.enum(['javascript', 'typescript', 'python', 'rust', 'hcl', 'yaml', 'go', 'c', 'cpp', 'csharp', 'swift', 'dockerfile', 'xml', 'config'], {
    errorMap: () => ({ message: "Bahasa target tidak didukung" })
  }),
  rulesDir: z.string().default('rules')
});

const LANG_EXTENSIONS = {
  'javascript': ['.js', '.jsx', '.mjs'],
  'typescript': ['.ts', '.tsx'],
  'python': ['.py'],
  'rust': ['.rs'],
  'hcl': ['.tf', '.hcl'],
  'yaml': ['.yml', '.yaml'],
  'go': ['.go'],
  'c': ['.c', '.h'],
  'cpp': ['.cpp', '.cc', '.cxx', '.hpp'],
  'csharp': ['.cs'],
  'swift': ['.swift'],
  'dockerfile': ['dockerfile', '.dockerfile'],
  'xml': ['.xml'],
  'config': ['.conf', '.config', 'sshd_config']
};

function detectLanguage(filePath) {
  const fileName = filePath.split('/').pop().toLowerCase();
  const ext = extname(filePath).toLowerCase();
  for (const [lang, exts] of Object.entries(LANG_EXTENSIONS)) {
    if (exts.includes(ext) || exts.includes(fileName)) return lang;
  }
  return null;
}

function collectFiles(targetPath, targetLang) {
  const files = [];
  const SKIP_DIRS = ['node_modules', 'dist', 'build', 'target', '.git', 'tests', 'test', 'legacy'];
  const walk = (dir) => {
    try {
      for (const name of readdirSync(dir)) {
        const full = join(dir, name);
        const st = statSync(full);
        if (st.isDirectory()) {
          if (!SKIP_DIRS.includes(name)) walk(full);
        } else {
          if (detectLanguage(full) === targetLang) files.push(full);
        }
      }
    } catch {}
  };
  walk(targetPath);
  return files;
}

export async function scanProject(rawTargetPath, rawTargetLang, rawRulesDir = 'rules') {
  const config = ScanConfigSchema.parse({ targetPath: rawTargetPath, targetLang: rawTargetLang, rulesDir: rawRulesDir });
  const absoluteTargetPath = resolve(process.cwd(), config.targetPath);
  if (!absoluteTargetPath.startsWith(PROJECT_ROOT)) throw new Error(`🚫 SECURITY BLOCK: Path traversal terdeteksi.`);

  console.log(`\n🔍 Scanning ${absoluteTargetPath} for ${config.targetLang} vulnerabilities...\n`);
  
  const absoluteRulesDir = join(PROJECT_ROOT, config.rulesDir);
  const rules = await loadRules(absoluteRulesDir);
  const applicableRules = rules.filter(r => r.adapters?.includes(config.targetLang));
  console.log(`📋 Found ${applicableRules.length} applicable rules for ${config.targetLang}\n`);
  
  if (applicableRules.length === 0) return [];
  if (!['dockerfile', 'xml', 'config'].includes(config.targetLang)) await astParser.loadLanguage(config.targetLang);
  
  const files = collectFiles(absoluteTargetPath, config.targetLang);
  console.log(`📁 Found ${files.length} ${config.targetLang} files\n`);
  
  const findings = [];
  for (const rule of applicableRules) {
    console.log(`🛡️  Running rule: ${rule.id} (${rule.severity})`);
    const adapterPath = join(PROJECT_ROOT, 'adapters', config.targetLang, 'queries', `${rule.id}.mjs`);
    const adapterUrl = pathToFileURL(adapterPath).href;
    
    try {
      const adapter = await import(adapterUrl);
      if (typeof adapter.queryRule !== 'function') continue;
      for (const filePath of files) {
        const sourceCode = readFileSync(filePath, 'utf-8');
        const tree = ['dockerfile', 'xml', 'config'].includes(config.targetLang) 
          ? { rootNode: { text: sourceCode, descendantsOfType: () => [] } } 
          : astParser.parse(sourceCode, config.targetLang);
        const matches = await adapter.queryRule(tree, rule);
        for (const match of matches) {
          findings.push({ rule: rule.id, severity: rule.severity, cwe: rule.cwe, message: rule.description.trim(), file: filePath, line: match.line, snippet: match.snippet, confidence: match.confidence || 'MEDIUM' });
        }
      }
    } catch (error) { console.error(`❌ Failed to run rule ${rule.id}:`, error.message); }
  }
  console.log(`\n✅ Scan complete. Found ${findings.length} issues.\n`);
  return findings;
}

export async function scanProjectParallel(rawTargetPath, rawTargetLang, rawRulesDir = 'rules') {
  const config = ScanConfigSchema.parse({ targetPath: rawTargetPath, targetLang: rawTargetLang, rulesDir: rawRulesDir });
  const absoluteTargetPath = resolve(process.cwd(), config.targetPath);
  if (!absoluteTargetPath.startsWith(PROJECT_ROOT)) throw new Error('🚫 SECURITY BLOCK: Path traversal terdeteksi.');

  console.log(`\n🔍 Scanning ${absoluteTargetPath} for ${config.targetLang} vulnerabilities (PARALLEL MODE)...\n`);
  
  const absoluteRulesDir = join(PROJECT_ROOT, config.rulesDir);
  const rules = await loadRules(absoluteRulesDir);
  const applicableRules = rules.filter(r => r.adapters?.includes(config.targetLang));
  
  if (applicableRules.length === 0) return [];
  
  const files = collectFiles(absoluteTargetPath, config.targetLang);
  const threadCount = Math.min((os.cpus().length || 1), Math.max(1, files.length));
  console.log(`📁 Found ${files.length} ${config.targetLang} files. Distributing to ${threadCount} threads...\n`);

  const workers = [];
  const findings = [];

  for (const filePath of files) {
    const worker = new Worker(new URL('./scanner-worker.mjs', import.meta.url), {
      workerData: { filePath, lang: config.targetLang, rules: applicableRules }
    });

    workers.push(new Promise((resolve) => {
      worker.on('message', (result) => {
        if (result.success) {
          findings.push(...result.findings);
        } else {
          console.error(`❌ Worker error on ${result.filePath}: ${result.error}`);
        }
        resolve();
      });
      worker.on('error', (err) => {
        console.error(`❌ Worker crashed on ${filePath}: ${err.message}`);
        resolve();
      });
      worker.on('exit', (code) => {
        if (code !== 0) console.error(`⚠️ Worker stopped with exit code ${code}`);
        resolve();
      });
    }));
  }

  await Promise.all(workers);
  console.log(`\n✅ Parallel scan complete. Found ${findings.length} issues.\n`);
  return findings;
}
