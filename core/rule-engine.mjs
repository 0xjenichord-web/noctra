import { astParser } from './ast-parser.mjs';
import { loadRules } from './rule-loader.mjs';
import { readdirSync, readFileSync, statSync, realpathSync } from 'node:fs';
import { join, extname, dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { z } from 'zod';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = resolve(join(__dirname, '..'));

// 1. Zod Schema: Tambahkan domain konfigurasi (docker, android, host)
const ScanConfigSchema = z.object({
  targetPath: z.string().min(1, "Target path tidak boleh kosong"),
  targetLang: z.enum([
    'javascript', 'typescript', 'python', 'rust', 'hcl', 'yaml', 'go', 'c', 'cpp', 'csharp', 'swift',
    'docker', 'android', 'host' // NEW DOMAINS!
  ], { errorMap: () => ({ message: "Bahasa/Domain target tidak didukung" }) }),
  rulesDir: z.string().default('rules')
});

// 2. Ekstensi File untuk domain baru
const LANG_EXTENSIONS = {
  'javascript': ['.js', '.jsx', '.mjs'], 'typescript': ['.ts', '.tsx'],
  'python': ['.py'], 'rust': ['.rs'], 'hcl': ['.tf', '.hcl'],
  'yaml': ['.yml', '.yaml'], 'go': ['.go'], 'c': ['.c', '.h'],
  'cpp': ['.cpp', '.cc', '.cxx', '.hpp'], 'csharp': ['.cs'], 'swift': ['.swift'],
  'docker': ['.dockerfile', 'dockerfile'], // Akan ditangani khusus
  'android': ['.xml'],                      // Manifest XML
  'host': ['.conf', '.config', '_config']   // File konfigurasi server
};

// 3. Daftar bahasa yang MUTLAK BUTUH WASM AST
const AST_LANGUAGES = ['javascript', 'typescript', 'python', 'rust', 'go', 'c', 'cpp', 'csharp', 'swift'];

function detectLanguage(filePath) {
  const fileName = filePath.split('/').pop().toLowerCase();
  const ext = extname(filePath).toLowerCase();
  
  // Penanganan khusus untuk Dockerfile
  if (fileName === 'dockerfile' || fileName.endsWith('.dockerfile')) return 'docker';
  
  for (const [lang, exts] of Object.entries(LANG_EXTENSIONS)) {
    if (exts.includes(ext)) return lang;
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
  const config = ScanConfigSchema.parse({ 
    targetPath: rawTargetPath, targetLang: rawTargetLang, rulesDir: rawRulesDir 
  });

  const absoluteTargetPath = resolve(process.cwd(), config.targetPath);
  if (!absoluteTargetPath.startsWith(PROJECT_ROOT)) {
    throw new Error(`🚫 SECURITY BLOCK: Path traversal terdeteksi. Ditolak: ${config.targetPath}`);
  }

  console.log(`\n🔍 Scanning ${absoluteTargetPath} for ${config.targetLang} vulnerabilities...\n`);
  
  const absoluteRulesDir = join(PROJECT_ROOT, config.rulesDir);
  const rules = await loadRules(absoluteRulesDir);
  const applicableRules = rules.filter(r => r.adapters?.includes(config.targetLang));
  console.log(`📋 Found ${applicableRules.length} applicable rules for ${config.targetLang}\n`);
  
  if (applicableRules.length === 0) return [];
  
  // LOGIKA HYBRID: Hanya load WASM jika bahasanya butuh AST
  if (AST_LANGUAGES.includes(config.targetLang)) {
    await astParser.loadLanguage(config.targetLang);
  } else {
    console.log(`ℹ️  Using Text/Regex-based parsing for '${config.targetLang}' (No WASM needed).`);
  }
  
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
        
        // Jika butuh AST, parse. Jika tidak, tree = null
        let tree = null;
        if (AST_LANGUAGES.includes(config.targetLang)) {
          tree = astParser.parse(sourceCode, config.targetLang);
        }
        
        // Kirim tree, rule, DAN sourceCode ke adapter
        const matches = await adapter.queryRule(tree, rule, sourceCode, filePath);
        
        for (const match of matches) {
          findings.push({
            rule: rule.id, severity: rule.severity, cwe: rule.cwe,
            message: rule.description.trim(), file: filePath,
            line: match.line || 1, snippet: match.snippet, confidence: match.confidence || 'MEDIUM'
          });
        }
      }
    } catch (error) {
      console.error(`❌ Failed to run rule ${rule.id}:`, error.message);
    }
  }
  
  console.log(`\n✅ Scan complete. Found ${findings.length} issues.\n`);
  return findings;
}
