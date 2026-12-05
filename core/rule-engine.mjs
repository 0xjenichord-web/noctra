import { astParser } from './ast-parser.mjs';
import { loadRules } from './rule-loader.mjs';
import { readdirSync, readFileSync, statSync, realpathSync } from 'node:fs';
import { join, extname, dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { z } from 'zod';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = resolve(join(__dirname, '..'));

// 1. DEFINISI KONTRAK INPUT (Zod Schema)
const ScanConfigSchema = z.object({
  targetPath: z.string().min(1, "Target path tidak boleh kosong"),
  targetLang: z.enum(['javascript', 'typescript', 'python', 'rust', 'hcl', 'yaml'], {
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
  'yaml': ['.yml', '.yaml']
};

function detectLanguage(filePath) {
  const ext = extname(filePath).toLowerCase();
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
  // 2. VALIDASI INPUT (Fail Fast)
  const config = ScanConfigSchema.parse({ 
    targetPath: rawTargetPath, 
    targetLang: rawTargetLang, 
    rulesDir: rawRulesDir 
  });

  // 3. PROTEKSI PATH TRAVERSAL (Defense in Depth)
  // Resolve path menjadi absolut, lalu pastikan ia berada DI DALAM project root
  const absoluteTargetPath = resolve(process.cwd(), config.targetPath);
  if (!absoluteTargetPath.startsWith(PROJECT_ROOT)) {
    throw new Error(`🚫 SECURITY BLOCK: Path traversal terdeteksi. Target harus berada di dalam direktori proyek (${PROJECT_ROOT}). Ditolak: ${config.targetPath}`);
  }

  console.log(`\n🔍 Scanning ${absoluteTargetPath} for ${config.targetLang} vulnerabilities...\n`);
  
  const absoluteRulesDir = join(PROJECT_ROOT, config.rulesDir);
  const rules = await loadRules(absoluteRulesDir);
  const applicableRules = rules.filter(r => r.adapters?.includes(config.targetLang));
  console.log(`📋 Found ${applicableRules.length} applicable rules for ${config.targetLang}\n`);
  
  if (applicableRules.length === 0) return [];
  
  await astParser.loadLanguage(config.targetLang);
  
  const files = collectFiles(absoluteTargetPath, config.targetLang);
  console.log(`📁 Found ${files.length} ${config.targetLang} files\n`);
  
  const findings = [];
  
  for (const rule of applicableRules) {
    console.log(`🛡️  Running rule: ${rule.id} (${rule.severity})`);
    
    const adapterPath = join(PROJECT_ROOT, 'adapters', config.targetLang, 'queries', `${rule.id}.mjs`);
    const adapterUrl = pathToFileURL(adapterPath).href;
    
    try {
      const adapter = await import(adapterUrl);
      
      if (typeof adapter.queryRule !== 'function') {
        console.error(`⚠️  Adapter ${rule.id} does not export a 'queryRule' function.`);
        continue;
      }

      for (const filePath of files) {
        const sourceCode = readFileSync(filePath, 'utf-8');
        const tree = astParser.parse(sourceCode, config.targetLang);
        const matches = await adapter.queryRule(tree, rule);
        
        for (const match of matches) {
          findings.push({
            rule: rule.id,
            severity: rule.severity,
            cwe: rule.cwe,
            message: rule.description.trim(),
            file: filePath,
            line: match.line,
            snippet: match.snippet,
            confidence: match.confidence || 'MEDIUM'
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
