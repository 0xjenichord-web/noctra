import { astParser } from './ast-parser.mjs';
import { loadRules } from './rule-loader.mjs';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, extname, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

// Path absolut ke root proyek (parent dari core/)
const __dirname = dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = join(__dirname, '..');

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
  const SKIP_DIRS = ['node_modules', 'dist', 'build', 'target', '.git', 'tests', 'test'];
  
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

export async function scanProject(targetPath, targetLang, rulesDir = 'rules') {
  console.log(`\n🔍 Scanning ${targetPath} for ${targetLang} vulnerabilities...\n`);
  
  // Path absolut ke folder rules
  const absoluteRulesDir = join(PROJECT_ROOT, rulesDir);
  const rules = await loadRules(absoluteRulesDir);
  const applicableRules = rules.filter(r => r.adapters?.includes(targetLang));
  console.log(`📋 Found ${applicableRules.length} applicable rules for ${targetLang}\n`);
  
  if (applicableRules.length === 0) return [];
  
  await astParser.loadLanguage(targetLang);
  
  // Resolusi targetPath ke absolut
  const absoluteTargetPath = targetPath.startsWith('/') 
    ? targetPath 
    : join(process.cwd(), targetPath);
  
  const files = collectFiles(absoluteTargetPath, targetLang);
  console.log(`📁 Found ${files.length} ${targetLang} files\n`);
  
  const findings = [];
  
  for (const rule of applicableRules) {
    console.log(`🛡️  Running rule: ${rule.id} (${rule.severity})`);
    
    // Path absolut ke adapter — INI YANG DIPERBAIKI
    const adapterPath = join(PROJECT_ROOT, 'adapters', targetLang, 'queries', `${rule.id}.mjs`);
    
    try {
      const adapter = await import(adapterPath);
      for (const filePath of files) {
        const sourceCode = readFileSync(filePath, 'utf-8');
        const tree = astParser.parse(sourceCode, targetLang);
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
