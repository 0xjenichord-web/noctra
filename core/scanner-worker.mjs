import { parentPort, workerData } from 'node:worker_threads';
import { astParser } from './ast-parser.mjs';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = resolve(join(__dirname, '..'));

async function runScan() {
  const { filePath, lang, rules } = workerData;
  
  try {
    if (!['dockerfile', 'xml', 'config'].includes(lang)) {
      await astParser.loadLanguage(lang);
    }

    const sourceCode = readFileSync(filePath, 'utf-8');
    
    const tree = ['dockerfile', 'xml', 'config'].includes(lang)
      ? { rootNode: { text: sourceCode, descendantsOfType: () => [] } }
      : astParser.parse(sourceCode, lang);

    const findings = [];

    for (const rule of rules) {
      const adapterPath = join(PROJECT_ROOT, 'adapters', lang, 'queries', `${rule.id}.mjs`);
      const adapterUrl = pathToFileURL(adapterPath).href;
      
      try {
        const adapter = await import(adapterUrl);
        if (typeof adapter.queryRule === 'function') {
          const matches = await adapter.queryRule(tree, rule);
          for (const match of matches) {
            findings.push({
              rule: rule.id, severity: rule.severity, cwe: rule.cwe,
              message: rule.description.trim(), file: filePath,
              line: match.line, snippet: match.snippet, confidence: match.confidence || 'MEDIUM'
            });
          }
        }
      } catch (err) {
        // Ignore adapter errors
      }
    }

    parentPort.postMessage({ success: true, filePath, findings });
  } catch (error) {
    parentPort.postMessage({ success: false, filePath, error: error.message });
  }
}

runScan();
